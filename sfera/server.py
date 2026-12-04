"""Single-token pilot server. Deploy behind trusted HTTPS; not a production IAM service.

Besides validating each response, the server checks the per-device hash chain
(sfera/chain.py): sequence numbers, links between neighbours and forks. It
reports gaps instead of rejecting late entries, so responses that arrive out of
order are kept and the gap closes when the missing entry arrives.
"""
import hashlib
import hmac
import os
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import UUID
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from . import chain
from .model import canonical, validate_complete

MAX_REPORTED_GAPS = 100


class Submission(BaseModel):
    model_config = ConfigDict(extra='forbid')
    id: str = Field(max_length=36)
    study: str = Field(max_length=40)
    answers: dict[str, Any] = Field(max_length=20)
    created: str = Field(max_length=40)
    completed: str = Field(max_length=40)
    salt: str = Field(min_length=64, max_length=64)
    chain: dict[str, Any] = Field(max_length=len(chain.HEADER_FIELDS))


def chain_state(db, device):
    """Head = last entry of the unbroken run from seq 1; missing = known gaps."""
    rows = db.execute('SELECT seq, hash FROM chain_entries WHERE device=? ORDER BY seq', (device,)).fetchall()
    head_seq, head_hash = 0, chain.genesis(device)
    for seq, digest in rows:
        if seq != head_seq + 1:
            break
        head_seq, head_hash = seq, digest
    present = {seq for seq, _ in rows}
    top = rows[-1][0] if rows else 0
    missing = [seq for seq in range(head_seq + 1, top) if seq not in present][:MAX_REPORTED_GAPS]
    return {'device': device, 'head_seq': head_seq, 'head_hash': head_hash,
            'received_max': top, 'missing': missing}


def create_app(token=None, database=None):
    token = token or os.environ.get('SFERA_API_TOKEN', '')
    if len(token) < 32:
        raise RuntimeError('Set SFERA_API_TOKEN to a random token of at least 32 characters.')
    database = str(database or os.environ.get('SFERA_SERVER_DB', 'server-responses.sqlite3'))
    Path(database).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(database) as db:
        db.execute('CREATE TABLE IF NOT EXISTS responses (id TEXT PRIMARY KEY, digest TEXT NOT NULL, payload TEXT NOT NULL)')
        db.execute('''CREATE TABLE IF NOT EXISTS chain_entries (
            device TEXT NOT NULL, seq INTEGER NOT NULL, record TEXT NOT NULL UNIQUE,
            hash TEXT NOT NULL, prev TEXT NOT NULL, PRIMARY KEY (device, seq))''')
    api = FastAPI(title='Sfera pilot research API', docs_url=None, redoc_url=None)

    @api.post('/v1/responses')
    def accept(data: Submission, authorization: str = Header(default=''), idempotency_key: str = Header(default='')):
        if not authorization.startswith('Bearer ') or not hmac.compare_digest(
                authorization[7:].encode(), token.encode()):
            raise HTTPException(401, 'Invalid API token')
        payload = data.model_dump()
        header = data.chain
        try:
            if str(UUID(data.id)) != data.id or idempotency_key != data.id:
                raise ValueError('Invalid identifier')
            validate_complete(payload)
            created, completed = datetime.fromisoformat(data.created), datetime.fromisoformat(data.completed)
            if not created.tzinfo or not completed.tzinfo or completed < created:
                raise ValueError('Invalid timestamps')
            entry = chain.entry_hash(header)  # also validates the header fields
            chain.check_record_matches(header, payload, data.salt)
        except (ValueError, TypeError, KeyError, chain.ChainError):
            raise HTTPException(422, 'Invalid response')
        encoded = canonical(payload)
        if len(encoded.encode()) > 32768:
            raise HTTPException(413, 'Response too large')
        digest = hashlib.sha256(encoded.encode()).hexdigest()
        device, seq = header['device'], header['seq']

        db = sqlite3.connect(database, timeout=10, isolation_level=None)
        try:
            db.execute('BEGIN IMMEDIATE')
            stored = db.execute('SELECT digest FROM responses WHERE id=?', (data.id,)).fetchone()
            if stored:
                if not hmac.compare_digest(stored[0], digest):
                    raise HTTPException(409, 'This ID already belongs to a different response')
            else:
                same_seq = db.execute('SELECT hash FROM chain_entries WHERE device=? AND seq=?',
                                      (device, seq)).fetchone()
                if same_seq:
                    # Two different responses claim one position: a forked history.
                    raise HTTPException(409, 'Chain fork: this sequence number already holds another response')
                before = db.execute('SELECT hash FROM chain_entries WHERE device=? AND seq=?',
                                    (device, seq - 1)).fetchone()
                expected_prev = chain.genesis(device) if seq == 1 else (before[0] if before else None)
                if expected_prev is not None and not hmac.compare_digest(expected_prev, header['prev']):
                    raise HTTPException(409, 'Chain conflict: entry does not link to the previous response')
                after = db.execute('SELECT prev FROM chain_entries WHERE device=? AND seq=?',
                                   (device, seq + 1)).fetchone()
                if after and not hmac.compare_digest(after[0], entry):
                    raise HTTPException(409, 'Chain conflict: the next response links to a different entry')
                db.execute('INSERT INTO responses VALUES (?,?,?)', (data.id, digest, encoded))
                db.execute('INSERT INTO chain_entries VALUES (?,?,?,?,?)',
                           (device, seq, data.id, entry, header['prev']))
            state = chain_state(db, device)
            db.execute('COMMIT')
        except BaseException:
            if db.in_transaction:
                db.execute('ROLLBACK')
            raise
        finally:
            db.close()
        return {'id': data.id, 'accepted': True, 'digest': digest, 'seq': seq, 'chain': state}

    return api
