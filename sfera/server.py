"""Pilot server with per-device credentials. Deploy behind trusted HTTPS; not a production IAM service.

Besides validating each response, the server checks the per-device hash chain
(sfera/chain.py): sequence numbers, links between neighbours and forks. It
reports gaps instead of rejecting late entries, so responses that arrive out of
order are kept and the gap closes when the missing entry arrives.
"""
import argparse
import re
import json
import time
import unicodedata
import base64
import secrets
import hashlib
import hmac
import os
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from . import chain
from .passwords import PASSWORD_HINT, valid_new_password
from .model import canonical, validate_complete

MAX_REPORTED_GAPS = 100


class Submission(BaseModel):
    model_config = ConfigDict(extra='forbid')
    id: str = Field(max_length=36)
    study: str = Field(max_length=40)
    study_version: int = Field(default=1, strict=True, ge=1)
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


class AccountInput(BaseModel):
    username: str = Field(default='', max_length=32)
    nickname: str = Field(default='', max_length=64)
    password: str = Field(default='', max_length=256)


def database_path():
    return Path(os.environ.get('SFERA_SERVER_DB', 'server-responses.sqlite3'))


def server_key():
    raw = base64.b64decode(os.environ.get('SFERA_SERVER_KEY', ''), validate=True)
    if len(raw) != 32:
        raise ValueError('Set SFERA_SERVER_KEY to a base64-encoded 32-byte key.')
    return raw


def seal(cipher, identifier, encoded):
    nonce = secrets.token_bytes(12)
    return nonce + cipher.encrypt(nonce, encoded.encode(), identifier.encode())


def initialize(database, key, migrate=False):
    database.parent.mkdir(parents=True, exist_ok=True)
    fingerprint = hashlib.sha256(key).hexdigest()
    cipher = AESGCM(key)
    with sqlite3.connect(database) as db:
        db.execute('PRAGMA secure_delete=ON')
        db.execute('BEGIN IMMEDIATE')
        columns = {r[1] for r in db.execute('PRAGMA table_info(responses)')}
        if 'payload' in columns:
            if not migrate:
                raise ValueError('Stop the old server and run python -m sfera.server migrate.')
            db.execute('ALTER TABLE responses RENAME TO legacy_responses')
        db.execute('CREATE TABLE IF NOT EXISTS responses (id TEXT PRIMARY KEY, digest TEXT NOT NULL, ciphertext BLOB NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS devices (name TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, revoked INTEGER NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, login BLOB UNIQUE, salt BLOB, verifier BLOB, profile BLOB)')
        db.execute('CREATE TABLE IF NOT EXISTS memberships (device TEXT PRIMARY KEY, account TEXT NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS login_limits (id TEXT PRIMARY KEY, failures INTEGER, since INTEGER)')
        db.execute('CREATE TABLE IF NOT EXISTS response_owners (id TEXT PRIMARY KEY, account TEXT NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS server_key (slot INTEGER PRIMARY KEY CHECK(slot=1), fingerprint TEXT NOT NULL)')
        db.execute('''CREATE TABLE IF NOT EXISTS chain_entries (
            device TEXT NOT NULL, seq INTEGER NOT NULL, record TEXT NOT NULL UNIQUE,
            hash TEXT NOT NULL, prev TEXT NOT NULL, PRIMARY KEY (device, seq))''')
        db.execute('INSERT OR IGNORE INTO server_key VALUES (1, ?)', (fingerprint,))
        if db.execute('SELECT fingerprint FROM server_key').fetchone()[0] != fingerprint:
            raise ValueError('Configured key does not match this database.')
        if 'payload' in columns:
            for identifier, digest, encoded in db.execute('SELECT id, digest, payload FROM legacy_responses'):
                if hashlib.sha256(encoded.encode()).hexdigest() != digest:
                    raise ValueError('Legacy response digest mismatch')
                db.execute('INSERT INTO responses VALUES (?,?,?)', (identifier, digest, seal(cipher, identifier, encoded)))
            db.execute('DROP TABLE legacy_responses')


def issue_device(database, name):
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    with sqlite3.connect(database) as db:
        db.execute('INSERT INTO devices VALUES (?,?,0)', (name, digest))
    return token


def revoke_device(database, name):
    with sqlite3.connect(database) as db:
        if not db.execute('UPDATE devices SET revoked=1 WHERE name=?', (name,)).rowcount:
            raise ValueError('Unknown device')


def create_app(database=None, key=None):
    database = Path(database) if database is not None else database_path()
    key = server_key() if key is None else key
    initialize(database, key)
    cipher = AESGCM(key)
    api = FastAPI(title='Sfera pilot research API', docs_url=None, redoc_url=None)

    @api.exception_handler(RequestValidationError)
    async def invalid_input(request, exc):
        # Validation errors can contain the original request, including credentials.
        return JSONResponse(status_code=422, content={'detail': 'Invalid request fields'})

    def active_device(db, authorization):
        digest = hashlib.sha256(authorization.removeprefix('Bearer ').encode()).hexdigest()
        row = db.execute('SELECT name FROM devices WHERE token_hash=? AND revoked=0', (digest,)).fetchone()
        if not authorization.startswith('Bearer ') or not row:
            raise HTTPException(401, 'Invalid credentials')
        return row[0]

    def lookup(username):
        return hmac.digest(key, b'login:' + username.lower().encode(), 'sha256')

    def public_profile(db, identifier):
        blob = db.execute('SELECT profile FROM accounts WHERE id=?', (identifier,)).fetchone()[0]
        return json.loads(cipher.decrypt(blob[:12], blob[12:], identifier.encode()))

    def check_password(value, salt):
        return hashlib.pbkdf2_hmac('sha256', unicodedata.normalize('NFC', value).encode(), salt, 600000)

    @api.post('/v1/account/{action}')
    def account(action: str, data: AccountInput, request: Request, authorization: str = Header(default='')):
        if action not in ('register', 'login', 'profile', 'edit'):
            raise HTTPException(404)
        with sqlite3.connect(database, timeout=10) as db:
            db.execute('BEGIN IMMEDIATE')
            enrolling = not authorization and action in ('login', 'register')
            if enrolling:
                if os.environ.get('SFERA_SELF_ENROLL') != '1':
                    raise HTTPException(403, 'Automatic enrollment is disabled on this server')
                device = 'client-' + uuid4().hex
                address = request.client.host if request.client else 'local'
                origin = 'enroll:' + hmac.digest(key, address.encode(), 'sha256').hex()
                now = int(time.time())
                db.execute('DELETE FROM login_limits WHERE since<=?', (now-900,))
                db.execute('INSERT INTO login_limits VALUES (?,1,?) ON CONFLICT(id) DO UPDATE SET failures=failures+1',
                           (origin, now))
                count = db.execute('SELECT failures FROM login_limits WHERE id=?', (origin,)).fetchone()[0]
                db.commit()
                if count > 24:
                    raise HTTPException(429, 'Try again later')
                db.execute('BEGIN IMMEDIATE')
            else:
                device = active_device(db, authorization)
            bound = db.execute('SELECT account FROM memberships WHERE device=?', (device,)).fetchone()
            if action == 'profile':
                if not bound:
                    raise HTTPException(403)
                return public_profile(db, bound[0])
            if not re.fullmatch(r'[A-Za-z0-9_]{3,32}', data.username):
                raise HTTPException(422, 'Username must contain 3–32 letters, digits or underscores')
            name = unicodedata.normalize('NFC', data.nickname.strip())
            if action in ('register', 'edit') and (not name or not name.isprintable()):
                raise HTTPException(422, 'Enter a display name')
            index = lookup(data.username)
            if action == 'edit':
                if not bound:
                    raise HTTPException(403)
                identifier = bound[0]
            else:
                identifier = None
            selectors = ['device:' + device, 'user:' + index.hex()]
            now = int(time.time())
            for selector in selectors:
                recent = db.execute('SELECT failures, since FROM login_limits WHERE id=?', (selector,)).fetchone()
                if recent and recent[0] >= 8 and recent[1] > now - 900:
                    raise HTTPException(429, 'Try again later')
            if action == 'register':
                if not valid_new_password(data.password):
                    raise HTTPException(422, PASSWORD_HINT)
                if bound or db.execute('SELECT id FROM accounts WHERE login=?', (index,)).fetchone():
                    raise HTTPException(409, 'Account or device already registered')
                identifier = str(uuid4())
                salt = os.urandom(16)
                profile = dict(id=identifier, username=data.username, nickname=name)
                db.execute('INSERT INTO accounts VALUES (?,?,?,?,?)', (identifier, index, salt,
                           check_password(data.password, salt), seal(cipher, identifier, canonical(profile))))
            else:
                row = (db.execute('SELECT id,salt,verifier FROM accounts WHERE id=?', (identifier,))
                       if identifier else db.execute('SELECT id,salt,verifier FROM accounts WHERE login=?', (index,))).fetchone()
                candidate = check_password(data.password, row[1] if row else bytes(16))
                if not row or not hmac.compare_digest(candidate, row[2]) or (bound and bound[0] != row[0]):
                    for selector in selectors:
                        db.execute("""INSERT INTO login_limits VALUES (?,1,?) ON CONFLICT(id) DO UPDATE SET
                                      failures=CASE WHEN since<=? THEN 1 ELSE failures+1 END,
                                      since=CASE WHEN since<=? THEN excluded.since ELSE since END""",
                                   (selector, now, now-900, now-900))
                    db.commit()
                    raise HTTPException(401, 'Invalid credentials')
                identifier = row[0]
                if action == 'edit':
                    profile = dict(id=identifier, username=data.username, nickname=name)
                    try:
                        db.execute('UPDATE accounts SET login=?,profile=? WHERE id=?',
                                   (index, seal(cipher, identifier, canonical(profile)), identifier))
                    except sqlite3.IntegrityError:
                        raise HTTPException(409, 'Username unavailable')
            result = public_profile(db, identifier)
            if enrolling:
                token = secrets.token_urlsafe(32)
                db.execute('INSERT INTO devices VALUES (?,?,0)', (device, hashlib.sha256(token.encode()).hexdigest()))
                result['device_token'] = token
            db.execute('INSERT OR IGNORE INTO memberships VALUES (?,?)', (device, identifier))
            db.executemany('DELETE FROM login_limits WHERE id=?', [(v,) for v in selectors])
            return result

    @api.post('/v1/responses')
    def accept(data: Submission, authorization: str = Header(default=''), idempotency_key: str = Header(default='')):
        if not authorization.startswith('Bearer '):
            raise HTTPException(401, 'Invalid device token')
        token_hash = hashlib.sha256(authorization[7:].encode()).hexdigest()
        lookup = 'SELECT 1 FROM devices WHERE token_hash=? AND revoked=0'
        with sqlite3.connect(database) as db:
            if not db.execute(lookup, (token_hash,)).fetchone():
                raise HTTPException(401, 'Invalid device token')
        payload = data.model_dump(exclude_unset=True)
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
            credential = active_device(db, authorization)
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
                db.execute('INSERT INTO responses VALUES (?,?,?)', (data.id, digest, seal(cipher, data.id, encoded)))
                db.execute('INSERT INTO response_owners SELECT ?,account FROM memberships WHERE device=?',
                           (data.id, credential))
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

def main():
    parser = argparse.ArgumentParser(description='Manage the pilot research server')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('migrate')
    for command in ('issue', 'revoke'):
        commands.add_parser(command).add_argument('device')
    args = parser.parse_args()
    database = database_path()
    try:
        initialize(database, server_key(), migrate=args.command == 'migrate')
        if args.command == 'issue':
            print(issue_device(database, args.device))
        elif args.command == 'revoke':
            revoke_device(database, args.device)
    except (ValueError, sqlite3.Error) as exc:
        parser.exit(1, f'{exc}\n')


if __name__ == '__main__':
    main()
