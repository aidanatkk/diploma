"""Single-token pilot server. Deploy behind trusted HTTPS; not a production IAM service."""
import hashlib
import hmac
import os
import sqlite3
from pathlib import Path
from typing import Any
from uuid import UUID
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from .model import canonical, validate_complete


class Submission(BaseModel):
    model_config = ConfigDict(extra='forbid')
    id: str = Field(max_length=36)
    study: str = Field(max_length=40)
    answers: dict[str, Any] = Field(max_length=20)
    created: str = Field(max_length=40)
    completed: str = Field(max_length=40)


def create_app(token=None, database=None):
    token = token or os.environ.get('SFERA_API_TOKEN', '')
    if len(token) < 32:
        raise RuntimeError('Set SFERA_API_TOKEN to a random token of at least 32 characters.')
    database = str(database or os.environ.get('SFERA_SERVER_DB', 'server-responses.sqlite3'))
    Path(database).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(database) as db:
        db.execute('CREATE TABLE IF NOT EXISTS responses (id TEXT PRIMARY KEY, digest TEXT NOT NULL, payload TEXT NOT NULL)')
    api = FastAPI(title='Sfera pilot research API', docs_url=None, redoc_url=None)

    @api.post('/v1/responses')
    def accept(data: Submission, authorization: str = Header(default=''), idempotency_key: str = Header(default='')):
        if not authorization.startswith('Bearer ') or not hmac.compare_digest(
                authorization[7:].encode(), token.encode()):
            raise HTTPException(401, 'Invalid API token')
        payload = data.model_dump()
        try:
            if str(UUID(data.id)) != data.id or idempotency_key != data.id:
                raise ValueError('Invalid identifier')
            validate_complete(payload)
            from datetime import datetime
            created, completed = datetime.fromisoformat(data.created), datetime.fromisoformat(data.completed)
            if not created.tzinfo or not completed.tzinfo or completed < created:
                raise ValueError('Invalid timestamps')
        except (ValueError, TypeError, KeyError):
            raise HTTPException(422, 'Invalid response')
        encoded = canonical(payload)
        if len(encoded.encode()) > 32768:
            raise HTTPException(413, 'Response too large')
        digest = hashlib.sha256(encoded.encode()).hexdigest()
        with sqlite3.connect(database, timeout=10) as db:
            db.execute('INSERT OR IGNORE INTO responses VALUES (?,?,?)', (data.id, digest, encoded))
            stored = db.execute('SELECT digest FROM responses WHERE id=?', (data.id,)).fetchone()[0]
            if not hmac.compare_digest(stored, digest):
                raise HTTPException(409, 'This ID already belongs to a different response')
        return {'id': data.id, 'accepted': True, 'digest': digest}

    return api
