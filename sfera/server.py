"""Pilot server with per-device credentials. Deploy behind trusted HTTPS; not a production IAM service."""
import argparse
import base64
import secrets
import hashlib
import hmac
import os
import sqlite3
from pathlib import Path
from typing import Any
from uuid import UUID
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from .model import canonical, validate_complete


class Submission(BaseModel):
    model_config = ConfigDict(extra='forbid')
    id: str = Field(max_length=36)
    study: str = Field(max_length=40)
    study_version: int = Field(default=1, strict=True, ge=1)
    answers: dict[str, Any] = Field(max_length=20)
    created: str = Field(max_length=40)
    completed: str = Field(max_length=40)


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
        db.execute('CREATE TABLE IF NOT EXISTS server_key (slot INTEGER PRIMARY KEY CHECK(slot=1), fingerprint TEXT NOT NULL)')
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
            db.execute('BEGIN IMMEDIATE')
            if not db.execute(lookup, (token_hash,)).fetchone():
                raise HTTPException(401, 'Invalid device token')
            db.execute('INSERT OR IGNORE INTO responses VALUES (?,?,?)',
                       (data.id, digest, seal(cipher, data.id, encoded)))
            stored = db.execute('SELECT digest FROM responses WHERE id=?', (data.id,)).fetchone()[0]
            if not hmac.compare_digest(stored, digest):
                raise HTTPException(409, 'This ID already belongs to a different response')
        return {'id': data.id, 'accepted': True, 'digest': digest}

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
