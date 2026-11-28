"""SQLite stores authenticated ciphertext, never raw answers or API tokens."""
import json
import sqlite3
from pathlib import Path
from .crypto import IntegrityError
from .model import canonical, now, validate_complete


class Vault:
    def __init__(self, path, cipher):
        self.cipher = cipher
        self.db = sqlite3.connect(str(path))
        self.db.execute('PRAGMA journal_mode=DELETE')
        self.db.execute('PRAGMA secure_delete=ON')
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, blob TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS metadata (id TEXT PRIMARY KEY, blob TEXT NOT NULL);
        ''')
        try:
            row = self.db.execute("SELECT blob FROM metadata WHERE id='check'").fetchone()
            if row:
                if cipher.decrypt(row[0], 'sfera:v1:check') != 'sfera-vault-v1':
                    raise IntegrityError('Invalid vault header.')
            else:
                if self.db.execute('SELECT COUNT(*) FROM records').fetchone()[0]:
                    raise IntegrityError('Vault header missing. Data was not reset.')
                with self.db:
                    self.db.execute("INSERT INTO metadata VALUES ('check',?)",
                                    (cipher.encrypt('sfera-vault-v1', 'sfera:v1:check'),))
        except Exception:
            self.db.close()
            raise

    def get(self, identifier):
        row = self.db.execute('SELECT blob FROM records WHERE id=?', (identifier,)).fetchone()
        if not row:
            raise KeyError(identifier)
        try:
            data = json.loads(self.cipher.decrypt(row[0], 'sfera:v1:record:' + identifier))
            if data['id'] != identifier or data['status'] not in ('draft', 'ready', 'sent'):
                raise ValueError('Invalid record')
            return data
        except Exception as exc:
            raise IntegrityError('Record authentication failed; the record was not accepted.') from exc

    def all(self):
        return sorted([self.get(row[0]) for row in self.db.execute('SELECT id FROM records')],
                      key=lambda item: item['updated'], reverse=True)

    def save_draft(self, record):
        existing = self.db.execute('SELECT id FROM records WHERE id=?', (record['id'],)).fetchone()
        if existing and self.get(record['id'])['status'] != 'draft':
            raise ValueError('Completed responses cannot be edited.')
        if record['status'] != 'draft':
            raise ValueError('Use finish() to complete a response.')
        record['updated'] = now()
        self._write(record)

    def _write(self, record):
        blob = self.cipher.encrypt(canonical(record), 'sfera:v1:record:' + record['id'])
        with self.db:
            self.db.execute('INSERT OR REPLACE INTO records VALUES (?,?)', (record['id'], blob))

    def finish(self, identifier):
        record = self.get(identifier)
        if record['status'] != 'draft':
            raise ValueError('This response has already been completed.')
        validate_complete(record)
        record.update(status='ready', completed=now(), updated=now())
        self._write(record)
        return record

    def mark_sent(self, identifier):
        record = self.get(identifier)
        if record['status'] == 'ready':
            record.update(status='sent', synced=now(), updated=now())
            self._write(record)

    def settings(self):
        row = self.db.execute("SELECT blob FROM metadata WHERE id='settings'").fetchone()
        return json.loads(self.cipher.decrypt(row[0], 'sfera:v1:settings')) if row else {}

    def save_settings(self, settings):
        blob = self.cipher.encrypt(canonical(settings), 'sfera:v1:settings')
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO metadata VALUES ('settings',?)", (blob,))

    def close(self):
        self.db.close()
        if self.cipher is not None and hasattr(self.cipher, 'close'):
            self.cipher.close()
        self.cipher = None
