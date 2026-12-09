"""SQLite stores authenticated ciphertext, never raw answers or API tokens."""
import json
import os
import hashlib
import hmac
import re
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
                header = cipher.decrypt(row[0], 'sfera:v1:check')
                if header != 'sfera-vault-v1' and json.loads(header).get('format') != 2:
                    raise IntegrityError('Invalid vault header.')
            else:
                if self.db.execute('SELECT EXISTS(SELECT 1 FROM records UNION ALL SELECT 1 FROM metadata)').fetchone()[0]:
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

    def account(self):
        row = self.db.execute("SELECT blob FROM metadata WHERE id='check'").fetchone()
        raw = self.cipher.decrypt(row[0], 'sfera:v1:check')
        return {} if raw == 'sfera-vault-v1' else json.loads(raw)

    def _save_account(self, account):
        blob = self.cipher.encrypt(canonical(account), 'sfera:v1:check')
        self.db.execute("UPDATE metadata SET blob=? WHERE id='check'", (blob,))

    def bind_account(self, profile, settings):
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            account = self.account()
            if account and account['profile']['id'] != profile['id']:
                raise ValueError('This vault belongs to another account.')
            if account and self.settings()['url'] != settings['url']:
                raise ValueError('This vault belongs to another server.')
            account.update(format=2, profile=profile)
            self._save_account(account)
            blob = self.cipher.encrypt(canonical(settings), 'sfera:v1:settings')
            self.db.execute("INSERT OR REPLACE INTO metadata VALUES ('settings',?)", (blob,))

    def set_pin(self, pin):
        if not re.fullmatch(r'[0-9]{6,12}', pin) or len(set(pin)) == 1 or pin in '01234567890123456789' or pin in '98765432109876543210':
            raise ValueError('Choose 6–12 digits without simple repetitions or sequences.')
        with self.db:
            account = self.account()
            if not account:
                raise ValueError('Connect an account first.')
            salt = os.urandom(16)
            account['pin'] = dict(salt=salt.hex(), verifier=hashlib.pbkdf2_hmac(
                'sha256', pin.encode(), salt, 600000).hex(), failures=0)
            self._save_account(account)

    def verify_pin(self, pin):
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            account = self.account()
            state = account['pin']
            if state['failures'] >= 10:
                return False
            candidate = hashlib.pbkdf2_hmac('sha256', pin.encode(), bytes.fromhex(state['salt']), 600000)
            ok = hmac.compare_digest(candidate.hex(), state['verifier'])
            state['failures'] = 0 if ok else state['failures'] + 1
            self._save_account(account)
            return ok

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


def enroll_vault(path, cipher, profile, settings, pin, previous=None):
    """Publish only a complete encrypted database. Keep the prior vault recoverable."""
    import tempfile
    from pathlib import Path
    if previous:
        owner = previous.account().get('profile')
        if owner and (owner['id'] != profile['id'] or previous.settings()['url'] != settings['url']):
            raise ValueError('Existing vault belongs to another account.')
    fd, name = tempfile.mkstemp(dir=path.parent)
    os.close(fd)
    temp = Path(name)
    target = None
    try:
        target = Vault(temp, cipher)
        target.bind_account(profile, settings)
        target.set_pin(pin)
        if previous:
            with target.db:
                for identifier, in previous.db.execute('SELECT id FROM records'):
                    blob = cipher.encrypt(canonical(previous.get(identifier)), 'sfera:v1:record:' + identifier)
                    target.db.execute('INSERT INTO records VALUES (?,?)', (identifier, blob))
        target.db.close()
        os.link(temp, path)
        return Vault(path, cipher)
    except Exception:
        if target:
            target.close()
        raise
    finally:
        temp.unlink(missing_ok=True)
