"""SQLite stores authenticated ciphertext, never raw answers or API tokens.

Completed responses are linked into a per-device hash chain (sfera/chain.py).
Drafts stay outside the chain and keep the v1 record AAD.
"""
import json
import os
import hashlib
import hmac
import re
import sqlite3
import uuid
from . import chain
from .crypto import IntegrityError
from .model import canonical, now, validate_complete

DRAFT_AAD = 'sfera:v1:record:'
DEVICE_AAD = 'sfera:v2:device'


class Vault:
    def __init__(self, path, cipher):
        self.cipher = cipher
        self.db = sqlite3.connect(str(path))
        self.db.execute('PRAGMA journal_mode=DELETE')
        self.db.execute('PRAGMA secure_delete=ON')
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, blob TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS metadata (id TEXT PRIMARY KEY, blob TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS chain (seq INTEGER PRIMARY KEY, record TEXT UNIQUE NOT NULL,
                                          hash TEXT NOT NULL, header TEXT NOT NULL);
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
            self.device = self._device_id()
            self._migrate_v1()
        except Exception:
            self.db.close()
            raise

    # --- device identity -------------------------------------------------
    def _device_id(self):
        row = self.db.execute("SELECT blob FROM metadata WHERE id='device'").fetchone()
        if row:
            device = self.cipher.decrypt(row[0], DEVICE_AAD)
            if str(uuid.UUID(device)) != device:
                raise IntegrityError('Invalid device identifier.')
            return device
        if self.db.execute('SELECT COUNT(*) FROM chain').fetchone()[0]:
            raise IntegrityError('Device identifier missing. Data was not reset.')
        device = str(uuid.uuid4())
        with self.db:
            self.db.execute("INSERT INTO metadata VALUES ('device',?)",
                            (self.cipher.encrypt(device, DEVICE_AAD),))
        return device

    def _migrate_v1(self):
        """Link completed-but-unsent responses from vault v1 into the chain once.

        Responses already sent by v1 stay outside the chain: the server stored
        them without a chain header, and resending would change their content.
        """
        chained = {row[0] for row in self.db.execute('SELECT record FROM chain')}
        legacy = []
        for (identifier,) in self.db.execute('SELECT id FROM records').fetchall():
            if identifier in chained:
                continue
            data = self._decrypt_unchained(identifier)
            if data['status'] == 'ready':
                legacy.append(data)
        legacy.sort(key=lambda item: (item['completed'], item['id']))
        with self.db:
            for record in legacy:
                self._append(record)

    # --- reading ---------------------------------------------------------
    def _blob(self, identifier):
        row = self.db.execute('SELECT blob FROM records WHERE id=?', (identifier,)).fetchone()
        if not row:
            raise KeyError(identifier)
        return row[0]

    def _decrypt_unchained(self, identifier):
        try:
            data = json.loads(self.cipher.decrypt(self._blob(identifier), DRAFT_AAD + identifier))
            if data['id'] != identifier or data['status'] not in ('draft', 'ready', 'sent'):
                raise ValueError('Invalid record')
            return data
        except KeyError:
            raise
        except Exception as exc:
            raise IntegrityError('Record authentication failed; the record was not accepted.') from exc

    def get(self, identifier):
        entry = self.db.execute('SELECT hash, header FROM chain WHERE record=?', (identifier,)).fetchone()
        if not entry:
            data = self._decrypt_unchained(identifier)
            # A completed response outside the chain is accepted only as a v1
            # response that was already sent before chaining existed.
            if data['status'] == 'ready' or 'chain' in data:
                raise IntegrityError('Completed response is missing from the chain.')
            return data
        blob = self._blob(identifier)
        try:
            header = json.loads(entry[1])
            digest = chain.entry_hash(header)
            if digest != entry[0]:
                raise chain.ChainError('Chain entry hash mismatch.')
            data = json.loads(self.cipher.decrypt(blob, chain.final_aad(digest)))
            if data['id'] != identifier or data['status'] not in ('ready', 'sent') or data.get('chain') != header:
                raise ValueError('Invalid record')
            chain.check_record_matches(header, data, data['salt'])
            return data
        except Exception as exc:
            raise IntegrityError('Record authentication failed; the record was not accepted.') from exc

    def all(self):
        return sorted([self.get(row[0]) for row in self.db.execute('SELECT id FROM records')],
                      key=lambda item: item['updated'], reverse=True)

    def queue(self):
        """Completed, unsent responses in chain order (the order the server expects)."""
        rows = self.db.execute('SELECT record FROM chain ORDER BY seq').fetchall()
        return [record for record in (self.get(row[0]) for row in rows) if record['status'] == 'ready']

    def verify_chain(self):
        """Check the whole local chain. Raises IntegrityError on any break.

        Detects a removed, reordered, replaced or re-linked entry anywhere
        except at the very end: removing the newest entries leaves a shorter
        chain that is still consistent. Only the server can notice that.
        """
        prev, seq = chain.genesis(self.device), 0
        for seq_value, record, stored, header_text in self.db.execute(
                'SELECT seq, record, hash, header FROM chain ORDER BY seq').fetchall():
            seq += 1
            try:
                header = json.loads(header_text)
                if seq_value != seq or header['seq'] != seq:
                    raise chain.ChainError(f'Sequence gap before entry {seq_value}.')
                if header['device'] != self.device or header['record'] != record:
                    raise chain.ChainError(f'Entry {seq} belongs to another device or response.')
                if header['prev'] != prev:
                    raise chain.ChainError(f'Entry {seq} does not link to entry {seq - 1}.')
                if chain.entry_hash(header) != stored:
                    raise chain.ChainError(f'Entry {seq} was modified.')
                self.get(record)
            except IntegrityError:
                raise
            except (KeyError, ValueError, chain.ChainError) as exc:
                raise IntegrityError(f'Response chain is broken at entry {seq}: {exc}') from exc
            prev = stored
        for (identifier,) in self.db.execute('SELECT id FROM records').fetchall():
            self.get(identifier)  # completed responses outside the chain fail here
        return {'device': self.device, 'head_seq': seq, 'head_hash': prev}

    # --- writing ---------------------------------------------------------
    def save_draft(self, record):
        existing = self.db.execute('SELECT id FROM records WHERE id=?', (record['id'],)).fetchone()
        if existing and self.get(record['id'])['status'] != 'draft':
            raise ValueError('Completed responses cannot be edited.')
        if record['status'] != 'draft' or 'chain' in record:
            raise ValueError('Use finish() to complete a response.')
        record['updated'] = now()
        self._write(record)

    def _write(self, record):
        if record['status'] == 'draft':
            aad = DRAFT_AAD + record['id']
        else:
            aad = chain.final_aad(chain.entry_hash(record['chain']))
        blob = self.cipher.encrypt(canonical(record), aad)
        with self.db:
            self.db.execute('INSERT OR REPLACE INTO records VALUES (?,?)', (record['id'], blob))

    def _append(self, record):
        """Give a completed record the next chain entry. Caller holds the transaction."""
        last = self.db.execute('SELECT seq, hash FROM chain ORDER BY seq DESC LIMIT 1').fetchone()
        seq, prev = (last[0] + 1, last[1]) if last else (1, chain.genesis(self.device))
        record['salt'] = os.urandom(32).hex()
        header = chain.make_header(self.device, seq, record, record['salt'], prev)
        digest = chain.entry_hash(header)
        record['chain'] = header
        blob = self.cipher.encrypt(canonical(record), chain.final_aad(digest))
        self.db.execute('INSERT OR REPLACE INTO records VALUES (?,?)', (record['id'], blob))
        self.db.execute('INSERT INTO chain VALUES (?,?,?,?)', (seq, record['id'], digest, canonical(header)))

    def finish(self, identifier):
        record = self.get(identifier)
        if record['status'] != 'draft':
            raise ValueError('This response has already been completed.')
        validate_complete(record)
        record.update(status='ready', completed=now(), updated=now())
        with self.db:  # sequence number and ciphertext are committed together
            self._append(record)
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
            previous.verify_chain()
            entries = previous.db.execute('SELECT seq, record, hash, header FROM chain').fetchall()
            hashes = {record: digest for _, record, digest, _ in entries}
            with target.db:
                # Keep the device identity and the chain: the server already
                # knows this device's entries, so they must not be renumbered.
                target.db.execute("UPDATE metadata SET blob=? WHERE id='device'",
                                  (cipher.encrypt(previous.device, DEVICE_AAD),))
                target.db.executemany('INSERT INTO chain VALUES (?,?,?,?)', entries)
                for identifier, in previous.db.execute('SELECT id FROM records'):
                    aad = chain.final_aad(hashes[identifier]) if identifier in hashes else DRAFT_AAD + identifier
                    blob = cipher.encrypt(canonical(previous.get(identifier)), aad)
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
