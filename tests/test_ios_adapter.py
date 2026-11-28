"""Contract tests using a fake native bridge; NOT tests of Apple security APIs."""
import sys
from types import SimpleNamespace
import pytest
from sfera.crypto import IntegrityError
from sfera.ios_crypto import IOSCipher
from scripts.prepare_ios import stage


class Native:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.closed = False
        self.create_requested = None

    def alloc(self): return self
    def init(self): return self
    def unlock_(self, create):
        self.create_requested = create
        return self.allowed
    def lock(self): self.closed = True
    def encrypt_aad_(self, plain, aad): return SimpleNamespace(UTF8String=lambda: b'encoded')
    def decrypt_aad_(self, blob, aad): return None


def bridge(monkeypatch, native):
    monkeypatch.setitem(sys.modules, 'pyobjus', SimpleNamespace(
        autoclass=lambda name: native, objc_str=lambda value: value))


def test_existing_ios_vault_never_requests_replacement_key(monkeypatch):
    native = Native()
    bridge(monkeypatch, native)
    cipher = IOSCipher(existing_vault=True)
    assert native.create_requested is False
    assert cipher.encrypt('answer', 'id') == 'encoded'
    with pytest.raises(IntegrityError):
        cipher.decrypt('modified', 'id')
    cipher.close()
    assert native.closed


def test_cancelled_authentication_does_not_open_vault(monkeypatch):
    native = Native(allowed=False)
    bridge(monkeypatch, native)
    with pytest.raises(IntegrityError):
        IOSCipher(existing_vault=False)
    assert native.closed


def test_staging_does_not_package_server_or_private_files(tmp_path):
    (tmp_path / 'sfera').mkdir()
    (tmp_path / 'appdata').mkdir()
    for path in ['main.py', 'sfera/ui.py', 'sfera/server.py', 'appdata/studies.json',
                 'appdata/vault.sqlite3', '.env']:
        (tmp_path / path).write_text('test')
    result = stage(tmp_path)
    assert (result / 'sfera/ui.py').exists()
    assert not (result / 'sfera/server.py').exists()
    assert not (result / 'appdata/vault.sqlite3').exists()
    assert not (result / '.env').exists()
