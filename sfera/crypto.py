"""AES-GCM implementations. Never silently fall back on Android."""
import base64
import os
from pathlib import Path


class IntegrityError(Exception):
    pass


class DesktopCipher:
    """Desktop development vault; key derived from user passphrase, not saved."""
    def __init__(self, password, salt):
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        derived = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode('utf-8'))
        self.aes = AESGCM(derived)

    def encrypt(self, text, aad):
        iv = os.urandom(12)
        return base64.b64encode(iv + self.aes.encrypt(iv, text.encode(), aad.encode())).decode()

    def decrypt(self, text, aad):
        try:
            raw = base64.b64decode(text, validate=True)
            return self.aes.decrypt(raw[:12], raw[12:], aad.encode()).decode()
        except Exception as exc:
            raise IntegrityError('Wrong passphrase or modified vault data.') from exc


def desktop_cipher(directory, password):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    salt_path = directory / 'vault.salt'
    if not salt_path.exists():
        if (directory / 'vault.sqlite3').exists():
            raise IntegrityError('The vault salt is missing. Data was not reset.')
        if len(password) < 10:
            raise ValueError('Choose a passphrase with at least 10 characters.')
        with open(salt_path, 'xb') as stream:
            stream.write(os.urandom(16))
        os.chmod(salt_path, 0o600)
    salt = salt_path.read_bytes()
    if len(salt) != 16:
        raise IntegrityError('Invalid vault salt.')
    return DesktopCipher(password, salt)


class AndroidCipher:
    def __init__(self, existing_vault):
        from jnius import autoclass
        self.bridge = autoclass('org.sfera.mobile.VaultCrypto')
        self.bridge.ensureKey(not existing_vault)

    def encrypt(self, text, aad):
        return str(self.bridge.encrypt(text, aad))

    def decrypt(self, text, aad):
        try:
            return str(self.bridge.decrypt(text, aad))
        except Exception as exc:
            raise IntegrityError('Cannot open this record. Unlock again; if it persists, stop and investigate.') from exc


def device_cipher(platform, directory, create):
    """Use a separate OS-protected key for the app-PIN flow."""
    if platform == 'android':
        from jnius import autoclass
        bridge = autoclass('org.sfera.mobile.VaultCrypto')
        bridge.ensureLocalKey(create)
        class LocalCipher:
            def encrypt(self, text, aad):
                return str(bridge.encryptLocal(text, aad))

            def decrypt(self, blob, aad):
                return str(bridge.decryptLocal(blob, aad))
        return LocalCipher()
    if platform == 'ios':
        from .ios_crypto import IOSCipher
        return IOSCipher(not create, local=True)
    import hashlib
    import secrets
    if platform == 'macosx':
        from keyring.backends.macOS import Keyring
    elif platform == 'linux':
        from keyring.backends.SecretService import Keyring
    else:
        from keyring.backends.Windows import WinVaultKeyring as Keyring
    store = Keyring()
    slot = hashlib.sha256(str(directory.resolve()).encode()).hexdigest()
    secret = store.get_password('Sfera local vault', slot)
    if secret is None:
        if not create:
            raise IntegrityError('The OS vault key is missing.')
        secret = secrets.token_urlsafe(32)
        store.set_password('Sfera local vault', slot, secret)
    return DesktopCipher(secret, b'Sfera desktop vault v2')
