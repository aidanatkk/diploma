"""iOS bridge. SferaVault.swift must be compiled into the Xcode application."""
from .crypto import IntegrityError


class IOSCipher:
    def __init__(self, existing_vault, local=False):
        from pyobjus import autoclass, objc_str
        self._string = objc_str
        self.bridge = autoclass('SferaVault').alloc().init()
        # Called by the UI on a worker: Keychain may display system authentication.
        opener = self.bridge.openLocal_ if local else self.bridge.unlock_
        if not opener(not existing_vault):
            self.close()
            raise IntegrityError('Unlock cancelled or iOS key unavailable. Data was not reset.')

    def _result(self, value):
        if value is None:
            raise IntegrityError('iOS vault operation failed. Unlock again.')
        raw = value.UTF8String()
        return raw.decode('utf-8') if isinstance(raw, bytes) else str(raw)

    def encrypt(self, text, aad):
        return self._result(self.bridge.encrypt_aad_(self._string(text), self._string(aad)))

    def decrypt(self, text, aad):
        try:
            return self._result(self.bridge.decrypt_aad_(self._string(text), self._string(aad)))
        except Exception as exc:
            raise IntegrityError('Record authentication failed.') from exc

    def close(self):
        self.bridge.lock()
