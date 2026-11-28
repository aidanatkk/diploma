import Foundation
import Security
import LocalAuthentication
import CryptoKit

// The AES key is a protected Keychain item, NOT a Secure Enclave AES key.
// Swift retains it only for the unlocked session; it is never returned to Python.
@objc(SferaVault)
final class SferaVault: NSObject {
    private var sessionKey: SymmetricKey?
    private let mutex = NSLock()
    private let service = "org.sfera.vault.v1"
    private let account = "aes256"

    private func query() -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account,
         kSecAttrSynchronizable as String: false]
    }

    @objc(unlock:)
    func unlock(_ allowCreate: Bool) -> Bool {
        mutex.lock()
        defer { mutex.unlock() }
        sessionKey = nil
        let context = LAContext()
        defer { context.invalidate() }
        context.localizedReason = "Unlock your Sfera research vault"
        var authError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError) else {
            return false
        }
        var request = query()
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        request[kSecUseAuthenticationContext as String] = context
        var result: CFTypeRef?
        var status = SecItemCopyMatching(request as CFDictionary, &result)
        // Missing key is distinct from denied access, cancellation or corruption.
        if status == errSecItemNotFound && allowCreate {
            var error: Unmanaged<CFError>?
            guard let access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                .userPresence, &error) else { return false }
            var bytes = Data(count: 32)
            let randomStatus = bytes.withUnsafeMutableBytes { buffer in
                SecRandomCopyBytes(kSecRandomDefault, buffer.count, buffer.baseAddress!)
            }
            guard randomStatus == errSecSuccess else { return false }
            var item = query()
            item[kSecAttrAccessControl as String] = access
            item[kSecValueData as String] = bytes
            let added = SecItemAdd(item as CFDictionary, nil)
            bytes.resetBytes(in: 0..<bytes.count)
            guard added == errSecSuccess || added == errSecDuplicateItem else { return false }
            // Read even a newly created key through the authenticated Keychain path.
            status = SecItemCopyMatching(request as CFDictionary, &result)
        }
        guard status == errSecSuccess, let bytes = result as? Data, bytes.count == 32 else {
            return false
        }
        sessionKey = SymmetricKey(data: bytes)
        return true
    }

    @objc(lock)
    func lock() {
        mutex.lock()
        defer { mutex.unlock() }
        sessionKey = nil
    }

    @objc(encrypt:aad:)
    func encrypt(_ plain: NSString, aad: NSString) -> NSString? {
        mutex.lock()
        defer { mutex.unlock() }
        guard let key = sessionKey else { return nil }
        do {
            // CryptoKit generates a fresh 96-bit nonce; combined = nonce+ciphertext+tag.
            let box = try AES.GCM.seal(Data((plain as String).utf8), using: key,
                                       authenticating: Data((aad as String).utf8))
            guard let combined = box.combined else { return nil }
            return combined.base64EncodedString() as NSString
        } catch { return nil }
    }

    @objc(decrypt:aad:)
    func decrypt(_ envelope: NSString, aad: NSString) -> NSString? {
        mutex.lock()
        defer { mutex.unlock() }
        guard let key = sessionKey,
              let data = Data(base64Encoded: envelope as String) else { return nil }
        do {
            let box = try AES.GCM.SealedBox(combined: data)
            let plain = try AES.GCM.open(box, using: key,
                                         authenticating: Data((aad as String).utf8))
            guard let string = String(data: plain, encoding: .utf8) else { return nil }
            return string as NSString
        } catch { return nil }
    }
}
