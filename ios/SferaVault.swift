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
        print("[SferaAuth] Unlock started")

        guard !Thread.isMainThread else {
            print("[SferaAuth] Refused: called on main thread")
            return false
        }

        mutex.lock()
        defer { mutex.unlock() }
        sessionKey = nil

        let context = LAContext()
        defer { context.invalidate() }
        context.localizedReason = "Unlock your Sfera research vault"

        var authError: NSError?
        guard context.canEvaluatePolicy(
            .deviceOwnerAuthentication,
            error: &authError
        ) else {
            print("[SferaAuth] Authentication unavailable:",
                  authError?.code ?? 0)
            return false
        }

        let finished = DispatchSemaphore(value: 0)
        let resultLock = NSLock()
        var authenticated = false

        print("[SferaAuth] Requesting authentication")

        context.evaluatePolicy(
            .deviceOwnerAuthentication,
            localizedReason: "Unlock your encrypted research vault"
        ) { success, error in
            print("[SferaAuth] Authentication result:", success)
            if let error = error {
                print("[SferaAuth] Authentication error:",
                      (error as NSError).code)
            }

            resultLock.lock()
            authenticated = success
            resultLock.unlock()
            finished.signal()
        }

        guard finished.wait(timeout: .now() + 60) == .success else {
            print("[SferaAuth] Authentication timed out")
            return false
        }

        resultLock.lock()
        let allowed = authenticated
        resultLock.unlock()

        guard allowed else {
            print("[SferaAuth] Authentication denied")
            return false
        }

        print("[SferaAuth] Authentication accepted")

        var request = query()
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        request[kSecUseAuthenticationContext as String] = context

        var result: CFTypeRef?

        print("[SferaAuth] Reading Keychain")
        var status = SecItemCopyMatching(request as CFDictionary, &result)
        print("[SferaAuth] Keychain status:", status)

        if status == errSecItemNotFound && allowCreate {
            print("[SferaAuth] Creating new key")

            var error: Unmanaged<CFError>?
            guard let access = SecAccessControlCreateWithFlags(
                nil,
                kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                .userPresence,
                &error
            ) else {
                print("[SferaAuth] Access control creation failed")
                return false
            }

            var bytes = Data(count: 32)
            let randomStatus = bytes.withUnsafeMutableBytes { buffer in
                SecRandomCopyBytes(
                    kSecRandomDefault,
                    buffer.count,
                    buffer.baseAddress!
                )
            }

            guard randomStatus == errSecSuccess else {
                print("[SferaAuth] Key generation failed:", randomStatus)
                return false
            }

            var item = query()
            item[kSecAttrAccessControl as String] = access
            item[kSecValueData as String] = bytes

            let added = SecItemAdd(item as CFDictionary, nil)
            bytes.resetBytes(in: 0..<bytes.count)
            print("[SferaAuth] Key creation status:", added)

            guard added == errSecSuccess || added == errSecDuplicateItem else {
                return false
            }

            print("[SferaAuth] Reading newly created key")
            status = SecItemCopyMatching(request as CFDictionary, &result)
            print("[SferaAuth] Second Keychain status:", status)
        }

        guard status == errSecSuccess,
              let bytes = result as? Data,
              bytes.count == 32 else {
            print("[SferaAuth] Key unavailable or invalid")
            return false
        }

        sessionKey = SymmetricKey(data: bytes)
        print("[SferaAuth] Unlock completed")
        return true
    }

    @objc(openLocal:)
    func openLocal(_ create: Bool) -> Bool {
        mutex.lock()
        defer { mutex.unlock() }
        sessionKey = nil
        var item = query()
        item[kSecAttrService as String] = "org.sfera.local.v2"
        var read = item
        read[kSecReturnData as String] = true
        var result: CFTypeRef?
        var status = SecItemCopyMatching(read as CFDictionary, &result)
        if status == errSecItemNotFound && create {
            let key = SymmetricKey(size: .bits256)
            item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
            item[kSecValueData as String] = key.withUnsafeBytes { Data($0) }
            let added = SecItemAdd(item as CFDictionary, nil)
            guard added == errSecSuccess || added == errSecDuplicateItem else { return false }
            status = SecItemCopyMatching(read as CFDictionary, &result)
        }
        guard status == errSecSuccess, let bytes = result as? Data, bytes.count == 32 else { return false }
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
