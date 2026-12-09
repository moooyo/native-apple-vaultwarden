import Darwin
import Foundation
import Security
import VaultCoreAPI
import VaultProtocol

/// Foreground macOS Login Keychain loader for the unsigned `local` profile.
///
/// Sandboxed background XPC services (`OpenVaultCore.xpc`) cannot present legacy macOS
/// Login Keychain authorization dialogs (`errSecInteractionNotAllowed / -25308`). The
/// foreground `OpenVault.app` process therefore loads or creates the single 32-byte
/// SQLCipher database key here, passes it once over the private same-UID XPC channel,
/// and immediately scrubs its local copy via `memset_s`.
enum LocalDatabaseKeyLoader {
    private static let keyLength = 32
    private static let service = "dev.moooyo.openvault.local"
    private static let account = OpenVaultConstants.KeychainAccount.databasePassphrase

    static func loadOrCreate(databaseAlreadyExists: Bool) throws -> Data {
        if let existing = try readKey() {
            return existing
        }

        if databaseAlreadyExists {
            if let existing = try readKey() {
                return existing
            }
            throw VaultCoreError.storage(
                "The existing vault's database key was not found in the login Keychain. No data was changed."
            )
        }

        var generated = Data(count: keyLength)
        let randomStatus = generated.withUnsafeMutableBytes { raw -> OSStatus in
            guard let base = raw.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, raw.count, base)
        }
        guard randomStatus == errSecSuccess else {
            erase(&generated)
            throw VaultCoreError.crypto("Unable to generate random database key.")
        }

        var attributes = baseQuery()
        attributes[kSecValueData as String] = generated
        let addStatus = SecItemAdd(attributes as CFDictionary, nil)
        switch addStatus {
        case errSecSuccess:
            return generated
        case errSecDuplicateItem:
            erase(&generated)
            if let existing = try readKey() {
                return existing
            }
            throw VaultCoreError.storage("Unable to read existing database key from login Keychain.")
        default:
            erase(&generated)
            throw VaultCoreError.storage("Unable to store database key in login Keychain (OSStatus \(addStatus)).")
        }
    }

    static func erase(_ data: inout Data) {
        data.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress, !raw.isEmpty else { return }
            _ = memset_s(base, raw.count, 0, raw.count)
        }
    }

    private static func baseQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }

    private static func readKey() throws -> Data? {
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let data = item as? Data,
                  data.count == keyLength,
                  !data.allSatisfy({ $0 == 0 }) else {
                throw VaultCoreError.crypto("Stored database key in login Keychain is invalid.")
            }
            return data
        case errSecItemNotFound:
            return nil
        default:
            throw VaultCoreError.storage("Unable to read database key from login Keychain (OSStatus \(status)).")
        }
    }
}
