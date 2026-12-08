import Foundation
import VaultCrypto
import VaultProtocol

#if canImport(Security)
import Security
#endif

/// Unified, crash-safe SQLCipher database passphrase loader for both Data Protection Keychain
/// (iOS and signed macOS) and legacy Login Keychain (unsigned/local macOS).
///
/// **Uniform existing-database guard across all platforms**: if the database file already exists
/// on disk and its passphrase is absent from the Keychain, `loadOrCreate(account:for:)` throws
/// `SecurityBridgeError.existingDatabaseKeyMissing` instead of silently generating a mismatched
/// key that would make the existing database unreadable.
public struct DatabaseKeyProvider: Sendable {
    public enum Storage: Sendable, Equatable {
        case shared(accessGroup: String, service: String? = nil)
        #if os(macOS)
        case macLogin(service: String)
        #endif
    }

    public static let keyLength = 32

    public let storage: Storage
    private let itemStore: any KeychainItemStore
    private let fileExists: @Sendable (URL) -> Bool

    public init(storage: Storage) {
        self.storage = storage
        switch storage {
        case .shared(_, let service):
            self.itemStore = DataProtectionKeychainItemStore(service: service)
        #if os(macOS)
        case .macLogin:
            self.itemStore = LocalMacLoginKeychainStore()
        #endif
        }
        self.fileExists = { FileManager.default.fileExists(atPath: $0.path) }
    }

    /// Dependency-injected initializer for unit testing both `.shared` and `.macLogin` profiles
    /// without touching the live system Keychain.
    public init(
        storage: Storage,
        itemStore: any KeychainItemStore,
        fileExists: @escaping @Sendable (URL) -> Bool = { FileManager.default.fileExists(atPath: $0.path) }
    ) {
        self.storage = storage
        self.itemStore = itemStore
        self.fileExists = fileExists
    }

    /// Loads the 32-byte database key for `account`, or creates and persists a new key when
    /// no database file exists yet at `databaseURL`.
    ///
    /// Throws `SecurityBridgeError.existingDatabaseKeyMissing` on **all platforms and storage
    /// profiles** if `databaseURL` already exists on disk while the Keychain item is missing.
    public func loadOrCreate(
        account: String = OpenVaultConstants.KeychainAccount.databasePassphrase,
        for databaseURL: URL
    ) async throws -> Data {
        if let existing = try await readValidatedKey(account: account) {
            return existing
        }

        // Guard existing database files uniformly on every platform before generating a new key.
        if fileExists(databaseURL) {
            // Re-read once in case another process finished inserting the key concurrently.
            if let existing = try await readValidatedKey(account: account) {
                return existing
            }
            throw SecurityBridgeError.existingDatabaseKeyMissing
        }

        var generated: Data
        do {
            generated = try SecureRandom.bytes(Self.keyLength)
        } catch {
            throw SecurityBridgeError.unavailable
        }

        do {
            try itemStore.add(
                generated,
                account: account,
                accessGroup: scope,
                biometryGated: false
            )
            return generated
        } catch SecurityBridgeError.duplicate {
            // Another process won the creation race; erase our unused key and read theirs.
            generated.withUnsafeMutableBytes(SecureBytes.erase)
            if let existing = try await readValidatedKey(account: account) {
                return existing
            }
            throw SecurityBridgeError.notFound
        } catch {
            generated.withUnsafeMutableBytes(SecureBytes.erase)
            throw error
        }
    }

    /// Loads an already-provisioned 32-byte database key without ever creating one.
    /// Intended for read-only consumers such as the AutoFill extension.
    public func loadExisting(
        account: String = OpenVaultConstants.KeychainAccount.databasePassphrase
    ) async throws -> Data {
        guard let existing = try await readValidatedKey(account: account) else {
            throw SecurityBridgeError.notFound
        }
        return existing
    }

    /// Deletes the database passphrase from Keychain (for explicit vault reset / wipe).
    public func remove(
        account: String = OpenVaultConstants.KeychainAccount.databasePassphrase
    ) throws {
        try itemStore.remove(account: account, accessGroup: scope)
    }

    // MARK: - Private Helpers

    private var scope: String {
        switch storage {
        case .shared(let accessGroup, _):
            return accessGroup
        #if os(macOS)
        case .macLogin(let service):
            return service
        #endif
        }
    }

    private func readValidatedKey(account: String) async throws -> Data? {
        guard let data = try await itemStore.get(account: account, accessGroup: scope) else {
            return nil
        }
        guard data.count == Self.keyLength, !data.allSatisfy({ $0 == 0 }) else {
            throw SecurityBridgeError.unexpected(errSecDecode)
        }
        return data
    }
}
