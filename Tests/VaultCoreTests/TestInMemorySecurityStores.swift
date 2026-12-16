import CryptoKit
import Foundation
import VaultPrimitives
@testable import VaultAutoFillEngine

final class InMemoryKeychainItemStore: KeychainItemStore, @unchecked Sendable {
    private struct Key: Hashable {
        let accessGroup: String
        let account: String
    }

    private let lock = NSLock()
    private var storage: [Key: Data] = [:]

    func set(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        lock.withLock { storage[Key(accessGroup: accessGroup, account: account)] = data }
    }

    func add(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        try lock.withLock {
            let key = Key(accessGroup: accessGroup, account: account)
            if storage[key] != nil { throw SecurityBridgeError.duplicate }
            storage[key] = data
        }
    }

    func get(account: String, accessGroup: String) async throws -> Data? {
        lock.withLock { storage[Key(accessGroup: accessGroup, account: account)] }
    }

    func remove(account: String, accessGroup: String) throws {
        lock.withLock { _ = storage.removeValue(forKey: Key(accessGroup: accessGroup, account: account)) }
    }

    func listAccounts(prefix: String, accessGroup: String) throws -> [String] {
        lock.withLock {
            storage.keys
                .filter { $0.accessGroup == accessGroup && $0.account.hasPrefix(prefix) }
                .map(\.account)
                .sorted()
        }
    }

    func rawValue(account: String, accessGroup: String) -> Data? {
        lock.withLock { storage[Key(accessGroup: accessGroup, account: account)] }
    }
}

final class InMemorySecureEnclaveKeyStore: SecureEnclaveKeyStore, @unchecked Sendable {
    private struct KeyID: Hashable {
        let accessGroup: String
        let tag: String
    }

    private let lock = NSLock()
    private var keys: [KeyID: SymmetricKey] = [:]

    func createBiometricKey(tag: String, accessGroup: String) throws {
        lock.withLock {
            let id = KeyID(accessGroup: accessGroup, tag: tag)
            if keys[id] == nil { keys[id] = SymmetricKey(size: .bits256) }
        }
    }

    func hasKey(tag: String, accessGroup: String) -> Bool {
        lock.withLock { keys[KeyID(accessGroup: accessGroup, tag: tag)] != nil }
    }

    func deleteKey(tag: String, accessGroup: String) {
        lock.withLock { _ = keys.removeValue(forKey: KeyID(accessGroup: accessGroup, tag: tag)) }
    }

    func wrap(_ plaintext: Data, tag: String, accessGroup: String) throws -> Data {
        let key: SymmetricKey = try lock.withLock {
            guard let existing = keys[KeyID(accessGroup: accessGroup, tag: tag)] else {
                throw SecurityBridgeError.notFound
            }
            return existing
        }
        guard let combined = try AES.GCM.seal(plaintext, using: key).combined else {
            throw SecurityBridgeError.unavailable
        }
        return combined
    }

    func unwrap(_ ciphertext: Data, tag: String, accessGroup: String, reason: String) async throws -> Data {
        let key: SymmetricKey? = lock.withLock { keys[KeyID(accessGroup: accessGroup, tag: tag)] }
        guard let key else { throw SecurityBridgeError.notFound }
        let box = try AES.GCM.SealedBox(combined: ciphertext)
        return try AES.GCM.open(box, using: key)
    }
}
