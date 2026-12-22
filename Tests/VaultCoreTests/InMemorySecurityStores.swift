import CryptoKit
import Foundation
import VaultBase
import VaultCore

public final class InMemoryKeychainItemStore: KeychainItemStore, @unchecked Sendable {
    private struct Key: Hashable {
        let accessGroup: String
        let account: String
    }

    private let lock = NSLock()
    private var storage: [Key: Data] = [:]
    private var nextSetError: SecurityBridgeError?
    private var nextGetError: SecurityBridgeError?
    private var nextRemoveError: SecurityBridgeError?

    public init() {}

    public func set(_ data: Data, account: String, accessGroup: String) async throws {
        try lock.withLock {
            if let error = nextSetError { nextSetError = nil; throw error }
            storage[Key(accessGroup: accessGroup, account: account)] = data
        }
    }

    public func get(account: String, accessGroup: String) async throws -> Data? {
        try lock.withLock {
            if let error = nextGetError { nextGetError = nil; throw error }
            return storage[Key(accessGroup: accessGroup, account: account)]
        }
    }

    public func remove(account: String, accessGroup: String) async throws {
        try lock.withLock {
            if let error = nextRemoveError { nextRemoveError = nil; throw error }
            storage.removeValue(forKey: Key(accessGroup: accessGroup, account: account))
        }
    }

    public func rawValue(account: String, accessGroup: String) -> Data? {
        lock.withLock { storage[Key(accessGroup: accessGroup, account: account)] }
    }

    public func injectNextSetError(_ error: SecurityBridgeError?) { lock.withLock { nextSetError = error } }
    public func injectNextGetError(_ error: SecurityBridgeError?) { lock.withLock { nextGetError = error } }
    public func injectNextRemoveError(_ error: SecurityBridgeError?) { lock.withLock { nextRemoveError = error } }
}

public final class InMemorySecureEnclaveKeyStore: SecureEnclaveKeyStore, @unchecked Sendable {
    private struct KeyID: Hashable {
        let accessGroup: String
        let tag: String
    }

    private let lock = NSLock()
    private var keys: [KeyID: SymmetricKey] = [:]
    private var nextUnwrapError: SecurityBridgeError?
    private var nextCheckKeyPresenceError: (any Error)?
    private var unwrapHook: (@Sendable () async -> Void)?
    private var _unwrapCount = 0

    public init() {}

    public var unwrapCount: Int { lock.withLock { _unwrapCount } }
    public var keyCount: Int { lock.withLock { keys.count } }

    public func createBiometricKey(tag: String, accessGroup: String) async throws {
        lock.withLock {
            let id = KeyID(accessGroup: accessGroup, tag: tag)
            if keys[id] == nil { keys[id] = SymmetricKey(size: .bits256) }
        }
    }

    public func hasKey(tag: String, accessGroup: String) async -> Bool {
        lock.withLock { keys[KeyID(accessGroup: accessGroup, tag: tag)] != nil }
    }

    public func checkKeyPresence(tag: String, accessGroup: String) async throws -> Bool {
        try Task.checkCancellation()
        let injected = lock.withLock { () -> (any Error)? in
            let err = nextCheckKeyPresenceError
            nextCheckKeyPresenceError = nil
            return err
        }
        if let injected { throw injected }
        return lock.withLock { keys[KeyID(accessGroup: accessGroup, tag: tag)] != nil }
    }

    public func deleteKey(tag: String, accessGroup: String) async {
        _ = lock.withLock { keys.removeValue(forKey: KeyID(accessGroup: accessGroup, tag: tag)) }
    }

    public func wrap(_ plaintext: Data, tag: String, accessGroup: String) async throws -> Data {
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

    public func unwrap(
        _ ciphertext: Data,
        tag: String,
        accessGroup: String,
        reason: String,
        fallbackTitle: String? = nil
    ) async throws -> Data {
        let (key, injectedError, hook): (SymmetricKey?, SecurityBridgeError?, (@Sendable () async -> Void)?) = lock.withLock {
            _unwrapCount += 1
            let err = nextUnwrapError
            nextUnwrapError = nil
            let h = unwrapHook
            unwrapHook = nil
            return (keys[KeyID(accessGroup: accessGroup, tag: tag)], err, h)
        }
        if let hook { await hook() }
        if let injectedError { throw injectedError }
        guard let key else { throw SecurityBridgeError.notFound }
        do {
            return try AES.GCM.open(try AES.GCM.SealedBox(combined: ciphertext), using: key)
        } catch {
            throw SecurityBridgeError.unavailable
        }
    }

    public func injectNextUnwrapError(_ error: SecurityBridgeError?) {
        lock.withLock { nextUnwrapError = error }
    }

    public func injectNextCheckKeyPresenceError(_ error: (any Error)?) {
        lock.withLock { nextCheckKeyPresenceError = error }
    }

    public func setNextUnwrapHook(_ hook: (@Sendable () async -> Void)?) {
        lock.withLock { unwrapHook = hook }
    }
}

public enum TempTestDirectory {
    public static func make(prefix: String = "OpenVaultTests") throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    public static func remove(_ url: URL) {
        try? FileManager.default.removeItem(at: url)
    }
}
