import CryptoKit
import Foundation
import VaultPrimitives
@testable import VaultAutoFillEngine

/// Thread-safe in-memory `KeychainItemStore` fake with fault injection for unit tests.
final class InMemoryKeychainItemStore: KeychainItemStore, @unchecked Sendable {
    private struct Key: Hashable {
        let accessGroup: String
        let account: String
    }

    private let lock = NSLock()
    private var storage: [Key: Data] = [:]
    private var setCalls = 0
    private var addCalls = 0
    private var removeCalls = 0

    private var nextAddError: SecurityBridgeError?
    private var nextSetError: SecurityBridgeError?
    private var nextGetError: SecurityBridgeError?
    private var nextRemoveError: SecurityBridgeError?
    private var nextListError: SecurityBridgeError?
    private var onDuplicateAddInsert: Data?

    func set(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        try lock.withLock {
            setCalls += 1
            if let error = nextSetError {
                nextSetError = nil
                throw error
            }
            storage[Key(accessGroup: accessGroup, account: account)] = data
        }
    }

    func add(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        try lock.withLock {
            addCalls += 1
            let key = Key(accessGroup: accessGroup, account: account)
            if let raceValue = onDuplicateAddInsert {
                onDuplicateAddInsert = nil
                storage[key] = raceValue
                throw SecurityBridgeError.duplicate
            }
            if let error = nextAddError {
                nextAddError = nil
                throw error
            }
            if storage[key] != nil {
                throw SecurityBridgeError.duplicate
            }
            storage[key] = data
        }
    }

    func get(account: String, accessGroup: String) async throws -> Data? {
        try lock.withLock {
            if let error = nextGetError {
                nextGetError = nil
                throw error
            }
            return storage[Key(accessGroup: accessGroup, account: account)]
        }
    }

    func remove(account: String, accessGroup: String) throws {
        try lock.withLock {
            removeCalls += 1
            if let error = nextRemoveError {
                nextRemoveError = nil
                throw error
            }
            storage.removeValue(forKey: Key(accessGroup: accessGroup, account: account))
        }
    }

    func listAccounts(prefix: String, accessGroup: String) throws -> [String] {
        try lock.withLock {
            if let error = nextListError {
                nextListError = nil
                throw error
            }
            return storage.keys
                .filter { $0.accessGroup == accessGroup && $0.account.hasPrefix(prefix) }
                .map(\.account)
                .sorted()
        }
    }

    // MARK: - Test Inspection & Fault Injection

    func rawValue(account: String, accessGroup: String) -> Data? {
        lock.withLock {
            storage[Key(accessGroup: accessGroup, account: account)]
        }
    }

    func itemCount() -> Int {
        lock.withLock { storage.count }
    }

    func allAccounts(prefix: String, accessGroup: String) -> [String] {
        lock.withLock {
            storage.keys
                .filter { $0.accessGroup == accessGroup && $0.account.hasPrefix(prefix) }
                .map(\.account)
                .sorted()
        }
    }

    func injectNextAddError(_ error: SecurityBridgeError?) {
        lock.withLock { nextAddError = error }
    }

    func injectNextSetError(_ error: SecurityBridgeError?) {
        lock.withLock { nextSetError = error }
    }

    func injectNextGetError(_ error: SecurityBridgeError?) {
        lock.withLock { nextGetError = error }
    }

    func injectNextRemoveError(_ error: SecurityBridgeError?) {
        lock.withLock { nextRemoveError = error }
    }

    func injectNextListError(_ error: SecurityBridgeError?) {
        lock.withLock { nextListError = error }
    }

    func simulateConcurrentInsertOnNextAdd(winnerValue: Data) {
        lock.withLock { onDuplicateAddInsert = winnerValue }
    }
}

/// Thread-safe in-memory `SecureEnclaveKeyStore` fake using AES-256-GCM to simulate
/// per-tag hardware keys, biometric errors, and corrupted unwrap payloads.
final class InMemorySecureEnclaveKeyStore: SecureEnclaveKeyStore, @unchecked Sendable {
    private struct KeyID: Hashable {
        let accessGroup: String
        let tag: String
    }

    private let lock = NSLock()
    private var keys: [KeyID: SymmetricKey] = [:]
    private var nextUnwrapError: SecurityBridgeError?
    private var overrideUnwrapPlaintext: Data?
    private var recordedReasons: [String] = []

    func createBiometricKey(tag: String, accessGroup: String) throws {
        lock.withLock {
            let id = KeyID(accessGroup: accessGroup, tag: tag)
            if keys[id] == nil {
                keys[id] = SymmetricKey(size: .bits256)
            }
        }
    }

    func hasKey(tag: String, accessGroup: String) -> Bool {
        lock.withLock {
            keys[KeyID(accessGroup: accessGroup, tag: tag)] != nil
        }
    }

    func deleteKey(tag: String, accessGroup: String) {
        _ = lock.withLock {
            keys.removeValue(forKey: KeyID(accessGroup: accessGroup, tag: tag))
        }
    }

    func wrap(_ plaintext: Data, tag: String, accessGroup: String) throws -> Data {
        let key: SymmetricKey = try lock.withLock {
            guard let existing = keys[KeyID(accessGroup: accessGroup, tag: tag)] else {
                throw SecurityBridgeError.notFound
            }
            return existing
        }
        let sealed = try AES.GCM.seal(plaintext, using: key)
        guard let combined = sealed.combined else {
            throw SecurityBridgeError.unavailable
        }
        return combined
    }

    func unwrap(_ ciphertext: Data, tag: String, accessGroup: String, reason: String) async throws -> Data {
        let (key, injectedError, overridePayload): (SymmetricKey?, SecurityBridgeError?, Data?) = lock.withLock {
            recordedReasons.append(reason)
            let err = nextUnwrapError
            nextUnwrapError = nil
            let payload = overrideUnwrapPlaintext
            overrideUnwrapPlaintext = nil
            return (keys[KeyID(accessGroup: accessGroup, tag: tag)], err, payload)
        }

        if let injectedError {
            throw injectedError
        }
        if let overridePayload {
            return overridePayload
        }
        guard let key else {
            throw SecurityBridgeError.notFound
        }
        do {
            let box = try AES.GCM.SealedBox(combined: ciphertext)
            return try AES.GCM.open(box, using: key)
        } catch {
            throw SecurityBridgeError.unavailable
        }
    }

    // MARK: - Test Controls

    func injectNextUnwrapError(_ error: SecurityBridgeError?) {
        lock.withLock { nextUnwrapError = error }
    }

    func injectNextUnwrapPlaintext(_ data: Data?) {
        lock.withLock { overrideUnwrapPlaintext = data }
    }

    func reasons() -> [String] {
        lock.withLock { recordedReasons }
    }
}

/// Thread-safe mutable monotonic clock and boot session controller for deterministic lease tests.
final class TestClockState: @unchecked Sendable {
    private let lock = NSLock()
    private var uptimeValue: TimeInterval
    private var bootIDValue: String
    private var dateValue: Date

    init(
        uptime: TimeInterval = 1_000,
        bootSessionID: String = "BOOT-SESSION-A",
        date: Date = Date(timeIntervalSince1970: 1_750_000_000)
    ) {
        self.uptimeValue = uptime
        self.bootIDValue = bootSessionID
        self.dateValue = date
    }

    var uptime: TimeInterval {
        get { lock.withLock { uptimeValue } }
        set { lock.withLock { uptimeValue = newValue } }
    }

    var bootSessionID: String {
        get { lock.withLock { bootIDValue } }
        set { lock.withLock { bootIDValue = newValue } }
    }

    var date: Date {
        get { lock.withLock { dateValue } }
        set { lock.withLock { dateValue = newValue } }
    }

    func advance(by seconds: TimeInterval) {
        lock.withLock {
            uptimeValue += seconds
            dateValue = dateValue.addingTimeInterval(seconds)
        }
    }

    func simulateReboot(newBootSessionID: String, resetUptimeTo newUptime: TimeInterval = 5) {
        lock.withLock {
            bootIDValue = newBootSessionID
            uptimeValue = newUptime
        }
    }
}

enum TempTestDirectory {
    static func make(prefix: String = "VaultSecurityBridgeTests") throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    static func remove(_ url: URL) {
        try? FileManager.default.removeItem(at: url)
    }
}
