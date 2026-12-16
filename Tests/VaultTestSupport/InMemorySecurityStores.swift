import CryptoKit
import Foundation
import VaultAutoFillEngine
import VaultPrimitives

/// Thread-safe in-memory `KeychainItemStore` fake with fault injection for unit and integration tests.
public final class InMemoryKeychainItemStore: KeychainItemStore, @unchecked Sendable {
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
    private var onDuplicateAddInsert: Data?

    public init() {}

    public func set(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        try lock.withLock {
            setCalls += 1
            if let error = nextSetError {
                nextSetError = nil
                throw error
            }
            storage[Key(accessGroup: accessGroup, account: account)] = data
        }
    }

    public func add(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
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

    public func get(account: String, accessGroup: String) async throws -> Data? {
        try lock.withLock {
            if let error = nextGetError {
                nextGetError = nil
                throw error
            }
            return storage[Key(accessGroup: accessGroup, account: account)]
        }
    }

    public func remove(account: String, accessGroup: String) throws {
        try lock.withLock {
            removeCalls += 1
            if let error = nextRemoveError {
                nextRemoveError = nil
                throw error
            }
            storage.removeValue(forKey: Key(accessGroup: accessGroup, account: account))
        }
    }

    // MARK: - Test Inspection & Fault Injection

    public func rawValue(account: String, accessGroup: String) -> Data? {
        lock.withLock {
            storage[Key(accessGroup: accessGroup, account: account)]
        }
    }

    public func itemCount() -> Int {
        lock.withLock { storage.count }
    }

    public func allAccounts(prefix: String, accessGroup: String) -> [String] {
        lock.withLock {
            storage.keys
                .filter { $0.accessGroup == accessGroup && $0.account.hasPrefix(prefix) }
                .map(\.account)
                .sorted()
        }
    }

    public func injectNextAddError(_ error: SecurityBridgeError?) {
        lock.withLock { nextAddError = error }
    }

    public func injectNextSetError(_ error: SecurityBridgeError?) {
        lock.withLock { nextSetError = error }
    }

    public func injectNextGetError(_ error: SecurityBridgeError?) {
        lock.withLock { nextGetError = error }
    }

    public func injectNextRemoveError(_ error: SecurityBridgeError?) {
        lock.withLock { nextRemoveError = error }
    }

    public func simulateConcurrentInsertOnNextAdd(winnerValue: Data) {
        lock.withLock { onDuplicateAddInsert = winnerValue }
    }
}

/// Thread-safe in-memory `SecureEnclaveKeyStore` fake using AES-256-GCM to simulate
/// per-tag hardware keys, biometric errors, async pre-unwrap hooks, and corrupted unwrap payloads.
public final class InMemorySecureEnclaveKeyStore: SecureEnclaveKeyStore, @unchecked Sendable {
    private struct KeyID: Hashable {
        let accessGroup: String
        let tag: String
    }

    private let lock = NSLock()
    private var keys: [KeyID: SymmetricKey] = [:]
    private var nextUnwrapError: SecurityBridgeError?
    private var overrideUnwrapPlaintext: Data?
    private var onBeforeUnwrap: (@Sendable () async -> Void)?
    private var recordedReasons: [String] = []
    private var _unwrapCount: Int = 0

    public init() {}

    public var unwrapCount: Int {
        lock.withLock { _unwrapCount }
    }

    public func createBiometricKey(tag: String, accessGroup: String) throws {
        lock.withLock {
            let id = KeyID(accessGroup: accessGroup, tag: tag)
            if keys[id] == nil {
                keys[id] = SymmetricKey(size: .bits256)
            }
        }
    }

    public func hasKey(tag: String, accessGroup: String) -> Bool {
        lock.withLock {
            keys[KeyID(accessGroup: accessGroup, tag: tag)] != nil
        }
    }

    public func deleteKey(tag: String, accessGroup: String) {
        _ = lock.withLock {
            keys.removeValue(forKey: KeyID(accessGroup: accessGroup, tag: tag))
        }
    }

    public func wrap(_ plaintext: Data, tag: String, accessGroup: String) throws -> Data {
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

    public func unwrap(_ ciphertext: Data, tag: String, accessGroup: String, reason: String) async throws -> Data {
        let (key, injectedError, overridePayload, hook): (
            SymmetricKey?,
            SecurityBridgeError?,
            Data?,
            (@Sendable () async -> Void)?
        ) = lock.withLock {
            _unwrapCount += 1
            recordedReasons.append(reason)
            let err = nextUnwrapError
            nextUnwrapError = nil
            let payload = overrideUnwrapPlaintext
            overrideUnwrapPlaintext = nil
            let h = onBeforeUnwrap
            onBeforeUnwrap = nil
            return (keys[KeyID(accessGroup: accessGroup, tag: tag)], err, payload, h)
        }

        if let hook {
            await hook()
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

    public func injectNextUnwrapError(_ error: SecurityBridgeError?) {
        lock.withLock { nextUnwrapError = error }
    }

    public func injectNextUnwrapPlaintext(_ data: Data?) {
        lock.withLock { overrideUnwrapPlaintext = data }
    }

    public func setNextUnwrapHook(_ hook: (@Sendable () async -> Void)?) {
        lock.withLock { onBeforeUnwrap = hook }
    }

    public func reasons() -> [String] {
        lock.withLock { recordedReasons }
    }
}

/// Thread-safe mutable monotonic clock and boot session controller for deterministic tests.
public final class TestClockState: @unchecked Sendable {
    private let lock = NSLock()
    private var uptimeValue: TimeInterval
    private var bootIDValue: String
    private var dateValue: Date

    public init(
        uptime: TimeInterval = 1_000,
        bootSessionID: String = "BOOT-SESSION-A",
        date: Date = Date(timeIntervalSince1970: 1_750_000_000)
    ) {
        self.uptimeValue = uptime
        self.bootIDValue = bootSessionID
        self.dateValue = date
    }

    public var uptime: TimeInterval {
        get { lock.withLock { uptimeValue } }
        set { lock.withLock { uptimeValue = newValue } }
    }

    public var bootSessionID: String {
        get { lock.withLock { bootIDValue } }
        set { lock.withLock { bootIDValue = newValue } }
    }

    public var date: Date {
        get { lock.withLock { dateValue } }
        set { lock.withLock { dateValue = newValue } }
    }

    public func advance(by seconds: TimeInterval) {
        lock.withLock {
            uptimeValue += seconds
            dateValue = dateValue.addingTimeInterval(seconds)
        }
    }

    public func simulateReboot(newBootSessionID: String, resetUptimeTo newUptime: TimeInterval = 5) {
        lock.withLock {
            bootIDValue = newBootSessionID
            uptimeValue = newUptime
        }
    }
}

public enum TempTestDirectory {
    public static func make(prefix: String = "VaultSecurityBridgeTests") throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    public static func remove(_ url: URL) {
        try? FileManager.default.removeItem(at: url)
    }
}
