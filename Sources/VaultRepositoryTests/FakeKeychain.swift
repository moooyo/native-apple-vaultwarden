import Foundation
import CryptoCore
import KeychainBridge

/// In-memory `SecureEnclaveKeyStore` fake: reversible XOR wrap/unwrap against a per-key
/// random pad, so a wrong/foreign key wouldn't unwrap correctly. `unwrap` can be made to
/// throw a chosen error to simulate biometric cancellation.
final class InMemorySecureEnclaveKeyStore: SecureEnclaveKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var pads: [String: Data] = [:]
    private var injectedUnwrapError: KeychainError?
    let unwrapPause = FixturePause()

    var unwrapError: KeychainError? {
        get { lock.withLock { injectedUnwrapError } }
        set { lock.withLock { injectedUnwrapError = newValue } }
    }

    private func id(_ tag: String, _ group: String) -> String { "\(group)::\(tag)" }

    func createBiometricKey(tag: String, accessGroup: String) throws {
        let key = id(tag, accessGroup)
        lock.withLock {
            guard pads[key] == nil else { return }
            pads[key] = Data((0..<64).map { _ in UInt8.random(in: 0...255) })
        }
    }

    func hasKey(tag: String, accessGroup: String) -> Bool {
        lock.withLock { pads[id(tag, accessGroup)] != nil }
    }

    func deleteKey(tag: String, accessGroup: String) {
        lock.withLock { pads[id(tag, accessGroup)] = nil }
    }

    func wrap(_ plaintext: Data, tag: String, accessGroup: String) throws -> Data {
        try lock.withLock {
            guard let pad = pads[id(tag, accessGroup)] else { throw KeychainError.notFound }
            return Self.xor(plaintext, pad: pad)
        }
    }

    func unwrap(_ ciphertext: Data, tag: String, accessGroup: String, reason: String) async throws -> Data {
        let result = try lock.withLock {
            if let injectedUnwrapError { throw injectedUnwrapError }
            guard let pad = pads[id(tag, accessGroup)] else { throw KeychainError.notFound }
            return Self.xor(ciphertext, pad: pad)
        }
        await unwrapPause.suspendIfArmed()
        return result
    }

    private static func xor(_ data: Data, pad: Data) -> Data {
        var out = Data(count: data.count)
        for i in 0..<data.count { out[i] = data[i] ^ pad[i % pad.count] }
        return out
    }
}

/// Lets an injected system operation return late, even after cancellation.
actor FixturePause {
    private var armed = false
    private var pending: CheckedContinuation<Void, Never>?

    var isWaiting: Bool { pending != nil }

    func arm() { armed = true }

    func suspendIfArmed() async {
        guard armed else { return }
        armed = false
        await withCheckedContinuation { pending = $0 }
    }

    func resume() {
        armed = false
        pending?.resume()
        pending = nil
    }
}

/// In-memory `KeychainItemStore` fake: a dictionary keyed by account|group.
final class InMemoryKeychainItemStore: KeychainItemStore, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]

    private func id(_ account: String, _ group: String) -> String { "\(group)::\(account)" }

    func set(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        lock.withLock { items[id(account, accessGroup)] = data }
    }

    func add(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        try lock.withLock {
            let key = id(account, accessGroup)
            guard items[key] == nil else { throw KeychainError.duplicate }
            items[key] = data
        }
    }

    func get(account: String, accessGroup: String) async throws -> Data? {
        lock.withLock { items[id(account, accessGroup)] }
    }

    func remove(account: String, accessGroup: String) throws {
        lock.withLock { items[id(account, accessGroup)] = nil }
    }
}

/// A `KeychainBridge` backed by fresh in-memory seams (no entitlements needed).
func makeFakeKeychain() -> KeychainBridge {
    KeychainBridge(accessGroup: "test.group",
                   service: "test.service",
                   secureEnclave: InMemorySecureEnclaveKeyStore(),
                   itemStore: InMemoryKeychainItemStore())
}
