import CryptoKit
import Foundation
#if os(macOS)
import LocalAuthentication
#endif
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

@Suite("KeychainBridge & Biometric Wrapping")
struct KeychainBridgeAndBiometricTests {

    // MARK: - KeychainBridge Biometric Lifecycle

    @Test("Biometric enable, unlock, and disable roundtrip preserves user key and isolates accounts")
    func biometricEnableUnlockDisableRoundtrip() async throws {
        let itemStore = InMemoryKeychainItemStore()
        let seStore = InMemorySecureEnclaveKeyStore()
        let bridge = KeychainBridge(
            configuration: .dataProtection(
                accessGroup: "TEAM.dev.moooyo.openvault.shared",
                service: "dev.moooyo.openvault"
            ),
            itemStore: itemStore,
            secureEnclave: seStore
        )

        let keyA = try SymmetricCryptoKey.random()
        let keyB = try SymmetricCryptoKey.random()
        defer {
            keyA.erase()
            keyB.erase()
        }

        #expect(await bridge.isBiometricUnlockEnabled(accountID: "acct-a") == false)
        #expect(await bridge.isBiometricUnlockEnabled(accountID: "acct-b") == false)

        try await bridge.enableBiometricUnlock(userKey: keyA, accountID: "acct-a")
        try await bridge.enableBiometricUnlock(userKey: keyB, accountID: "acct-b")

        #expect(await bridge.isBiometricUnlockEnabled(accountID: "acct-a") == true)
        #expect(await bridge.isBiometricUnlockEnabled(accountID: "acct-b") == true)

        // Verify stored ciphertext is not raw plaintext key bytes.
        let rawKeyA = keyA.withCombinedBytes { Data($0) }
        let storedCiphertextA = itemStore.rawValue(
            account: "dev.moooyo.openvault.biometric-userkey.acct-a",
            accessGroup: "TEAM.dev.moooyo.openvault.shared"
        )
        #expect(storedCiphertextA != nil)
        #expect(storedCiphertextA != rawKeyA)

        let unlockedA = try await bridge.unlockWithBiometrics(reason: "Unlock A", accountID: "acct-a")
        let unlockedB = try await bridge.unlockWithBiometrics(reason: "Unlock B", accountID: "acct-b")
        defer {
            unlockedA.erase()
            unlockedB.erase()
        }

        #expect(unlockedA == keyA)
        #expect(unlockedB == keyB)
        #expect(seStore.reasons() == ["Unlock A", "Unlock B"])

        // Disabling account A must not disturb account B.
        await bridge.disableBiometricUnlock(accountID: "acct-a")
        #expect(await bridge.isBiometricUnlockEnabled(accountID: "acct-a") == false)
        #expect(await bridge.isBiometricUnlockEnabled(accountID: "acct-b") == true)

        await #expect(throws: SecurityBridgeError.notFound) {
            _ = try await bridge.unlockWithBiometrics(reason: "Unlock A again", accountID: "acct-a")
        }

        let stillUnlockedB = try await bridge.unlockWithBiometrics(reason: "Unlock B again", accountID: "acct-b")
        defer { stillUnlockedB.erase() }
        #expect(stillUnlockedB == keyB)
    }

    @Test("Biometric unlock rejects all-zero keys, wrong length payloads, and forwards SE errors")
    func biometricValidationAndErrorPropagation() async throws {
        let itemStore = InMemoryKeychainItemStore()
        let seStore = InMemorySecureEnclaveKeyStore()
        let bridge = KeychainBridge(
            configuration: .dataProtection(accessGroup: "group.test", service: "svc.test"),
            itemStore: itemStore,
            secureEnclave: seStore
        )

        // Reject all-zero user key on enable (simulating an erased key buffer).
        let erasedKey = try SymmetricCryptoKey.random()
        erasedKey.erase()
        await #expect(throws: SecurityBridgeError.invalidUserKey) {
            try await bridge.enableBiometricUnlock(userKey: erasedKey)
        }

        // Enable with a valid key.
        let validKey = try SymmetricCryptoKey.random()
        defer { validKey.erase() }
        try await bridge.enableBiometricUnlock(userKey: validKey)

        // Short unwrapped payload -> invalidUserKey.
        seStore.injectNextUnwrapPlaintext(Data(repeating: 0xAA, count: 32))
        await #expect(throws: SecurityBridgeError.invalidUserKey) {
            _ = try await bridge.unlockWithBiometrics(reason: "Short key")
        }

        // All-zero unwrapped payload -> invalidUserKey.
        seStore.injectNextUnwrapPlaintext(Data(repeating: 0x00, count: 64))
        await #expect(throws: SecurityBridgeError.invalidUserKey) {
            _ = try await bridge.unlockWithBiometrics(reason: "Zero key")
        }

        // Biometric prompt errors map through cleanly.
        for expectedError in [
            SecurityBridgeError.userCanceled,
            SecurityBridgeError.authenticationFailed,
            SecurityBridgeError.passwordFallback,
            SecurityBridgeError.unavailable,
        ] {
            seStore.injectNextUnwrapError(expectedError)
            await #expect(throws: expectedError) {
                _ = try await bridge.unlockWithBiometrics(reason: "Auth test")
            }
        }
    }

    @Test("Buffer erasure zeroes temporary sensitive buffers and SymmetricCryptoKey.erase zeroes key")
    func bufferErasureVerification() throws {
        var buffer = Data((1...64).map { UInt8($0) })
        #expect(buffer.contains(where: { $0 != 0 }))
        buffer.withUnsafeMutableBytes(SecureBytes.erase)
        #expect(buffer.allSatisfy { $0 == 0 })

        let key = try SymmetricCryptoKey.random()
        let nonZeroBefore = key.withCombinedBytes { bytes in
            bytes.contains(where: { $0 != 0 })
        }
        #expect(nonZeroBefore)

        key.erase()
        let allZeroAfter = key.withCombinedBytes { bytes in
            bytes.allSatisfy { $0 == 0 }
        }
        #expect(allZeroAfter)
    }

    @Test("KeychainBridge generic secret operations and unavailable / localMac profiles")
    func genericSecretsAndProfiles() async throws {
        let itemStore = InMemoryKeychainItemStore()
        let bridge = KeychainBridge(
            configuration: .dataProtection(accessGroup: "group.secrets", service: "svc.secrets"),
            itemStore: itemStore,
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )

        #expect(try await bridge.getSecret(account: "token") == nil)

        // Create-only add succeeds once, then throws .duplicate.
        try await bridge.addSecret(Data("v1".utf8), account: "token", biometryGated: false)
        #expect(try await bridge.getSecret(account: "token") == Data("v1".utf8))

        await #expect(throws: SecurityBridgeError.duplicate) {
            try await bridge.addSecret(Data("v2".utf8), account: "token", biometryGated: false)
        }

        // Atomic set updates in place.
        try await bridge.setSecret(Data("v2".utf8), account: "token", biometryGated: false)
        #expect(try await bridge.getSecret(account: "token") == Data("v2".utf8))

        // Remove deletes and is idempotent.
        try await bridge.removeSecret(account: "token")
        #expect(try await bridge.getSecret(account: "token") == nil)
        try await bridge.removeSecret(account: "token")

        // Unavailable fixture bridge fails closed.
        let unavailable = KeychainBridge.unavailable()
        #expect(await unavailable.isBiometricUnlockEnabled() == false)
        await #expect(throws: SecurityBridgeError.unavailable) {
            try await unavailable.setSecret(Data("x".utf8), account: "a")
        }
        await #expect(throws: SecurityBridgeError.unavailable) {
            _ = try await unavailable.getSecret(account: "a")
        }
        await #expect(throws: SecurityBridgeError.unavailable) {
            try await unavailable.enableBiometricUnlock(userKey: try SymmetricCryptoKey.random())
        }
    }

    @Test("KeychainBridge forwards externalizedContext to SecureEnclaveKeyStore.unwrap")
    func keychainBridgeForwardsExternalizedContext() async throws {
        final class CapturingSEStore: SecureEnclaveKeyStore, @unchecked Sendable {
            private let inner = InMemorySecureEnclaveKeyStore()
            private let lock = NSLock()
            private var capturedContexts: [Data?] = []

            func createBiometricKey(tag: String, accessGroup: String) throws {
                try inner.createBiometricKey(tag: tag, accessGroup: accessGroup)
            }
            func hasKey(tag: String, accessGroup: String) -> Bool {
                inner.hasKey(tag: tag, accessGroup: accessGroup)
            }
            func deleteKey(tag: String, accessGroup: String) {
                inner.deleteKey(tag: tag, accessGroup: accessGroup)
            }
            func wrap(_ plaintext: Data, tag: String, accessGroup: String) throws -> Data {
                try inner.wrap(plaintext, tag: tag, accessGroup: accessGroup)
            }
            func unwrap(_ ciphertext: Data, tag: String, accessGroup: String, reason: String) async throws -> Data {
                try await unwrap(ciphertext, tag: tag, accessGroup: accessGroup, reason: reason, externalizedContext: nil)
            }
            func unwrap(
                _ ciphertext: Data,
                tag: String,
                accessGroup: String,
                reason: String,
                externalizedContext: Data?
            ) async throws -> Data {
                lock.withLock { capturedContexts.append(externalizedContext) }
                return try await inner.unwrap(ciphertext, tag: tag, accessGroup: accessGroup, reason: reason)
            }
            func recordedContexts() -> [Data?] {
                lock.withLock { capturedContexts }
            }
        }

        let itemStore = InMemoryKeychainItemStore()
        let seStore = CapturingSEStore()
        let bridge = KeychainBridge(
            configuration: .dataProtection(accessGroup: "TEAM.dev.moooyo.openvault.shared", service: "dev.moooyo.openvault"),
            itemStore: itemStore,
            secureEnclave: seStore
        )

        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        try await bridge.enableBiometricUnlock(userKey: userKey, accountID: "acct-xpc")

        let expectedContext = Data([0x01, 0x02, 0x03, 0x04])
        let unlocked = try await bridge.unlockWithBiometrics(
            reason: "Unlock via XPC",
            accountID: "acct-xpc",
            externalizedContext: expectedContext
        )
        defer { unlocked.erase() }

        #expect(unlocked == userKey)
        #expect(seStore.recordedContexts() == [expectedContext])
    }
}
