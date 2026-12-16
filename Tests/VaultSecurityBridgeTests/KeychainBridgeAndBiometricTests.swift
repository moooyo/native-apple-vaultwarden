import CryptoKit
import Foundation
#if os(macOS)
import LocalAuthentication
#endif
import Testing
import VaultPrimitives
import VaultTestSupport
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
        let rawKeyA = try keyA.withLiveCombinedBytes { Data($0) }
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
        let nonZeroBefore = try key.withLiveCombinedBytes { bytes in
            bytes.contains(where: { $0 != 0 })
        }
        #expect(nonZeroBefore)

        key.erase()
        #expect(throws: CryptoError.keyErased) {
            _ = try key.withLiveCombinedBytes { Data($0) }
        }
        #expect(key.isZeroizedForTesting())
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
}
