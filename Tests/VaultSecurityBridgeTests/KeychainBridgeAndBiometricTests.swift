import CryptoKit
import Foundation
import Testing
import VaultCrypto
@testable import VaultSecurityBridge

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

        #if os(macOS)
        let localMacBridge = KeychainBridge(
            configuration: .localMac(service: "dev.moooyo.openvault.local"),
            itemStore: InMemoryKeychainItemStore()
        )
        try await localMacBridge.setSecret(Data("local-val".utf8), account: "refresh")
        #expect(try await localMacBridge.getSecret(account: "refresh") == Data("local-val".utf8))
        #expect(await localMacBridge.isBiometricUnlockEnabled() == false)
        await #expect(throws: SecurityBridgeError.unavailable) {
            try await localMacBridge.enableBiometricUnlock(userKey: try SymmetricCryptoKey.random())
        }
        #endif
    }

    // MARK: - LocalBiometricEnvelope

    @Test("LocalBiometricEnvelope seal and open roundtrip with P-256 ECDH + HKDF-SHA256 + AES-GCM")
    func localBiometricEnvelopeRoundtrip() throws {
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let hardwarePrivate = P256.KeyAgreement.PrivateKey()
        let ephemeralPrivate = P256.KeyAgreement.PrivateKey()
        let sealSecret = try ephemeralPrivate.sharedSecretFromKeyAgreement(with: hardwarePrivate.publicKey)
        let salt = try SecureRandom.bytes(LocalBiometricEnvelope.saltLength)
        let fakeHardwareHandle = Data("mock-se-key-handle-representation-v1".utf8)
        let binding = Data("account:acct-123|device:mac-studio".utf8)

        let encoded = try LocalBiometricEnvelope.seal(
            userKey,
            hardwareKey: fakeHardwareHandle,
            peerPublicKey: ephemeralPrivate.publicKey,
            secret: sealSecret,
            salt: salt,
            binding: binding
        )

        let decoded = try LocalBiometricEnvelope(encoded: encoded)
        #expect(decoded.hardwareKey == fakeHardwareHandle)
        #expect(decoded.peerPublicKey.x963Representation == ephemeralPrivate.publicKey.x963Representation)

        let openSecret = try hardwarePrivate.sharedSecretFromKeyAgreement(with: decoded.peerPublicKey)
        let recovered = try decoded.open(secret: openSecret, binding: binding)
        defer { recovered.erase() }

        #expect(recovered == userKey)
    }

    @Test("LocalBiometricEnvelope rejects binding mismatch, wrong key, and tampered bytes")
    func localBiometricEnvelopeTamperAndBindingRejection() throws {
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let hardwarePrivate = P256.KeyAgreement.PrivateKey()
        let otherHardwarePrivate = P256.KeyAgreement.PrivateKey()
        let ephemeralPrivate = P256.KeyAgreement.PrivateKey()
        let sealSecret = try ephemeralPrivate.sharedSecretFromKeyAgreement(with: hardwarePrivate.publicKey)
        let salt = try SecureRandom.bytes(LocalBiometricEnvelope.saltLength)
        let hardwareHandle = Data("se-handle-bytes".utf8)
        let binding = Data("account:acct-1".utf8)

        let encoded = try LocalBiometricEnvelope.seal(
            userKey,
            hardwareKey: hardwareHandle,
            peerPublicKey: ephemeralPrivate.publicKey,
            secret: sealSecret,
            salt: salt,
            binding: binding
        )

        let envelope = try LocalBiometricEnvelope(encoded: encoded)
        let correctSecret = try hardwarePrivate.sharedSecretFromKeyAgreement(with: envelope.peerPublicKey)

        // Binding AAD mismatch must fail.
        #expect(throws: SecurityBridgeError.invalidUserKey) {
            _ = try envelope.open(secret: correctSecret, binding: Data("account:acct-2".utf8))
        }

        // Wrong ECDH private key must fail.
        let wrongSecret = try otherHardwarePrivate.sharedSecretFromKeyAgreement(with: envelope.peerPublicKey)
        #expect(throws: SecurityBridgeError.invalidUserKey) {
            _ = try envelope.open(secret: wrongSecret, binding: binding)
        }

        // Tampered version byte must fail on parse.
        var badVersion = encoded
        badVersion[0] = 2
        #expect(throws: SecurityBridgeError.invalidUserKey) {
            _ = try LocalBiometricEnvelope(encoded: badVersion)
        }

        // Tampered salt byte must fail on open.
        var tamperedSalt = encoded
        tamperedSalt[5] ^= 0xFF
        let saltEnvelope = try LocalBiometricEnvelope(encoded: tamperedSalt)
        #expect(throws: SecurityBridgeError.invalidUserKey) {
            _ = try saltEnvelope.open(secret: correctSecret, binding: binding)
        }

        // Tampered hardware handle byte must fail on open (bound in AAD).
        var tamperedHandle = encoded
        tamperedHandle[1 + 32 + 65] ^= 0x01
        let handleEnvelope = try LocalBiometricEnvelope(encoded: tamperedHandle)
        #expect(throws: SecurityBridgeError.invalidUserKey) {
            _ = try handleEnvelope.open(secret: correctSecret, binding: binding)
        }

        // Tampered GCM tag byte must fail on open.
        var tamperedTag = encoded
        tamperedTag[tamperedTag.count - 1] ^= 0x80
        let tagEnvelope = try LocalBiometricEnvelope(encoded: tamperedTag)
        #expect(throws: SecurityBridgeError.invalidUserKey) {
            _ = try tagEnvelope.open(secret: correctSecret, binding: binding)
        }

        // Truncated envelope fails on parse.
        #expect(throws: SecurityBridgeError.invalidUserKey) {
            _ = try LocalBiometricEnvelope(encoded: encoded.prefix(40))
        }

        // All-zero user key rejected on seal.
        let zeroKey = try SymmetricCryptoKey.random()
        zeroKey.erase()
        #expect(throws: SecurityBridgeError.invalidUserKey) {
            _ = try LocalBiometricEnvelope.seal(
                zeroKey,
                hardwareKey: hardwareHandle,
                peerPublicKey: ephemeralPrivate.publicKey,
                secret: sealSecret,
                salt: salt,
                binding: binding
            )
        }
    }

    #if os(macOS)
    @Test("MacTouchIDRequest externalizedContext mode roundtrips context and is non-interactive")
    func macTouchIDRequestExternalizedContext() async throws {
        let sourceRequest = MacTouchIDRequest(embedded: false)
        defer { sourceRequest.cancel() }

        let token = try #require(sourceRequest.externalizedContext)
        #expect(!token.isEmpty)

        let restored = MacTouchIDRequest(externalizedContext: token)
        defer { restored.cancel() }

        #expect(restored.isPreAuthenticated == true)
        #expect(restored.isEmbedded == false)
        #expect(restored.context.interactionNotAllowed == true)
        #expect(restored.context.touchIDAuthenticationAllowableReuseDuration == 0)
        #expect(restored.externalizedContext == token)

        // Pre-authenticated request returns immediately without prompting.
        try await restored.evaluate(reason: "Ignored", fallbackTitle: "")
        #expect(restored.context.interactionNotAllowed == true)
    }
    #endif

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
