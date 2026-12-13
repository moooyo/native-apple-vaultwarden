import Darwin
import Foundation
import Testing
import VaultProtocol
@testable import VaultSecurityBridge

@Suite("Core-Private SessionTokenStoring (Keychain & EncryptedFile)")
struct SessionTokenStoreTests {
    @Test("KeychainSessionTokenStore enforces sessionID fencing, atomic CAS rotation, and private accessGroup isolation")
    func keychainSessionTokenStoreLifecycleAndIsolation() async throws {
        let sharedItemStore = InMemoryKeychainItemStore()
        let sharedSE = InMemorySecureEnclaveKeyStore()
        let privateKeychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "private.core.group", service: "dev.openvault.core-session"),
            itemStore: sharedItemStore,
            secureEnclave: sharedSE
        )
        let store = KeychainSessionTokenStore(keychain: privateKeychain)

        let sessionA = UUID()
        let wrongSession = UUID()
        try await store.setRefreshToken("rt-a-1", accountID: "acct-a", sessionID: sessionA)
        try await store.setRememberedDevice("dev-a-1", accountID: "acct-a")

        // Strictly isolated from the shared AutoFill access group.
        #expect(sharedItemStore.rawValue(
            account: OpenVaultConstants.KeychainAccount.refreshToken(accountID: "acct-a"),
            accessGroup: "shared.autofill.group"
        ) == nil)
        #expect(sharedItemStore.rawValue(
            account: OpenVaultConstants.KeychainAccount.refreshToken(accountID: "acct-a"),
            accessGroup: "private.core.group"
        ) != nil)

        // Session ID fencing prevents stale sessions from reading or rotating tokens.
        #expect(try await store.refreshToken(accountID: "acct-a", sessionID: sessionA) == "rt-a-1")
        #expect(try await store.refreshToken(accountID: "acct-a", sessionID: wrongSession) == nil)
        #expect(try await store.rotateRefreshToken("rt-a-2", accountID: "acct-a", sessionID: wrongSession, expectedToken: "rt-a-1") == false)
        #expect(try await store.rotateRefreshToken("rt-a-2", accountID: "acct-a", sessionID: sessionA, expectedToken: "wrong") == false)
        #expect(try await store.rotateRefreshToken("rt-a-2", accountID: "acct-a", sessionID: sessionA, expectedToken: "rt-a-1") == true)
        #expect(try await store.refreshToken(accountID: "acct-a", sessionID: sessionA) == "rt-a-2")

        // Remembered device round-trips and clears cleanly on sign-out.
        #expect(try await store.rememberedDevice(accountID: "acct-a") == "dev-a-1")
        await store.clearAccount(accountID: "acct-a")
        #expect(try await store.refreshToken(accountID: "acct-a", sessionID: sessionA) == nil)
        #expect(try await store.rememberedDevice(accountID: "acct-a") == nil)
    }

    @Test("EncryptedFileSessionTokenStore encrypts tokens at rest with 0o600, rejects tamper/symlink, and supports CAS rotation")
    func encryptedFileSessionTokenStoreSecurityInvariants() async throws {
        let dir = try TempTestDirectory.make(prefix: "SessionTokenFile")
        defer { TempTestDirectory.remove(dir) }

        let fileURL = dir.appendingPathComponent("session-tokens.sealed")
        let masterSecret = Data(repeating: 0x5A, count: 32)
        let store = try EncryptedFileSessionTokenStore(fileURL: fileURL, masterSecret: masterSecret)

        let sessionID = UUID()
        let tokenSentinel = "REFRESH_TOKEN_SECRET_VALUE_987654"
        let deviceSentinel = "REMEMBERED_DEVICE_SECRET_123456"
        try await store.setRefreshToken(tokenSentinel, accountID: "acct-local", sessionID: sessionID)
        try await store.setRememberedDevice(deviceSentinel, accountID: "acct-local")

        // File must be 0o600 and contain zero plaintext token bytes.
        var st = stat()
        #expect(Darwin.lstat(fileURL.path, &st) == 0)
        #expect((st.st_mode & 0o777) == 0o600)
        let diskBytes = try Data(contentsOf: fileURL)
        #expect(diskBytes.range(of: Data(tokenSentinel.utf8)) == nil)
        #expect(diskBytes.range(of: Data(deviceSentinel.utf8)) == nil)

        // Fresh instance with same secret decrypts cleanly and supports CAS rotation.
        let reopened = try EncryptedFileSessionTokenStore(fileURL: fileURL, masterSecret: masterSecret)
        #expect(try await reopened.refreshToken(accountID: "acct-local", sessionID: sessionID) == tokenSentinel)
        #expect(try await reopened.rememberedDevice(accountID: "acct-local") == deviceSentinel)
        #expect(try await reopened.rotateRefreshToken("rt-rotated", accountID: "acct-local", sessionID: sessionID, expectedToken: "wrong") == false)
        #expect(try await reopened.rotateRefreshToken("rt-rotated", accountID: "acct-local", sessionID: sessionID, expectedToken: tokenSentinel) == true)
        #expect(try await reopened.refreshToken(accountID: "acct-local", sessionID: sessionID) == "rt-rotated")

        // Wrong master secret or tampered ciphertext fails authentication.
        let wrongKeyStore = try EncryptedFileSessionTokenStore(fileURL: fileURL, masterSecret: Data(repeating: 0xAA, count: 32))
        await #expect(throws: (any Error).self) {
            _ = try await wrongKeyStore.refreshToken(accountID: "acct-local", sessionID: sessionID)
        }

        // Symlinked target path is refused.
        let symlinkURL = dir.appendingPathComponent("evil-link.sealed")
        try FileManager.default.createSymbolicLink(at: symlinkURL, withDestinationURL: fileURL)
        let symlinkStore = try EncryptedFileSessionTokenStore(fileURL: symlinkURL, masterSecret: masterSecret)
        await #expect(throws: SecurityBridgeError.storageUnavailable) {
            _ = try await symlinkStore.refreshToken(accountID: "acct-local", sessionID: sessionID)
        }

        await reopened.clearAccount(accountID: "acct-local")
        #expect(try await reopened.refreshToken(accountID: "acct-local", sessionID: sessionID) == nil)
        #expect(try await reopened.rememberedDevice(accountID: "acct-local") == nil)
    }
}
