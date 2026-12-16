import Darwin
import Foundation
import Testing
import VaultPrimitives
import VaultTestSupport
@testable import VaultAutoFillEngine
@testable import VaultCore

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

        // Remembered device and custom-header Homelab secrets round-trip in private Keychain and clear on sign-out.
        let bundle = HomelabSecretBundle(customHeaders: ["CF-Access-Client-Id": "cf-id-1"])
        try await store.setHomelabSecrets(bundle, accountID: "acct-a")
        #expect(sharedItemStore.rawValue(
            account: OpenVaultConstants.KeychainAccount.homelabSecrets(accountID: "acct-a"),
            accessGroup: "shared.autofill.group"
        ) == nil)
        #expect(try await store.homelabSecrets(accountID: "acct-a") == bundle)
        #expect(try await store.rememberedDevice(accountID: "acct-a") == "dev-a-1")

        await store.clearAccount(accountID: "acct-a")
        #expect(try await store.refreshToken(accountID: "acct-a", sessionID: sessionA) == nil)
        #expect(try await store.rememberedDevice(accountID: "acct-a") == nil)
        #expect(try await store.homelabSecrets(accountID: "acct-a") == nil)
    }
}
