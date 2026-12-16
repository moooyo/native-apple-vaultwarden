import Foundation
import os
import Testing
import VaultPrimitives
import VaultTestSupport
@testable import VaultAutoFillEngine

@Suite("AutoFillUploadGrantStore, Non-Destructive SE Rotation & ConditionalPasskeyUpgradeTicketStore")
struct AutoFillControlPlaneTests {
    private func makeBridge(
        itemStore: InMemoryKeychainItemStore = InMemoryKeychainItemStore(),
        seStore: InMemorySecureEnclaveKeyStore = InMemorySecureEnclaveKeyStore()
    ) -> KeychainBridge {
        KeychainBridge(
            configuration: .dataProtection(accessGroup: "test.group", service: "test.openvault"),
            itemStore: itemStore,
            secureEnclave: seStore
        )
    }

    @Test("AutoFillUploadGrantStore publishes short-lived scoped tokens, rejects expired grants, and clears cleanly")
    func uploadGrantLifecycle() async throws {
        let store = AutoFillUploadGrantStore(keychain: makeBridge())
        let now = Date(timeIntervalSince1970: 1_700_000_000)

        #expect(await store.loadValid(accountID: "acct-1", at: now) == nil)

        let grant = AutoFillUploadGrant(
            apiBaseURL: URL(string: "https://vault.home.lan/api")!,
            accessToken: "scoped-jwt-123",
            expiresAt: now.addingTimeInterval(300)
        )
        await store.publish(grant, accountID: "acct-1")
        #expect(await store.loadValid(accountID: "acct-1", at: now) == grant)
        #expect(await store.loadValid(accountID: "acct-1", at: now.addingTimeInterval(296)) == nil)

        await store.clear(accountID: "acct-1")
        #expect(await store.loadValid(accountID: "acct-1", at: now) == nil)
    }

    @Test("KeychainBridge non-destructively rotates Secure Enclave keys without destroying working enrollment on failure")
    func nonDestructiveSecureEnclaveRotation() async throws {
        let itemStore = InMemoryKeychainItemStore()
        let seStore = InMemorySecureEnclaveKeyStore()
        let bridge = makeBridge(itemStore: itemStore, seStore: seStore)

        let key1 = try SymmetricCryptoKey.random()
        let key2 = try SymmetricCryptoKey.random()
        defer {
            key1.erase()
            key2.erase()
        }

        try await bridge.enableBiometricUnlock(userKey: key1, accountID: "acct-1")
        #expect(await bridge.isBiometricUnlockEnabled(accountID: "acct-1") == true)

        // Inject Keychain set failure during rotation: previous enrollment MUST remain intact and unlockable!
        itemStore.injectNextSetError(.storageUnavailable)
        await #expect(throws: SecurityBridgeError.storageUnavailable) {
            try await bridge.enableBiometricUnlock(userKey: key2, accountID: "acct-1")
        }

        let stillKey1 = try await bridge.unlockWithBiometrics(reason: "Still works", accountID: "acct-1")
        defer { stillKey1.erase() }
        #expect(stillKey1 == key1)

        // Successful rotation switches atomically to key2.
        try await bridge.enableBiometricUnlock(userKey: key2, accountID: "acct-1")
        let unlockedKey2 = try await bridge.unlockWithBiometrics(reason: "Rotated", accountID: "acct-1")
        defer { unlockedKey2.erase() }
        #expect(unlockedKey2 == key2)
    }

    @Test("ConditionalPasskeyUpgradeTicketStore enforces single-use, RP hierarchy, exclusions, TTL, and restore")
    func conditionalTicketLifecycle() async throws {
        let clock = OSAllocatedUnfairLock<Date>(initialState: Date(timeIntervalSince1970: 1_700_000_000))
        let store = ConditionalPasskeyUpgradeTicketStore(
            keychain: makeBridge(),
            now: { clock.withLock { $0 } }
        )

        let existingCred = Data("existing-cred".utf8)
        let issued = try await store.issue(
            accountID: "acct-1",
            cipherID: "cipher-1",
            domain: "login.example.com",
            username: "alice",
            existingCredentialIDs: [existingCred],
            lifetime: 180
        )

        #expect(await store.claimMatching(accountID: "acct-1", rpID: "evil.com", userName: "alice", excludedCredentialIDs: []) == .rejected)
        #expect(await store.claimMatching(accountID: "acct-1", rpID: "example.com", userName: "bob", excludedCredentialIDs: []) == .rejected)

        let claimed = await store.claimMatching(
            accountID: "acct-1",
            rpID: "example.com",
            userName: "alice",
            excludedCredentialIDs: []
        )
        #expect(claimed == .matched(issued))
        #expect(await store.claimMatching(accountID: "acct-1", rpID: "example.com", userName: "alice", excludedCredentialIDs: []) == .rejected)

        await store.restore(issued)
        let excluded = await store.claimMatching(
            accountID: "acct-1",
            rpID: "login.example.com",
            userName: "alice",
            excludedCredentialIDs: [existingCred]
        )
        #expect(excluded == .matchedExcludedCredential)

        _ = try await store.issue(
            accountID: "acct-1",
            cipherID: "cipher-1",
            domain: "example.com",
            username: "alice",
            existingCredentialIDs: [],
            lifetime: 60
        )
        clock.withLock { $0 = $0.addingTimeInterval(61) }
        #expect(await store.claimMatching(accountID: "acct-1", rpID: "example.com", userName: "alice", excludedCredentialIDs: []) == .rejected)
    }
}
