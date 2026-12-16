import Foundation
import os
import Testing
import VaultPrimitives
import VaultTestSupport
@testable import VaultAutoFillEngine

@Suite("AutoFillAccessStateStore & ConditionalPasskeyUpgradeTicketStore")
struct AutoFillControlPlaneTests {
    private func makeBridge() -> KeychainBridge {
        KeychainBridge(
            configuration: .dataProtection(accessGroup: "test.group", service: "test.openvault"),
            itemStore: InMemoryKeychainItemStore(),
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
    }

    @Test("AutoFillAccessStateStore enforces activeAppSession vs independentBiometric and account scope")
    func accessStateLifecycle() async throws {
        let store = AutoFillAccessStateStore(keychain: makeBridge())

        #expect(try await store.currentState() == nil)
        await #expect(throws: SecurityBridgeError.authenticationFailed) {
            _ = try await store.requireFillAuthorized()
        }

        // activeAppSession allows while hostUnlocked == true, blocks once locked.
        _ = try await store.publish(accountID: "acct-1", mode: .activeAppSession, hostUnlocked: true)
        let active = try await store.requireFillAuthorized(expectedAccountID: "acct-1")
        #expect(active.accountID == "acct-1")

        await #expect(throws: SecurityBridgeError.authenticationFailed) {
            _ = try await store.requireFillAuthorized(expectedAccountID: "acct-other")
        }

        await store.markHostLocked(accountID: "acct-1")
        await #expect(throws: SecurityBridgeError.authenticationFailed) {
            _ = try await store.requireFillAuthorized(expectedAccountID: "acct-1")
        }

        // independentBiometric stays authorized when host is locked.
        _ = try await store.publish(accountID: "acct-1", mode: .independentBiometric, hostUnlocked: true)
        await store.markHostLocked(accountID: "acct-1")
        let independent = try await store.requireFillAuthorized(expectedAccountID: "acct-1")
        #expect(independent.hostUnlocked == false)
        #expect(independent.isFillingAllowed == true)

        // clear(accountID:) ignores non-matching accounts and wipes matching account.
        await store.clear(accountID: "acct-other")
        #expect(try await store.currentState()?.accountID == "acct-1")
        await store.clear(accountID: "acct-1")
        #expect(try await store.currentState() == nil)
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

        // Wrong user or wrong domain -> rejected (ticket stays intact).
        #expect(await store.claimMatching(accountID: "acct-1", rpID: "evil.com", userName: "alice", excludedCredentialIDs: []) == .rejected)
        #expect(await store.claimMatching(accountID: "acct-1", rpID: "example.com", userName: "bob", excludedCredentialIDs: []) == .rejected)

        // Parent registrable RP ID matches and consumes single-use ticket.
        let claimed = await store.claimMatching(
            accountID: "acct-1",
            rpID: "example.com",
            userName: "alice",
            excludedCredentialIDs: []
        )
        #expect(claimed == .matched(issued))
        #expect(await store.claimMatching(accountID: "acct-1", rpID: "example.com", userName: "alice", excludedCredentialIDs: []) == .rejected)

        // Restore re-enables claim; excluded credential triggers `.matchedExcludedCredential`.
        await store.restore(issued)
        let excluded = await store.claimMatching(
            accountID: "acct-1",
            rpID: "login.example.com",
            userName: "alice",
            excludedCredentialIDs: [existingCred]
        )
        #expect(excluded == .matchedExcludedCredential)

        // Expired ticket is rejected.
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
