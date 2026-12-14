import Foundation
import Testing
import VaultAutoFillEngine
import VaultCore
import VaultCoreAPI
import VaultPrimitives

@Suite("Phase 7 — VaultContainer Pending Handoff Status & Offline Import Sync")
struct Phase7PendingHandoffStatusCoreTests {
    @Test("pendingAutoFillHandoffStatus works while account is locked and SQLCipher is suspended, and isolates accounts")
    func pendingStatusWorksWhileLockedAndSuspended() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixtureA = try harness.server.addAccount(
            email: "phase7-a@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let fixtureB = try harness.server.addAccount(
            email: "phase7-b@example.com",
            password: "SecondAccountPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )

        let outcomeA = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixtureA.email,
                password: fixtureA.password
            )
        )
        guard case .authenticated(let accountA) = outcomeA else {
            Issue.record("Expected authenticated outcome for account A")
            return
        }

        let outcomeB = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixtureB.email,
                password: fixtureB.password
            )
        )
        guard case .authenticated(let accountB) = outcomeB else {
            Issue.record("Expected authenticated outcome for account B")
            return
        }

        // Ensure write-only keypair exists for account A before locking and suspending SQLCipher.
        _ = try await harness.writeOnlyBox.ensureKeyPair(accountID: accountA.id, keyring: harness.keyring)

        // Lock all accounts and suspend SQLCipher (simulating iOS background / cold locked state).
        _ = await harness.container.lockAll()
        try await harness.container.suspendForBackground()

        // Stage an AutoFill password save while host is locked and DB is suspended.
        let stagedSave = StagedPasswordSave(
            accountID: accountA.id,
            sessionID: "phase7-sess-1",
            state: .confirmed,
            title: "Offline Bank",
            serviceIdentifier: "bank.example",
            username: "alice@bank.example",
            password: "GeneratedBankPassword!99"
        )
        try await harness.eventInbox.append(.passwordSaved(stagedSave))

        // Query pendingAutoFillHandoffStatus while STILL locked and SQLCipher is STILL suspended.
        let statusA = try await harness.container.pendingAutoFillHandoffStatus(accountID: accountA.id)
        let statusB = try await harness.container.pendingAutoFillHandoffStatus(accountID: accountB.id)
        #expect(statusA == PendingAutoFillHandoffStatus(pendingEventCount: 1, quarantinedEventCount: 0))
        #expect(statusA.hasPendingEvents == true)
        #expect(statusB == PendingAutoFillHandoffStatus(pendingEventCount: 0, quarantinedEventCount: 0))

        // Resume SQLCipher, unlock account A while OFFLINE, and drain handoffs.
        try await harness.container.resumeFromBackground(passphrase: harness.databasePassphrase)
        _ = try await harness.container.unlockWithMasterPassword(
            accountID: accountA.id,
            password: fixtureA.password
        )
        harness.server.setOffline(true)

        let drained = try await harness.container.drainPasskeyHandoffs(accountID: accountA.id)
        #expect(drained == 1)

        // Inbox count drops to zero while SQLCipher outbox durably holds the queued upload.
        let postDrainStatus = try await harness.container.pendingAutoFillHandoffStatus(accountID: accountA.id)
        #expect(postDrainStatus.pendingEventCount == 0)

        let queuedOutbox = try await harness.container.pendingOutbox(accountID: accountA.id)
        #expect(queuedOutbox.count == 1)
        #expect(queuedOutbox[0].entityType == .cipher)
        #expect(queuedOutbox[0].opType == .create)

        // Reconnect and sync -> queued outbox operation flushes to the server.
        try await harness.advancePastRetries()
        harness.server.setOffline(false)
        let syncOutcome = try await harness.container.sync(accountID: accountA.id, forceFullSync: false)
        #expect(syncOutcome.flushedOutboxOperations == 1)

        let postSyncOutbox = try await harness.container.pendingOutbox(accountID: accountA.id)
        #expect(postSyncOutbox.isEmpty)
    }
}
