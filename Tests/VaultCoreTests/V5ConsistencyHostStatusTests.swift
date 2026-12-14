import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("V5Consistency: host status sampling")
struct V5ConsistencyHostStatusTests {
    @Test func staleAttemptRescanAndGeneration() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let fixture = try h.server.addAccount(email: "sample@example.test", password: "test-only")
        let request = LoginRequest(serverURL: h.server.baseURLString, email: fixture.email, password: fixture.password)
        let core = h.container, db = h.database
        guard case .authenticated(let account) = try await core.signIn(request) else { throw VaultCoreError.notAuthenticated }
        let id = account.id
        _ = try await core.sync(accountID: id, forceFullSync: true)
        let lease = try await core.activeLease(for: id)
        let sample = try await core.hostSyncStatusSample(accountID: id)
        #expect(sample.pendingCommands == .known([]))
        #expect(sample.fileUploads == .known([]))
        #expect(sample.rescanRequired == .known(false))
        #expect(try await core.isHostSyncStatusSampleFresh(sample.context))

        let draft = OutboxDraft(accountID: id, opType: .create, entityType: .folder, entityID: "item", payloadJSON: "{}")
        _ = try await db.enqueueOutbox(draft)
        #expect(try await !core.isHostSyncStatusSampleFresh(sample.context))
        let queued = try await core.hostSyncStatusSample(accountID: id)
        let command = try #require(try await db.outbox(accountID: id).first)
        let attempt = try #require(try await db.beginAttempt(command, permit: .session(lease)))
        #expect(try await !core.isHostSyncStatusSampleFresh(queued.context))
        let active = try await core.hostSyncStatusSample(accountID: id)
        #expect(active.pendingCommands.knownValue?.first?.status == .inFlight)
        try await db.deferAttempt(attempt, now: Date(timeIntervalSince1970: 1_800_000_000), ambiguous: false)
        #expect(try await !core.isHostSyncStatusSampleFresh(active.context))
        try await db.clearOutbox(id: command.id, accountID: id)
        let cleared = try await core.hostSyncStatusSample(accountID: id)
        try await db.setSyncState(SyncStateRow(accountID: id))
        #expect(try await !core.isHostSyncStatusSampleFresh(cleared.context))
        let partial = try await core.hostSyncStatusSample(accountID: id)
        #expect(partial.rescanRequired == .known(true))
        try await core.suspendForBackground()
        try await core.resumeFromBackground(passphrase: h.databasePassphrase)
        #expect(try await !core.isHostSyncStatusSampleFresh(partial.context))
        try await core.suspendForBackground()
    }
}
