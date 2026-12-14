import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

private actor R20R24Double:
    VaultSyncServicing,
    VaultEventServicing,
    ProjectionHealthServicing,
    FileUploadRecoveryServicing
{
    private var continuations: [UUID: AsyncStream<VaultSessionEvent>.Continuation] = [:]
    var syncHandler: (@Sendable (String, Bool) async throws -> SyncOutcome)?

    func setSyncHandler(_ handler: (@Sendable (String, Bool) async throws -> SyncOutcome)?) {
        syncHandler = handler
    }

    func emit(_ event: VaultSessionEvent) {
        for c in continuations.values { c.yield(event) }
    }

    func events() async -> AsyncStream<VaultSessionEvent> {
        let id = UUID()
        return AsyncStream { continuation in
            continuations[id] = continuation
            continuation.onTermination = { _ in
                Task { await self.removeContinuation(id) }
            }
        }
    }

    private func removeContinuation(_ id: UUID) {
        continuations.removeValue(forKey: id)
    }

    func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome {
        if let syncHandler { return try await syncHandler(accountID, forceFullSync) }
        return SyncOutcome(skippedUnchanged: false, syncedCiphers: 3, syncedFolders: 1)
    }

    func pendingChanges(accountID: String) async throws -> [PendingChangeSummary] { [] }
    func resolveOutboxIssue(accountID: String, outboxID: Int64, action: OutboxResolutionAction) async throws {}
    func drainPasskeyHandoffs(accountID: String) async throws -> Int { 0 }
    func pendingAutoFillHandoffStatus(accountID: String) async throws -> PendingAutoFillHandoffStatus { PendingAutoFillHandoffStatus() }
    func projectionHealth(accountID: String) async throws -> ProjectionHealth { ProjectionHealth(snapshotPending: false, suggestionsPending: false) }
    func pendingFileUploads(accountID: String) async throws -> [PendingFileUpload] { [] }
    func resumeFileUpload(accountID: String, jobID: UUID, repromptPassword: String?) async throws {}
    func discardFileUpload(accountID: String, jobID: UUID) async throws {}
}

@MainActor
@Suite("Option C Stage 3: R20/R24 sync status execution ordering and incremental isolation")
struct OptionCStatusIsolationTests {
    @Test("R20: retry after failure never flashes green while in flight, and late older success cannot overwrite newer failure")
    func r20RetryNeverFlashesGreenAndLateSuccessIsFenced() async throws {
        let double = R20R24Double()
        let vm = SyncStatusViewModel(core: double)

        // Establish initial verified green.
        _ = try await vm.sync(accountID: "acct-1")
        #expect(vm.statusReport.isFullySynchronized == true)

        // Next sync fails.
        await double.setSyncHandler { _, _ in throw VaultCoreError.offline }
        await #expect(throws: VaultCoreError.offline) {
            _ = try await vm.sync(accountID: "acct-1")
        }
        #expect(vm.lastSyncAttemptFailed == true)
        #expect(vm.statusReport.isFullySynchronized == false)

        // Start retry A and pause mid-flight: MUST NOT flash green while in flight!
        let aEntered = AsyncStream<Void>.makeStream()
        let aRelease = AsyncStream<Void>.makeStream()
        await double.setSyncHandler { _, _ in
            aEntered.continuation.finish()
            for await _ in aRelease.stream { break }
            return SyncOutcome(skippedUnchanged: false, syncedCiphers: 5, syncedFolders: 1)
        }
        let taskA = Task { @MainActor in try await vm.sync(accountID: "acct-1") }
        for await _ in aEntered.stream { break }
        #expect(vm.isSyncing == true)
        #expect(vm.statusReport.isFullySynchronized == false)

        // Start newer request B which fails immediately while A is still paused.
        await double.setSyncHandler { _, _ in throw VaultCoreError.network(statusCode: 503, message: "Unavailable") }
        await #expect(throws: VaultCoreError.self) {
            _ = try await vm.sync(accountID: "acct-1")
        }
        #expect(vm.lastSyncAttemptFailed == true)
        #expect(vm.statusReport.headline == .syncFailed)

        // Now let older request A succeed late: MUST NOT clear B's failure or claim green!
        aRelease.continuation.finish()
        _ = try await taskA.value
        #expect(vm.lastSyncAttemptFailed == true)
        #expect(vm.statusReport.headline == .syncFailed)
        #expect(vm.statusReport.isFullySynchronized == false)
        #expect(vm.isSyncing == false)
    }

    @Test("R24: single-item incremental push never advances lastSuccessfulPullAt, certifies unverified account, or clears broader failure")
    func r24IncrementalPushDoesNotCertifyFullPull() async throws {
        let double = R20R24Double()
        let vm = SyncStatusViewModel(core: double)
        let watcher = Task { await vm.observeSyncStatus(accountID: "acct-1") }
        defer { watcher.cancel() }
        try await Task.sleep(for: .milliseconds(25))

        // 1. Account has never completed a full sync -> incremental push must NOT advance lastSuccessfulPullAt or go green.
        await double.emit(.syncCompleted(
            accountID: "acct-1",
            outcome: SyncOutcome(skippedUnchanged: false, syncedCiphers: 1, isIncremental: true)
        ))
        try await Task.sleep(for: .milliseconds(40))
        #expect(vm.lastSuccessfulPullAt == nil)
        #expect(vm.lastOutcome == nil)
        #expect(vm.statusReport.isFullySynchronized == false)

        // 2. Full sync fails -> incremental push must NOT clear the failure.
        await double.setSyncHandler { _, _ in throw VaultCoreError.offline }
        await #expect(throws: VaultCoreError.offline) {
            _ = try await vm.sync(accountID: "acct-1")
        }
        #expect(vm.lastSyncAttemptFailed == true)

        await double.emit(.syncCompleted(
            accountID: "acct-1",
            outcome: SyncOutcome(skippedUnchanged: false, syncedCiphers: 1, isIncremental: true)
        ))
        try await Task.sleep(for: .milliseconds(40))
        #expect(vm.lastSyncAttemptFailed == true)
        #expect(vm.lastSuccessfulPullAt == nil)
        #expect(vm.statusReport.isFullySynchronized == false)
    }
}
