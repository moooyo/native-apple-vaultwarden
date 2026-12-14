import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

// MARK: - Fault-Injectable Sync Status Double

private actor SyncStatusFaultDouble:
    VaultSyncServicing,
    VaultEventServicing,
    FileUploadRecoveryServicing
{
    private var eventContinuations: [UUID: AsyncStream<VaultSessionEvent>.Continuation] = [:]

    var syncHandler: (@Sendable (String, Bool) async throws -> SyncOutcome)?
    var pendingChangesHandler: (@Sendable (String) async throws -> [PendingChangeSummary])?
    var fileUploadsHandler: (@Sendable (String) async throws -> [PendingFileUpload])?
    var requiresFullRefreshHandler: (@Sendable (String) async throws -> Bool)?
    var handoffStatusHandler: (@Sendable (String) async throws -> PendingAutoFillHandoffStatus)?
    var drainHandler: (@Sendable (String) async throws -> Int)?

    private(set) var syncCallCount: Int = 0
    private(set) var drainCallCount: Int = 0

    func setSyncHandler(_ handler: (@Sendable (String, Bool) async throws -> SyncOutcome)?) {
        syncHandler = handler
    }

    func setPendingChangesHandler(_ handler: (@Sendable (String) async throws -> [PendingChangeSummary])?) {
        pendingChangesHandler = handler
    }

    func setFileUploadsHandler(_ handler: (@Sendable (String) async throws -> [PendingFileUpload])?) {
        fileUploadsHandler = handler
    }

    func setRequiresFullRefreshHandler(_ handler: (@Sendable (String) async throws -> Bool)?) {
        requiresFullRefreshHandler = handler
    }

    func setHandoffStatusHandler(_ handler: (@Sendable (String) async throws -> PendingAutoFillHandoffStatus)?) {
        handoffStatusHandler = handler
    }

    func setDrainHandler(_ handler: (@Sendable (String) async throws -> Int)?) {
        drainHandler = handler
    }

    func emit(_ event: VaultSessionEvent) {
        for continuation in eventContinuations.values {
            continuation.yield(event)
        }
    }

    func events() async -> AsyncStream<VaultSessionEvent> {
        let id = UUID()
        return AsyncStream { continuation in
            self.eventContinuations[id] = continuation
            continuation.onTermination = { _ in
                Task { await self.removeContinuation(id) }
            }
        }
    }

    private func removeContinuation(_ id: UUID) {
        eventContinuations.removeValue(forKey: id)
    }

    func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome {
        syncCallCount += 1
        if let syncHandler {
            return try await syncHandler(accountID, forceFullSync)
        }
        return SyncOutcome(skippedUnchanged: false, syncedCiphers: 4, syncedFolders: 1, flushedOutboxOperations: 0)
    }

    func pendingChanges(accountID: String) async throws -> [PendingChangeSummary] {
        if let pendingChangesHandler {
            return try await pendingChangesHandler(accountID)
        }
        return []
    }

    func resolveOutboxIssue(accountID: String, outboxID: Int64, action: OutboxResolutionAction) async throws {
        _ = (accountID, outboxID, action)
    }

    func drainPasskeyHandoffs(accountID: String) async throws -> Int {
        drainCallCount += 1
        if let drainHandler {
            return try await drainHandler(accountID)
        }
        return 0
    }

    func pendingAutoFillHandoffStatus(accountID: String) async throws -> PendingAutoFillHandoffStatus {
        if let handoffStatusHandler {
            return try await handoffStatusHandler(accountID)
        }
        return PendingAutoFillHandoffStatus()
    }

    func requiresFullRefresh(accountID: String) async throws -> Bool {
        if let requiresFullRefreshHandler {
            return try await requiresFullRefreshHandler(accountID)
        }
        return false
    }

    func pendingFileUploads(accountID: String) async throws -> [PendingFileUpload] {
        if let fileUploadsHandler {
            return try await fileUploadsHandler(accountID)
        }
        return []
    }

    func resumeFileUpload(accountID: String, jobID: UUID, repromptPassword: String?) async throws {
        _ = (accountID, jobID, repromptPassword)
    }

    func discardFileUpload(accountID: String, jobID: UUID) async throws {
        _ = (accountID, jobID)
    }
}

private enum StatusReadFault: CaseIterable, Sendable {
    case pendingCommands
    case fileUploads
    case rescanState
    case autoFillInbox
}

@MainActor
@Suite("SyncStatus Consistency & Presentation Tests", .timeLimit(.minutes(1)))
struct V5ConsistencyStatusTests {

    @Test("Failing any status read after a clean pull blocks green status and handoff success, and heals via loadOutbox without re-syncing")
    func readFailuresBlockGreenAndHealWithoutResync() async throws {
        let en = Locale(identifier: "en")
        let zh = Locale(identifier: "zh-Hans")

        for fault in StatusReadFault.allCases {
            let double = SyncStatusFaultDouble()
            await double.setDrainHandler { _ in 1 }

            switch fault {
            case .pendingCommands:
                await double.setPendingChangesHandler { _ in throw VaultCoreError.storage("Outbox read failed") }
            case .fileUploads:
                await double.setFileUploadsHandler { _ in throw VaultCoreError.storage("Upload store unreadable") }
            case .rescanState:
                await double.setRequiresFullRefreshHandler { _ in throw VaultCoreError.storage("Sync state unreadable") }
            case .autoFillInbox:
                await double.setHandoffStatusHandler { _ in throw VaultCoreError.storage("Inbox unreadable") }
            }

            let vm = SyncStatusViewModel(core: double)
            _ = try await vm.drainPasskeyHandoffs(accountID: "acct-1", queueSyncAfterImport: true)

            let report = vm.statusReport
            #expect(report.isFullySynchronized == false, "Fault \(fault) must block isFullySynchronized")
            #expect(report.needsAttention == true)
            let badge = SyncStatusPresentation.badge(for: report)
            let settings = SyncStatusPresentation.settingsRow(for: report, errorMessage: vm.errorMessage)
            #expect(badge.tone != .strong)
            #expect(settings.tone != .strong)
            #expect(badge.localizedTitle(locale: en) != "Up to Date")
            #expect(badge.localizedTitle(locale: zh) != "已是最新")
            #expect(SyncStatusPresentation.announcementKey(for: report) != "Up to Date")
            #expect(vm.lastHandoffOutcome != .importedAndSynced(importedCount: 1))
            #expect(vm.lastFullyVerifiedAt == nil)

            // Recovery via read-only loadOutbox restores green without replaying sync or drain.
            await double.setPendingChangesHandler(nil)
            await double.setFileUploadsHandler(nil)
            await double.setRequiresFullRefreshHandler(nil)
            await double.setHandoffStatusHandler(nil)

            let syncsBefore = await double.syncCallCount
            let drainsBefore = await double.drainCallCount

            await vm.loadOutbox(accountID: "acct-1")

            #expect(await double.syncCallCount == syncsBefore)
            #expect(await double.drainCallCount == drainsBefore)
            #expect(vm.statusReport.isFullySynchronized == true)
            #expect(SyncStatusPresentation.badge(for: vm.statusReport).tone == .strong)
            #expect(SyncStatusPresentation.announcementKey(for: vm.statusReport) == "Up to Date")
            #expect(vm.lastHandoffOutcome == .importedAndSynced(importedCount: 1))
            #expect(vm.lastFullyVerifiedAt != nil)
        }
    }

    @Test("Previous backlog stays visible when inbox read fails, preserving conflict headline")
    func previousBacklogStaysVisibleAlongsideReadFailure() async throws {
        let double = SyncStatusFaultDouble()
        let vm = SyncStatusViewModel(core: double)

        _ = try await vm.sync(accountID: "acct-1", forceFullSync: false)
        #expect(vm.statusReport.isFullySynchronized == true)

        let conflictRow = PendingChangeSummary(
            id: 42,
            opType: .update,
            entityType: .cipher,
            entityID: "cipher-1",
            issue: .updateConflict,
            createdAt: Date()
        )
        let uploadJob = PendingFileUpload(
            id: UUID(),
            kind: .attachment,
            state: .ready,
            createdAt: Date(),
            byteCount: 1024,
            isActive: false
        )
        await double.setPendingChangesHandler { _ in [conflictRow] }
        await double.setFileUploadsHandler { _ in [uploadJob] }
        await double.setHandoffStatusHandler { _ in throw VaultCoreError.storage("Inbox read failed") }
        await vm.loadOutbox(accountID: "acct-1")

        #expect(vm.pendingOutbox == [conflictRow])
        #expect(vm.conflictedOutbox == [conflictRow])
        #expect(vm.pendingFileUploads == [uploadJob])
        #expect(vm.statusReport.delivery.conflictCount == 1)
        #expect(vm.statusReport.delivery.pendingFileUploadCount == 1)
        #expect(vm.isAutoFillStatusIndeterminate == true)
        #expect(vm.statusReport.isFullySynchronized == false)
        #expect(vm.statusReport.headline == .needsReview(issueCount: 1))
    }

    @Test("No optimistic green while post-pull status read is still loading")
    func noOptimisticSuccessWhileLoading() async throws {
        let double = SyncStatusFaultDouble()
        let vm = SyncStatusViewModel(core: double)

        _ = try await vm.sync(accountID: "acct-1", forceFullSync: false)
        #expect(vm.statusReport.isFullySynchronized == true)

        let readGate = AsyncGate()
        await double.setPendingChangesHandler { _ in
            await readGate.enterAndWaitForRelease()
            return []
        }

        let secondSync = Task { @MainActor in
            try await vm.sync(accountID: "acct-1", forceFullSync: false)
        }
        await readGate.waitUntilStarted()

        #expect(vm.statusReport.isLoading == true)
        #expect(vm.statusReport.isFullySynchronized == false)
        #expect(SyncStatusPresentation.badge(for: vm.statusReport).titleKey == "Checking Status")
        #expect(SyncStatusPresentation.badge(for: vm.statusReport).tone == .neutral)
        #expect(SyncStatusPresentation.announcementKey(for: vm.statusReport) == nil)

        await readGate.release()
        _ = try await secondSync.value
        #expect(vm.statusReport.isLoading == false)
        #expect(vm.statusReport.isFullySynchronized == true)
    }

    @Test("Separate timestamps for lastAttemptedSyncAt, lastSuccessfulPullAt (lastSyncedAt), and lastFullyVerifiedAt")
    func partialPullNeverAdvancesLastSyncedAt() async throws {
        let double = SyncStatusFaultDouble()
        await double.setSyncHandler { _, _ in
            SyncOutcome(
                skippedUnchanged: false,
                syncedCiphers: 3,
                syncedFolders: 1,
                droppedMessages: ["sends:omitted"]
            )
        }

        let vm = SyncStatusViewModel(core: double)
        _ = try await vm.sync(accountID: "acct-1", forceFullSync: false)

        #expect(vm.statusReport.isFullySynchronized == false)
        #expect(vm.lastAttemptedSyncAt != nil)
        #expect(vm.lastSuccessfulPullAt == nil)
        #expect(vm.lastSyncedAt == nil)
        #expect(vm.lastFullyVerifiedAt == nil)

        // Clean pull while inbox read fails -> advances lastSuccessfulPullAt, NOT lastFullyVerifiedAt.
        await double.setSyncHandler(nil)
        await double.setHandoffStatusHandler { _ in throw VaultCoreError.storage("Inbox unreadable") }
        _ = try await vm.sync(accountID: "acct-1", forceFullSync: false)

        #expect(vm.lastSuccessfulPullAt != nil)
        #expect(vm.lastSyncedAt != nil)
        #expect(vm.lastFullyVerifiedAt == nil)
        #expect(vm.statusReport.isFullySynchronized == false)

        // Healing inbox read verifies full status and sets lastFullyVerifiedAt.
        await double.setHandoffStatusHandler(nil)
        await vm.loadOutbox(accountID: "acct-1")
        #expect(vm.statusReport.isFullySynchronized == true)
        #expect(vm.lastFullyVerifiedAt != nil)
    }

    @Test("Late success from an older overlapping load must not overwrite a newer failure")
    func lateSuccessDoesNotOverwriteNewerFailure() async {
        let double = SyncStatusFaultDouble()
        let slowGate = AsyncGate()
        let callCounter = StatusCallCounter()

        let vm = SyncStatusViewModel(core: double)
        _ = try? await vm.sync(accountID: "acct-1", forceFullSync: false)
        #expect(vm.statusReport.isFullySynchronized == true)

        await double.setPendingChangesHandler { _ in
            let n = await callCounter.next()
            if n == 1 {
                await slowGate.enterAndWaitForRelease()
                return []
            }
            throw VaultCoreError.storage("Newer read failed")
        }

        let olderSlowTask = Task { @MainActor in
            await vm.loadOutbox(accountID: "acct-1")
        }
        await slowGate.waitUntilStarted()

        await vm.loadOutbox(accountID: "acct-1")
        #expect(vm.statusReport.isFullySynchronized == false)
        #expect(vm.statusReadFailed == true)

        await slowGate.release()
        await olderSlowTask.value

        #expect(vm.statusReport.isFullySynchronized == false)
        #expect(vm.statusReadFailed == true)
    }

    @Test("Two-scene observation stays coherent, rejects stale cross-account results, and clears sensitive state on lock")
    func twoSceneObservationAndLockClearing() async throws {
        let double = SyncStatusFaultDouble()
        let sceneA = SyncStatusViewModel(core: double)
        let sceneB = SyncStatusViewModel(core: double)

        let watcherB = Task { await sceneB.observeSyncStatus(accountID: "acct-1") }
        defer { watcherB.cancel() }
        try await Task.sleep(for: .milliseconds(25))

        await double.setRequiresFullRefreshHandler { _ in throw VaultCoreError.storage("Transient read failure") }
        let outcome = SyncOutcome(skippedUnchanged: false, syncedCiphers: 2, syncedFolders: 1)
        await double.emit(.syncCompleted(accountID: "acct-1", outcome: outcome))
        try await Task.sleep(for: .milliseconds(40))

        #expect(sceneB.lastOutcome == outcome)
        #expect(sceneB.statusReport.isFullySynchronized == false)
        #expect(sceneB.statusReadFailed == true)

        await double.setRequiresFullRefreshHandler(nil)
        await double.emit(.vaultChanged(accountID: "acct-1"))
        try await Task.sleep(for: .milliseconds(40))
        #expect(sceneB.statusReport.isFullySynchronized == true)

        // Switching accounts wipes prior account state completely.
        _ = try await sceneA.sync(accountID: "acct-1", forceFullSync: false)
        #expect(sceneA.statusReport.isFullySynchronized == true)
        await sceneA.loadOutbox(accountID: "acct-2")
        #expect(sceneA.activeAccountID == "acct-2")
        #expect(sceneA.lastOutcome == nil)
        #expect(sceneA.lastSuccessfulPullAt == nil)
        #expect(sceneA.lastFullyVerifiedAt == nil)
        #expect(sceneA.statusReport.isFullySynchronized == false)

        // Locking acct-1 clears Scene B completely.
        await double.emit(.locked(accountID: "acct-1"))
        await watcherB.value
        #expect(sceneB.activeAccountID == nil)
        #expect(sceneB.lastOutcome == nil)
        #expect(sceneB.lastFullyVerifiedAt == nil)
        #expect(sceneB.pendingOutbox.isEmpty)
        #expect(sceneB.statusReport.isFullySynchronized == false)
    }

    @Test("Status reducer aggregation stays linear and exact across large pending queues")
    func linearAggregationAcrossLargeQueue() {
        let count = 2_000
        let now = Date()
        var rows: [PendingChangeSummary] = []
        rows.reserveCapacity(count)
        for i in 1...count {
            let entityID = "entity-\(i % 250)"
            rows.append(
                PendingChangeSummary(
                    id: Int64(i),
                    opType: .update,
                    entityType: .cipher,
                    entityID: entityID,
                    issue: nil,
                    createdAt: now,
                    attemptState: .queued
                )
            )
        }

        let report = SyncStatusReport.reduce(
            SyncStatusReportInput(
                lastOutcome: SyncOutcome(skippedUnchanged: true),
                pendingCommands: rows
            )
        )

        #expect(report.delivery.totalPendingOutboxCount == count)
        #expect(report.delivery.readyToSendCount == 250)
        #expect(report.delivery.waitingOnPrerequisiteCount == count - 250)
        #expect(report.isFullySynchronized == false)
    }

    @Test("Preserved sync status presentation strings are localized in EN and zh-Hans")
    func enAndZhHansLocalizationCoverage() {
        let en = Locale(identifier: "en")
        let zh = Locale(identifier: "zh-Hans")

        let keys = [
            "Attention Needed",
            "Partial Sync",
            "Refresh Required",
            "Waiting to Sync",
            "Checking Status",
            "Not Verified",
            "Up to Date",
            "Sync failed",
            "Checking status…",
            "Not yet synced in this session",
            "Synced",
            "Checking pending local changes…",
            "Unable to verify pending local changes.",
            "Unable to read staged AutoFill saves. Verify storage availability and try importing again.",
        ]

        for key in keys {
            let enText = VaultSharedStrings.localized(key, locale: en)
            let zhText = VaultSharedStrings.localized(key, locale: zh)
            #expect(!enText.isEmpty, "Missing EN localization for \(key)")
            #expect(!zhText.isEmpty, "Missing zh-Hans localization for \(key)")
            #expect(zhText != enText, "zh-Hans localization must differ from EN for \(key)")
        }

        #expect(SyncStatusPresentation.syncNowShortcutKey == "r")
    }
}

private actor StatusCallCounter {
    private var count = 0

    func next() -> Int {
        count += 1
        return count
    }
}
