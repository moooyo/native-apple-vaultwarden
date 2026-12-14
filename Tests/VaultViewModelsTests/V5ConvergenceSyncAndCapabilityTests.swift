import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

// MARK: - Narrow Capability Test Doubles (Zero VaultCoreServicing Boilerplate)

/// Minimal `SyncStatusViewModel` test double conforming ONLY to narrow sync/status capabilities.
private actor NarrowSyncStatusDouble:
    VaultSyncServicing,
    VaultEventServicing,
    ProjectionHealthServicing,
    FileUploadRecoveryServicing,
    SearchRecoveryServicing
{
    private var eventContinuations: [UUID: AsyncStream<VaultSessionEvent>.Continuation] = [:]

    var pendingRowsByAccount: [String: [PendingChangeSummary]] = [:]
    var projectionHealthByAccount: [String: ProjectionHealth] = [:]
    var searchStatusByAccount: [String: SearchIndexStatus] = [:]
    var handoffStatusByAccount: [String: PendingAutoFillHandoffStatus] = [:]
    var syncHandler: (@Sendable (String, Bool) async throws -> SyncOutcome)?
    var drainHandler: (@Sendable (String) async throws -> Int)?
    var retrySearchHandler: (@Sendable (String) async throws -> Void)?

    private(set) var syncCalls: [(accountID: String, forceFullSync: Bool)] = []
    private(set) var retrySearchCalls: [String] = []

    func setPendingRows(_ rows: [PendingChangeSummary], for accountID: String) {
        pendingRowsByAccount[accountID] = rows
    }

    func setProjectionHealth(_ health: ProjectionHealth, for accountID: String) {
        projectionHealthByAccount[accountID] = health
    }

    func setSearchStatus(_ status: SearchIndexStatus, for accountID: String) {
        searchStatusByAccount[accountID] = status
    }

    func setSyncHandler(_ handler: (@Sendable (String, Bool) async throws -> SyncOutcome)?) {
        syncHandler = handler
    }

    func setDrainHandler(_ handler: (@Sendable (String) async throws -> Int)?) {
        drainHandler = handler
    }

    func setRetrySearchHandler(_ handler: (@Sendable (String) async throws -> Void)?) {
        retrySearchHandler = handler
    }

    func emit(_ event: VaultSessionEvent) {
        for continuation in eventContinuations.values {
            continuation.yield(event)
        }
    }

    // VaultEventServicing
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

    // VaultSyncServicing
    func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome {
        syncCalls.append((accountID: accountID, forceFullSync: forceFullSync))
        if let syncHandler {
            return try await syncHandler(accountID, forceFullSync)
        }
        return SyncOutcome(skippedUnchanged: true)
    }

    func pendingChanges(accountID: String) async throws -> [PendingChangeSummary] {
        pendingRowsByAccount[accountID] ?? []
    }

    func resolveOutboxIssue(accountID: String, outboxID: Int64, action: OutboxResolutionAction) async throws {
        _ = action
        pendingRowsByAccount[accountID]?.removeAll { $0.id == outboxID }
    }

    func drainPasskeyHandoffs(accountID: String) async throws -> Int {
        if let drainHandler {
            return try await drainHandler(accountID)
        }
        return 0
    }

    func pendingAutoFillHandoffStatus(accountID: String) async throws -> PendingAutoFillHandoffStatus {
        handoffStatusByAccount[accountID] ?? PendingAutoFillHandoffStatus()
    }

    // ProjectionHealthServicing
    func projectionHealth(accountID: String) async throws -> ProjectionHealth {
        projectionHealthByAccount[accountID]
            ?? ProjectionHealth(snapshotPending: false, suggestionsPending: false, requiresFullRefresh: false)
    }

    // FileUploadRecoveryServicing
    func pendingFileUploads(accountID: String) async throws -> [PendingFileUpload] {
        _ = accountID
        return []
    }

    func resumeFileUpload(accountID: String, jobID: UUID, repromptPassword: String?) async throws {
        _ = (accountID, jobID, repromptPassword)
    }

    func discardFileUpload(accountID: String, jobID: UUID) async throws {
        _ = (accountID, jobID)
    }

    // SearchRecoveryServicing
    func interactiveVaultOverview(accountID: String) async throws -> VaultOverview {
        VaultOverview(accountID: accountID)
    }

    func interactiveSummaries(accountID: String, request: SummaryQueryRequest) async throws -> InteractiveSummaryPage {
        _ = (accountID, request)
        return InteractiveSummaryPage(page: SummaryPageResponse(items: []), status: .ready)
    }

    func searchIndexStatus(accountID: String) async throws -> SearchIndexStatus {
        searchStatusByAccount[accountID] ?? .ready
    }

    func retrySearchIndex(accountID: String) async throws {
        retrySearchCalls.append(accountID)
        if let retrySearchHandler {
            try await retrySearchHandler(accountID)
        } else {
            searchStatusByAccount[accountID] = .rebuilding(completed: 0, total: 10)
        }
    }
}

/// Minimal `VaultListViewModel` test double conforming ONLY to `VaultListServicing` & `SearchRecoveryServicing`.
private actor NarrowVaultListDouble: VaultListServicing, SearchRecoveryServicing {
    var summaries: [CipherSummary] = []
    var searchStatus: SearchIndexStatus = .ready
    private(set) var archivedIDs: [String] = []
    private(set) var retryCalls: [String] = []

    func setSummaries(_ items: [CipherSummary]) {
        summaries = items
    }

    func setSearchStatus(_ status: SearchIndexStatus) {
        searchStatus = status
    }

    func vaultOverview(accountID: String) async throws -> VaultOverview {
        VaultOverview(accountID: accountID, totalActiveCount: summaries.count)
    }

    func querySummaries(accountID: String, request: SummaryQueryRequest) async throws -> SummaryPageResponse {
        _ = (accountID, request)
        return SummaryPageResponse(items: summaries, totalMatchedCount: summaries.count)
    }

    func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView {
        _ = (accountID, cipherID)
        throw VaultCoreError.invalidInput("Not needed in narrow list test.")
    }

    func patchCipher(accountID: String, patch: CipherPatch) async throws -> CipherSummary {
        CipherSummary(
            id: patch.cipherID,
            accountID: accountID,
            type: .login,
            name: patch.name ?? "Updated",
            favorite: patch.favorite ?? false,
            revisionDate: Date()
        )
    }

    func trashCipher(accountID: String, cipherID: String) async throws { _ = (accountID, cipherID) }
    func restoreCipher(accountID: String, cipherID: String) async throws { _ = (accountID, cipherID) }
    func archiveCipher(accountID: String, cipherID: String) async throws {
        _ = accountID
        archivedIDs.append(cipherID)
        summaries.removeAll { $0.id == cipherID }
    }
    func unarchiveCipher(accountID: String, cipherID: String) async throws { _ = (accountID, cipherID) }
    func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws { _ = (accountID, cipherID) }
    func emptyTrash(accountID: String) async throws -> Int { _ = accountID; return 0 }
    func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        FolderSummary(id: "f-1", accountID: accountID, name: name)
    }
    func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary {
        FolderSummary(id: folderID, accountID: accountID, name: name)
    }
    func deleteFolder(accountID: String, folderID: String) async throws { _ = (accountID, folderID) }

    func interactiveVaultOverview(accountID: String) async throws -> VaultOverview {
        try await vaultOverview(accountID: accountID)
    }

    func interactiveSummaries(accountID: String, request: SummaryQueryRequest) async throws -> InteractiveSummaryPage {
        _ = accountID
        if searchStatus != .ready && request.searchQuery != nil {
            return InteractiveSummaryPage(
                page: SummaryPageResponse(items: [], totalMatchedCount: 0, isSearchResult: true),
                status: searchStatus
            )
        }
        return InteractiveSummaryPage(
            page: SummaryPageResponse(items: summaries, totalMatchedCount: summaries.count),
            status: searchStatus
        )
    }

    func searchIndexStatus(accountID: String) async throws -> SearchIndexStatus {
        _ = accountID
        return searchStatus
    }

    func retrySearchIndex(accountID: String) async throws {
        retryCalls.append(accountID)
        searchStatus = .ready
    }
}

private actor NarrowCodesDouble: CodesServicing {
    func querySummaries(accountID: String, request: SummaryQueryRequest) async throws -> SummaryPageResponse {
        _ = request
        return SummaryPageResponse(items: [
            CipherSummary(id: "c1", accountID: accountID, type: .login, name: "GitHub", hasTOTP: true, revisionDate: Date())
        ])
    }

    func activeTOTPCodes(accountID: String, at: Date) async throws -> [TOTPCodeSnapshot] {
        _ = (accountID, at)
        return [TOTPCodeSnapshot(cipherID: "c1", code: "654321", secondsRemaining: 20, period: 30)]
    }
}

private actor NarrowUnlockDouble: VaultUnlockServicing {
    func unlockWithMasterPassword(accountID: String, password: String) async throws -> AccountInfo {
        guard password == "correct" else { throw VaultCoreError.invalidCredentials }
        return AccountInfo(
            id: accountID,
            email: "user@example.com",
            serverURL: "https://vault.example.com",
            kdfType: .argon2id,
            kdfIterations: 3,
            isActive: true,
            isUnlocked: true,
            biometricEnabled: false,
            isKdfBelowRecommendation: false
        )
    }

    func unlockWithBiometrics(accountID: String, reason: String) async throws -> AccountInfo {
        _ = (accountID, reason)
        throw VaultCoreError.biometricUnavailable
    }
}

private actor NarrowAuditDouble: VaultAuditServicing {
    func healthReport(accountID: String) async throws -> VaultHealthReport {
        VaultHealthReport(
            accountID: accountID,
            scannedLoginCount: 1,
            weakFindings: [],
            reusedGroups: [],
            insecureURLFindings: [],
            legacyUserKeyedCount: 0,
            generatedAt: Date(),
            missingTwoFactorItems: [],
            expiringCardItems: []
        )
    }

    func upgradeLegacyCipherKeys(accountID: String) async throws -> CipherKeyUpgradeSummary {
        _ = accountID
        return CipherKeyUpgradeSummary(upgradedCount: 0, skippedCount: 0, stoppedEarly: false)
    }
}

private actor NarrowGeneratorHistoryDouble: GeneratorHistoryServicing {
    private var entries: [GeneratorHistoryItem] = []

    func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem] {
        _ = accountID
        return entries
    }

    func recordGeneratedSecret(accountID: String, value: String) async throws {
        _ = accountID
        entries.insert(GeneratorHistoryItem(value: value), at: 0)
    }

    func clearGeneratorHistory(accountID: String) async throws {
        _ = accountID
        entries.removeAll()
    }
}

// MARK: - V5 Convergence D/G Tests

@MainActor
@Suite("V5Convergence — Separate Sync Outcomes & Narrow Capabilities (D/G)")
struct V5ConvergenceSyncAndCapabilityTests {

    @Test("Partial pull is never reported as fully synchronized, and missing watermark survives relaunch")
    func partialPullAndRelaunchRefreshRequired() async throws {
        let double = NarrowSyncStatusDouble()
        await double.setProjectionHealth(
            ProjectionHealth(snapshotPending: false, suggestionsPending: false, requiresFullRefresh: true),
            for: "acct-1"
        )

        // 1. Fresh relaunch: lastOutcome is nil, durable requiresFullRefresh is true.
        let relaunchedVM = SyncStatusViewModel(core: double)
        await relaunchedVM.loadOutbox(accountID: "acct-1")

        #expect(relaunchedVM.lastOutcome == nil)
        #expect(relaunchedVM.statusReport.pull == .refreshRequired)
        #expect(relaunchedVM.hasPartialPull == true)
        #expect(relaunchedVM.statusReport.isFullySynchronized == false)
        #expect(relaunchedVM.statusReport.needsAttention == true)

        // 2. Partial pull during session (droppedMessages non-empty -> SyncOutcome.partialPull == true).
        await double.setSyncHandler { _, _ in
            SyncOutcome(
                skippedUnchanged: false,
                syncedCiphers: 7,
                syncedFolders: 2,
                flushedOutboxOperations: 0,
                deliveryInterrupted: false,
                droppedMessages: ["ciphers:1"]
            )
        }
        let partialOutcome = try await relaunchedVM.sync(accountID: "acct-1", forceFullSync: false)
        #expect(partialOutcome.partialPull == true)
        #expect(relaunchedVM.statusReport.pull == .partial(syncedCiphers: 7, syncedFolders: 2, droppedCount: 1))
        #expect(relaunchedVM.hasPartialPull == true)
        #expect(relaunchedVM.statusReport.isFullySynchronized == false)
        #expect(relaunchedVM.statusReport.needsAttention == true)

        // 3. Subsequent clean full sync clears requiresFullRefresh and reports fully synchronized.
        await double.setSyncHandler { accountID, _ in
            await double.setProjectionHealth(
                ProjectionHealth(snapshotPending: false, suggestionsPending: false, requiresFullRefresh: false),
                for: accountID
            )
            return SyncOutcome(
                skippedUnchanged: false,
                syncedCiphers: 8,
                syncedFolders: 2,
                flushedOutboxOperations: 0,
                deliveryInterrupted: false,
                droppedMessages: []
            )
        }
        _ = try await relaunchedVM.sync(accountID: "acct-1", forceFullSync: true)
        #expect(relaunchedVM.statusReport.pull == .completed(syncedCiphers: 8, syncedFolders: 2, deletedCiphers: 0))
        #expect(relaunchedVM.hasPartialPull == false)
        #expect(relaunchedVM.statusReport.isFullySynchronized == true)
        #expect(relaunchedVM.statusReport.needsAttention == false)
    }

    @Test("Pull succeeded + delivery interrupted reports both outcomes and never claims synced")
    func pullSucceededDeliveryInterrupted() async throws {
        let double = NarrowSyncStatusDouble()
        let remaining = [
            PendingChangeSummary(
                id: 10,
                opType: .update,
                entityType: .cipher,
                entityID: "item-1",
                issue: nil,
                createdAt: Date(),
                attemptState: .retryScheduled,
                attemptCount: 2,
                retryAt: Date().addingTimeInterval(60)
            ),
            PendingChangeSummary(
                id: 11,
                opType: .create,
                entityType: .cipher,
                entityID: "item-2",
                issue: nil,
                createdAt: Date(),
                attemptState: .queued,
                attemptCount: 0,
                retryAt: nil
            ),
        ]

        await double.setDrainHandler { accountID in
            await double.setPendingRows(remaining, for: accountID)
            return 1
        }
        await double.setSyncHandler { accountID, _ in
            await double.setPendingRows(remaining, for: accountID)
            return SyncOutcome(
                skippedUnchanged: false,
                syncedCiphers: 5,
                syncedFolders: 1,
                flushedOutboxOperations: 1,
                deliveryInterrupted: true,
                droppedMessages: []
            )
        }

        let vm = SyncStatusViewModel(core: double)
        _ = try await vm.drainPasskeyHandoffs(accountID: "acct-1", queueSyncAfterImport: true)

        let report = vm.statusReport
        #expect(report.pull == .completed(syncedCiphers: 5, syncedFolders: 1, deletedCiphers: 0))
        #expect(report.delivery.interrupted == true)
        #expect(report.delivery.flushedCount == 1)
        #expect(report.delivery.totalPendingOutboxCount == 2)
        #expect(report.delivery.waitingForRetryCount == 1)
        #expect(report.delivery.readyToSendCount == 1)
        #expect(report.isFullySynchronized == false)
        #expect(report.needsAttention == true)
        #expect(vm.isDeliveryInterrupted == true)
        #expect(vm.lastHandoffOutcome == .importedPendingSync(importedCount: 1, queuedOutboxCount: 2))
    }

    @Test("Pending delivery reasons distinguish ready, retry timer, prerequisite, unknown result, conflict, key change, and rejection")
    func pendingDeliveryReasonsDistinguished() async {
        let double = NarrowSyncStatusDouble()
        let retrySoon = Date().addingTimeInterval(30)
        let retryLater = Date().addingTimeInterval(120)

        let rows: [PendingChangeSummary] = [
            PendingChangeSummary(id: 1, opType: .create, entityType: .cipher, entityID: "e-ready", issue: nil, createdAt: Date(), attemptState: .queued),
            PendingChangeSummary(id: 2, opType: .update, entityType: .cipher, entityID: "e-ready", issue: nil, createdAt: Date(), attemptState: .queued),
            PendingChangeSummary(id: 3, opType: .update, entityType: .cipher, entityID: "e-retry-1", issue: nil, createdAt: Date(), attemptState: .retryScheduled, attemptCount: 1, retryAt: retryLater),
            PendingChangeSummary(id: 4, opType: .delete, entityType: .cipher, entityID: "e-retry-2", issue: nil, createdAt: Date(), attemptState: .retryScheduled, attemptCount: 2, retryAt: retrySoon),
            PendingChangeSummary(id: 5, opType: .update, entityType: .folder, entityID: "e-blocked", issue: nil, createdAt: Date(), attemptState: .blocked),
            PendingChangeSummary(id: 6, opType: .create, entityType: .cipher, entityID: "e-uncertain", issue: .unconfirmedCreate, createdAt: Date()),
            PendingChangeSummary(id: 7, opType: .update, entityType: .cipher, entityID: "e-conflict", issue: .updateConflict, createdAt: Date()),
            PendingChangeSummary(id: 8, opType: .update, entityType: .cipher, entityID: "e-key", issue: .accountKeyChanged, createdAt: Date()),
            PendingChangeSummary(id: 9, opType: .update, entityType: .cipher, entityID: "e-rejected", issue: .validationRejected, createdAt: Date()),
            PendingChangeSummary(id: 10, opType: .create, entityType: .cipher, entityID: "e-inflight", issue: .unconfirmedCreate, createdAt: Date(), attemptState: .inFlight),
        ]

        await double.setPendingRows(rows, for: "acct-1")
        let vm = SyncStatusViewModel(core: double)
        await vm.loadOutbox(accountID: "acct-1")

        #expect(vm.pendingReason(for: rows[0]) == .readyToSend)
        #expect(vm.pendingReason(for: rows[1]) == .waitingOnPrerequisite)
        #expect(vm.pendingReason(for: rows[2]) == .waitingForRetryTime(retryLater))
        #expect(vm.pendingReason(for: rows[3]) == .waitingForRetryTime(retrySoon))
        #expect(vm.pendingReason(for: rows[4]) == .waitingOnPrerequisite)
        #expect(vm.pendingReason(for: rows[5]) == .unknownResultNeedsVerification)
        #expect(vm.pendingReason(for: rows[6]) == .needsConflictReview)
        #expect(vm.pendingReason(for: rows[7]) == .blockedByAccountKeyChange)
        #expect(vm.pendingReason(for: rows[8]) == .blockedByPermissionOrValidation)
        #expect(vm.pendingReason(for: rows[9]) == .inFlight)

        let delivery = vm.statusReport.delivery
        #expect(delivery.readyToSendCount == 1)
        #expect(delivery.waitingOnPrerequisiteCount == 2)
        #expect(delivery.waitingForRetryCount == 2)
        #expect(delivery.earliestRetryAt == retrySoon)
        #expect(delivery.uncertainCount == 1)
        #expect(delivery.conflictCount == 1)
        #expect(delivery.keyChangedCount == 1)
        #expect(delivery.rejectedCount == 1)
        #expect(delivery.inFlightCount == 1)
        #expect(delivery.totalPendingOutboxCount == 10)
    }

    @Test("Delivery confirmed with local publication behind separates local repair and retries only search index")
    func publicationLagSeparatedAndTargetedSearchRetry() async throws {
        let double = NarrowSyncStatusDouble()
        await double.setProjectionHealth(
            ProjectionHealth(snapshotPending: true, suggestionsPending: true, requiresFullRefresh: false),
            for: "acct-1"
        )
        await double.setSearchStatus(.unavailable, for: "acct-1")
        await double.setSyncHandler { _, _ in
            SyncOutcome(skippedUnchanged: false, syncedCiphers: 3, syncedFolders: 1, flushedOutboxOperations: 2)
        }

        let vm = SyncStatusViewModel(core: double)
        _ = try await vm.sync(accountID: "acct-1")

        let report = vm.statusReport
        #expect(report.pull == .completed(syncedCiphers: 3, syncedFolders: 1, deletedCiphers: 0))
        #expect(report.delivery.isConfirmed == true)
        #expect(report.delivery.flushedCount == 2)
        #expect(report.publication.autoFillSnapshotPending == true)
        #expect(report.publication.systemSuggestionsPending == true)
        #expect(report.publication.searchIndexStatus == .unavailable)
        #expect(report.publication.canRetrySearchOnly == true)
        #expect(report.isFullySynchronized == false)
        #expect(report.needsAttention == true)

        // Retrying search index must only invoke retrySearchIndex and never trigger another server sync.
        let syncCountBefore = await double.syncCalls.count
        await vm.retrySearchIndex(accountID: "acct-1")
        #expect(await double.syncCalls.count == syncCountBefore)
        #expect(await double.retrySearchCalls == ["acct-1"])
        #expect(vm.searchIndexStatus == .rebuilding(completed: 0, total: 10))
        #expect(vm.statusReport.publication.hasAnyLag == true)
        #expect(vm.statusReport.isFullySynchronized == false)
    }

    @Test("Second window updates on syncCompleted and account switch fences stale sync outcomes")
    func multiWindowObservationAndAccountSwitchFencing() async throws {
        let double = NarrowSyncStatusDouble()
        let vmWindowB = SyncStatusViewModel(core: double)
        let watcher = Task { await vmWindowB.observeSyncStatus(accountID: "acct-1") }
        defer { watcher.cancel() }

        // Allow subscription to attach.
        try await Task.sleep(for: .milliseconds(25))

        // Event for another account must be ignored.
        await double.emit(.syncCompleted(
            accountID: "acct-2",
            outcome: SyncOutcome(syncedCiphers: 99, droppedMessages: ["other:1"])
        ))
        try await Task.sleep(for: .milliseconds(25))
        #expect(vmWindowB.lastOutcome == nil)

        // Event for matching account updates second window truthfully.
        let outcome = SyncOutcome(syncedCiphers: 4, syncedFolders: 1, deliveryInterrupted: true)
        await double.emit(.syncCompleted(accountID: "acct-1", outcome: outcome))
        try await Task.sleep(for: .milliseconds(40))
        #expect(vmWindowB.lastOutcome == outcome)
        #expect(vmWindowB.isDeliveryInterrupted == true)

        // Account switch while a sync is in flight must fence stale completion.
        let gate = AsyncGate()
        await double.setSyncHandler { accountID, _ in
            if accountID == "acct-1" {
                await gate.enterAndWaitForRelease()
                return SyncOutcome(syncedCiphers: 50, droppedMessages: ["stale:1"])
            }
            return SyncOutcome(skippedUnchanged: true)
        }

        let vm = SyncStatusViewModel(core: double)
        let staleSync = Task { @MainActor in
            try await vm.sync(accountID: "acct-1")
        }
        await gate.waitUntilStarted()

        // Switch to acct-2 before acct-1 finishes.
        await vm.loadOutbox(accountID: "acct-2")
        #expect(vm.lastOutcome == nil)

        await gate.release()
        _ = try await staleSync.value
        #expect(vm.lastOutcome == nil)
        #expect(vm.hasPartialPull == false)

        await double.emit(.locked(accountID: "acct-1"))
        await watcher.value
        #expect(vmWindowB.lastOutcome == nil)
    }

    @Test("Narrow capability ViewModels operate without VaultCoreServicing")
    func narrowCapabilityViewModelsWorkWithoutFullCore() async throws {
        // VaultListViewModel via VaultListServicing + SearchRecoveryServicing
        let listDouble = NarrowVaultListDouble()
        await listDouble.setSummaries([
            CipherSummary(id: "i1", accountID: "acct-1", type: .login, name: "Alpha", revisionDate: Date()),
            CipherSummary(id: "i2", accountID: "acct-1", type: .secureNote, name: "Beta", revisionDate: Date()),
        ])
        await listDouble.setSearchStatus(.unavailable)
        let listVM = VaultListViewModel(service: listDouble)
        await listVM.load(accountID: "acct-1")
        #expect(listVM.summaries.count == 2)
        #expect(listVM.searchIndexStatus == .unavailable)
        await listVM.retrySearchIndex(accountID: "acct-1")
        #expect(await listDouble.retryCalls == ["acct-1"])
        #expect(listVM.searchIndexStatus == .ready)
        try await listVM.archiveCipher(accountID: "acct-1", cipherID: "i1")
        #expect(await listDouble.archivedIDs == ["i1"])
        #expect(listVM.summaries.count == 1)

        // CodesViewModel via CodesServicing
        let codesVM = CodesViewModel(service: NarrowCodesDouble())
        await codesVM.load(accountID: "acct-1", at: Date(timeIntervalSince1970: 1_700_000_000))
        #expect(codesVM.entries.count == 1)
        #expect(codesVM.entries[0].snapshot.code == "654321")

        // UnlockViewModel via VaultUnlockServicing
        let lockedAccount = AccountInfo(
            id: "acct-1",
            email: "user@example.com",
            serverURL: "https://vault.example.com",
            kdfType: .argon2id,
            kdfIterations: 3,
            isActive: true,
            isUnlocked: false,
            biometricEnabled: false,
            isKdfBelowRecommendation: false
        )
        let unlockVM = UnlockViewModel(service: NarrowUnlockDouble(), account: lockedAccount)
        unlockVM.password = "correct"
        let unlocked = await unlockVM.unlockWithPassword()
        #expect(unlocked?.isUnlocked == true)

        // AuditViewModel via VaultAuditServicing
        let auditVM = AuditViewModel(service: NarrowAuditDouble())
        let health = await auditVM.runAudit(accountID: "acct-1")
        #expect(health?.overallSeverity == .good)

        // GeneratorViewModel via GeneratorHistoryServicing
        let genVM = GeneratorViewModel(historyService: NarrowGeneratorHistoryDouble())
        await genVM.recordSecret("s3cr3t!", accountID: "acct-1")
        #expect(genVM.history.count == 1)
    }

    @Test("Product-facing D/G status strings are localized in both EN and zh-Hans")
    func enAndZhHansLocalizationCoverage() {
        let keys = [
            "Partial Sync",
            "Refresh Required",
            "Updating Device",
            "Up to Date",
            "Some server data could not be confirmed in a previous sync. Permitted local data was kept. Run Full Sync to refresh.",
            "Server data is up to date.",
            "Permitted local data was retained. Retry sync to refresh missing records.",
            "Delivery interrupted before all local changes could be confirmed.",
            "On-Device Data",
            "Local Repair Needed",
            "Updating Locally",
            "Server changes are confirmed, but derived data on this device is still catching up.",
            "Local search index is unavailable and needs repair.",
            "Retry Search Index",
            "Checking server for earlier creation",
            "Saved on this device · Ready to send",
            "Waiting on an earlier change",
            "Unknown server result · Sync to verify",
            "Needs review · Conflict with server",
            "Sign-in or review required · Encryption key changed",
            "Blocked · Rejected by server or permission",
            "Ready to Send",
            "Waiting for Retry",
            "Waiting on Prerequisite",
            "Unknown Result",
            "Key Changed",
            "Rejected by Server",
            "Delivery interrupted",
            "Partial sync · Retry needed",
        ]

        let enLocale = Locale(identifier: "en")
        let zhLocale = Locale(identifier: "zh-Hans")
        for key in keys {
            let en = VaultSharedStrings.localized(key, locale: enLocale)
            let zh = VaultSharedStrings.localized(key, locale: zhLocale)
            #expect(!en.isEmpty, "Missing EN localization for \(key)")
            #expect(!zh.isEmpty, "Missing zh-Hans localization for \(key)")
            #expect(zh != en, "zh-Hans localization should differ from EN for \(key)")
        }
    }
}
