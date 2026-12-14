import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

// MARK: - R14 Fault-Injectable Status Doubles

/// Narrow capability double supporting independent fault injection and deterministic barriers
/// on every status observation source (pending commands, file uploads, projection health,
/// search index, and AutoFill inbox).
private actor R14StatusDouble:
    VaultSyncServicing,
    VaultEventServicing,
    ProjectionHealthServicing,
    FileUploadRecoveryServicing,
    SearchRecoveryServicing
{
    private var eventContinuations: [UUID: AsyncStream<VaultSessionEvent>.Continuation] = [:]

    var syncHandler: (@Sendable (String, Bool) async throws -> SyncOutcome)?
    var pendingChangesHandler: (@Sendable (String) async throws -> [PendingChangeSummary])?
    var fileUploadsHandler: (@Sendable (String) async throws -> [PendingFileUpload])?
    var projectionHealthHandler: (@Sendable (String) async throws -> ProjectionHealth)?
    var searchStatusHandler: (@Sendable (String) async throws -> SearchIndexStatus)?
    var handoffStatusHandler: (@Sendable (String) async throws -> PendingAutoFillHandoffStatus)?
    var drainHandler: (@Sendable (String) async throws -> Int)?
    var retrySearchHandler: (@Sendable (String) async throws -> Void)?

    private(set) var syncCallCount: Int = 0
    private(set) var pendingChangesCallCount: Int = 0
    private(set) var fileUploadsCallCount: Int = 0
    private(set) var projectionHealthCallCount: Int = 0
    private(set) var searchStatusCallCount: Int = 0
    private(set) var handoffStatusCallCount: Int = 0
    private(set) var drainCallCount: Int = 0
    private(set) var retrySearchCallCount: Int = 0
    private(set) var resumeUploadCallCount: Int = 0
    private(set) var discardUploadCallCount: Int = 0

    func setSyncHandler(_ handler: (@Sendable (String, Bool) async throws -> SyncOutcome)?) {
        syncHandler = handler
    }

    func setPendingChangesHandler(_ handler: (@Sendable (String) async throws -> [PendingChangeSummary])?) {
        pendingChangesHandler = handler
    }

    func setFileUploadsHandler(_ handler: (@Sendable (String) async throws -> [PendingFileUpload])?) {
        fileUploadsHandler = handler
    }

    func setProjectionHealthHandler(_ handler: (@Sendable (String) async throws -> ProjectionHealth)?) {
        projectionHealthHandler = handler
    }

    func setSearchStatusHandler(_ handler: (@Sendable (String) async throws -> SearchIndexStatus)?) {
        searchStatusHandler = handler
    }

    func setHandoffStatusHandler(_ handler: (@Sendable (String) async throws -> PendingAutoFillHandoffStatus)?) {
        handoffStatusHandler = handler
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
        pendingChangesCallCount += 1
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
        handoffStatusCallCount += 1
        if let handoffStatusHandler {
            return try await handoffStatusHandler(accountID)
        }
        return PendingAutoFillHandoffStatus()
    }

    func projectionHealth(accountID: String) async throws -> ProjectionHealth {
        projectionHealthCallCount += 1
        if let projectionHealthHandler {
            return try await projectionHealthHandler(accountID)
        }
        return ProjectionHealth(snapshotPending: false, suggestionsPending: false, requiresFullRefresh: false)
    }

    func pendingFileUploads(accountID: String) async throws -> [PendingFileUpload] {
        fileUploadsCallCount += 1
        if let fileUploadsHandler {
            return try await fileUploadsHandler(accountID)
        }
        return []
    }

    func resumeFileUpload(accountID: String, jobID: UUID, repromptPassword: String?) async throws {
        _ = (accountID, jobID, repromptPassword)
        resumeUploadCallCount += 1
    }

    func discardFileUpload(accountID: String, jobID: UUID) async throws {
        _ = (accountID, jobID)
        discardUploadCallCount += 1
    }

    func interactiveVaultOverview(accountID: String) async throws -> VaultOverview {
        VaultOverview(accountID: accountID)
    }

    func interactiveSummaries(accountID: String, request: SummaryQueryRequest) async throws -> InteractiveSummaryPage {
        _ = (accountID, request)
        return InteractiveSummaryPage(page: SummaryPageResponse(items: []), status: .ready)
    }

    func searchIndexStatus(accountID: String) async throws -> SearchIndexStatus {
        searchStatusCallCount += 1
        if let searchStatusHandler {
            return try await searchStatusHandler(accountID)
        }
        return .ready
    }

    func retrySearchIndex(accountID: String) async throws {
        retrySearchCallCount += 1
        if let retrySearchHandler {
            try await retrySearchHandler(accountID)
        }
    }
}

/// Coherent-sampler double implementing `SyncStatusSamplingServicing` for testing
/// independent snapshot/suggestions failures and freshness recheck retries.
private actor R14CoherentSamplerDouble:
    VaultSyncServicing,
    SyncStatusSamplingServicing,
    SearchRecoveryServicing
{
    var syncHandler: (@Sendable (String, Bool) async throws -> SyncOutcome)?
    var hostSampleHandler: (@Sendable (String, Int) async throws -> SyncHostStatusSample)?
    var freshnessHandler: (@Sendable (SyncStatusSampleContext, Int) async throws -> Bool)?
    var searchHandler: (@Sendable (String) async throws -> SearchIndexStatus)?
    var inboxHandler: (@Sendable (String) async throws -> PendingAutoFillHandoffStatus)?

    private(set) var hostSampleCalls: Int = 0
    private(set) var freshnessCalls: Int = 0
    private(set) var syncCalls: Int = 0
    private(set) var retrySearchCalls: Int = 0

    func setSyncHandler(_ handler: (@Sendable (String, Bool) async throws -> SyncOutcome)?) {
        syncHandler = handler
    }

    func setHostSampleHandler(_ handler: (@Sendable (String, Int) async throws -> SyncHostStatusSample)?) {
        hostSampleHandler = handler
    }

    func setFreshnessHandler(_ handler: (@Sendable (SyncStatusSampleContext, Int) async throws -> Bool)?) {
        freshnessHandler = handler
    }

    func setSearchHandler(_ handler: (@Sendable (String) async throws -> SearchIndexStatus)?) {
        searchHandler = handler
    }

    func setInboxHandler(_ handler: (@Sendable (String) async throws -> PendingAutoFillHandoffStatus)?) {
        inboxHandler = handler
    }

    func resetSampleCounters() {
        hostSampleCalls = 0
        freshnessCalls = 0
    }

    func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome {
        syncCalls += 1
        if let syncHandler {
            return try await syncHandler(accountID, forceFullSync)
        }
        return SyncOutcome(skippedUnchanged: false, syncedCiphers: 5, syncedFolders: 1)
    }

    func pendingChanges(accountID: String) async throws -> [PendingChangeSummary] {
        _ = accountID
        return []
    }

    func resolveOutboxIssue(accountID: String, outboxID: Int64, action: OutboxResolutionAction) async throws {
        _ = (accountID, outboxID, action)
    }

    func drainPasskeyHandoffs(accountID: String) async throws -> Int {
        _ = accountID
        return 0
    }

    func pendingAutoFillHandoffStatus(accountID: String) async throws -> PendingAutoFillHandoffStatus {
        if let inboxHandler {
            return try await inboxHandler(accountID)
        }
        return PendingAutoFillHandoffStatus()
    }

    func hostSyncStatusSample(accountID: String) async throws -> SyncHostStatusSample {
        hostSampleCalls += 1
        if let hostSampleHandler {
            return try await hostSampleHandler(accountID, hostSampleCalls)
        }
        return SyncHostStatusSample(
            context: SyncStatusSampleContext(accountID: accountID, leaseGeneration: 1, sampleRevision: 10),
            pendingCommands: .known([]),
            fileUploads: .known([]),
            rescanRequired: .known(false),
            autoFillSnapshotPending: .known(false),
            systemSuggestionsPending: .known(false)
        )
    }

    func isHostSyncStatusSampleFresh(_ context: SyncStatusSampleContext) async throws -> Bool {
        freshnessCalls += 1
        if let freshnessHandler {
            return try await freshnessHandler(context, freshnessCalls)
        }
        return true
    }

    func interactiveVaultOverview(accountID: String) async throws -> VaultOverview {
        VaultOverview(accountID: accountID)
    }

    func interactiveSummaries(accountID: String, request: SummaryQueryRequest) async throws -> InteractiveSummaryPage {
        _ = (accountID, request)
        return InteractiveSummaryPage(page: SummaryPageResponse(items: []), status: .ready)
    }

    func searchIndexStatus(accountID: String) async throws -> SearchIndexStatus {
        if let searchHandler {
            return try await searchHandler(accountID)
        }
        return .ready
    }

    func retrySearchIndex(accountID: String) async throws {
        _ = accountID
        retrySearchCalls += 1
    }
}

/// Minimal `VaultSyncServicing`-only double that omits optional health/upload/search protocols at runtime.
private actor BareSyncOnlyDouble: VaultSyncServicing {
    func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome {
        _ = (accountID, forceFullSync)
        return SyncOutcome(skippedUnchanged: false, syncedCiphers: 2, syncedFolders: 1)
    }

    func pendingChanges(accountID: String) async throws -> [PendingChangeSummary] {
        _ = accountID
        return []
    }

    func resolveOutboxIssue(accountID: String, outboxID: Int64, action: OutboxResolutionAction) async throws {
        _ = (accountID, outboxID, action)
    }

    func drainPasskeyHandoffs(accountID: String) async throws -> Int {
        _ = accountID
        return 0
    }

    func pendingAutoFillHandoffStatus(accountID: String) async throws -> PendingAutoFillHandoffStatus {
        _ = accountID
        return PendingAutoFillHandoffStatus()
    }
}

private enum R14FaultSource: CaseIterable, Sendable {
    case pendingCommands
    case fileUploads
    case autoFillSnapshot
    case systemSuggestions
    case searchIndex
    case autoFillInbox
}

private enum R14PullMode: CaseIterable, Sendable {
    case clean
    case partial
    case notRun
}

@MainActor
@Suite("V5Consistency — R14 Unknown Status Is Not Success (N)", .timeLimit(.minutes(1)))
struct V5ConsistencyStatusTests {

    @Test("R14: failing each required observation independently after a clean pull never claims fully synchronized or handoff success")
    func r14IndependentObservationFailuresBlockGreenAndHandoffSuccess() async throws {
        for source in [
            SyncStatusSource.pendingCommands,
            .fileUploads,
            .rescanState,
            .searchIndex,
            .autoFillInbox,
        ] {
            let double = R14StatusDouble()
            await double.setDrainHandler { _ in 1 }

            switch source {
            case .pendingCommands:
                await double.setPendingChangesHandler { _ in throw VaultCoreError.storage("Outbox read failed") }
            case .fileUploads:
                await double.setFileUploadsHandler { _ in throw VaultCoreError.storage("Upload store unreadable") }
            case .rescanState, .autoFillSnapshot, .systemSuggestions:
                await double.setProjectionHealthHandler { _ in throw VaultCoreError.storage("Projection read failed") }
            case .searchIndex:
                await double.setSearchStatusHandler { _ in throw VaultCoreError.locked }
            case .autoFillInbox:
                await double.setHandoffStatusHandler { _ in throw VaultCoreError.storage("Inbox unreadable") }
            }

            let vm = SyncStatusViewModel(core: double)
            _ = try await vm.drainPasskeyHandoffs(accountID: "acct-1", queueSyncAfterImport: true)

            let report = vm.statusReport
            #expect(
                report.isFullySynchronized == false,
                "Source \(source) failed, so statusReport must never claim isFullySynchronized"
            )
            #expect(report.hasUnavailableSources == true)
            #expect(report.unavailableSources.contains(source))
            #expect(SyncStatusPresentation.badge(for: report).tone != .strong)
            #expect(SyncStatusPresentation.settingsRow(for: report, errorMessage: vm.errorMessage).tone != .strong)
            #expect(SyncStatusPresentation.announcementKey(for: report) != "Up to Date")
            #expect(
                vm.lastHandoffOutcome != .importedAndSynced(importedCount: 1),
                "Source \(source) failed, so handoff must never claim importedAndSynced"
            )
            #expect(vm.lastFullyVerifiedAt == nil)

            // Recovery via targeted read-only retry: must restore status without another sync or mutation!
            await double.setPendingChangesHandler(nil)
            await double.setFileUploadsHandler(nil)
            await double.setProjectionHealthHandler(nil)
            await double.setSearchStatusHandler(nil)
            await double.setHandoffStatusHandler(nil)

            let syncsBefore = await double.syncCallCount
            let drainsBefore = await double.drainCallCount
            let searchRebuildsBefore = await double.retrySearchCallCount

            await vm.retryUnavailableStatusReads(accountID: "acct-1")

            #expect(await double.syncCallCount == syncsBefore)
            #expect(await double.drainCallCount == drainsBefore)
            #expect(await double.retrySearchCallCount == searchRebuildsBefore)
            #expect(
                vm.statusReport.isFullySynchronized == true,
                "After healing \(source), a targeted read retry must restore fully synchronized status"
            )
            #expect(SyncStatusPresentation.badge(for: vm.statusReport).tone == .strong)
            #expect(SyncStatusPresentation.announcementKey(for: vm.statusReport) == "Up to Date")
            #expect(vm.lastHandoffOutcome == .importedAndSynced(importedCount: 1))
            #expect(vm.lastFullyVerifiedAt != nil)
        }
    }

    @Test("R14 matrix: independently failing all 6 sources across clean, partial, and not-run pulls never renders false green in EN or zh-Hans")
    func r14FullSixByThreeMatrixAndLocalization() async throws {
        let en = Locale(identifier: "en")
        let zh = Locale(identifier: "zh-Hans")

        for mode in R14PullMode.allCases {
            for fault in R14FaultSource.allCases {
                let sampler = R14CoherentSamplerDouble()
                await sampler.setHostSampleHandler { accountID, _ in
                    SyncHostStatusSample(
                        context: SyncStatusSampleContext(accountID: accountID, leaseGeneration: 1, sampleRevision: 1),
                        pendingCommands: fault == .pendingCommands
                            ? .unavailable(reason: .storageUnavailable)
                            : .known([]),
                        fileUploads: fault == .fileUploads
                            ? .unavailable(reason: .storageUnavailable)
                            : .known([]),
                        rescanRequired: .known(false),
                        autoFillSnapshotPending: fault == .autoFillSnapshot
                            ? .unavailable(reason: .storageUnavailable)
                            : .known(false),
                        systemSuggestionsPending: fault == .systemSuggestions
                            ? .unavailable(reason: .storageUnavailable)
                            : .known(false)
                    )
                }
                if fault == .searchIndex {
                    await sampler.setSearchHandler { _ in throw VaultCoreError.storage("Search read error") }
                }
                if fault == .autoFillInbox {
                    await sampler.setInboxHandler { _ in throw VaultCoreError.storage("Inbox unreadable") }
                }
                if mode == .partial {
                    await sampler.setSyncHandler { _, _ in
                        SyncOutcome(
                            skippedUnchanged: false,
                            syncedCiphers: 3,
                            syncedFolders: 1,
                            deferredForCoverage: 2,
                            droppedMessages: ["sends:omitted"]
                        )
                    }
                }

                let vm = SyncStatusViewModel(core: sampler)
                switch mode {
                case .clean, .partial:
                    _ = try await vm.sync(accountID: "acct-1", forceFullSync: false)
                case .notRun:
                    await vm.loadOutbox(accountID: "acct-1")
                }

                let report = vm.statusReport
                #expect(report.isFullySynchronized == false, "mode=\(mode) fault=\(fault)")
                #expect(report.hasUnavailableSources == true, "mode=\(mode) fault=\(fault)")

                let badge = SyncStatusPresentation.badge(for: report)
                let settings = SyncStatusPresentation.settingsRow(for: report, errorMessage: vm.errorMessage)
                #expect(badge.tone != .strong, "mode=\(mode) fault=\(fault)")
                #expect(settings.tone != .strong, "mode=\(mode) fault=\(fault)")
                #expect(badge.localizedTitle(locale: en) != "Up to Date")
                #expect(badge.localizedTitle(locale: zh) != "已是最新")
                #expect(settings.localizedLabel(locale: en) != "Synced")
                #expect(settings.localizedLabel(locale: zh) != "已同步")
                #expect(SyncStatusPresentation.localizedAnnouncement(for: report, locale: en) != "Up to Date")
                #expect(SyncStatusPresentation.localizedAnnouncement(for: report, locale: zh) != "已是最新")
                #expect(SyncStatusPresentation.shouldRetryReadOnly(report: report, lastSyncAttemptFailed: vm.lastSyncAttemptFailed) == true)

                if fault == .searchIndex {
                    // A failed search status READ must NOT offer search index rebuild (`canRetrySearchOnly`).
                    #expect(report.publication.canRetrySearchOnly == false)
                }

                // Healing an independent read cannot reuse an old clean host
                // observation if a new rescan obligation arrived meanwhile.
                if mode == .clean, fault == .searchIndex || fault == .autoFillInbox {
                    await sampler.setHostSampleHandler { id, _ in
                        SyncHostStatusSample(
                            context: SyncStatusSampleContext(accountID: id, leaseGeneration: 1, sampleRevision: 2),
                            pendingCommands: .known([]), fileUploads: .known([]), rescanRequired: .known(true),
                            autoFillSnapshotPending: .known(false), systemSuggestionsPending: .known(false)
                        )
                    }
                    await sampler.setSearchHandler(nil)
                    await sampler.setInboxHandler(nil)
                    await vm.retryUnavailableStatusReads(accountID: "acct-1")
                    #expect(!vm.statusReport.isFullySynchronized)
                    #expect(vm.statusReport.rescanObservation == .known(true))
                    await sampler.setHostSampleHandler(nil)
                    await vm.loadOutbox(accountID: "acct-1")
                }
                // Heal the fault and re-read.
                await sampler.setHostSampleHandler(nil)
                await sampler.setSearchHandler(nil)
                await sampler.setInboxHandler(nil)
                await vm.retryUnavailableStatusReads(accountID: "acct-1")

                #expect(vm.statusReport.hasUnavailableSources == false)
                switch mode {
                case .clean:
                    #expect(vm.statusReport.isFullySynchronized == true)
                    #expect(SyncStatusPresentation.badge(for: vm.statusReport).tone == .strong)
                    #expect(SyncStatusPresentation.settingsRow(for: vm.statusReport).tone == .strong)
                case .partial:
                    #expect(vm.statusReport.isFullySynchronized == false)
                    #expect(vm.statusReport.delivery.deferredForCoverageCount == 2)
                    #expect(SyncStatusPresentation.badge(for: vm.statusReport).titleKey == "Partial Sync")
                case .notRun:
                    #expect(vm.statusReport.isFullySynchronized == false)
                    #expect(SyncStatusPresentation.badge(for: vm.statusReport).titleKey == "Not Verified")
                    #expect(SyncStatusPresentation.settingsRow(for: vm.statusReport).tone == .neutral)
                }
            }
        }
    }

    @Test("R14: missing runtime services without composition-root unsupported designation are never proof of success, while explicit unsupported allows green")
    func r14MissingRuntimeServicesVsExplicitUnsupported() async throws {
        let bare = BareSyncOnlyDouble()

        // Without composition-root `.unsupported` designation -> unavailable, NOT green.
        let strictVM = SyncStatusViewModel(core: bare)
        _ = try await strictVM.sync(accountID: "acct-1", forceFullSync: false)

        #expect(strictVM.statusReport.isFullySynchronized == false)
        #expect(strictVM.statusReport.hasUnavailableSources == true)
        #expect(strictVM.statusReport.unavailableReason(for: .fileUploads) == .serviceUnavailable)
        #expect(strictVM.statusReport.unavailableReason(for: .rescanState) == .serviceUnavailable)
        #expect(strictVM.statusReport.unavailableReason(for: .searchIndex) == .serviceUnavailable)
        #expect(SyncStatusPresentation.badge(for: strictVM.statusReport).titleKey == "Status Unavailable")

        // When composition root explicitly designates those capabilities as unsupported -> green is permitted.
        let scopedVM = SyncStatusViewModel(
            capabilities: SyncStatusCapabilities(
                sync: bare,
                unsupportedSources: SyncStatusSource.projectionHealth.union([.fileUploads, .searchIndex])
            )
        )
        _ = try await scopedVM.sync(accountID: "acct-1", forceFullSync: false)

        #expect(scopedVM.statusReport.hasUnavailableSources == false)
        #expect(scopedVM.statusReport.isFullySynchronized == true)
        #expect(scopedVM.fileUploadsObservation == .unsupported)
        #expect(scopedVM.searchIndexObservation == .unsupported)
        #expect(SyncStatusPresentation.badge(for: scopedVM.statusReport).tone == .strong)
    }

    @Test("R14: previous green becomes visibly stale on failure, and previous backlog stays visible alongside unknowns")
    func r14PreviousGreenAndPreviousBacklogStayTruthful() async throws {
        let double = R14StatusDouble()
        let vm = SyncStatusViewModel(core: double)

        // 1. Previous green -> subsequent projectionHealth failure drops green and retains stale display values.
        _ = try await vm.sync(accountID: "acct-1", forceFullSync: false)
        #expect(vm.statusReport.isFullySynchronized == true)
        #expect(vm.isProjectionHealthStale == false)

        await double.setProjectionHealthHandler { _ in throw VaultCoreError.storage("DB busy") }
        await vm.loadOutbox(accountID: "acct-1")

        #expect(vm.statusReport.isFullySynchronized == false)
        #expect(vm.isProjectionHealthStale == true)
        #expect(vm.rescanObservation.isUnavailable == true)
        #expect(SyncStatusPresentation.badge(for: vm.statusReport).tone != .strong)

        // 2. Previous backlog (confirmed conflict + pending upload) stays visible when search read fails.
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
        await double.setProjectionHealthHandler(nil)
        await double.setPendingChangesHandler { _ in [conflictRow] }
        await double.setFileUploadsHandler { _ in [uploadJob] }
        await double.setSearchStatusHandler { _ in throw VaultCoreError.storage("Search read failed") }
        await vm.loadOutbox(accountID: "acct-1")

        #expect(vm.pendingOutbox == [conflictRow])
        #expect(vm.conflictedOutbox == [conflictRow])
        #expect(vm.pendingFileUploads == [uploadJob])
        #expect(vm.statusReport.delivery.conflictCount == 1)
        #expect(vm.statusReport.delivery.pendingFileUploadCount == 1)
        #expect(vm.statusReport.hasUnavailableSources == true)
        #expect(vm.statusReport.unavailableSources == [.searchIndex])
        #expect(vm.statusReport.isFullySynchronized == false)
        // Known failure headline stays visible alongside the unavailable search source.
        #expect(vm.statusReport.headline == .needsReview(issueCount: 1))
    }

    @Test("R14: no optimistic green while a required post-pull status read is still loading")
    func r14NoOptimisticSuccessWhileLoading() async throws {
        let double = R14StatusDouble()
        let vm = SyncStatusViewModel(core: double)

        // Establish a prior clean verified green state first.
        _ = try await vm.sync(accountID: "acct-1", forceFullSync: false)
        #expect(vm.statusReport.isFullySynchronized == true)

        // Block pendingChanges read during the second sync so we can inspect mid-flight state.
        let readGate = AsyncGate()
        await double.setPendingChangesHandler { _ in
            await readGate.enterAndWaitForRelease()
            return []
        }

        let secondSync = Task { @MainActor in
            try await vm.sync(accountID: "acct-1", forceFullSync: false)
        }
        await readGate.waitUntilStarted()

        // Even though the pull returned cleanly and prior state was green, loading MUST block green!
        #expect(vm.statusReport.isLoadingObservations == true)
        #expect(vm.statusReport.isFullySynchronized == false)
        #expect(SyncStatusPresentation.badge(for: vm.statusReport).titleKey == "Checking Status")
        #expect(SyncStatusPresentation.badge(for: vm.statusReport).tone == .neutral)
        #expect(SyncStatusPresentation.announcementKey(for: vm.statusReport) == nil)

        await readGate.release()
        _ = try await secondSync.value
        #expect(vm.statusReport.isLoadingObservations == false)
        #expect(vm.statusReport.isFullySynchronized == true)
    }

    @Test("R14: separate timestamps for lastAttemptedSyncAt, lastSuccessfulPullAt (lastSyncedAt), and lastFullyVerifiedAt")
    func r14PartialPullNeverAdvancesLastSyncedAt() async throws {
        let double = R14StatusDouble()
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

        // Clean pull while search read fails -> advances lastSuccessfulPullAt, NOT lastFullyVerifiedAt.
        await double.setSyncHandler(nil)
        await double.setSearchStatusHandler { _ in throw VaultCoreError.storage("Search unreadable") }
        _ = try await vm.sync(accountID: "acct-1", forceFullSync: false)

        #expect(vm.lastSuccessfulPullAt != nil)
        #expect(vm.lastSyncedAt != nil)
        #expect(vm.lastFullyVerifiedAt == nil)
        #expect(vm.statusReport.isFullySynchronized == false)

        // Healing search read verifies full status and sets lastFullyVerifiedAt.
        await double.setSearchStatusHandler(nil)
        await vm.retryUnavailableStatusReads(accountID: "acct-1")
        #expect(vm.statusReport.isFullySynchronized == true)
        #expect(vm.lastFullyVerifiedAt != nil)
    }

    @Test("R14: late success from an older overlapping load must not overwrite a newer failure")
    func r14LateSuccessDoesNotOverwriteNewerFailure() async {
        let double = R14StatusDouble()
        let slowGate = AsyncGate()
        let callCounter = R14CallCounter()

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

        // Newer read runs and fails while older read is still suspended.
        await vm.loadOutbox(accountID: "acct-1")
        #expect(vm.statusReport.isFullySynchronized == false)
        #expect(vm.pendingCommandsObservation.isUnavailable == true)

        // Release older slow green response -> must be discarded as stale!
        await slowGate.release()
        await olderSlowTask.value

        #expect(vm.statusReport.isFullySynchronized == false)
        #expect(vm.pendingCommandsObservation.isUnavailable == true)
    }

    @Test("R14: coherent host sampler retries boundedly on mid-sample revision change and fails conservatively if exhausted")
    func r14CoherentHostSamplerFreshnessRetries() async throws {
        let sampler = R14CoherentSamplerDouble()
        let vm = SyncStatusViewModel(core: sampler)

        // 1. First freshness check returns false (mid-sample change), second returns true -> recovers in 2 attempts.
        await sampler.setFreshnessHandler { _, call in call >= 2 }
        _ = try await vm.sync(accountID: "acct-1", forceFullSync: false)

        #expect(await sampler.hostSampleCalls == 2)
        #expect(await sampler.freshnessCalls == 2)
        #expect(vm.statusReport.isFullySynchronized == true)
        #expect(vm.lastSampleContext?.sampleRevision == 10)

        // 2. Continuous churn exceeds maxFreshnessSampleAttempts -> stops at 3 attempts and marks `.sampleChanged`.
        await sampler.resetSampleCounters()
        await sampler.setFreshnessHandler { _, _ in false }
        await vm.loadOutbox(accountID: "acct-1")

        #expect(await sampler.hostSampleCalls == SyncStatusViewModel.maxFreshnessSampleAttempts)
        #expect(await sampler.freshnessCalls == SyncStatusViewModel.maxFreshnessSampleAttempts)
        #expect(vm.statusReport.isFullySynchronized == false)
        #expect(vm.statusReport.unavailableReason(for: .pendingCommands) == .sampleChanged)
        #expect(vm.statusReport.unavailableReason(for: .fileUploads) == .sampleChanged)
        #expect(vm.statusReport.unavailableReason(for: .rescanState) == .sampleChanged)
    }

    @Test("R14: two-scene observation stays coherent, rejects stale cross-account results, and clears sensitive state on lock")
    func r14TwoSceneObservationAndLockClearing() async throws {
        let double = R14StatusDouble()
        let sceneA = SyncStatusViewModel(core: double)
        let sceneB = SyncStatusViewModel(core: double)

        let watcherB = Task { await sceneB.observeSyncStatus(accountID: "acct-1") }
        defer { watcherB.cancel() }
        try await Task.sleep(for: .milliseconds(25))

        // Scene A finishes a clean pull, then broadcast syncCompleted while projection read fails for Scene B.
        await double.setProjectionHealthHandler { _ in throw VaultCoreError.storage("Transient read failure") }
        let outcome = SyncOutcome(skippedUnchanged: false, syncedCiphers: 2, syncedFolders: 1)
        await double.emit(.syncCompleted(accountID: "acct-1", outcome: outcome))
        try await Task.sleep(for: .milliseconds(40))

        #expect(sceneB.lastOutcome == outcome)
        #expect(sceneB.statusReport.isFullySynchronized == false)
        #expect(sceneB.statusReport.hasUnavailableSources == true)

        // Heal and broadcast vaultChanged -> Scene B refreshes to verified green.
        await double.setProjectionHealthHandler(nil)
        await double.emit(.vaultChanged(accountID: "acct-1"))
        try await Task.sleep(for: .milliseconds(40))
        #expect(sceneB.statusReport.isFullySynchronized == true)

        // Scene A switches from acct-1 to acct-2 -> wipes acct-1 state completely.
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
        #expect(sceneB.pendingCommandsObservation == .notRequested)
        #expect(sceneB.statusReport.isFullySynchronized == false)
    }

    @Test("R14: status reducer aggregation stays linear and exact across large pending queues")
    func r14LinearAggregationAcrossLargeQueue() {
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
                pendingCommands: .known(rows),
                fileUploads: .known([]),
                rescanRequired: .known(false),
                autoFillSnapshotPending: .known(false),
                systemSuggestionsPending: .known(false),
                searchIndex: .known(.ready),
                autoFillInbox: .known(PendingAutoFillHandoffStatus())
            )
        )

        #expect(report.delivery.totalPendingOutboxCount == count)
        #expect(report.delivery.readyToSendCount == 250)
        #expect(report.delivery.waitingOnPrerequisiteCount == count - 250)
        #expect(report.isFullySynchronized == false)
    }

    @Test("R14: all N-package presentation, source, reason, and action strings are localized in EN and zh-Hans")
    func r14EnAndZhHansLocalizationCoverage() {
        let en = Locale(identifier: "en")
        let zh = Locale(identifier: "zh-Hans")

        var keys = [
            "Status Unavailable",
            "Checking Status",
            "Not Verified",
            "Status unavailable · Retry check",
            "Checking status…",
            "Some sync status information is unavailable. Retry status check.",
            "Some sync status information could not be read. Previously loaded counts may be out of date and cannot confirm current status.",
            "Retry Status Check",
            "Last known · may be out of date",
            "Unable to verify AutoFill data status on this device.",
            "Unable to verify system suggestions status.",
            "Unable to read local search index status.",
            "Unable to verify pending file uploads.",
            "Checking pending local changes…",
            "Pending local changes have not been checked yet.",
            "Unable to verify pending local changes.",
            "Unable to read staged AutoFill saves. Verify storage availability and retry the status check.",
        ]
        for source in SyncStatusSource.allCases {
            keys.append(SyncStatusPresentation.sourceLabelKey(source))
        }
        for reason in [
            SyncStatusUnavailableReason.serviceUnavailable,
            .locked,
            .storageUnavailable,
            .sampleChanged,
            .readFailed,
        ] {
            keys.append(SyncStatusPresentation.unavailableReasonKey(reason))
        }

        for key in keys {
            let enText = VaultSharedStrings.localized(key, locale: en)
            let zhText = VaultSharedStrings.localized(key, locale: zh)
            #expect(!enText.isEmpty, "Missing EN localization for \(key)")
            #expect(!zhText.isEmpty, "Missing zh-Hans localization for \(key)")
            #expect(zhText != enText, "zh-Hans localization must differ from EN for \(key)")
        }

        // Keyboard action wiring constants.
        #expect(SyncStatusPresentation.syncNowShortcutKey == "r")
        #expect(SyncStatusPresentation.retryStatusReadShortcutKey == "r")
    }
}

private actor R14CallCounter {
    private var count = 0

    func next() -> Int {
        count += 1
        return count
    }
}
