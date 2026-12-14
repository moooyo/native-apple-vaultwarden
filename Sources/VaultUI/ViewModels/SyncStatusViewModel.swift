import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

// MARK: - Sync & Outbox Status

/// Truthful user-visible status of AutoFill handoff staging, local import, and server delivery.
public enum AutoFillHandoffFeedback: Sendable, Equatable {
    /// Staged AutoFill saves exist in the inbox while the account is locked.
    case waitingForUnlock(pendingCount: Int)
    /// Staged AutoFill saves were committed locally and confirmed synced to the server.
    case importedAndSynced(importedCount: Int)
    /// Staged AutoFill saves were committed locally on this device and queued for server sync.
    case importedPendingSync(importedCount: Int, queuedOutboxCount: Int)
    /// Drain completed, but staged or quarantined inbox entries still remain.
    case stagedRemaining(importedCount: Int, pendingCount: Int, quarantinedCount: Int)
    /// Quarantined or unreadable AutoFill inbox entries need attention.
    case needsAttention(quarantinedCount: Int, isIndeterminate: Bool)
}

/// Synchronization, pending outbox inspection/conflict resolution, and AutoFill handoff ViewModel.
@MainActor
@Observable
public final class SyncStatusViewModel {
    public private(set) var isSyncing: Bool = false
    public private(set) var lastOutcome: SyncOutcome?
    public private(set) var lastSyncedAt: Date?
    public private(set) var lastSyncAttemptFailed: Bool = false
    public private(set) var projectionHealth: ProjectionHealth?
    public private(set) var searchIndexStatus: SearchIndexStatus?
    public private(set) var isRetryingSearchIndex: Bool = false
    public private(set) var pendingOutbox: [PendingChangeSummary] = [] {
        didSet {
            earliestPendingIDByEntity = PendingDeliveryReason.earliestCommandIDs(in: pendingOutbox)
        }
    }
    public private(set) var pendingFileUploads: [PendingFileUpload] = []
    public private(set) var activeFileUploadID: UUID?
    public private(set) var isResolvingOutbox: Bool = false
    public private(set) var isDrainingPasskeys: Bool = false
    public private(set) var lastDrainedPasskeyCount: Int = 0
    public private(set) var pendingAutoFillStatus: PendingAutoFillHandoffStatus = PendingAutoFillHandoffStatus()
    public private(set) var isAutoFillStatusIndeterminate: Bool = false
    public private(set) var lastHandoffOutcome: AutoFillHandoffFeedback?
    public private(set) var hasQueuedPostImportSync: Bool = false
    public var errorMessage: String?

    public var conflictedOutbox: [PendingChangeSummary] {
        pendingOutbox.filter { $0.issue != nil && $0.status != .inFlight }
    }

    public var queuedOutbox: [PendingChangeSummary] {
        pendingOutbox.filter { $0.issue == nil || $0.status == .inFlight }
    }

    public var hasOutboxIssues: Bool {
        !conflictedOutbox.isEmpty
    }

    public var hasPendingServerDelivery: Bool {
        !queuedOutbox.isEmpty
    }

    public var isUpdatingFileUpload: Bool {
        activeFileUploadID != nil
    }

    public var hasPendingFileUploads: Bool {
        !pendingFileUploads.isEmpty
    }

    public var fileUploadIssueCount: Int {
        pendingFileUploads.filter { $0.state == .needsReview || $0.state == .unavailable }.count
    }

    public var hasFileUploadIssues: Bool {
        fileUploadIssueCount > 0
    }

    public func canResumeFileUpload(_ upload: PendingFileUpload) -> Bool {
        !upload.isActive && activeFileUploadID == nil && upload.state != .unavailable
    }

    public func canDiscardFileUpload(_ upload: PendingFileUpload) -> Bool {
        !upload.isActive && activeFileUploadID == nil
    }

    public var hasPendingAutoFillHandoffs: Bool {
        pendingAutoFillStatus.hasAnyPendingWork || isAutoFillStatusIndeterminate
    }

    /// Classifies why `row` is still awaiting server confirmation in O(1) using precomputed queue order.
    public func pendingReason(for row: PendingChangeSummary) -> PendingDeliveryReason {
        let key = PendingDeliveryReason.EntityKey(entityType: row.entityType, entityID: row.entityID)
        return PendingDeliveryReason.classify(row, earliestCommandIDForEntity: earliestPendingIDByEntity[key])
    }

    /// Independent pull, delivery, publication, and AutoFill handoff status report.
    public var statusReport: SyncStatusReport {
        let pull: SyncPullReport
        if lastSyncAttemptFailed {
            pull = .failed
        } else if let outcome = lastOutcome {
            if outcome.accountKeyChanged {
                pull = .accountKeyChanged
            } else if outcome.partialPull {
                pull = .partial(
                    syncedCiphers: outcome.syncedCiphers,
                    syncedFolders: outcome.syncedFolders,
                    droppedCount: outcome.droppedMessages.count
                )
            } else if projectionHealth?.requiresFullRefresh == true {
                pull = .refreshRequired
            } else if outcome.skippedUnchanged {
                pull = .upToDate
            } else {
                pull = .completed(
                    syncedCiphers: outcome.syncedCiphers,
                    syncedFolders: outcome.syncedFolders,
                    deletedCiphers: outcome.deletedCiphers
                )
            }
        } else if projectionHealth?.requiresFullRefresh == true {
            pull = .refreshRequired
        } else {
            pull = .notRun
        }

        var inFlightCount = 0
        var readyToSendCount = 0
        var waitingForRetryCount = 0
        var waitingOnPrerequisiteCount = 0
        var uncertainCount = 0
        var conflictCount = 0
        var keyChangedCount = 0
        var rejectedCount = 0
        var earliestRetryAt: Date?

        for row in pendingOutbox {
            let key = PendingDeliveryReason.EntityKey(entityType: row.entityType, entityID: row.entityID)
            switch PendingDeliveryReason.classify(row, earliestCommandIDForEntity: earliestPendingIDByEntity[key]) {
            case .inFlight:
                inFlightCount += 1
            case .readyToSend:
                readyToSendCount += 1
            case .waitingForRetryTime(let retryAt):
                waitingForRetryCount += 1
                if let retryAt {
                    if let current = earliestRetryAt {
                        earliestRetryAt = min(current, retryAt)
                    } else {
                        earliestRetryAt = retryAt
                    }
                }
            case .waitingOnPrerequisite:
                waitingOnPrerequisiteCount += 1
            case .unknownResultNeedsVerification:
                uncertainCount += 1
            case .needsConflictReview:
                conflictCount += 1
            case .blockedByAccountKeyChange:
                keyChangedCount += 1
            case .blockedByPermissionOrValidation:
                rejectedCount += 1
            }
        }

        let delivery = SyncDeliveryReport(
            flushedCount: lastSyncAttemptFailed ? 0 : (lastOutcome?.flushedOutboxOperations ?? 0),
            interrupted: lastOutcome?.deliveryInterrupted == true,
            inFlightCount: inFlightCount,
            readyToSendCount: readyToSendCount,
            waitingForRetryCount: waitingForRetryCount,
            waitingOnPrerequisiteCount: waitingOnPrerequisiteCount,
            uncertainCount: uncertainCount,
            conflictCount: conflictCount,
            keyChangedCount: keyChangedCount,
            rejectedCount: rejectedCount,
            pendingFileUploadCount: pendingFileUploads.count,
            fileUploadIssueCount: fileUploadIssueCount,
            earliestRetryAt: earliestRetryAt
        )

        let publication = SyncPublicationReport(
            autoFillSnapshotPending: projectionHealth?.snapshotPending ?? false,
            systemSuggestionsPending: projectionHealth?.suggestionsPending ?? false,
            searchIndexStatus: searchIndexStatus
        )

        return SyncStatusReport(
            pull: pull,
            delivery: delivery,
            publication: publication,
            hasStagedAutoFillHandoffs: pendingAutoFillStatus.hasPendingEvents,
            hasAutoFillHandoffIssues: isAutoFillStatusIndeterminate || pendingAutoFillStatus.hasQuarantinedEvents
        )
    }

    public var hasPartialPull: Bool {
        switch statusReport.pull {
        case .partial, .refreshRequired:
            return true
        case .notRun, .upToDate, .completed, .accountKeyChanged, .failed:
            return false
        }
    }

    public var isDeliveryInterrupted: Bool {
        statusReport.delivery.interrupted
    }

    public var hasPublicationLag: Bool {
        statusReport.publication.hasAnyLag
    }

    @ObservationIgnored private var earliestPendingIDByEntity: [PendingDeliveryReason.EntityKey: Int64] = [:]
    private let syncService: any VaultSyncServicing
    private let eventStreamProvider: (@Sendable () async -> AsyncStream<VaultSessionEvent>)?
    private let projectionHealthService: (any ProjectionHealthServicing)?
    private let fileUploadRecoveryService: (any FileUploadRecoveryServicing)?
    private let searchRecoveryService: (any SearchRecoveryServicing)?
    private var generation: UInt64 = 0
    private var scopedAccountID: String?
    private var uploadReadGeneration: UInt64 = 0
    private var queuedFollowUpSyncAccountID: String?
    private var pendingImportedCountForSync: Int = 0

    public init(capabilities: SyncStatusCapabilities) {
        self.syncService = capabilities.sync
        self.eventStreamProvider = capabilities.eventStream
        self.projectionHealthService = capabilities.projectionHealth
        self.fileUploadRecoveryService = capabilities.fileUploadRecovery
        self.searchRecoveryService = capabilities.searchRecovery
    }

    public convenience init(
        core: any VaultSyncServicing,
        events: (any VaultEventServicing)? = nil,
        projectionHealth: (any ProjectionHealthServicing)? = nil,
        fileUploadRecovery: (any FileUploadRecoveryServicing)? = nil,
        searchRecovery: (any SearchRecoveryServicing)? = nil
    ) {
        self.init(
            capabilities: SyncStatusCapabilities(
                sync: core,
                events: events,
                projectionHealth: projectionHealth,
                fileUploadRecovery: fileUploadRecovery,
                searchRecovery: searchRecovery
            )
        )
    }

    private func ensureAccountScope(_ accountID: String) {
        if let previous = scopedAccountID, previous != accountID {
            clear()
        }
        scopedAccountID = accountID
    }

    /// Triggers a vault sync (incremental by default, or full when `forceFullSync` is `true`).
    @discardableResult
    public func sync(accountID: String, forceFullSync: Bool = false) async throws -> SyncOutcome {
        ensureAccountScope(accountID)
        let opGeneration = generation
        isSyncing = true
        lastSyncAttemptFailed = false
        errorMessage = nil
        defer {
            if generation == opGeneration {
                isSyncing = false
            }
        }

        do {
            var outcome = try await syncService.sync(accountID: accountID, forceFullSync: forceFullSync)
            guard generation == opGeneration else {
                return outcome
            }
            lastOutcome = outcome
            lastSyncAttemptFailed = false
            if !outcome.accountKeyChanged {
                lastSyncedAt = Date()
            }
            await loadOutbox(accountID: accountID, preserveExistingError: true)
            _ = await refreshPendingAutoFillHandoffs(accountID: accountID, isAccountLocked: false)
            guard generation == opGeneration else {
                return outcome
            }
            reconcilePostSyncHandoffState()

            // If an AutoFill handoff imported items while this sync was in flight, run one
            // coalesced follow-up sync pass so newly queued outbox work is not stranded.
            if !outcome.accountKeyChanged,
               !Task.isCancelled,
               queuedFollowUpSyncAccountID == accountID {
                queuedFollowUpSyncAccountID = nil
                do {
                    let followUpOutcome = try await syncService.sync(accountID: accountID, forceFullSync: false)
                    guard generation == opGeneration else {
                        return followUpOutcome
                    }
                    outcome = followUpOutcome
                    lastOutcome = followUpOutcome
                    lastSyncAttemptFailed = false
                    if !followUpOutcome.accountKeyChanged {
                        lastSyncedAt = Date()
                    }
                    await loadOutbox(accountID: accountID, preserveExistingError: true)
                    _ = await refreshPendingAutoFillHandoffs(accountID: accountID, isAccountLocked: false)
                    if generation == opGeneration {
                        reconcilePostSyncHandoffState()
                    }
                } catch {
                    if generation == opGeneration {
                        lastSyncAttemptFailed = true
                        errorMessage = error.localizedDescription
                        await loadOutbox(accountID: accountID, preserveExistingError: true)
                        _ = await refreshPendingAutoFillHandoffs(accountID: accountID, isAccountLocked: false)
                        if generation == opGeneration {
                            reconcilePostSyncHandoffState()
                        }
                    }
                }
            }

            return outcome
        } catch {
            if generation == opGeneration {
                lastSyncAttemptFailed = true
                errorMessage = error.localizedDescription
                await loadOutbox(accountID: accountID, preserveExistingError: true)
                _ = await refreshPendingAutoFillHandoffs(accountID: accountID, isAccountLocked: false)
                if generation == opGeneration {
                    reconcilePostSyncHandoffState()
                }
            }
            throw error
        }
    }

    /// Best-effort automatic vault sync that skips overlapping in-flight syncs.
    @discardableResult
    public func syncIfNeeded(accountID: String, forceFullSync: Bool = false) async -> SyncOutcome? {
        guard !isSyncing else { return nil }
        return try? await sync(accountID: accountID, forceFullSync: forceFullSync)
    }

    /// Loads pending and conflicted outbox rows, projection health, search index status,
    /// and pending file uploads for `accountID`.
    public func loadOutbox(accountID: String) async {
        await loadOutbox(accountID: accountID, preserveExistingError: false)
    }

    private func loadOutbox(accountID: String, preserveExistingError: Bool) async {
        ensureAccountScope(accountID)
        let opGeneration = generation
        if !preserveExistingError {
            errorMessage = nil
        }
        do {
            let rows = try await syncService.pendingChanges(accountID: accountID)
            guard generation == opGeneration else { return }
            pendingOutbox = rows
            projectionHealth = nil
            if let service = projectionHealthService {
                let health = try await service.projectionHealth(accountID: accountID)
                if generation == opGeneration {
                    projectionHealth = health
                }
            }
        } catch {
            if generation == opGeneration && (!preserveExistingError || errorMessage == nil) {
                errorMessage = error.localizedDescription
            }
        }
        guard generation == opGeneration else { return }
        if let service = searchRecoveryService {
            do {
                let status = try await service.searchIndexStatus(accountID: accountID)
                if generation == opGeneration {
                    searchIndexStatus = status
                }
            } catch let coreError as VaultCoreError where coreError == .locked {
                if generation == opGeneration {
                    searchIndexStatus = nil
                }
            } catch {
                if generation == opGeneration {
                    searchIndexStatus = .unavailable
                }
            }
        } else {
            searchIndexStatus = nil
        }
        guard generation == opGeneration else { return }
        await loadPendingFileUploads(accountID: accountID, preserveExistingError: true)
    }

    /// Retries rebuilding only the local disposable search index for `accountID`
    /// without triggering a network sync or modifying server delivery state.
    public func retrySearchIndex(accountID: String) async {
        ensureAccountScope(accountID)
        guard let service = searchRecoveryService, !isRetryingSearchIndex else { return }
        let opGeneration = generation
        isRetryingSearchIndex = true
        errorMessage = nil
        defer {
            if generation == opGeneration {
                isRetryingSearchIndex = false
            }
        }
        do {
            try await service.retrySearchIndex(accountID: accountID)
            guard generation == opGeneration else { return }
            let status = try await service.searchIndexStatus(accountID: accountID)
            if generation == opGeneration {
                searchIndexStatus = status
            }
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
        }
    }

    /// Subscribe before reading so an upload, outbox update, or sync completing in another scene
    /// cannot leave stale status visible until the next manual refresh.
    func observeSyncStatus(accountID: String) async {
        ensureAccountScope(accountID)
        let captured = generation
        let events: AsyncStream<VaultSessionEvent>?
        if let eventStreamProvider {
            events = await eventStreamProvider()
        } else {
            events = nil
        }
        guard !Task.isCancelled, generation == captured else { return }
        await loadOutbox(accountID: accountID)
        guard !Task.isCancelled, generation == captured else { return }
        await refreshPendingAutoFillHandoffs(accountID: accountID)
        guard let events else { return }
        for await event in events {
            guard !Task.isCancelled, generation == captured else { return }
            switch event {
            case .syncCompleted(let id, let outcome) where id == accountID:
                if !isSyncing {
                    lastOutcome = outcome
                    lastSyncAttemptFailed = false
                    if !outcome.accountKeyChanged {
                        lastSyncedAt = Date()
                    }
                    await loadOutbox(accountID: accountID, preserveExistingError: true)
                    _ = await refreshPendingAutoFillHandoffs(accountID: accountID, isAccountLocked: false)
                    if generation == captured {
                        reconcilePostSyncHandoffState()
                    }
                }
            case .vaultChanged(let id) where id == accountID:
                await loadOutbox(accountID: accountID, preserveExistingError: true)
            case .locked(let id) where id == accountID, .signedOut(let id) where id == accountID:
                clear()
                return
            default: continue
            }
        }
    }

    /// Loads redacted pending file upload jobs for `accountID`.
    public func loadPendingFileUploads(accountID: String) async {
        await loadPendingFileUploads(accountID: accountID, preserveExistingError: false)
    }

    private func loadPendingFileUploads(accountID: String, preserveExistingError: Bool) async {
        ensureAccountScope(accountID)
        let opGeneration = generation
        uploadReadGeneration &+= 1
        let read = uploadReadGeneration
        if !preserveExistingError {
            errorMessage = nil
        }
        guard let service = fileUploadRecoveryService else {
            if generation == opGeneration && uploadReadGeneration == read {
                pendingFileUploads = []
            }
            return
        }
        do {
            let uploads = try await service.pendingFileUploads(accountID: accountID)
            guard generation == opGeneration && uploadReadGeneration == read else { return }
            pendingFileUploads = uploads
        } catch {
            if generation == opGeneration && uploadReadGeneration == read && (!preserveExistingError || errorMessage == nil) {
                errorMessage = error.localizedDescription
            }
        }
    }

    /// Continues known-safe upload work or checks the server for `jobID`.
    /// Never runs against an active or unavailable job, and passes `repromptPassword` when required.
    public func resumeFileUpload(
        accountID: String,
        jobID: UUID,
        repromptPassword: String? = nil
    ) async throws {
        ensureAccountScope(accountID)
        if let existing = pendingFileUploads.first(where: { $0.id == jobID }),
           existing.isActive || existing.state == .unavailable {
            return
        }
        guard activeFileUploadID == nil else { return }
        guard let service = fileUploadRecoveryService else { return }

        let opGeneration = generation
        activeFileUploadID = jobID
        errorMessage = nil
        defer {
            if generation == opGeneration, activeFileUploadID == jobID {
                activeFileUploadID = nil
            }
        }

        do {
            try await service.resumeFileUpload(
                accountID: accountID,
                jobID: jobID,
                repromptPassword: repromptPassword
            )
            guard generation == opGeneration else { return }
            await loadPendingFileUploads(accountID: accountID, preserveExistingError: true)
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
                await loadPendingFileUploads(accountID: accountID, preserveExistingError: true)
            }
            throw error
        }
    }

    /// Explicitly discards only the local file upload job on this device without deleting remote files.
    /// Never runs against an active job.
    public func discardFileUpload(
        accountID: String,
        jobID: UUID
    ) async throws {
        ensureAccountScope(accountID)
        if pendingFileUploads.first(where: { $0.id == jobID })?.isActive == true {
            return
        }
        guard activeFileUploadID == nil else { return }
        guard let service = fileUploadRecoveryService else { return }

        let opGeneration = generation
        activeFileUploadID = jobID
        errorMessage = nil
        defer {
            if generation == opGeneration, activeFileUploadID == jobID {
                activeFileUploadID = nil
            }
        }

        do {
            try await service.discardFileUpload(accountID: accountID, jobID: jobID)
            guard generation == opGeneration else { return }
            await loadPendingFileUploads(accountID: accountID, preserveExistingError: true)
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
                await loadPendingFileUploads(accountID: accountID, preserveExistingError: true)
            }
            throw error
        }
    }

    /// Refreshes non-sensitive account-level counts of staged and quarantined AutoFill inbox files.
    ///
    /// Safe to invoke whether `accountID` is locked or unlocked; never decrypts envelopes and
    /// never overwrites an unreadable storage error with zero.
    @discardableResult
    public func refreshPendingAutoFillHandoffs(
        accountID: String,
        isAccountLocked: Bool = false
    ) async -> PendingAutoFillHandoffStatus? {
        ensureAccountScope(accountID)
        let opGeneration = generation
        do {
            let status = try await syncService.pendingAutoFillHandoffStatus(accountID: accountID)
            guard generation == opGeneration else {
                return status
            }
            pendingAutoFillStatus = status
            isAutoFillStatusIndeterminate = false

            if isAccountLocked {
                if status.hasPendingEvents {
                    lastHandoffOutcome = .waitingForUnlock(pendingCount: status.pendingEventCount)
                } else if status.hasQuarantinedEvents {
                    lastHandoffOutcome = .needsAttention(
                        quarantinedCount: status.quarantinedEventCount,
                        isIndeterminate: false
                    )
                } else if case .waitingForUnlock = lastHandoffOutcome {
                    lastHandoffOutcome = nil
                }
            } else if status.hasQuarantinedEvents, lastHandoffOutcome == nil {
                lastHandoffOutcome = .needsAttention(
                    quarantinedCount: status.quarantinedEventCount,
                    isIndeterminate: false
                )
            } else if !status.hasAnyPendingWork, case .waitingForUnlock = lastHandoffOutcome {
                lastHandoffOutcome = nil
            }
            return status
        } catch {
            if generation == opGeneration {
                isAutoFillStatusIndeterminate = true
                lastHandoffOutcome = .needsAttention(
                    quarantinedCount: pendingAutoFillStatus.quarantinedEventCount,
                    isIndeterminate: true
                )
            }
            return nil
        }
    }

    /// Resolves a conflicted outbox row using `.useServer` or `.keepLocalCopy`.
    public func resolveOutboxIssue(
        accountID: String,
        outboxID: Int64,
        action: OutboxResolutionAction
    ) async throws {
        ensureAccountScope(accountID)
        let opGeneration = generation
        isResolvingOutbox = true
        errorMessage = nil
        defer {
            if generation == opGeneration {
                isResolvingOutbox = false
            }
        }

        do {
            try await syncService.resolveOutboxIssue(
                accountID: accountID,
                outboxID: outboxID,
                action: action
            )
            let rows = try await syncService.pendingChanges(accountID: accountID)
            if generation == opGeneration {
                pendingOutbox = rows
                if let service = projectionHealthService,
                   let health = try? await service.projectionHealth(accountID: accountID),
                   generation == opGeneration {
                    projectionHealth = health
                }
                reconcilePostSyncHandoffState()
            }
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Drains any pending AutoFill handoffs into the encrypted local vault, refreshes outbox and
    /// inbox status, and optionally queues a follow-up sync when items were imported.
    @discardableResult
    public func drainPasskeyHandoffs(
        accountID: String,
        queueSyncAfterImport: Bool = false
    ) async throws -> Int {
        ensureAccountScope(accountID)
        let opGeneration = generation
        isDrainingPasskeys = true
        errorMessage = nil

        let count: Int
        do {
            count = try await syncService.drainPasskeyHandoffs(accountID: accountID)
            guard generation == opGeneration else {
                return count
            }
            if count > 0 {
                lastDrainedPasskeyCount = count
                pendingImportedCountForSync += count
            }
            await loadOutbox(accountID: accountID, preserveExistingError: true)
            _ = await refreshPendingAutoFillHandoffs(accountID: accountID, isAccountLocked: false)
            if generation == opGeneration {
                isDrainingPasskeys = false
                updatePostDrainFeedback(importedCount: count)
            }
        } catch {
            if generation == opGeneration {
                isDrainingPasskeys = false
                errorMessage = error.localizedDescription
                _ = await refreshPendingAutoFillHandoffs(accountID: accountID, isAccountLocked: false)
            }
            throw error
        }

        guard generation == opGeneration else {
            return count
        }

        if queueSyncAfterImport,
           count > 0 || (hasQueuedPostImportSync && hasPendingServerDelivery) {
            _ = await syncAfterHandoffImportIfNeeded(
                accountID: accountID,
                importedCount: count > 0 ? count : pendingImportedCountForSync
            )
        }

        return count
    }

    /// Queues or executes a best-effort sync after AutoFill handoff import.
    ///
    /// If another sync is already in flight, records a coalesced follow-up sync so newly imported
    /// outbox rows are flushed once the active sync finishes. Offline or transport failures keep
    /// the local import truthful (`.importedPendingSync`) without erasing local state.
    @discardableResult
    public func syncAfterHandoffImportIfNeeded(
        accountID: String,
        importedCount: Int
    ) async -> SyncOutcome? {
        ensureAccountScope(accountID)
        let opGeneration = generation
        if importedCount > 0 && pendingImportedCountForSync == 0 {
            pendingImportedCountForSync = importedCount
        }
        hasQueuedPostImportSync = true

        if isSyncing {
            queuedFollowUpSyncAccountID = accountID
            reconcilePostSyncHandoffState()
            return nil
        }

        queuedFollowUpSyncAccountID = nil
        do {
            let outcome = try await sync(accountID: accountID, forceFullSync: false)
            return outcome
        } catch {
            if generation == opGeneration {
                hasQueuedPostImportSync = hasPendingServerDelivery || pendingImportedCountForSync > 0
                reconcilePostSyncHandoffState()
            }
            return nil
        }
    }

    public func clear() {
        generation &+= 1
        scopedAccountID = nil
        isSyncing = false
        lastOutcome = nil
        lastSyncedAt = nil
        lastSyncAttemptFailed = false
        pendingOutbox = []
        pendingFileUploads = []
        activeFileUploadID = nil
        projectionHealth = nil
        searchIndexStatus = nil
        isRetryingSearchIndex = false
        isResolvingOutbox = false
        isDrainingPasskeys = false
        lastDrainedPasskeyCount = 0
        pendingAutoFillStatus = PendingAutoFillHandoffStatus()
        isAutoFillStatusIndeterminate = false
        lastHandoffOutcome = nil
        hasQueuedPostImportSync = false
        queuedFollowUpSyncAccountID = nil
        pendingImportedCountForSync = 0
        errorMessage = nil
    }

    // MARK: - Private Feedback Helpers

    private func updatePostDrainFeedback(importedCount: Int) {
        if isAutoFillStatusIndeterminate {
            lastHandoffOutcome = .needsAttention(
                quarantinedCount: pendingAutoFillStatus.quarantinedEventCount,
                isIndeterminate: true
            )
            return
        }

        if pendingAutoFillStatus.hasPendingEvents {
            lastHandoffOutcome = .stagedRemaining(
                importedCount: importedCount,
                pendingCount: pendingAutoFillStatus.pendingEventCount,
                quarantinedCount: pendingAutoFillStatus.quarantinedEventCount
            )
            return
        }

        if importedCount > 0 {
            lastHandoffOutcome = .importedPendingSync(
                importedCount: pendingImportedCountForSync,
                queuedOutboxCount: queuedOutbox.count
            )
            hasQueuedPostImportSync = hasPendingServerDelivery || hasQueuedPostImportSync
        } else if pendingAutoFillStatus.hasQuarantinedEvents {
            lastHandoffOutcome = .needsAttention(
                quarantinedCount: pendingAutoFillStatus.quarantinedEventCount,
                isIndeterminate: false
            )
        } else if case .waitingForUnlock = lastHandoffOutcome {
            lastHandoffOutcome = nil
        }
    }

    private func reconcilePostSyncHandoffState() {
        if isAutoFillStatusIndeterminate {
            lastHandoffOutcome = .needsAttention(
                quarantinedCount: pendingAutoFillStatus.quarantinedEventCount,
                isIndeterminate: true
            )
            return
        }

        if pendingAutoFillStatus.hasPendingEvents {
            lastHandoffOutcome = .stagedRemaining(
                importedCount: pendingImportedCountForSync > 0 ? pendingImportedCountForSync : lastDrainedPasskeyCount,
                pendingCount: pendingAutoFillStatus.pendingEventCount,
                quarantinedCount: pendingAutoFillStatus.quarantinedEventCount
            )
            return
        }

        if pendingImportedCountForSync > 0 {
            if !hasPendingServerDelivery
                && !hasOutboxIssues
                && !pendingAutoFillStatus.hasQuarantinedEvents
                && errorMessage == nil
                && !lastSyncAttemptFailed
                && lastOutcome?.deliveryInterrupted != true
                && queuedFollowUpSyncAccountID == nil {
                lastHandoffOutcome = .importedAndSynced(importedCount: pendingImportedCountForSync)
                pendingImportedCountForSync = 0
                hasQueuedPostImportSync = false
            } else {
                lastHandoffOutcome = .importedPendingSync(
                    importedCount: pendingImportedCountForSync,
                    queuedOutboxCount: queuedOutbox.count
                )
                hasQueuedPostImportSync = hasPendingServerDelivery
                    || queuedFollowUpSyncAccountID != nil
                    || errorMessage != nil
                    || lastOutcome?.deliveryInterrupted == true
            }
            return
        }

        if pendingAutoFillStatus.hasQuarantinedEvents {
            lastHandoffOutcome = .needsAttention(
                quarantinedCount: pendingAutoFillStatus.quarantinedEventCount,
                isIndeterminate: false
            )
        } else if !hasPendingServerDelivery && queuedFollowUpSyncAccountID == nil {
            hasQueuedPostImportSync = false
        }
    }
}
