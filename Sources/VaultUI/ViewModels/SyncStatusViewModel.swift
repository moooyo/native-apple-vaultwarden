import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

// MARK: - AutoFill Handoff Feedback

/// Truthful user-visible status of AutoFill handoff staging, local import, and server delivery.
public enum AutoFillHandoffFeedback: Sendable, Equatable {
    case waitingForUnlock(pendingCount: Int)
    case importedAndSynced(importedCount: Int)
    case importedPendingSync(importedCount: Int, queuedOutboxCount: Int)
    case stagedRemaining(importedCount: Int, pendingCount: Int, quarantinedCount: Int)
    case needsAttention(quarantinedCount: Int, isIndeterminate: Bool)
}

// MARK: - Sync & Outbox Status ViewModel

/// Synchronization, pending outbox inspection/conflict resolution, file upload recovery,
/// and AutoFill handoff ViewModel.
@MainActor
@Observable
public final class SyncStatusViewModel {
    public private(set) var isSyncing: Bool = false
    public private(set) var lastOutcome: SyncOutcome?
    public private(set) var lastAttemptedSyncAt: Date?
    public private(set) var lastSuccessfulPullAt: Date?
    public private(set) var lastFullyVerifiedAt: Date?
    public var lastSyncedAt: Date? { lastSuccessfulPullAt }
    public private(set) var lastSyncAttemptFailed: Bool = false

    public private(set) var pendingOutbox: [PendingChangeSummary] = [] {
        didSet {
            earliestPendingIDByEntity = PendingDeliveryReason.earliestCommandIDs(in: pendingOutbox)
        }
    }
    public private(set) var pendingFileUploads: [PendingFileUpload] = []
    public private(set) var rescanRequired: Bool = false
    public private(set) var pendingAutoFillStatus: PendingAutoFillHandoffStatus = PendingAutoFillHandoffStatus()
    public private(set) var isAutoFillStatusIndeterminate: Bool = false
    public private(set) var statusReadFailed: Bool = false
    public private(set) var isLoadingStatus: Bool = false

    public private(set) var activeAccountID: String?
    public private(set) var activeFileUploadID: UUID?
    public private(set) var isResolvingOutbox: Bool = false
    public private(set) var isDrainingPasskeys: Bool = false
    public private(set) var lastDrainedPasskeyCount: Int = 0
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

    public func pendingReason(for row: PendingChangeSummary) -> PendingDeliveryReason {
        let key = PendingDeliveryReason.EntityKey(entityType: row.entityType, entityID: row.entityID)
        return PendingDeliveryReason.classify(row, earliestCommandIDForEntity: earliestPendingIDByEntity[key])
    }

    public var statusReport: SyncStatusReport {
        SyncStatusReport.reduce(
            SyncStatusReportInput(
                lastOutcome: lastOutcome,
                lastSyncAttemptFailed: lastSyncAttemptFailed,
                isLoading: isLoadingStatus,
                pendingCommands: pendingOutbox,
                fileUploads: pendingFileUploads,
                rescanRequired: rescanRequired,
                autoFillInbox: pendingAutoFillStatus,
                autoFillInboxUnavailable: isAutoFillStatusIndeterminate,
                statusReadFailed: statusReadFailed
            ),
            earliestCommandIDs: earliestPendingIDByEntity
        )
    }

    public var hasPartialPull: Bool {
        switch statusReport.pull {
        case .partial, .refreshRequired: true
        case .notRun, .upToDate, .completed, .accountKeyChanged, .failed: false
        }
    }

    public var isDeliveryInterrupted: Bool {
        statusReport.delivery.interrupted
    }

    @ObservationIgnored private var earliestPendingIDByEntity: [PendingDeliveryReason.EntityKey: Int64] = [:]
    private let syncService: any VaultSyncServicing
    private let eventStreamProvider: (@Sendable () async -> AsyncStream<VaultSessionEvent>)?
    private let fileUploadRecoveryService: (any FileUploadRecoveryServicing)?
    private let now: @Sendable () -> Date

    private var generation: UInt64 = 0
    private var syncExecutionSequence: UInt64 = 0
    private var inFlightSyncCount: Int = 0
    private var scopedAccountID: String?
    private var statusLoadSequence: UInt64 = 0
    private var fileUploadsSequence: UInt64 = 0
    private var inboxSequence: UInt64 = 0
    private var queuedFollowUpSyncAccountID: String?
    private var pendingImportedCountForSync: Int = 0

    public init(
        capabilities: SyncStatusCapabilities,
        now: @escaping @Sendable () -> Date = Date.init
    ) {
        self.syncService = capabilities.sync
        self.eventStreamProvider = capabilities.eventStream
        self.fileUploadRecoveryService = capabilities.fileUploadRecovery
        self.now = now
    }

    public convenience init(
        core: any VaultSyncServicing,
        events: (any VaultEventServicing)? = nil,
        fileUploadRecovery: (any FileUploadRecoveryServicing)? = nil
    ) {
        self.init(
            capabilities: SyncStatusCapabilities(
                sync: core,
                events: events,
                fileUploadRecovery: fileUploadRecovery
            )
        )
    }

    private func ensureAccountScope(_ accountID: String) {
        if let previous = scopedAccountID, previous != accountID {
            clear()
        }
        scopedAccountID = accountID
        activeAccountID = accountID
    }

    private func recordPullOutcome(_ outcome: SyncOutcome, at timestamp: Date) {
        // R24: A narrow incremental push never establishes full-inventory coverage,
        // never advances `lastSuccessfulPullAt`, and never clears a broader sync failure.
        guard !outcome.isIncremental else { return }
        lastAttemptedSyncAt = timestamp
        lastOutcome = outcome
        lastSyncAttemptFailed = false
        if !outcome.accountKeyChanged && !outcome.partialPull {
            lastSuccessfulPullAt = timestamp
        }
    }

    private func updateLastFullyVerifiedIfAppropriate() {
        if statusReport.isFullySynchronized {
            lastFullyVerifiedAt = now()
        }
    }

    // MARK: - Sync

    /// Triggers a vault sync (incremental by default, or full when `forceFullSync` is `true`).
    @discardableResult
    public func sync(accountID: String, forceFullSync: Bool = false) async throws -> SyncOutcome {
        ensureAccountScope(accountID)
        let opGeneration = generation
        syncExecutionSequence &+= 1
        let execID = syncExecutionSequence
        inFlightSyncCount += 1
        isSyncing = true
        // R20: Invalidate prior verified green synchronously before suspension so an in-flight
        // retry can never flash "Up to Date" while a sync is still running.
        lastOutcome = nil
        lastSyncAttemptFailed = false
        lastAttemptedSyncAt = now()
        errorMessage = nil
        isLoadingStatus = true
        defer {
            if generation == opGeneration {
                inFlightSyncCount = max(0, inFlightSyncCount - 1)
                isSyncing = inFlightSyncCount > 0
            }
        }

        do {
            var outcome = try await syncService.sync(accountID: accountID, forceFullSync: forceFullSync)
            guard generation == opGeneration, syncExecutionSequence == execID else {
                return outcome
            }
            isLoadingStatus = true
            recordPullOutcome(outcome, at: now())

            await refreshStatus(
                accountID: accountID,
                includeInbox: true,
                isAccountLocked: false,
                preserveExistingError: true
            )
            guard generation == opGeneration, syncExecutionSequence == execID else {
                return outcome
            }

            // If an AutoFill handoff imported items while this sync was in flight, run one
            // coalesced follow-up sync pass so newly queued outbox work is not stranded.
            if !outcome.accountKeyChanged,
               !Task.isCancelled,
               queuedFollowUpSyncAccountID == accountID {
                queuedFollowUpSyncAccountID = nil
                do {
                    isLoadingStatus = true
                    let followUpOutcome = try await syncService.sync(accountID: accountID, forceFullSync: false)
                    guard generation == opGeneration, syncExecutionSequence == execID else {
                        return followUpOutcome
                    }
                    outcome = followUpOutcome
                    recordPullOutcome(followUpOutcome, at: now())
                    await refreshStatus(
                        accountID: accountID,
                        includeInbox: true,
                        isAccountLocked: false,
                        preserveExistingError: true
                    )
                } catch {
                    if generation == opGeneration, syncExecutionSequence == execID {
                        lastAttemptedSyncAt = now()
                        lastSyncAttemptFailed = true
                        errorMessage = error.localizedDescription
                        await refreshStatus(
                            accountID: accountID,
                            includeInbox: true,
                            isAccountLocked: false,
                            preserveExistingError: true
                        )
                    }
                }
            }

            return outcome
        } catch {
            if generation == opGeneration, syncExecutionSequence == execID {
                lastAttemptedSyncAt = now()
                lastSyncAttemptFailed = true
                errorMessage = error.localizedDescription
                await refreshStatus(
                    accountID: accountID,
                    includeInbox: true,
                    isAccountLocked: false,
                    preserveExistingError: true
                )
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

    // MARK: - Status Loading

    /// Loads pending outbox commands, rescan state, file uploads, and AutoFill inbox status for `accountID`.
    public func loadOutbox(accountID: String) async {
        await refreshStatus(
            accountID: accountID,
            includeInbox: true,
            isAccountLocked: false,
            preserveExistingError: false
        )
    }

    private func refreshStatus(
        accountID: String,
        includeInbox: Bool,
        isAccountLocked: Bool,
        preserveExistingError: Bool
    ) async {
        ensureAccountScope(accountID)
        let opGeneration = generation
        statusLoadSequence &+= 1
        let seq = statusLoadSequence
        fileUploadsSequence &+= 1
        let uploadSeq = fileUploadsSequence
        var inboxSeq: UInt64?
        if includeInbox {
            inboxSequence &+= 1
            inboxSeq = inboxSequence
        }

        isLoadingStatus = true
        if !preserveExistingError {
            errorMessage = nil
        }

        var firstError: String?
        var readFailed = false

        let commands: [PendingChangeSummary]?
        do {
            commands = try await syncService.pendingChanges(accountID: accountID)
        } catch {
            commands = nil
            readFailed = true
            firstError = firstError ?? error.localizedDescription
        }
        guard generation == opGeneration, statusLoadSequence == seq else { return }

        let rescan: Bool?
        do {
            rescan = try await syncService.requiresFullRefresh(accountID: accountID)
        } catch {
            rescan = nil
            readFailed = true
            firstError = firstError ?? error.localizedDescription
        }
        guard generation == opGeneration, statusLoadSequence == seq else { return }

        let uploads: [PendingFileUpload]?
        if let service = fileUploadRecoveryService {
            do {
                uploads = try await service.pendingFileUploads(accountID: accountID)
            } catch {
                uploads = nil
                readFailed = true
                firstError = firstError ?? error.localizedDescription
            }
        } else {
            uploads = []
        }
        guard generation == opGeneration, statusLoadSequence == seq else { return }

        var inboxStatus: PendingAutoFillHandoffStatus?
        var inboxFailed = false
        if includeInbox {
            do {
                inboxStatus = try await syncService.pendingAutoFillHandoffStatus(accountID: accountID)
            } catch {
                inboxFailed = true
            }
            guard generation == opGeneration, statusLoadSequence == seq else { return }
        }

        if let commands {
            pendingOutbox = commands
        }
        if let rescan {
            rescanRequired = rescan
        }
        if let uploads, fileUploadsSequence == uploadSeq {
            pendingFileUploads = uploads
        }
        if let inboxSeq, inboxSequence == inboxSeq {
            if inboxFailed {
                isAutoFillStatusIndeterminate = true
            } else if let inboxStatus {
                pendingAutoFillStatus = inboxStatus
                isAutoFillStatusIndeterminate = false
            }
        }

        statusReadFailed = readFailed
        isLoadingStatus = false

        if let firstError, (!preserveExistingError || errorMessage == nil) {
            errorMessage = firstError
        }

        if includeInbox {
            applyInboxFeedback(isAccountLocked: isAccountLocked)
        }
        reconcilePostSyncHandoffState()
        updateLastFullyVerifiedIfAppropriate()
    }

    // MARK: - Multi-Scene Observation

    /// Subscribes to vault session events before reading so an upload, outbox update,
    /// or sync completing in another scene refreshes status without waiting for a manual pull.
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
        guard let events else { return }

        for await event in events {
            guard !Task.isCancelled, generation == captured else { return }
            switch event {
            case .syncCompleted(let id, let outcome) where id == accountID:
                if !isSyncing {
                    if !outcome.isIncremental {
                        isLoadingStatus = true
                        recordPullOutcome(outcome, at: now())
                    }
                    await refreshStatus(
                        accountID: accountID,
                        includeInbox: true,
                        isAccountLocked: false,
                        preserveExistingError: true
                    )
                }
            case .vaultChanged(let id) where id == accountID:
                await refreshStatus(
                    accountID: accountID,
                    includeInbox: true,
                    isAccountLocked: false,
                    preserveExistingError: true
                )
            case .locked(let id) where id == accountID, .signedOut(let id) where id == accountID:
                clear()
                return
            default:
                continue
            }
        }
    }

    // MARK: - File Upload Recovery

    /// Loads redacted pending file upload jobs for `accountID`.
    public func loadPendingFileUploads(accountID: String) async {
        await loadPendingFileUploads(accountID: accountID, preserveExistingError: false)
    }

    private func loadPendingFileUploads(accountID: String, preserveExistingError: Bool) async {
        ensureAccountScope(accountID)
        let opGeneration = generation
        fileUploadsSequence &+= 1
        let read = fileUploadsSequence
        if !preserveExistingError {
            errorMessage = nil
        }
        guard let service = fileUploadRecoveryService else {
            if generation == opGeneration && fileUploadsSequence == read {
                pendingFileUploads = []
            }
            return
        }
        do {
            let uploads = try await service.pendingFileUploads(accountID: accountID)
            guard generation == opGeneration && fileUploadsSequence == read else { return }
            pendingFileUploads = uploads
            reconcilePostSyncHandoffState()
            updateLastFullyVerifiedIfAppropriate()
        } catch {
            if generation == opGeneration && fileUploadsSequence == read {
                statusReadFailed = true
                if !preserveExistingError || errorMessage == nil {
                    errorMessage = error.localizedDescription
                }
                reconcilePostSyncHandoffState()
            }
        }
    }

    /// Continues known-safe upload work or checks the server for `jobID`.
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

    /// Discards only the local file upload job on this device without deleting remote files.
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

    // MARK: - AutoFill Handoff Inbox

    /// Refreshes non-sensitive account-level counts of staged and quarantined AutoFill inbox files.
    @discardableResult
    public func refreshPendingAutoFillHandoffs(
        accountID: String,
        isAccountLocked: Bool = false
    ) async -> PendingAutoFillHandoffStatus? {
        ensureAccountScope(accountID)
        let opGeneration = generation
        inboxSequence &+= 1
        let seq = inboxSequence

        do {
            let status = try await syncService.pendingAutoFillHandoffStatus(accountID: accountID)
            guard generation == opGeneration, inboxSequence == seq else {
                return status
            }
            pendingAutoFillStatus = status
            isAutoFillStatusIndeterminate = false
            applyInboxFeedback(isAccountLocked: isAccountLocked)
            if !isAccountLocked {
                reconcilePostSyncHandoffState()
                updateLastFullyVerifiedIfAppropriate()
            }
            return status
        } catch {
            if generation == opGeneration, inboxSequence == seq {
                isAutoFillStatusIndeterminate = true
                lastHandoffOutcome = .needsAttention(
                    quarantinedCount: pendingAutoFillStatus.quarantinedEventCount,
                    isIndeterminate: true
                )
            }
            return nil
        }
    }

    private func applyInboxFeedback(isAccountLocked: Bool) {
        if isAutoFillStatusIndeterminate {
            lastHandoffOutcome = .needsAttention(
                quarantinedCount: pendingAutoFillStatus.quarantinedEventCount,
                isIndeterminate: true
            )
            return
        }
        let status = pendingAutoFillStatus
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
    }

    // MARK: - Outbox Resolution & Handoff Drain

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
            guard generation == opGeneration else { return }
            await refreshStatus(
                accountID: accountID,
                includeInbox: false,
                isAccountLocked: false,
                preserveExistingError: true
            )
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Drains pending AutoFill handoffs into the encrypted local vault, refreshes outbox and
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
            await refreshStatus(
                accountID: accountID,
                includeInbox: true,
                isAccountLocked: false,
                preserveExistingError: true
            )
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
            return try await sync(accountID: accountID, forceFullSync: false)
        } catch {
            if generation == opGeneration {
                hasQueuedPostImportSync = hasPendingServerDelivery || pendingImportedCountForSync > 0
                reconcilePostSyncHandoffState()
            }
            return nil
        }
    }

    /// Clears all account-scoped status, lists, and timestamps on lock or account switch.
    public func clear() {
        generation &+= 1
        syncExecutionSequence &+= 1
        statusLoadSequence &+= 1
        fileUploadsSequence &+= 1
        inboxSequence &+= 1

        scopedAccountID = nil
        activeAccountID = nil
        inFlightSyncCount = 0
        isSyncing = false
        lastOutcome = nil
        lastAttemptedSyncAt = nil
        lastSuccessfulPullAt = nil
        lastFullyVerifiedAt = nil
        lastSyncAttemptFailed = false
        pendingOutbox = []
        pendingFileUploads = []
        rescanRequired = false
        pendingAutoFillStatus = PendingAutoFillHandoffStatus()
        isAutoFillStatusIndeterminate = false
        statusReadFailed = false
        isLoadingStatus = false
        activeFileUploadID = nil
        isResolvingOutbox = false
        isDrainingPasskeys = false
        lastDrainedPasskeyCount = 0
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
        let report = statusReport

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
            if report.isFullySynchronized
                && errorMessage == nil
                && !lastSyncAttemptFailed
                && queuedFollowUpSyncAccountID == nil {
                lastHandoffOutcome = .importedAndSynced(importedCount: pendingImportedCountForSync)
                pendingImportedCountForSync = 0
                hasQueuedPostImportSync = false
            } else if statusReadFailed {
                lastHandoffOutcome = .needsAttention(
                    quarantinedCount: pendingAutoFillStatus.quarantinedEventCount,
                    isIndeterminate: true
                )
                hasQueuedPostImportSync = hasPendingServerDelivery
                    || queuedFollowUpSyncAccountID != nil
                    || errorMessage != nil
                    || lastOutcome?.deliveryInterrupted == true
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
            if case .needsAttention(_, true) = lastHandoffOutcome, !statusReadFailed {
                lastHandoffOutcome = nil
            }
        }
    }
}
