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
    public private(set) var projectionHealth: ProjectionHealth?
    public private(set) var pendingOutbox: [PendingChangeSummary] = []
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

    private let core: any VaultCoreServicing
    private var generation: UInt64 = 0
    private var scopedAccountID: String?
    private var uploadReadGeneration: UInt64 = 0
    private var queuedFollowUpSyncAccountID: String?
    private var pendingImportedCountForSync: Int = 0

    public init(core: any VaultCoreServicing) {
        self.core = core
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
        errorMessage = nil
        defer {
            if generation == opGeneration {
                isSyncing = false
            }
        }

        do {
            var outcome = try await core.sync(accountID: accountID, forceFullSync: forceFullSync)
            guard generation == opGeneration else {
                return outcome
            }
            lastOutcome = outcome
            lastSyncedAt = Date()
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
                    let followUpOutcome = try await core.sync(accountID: accountID, forceFullSync: false)
                    guard generation == opGeneration else {
                        return followUpOutcome
                    }
                    outcome = followUpOutcome
                    lastOutcome = followUpOutcome
                    lastSyncedAt = Date()
                    await loadOutbox(accountID: accountID, preserveExistingError: true)
                    _ = await refreshPendingAutoFillHandoffs(accountID: accountID, isAccountLocked: false)
                    if generation == opGeneration {
                        reconcilePostSyncHandoffState()
                    }
                } catch {
                    if generation == opGeneration {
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

    /// Loads pending and conflicted outbox rows, projection health, and pending file uploads for `accountID`.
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
            let rows = try await core.pendingChanges(accountID: accountID)
            guard generation == opGeneration else { return }
            pendingOutbox = rows
            projectionHealth = nil
            if let service = core as? any ProjectionHealthServicing {
                let health = try await service.projectionHealth(accountID: accountID)
                if generation == opGeneration { projectionHealth = health }
            }
        } catch {
            if generation == opGeneration && (!preserveExistingError || errorMessage == nil) {
                errorMessage = error.localizedDescription
            }
        }
        guard generation == opGeneration else { return }
        await loadPendingFileUploads(accountID: accountID, preserveExistingError: true)
    }

    /// Subscribe before reading so an upload completing in another scene cannot
    /// leave a disabled row visible until the next manual refresh.
    func observeSyncStatus(accountID: String) async {
        ensureAccountScope(accountID)
        let captured = generation
        let events = await core.events()
        guard !Task.isCancelled, generation == captured else { return }
        await loadOutbox(accountID: accountID)
        guard !Task.isCancelled, generation == captured else { return }
        await refreshPendingAutoFillHandoffs(accountID: accountID)
        for await event in events {
            guard !Task.isCancelled, generation == captured else { return }
            switch event {
            case .vaultChanged(let id) where id == accountID:
                await loadPendingFileUploads(accountID: accountID, preserveExistingError: true)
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
        guard let service = core as? any FileUploadRecoveryServicing else {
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
        guard let service = core as? any FileUploadRecoveryServicing else { return }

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
        guard let service = core as? any FileUploadRecoveryServicing else { return }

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
            let status = try await core.pendingAutoFillHandoffStatus(accountID: accountID)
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
            try await core.resolveOutboxIssue(
                accountID: accountID,
                outboxID: outboxID,
                action: action
            )
            let rows = try await core.pendingChanges(accountID: accountID)
            if generation == opGeneration {
                pendingOutbox = rows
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
            count = try await core.drainPasskeyHandoffs(accountID: accountID)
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
        pendingOutbox = []
        pendingFileUploads = []
        activeFileUploadID = nil
        projectionHealth = nil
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
                && queuedFollowUpSyncAccountID == nil {
                lastHandoffOutcome = .importedAndSynced(importedCount: pendingImportedCountForSync)
                pendingImportedCountForSync = 0
                hasQueuedPostImportSync = false
            } else {
                lastHandoffOutcome = .importedPendingSync(
                    importedCount: pendingImportedCountForSync,
                    queuedOutboxCount: queuedOutbox.count
                )
                hasQueuedPostImportSync = hasPendingServerDelivery || queuedFollowUpSyncAccountID != nil || errorMessage != nil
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
