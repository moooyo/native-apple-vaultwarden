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

    public var hasPendingAutoFillHandoffs: Bool {
        pendingAutoFillStatus.hasAnyPendingWork || isAutoFillStatusIndeterminate
    }

    private let core: any VaultCoreServicing
    private var generation: UInt64 = 0
    private var queuedFollowUpSyncAccountID: String?
    private var pendingImportedCountForSync: Int = 0

    public init(core: any VaultCoreServicing) {
        self.core = core
    }

    /// Triggers a vault sync (incremental by default, or full when `forceFullSync` is `true`).
    @discardableResult
    public func sync(accountID: String, forceFullSync: Bool = false) async throws -> SyncOutcome {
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

    /// Loads pending and conflicted outbox rows for `accountID`.
    public func loadOutbox(accountID: String) async {
        await loadOutbox(accountID: accountID, preserveExistingError: false)
    }

    private func loadOutbox(accountID: String, preserveExistingError: Bool) async {
        let opGeneration = generation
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
        isSyncing = false
        lastOutcome = nil
        lastSyncedAt = nil
        pendingOutbox = []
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
