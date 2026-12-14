import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

// MARK: - AutoFill Handoff Feedback

/// User-visible status of AutoFill handoff staging and server upload.
public enum AutoFillHandoffFeedback: Sendable, Equatable {
    case waitingForUnlock(pendingCount: Int)
    case importedAndSynced(importedCount: Int)
    case stagedRemaining(importedCount: Int, pendingCount: Int, quarantinedCount: Int)
    case needsAttention(quarantinedCount: Int, isIndeterminate: Bool)
}

// MARK: - Sync Status ViewModel

/// Lightweight synchronization and AutoFill handoff ViewModel for the online-first client.
@MainActor
@Observable
public final class SyncStatusViewModel {
    public private(set) var isSyncing: Bool = false
    public private(set) var lastOutcome: SyncOutcome?
    public private(set) var lastAttemptedSyncAt: Date?
    public private(set) var lastSuccessfulPullAt: Date?
    public var lastSyncedAt: Date? { lastSuccessfulPullAt }
    public private(set) var lastSyncAttemptFailed: Bool = false

    public private(set) var rescanRequired: Bool = false
    public private(set) var pendingAutoFillStatus: PendingAutoFillHandoffStatus = PendingAutoFillHandoffStatus()
    public private(set) var isAutoFillStatusIndeterminate: Bool = false

    public private(set) var activeAccountID: String?
    public private(set) var isDrainingPasskeys: Bool = false
    public private(set) var lastDrainedPasskeyCount: Int = 0
    public private(set) var lastHandoffOutcome: AutoFillHandoffFeedback?
    public var errorMessage: String?

    public var hasPendingAutoFillHandoffs: Bool {
        pendingAutoFillStatus.hasAnyPendingWork || isAutoFillStatusIndeterminate
    }

    public var statusReport: SyncStatusReport {
        SyncStatusReport.reduce(
            lastOutcome: lastOutcome,
            lastSyncAttemptFailed: lastSyncAttemptFailed,
            rescanRequired: rescanRequired,
            autoFillInbox: pendingAutoFillStatus,
            autoFillStatusIndeterminate: isAutoFillStatusIndeterminate
        )
    }

    public var hasPartialPull: Bool {
        lastOutcome?.partialPull == true || rescanRequired
    }

    private let syncService: any VaultSyncServicing
    private let eventStreamProvider: (@Sendable () async -> AsyncStream<VaultSessionEvent>)?
    private let now: @Sendable () -> Date

    private var generation: UInt64 = 0
    private var syncExecutionSequence: UInt64 = 0
    private var inFlightSyncCount: Int = 0
    private var scopedAccountID: String?
    private var statusLoadSequence: UInt64 = 0
    private var inboxSequence: UInt64 = 0

    public init(
        capabilities: SyncStatusCapabilities,
        now: @escaping @Sendable () -> Date = Date.init
    ) {
        self.syncService = capabilities.sync
        self.eventStreamProvider = capabilities.eventStream
        self.now = now
    }

    public convenience init(
        core: any VaultSyncServicing,
        events: (any VaultEventServicing)? = nil
    ) {
        self.init(
            capabilities: SyncStatusCapabilities(
                sync: core,
                events: events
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
        guard !outcome.isIncremental else { return }
        lastAttemptedSyncAt = timestamp
        lastOutcome = outcome
        lastSyncAttemptFailed = false
        if !outcome.accountKeyChanged && !outcome.partialPull {
            lastSuccessfulPullAt = timestamp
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
        lastOutcome = nil
        lastSyncAttemptFailed = false
        lastAttemptedSyncAt = now()
        errorMessage = nil
        defer {
            if generation == opGeneration {
                inFlightSyncCount = max(0, inFlightSyncCount - 1)
                isSyncing = inFlightSyncCount > 0
            }
        }

        do {
            let outcome = try await syncService.sync(accountID: accountID, forceFullSync: forceFullSync)
            guard generation == opGeneration, syncExecutionSequence == execID else {
                return outcome
            }
            recordPullOutcome(outcome, at: now())
            await refreshStatus(
                accountID: accountID,
                isAccountLocked: false,
                preserveExistingError: true
            )
            return outcome
        } catch {
            if generation == opGeneration, syncExecutionSequence == execID {
                lastAttemptedSyncAt = now()
                lastSyncAttemptFailed = true
                errorMessage = error.localizedDescription
                await refreshStatus(
                    accountID: accountID,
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

    /// Loads rescan state and AutoFill inbox status for `accountID`.
    public func loadStatus(accountID: String) async {
        await refreshStatus(
            accountID: accountID,
            isAccountLocked: false,
            preserveExistingError: false
        )
    }

    private func refreshStatus(
        accountID: String,
        isAccountLocked: Bool,
        preserveExistingError: Bool
    ) async {
        ensureAccountScope(accountID)
        let opGeneration = generation
        statusLoadSequence &+= 1
        let seq = statusLoadSequence
        inboxSequence &+= 1
        let inboxSeq = inboxSequence

        if !preserveExistingError {
            errorMessage = nil
        }

        let rescan: Bool?
        do {
            rescan = try await syncService.requiresFullRefresh(accountID: accountID)
        } catch {
            rescan = nil
            if !preserveExistingError || errorMessage == nil {
                errorMessage = error.localizedDescription
            }
        }
        guard generation == opGeneration, statusLoadSequence == seq else { return }

        var inboxStatus: PendingAutoFillHandoffStatus?
        var inboxFailed = false
        do {
            inboxStatus = try await syncService.pendingAutoFillHandoffStatus(accountID: accountID)
        } catch {
            inboxFailed = true
        }
        guard generation == opGeneration, statusLoadSequence == seq else { return }

        if let rescan {
            rescanRequired = rescan
        }
        if inboxSequence == inboxSeq {
            if inboxFailed {
                isAutoFillStatusIndeterminate = true
            } else if let inboxStatus {
                pendingAutoFillStatus = inboxStatus
                isAutoFillStatusIndeterminate = false
            }
        }

        applyInboxFeedback(isAccountLocked: isAccountLocked)
    }

    // MARK: - Multi-Scene Observation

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
        await loadStatus(accountID: accountID)
        guard !Task.isCancelled, generation == captured else { return }
        guard let events else { return }

        for await event in events {
            guard !Task.isCancelled, generation == captured else { return }
            switch event {
            case .syncCompleted(let id, let outcome) where id == accountID:
                if !isSyncing {
                    if !outcome.isIncremental {
                        recordPullOutcome(outcome, at: now())
                    }
                    await refreshStatus(
                        accountID: accountID,
                        isAccountLocked: false,
                        preserveExistingError: true
                    )
                }
            case .vaultChanged(let id) where id == accountID:
                await refreshStatus(
                    accountID: accountID,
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

    // MARK: - AutoFill Handoffs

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

    /// Drains pending AutoFill handoffs directly to Vaultwarden and refreshes inbox status.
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
            }
            await refreshStatus(
                accountID: accountID,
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

        if queueSyncAfterImport, count > 0, generation == opGeneration {
            _ = await syncIfNeeded(accountID: accountID, forceFullSync: false)
        }
        return count
    }

    /// Clears all account-scoped status and timestamps on lock or account switch.
    public func clear() {
        generation &+= 1
        syncExecutionSequence &+= 1
        statusLoadSequence &+= 1
        inboxSequence &+= 1

        scopedAccountID = nil
        activeAccountID = nil
        inFlightSyncCount = 0
        isSyncing = false
        lastOutcome = nil
        lastAttemptedSyncAt = nil
        lastSuccessfulPullAt = nil
        lastSyncAttemptFailed = false
        rescanRequired = false
        pendingAutoFillStatus = PendingAutoFillHandoffStatus()
        isAutoFillStatusIndeterminate = false
        isDrainingPasskeys = false
        lastDrainedPasskeyCount = 0
        lastHandoffOutcome = nil
        errorMessage = nil
    }

    // MARK: - Private Feedback Helpers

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
            lastHandoffOutcome = .importedAndSynced(importedCount: importedCount)
        } else if pendingAutoFillStatus.hasQuarantinedEvents {
            lastHandoffOutcome = .needsAttention(
                quarantinedCount: pendingAutoFillStatus.quarantinedEventCount,
                isIndeterminate: false
            )
        } else if case .waitingForUnlock = lastHandoffOutcome {
            lastHandoffOutcome = nil
        }
    }
}
