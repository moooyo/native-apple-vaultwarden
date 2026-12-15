import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

/// User-visible status of AutoFill handoff staging and server upload.
public enum AutoFillHandoffFeedback: Sendable, Equatable {
    case waitingForUnlock(pendingCount: Int)
    case importedAndSynced(importedCount: Int)
    case stagedRemaining(importedCount: Int, pendingCount: Int, quarantinedCount: Int)
    case needsAttention(quarantinedCount: Int, isIndeterminate: Bool)
}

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

    @ObservationIgnored private let syncService: any VaultSyncServicing
    @ObservationIgnored private let dispatcher: VaultEventDispatcher?
    @ObservationIgnored private let now: @Sendable () -> Date

    @ObservationIgnored private var generation: UInt64 = 0
    @ObservationIgnored private var syncSequence: UInt64 = 0
    @ObservationIgnored private var statusSequence: UInt64 = 0
    @ObservationIgnored private var inFlightSyncCount: Int = 0
    @ObservationIgnored private var eventSubscription: VaultEventSubscription?
    @ObservationIgnored private var observedAccountID: String?
    @ObservationIgnored private var eventRefreshTask: Task<Void, Never>?

    public init(
        core: any VaultSyncServicing,
        dispatcher: VaultEventDispatcher? = nil,
        now: @escaping @Sendable () -> Date = Date.init
    ) {
        self.syncService = core
        self.dispatcher = dispatcher
        self.now = now
    }

    isolated deinit {
        eventSubscription?.cancel()
        eventRefreshTask?.cancel()
    }

    private func ensureAccountScope(_ accountID: String) {
        if let previous = activeAccountID, previous != accountID {
            clear()
        }
        activeAccountID = accountID
        if let dispatcher, observedAccountID != accountID {
            attachSubscription(accountID: accountID, dispatcher: dispatcher)
        }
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

    @discardableResult
    public func sync(accountID: String, forceFullSync: Bool = false) async throws -> SyncOutcome {
        ensureAccountScope(accountID)
        let opGeneration = generation
        syncSequence &+= 1
        let execID = syncSequence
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
            guard generation == opGeneration, syncSequence == execID else { return outcome }
            recordPullOutcome(outcome, at: now())
            await refreshStatus(accountID: accountID, isAccountLocked: false, preserveExistingError: true)
            return outcome
        } catch {
            if generation == opGeneration, syncSequence == execID {
                lastAttemptedSyncAt = now()
                lastSyncAttemptFailed = true
                errorMessage = error.localizedDescription
                await refreshStatus(accountID: accountID, isAccountLocked: false, preserveExistingError: true)
            }
            throw error
        }
    }

    @discardableResult
    public func syncIfNeeded(accountID: String, forceFullSync: Bool = false) async -> SyncOutcome? {
        guard !isSyncing else { return nil }
        return try? await sync(accountID: accountID, forceFullSync: forceFullSync)
    }

    // MARK: - Status & Observation

    public func loadStatus(accountID: String) async {
        await refreshStatus(accountID: accountID, isAccountLocked: false, preserveExistingError: false)
    }

    private func refreshStatus(
        accountID: String,
        isAccountLocked: Bool,
        preserveExistingError: Bool
    ) async {
        ensureAccountScope(accountID)
        let opGeneration = generation
        statusSequence &+= 1
        let seq = statusSequence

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
        guard generation == opGeneration, statusSequence == seq else { return }

        let inboxResult: Result<PendingAutoFillHandoffStatus, Error>
        do {
            inboxResult = .success(try await syncService.pendingAutoFillHandoffStatus(accountID: accountID))
        } catch {
            inboxResult = .failure(error)
        }
        guard generation == opGeneration, statusSequence == seq else { return }

        if let rescan {
            rescanRequired = rescan
        }
        switch inboxResult {
        case .success(let status):
            pendingAutoFillStatus = status
            isAutoFillStatusIndeterminate = false
        case .failure:
            isAutoFillStatusIndeterminate = true
        }
        updateInboxFeedback(isAccountLocked: isAccountLocked, importedCount: nil)
    }

    /// Attaches this ViewModel to the shared `VaultEventDispatcher` for `accountID`,
    /// reusing the single Core event stream without opening a duplicate `core.events()` subscription.
    public func observe(accountID: String, via overrideDispatcher: VaultEventDispatcher? = nil) {
        guard let targetDispatcher = overrideDispatcher ?? dispatcher else { return }
        if let previous = activeAccountID, previous != accountID {
            clear()
        }
        activeAccountID = accountID
        if overrideDispatcher == nil, observedAccountID == accountID, eventSubscription != nil {
            return
        }
        attachSubscription(accountID: accountID, dispatcher: targetDispatcher)
    }

    /// Detaches the active `VaultEventDispatcher` subscription and cancels pending event-driven refreshes.
    public func stopObserving() {
        eventSubscription?.cancel()
        eventSubscription = nil
        observedAccountID = nil
        eventRefreshTask?.cancel()
        eventRefreshTask = nil
    }

    private func attachSubscription(accountID: String, dispatcher: VaultEventDispatcher) {
        eventSubscription?.cancel()
        eventRefreshTask?.cancel()
        eventRefreshTask = nil
        observedAccountID = accountID
        eventSubscription = dispatcher.subscribe(accountID: accountID) { [weak self] event in
            self?.handleDispatchedEvent(event, accountID: accountID)
        }
    }

    private func handleDispatchedEvent(_ event: VaultDispatchedEvent, accountID: String) {
        switch event {
        case .session(.syncCompleted(let id, let outcome)) where id == accountID:
            if !isSyncing, !outcome.isIncremental {
                recordPullOutcome(outcome, at: now())
            }
        case .vaultContentInvalidated(let id, _) where id == accountID:
            if !isSyncing {
                scheduleStatusRefresh(accountID: accountID)
            }
        case .session(.locked(let id)) where id == accountID,
             .session(.signedOut(let id)) where id == accountID:
            clear()
        default:
            break
        }
    }

    private func scheduleStatusRefresh(accountID: String) {
        let captured = generation
        eventRefreshTask?.cancel()
        eventRefreshTask = Task { @MainActor [weak self] in
            guard let self, !Task.isCancelled, self.generation == captured else { return }
            await self.refreshStatus(
                accountID: accountID,
                isAccountLocked: false,
                preserveExistingError: true
            )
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
        statusSequence &+= 1
        let seq = statusSequence

        do {
            let status = try await syncService.pendingAutoFillHandoffStatus(accountID: accountID)
            guard generation == opGeneration, statusSequence == seq else { return status }
            pendingAutoFillStatus = status
            isAutoFillStatusIndeterminate = false
            updateInboxFeedback(isAccountLocked: isAccountLocked, importedCount: nil)
            return status
        } catch {
            if generation == opGeneration, statusSequence == seq {
                isAutoFillStatusIndeterminate = true
                updateInboxFeedback(isAccountLocked: isAccountLocked, importedCount: nil)
            }
            return nil
        }
    }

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
            guard generation == opGeneration else { return count }
            if count > 0 { lastDrainedPasskeyCount = count }
            await refreshStatus(accountID: accountID, isAccountLocked: false, preserveExistingError: true)
            if generation == opGeneration {
                isDrainingPasskeys = false
                updateInboxFeedback(isAccountLocked: false, importedCount: count)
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

    public func clear() {
        stopObserving()
        generation &+= 1
        syncSequence &+= 1
        statusSequence &+= 1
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

    private func updateInboxFeedback(isAccountLocked: Bool, importedCount: Int?) {
        if isAutoFillStatusIndeterminate {
            lastHandoffOutcome = .needsAttention(
                quarantinedCount: pendingAutoFillStatus.quarantinedEventCount,
                isIndeterminate: true
            )
            return
        }
        let status = pendingAutoFillStatus
        if let importedCount {
            if status.hasPendingEvents {
                lastHandoffOutcome = .stagedRemaining(
                    importedCount: importedCount,
                    pendingCount: status.pendingEventCount,
                    quarantinedCount: status.quarantinedEventCount
                )
            } else if importedCount > 0 {
                lastHandoffOutcome = .importedAndSynced(importedCount: importedCount)
            } else if status.hasQuarantinedEvents {
                lastHandoffOutcome = .needsAttention(quarantinedCount: status.quarantinedEventCount, isIndeterminate: false)
            } else if case .waitingForUnlock = lastHandoffOutcome {
                lastHandoffOutcome = nil
            }
            return
        }
        if isAccountLocked {
            if status.hasPendingEvents {
                lastHandoffOutcome = .waitingForUnlock(pendingCount: status.pendingEventCount)
            } else if status.hasQuarantinedEvents {
                lastHandoffOutcome = .needsAttention(quarantinedCount: status.quarantinedEventCount, isIndeterminate: false)
            } else if case .waitingForUnlock = lastHandoffOutcome {
                lastHandoffOutcome = nil
            }
        } else if status.hasQuarantinedEvents, lastHandoffOutcome == nil {
            lastHandoffOutcome = .needsAttention(quarantinedCount: status.quarantinedEventCount, isIndeterminate: false)
        } else if !status.hasAnyPendingWork, case .waitingForUnlock = lastHandoffOutcome {
            lastHandoffOutcome = nil
        }
    }
}
