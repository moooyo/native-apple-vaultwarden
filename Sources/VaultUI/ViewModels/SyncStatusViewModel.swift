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

    private let syncService: any VaultSyncServicing
    private let eventStreamProvider: (@Sendable () async -> AsyncStream<VaultSessionEvent>)?
    private let now: @Sendable () -> Date

    private var generation: UInt64 = 0
    private var syncSequence: UInt64 = 0
    private var statusSequence: UInt64 = 0
    private var inFlightSyncCount: Int = 0

    public init(
        core: any VaultSyncServicing,
        eventStream: (@Sendable () async -> AsyncStream<VaultSessionEvent>)? = nil,
        now: @escaping @Sendable () -> Date = Date.init
    ) {
        self.syncService = core
        if let eventStream {
            self.eventStreamProvider = eventStream
        } else if let session = core as? any VaultSessionServicing {
            self.eventStreamProvider = { await session.events() }
        } else {
            self.eventStreamProvider = nil
        }
        self.now = now
    }

    private func ensureAccountScope(_ accountID: String) {
        if let previous = activeAccountID, previous != accountID {
            clear()
        }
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

    func observeSyncStatus(accountID: String) async {
        ensureAccountScope(accountID)
        let captured = generation
        let events = if let eventStreamProvider { await eventStreamProvider() } else { nil as AsyncStream<VaultSessionEvent>? }
        guard !Task.isCancelled, generation == captured else { return }
        await loadStatus(accountID: accountID)
        guard !Task.isCancelled, generation == captured, let events else { return }

        for await event in events {
            guard !Task.isCancelled, generation == captured else { return }
            switch event {
            case .syncCompleted(let id, let outcome) where id == accountID:
                if !isSyncing {
                    if !outcome.isIncremental { recordPullOutcome(outcome, at: now()) }
                    await refreshStatus(accountID: accountID, isAccountLocked: false, preserveExistingError: true)
                }
            case .vaultChanged(let id) where id == accountID:
                await refreshStatus(accountID: accountID, isAccountLocked: false, preserveExistingError: true)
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
