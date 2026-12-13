import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

// MARK: - Sync & Outbox Status

/// Synchronization, pending outbox inspection/conflict resolution, and passkey handoff ViewModel.
@MainActor
@Observable
public final class SyncStatusViewModel {
    public private(set) var isSyncing: Bool = false
    public private(set) var lastOutcome: SyncOutcome?
    public private(set) var lastSyncedAt: Date?
    public private(set) var pendingOutbox: [OutboxRow] = []
    public private(set) var isResolvingOutbox: Bool = false
    public private(set) var isDrainingPasskeys: Bool = false
    public private(set) var lastDrainedPasskeyCount: Int = 0
    public var errorMessage: String?

    public var conflictedOutbox: [OutboxRow] {
        pendingOutbox.filter { $0.issue != nil }
    }

    public var hasOutboxIssues: Bool {
        !conflictedOutbox.isEmpty
    }

    private let core: any VaultCoreServicing
    private var generation: UInt64 = 0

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
            let outcome = try await core.sync(accountID: accountID, forceFullSync: forceFullSync)
            guard generation == opGeneration else {
                return outcome
            }
            lastOutcome = outcome
            lastSyncedAt = Date()
            await loadOutbox(accountID: accountID)
            return outcome
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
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
        let opGeneration = generation
        do {
            let rows = try await core.pendingOutbox(accountID: accountID)
            if generation == opGeneration {
                pendingOutbox = rows
            }
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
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
            let rows = try await core.pendingOutbox(accountID: accountID)
            if generation == opGeneration {
                pendingOutbox = rows
            }
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Drains any pending AutoFill passkey registration handoffs into the vault.
    @discardableResult
    public func drainPasskeyHandoffs(accountID: String) async throws -> Int {
        let opGeneration = generation
        isDrainingPasskeys = true
        errorMessage = nil
        defer {
            if generation == opGeneration {
                isDrainingPasskeys = false
            }
        }

        do {
            let count = try await core.drainPasskeyHandoffs(accountID: accountID)
            if generation == opGeneration {
                lastDrainedPasskeyCount = count
            }
            return count
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    public func clear() {
        generation &+= 1
        isSyncing = false
        lastOutcome = nil
        lastSyncedAt = nil
        pendingOutbox = []
        isResolvingOutbox = false
        isDrainingPasskeys = false
        lastDrainedPasskeyCount = 0
        errorMessage = nil
    }
}
