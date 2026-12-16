import Foundation
import Observation
import VaultCore
import VaultPrimitives

public enum AutoFillHandoffFeedback: Sendable, Equatable {
    case imported(count: Int)
    case nonePending
    case failed(String)
}

/// Sync diagnostics & AutoFill inbox handoff ViewModel backed directly by `VaultStore` & `VaultSession`.
@MainActor
@Observable
public final class SyncStatusViewModel {
    public let store: VaultStore
    public var session: VaultSession { store.session }

    public private(set) var isSyncing: Bool = false
    public private(set) var isDrainingPasskeys: Bool = false
    public private(set) var lastOutcome: SyncOutcome?
    public private(set) var lastHandoffOutcome: AutoFillHandoffFeedback?
    public var errorMessage: String?

    public var statusReport: SyncStatusReport { store.syncStatus }
    public var lastSuccessfulPullAt: Date? { store.syncStatus.lastSyncDate }
    public var pendingAutoFillStatus: PendingAutoFillHandoffStatus { store.syncStatus.pendingHandoffs }
    public var hasPendingAutoFillHandoffs: Bool { pendingAutoFillStatus.hasPendingEvents }
    public var pendingAutoFillSaveCount: Int { pendingAutoFillStatus.totalPendingCount }

    public init(store: VaultStore) {
        self.store = store
    }

    public func loadStatus() async {
        await store.refreshAll()
    }

    @discardableResult
    public func sync(forceFullSync: Bool = false) async throws -> SyncOutcome {
        isSyncing = true
        defer { isSyncing = false }
        do {
            let outcome = try await store.sync(forceFullSync: forceFullSync)
            lastOutcome = outcome
            errorMessage = nil
            return outcome
        } catch {
            let mapped = VaultCoreError.map(error)
            errorMessage = mapped.localizedDescription
            throw mapped
        }
    }

    @discardableResult
    public func syncIfNeeded(forceFullSync: Bool = false) async -> SyncOutcome? {
        guard !isSyncing, store.isUnlocked else { return nil }
        return try? await sync(forceFullSync: forceFullSync)
    }

    @discardableResult
    public func drainAutoFillHandoffs() async -> Int {
        guard !isDrainingPasskeys, store.isUnlocked else { return 0 }
        isDrainingPasskeys = true
        defer { isDrainingPasskeys = false }
        do {
            let count = try await session.drainAutoFillInbox()
            lastHandoffOutcome = count > 0 ? .imported(count: count) : .nonePending
            await store.refreshAll()
            return count
        } catch {
            let mapped = VaultCoreError.map(error)
            lastHandoffOutcome = .failed(mapped.localizedDescription)
            return 0
        }
    }

    public func clear() {
        lastOutcome = nil
        lastHandoffOutcome = nil
        errorMessage = nil
    }
}
