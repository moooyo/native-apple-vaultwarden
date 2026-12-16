import Foundation
import os

/// Scoped lifetime owner for an unlocked account's live background workers
/// (lightweight `/api/accounts/revision-date` periodic check and initial AutoFill handoff drain).
///
/// Created atomically on unlock and invalidated on lock/account-switch so every background
/// task terminates immediately with zero leaked connections or cross-session bleed.
final class UnlockedVaultScope: Sendable {
    private struct State: Sendable {
        var invalidated: Bool = false
        var periodicSyncTask: Task<Void, Never>?
        var backgroundDrainTask: Task<Void, Never>?
    }

    let id: UUID = UUID()
    let accountID: String
    let generation: UInt64

    private let state = OSAllocatedUnfairLock<State>(initialState: State())

    init(accountID: String, generation: UInt64) {
        self.accountID = accountID
        self.generation = generation
    }

    deinit {
        invalidate()
    }

    func attachPeriodicSync(_ task: Task<Void, Never>) {
        let shouldCancel = state.withLock { st -> Bool in
            if st.invalidated { return true }
            st.periodicSyncTask?.cancel()
            st.periodicSyncTask = task
            return false
        }
        if shouldCancel { task.cancel() }
    }

    func attachBackgroundDrain(_ task: Task<Void, Never>) {
        let shouldCancel = state.withLock { st -> Bool in
            if st.invalidated { return true }
            st.backgroundDrainTask?.cancel()
            st.backgroundDrainTask = task
            return false
        }
        if shouldCancel { task.cancel() }
    }

    func invalidate() {
        let snapshot = state.withLock { st -> State in
            st.invalidated = true
            let copy = st
            st.periodicSyncTask = nil
            st.backgroundDrainTask = nil
            return copy
        }
        snapshot.periodicSyncTask?.cancel()
        snapshot.backgroundDrainTask?.cancel()
    }
}
