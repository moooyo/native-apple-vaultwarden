import Foundation
import os

/// Scoped lifetime owner for an unlocked account's live background workers
/// (periodic sync, real-time SignalR WebSocket push, and `NWPathMonitor` connectivity watcher).
///
/// Created atomically on unlock and invalidated on lock/account-switch so every background
/// stream and WebSocket terminates immediately with zero leaked tasks or cross-session bleed.
final class UnlockedVaultScope: Sendable {
    private struct State: Sendable {
        var invalidated: Bool = false
        var periodicSyncTask: Task<Void, Never>?
        var notificationsTask: Task<Void, Never>?
        var connectivityTask: Task<Void, Never>?
        var notificationsClient: VaultNotificationsClient?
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

    func attachNotifications(client: VaultNotificationsClient, task: Task<Void, Never>) {
        let (shouldCancel, replacedClient) = state.withLock { st -> (Bool, VaultNotificationsClient?) in
            if st.invalidated { return (true, client) }
            st.notificationsTask?.cancel()
            let old = st.notificationsClient
            st.notificationsClient = client
            st.notificationsTask = task
            return (false, old)
        }
        if shouldCancel { task.cancel() }
        if let replacedClient {
            Task { await replacedClient.stop() }
        }
    }

    func attachConnectivity(_ task: Task<Void, Never>) {
        let shouldCancel = state.withLock { st -> Bool in
            if st.invalidated { return true }
            st.connectivityTask?.cancel()
            st.connectivityTask = task
            return false
        }
        if shouldCancel { task.cancel() }
    }

    func invalidate() {
        let snapshot = state.withLock { st -> State in
            st.invalidated = true
            let copy = st
            st.periodicSyncTask = nil
            st.notificationsTask = nil
            st.connectivityTask = nil
            st.notificationsClient = nil
            return copy
        }
        snapshot.periodicSyncTask?.cancel()
        snapshot.notificationsTask?.cancel()
        snapshot.connectivityTask?.cancel()
        if let client = snapshot.notificationsClient {
            Task { await client.stop() }
        }
    }
}
