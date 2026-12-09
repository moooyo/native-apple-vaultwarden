import Foundation
import VaultNetwork
import VaultProtocol
import VaultSync

extension VaultContainer {
    /// Starts (or replaces) the SignalR real-time push listener for an unlocked account.
    ///
    /// Uses `AuthMiddleware` to obtain a fresh bearer token, connects over WebSocket using
    /// SignalR MessagePack framing, feeds incoming notifications into `SyncEngine`, and
    /// reconnects with exponential backoff until the account locks, signs out, or suspends.
    func startRealtimePushIfEnabled(accountID: String, lease: AccountSessionLease) {
        guard configuration.enableRealtimePush else { return }

        stopRealtimePush(accountID: accountID)

        let task = Task<Void, Never> { [weak self] in
            guard let self else { return }
            await self.runRealtimePushLoop(accountID: accountID, lease: lease)
        }
        pushTasks[accountID] = task
    }

    /// Stops and disconnects the active SignalR push listener for `accountID`.
    func stopRealtimePush(accountID: String) {
        pushTasks.removeValue(forKey: accountID)?.cancel()
        if let client = signalRClients.removeValue(forKey: accountID) {
            Task {
                await client.disconnect()
            }
        }
    }

    /// Stops and disconnects all active SignalR push listeners.
    func stopAllRealtimePush() {
        for (_, task) in pushTasks {
            task.cancel()
        }
        pushTasks.removeAll(keepingCapacity: false)

        let clients = Array(signalRClients.values)
        signalRClients.removeAll(keepingCapacity: false)
        for client in clients {
            Task {
                await client.disconnect()
            }
        }
    }

    private func runRealtimePushLoop(accountID: String, lease: AccountSessionLease) async {
        var backoffSeconds: UInt64 = 1
        let maxBackoffSeconds: UInt64 = 60

        while !Task.isCancelled {
            guard let activeLease = sessionLeases[accountID],
                  activeLease.matches(lease),
                  await keyring.isUnlocked(accountID: accountID) else {
                return
            }

            let environment: ServerEnvironment
            do {
                let row = try await requireAccountRow(accountID: accountID)
                environment = try serverEnvironment(for: row)
            } catch {
                return
            }

            let bearer: String
            do {
                bearer = try await authMiddleware.validBearer(
                    accountID: accountID,
                    expectedLease: lease,
                    refreshHandler: { [weak self] accID, expected in
                        guard let self else { throw NetworkingError.accessTokenUnavailable }
                        return try await self.refreshAccessGrant(accountID: accID, lease: expected)
                    }
                )
            } catch {
                try? await Task.sleep(for: .seconds(backoffSeconds))
                backoffSeconds = min(backoffSeconds * 2, maxBackoffSeconds)
                continue
            }

            guard !Task.isCancelled,
                  let postAuthLease = sessionLeases[accountID],
                  postAuthLease.matches(lease) else {
                return
            }

            let client = SignalRClient(environment: environment, protocolMode: .messagePack)
            signalRClients[accountID] = client

            let stream: AsyncStream<PushNotification>
            do {
                stream = try await client.connect(accessToken: bearer)
            } catch {
                if signalRClients[accountID] === client {
                    signalRClients.removeValue(forKey: accountID)
                }
                await client.disconnect()
                try? await Task.sleep(for: .seconds(backoffSeconds))
                backoffSeconds = min(backoffSeconds * 2, maxBackoffSeconds)
                continue
            }

            var receivedAnyNotification = false
            for await notification in stream {
                if Task.isCancelled { break }
                receivedAnyNotification = true
                backoffSeconds = 1

                guard let currentLease = sessionLeases[accountID],
                      currentLease.matches(lease),
                      await keyring.isUnlocked(accountID: accountID) else {
                    break
                }

                await processRealtimeNotification(
                    notification,
                    accountID: accountID,
                    lease: currentLease
                )
            }

            if signalRClients[accountID] === client {
                signalRClients.removeValue(forKey: accountID)
            }
            await client.disconnect()

            if Task.isCancelled { return }
            guard let stillActive = sessionLeases[accountID],
                  stillActive.matches(lease),
                  await keyring.isUnlocked(accountID: accountID) else {
                return
            }

            let delay = receivedAnyNotification ? 1 : backoffSeconds
            try? await Task.sleep(for: .seconds(delay))
            if !receivedAnyNotification {
                backoffSeconds = min(backoffSeconds * 2, maxBackoffSeconds)
            }
        }
    }

    private func processRealtimeNotification(
        _ notification: PushNotification,
        accountID: String,
        lease: AccountSessionLease
    ) async {
        switch notification {
        case .logOut:
            await lock(accountID: accountID)
            return

        case .syncSendCreate, .syncSendUpdate, .syncSendDelete:
            try? await database.clearSendCache(accountID: accountID)
            emit(.vaultChanged(accountID: accountID))
            return

        case .authRequest:
            emit(.vaultChanged(accountID: accountID))
            return

        default:
            break
        }

        do {
            let engine = try await syncEngine(for: accountID)
            if let outcome = try await engine.handlePushNotification(
                notification,
                accountID: accountID,
                lease: lease
            ) {
                invalidateSummaryCache(accountID: accountID)
                if sshAgentEnabled {
                    await refreshSSHPublicIdentitiesBestEffort(accountID: accountID)
                }
                emit(.syncCompleted(accountID: accountID, outcome: outcome))
                emit(.vaultChanged(accountID: accountID))
            }
        } catch {
            // Transient sync failures during push handling are retried on the next push or manual sync.
        }
    }
}
