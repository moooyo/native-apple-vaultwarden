import Foundation
import VaultPrimitives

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
        withRuntime(accountID) { $0.pushTask = task }
    }

    /// Stops and disconnects the active SignalR push listener for `accountID`.
    func stopRealtimePush(accountID: String) {
        guard let (task, client) = accountRuntimes[accountID]?.detachRealtimePush() else { return }
        task?.cancel()
        if let client {
            Task {
                await client.disconnect()
            }
        }
    }

    /// Stops and disconnects all active SignalR push listeners.
    func stopAllRealtimePush() {
        var clients: [SignalRClient] = []
        for accountID in Array(accountRuntimes.keys) {
            if let (task, client) = accountRuntimes[accountID]?.detachRealtimePush() {
                task?.cancel()
                if let client {
                    clients.append(client)
                }
            }
        }
        for client in clients {
            Task {
                await client.disconnect()
            }
        }
    }

    private func runRealtimePushLoop(accountID: String, lease: AccountSessionLease) async {
        defer {
            if !Task.isCancelled {
                accountRuntimes[accountID]?.pushTask = nil
            }
        }

        var backoffSeconds: UInt64 = 1
        let maxBackoffSeconds: UInt64 = 60
        var consecutiveQuickDisconnects = 0
        var circuitBreaker = PushAuthCircuitBreaker()

        while !Task.isCancelled {
            guard !circuitBreaker.isTripped,
                  let activeLease = accountRuntimes[accountID]?.sessionLease,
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

            let shouldForceRefresh = consecutiveQuickDisconnects >= 2
                || circuitBreaker.consecutiveUnauthorizedDisconnects > 0
            let bearer: String
            do {
                bearer = try await authMiddleware.validBearer(
                    accountID: accountID,
                    expectedLease: lease,
                    forceRefresh: shouldForceRefresh,
                    refreshHandler: { [weak self] accID, expected in
                        guard let self else { throw NetworkingError.accessTokenUnavailable }
                        return try await self.refreshAccessGrant(accountID: accID, lease: expected)
                    }
                )
            } catch {
                // 401 / revoked refresh token / missing lease circuit breaker: stop cleanly
                // instead of spinning every 60 seconds indefinitely.
                if circuitBreaker.recordTokenFetchFailure(error) {
                    return
                }
                try? await Task.sleep(for: .milliseconds(Self.jitteredBackoffMilliseconds(baseSeconds: backoffSeconds)))
                backoffSeconds = min(backoffSeconds * 2, maxBackoffSeconds)
                continue
            }

            guard !Task.isCancelled,
                  let postAuthLease = accountRuntimes[accountID]?.sessionLease,
                  postAuthLease.matches(lease) else {
                return
            }

            let client = SignalRClient(environment: environment, protocolMode: .messagePack)
            withRuntime(accountID) { $0.signalRClient = client }

            let stream: AsyncStream<PushNotification>
            do {
                stream = try await client.connect(accessToken: bearer)
            } catch {
                if accountRuntimes[accountID]?.signalRClient === client {
                    accountRuntimes[accountID]?.signalRClient = nil
                }
                await client.disconnect()

                if PushAuthCircuitBreaker.isPermanentAuthError(error) {
                    if circuitBreaker.recordSignalRUnauthorized() {
                        return
                    }
                    // Allow one immediate forced token refresh retry before tripping.
                    continue
                }

                consecutiveQuickDisconnects += 1
                try? await Task.sleep(for: .milliseconds(Self.jitteredBackoffMilliseconds(baseSeconds: backoffSeconds)))
                backoffSeconds = min(backoffSeconds * 2, maxBackoffSeconds)
                continue
            }

            // 300 ms debounced coalescer collapsing rapid push bursts into incremental single-cipher
            // fetches (1...8 unique cipher IDs) or one single full sync (>8 IDs or non-cipher events).
            let coalescer = PushNotificationCoalescer(
                debounceDuration: PushNotificationCoalescer.defaultDebounceDuration,
                maxIncrementalCipherCount: PushNotificationCoalescer.defaultMaxIncrementalCipherCount
            ) { [weak self] action in
                guard let self else { return }
                await self.executeCoalescedPushAction(
                    action,
                    accountID: accountID,
                    expectedLease: lease
                )
            }

            let connectedAt = ContinuousClock.now
            var receivedAnyNotification = false
            var loggedOut = false

            for await notification in stream {
                if Task.isCancelled { break }
                receivedAnyNotification = true
                consecutiveQuickDisconnects = 0
                backoffSeconds = 1
                circuitBreaker.recordHealthyActivity()

                guard let currentLease = accountRuntimes[accountID]?.sessionLease,
                      currentLease.matches(lease),
                      await keyring.isUnlocked(accountID: accountID) else {
                    break
                }

                switch notification {
                case .logOut:
                    loggedOut = true
                    await coalescer.cancel()
                    await lock(accountID: accountID)

                case .syncSendCreate, .syncSendUpdate, .syncSendDelete:
                    try? await database.clearSendCache(accountID: accountID)
                    emit(.vaultChanged(accountID: accountID))

                case .authRequest(let requestID):
                    emit(.deviceApprovalRequested(accountID: accountID, requestID: requestID))
                    emit(.vaultChanged(accountID: accountID))

                case .syncCipherCreate,
                     .syncCipherUpdate,
                     .syncCipherDelete,
                     .syncFolderUpdate,
                     .syncFolderDelete,
                     .syncVault,
                     .syncCiphers,
                     .syncSettings:
                    await coalescer.enqueue(notification)
                }

                if loggedOut {
                    break
                }
            }

            if Task.isCancelled || loggedOut {
                await coalescer.cancel()
            } else {
                await coalescer.flushNow()
            }

            let wasUnauthorizedDisconnect = await client.lastDisconnectWasUnauthorized

            if accountRuntimes[accountID]?.signalRClient === client {
                accountRuntimes[accountID]?.signalRClient = nil
            }
            await client.disconnect()

            if Task.isCancelled || loggedOut { return }

            if wasUnauthorizedDisconnect {
                if circuitBreaker.recordSignalRUnauthorized() {
                    return
                }
                continue
            }

            guard let stillActive = accountRuntimes[accountID]?.sessionLease,
                  stillActive.matches(lease),
                  await keyring.isUnlocked(accountID: accountID) else {
                return
            }

            let connectionDuration = ContinuousClock.now - connectedAt
            let stayedAlive = receivedAnyNotification || connectionDuration >= .seconds(30)
            if stayedAlive {
                consecutiveQuickDisconnects = 0
                backoffSeconds = 1
                circuitBreaker.recordHealthyActivity()
            } else {
                consecutiveQuickDisconnects += 1
            }

            let delayBase = stayedAlive ? 1 : backoffSeconds
            try? await Task.sleep(for: .milliseconds(Self.jitteredBackoffMilliseconds(baseSeconds: delayBase)))
            if !stayedAlive {
                backoffSeconds = min(backoffSeconds * 2, maxBackoffSeconds)
            }
        }
    }

    private static func jitteredBackoffMilliseconds(baseSeconds: UInt64) -> UInt64 {
        let baseMS = baseSeconds * 1_000
        let jitterCap = max(UInt64(250), baseMS / 4)
        return baseMS + UInt64.random(in: 0...jitterCap)
    }

    private func executeCoalescedPushAction(
        _ action: CoalescedPushAction,
        accountID: String,
        expectedLease: AccountSessionLease
    ) async {
        guard !Task.isCancelled,
              let currentLease = accountRuntimes[accountID]?.sessionLease,
              currentLease.matches(expectedLease),
              await keyring.isUnlocked(accountID: accountID) else {
            return
        }

        do {
            let engine = try await syncEngine(for: accountID)

            switch action {
            case .incrementalCiphers(let cipherIDs):
                var syncedCount = 0
                var shouldFallbackToFullSync = false
                for cipherID in cipherIDs {
                    if Task.isCancelled { return }
                    do {
                        let applied = try await engine.syncSingleCipher(
                            accountID: accountID,
                            lease: currentLease,
                            cipherID: cipherID
                        )
                        if applied {
                            syncedCount += 1
                        } else {
                            shouldFallbackToFullSync = true
                            break
                        }
                    } catch {
                        // Fall back to a full sync on HTTP 404 or any incremental fetch failure.
                        shouldFallbackToFullSync = true
                        break
                    }
                }

                if !shouldFallbackToFullSync {
                    let outcome = SyncOutcome(
                        skippedUnchanged: false,
                        syncedCiphers: syncedCount
                    )
                    await finalizeRealtimeSyncOutcome(outcome, accountID: accountID)
                    return
                }

                let fallbackOutcome = try await engine.syncIfNeeded(
                    accountID: accountID,
                    lease: currentLease,
                    forceFullSync: true
                )
                await finalizeRealtimeSyncOutcome(fallbackOutcome, accountID: accountID)

            case .fullSync:
                let outcome = try await engine.syncIfNeeded(
                    accountID: accountID,
                    lease: currentLease,
                    forceFullSync: true
                )
                await finalizeRealtimeSyncOutcome(outcome, accountID: accountID)
            }
        } catch {
            // Transient sync failures during push handling are retried on the next push or manual sync.
        }
    }

    private func finalizeRealtimeSyncOutcome(_ outcome: SyncOutcome, accountID: String) async {
        invalidateSummaryCache(accountID: accountID)
        if outcome.accountKeyChanged {
            await keychain.disableBiometricUnlock(accountID: accountID)
            _ = await lock(accountID: accountID)
            emit(.syncCompleted(accountID: accountID, outcome: outcome))
            return
        }
        if !outcome.skippedUnchanged {
            if let rev = try? await database.vaultRevisionState(accountID: accountID).osCredentialStoreRevision,
               rev > 0 {
                try? await database.advanceProjectionCursor(
                    accountID: accountID,
                    target: .osCredentialStore,
                    appliedRevision: rev,
                    at: now()
                )
            }
            await reconcileProjections(
                accountID: accountID,
                targets: [.autofillSnapshot, .autofillRecents, .sshIdentities]
            )
        }
        emit(.syncCompleted(accountID: accountID, outcome: outcome))
        emit(.vaultChanged(accountID: accountID))
    }
}
