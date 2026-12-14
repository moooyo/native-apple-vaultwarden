import Foundation
import os
import VaultPrimitives

extension AccountEngine {
    func cancelDelivery() {
        retryGeneration &+= 1
        retryTask?.cancel()
        retryTask = nil
    }

    /// Maintains at most one cancellable monotonic wake-up per runtime. When `replaceExisting`
    /// is `true`, replaces any sleeping timer; when `false`, preserves an active delivery task
    /// so in-flight drains are not interrupted (they recompute the next deadline on exit).
    func scheduleWakeup(
        for lease: AccountSessionLease,
        initialDelay: Duration,
        replaceExisting: Bool = true,
        operation: @escaping @Sendable () async throws -> Duration?
    ) {
        guard sessionLease?.matches(lease) == true else { return }
        if retryTask != nil && !replaceExisting { return }
        retryGeneration &+= 1
        retryTask?.cancel()
        let generation = retryGeneration
        retryTask = Task { [weak self] in
            var delay = initialDelay
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: delay)
                    guard await self?.currentSessionLease()?.matches(lease) == true else { break }
                    guard let nextDelay = try await operation() else { break }
                    delay = nextDelay
                } catch is CancellationError {
                    break
                } catch {
                    // Recovery always re-reads durable queue state on the next wake-up.
                    let seconds = DeliveryBackoffPolicy.computeRetryDelay(
                        attemptCount: 1,
                        jitterFraction: DeliveryBackoffPolicy.currentJitterFraction()
                    )
                    delay = VaultContainer.duration(seconds: seconds)
                }
            }
            await self?.finishRetry(generation: generation)
        }
    }

    private func finishRetry(generation: UInt64) {
        if retryGeneration == generation { retryTask = nil }
    }
}

extension VaultContainer {
    static func duration(seconds: TimeInterval) -> Duration {
        let clamped = max(0.05, min(seconds, DeliveryBackoffPolicy.maxWakeupSleepSeconds))
        return .milliseconds(Int64((clamped * 1000.0).rounded(.up)))
    }

    static func monotonicWait(until deadline: Date, now: Date) -> Duration {
        duration(seconds: deadline.timeIntervalSince(now))
    }

    /// The database is the queue. This wake-up can be lost at termination without
    /// losing work: foreground sync, reconnect, unlock, and new work recompute from
    /// the persisted deadlines. User-blocked items never arm a timer.
    nonisolated func scheduleDelivery(lease: AccountSessionLease) async {
        let accountID = lease.accountID
        guard let runtime = existingAccountEngine(for: accountID),
              await runtime.currentSessionLease()?.matches(lease) == true else { return }

        let activeEngine = await runtime.syncEngine?.engine
        let isSyncBusy: Bool
        if let activeEngine {
            isSyncBusy = await activeEngine.syncCoordinator(for: accountID).isBusy
        } else {
            isSyncBusy = false
        }

        let plan = (try? await database.deliveryWakeupPlan(accountID: accountID, now: now())) ?? .idle
        let initialDelay: Duration
        switch plan {
        case .idle:
            if !isSyncBusy {
                await runtime.cancelDelivery()
            }
            return
        case .dueNow:
            initialDelay = .seconds(2)
        case .waitUntil(let deadline):
            initialDelay = Self.monotonicWait(until: deadline, now: now())
        }

        let consecutivePullFailures = OSAllocatedUnfairLock<Int>(initialState: 0)
        await runtime.scheduleWakeup(
            for: lease,
            initialDelay: initialDelay,
            replaceExisting: !isSyncBusy
        ) { [weak self] in
            guard let self else { return nil }
            return try await self.stepPendingDelivery(
                lease: lease,
                consecutivePullFailures: consecutivePullFailures
            )
        }
    }

    private nonisolated func stepPendingDelivery(
        lease: AccountSessionLease,
        consecutivePullFailures: OSAllocatedUnfairLock<Int>
    ) async throws -> Duration? {
        let id = lease.accountID
        guard let runtime = existingAccountEngine(for: id),
              await runtime.currentSessionLease()?.matches(lease) == true else { return nil }
        // A long foreground drain still has a nonempty outbox. Don't enqueue
        // another pull behind it based on that intermediate queue snapshot.
        guard await !runtime.importGate.isBusy else { return .seconds(2) }

        let plan = try await database.deliveryWakeupPlan(accountID: id, now: now())
        switch plan {
        case .idle:
            return nil
        case .waitUntil(let deadline):
            // Re-checked against persisted absolute deadline; backwards clock jumps never retry early.
            return Self.monotonicWait(until: deadline, now: now())
        case .dueNow:
            break
        }

        let engine = try await syncEngine(for: id)
        guard await !engine.syncCoordinator(for: id).isBusy else { return .seconds(2) }

        do {
            let result = try await sync(lease: lease, forceFullSync: false)
            consecutivePullFailures.withLock { $0 = result.partialPull || result.deliveryInterrupted ? min($0 + 1, 9) : 0 }
        } catch let error as VaultCoreError where error == .locked || error == .notAuthenticated || error == .keyChanged {
            return nil
        } catch {
            consecutivePullFailures.withLock { $0 = min($0 + 1, 9) }
        }

        let nextPlan = try await database.deliveryWakeupPlan(accountID: id, now: now())
        switch nextPlan {
        case .idle:
            return nil
        case .waitUntil(let deadline):
            return Self.monotonicWait(until: deadline, now: now())
        case .dueNow:
            let failures = max(1, consecutivePullFailures.withLock { $0 })
            let seconds = DeliveryBackoffPolicy.computeRetryDelay(
                attemptCount: failures,
                jitterFraction: DeliveryBackoffPolicy.currentJitterFraction()
            )
            return Self.duration(seconds: seconds)
        }
    }

    nonisolated func retryPendingDelivery(lease: AccountSessionLease) async throws -> Bool {
        let id = lease.accountID
        guard let runtime = existingAccountEngine(for: id),
              await runtime.currentSessionLease()?.matches(lease) == true else { return true }
        // A long foreground drain still has a nonempty outbox. Don't enqueue
        // another pull behind it based on that intermediate queue snapshot.
        guard await !runtime.importGate.isBusy else { return false }
        let plan = try await database.deliveryWakeupPlan(accountID: id, now: now())
        switch plan {
        case .idle:
            return true
        case .waitUntil:
            return false
        case .dueNow:
            break
        }
        let engine = try await syncEngine(for: id)
        guard await !engine.syncCoordinator(for: id).isBusy else { return false }
        _ = try await sync(lease: lease, forceFullSync: false)
        return try await database.deliveryWakeupPlan(accountID: id, now: now()) == .idle
    }

    /// Let a fast acknowledgement join the local refresh, but never tie a save to
    /// the transport timeout. A slow response refreshes projections separately.
    @discardableResult
    nonisolated func startDelivery(lease: AccountSessionLease, kind: OutboxEntityType, entityID: String) async -> Bool {
        let id = lease.accountID
        guard let runtime = existingAccountEngine(for: id),
              await runtime.currentSessionLease()?.matches(lease) == true else { return false }
        let (completion, signal) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
        let timeout = Task {
            do { try await Task.sleep(for: .milliseconds(40)) } catch { return }
            signal.finish()
        }
        defer { timeout.cancel() }
        Task { [weak self] in
            guard let self, await runtime.currentSessionLease()?.matches(lease) == true else {
                signal.finish()
                return
            }
            var shouldReschedule = false
            do {
                let engine = try await self.syncEngine(for: id)
                try await engine.deliverSinglePendingCommand(accountID: id, lease: lease, kind: kind, entityID: entityID)
                if (try? await self.database.deliveryWakeupPlan(accountID: id, now: self.now())) != .idle {
                    shouldReschedule = true
                }
            } catch {
                shouldReschedule = true
            }
            if shouldReschedule {
                await self.scheduleDelivery(lease: lease)
            }
            if case .terminated = signal.yield(()), await runtime.currentSessionLease()?.matches(lease) == true {
                await self.invalidateMetadataCache(accountID: id)
                await self.reconcileProjections(accountID: id, expectedLease: lease)
                if (try? await self.database.accepts(lease)) == true {
                    self.emit(.vaultChanged(accountID: id))
                }
            }
            signal.finish()
        }
        for await _ in completion { return true }
        return false
    }
}

extension SyncEngine {
    /// Backlogs require a pull and conflict check, not an unconditional flush.
    func deliverSinglePendingCommand(accountID: String, lease: AccountSessionLease, kind: OutboxEntityType, entityID: String) async throws {
        try validateLease(lease, for: accountID)
        let permit = writerPermit(lease)
        try await syncCoordinator(for: accountID).run { [self] in
            try await database.requireSyncPermit(permit)
            let work = try await database.outbox(accountID: accountID)
            guard !work.isEmpty else { return }
            guard work.count == 1, let command = work.first, command.issue == nil,
                  command.entityType == kind, command.entityID == entityID else {
                throw VaultCoreError.conflict("A pending batch requires reconciliation.")
            }
            _ = try await flushOutboxInternal(
                accountID: accountID, lease: lease, publishIdentities: false, captured: [command]
            )
        }
    }
}
