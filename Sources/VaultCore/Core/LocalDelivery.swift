import Foundation
import VaultPrimitives

extension AccountEngine {
    func cancelDelivery() {
        retryGeneration &+= 1
        retryTask?.cancel()
        retryTask = nil
    }

    func scheduleRetry(for lease: AccountSessionLease, operation: @escaping @Sendable () async throws -> Bool) {
        guard sessionLease?.matches(lease) == true, retryTask == nil else { return }
        let generation = retryGeneration
        retryTask = Task { [weak self] in
            var delay = 2
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: .seconds(delay))
                    guard await self?.currentSessionLease()?.matches(lease) == true else { break }
                    if try await operation() { break }
                } catch is CancellationError { break }
                catch { /* Recovery reads durable work again, not a captured command. */ }
                delay = min(300, delay * 2 + Int.random(in: 0...2))
            }
            await self?.finishRetry(generation: generation)
        }
    }

    private func finishRetry(generation: UInt64) {
        if retryGeneration == generation { retryTask = nil }
    }
}

extension VaultContainer {
    /// The database is the queue. This wake-up can be lost at termination without
    /// losing work: foreground sync and unlock inspect the same persisted records.
    nonisolated func scheduleDelivery(lease: AccountSessionLease) async {
        let accountID = lease.accountID
        guard let runtime = existingAccountEngine(for: accountID) else { return }
        await runtime.scheduleRetry(for: lease) { [weak self] in
            guard let self else { return true }
            return try await self.retryPendingDelivery(lease: lease)
        }
    }

    nonisolated func retryPendingDelivery(lease: AccountSessionLease) async throws -> Bool {
        let id = lease.accountID
        guard let runtime = existingAccountEngine(for: id),
              await runtime.currentSessionLease()?.matches(lease) == true else { return true }
        // A long foreground drain still has a nonempty outbox. Don't enqueue
        // another pull behind it based on that intermediate queue snapshot.
        guard await !runtime.importGate.isBusy else { return false }
        let pending = try await database.pendingChangeSummaries(accountID: id)
            .filter { $0.issue == nil || $0.status == .uncertain }
        guard !pending.isEmpty else { return true }
        let timestamp = now()
        guard pending.contains(where: { ($0.retryAt ?? .distantPast) <= timestamp }) else { return false }
        let engine = try await syncEngine(for: id)
        guard await !engine.syncCoordinator(for: id).isBusy else { return false }
        _ = try await sync(lease: lease, forceFullSync: false)
        return try await !database.pendingChangeSummaries(accountID: id).contains { $0.issue == nil }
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
            do {
                let engine = try await self.syncEngine(for: id)
                try await engine.deliverSinglePendingCommand(accountID: id, lease: lease, kind: kind, entityID: entityID)
            } catch {
                await self.scheduleDelivery(lease: lease)
            }
            if case .terminated = signal.yield(()), await runtime.currentSessionLease()?.matches(lease) == true {
                await self.invalidateMetadataCache(accountID: id)
                await self.reconcileProjections(accountID: id)
                self.emit(.vaultChanged(accountID: id))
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
        try await syncCoordinator(for: accountID).run { [self] in
            guard try await database.session(accountID: accountID)?.sessionID == lease.sessionID else {
                throw VaultCoreError.notAuthenticated
            }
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
