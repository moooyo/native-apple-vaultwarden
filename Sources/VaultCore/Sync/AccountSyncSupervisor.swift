import Foundation
import VaultCoreAPI
import VaultPrimitives

/// A network single-flight gate is independent of the local mutation gate.
/// Hints arriving after a pull starts must be covered by a subsequent pull.
/// Those waiting for that next pass can share it, promoting it to a full pull.
package actor AccountSyncSupervisor {
    private struct Batch {
        let lease: AccountSessionLease
        var force: Bool
        var callers: [UUID: CheckedContinuation<SyncOutcome, any Error>]
        var task: Task<Void, Never>?
    }

    private var pending: UUID?
    private var batches: [UUID: Batch] = [:]
    private var pendingCallers: Set<UUID> = []
    private var preCancelledCallers: Set<UUID> = []
    private var preAbortedCallers: [UUID: any Error] = [:]

    var waitingCount: Int { pending.flatMap { batches[$0]?.callers.count } ?? 0 }

    package init() {}

    package func debugState() -> (
        activeBatches: Int,
        queuedCallers: Int,
        pendingRegistration: Int,
        preCancelled: Int
    ) {
        let callers = batches.values.reduce(0) { $0 + $1.callers.count }
        return (batches.count, callers, pendingCallers.count, preCancelledCallers.count)
    }

    func request(
        lease: AccountSessionLease,
        force: Bool,
        gate: VaultMutationCoordinator,
        perform: @escaping @Sendable (Bool) async throws -> SyncOutcome
    ) async throws -> SyncOutcome {
        try Task.checkCancellation()
        let caller = UUID()
        let preferredBatchID: UUID
        if let pending, batches[pending]?.lease.matches(lease) == true {
            preferredBatchID = pending
        } else {
            preferredBatchID = UUID()
        }
        pendingCallers.insert(caller)

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                pendingCallers.remove(caller)
                if let abortError = preAbortedCallers.removeValue(forKey: caller) {
                    preCancelledCallers.remove(caller)
                    continuation.resume(throwing: abortError)
                    return
                }
                if preCancelledCallers.remove(caller) != nil || Task.isCancelled {
                    continuation.resume(throwing: CancellationError())
                    return
                }

                let targetID: UUID
                if batches[preferredBatchID] != nil {
                    targetID = preferredBatchID
                } else if let currentPending = pending, batches[currentPending]?.lease.matches(lease) == true {
                    targetID = currentPending
                } else {
                    targetID = preferredBatchID
                }

                if var batch = batches[targetID] {
                    batch.callers[caller] = continuation
                    batch.force = batch.force || force
                    batches[targetID] = batch
                    return
                }

                pending = targetID
                let task = Task {
                    do {
                        let result = try await gate.run {
                            let full = try await self.start(targetID)
                            return try await perform(full)
                        }
                        self.finish(targetID, .success(result))
                    } catch {
                        self.finish(targetID, .failure(error))
                    }
                }
                batches[targetID] = Batch(
                    lease: lease,
                    force: force,
                    callers: [caller: continuation],
                    task: task
                )
            }
        } onCancel: {
            Task { [weak self] in
                await self?.cancel(caller: caller)
            }
        }
    }

    /// Cancels all in-flight batch tasks and immediately resumes every queued waiter with `error`.
    package func cancelAll(throwing error: any Error = VaultCoreError.locked) {
        pending = nil
        for caller in pendingCallers {
            preAbortedCallers[caller] = error
        }
        let activeBatches = batches
        batches.removeAll(keepingCapacity: false)
        for batch in activeBatches.values {
            batch.task?.cancel()
            for continuation in batch.callers.values {
                continuation.resume(throwing: error)
            }
        }
    }

    private func start(_ id: UUID) throws -> Bool {
        if pending == id { pending = nil }
        guard let batch = batches[id] else { throw CancellationError() }
        return batch.force
    }

    private func cancel(caller: UUID) {
        if pendingCallers.remove(caller) != nil {
            preCancelledCallers.insert(caller)
            return
        }
        for (id, var batch) in batches {
            if let continuation = batch.callers.removeValue(forKey: caller) {
                continuation.resume(throwing: CancellationError())
                if batch.callers.isEmpty {
                    batch.task?.cancel()
                    batches[id] = nil
                    if pending == id { pending = nil }
                } else {
                    batches[id] = batch
                }
                return
            }
        }
    }

    private func finish(_ id: UUID, _ result: Result<SyncOutcome, any Error>) {
        if pending == id { pending = nil }
        guard let batch = batches.removeValue(forKey: id) else { return }
        for continuation in batch.callers.values {
            continuation.resume(with: result)
        }
    }
}
