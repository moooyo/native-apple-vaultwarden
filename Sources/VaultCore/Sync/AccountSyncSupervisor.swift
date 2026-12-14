import Foundation
import VaultPrimitives

/// A network single-flight gate is independent of the local mutation gate.
/// Hints arriving after a pull starts must be covered by a subsequent pull.
/// Those waiting for that next pass can share it, promoting it to a full pull.
actor AccountSyncSupervisor {
    private struct Batch {
        let lease: AccountSessionLease
        var force: Bool
        var callers: [UUID: CheckedContinuation<SyncOutcome, any Error>]
        var task: Task<Void, Never>?
    }
    private var pending: UUID?
    private var batches: [UUID: Batch] = [:]
    var waitingCount: Int { pending.flatMap { batches[$0]?.callers.count } ?? 0 }

    func request(
        lease: AccountSessionLease, force: Bool, gate: VaultMutationCoordinator,
        perform: @escaping @Sendable (Bool) async throws -> SyncOutcome
    ) async throws -> SyncOutcome {
        try Task.checkCancellation()
        let caller = UUID()
        let id: UUID
        if let pending, batches[pending]?.lease.matches(lease) == true {
            id = pending
        } else {
            id = UUID()
        }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                if var batch = batches[id] {
                    batch.callers[caller] = continuation
                    batch.force = batch.force || force
                    batches[id] = batch
                    return
                }
                pending = id
                let task = Task {
                    do {
                        let result = try await gate.run {
                            let full = try await self.start(id)
                            return try await perform(full)
                        }
                        finish(id, .success(result))
                    } catch { finish(id, .failure(error)) }
                }
                batches[id] = Batch(lease: lease, force: force, callers: [caller: continuation], task: task)
            }
        } onCancel: {
            Task { await self.cancel(id, caller: caller) }
        }
    }

    private func start(_ id: UUID) throws -> Bool {
        if pending == id { pending = nil }
        guard let batch = batches[id] else { throw CancellationError() }
        return batch.force
    }

    private func cancel(_ id: UUID, caller: UUID) {
        guard var batch = batches[id], let continuation = batch.callers.removeValue(forKey: caller) else { return }
        continuation.resume(throwing: CancellationError())
        if batch.callers.isEmpty {
            batch.task?.cancel()
            batches[id] = nil
            if pending == id { pending = nil }
        } else {
            batches[id] = batch
        }
    }

    private func finish(_ id: UUID, _ result: Result<SyncOutcome, any Error>) {
        if pending == id { pending = nil }
        guard let batch = batches.removeValue(forKey: id) else { return }
        for continuation in batch.callers.values { continuation.resume(with: result) }
    }
}
