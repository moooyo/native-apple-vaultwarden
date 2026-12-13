import Foundation

/// Cancellable FIFO serializer for short local state mutations and CAS commits.
///
/// Architectural invariant: callers MUST NEVER hold `VaultMutationCoordinator` across
/// network I/O. Perform network requests outside the coordinator and acquire it only
/// for brief Read-Execute-CAS local database commits so slow network calls never starve
/// local writes or passkey handoffs.
public actor VaultMutationCoordinator {
    private struct Waiter {
        let id: UUID
        let continuation: CheckedContinuation<Void, any Error>
    }

    private var isLocked = false
    private var waiters: [Waiter] = []

    public init() {}

    /// Number of callers currently queued waiting to acquire the coordinator.
    public var pendingCount: Int {
        waiters.count
    }

    /// `true` while an operation currently holds the coordinator.
    public var isBusy: Bool {
        isLocked
    }

    /// Executes `operation` in strict FIFO order relative to other callers.
    ///
    /// If the calling task is cancelled while waiting in the queue, it is removed
    /// immediately and throws `CancellationError` without blocking subsequent waiters.
    public func run<T: Sendable>(
        _ operation: @Sendable () async throws -> T
    ) async throws -> T {
        try await acquire()
        defer { release() }
        try Task.checkCancellation()
        return try await operation()
    }

    private func acquire() async throws {
        try Task.checkCancellation()
        if !isLocked {
            isLocked = true
            return
        }

        let waiterID = UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                if Task.isCancelled {
                    continuation.resume(throwing: CancellationError())
                    return
                }
                if !isLocked {
                    isLocked = true
                    continuation.resume()
                    return
                }
                waiters.append(Waiter(id: waiterID, continuation: continuation))
            }
        } onCancel: {
            Task {
                await self.cancelWaiter(id: waiterID)
            }
        }
    }

    private func cancelWaiter(id: UUID) {
        if let index = waiters.firstIndex(where: { $0.id == id }) {
            let waiter = waiters.remove(at: index)
            waiter.continuation.resume(throwing: CancellationError())
        }
    }

    private func release() {
        if !waiters.isEmpty {
            let next = waiters.removeFirst()
            next.continuation.resume()
            return
        }
        isLocked = false
    }
}
