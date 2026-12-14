import Dispatch
import Foundation
import os

/// Bounded non-cooperative worker pool for CPU- and I/O-intensive synchronous work
/// (Argon2id/PBKDF2 KDF, file encryption/decryption, and bulk transfer parsing) so it
/// never blocks Swift's cooperative thread pool.
///
/// Uses lock-coordinated admission on a concurrent GCD queue with immediate queued cancellation.
public final class NonCooperativeWorkerPool: Sendable {
    public enum Priority: Int, Sendable, Comparable, CaseIterable {
        case maintenance = 0
        case delivery = 1
        case interactive = 2
        case lifecycle = 3

        public static func < (lhs: Priority, rhs: Priority) -> Bool {
            lhs.rawValue < rhs.rawValue
        }
    }

    public enum ResourceBudget: String, Sendable, Hashable, CaseIterable {
        case memoryHeavyCompute
        case fileIO
        case indexing
        case network
    }

    public struct ExecutionContext: Sendable {
        fileprivate let cancelled = OSAllocatedUnfairLock<Bool>(initialState: false)

        public var isCancelled: Bool {
            cancelled.withLock { $0 }
        }

        public func checkCancellation() throws {
            if isCancelled {
                throw CancellationError()
            }
        }

        fileprivate func markCancelled() {
            cancelled.withLock { $0 = true }
        }
    }

    private struct Waiter {
        let id: UUID
        let priority: Priority
        let resume: @Sendable (Result<Void, any Error>) -> Void
    }

    private struct State {
        var activeCount: Int = 0
        var waiters: [Waiter] = []
    }

    public let maxConcurrency: Int
    private let queue: DispatchQueue
    private let state = OSAllocatedUnfairLock<State>(initialState: State())

    public init(
        maxConcurrency: Int = max(2, min(4, ProcessInfo.processInfo.activeProcessorCount)),
        label: String = "dev.moooyo.openvault.compute"
    ) {
        self.maxConcurrency = max(1, maxConcurrency)
        self.queue = DispatchQueue(label: label, qos: .userInitiated, attributes: .concurrent)
    }

    /// Executes synchronous `work` off the Swift cooperative executor with bounded concurrency.
    public func run<T: Sendable>(
        priority: Priority = .interactive,
        budget: ResourceBudget = .memoryHeavyCompute,
        accountID: String? = nil,
        _ work: @escaping @Sendable () throws -> T
    ) async throws -> T {
        try await run(priority: priority, budget: budget, accountID: accountID) { _ in
            try work()
        }
    }

    /// Executes synchronous `work` off the Swift cooperative executor with an `ExecutionContext`
    /// that reflects Swift task cancellation inside chunked loops.
    public func run<T: Sendable>(
        priority: Priority = .interactive,
        budget: ResourceBudget = .memoryHeavyCompute,
        accountID: String? = nil,
        _ work: @escaping @Sendable (ExecutionContext) throws -> T
    ) async throws -> T {
        try Task.checkCancellation()

        let waiterID = UUID()
        let context = ExecutionContext()

        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                let admitted = state.withLock { s -> Bool in
                    if s.activeCount < maxConcurrency {
                        s.activeCount += 1
                        return true
                    }
                    let waiter = Waiter(id: waiterID, priority: priority) { result in
                        continuation.resume(with: result)
                    }
                    if let insertIndex = s.waiters.firstIndex(where: { $0.priority < priority }) {
                        s.waiters.insert(waiter, at: insertIndex)
                    } else {
                        s.waiters.append(waiter)
                    }
                    return false
                }
                if admitted {
                    continuation.resume()
                }
            }
        } onCancel: {
            context.markCancelled()
            let cancelledWaiter: Waiter? = state.withLock { s in
                guard let idx = s.waiters.firstIndex(where: { $0.id == waiterID }) else { return nil }
                return s.waiters.remove(at: idx)
            }
            cancelledWaiter?.resume(.failure(CancellationError()))
        }

        if Task.isCancelled || context.isCancelled {
            releaseSlot()
            throw CancellationError()
        }

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<T, any Error>) in
                queue.async { [self] in
                    defer { releaseSlot() }
                    do {
                        let value = try work(context)
                        if context.isCancelled {
                            continuation.resume(throwing: CancellationError())
                        } else {
                            continuation.resume(returning: value)
                        }
                    } catch {
                        continuation.resume(throwing: error)
                    }
                }
            }
        } onCancel: {
            context.markCancelled()
        }
    }

    private func releaseSlot() {
        let nextWaiter: Waiter? = state.withLock { s in
            if !s.waiters.isEmpty {
                return s.waiters.removeFirst()
            }
            s.activeCount = max(0, s.activeCount - 1)
            return nil
        }
        nextWaiter?.resume(.success(()))
    }

    package func occupancy() -> (active: Int, queued: Int) {
        state.withLock { ($0.activeCount, $0.waiters.count) }
    }
}
