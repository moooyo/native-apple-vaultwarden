import Dispatch
import Foundation
import os

/// Bounded non-cooperative worker pool for CPU- and I/O-intensive synchronous work
/// (Argon2id/PBKDF2 KDF, file encryption/decryption, and bulk transfer parsing) so it
/// never blocks Swift's cooperative thread pool.
public final class NonCooperativeWorkerPool: Sendable {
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

    private enum AdmissionAction {
        case cancelled
        case admitted
        case queued
    }

    private struct Waiter {
        let id: UUID
        let resume: @Sendable (Result<Void, any Error>) -> Void
    }

    private struct State {
        var activeCount: Int = 0
        var waiters: [Waiter] = []
    }

    /// Shared bounded worker pool for non-cooperative CPU and I/O work (JSON decoding,
    /// multipart file staging, KDF, and transfer parsing).
    public static let shared = NonCooperativeWorkerPool()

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
        _ work: @escaping @Sendable () throws -> T
    ) async throws -> T {
        try await run { _ in
            try work()
        }
    }

    /// Executes synchronous `work` off the Swift cooperative executor with an `ExecutionContext`
    /// that reflects Swift task cancellation inside chunked loops.
    public func run<T: Sendable>(
        _ work: @escaping @Sendable (ExecutionContext) throws -> T
    ) async throws -> T {
        try Task.checkCancellation()

        let waiterID = UUID()
        let context = ExecutionContext()

        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                let action: AdmissionAction = state.withLock { s in
                    if context.isCancelled || Task.isCancelled {
                        return .cancelled
                    }
                    if s.activeCount < maxConcurrency {
                        s.activeCount += 1
                        return .admitted
                    }
                    s.waiters.append(Waiter(id: waiterID) { result in
                        continuation.resume(with: result)
                    })
                    return .queued
                }
                switch action {
                case .cancelled:
                    continuation.resume(throwing: CancellationError())
                case .admitted:
                    continuation.resume()
                case .queued:
                    break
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
