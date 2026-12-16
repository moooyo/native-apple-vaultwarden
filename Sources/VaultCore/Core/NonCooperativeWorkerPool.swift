import Dispatch
import Foundation
import os

/// Lightweight GCD offload helper for blocking CPU/I/O work (KDF, large JSON coding, file staging)
/// so it never stalls Swift's cooperative thread pool.
public final class NonCooperativeWorkerPool: Sendable {
    public struct ExecutionContext: Sendable {
        fileprivate let cancelled = OSAllocatedUnfairLock<Bool>(initialState: false)
        public var isCancelled: Bool { cancelled.withLock { $0 } }
        public func checkCancellation() throws {
            if isCancelled { throw CancellationError() }
        }
        fileprivate func markCancelled() { cancelled.withLock { $0 = true } }
    }

    public static let shared = NonCooperativeWorkerPool()
    private let queue: DispatchQueue

    public init(label: String = "dev.moooyo.openvault.compute") {
        self.queue = DispatchQueue(label: label, qos: .userInitiated, attributes: .concurrent)
    }

    public func run<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await run { _ in try work() }
    }

    public func run<T: Sendable>(_ work: @escaping @Sendable (ExecutionContext) throws -> T) async throws -> T {
        try Task.checkCancellation()
        let context = ExecutionContext()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                queue.async {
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
}
