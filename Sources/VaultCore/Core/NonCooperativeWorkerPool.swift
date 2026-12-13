import Dispatch
import Foundation

/// Bounded non-cooperative compute worker pool for CPU-intensive synchronous workloads
/// (Argon2id / PBKDF2 master key derivation, large Send file encryption, and bulk vault
/// import/export parsing).
///
/// Work is admitted via a serial GCD admission queue holding a `DispatchSemaphore` and
/// dispatched onto a dedicated concurrent `DispatchQueue`, so semaphore waits NEVER occur
/// on Swift's cooperative thread pool and burst submissions never cause GCD thread explosion.
public final class NonCooperativeWorkerPool: Sendable {
    public let maxConcurrency: Int

    private let admissionQueue: DispatchQueue
    private let workerQueue: DispatchQueue
    private let semaphore: DispatchSemaphore

    public init(
        maxConcurrency: Int = max(2, ProcessInfo.processInfo.activeProcessorCount / 2),
        label: String = "dev.moooyo.openvault.compute"
    ) {
        let bounded = max(1, maxConcurrency)
        self.maxConcurrency = bounded
        self.admissionQueue = DispatchQueue(
            label: "\(label).admission",
            qos: .userInitiated
        )
        self.workerQueue = DispatchQueue(
            label: label,
            qos: .userInitiated,
            attributes: .concurrent
        )
        self.semaphore = DispatchSemaphore(value: bounded)
    }

    /// Executes synchronous CPU-heavy `work` off Swift's cooperative thread pool while
    /// enforcing the pool's bounded concurrency limit.
    public func run<T: Sendable>(
        _ work: @escaping @Sendable () throws -> T
    ) async throws -> T {
        try Task.checkCancellation()
        return try await withCheckedThrowingContinuation { continuation in
            admissionQueue.async { [workerQueue, semaphore] in
                semaphore.wait()
                workerQueue.async {
                    defer { semaphore.signal() }
                    do {
                        let result = try work()
                        continuation.resume(returning: result)
                    } catch {
                        continuation.resume(throwing: error)
                    }
                }
            }
        }
    }
}
