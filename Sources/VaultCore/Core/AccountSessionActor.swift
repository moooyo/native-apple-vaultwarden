import Foundation
import os

/// Dedicated per-account finite-state-machine actor enforcing transition serialization,
/// queued cancellation, lock-priority fencing, and monotonic `sessionEpoch` fencing across
/// all authentication lifecycle transitions (`signIn`, `unlock`, `lock`, `signOut`, biometric
/// toggles).
///
/// Swift actors are reentrant across `await` suspension points by default. Routing every
/// lifecycle transition for a given `accountID` through its dedicated `AccountSessionActor`
/// guarantees that concurrent transitions for the same account never interleave across
/// `await` boundaries, while transitions for distinct accounts proceed independently without
/// blocking one another.
///
/// Scheduling and cancellation rules:
/// - Ordinary (`.normal`) transitions are scheduled in strict FIFO order and support true
///   queued cancellation: cancelling a waiting task immediately removes it from the queue
///   with `CancellationError` without bumping `sessionEpoch` or invoking its body.
/// - Lock / teardown (`.lock`) transitions are non-cancellable by default, fence/cancel any
///   queued lower-priority cancellable transitions ahead of them so stale unlocks cannot run
///   after a lock, and run their body in an uncancelled task so lock finalization completes
///   even if the caller's task is cancelled.
/// - Cancellable transitions may supply `onCancellationFinalization` to perform uncancelled
///   teardown while still holding the exclusive transition slot; any transient `.unlocking`
///   or `.locking` state left behind after abnormal exit fails closed before releasing the slot.
public actor AccountSessionActor {
    /// Lifecycle state for a single account session.
    public enum State: Sendable, Equatable {
        case signedOut
        case locked
        case unlocking
        case unlocked
        case locking
    }

    /// Priority tier for serialized account lifecycle transitions.
    public enum TransitionPriority: Int, Sendable, Comparable {
        /// Ordinary lifecycle transitions (sign-in, unlock, biometric toggles, credential updates).
        /// Strict FIFO among `.normal` transitions; cancellable while queued by default.
        case normal = 0
        /// Lock and security teardown transitions.
        /// Non-cancellable by default, fences lower-priority queued cancellable transitions ahead
        /// of it, and executes in an uncancelled task to guarantee lock finalization.
        case lock = 1

        public static func < (lhs: TransitionPriority, rhs: TransitionPriority) -> Bool {
            lhs.rawValue < rhs.rawValue
        }
    }

    /// Point-in-time diagnostic snapshot of transition queue occupancy and fencing counters.
    public struct QueueSnapshot: Sendable, Equatable {
        public let isTransitionActive: Bool
        public let activePriority: TransitionPriority?
        public let queuedTotal: Int
        public let queuedNormalCount: Int
        public let queuedLockCount: Int
        public let cancelledWhileQueuedCount: UInt64
        public let fencedByLockCount: UInt64
    }

    private final class WaiterCancellationFlag: Sendable {
        private let flag = OSAllocatedUnfairLock(initialState: false)

        var isCancelled: Bool {
            flag.withLock { $0 }
        }

        func markCancelled() {
            flag.withLock { $0 = true }
        }
    }

    private struct Waiter {
        let id: UInt64
        let priority: TransitionPriority
        let isCancellable: Bool
        let cancellationFlag: WaiterCancellationFlag?
        let resumeSuccess: @Sendable () -> Void
        let resumeCancelled: (@Sendable () -> Void)?
    }

    public let accountID: String

    private var state: State
    private var sessionEpoch: UInt64 = 0
    private var isTransitionActive: Bool = false
    private var activePriority: TransitionPriority?
    private var nextWaiterID: UInt64 = 1
    private var waiters: [Waiter] = []
    private var cancelledWhileQueuedCount: UInt64 = 0
    private var fencedByLockCount: UInt64 = 0

    public init(accountID: String, initialState: State = .signedOut) {
        self.accountID = accountID
        self.state = initialState
    }

    /// Returns the current monotonically increasing session epoch for this account.
    public func currentEpoch() -> UInt64 {
        sessionEpoch
    }

    /// Returns `true` when `epoch` still matches the account's current session epoch.
    public func isCurrent(epoch: UInt64) -> Bool {
        sessionEpoch == epoch
    }

    /// Returns the account's current FSM state.
    public func currentState() -> State {
        state
    }

    /// Returns a point-in-time snapshot of the transition queue and cancellation counters.
    public func queueSnapshot() -> QueueSnapshot {
        let liveWaiters = waiters.filter { !($0.cancellationFlag?.isCancelled ?? false) }
        let queuedNormal = liveWaiters.filter { $0.priority == .normal }.count
        let queuedLock = liveWaiters.filter { $0.priority == .lock }.count
        return QueueSnapshot(
            isTransitionActive: isTransitionActive,
            activePriority: activePriority,
            queuedTotal: liveWaiters.count,
            queuedNormalCount: queuedNormal,
            queuedLockCount: queuedLock,
            cancelledWhileQueuedCount: cancelledWhileQueuedCount,
            fencedByLockCount: fencedByLockCount
        )
    }

    /// Updates the account's FSM state and monotonically increments `sessionEpoch`,
    /// returning the newly minted epoch.
    @discardableResult
    public func setState(_ state: State) -> UInt64 {
        self.state = state
        sessionEpoch &+= 1
        return sessionEpoch
    }

    /// Executes `body` exclusively for this account so concurrent lifecycle transitions never
    /// interleave across `await` suspension points.
    ///
    /// Monotonically increments `sessionEpoch` upon acquiring the transition slot and passes
    /// that epoch into `body` so post-`await` side effects can fence against stale transitions
    /// via `await isCurrent(epoch:)`.
    ///
    /// - Parameters:
    ///   - priority: `.normal` (default, strict FIFO, cancellable while queued) or `.lock`
    ///     (non-cancellable by default, fences queued cancellable `.normal` waiters ahead of it,
    ///     and executes `body` in an uncancelled task).
    ///   - cancellable: Explicit override for queue cancellation behavior. Defaults to `true`
    ///     for `.normal` and `false` for `.lock`.
    ///   - onCancellationFinalization: Optional uncancelled finalization closure invoked while
    ///     still holding the transition slot if `body` exits due to cancellation.
    ///   - body: Exclusive transition body receiving the newly minted `sessionEpoch`.
    public func runSerializedTransition<T: Sendable>(
        priority: TransitionPriority = .normal,
        cancellable: Bool? = nil,
        onCancellationFinalization: (@Sendable (UInt64) async -> Void)? = nil,
        _ body: @escaping @Sendable (UInt64) async throws -> T
    ) async throws -> T {
        let isCancellable = cancellable ?? (priority == .normal)
        if isCancellable {
            try await acquireCancellableSlot(priority: priority)
        } else {
            await acquireNonCancellableSlot(priority: priority)
        }
        defer { releaseSlot() }

        if isCancellable && Task.isCancelled {
            cancelledWhileQueuedCount &+= 1
            throw CancellationError()
        }

        let stateBeforeTransition = state
        sessionEpoch &+= 1
        let epoch = sessionEpoch

        if !isCancellable {
            do {
                let result = try await Task {
                    try await body(epoch)
                }.value
                finalizeTransientStateIfNeeded(previousState: stateBeforeTransition, failed: false)
                return result
            } catch {
                finalizeTransientStateIfNeeded(previousState: stateBeforeTransition, failed: true)
                throw error
            }
        }

        do {
            let result = try await body(epoch)
            finalizeTransientStateIfNeeded(previousState: stateBeforeTransition, failed: false)
            return result
        } catch {
            if error is CancellationError || Task.isCancelled {
                if let onCancellationFinalization {
                    await Task {
                        await onCancellationFinalization(epoch)
                    }.value
                }
            }
            finalizeTransientStateIfNeeded(previousState: stateBeforeTransition, failed: true)
            throw error
        }
    }

    /// Non-throwing, non-cancellable variant of `runSerializedTransition` for infallible
    /// transitions such as `lock` and `lockAll`.
    ///
    /// Defaults to `.lock` priority so queued lock transitions fence stale queued unlocks and
    /// execute their body in an uncancelled task even if the caller's task is cancelled.
    public func runSerializedNonThrowingTransition<T: Sendable>(
        priority: TransitionPriority = .lock,
        _ body: @escaping @Sendable (UInt64) async -> T
    ) async -> T {
        await acquireNonCancellableSlot(priority: priority)
        defer { releaseSlot() }

        let stateBeforeTransition = state
        sessionEpoch &+= 1
        let epoch = sessionEpoch

        let result = await Task {
            await body(epoch)
        }.value

        finalizeTransientStateIfNeeded(previousState: stateBeforeTransition, failed: false)
        return result
    }

    private func acquireCancellableSlot(priority: TransitionPriority) async throws {
        if Task.isCancelled {
            throw CancellationError()
        }
        if priority == .lock {
            fenceQueuedCancellableLowerPriorityWaiters(below: priority)
        }
        if !isTransitionActive {
            isTransitionActive = true
            activePriority = priority
            return
        }

        let waiterID = nextWaiterID
        nextWaiterID &+= 1
        let flag = WaiterCancellationFlag()

        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                if flag.isCancelled || Task.isCancelled {
                    cancelledWhileQueuedCount &+= 1
                    continuation.resume(throwing: CancellationError())
                    return
                }
                let waiter = Waiter(
                    id: waiterID,
                    priority: priority,
                    isCancellable: true,
                    cancellationFlag: flag,
                    resumeSuccess: { continuation.resume() },
                    resumeCancelled: { continuation.resume(throwing: CancellationError()) }
                )
                insertWaiter(waiter)
            }
        } onCancel: {
            flag.markCancelled()
            Task(priority: .high) {
                await self.cancelQueuedWaiter(id: waiterID)
            }
        }
    }

    private func acquireNonCancellableSlot(priority: TransitionPriority) async {
        if priority == .lock {
            fenceQueuedCancellableLowerPriorityWaiters(below: priority)
        }
        if !isTransitionActive {
            isTransitionActive = true
            activePriority = priority
            return
        }

        let waiterID = nextWaiterID
        nextWaiterID &+= 1

        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let waiter = Waiter(
                id: waiterID,
                priority: priority,
                isCancellable: false,
                cancellationFlag: nil,
                resumeSuccess: { continuation.resume() },
                resumeCancelled: nil
            )
            insertWaiter(waiter)
        }
    }

    private func insertWaiter(_ waiter: Waiter) {
        if waiter.priority == .lock {
            // Preserve FIFO among .lock waiters while staying ahead of any remaining lower-priority waiters.
            if let insertIndex = waiters.firstIndex(where: { $0.priority < .lock }) {
                waiters.insert(waiter, at: insertIndex)
            } else {
                waiters.append(waiter)
            }
        } else {
            waiters.append(waiter)
        }
    }

    private func fenceQueuedCancellableLowerPriorityWaiters(below priority: TransitionPriority) {
        guard !waiters.isEmpty else { return }
        var remaining: [Waiter] = []
        remaining.reserveCapacity(waiters.count)
        var fenced: [Waiter] = []

        for waiter in waiters {
            if waiter.priority < priority && waiter.isCancellable {
                fenced.append(waiter)
            } else {
                remaining.append(waiter)
            }
        }
        waiters = remaining

        for waiter in fenced {
            let alreadyCancelled = waiter.cancellationFlag?.isCancelled ?? false
            waiter.cancellationFlag?.markCancelled()
            if !alreadyCancelled {
                fencedByLockCount &+= 1
            }
            cancelledWhileQueuedCount &+= 1
            waiter.resumeCancelled?()
        }
    }

    private func cancelQueuedWaiter(id: UInt64) {
        guard let index = waiters.firstIndex(where: { $0.id == id }) else {
            return
        }
        let waiter = waiters.remove(at: index)
        cancelledWhileQueuedCount &+= 1
        waiter.resumeCancelled?()
    }

    private func releaseSlot() {
        while !waiters.isEmpty {
            let next = waiters.removeFirst()
            if next.isCancellable, let flag = next.cancellationFlag, flag.isCancelled {
                cancelledWhileQueuedCount &+= 1
                next.resumeCancelled?()
                continue
            }
            activePriority = next.priority
            next.resumeSuccess()
            return
        }
        activePriority = nil
        isTransitionActive = false
    }

    private func finalizeTransientStateIfNeeded(previousState: State, failed: Bool) {
        switch state {
        case .locking:
            _ = setState(.locked)
        case .unlocking:
            if failed {
                _ = setState(previousState == .signedOut ? .signedOut : .locked)
            }
        case .signedOut, .locked, .unlocked:
            break
        }
    }
}
