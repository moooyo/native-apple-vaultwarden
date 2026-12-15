import Foundation
import os
import VaultCoreAPI
import VaultPrimitives

/// Per-account lifecycle actor serializing `signIn`, `unlock`, `lock`, and `signOut` transitions
/// using priority preemption, cancellable waiters, an in-memory monotonic `sessionEpoch`, and a
/// lock-free atomic lease/state shadow for O(1) nonisolated reads.
public actor AccountSessionActor {
    public enum State: Sendable, Equatable {
        case signedOut
        case locked
        case unlocking
        case unlocked
        case locking
    }

    public enum TransitionPriority: Int, Sendable, Comparable {
        case normal = 0
        case lock = 1
        case signOut = 2

        public static func < (lhs: TransitionPriority, rhs: TransitionPriority) -> Bool {
            lhs.rawValue < rhs.rawValue
        }
    }

    private enum WaiterContinuation {
        case throwing(CheckedContinuation<Void, Error>)
        case nonThrowing(CheckedContinuation<Void, Never>)

        func resumeSuccess() {
            switch self {
            case .throwing(let continuation):
                continuation.resume()
            case .nonThrowing(let continuation):
                continuation.resume()
            }
        }

        func resumeCancelled() {
            switch self {
            case .throwing(let continuation):
                continuation.resume(throwing: CancellationError())
            case .nonThrowing(let continuation):
                continuation.resume()
            }
        }
    }

    private struct Waiter {
        let id: UUID
        let priority: TransitionPriority
        let sequence: UInt64
        let cancellable: Bool
        let continuation: WaiterContinuation
    }

    private struct AtomicSnapshot: Sendable {
        var state: State
        var lease: AccountSessionLease?
        var epoch: UInt64
        var hasPendingOrActiveWork: Bool
    }

    public let accountID: String

    private var state: State
    private var activeLease: AccountSessionLease?
    private var sessionEpoch: UInt64 = 0

    private var isTransitionActive = false
    private var activePriority: TransitionPriority = .normal
    private var activeCancellable = false
    private var activePreempted = false
    private var activeCancellationHook: (@Sendable () -> Void)?

    private var nextWaiterSequence: UInt64 = 0
    private var waiters: [Waiter] = []
    private var pendingWaiterIDs: Set<UUID> = []
    private var preCancelledWaiterIDs: Set<UUID> = []

    private let atomicSnapshot: OSAllocatedUnfairLock<AtomicSnapshot>

    public init(accountID: String, initialState: State = .signedOut) {
        self.accountID = accountID
        self.state = initialState
        self.atomicSnapshot = OSAllocatedUnfairLock(
            initialState: AtomicSnapshot(
                state: initialState,
                lease: nil,
                epoch: 0,
                hasPendingOrActiveWork: false
            )
        )
    }

    // MARK: - O(1) Nonisolated Atomic Shadow Reads

    /// Returns the currently installed session lease without hopping onto the actor executor.
    public nonisolated func currentLeaseSync() -> AccountSessionLease? {
        atomicSnapshot.withLock { $0.lease }
    }

    /// Returns `true` when `candidate` matches the currently active lease identity.
    public nonisolated func matchesActiveLease(_ candidate: AccountSessionLease) -> Bool {
        atomicSnapshot.withLock { snapshot in
            guard let current = snapshot.lease else { return false }
            return current.matches(candidate)
        }
    }

    /// Returns `true` only when the actor is fully signed out, holds no active lease,
    /// and has neither an active transition nor queued/pending waiters.
    public nonisolated func isSignedOutAndIdleSync() -> Bool {
        atomicSnapshot.withLock { snapshot in
            snapshot.state == .signedOut
                && snapshot.lease == nil
                && !snapshot.hasPendingOrActiveWork
        }
    }

    // MARK: - Actor-Isolated State & Epoch-Fenced Lease Management

    public func currentEpoch() -> UInt64 {
        sessionEpoch
    }

    public func isCurrent(epoch: UInt64) -> Bool {
        sessionEpoch == epoch
    }

    public func currentState() -> State {
        state
    }

    @discardableResult
    public func setState(_ state: State) -> UInt64 {
        self.state = state
        sessionEpoch &+= 1
        switch state {
        case .locking, .locked, .signedOut:
            activeLease = nil
        case .unlocking, .unlocked:
            break
        }
        syncSnapshot()
        return sessionEpoch
    }

    /// Installs `lease` strictly fenced to the caller's transition `epoch`.
    /// Rejects stale epochs, mismatched accounts, or non-unlocking/unlocked states.
    public func installLease(_ lease: AccountSessionLease, epoch: UInt64) throws {
        guard sessionEpoch == epoch,
              lease.accountID == accountID,
              state == .unlocking || state == .unlocked else {
            throw VaultCoreError.locked
        }
        activeLease = lease
        syncSnapshot()
    }

    /// Revokes the active lease when `epoch` matches the current `sessionEpoch`.
    public func revokeLease(epoch: UInt64) {
        guard sessionEpoch == epoch else { return }
        activeLease = nil
        syncSnapshot()
    }

    // MARK: - Priority-Serialized Transitions

    /// Runs `body` exclusively for this account with a freshly minted `sessionEpoch`.
    ///
    /// Transitions with higher priority (`.signOut > .lock > .normal`) jump ahead of lower-priority
    /// queued waiters while preserving strict FIFO ordering within equal priority. Arriving `.lock`
    /// and `.signOut` transitions immediately cancel an active cancellable `.normal` transition.
    public func runSerializedTransition<T: Sendable>(
        priority: TransitionPriority = .normal,
        cancellable: Bool? = nil,
        _ body: @escaping @Sendable (UInt64) async throws -> T
    ) async throws -> T {
        let isCancellable = cancellable ?? (priority == .normal)
        if isCancellable {
            try Task.checkCancellation()
        }

        try await acquireSlot(priority: priority, cancellable: isCancellable)
        defer { releaseSlot() }

        if isCancellable && (activePreempted || Task.isCancelled) {
            throw CancellationError()
        }

        let previousState = state
        sessionEpoch &+= 1
        let epoch = sessionEpoch
        syncSnapshot()

        do {
            let result: T
            if isCancellable {
                let bodyTask = Task {
                    try await body(epoch)
                }
                activeCancellationHook = { bodyTask.cancel() }
                if activePreempted || Task.isCancelled || waiters.contains(where: { $0.priority >= .lock }) {
                    bodyTask.cancel()
                }
                defer { activeCancellationHook = nil }
                result = try await withTaskCancellationHandler {
                    try await bodyTask.value
                } onCancel: {
                    bodyTask.cancel()
                }
            } else {
                result = try await Task { try await body(epoch) }.value
            }
            finalizeTransientStateIfNeeded(previousState: previousState, failed: false)
            return result
        } catch {
            finalizeTransientStateIfNeeded(previousState: previousState, failed: true)
            throw error
        }
    }

    /// Non-throwing, non-cancellable variant for lock/teardown transitions.
    public func runSerializedNonThrowingTransition<T: Sendable>(
        priority: TransitionPriority = .lock,
        _ body: @escaping @Sendable (UInt64) async -> T
    ) async -> T {
        await acquireNonCancellableSlot(priority: priority)
        defer { releaseSlot() }

        let previousState = state
        sessionEpoch &+= 1
        let epoch = sessionEpoch
        syncSnapshot()

        let result = await Task { await body(epoch) }.value
        finalizeTransientStateIfNeeded(previousState: previousState, failed: false)
        return result
    }

    // MARK: - Inspection Helpers

    package func debugWaiterCounts() -> (queued: Int, pending: Int, preCancelled: Int) {
        (waiters.count, pendingWaiterIDs.count, preCancelledWaiterIDs.count)
    }

    // MARK: - Private Slot Queue & Preemption

    private func syncSnapshot() {
        let next = AtomicSnapshot(
            state: state,
            lease: activeLease,
            epoch: sessionEpoch,
            hasPendingOrActiveWork: isTransitionActive || !waiters.isEmpty || !pendingWaiterIDs.isEmpty
        )
        atomicSnapshot.withLock { $0 = next }
    }

    private func preemptActiveNormalIfNeeded() {
        guard isTransitionActive, activeCancellable, activePriority == .normal else { return }
        activePreempted = true
        activeCancellationHook?()
    }

    private func acquireNonCancellableSlot(priority: TransitionPriority) async {
        if priority >= .lock {
            preemptActiveNormalIfNeeded()
        }

        if !isTransitionActive {
            isTransitionActive = true
            activePriority = priority
            activeCancellable = false
            activePreempted = false
            activeCancellationHook = nil
            syncSnapshot()
            return
        }

        let waiterID = UUID()
        let sequence = nextWaiterSequence
        nextWaiterSequence &+= 1

        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            insertWaiter(
                Waiter(
                    id: waiterID,
                    priority: priority,
                    sequence: sequence,
                    cancellable: false,
                    continuation: .nonThrowing(continuation)
                )
            )
        }
    }

    private func acquireSlot(priority: TransitionPriority, cancellable: Bool) async throws {
        if priority >= .lock {
            preemptActiveNormalIfNeeded()
        }

        if !isTransitionActive {
            isTransitionActive = true
            activePriority = priority
            activeCancellable = cancellable
            activePreempted = false
            activeCancellationHook = nil
            syncSnapshot()
            return
        }

        if !cancellable {
            await acquireNonCancellableSlot(priority: priority)
            return
        }

        try Task.checkCancellation()
        let waiterID = UUID()
        let sequence = nextWaiterSequence
        nextWaiterSequence &+= 1
        pendingWaiterIDs.insert(waiterID)
        syncSnapshot()

        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                _ = pendingWaiterIDs.remove(waiterID)
                if preCancelledWaiterIDs.remove(waiterID) != nil || Task.isCancelled {
                    syncSnapshot()
                    continuation.resume(throwing: CancellationError())
                    return
                }
                insertWaiter(
                    Waiter(
                        id: waiterID,
                        priority: priority,
                        sequence: sequence,
                        cancellable: true,
                        continuation: .throwing(continuation)
                    )
                )
            }
        } onCancel: {
            Task { [weak self] in
                await self?.cancelWaiter(id: waiterID)
            }
        }
    }

    private func insertWaiter(_ waiter: Waiter) {
        let index = waiters.firstIndex { existing in
            if waiter.priority != existing.priority {
                return waiter.priority > existing.priority
            }
            return waiter.sequence < existing.sequence
        } ?? waiters.endIndex
        waiters.insert(waiter, at: index)
        syncSnapshot()
    }

    private func cancelWaiter(id: UUID) {
        if let idx = waiters.firstIndex(where: { $0.id == id }) {
            let waiter = waiters.remove(at: idx)
            syncSnapshot()
            waiter.continuation.resumeCancelled()
            return
        }
        if pendingWaiterIDs.remove(id) != nil {
            preCancelledWaiterIDs.insert(id)
            syncSnapshot()
        }
    }

    private func releaseSlot() {
        activeCancellationHook = nil
        activePreempted = false
        if !waiters.isEmpty {
            let next = waiters.removeFirst()
            activePriority = next.priority
            activeCancellable = next.cancellable
            syncSnapshot()
            next.continuation.resumeSuccess()
        } else {
            isTransitionActive = false
            activePriority = .normal
            activeCancellable = false
            syncSnapshot()
        }
    }

    private func finalizeTransientStateIfNeeded(previousState: State, failed: Bool) {
        switch state {
        case .locking:
            revokeLease(epoch: sessionEpoch)
            _ = setState(.locked)
        case .unlocking:
            if failed {
                revokeLease(epoch: sessionEpoch)
                _ = setState(previousState == .signedOut ? .signedOut : .locked)
            }
        case .signedOut, .locked, .unlocked:
            break
        }
    }
}
