import Foundation

/// Dedicated per-account finite-state-machine actor enforcing strict FIFO transition
/// serialization and monotonic `sessionEpoch` fencing across all authentication lifecycle
/// transitions (`signIn`, `unlock`, `lock`, `signOut`, biometric toggles).
///
/// Swift actors are reentrant across `await` suspension points by default. Routing every
/// lifecycle transition for a given `accountID` through its dedicated `AccountSessionActor`
/// guarantees that concurrent transitions for the same account never interleave across
/// `await` boundaries, while transitions for distinct accounts proceed independently without
/// blocking one another.
public actor AccountSessionActor {
    /// Lifecycle state for a single account session.
    public enum State: Sendable, Equatable {
        case signedOut
        case locked
        case unlocking
        case unlocked
        case locking
    }

    public let accountID: String

    private var state: State
    private var sessionEpoch: UInt64 = 0
    private var isTransitionActive: Bool = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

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

    /// Updates the account's FSM state and monotonically increments `sessionEpoch`,
    /// returning the newly minted epoch.
    @discardableResult
    public func setState(_ state: State) -> UInt64 {
        self.state = state
        sessionEpoch &+= 1
        return sessionEpoch
    }

    /// Executes `body` exclusively for this account in strict FIFO arrival order so
    /// concurrent lifecycle transitions never interleave across `await` suspension points.
    ///
    /// Monotonically increments `sessionEpoch` upon acquiring the transition slot and
    /// passes that epoch into `body` so post-`await` side effects can fence against stale
    /// transitions via `await isCurrent(epoch:)`.
    public func runSerializedTransition<T: Sendable>(
        _ body: @Sendable (UInt64) async throws -> T
    ) async throws -> T {
        await acquireSlot()
        defer { releaseSlot() }
        sessionEpoch &+= 1
        let epoch = sessionEpoch
        return try await body(epoch)
    }

    /// Non-throwing variant of `runSerializedTransition` for infallible transitions such as `lock`.
    public func runSerializedNonThrowingTransition<T: Sendable>(
        _ body: @Sendable (UInt64) async -> T
    ) async -> T {
        await acquireSlot()
        defer { releaseSlot() }
        sessionEpoch &+= 1
        let epoch = sessionEpoch
        return await body(epoch)
    }

    private func acquireSlot() async {
        if !isTransitionActive {
            isTransitionActive = true
            return
        }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            waiters.append(continuation)
        }
    }

    private func releaseSlot() {
        if !waiters.isEmpty {
            let next = waiters.removeFirst()
            next.resume()
        } else {
            isTransitionActive = false
        }
    }
}
