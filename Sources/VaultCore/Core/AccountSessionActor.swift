import Foundation

/// Per-account lifecycle actor serializing `signIn`, `unlock`, `lock`, and `signOut` transitions
/// using an in-memory monotonic `sessionEpoch` and Swift `Task` cancellation.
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

        public static func < (lhs: TransitionPriority, rhs: TransitionPriority) -> Bool {
            lhs.rawValue < rhs.rawValue
        }
    }

    public let accountID: String

    private var state: State
    private var sessionEpoch: UInt64 = 0
    private var isTransitionActive = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    public init(accountID: String, initialState: State = .signedOut) {
        self.accountID = accountID
        self.state = initialState
    }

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
        return sessionEpoch
    }

    /// Runs `body` exclusively for this account with a freshly minted `sessionEpoch`.
    public func runSerializedTransition<T: Sendable>(
        priority: TransitionPriority = .normal,
        cancellable: Bool? = nil,
        _ body: @escaping @Sendable (UInt64) async throws -> T
    ) async throws -> T {
        let isCancellable = cancellable ?? (priority == .normal)
        if isCancellable {
            try Task.checkCancellation()
        }

        await acquireSlot()
        defer { releaseSlot() }

        if isCancellable && Task.isCancelled {
            throw CancellationError()
        }

        let previousState = state
        sessionEpoch &+= 1
        let epoch = sessionEpoch

        do {
            let result: T
            if isCancellable {
                result = try await body(epoch)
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
        _ = priority
        await acquireSlot()
        defer { releaseSlot() }

        let previousState = state
        sessionEpoch &+= 1
        let epoch = sessionEpoch

        let result = await Task { await body(epoch) }.value
        finalizeTransientStateIfNeeded(previousState: previousState, failed: false)
        return result
    }

    private func acquireSlot() async {
        if !isTransitionActive {
            isTransitionActive = true
            return
        }
        await withCheckedContinuation { continuation in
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
