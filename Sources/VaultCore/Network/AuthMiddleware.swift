import Foundation
import os
import VaultPrimitives

/// Short-lived OAuth bearer access grant with a proactive renewal threshold.
public struct AccessGrant: Sendable, Equatable {
    public let token: String
    public let expiresAt: ContinuousClock.Instant
    public let renewAt: ContinuousClock.Instant

    public init(
        token: String,
        expiresAt: ContinuousClock.Instant,
        renewAt: ContinuousClock.Instant
    ) {
        self.token = token
        self.expiresAt = expiresAt
        self.renewAt = renewAt
    }

    public init(
        token: String,
        expiresIn: TimeInterval,
        now: ContinuousClock.Instant = .now
    ) {
        let lifetime = max(0, expiresIn)
        let margin = min(30.0, lifetime / 10.0)
        self.token = token
        self.expiresAt = now.advanced(by: .seconds(lifetime))
        self.renewAt = now.advanced(by: .seconds(max(0, lifetime - margin)))
    }

    public func isExpired(at now: ContinuousClock.Instant = .now) -> Bool {
        now >= expiresAt
    }

    public func needsRenewal(at now: ContinuousClock.Instant = .now) -> Bool {
        now >= renewAt
    }
}

/// Async closure invoked by `AuthMiddleware` to obtain a fresh `AccessGrant` for an account.
public typealias TokenRefreshHandler = @Sendable (
    _ accountID: String,
    _ generation: UInt64
) async throws -> AccessGrant

/// Streamlined single-flight OAuth bearer middleware with generation fencing.
///
/// Uses a shared uncancelled `Task<AccessGrant, Error>` per account so cancelling an individual
/// caller immediately throws `CancellationError` without aborting an in-flight single-use refresh
/// token rotation.
public actor AuthMiddleware {
    private struct AccountAuthState {
        var generation: UInt64
        var grant: AccessGrant?
        var inFlightRefresh: (id: UUID, task: Task<AccessGrant, Error>)?
    }

    private var grants: [String: AccountAuthState] = [:]
    private let nowProvider: @Sendable () -> ContinuousClock.Instant

    public init(now: @escaping @Sendable () -> ContinuousClock.Instant = { .now }) {
        self.nowProvider = now
    }

    isolated deinit {
        for state in grants.values {
            state.inFlightRefresh?.task.cancel()
        }
    }

    public func registerSession(accountID: String, generation: UInt64) {
        if let existing = grants[accountID] {
            if existing.generation == generation { return }
            existing.inFlightRefresh?.task.cancel()
        }
        grants[accountID] = AccountAuthState(generation: generation, grant: nil, inFlightRefresh: nil)
    }

    public func installGrant(
        accountID: String,
        generation: UInt64,
        grant: AccessGrant
    ) {
        if let existing = grants[accountID], existing.generation != generation {
            existing.inFlightRefresh?.task.cancel()
        } else {
            grants[accountID]?.inFlightRefresh?.task.cancel()
        }
        grants[accountID] = AccountAuthState(generation: generation, grant: grant, inFlightRefresh: nil)
    }

    public func revoke(accountID: String) {
        grants.removeValue(forKey: accountID)?.inFlightRefresh?.task.cancel()
    }

    public func revokeAll() {
        let existing = grants
        grants.removeAll()
        for state in existing.values {
            state.inFlightRefresh?.task.cancel()
        }
    }

    public func currentGeneration(accountID: String) -> UInt64? {
        grants[accountID]?.generation
    }

    public func validBearer(
        accountID: String,
        generation: UInt64,
        forceRefresh: Bool = false,
        refreshHandler: @escaping TokenRefreshHandler
    ) async throws -> String {
        try Task.checkCancellation()

        guard var state = grants[accountID], state.generation == generation else {
            throw NetworkingError.accessTokenUnavailable
        }

        let now = nowProvider()
        if !forceRefresh, let grant = state.grant, !grant.needsRenewal(at: now) {
            return grant.token
        }

        let refreshTask: Task<AccessGrant, Error>
        if let existing = state.inFlightRefresh {
            refreshTask = existing.task
        } else {
            let refreshID = UUID()
            // Unstructured task deliberately survives individual waiter cancellation so
            // single-use rotated refresh tokens are always persisted cleanly.
            let task = Task<AccessGrant, Error> { [weak self] in
                do {
                    let fresh = try await refreshHandler(accountID, generation)
                    await self?.finishRefresh(
                        accountID: accountID,
                        refreshID: refreshID,
                        expectedGeneration: generation,
                        result: .success(fresh)
                    )
                    return fresh
                } catch {
                    await self?.finishRefresh(
                        accountID: accountID,
                        refreshID: refreshID,
                        expectedGeneration: generation,
                        result: .failure(error)
                    )
                    throw error
                }
            }
            state.inFlightRefresh = (refreshID, task)
            grants[accountID] = state
            refreshTask = task
        }

        let refreshedGrant: AccessGrant
        do {
            refreshedGrant = try await awaitCancellably(refreshTask)
        } catch let error where error is CancellationError || (error as? NetworkingError) == .cancelled {
            // If `installGrant` replaced the refresh for the same generation, return the newer grant.
            if !Task.isCancelled,
               let current = grants[accountID],
               current.generation == generation,
               let installed = current.grant,
               !installed.isExpired(at: nowProvider()) {
                return installed.token
            }
            if !Task.isCancelled {
                throw NetworkingError.accessTokenUnavailable
            }
            throw CancellationError()
        }

        // Re-check generation fencing after suspension.
        guard let current = grants[accountID], current.generation == generation else {
            throw NetworkingError.accessTokenUnavailable
        }
        return (current.grant ?? refreshedGrant).token
    }

    private func finishRefresh(
        accountID: String,
        refreshID: UUID,
        expectedGeneration: UInt64,
        result: Result<AccessGrant, Error>
    ) {
        guard var state = grants[accountID],
              state.generation == expectedGeneration,
              state.inFlightRefresh?.id == refreshID else {
            return
        }
        state.inFlightRefresh = nil
        switch result {
        case .success(let grant):
            state.grant = grant
        case .failure:
            if let existing = state.grant, existing.needsRenewal(at: nowProvider()) {
                state.grant = nil
            }
        }
        grants[accountID] = state
    }

    public func executeAuthenticated<T: Sendable>(
        accountID: String,
        generation: UInt64,
        allowRetryOn401: Bool = true,
        refreshHandler: @escaping TokenRefreshHandler,
        operation: @Sendable (_ bearerToken: String) async throws -> T
    ) async throws -> T {
        let bearer = try await validBearer(
            accountID: accountID,
            generation: generation,
            forceRefresh: false,
            refreshHandler: refreshHandler
        )

        do {
            return try await operation(bearer)
        } catch let error as NetworkingError {
            guard allowRetryOn401, case .unauthorized = error else {
                throw error
            }

            guard let state = grants[accountID], state.generation == generation else {
                throw NetworkingError.accessTokenUnavailable
            }

            let nextBearer: String
            let now = nowProvider()
            if let currentGrant = state.grant,
               currentGrant.token != bearer,
               !currentGrant.needsRenewal(at: now) {
                nextBearer = currentGrant.token
            } else {
                nextBearer = try await validBearer(
                    accountID: accountID,
                    generation: generation,
                    forceRefresh: true,
                    refreshHandler: refreshHandler
                )
            }

            return try await operation(nextBearer)
        }
    }

    private struct WaiterState<T: Sendable> {
        var continuation: CheckedContinuation<T, Error>?
        var earlyResult: Result<T, Error>?
        var finished = false
    }

    /// Awaits `sharedTask` while immediately waking with `CancellationError` if *this* caller
    /// is cancelled — WITHOUT cancelling `sharedTask` itself or waiting for it to finish.
    private nonisolated func awaitCancellably<T: Sendable>(_ sharedTask: Task<T, Error>) async throws -> T {
        try Task.checkCancellation()
        let state = OSAllocatedUnfairLock<WaiterState<T>>(initialState: WaiterState())

        @Sendable func deliver(_ result: Result<T, Error>) {
            let continuation: CheckedContinuation<T, Error>? = state.withLock { st in
                guard !st.finished else { return nil }
                st.finished = true
                if let cont = st.continuation {
                    st.continuation = nil
                    return cont
                }
                st.earlyResult = result
                return nil
            }
            continuation?.resume(with: result)
        }

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let early: Result<T, Error>? = state.withLock { st in
                    if let existing = st.earlyResult {
                        st.earlyResult = nil
                        return existing
                    }
                    st.continuation = continuation
                    return nil
                }
                if let early {
                    continuation.resume(with: early)
                    return
                }
                Task {
                    do {
                        deliver(.success(try await sharedTask.value))
                    } catch {
                        deliver(.failure(error))
                    }
                }
            }
        } onCancel: {
            deliver(.failure(CancellationError()))
        }
    }
}
