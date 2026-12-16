import Foundation
import os
import VaultBase

/// Short-lived OAuth bearer access grant with a proactive renewal threshold.
public struct AccessGrant: Sendable, Equatable {
    public let token: String
    public let expiresAt: ContinuousClock.Instant
    public let renewAt: ContinuousClock.Instant

    public init(token: String, expiresAt: ContinuousClock.Instant, renewAt: ContinuousClock.Instant) {
        self.token = token
        self.expiresAt = expiresAt
        self.renewAt = renewAt
    }

    public init(token: String, expiresIn: TimeInterval, now: ContinuousClock.Instant = .now) {
        let lifetime = max(0, expiresIn)
        let margin = min(30.0, lifetime / 10.0)
        self.token = token
        self.expiresAt = now.advanced(by: .seconds(lifetime))
        self.renewAt = now.advanced(by: .seconds(max(0, lifetime - margin)))
    }

    public func isExpired(at now: ContinuousClock.Instant = .now) -> Bool { now >= expiresAt }
    public func needsRenewal(at now: ContinuousClock.Instant = .now) -> Bool { now >= renewAt }
}

/// Async closure invoked by `AuthMiddleware` to obtain a fresh `AccessGrant` for the active epoch.
public typealias TokenRefreshHandler = @Sendable (_ epoch: UInt64) async throws -> AccessGrant

/// Single-account, epoch-fenced OAuth bearer middleware with single-flight token refresh.
///
/// `executeAuthenticated` is `nonisolated` so authenticated API responses never pay an extra
/// actor hop on return.
public actor AuthMiddleware {
    private var activeEpoch: UInt64?
    private var grant: AccessGrant?
    private var inFlightRefresh: (id: UUID, task: Task<AccessGrant, Error>)?
    private let nowProvider: @Sendable () -> ContinuousClock.Instant

    public init(now: @escaping @Sendable () -> ContinuousClock.Instant = { .now }) {
        self.nowProvider = now
    }

    isolated deinit {
        inFlightRefresh?.task.cancel()
    }

    public func registerSession(epoch: UInt64) {
        if activeEpoch == epoch { return }
        inFlightRefresh?.task.cancel()
        inFlightRefresh = nil
        activeEpoch = epoch
        grant = nil
    }

    public func installGrant(epoch: UInt64, grant: AccessGrant) {
        inFlightRefresh?.task.cancel()
        inFlightRefresh = nil
        activeEpoch = epoch
        self.grant = grant
    }

    public func revoke() {
        inFlightRefresh?.task.cancel()
        inFlightRefresh = nil
        activeEpoch = nil
        grant = nil
    }

    public var currentEpoch: UInt64? { activeEpoch }

    public func validBearer(
        epoch: UInt64,
        forceRefresh: Bool = false,
        refreshHandler: TokenRefreshHandler?
    ) async throws -> String {
        guard activeEpoch == epoch else {
            throw NetworkingError.accessTokenUnavailable
        }

        let now = nowProvider()
        if !forceRefresh, let grant, !grant.needsRenewal(at: now) {
            return grant.token
        }

        guard let refreshHandler else {
            if let grant, !grant.isExpired(at: now), !forceRefresh {
                return grant.token
            }
            throw NetworkingError.accessTokenUnavailable
        }

        let task: Task<AccessGrant, Error>
        if let existing = inFlightRefresh {
            task = existing.task
        } else {
            let refreshID = UUID()
            let newTask = Task<AccessGrant, Error> {
                try await refreshHandler(epoch)
            }
            inFlightRefresh = (refreshID, newTask)
            task = newTask
            Task { [weak self] in
                await self?.finishRefresh(id: refreshID, epoch: epoch, task: newTask)
            }
        }

        let refreshed = try await Self.awaitCancellably(task)
        guard activeEpoch == epoch else {
            throw NetworkingError.accessTokenUnavailable
        }
        return refreshed.token
    }

    private func finishRefresh(id: UUID, epoch: UInt64, task: Task<AccessGrant, Error>) async {
        let result = await task.result
        guard activeEpoch == epoch, inFlightRefresh?.id == id else { return }
        inFlightRefresh = nil
        if case .success(let newGrant) = result {
            grant = newGrant
        }
    }

    private func shouldRetryAfterUnauthorized(epoch: UInt64) -> Bool {
        guard activeEpoch == epoch else { return false }
        grant = nil
        return true
    }

    /// Executes an authenticated operation with automatic single-flight token refresh and optional
    /// single retry on HTTP 401. Nonisolated so responses don't hop back onto `AuthMiddleware`.
    public nonisolated func executeAuthenticated<T: Sendable>(
        epoch: UInt64,
        refreshHandler: TokenRefreshHandler?,
        allowRetryOn401: Bool = true,
        operation: @Sendable (String) async throws -> T
    ) async throws -> T {
        let bearer = try await validBearer(
            epoch: epoch,
            forceRefresh: false,
            refreshHandler: refreshHandler
        )
        do {
            return try await operation(bearer)
        } catch NetworkingError.unauthorized where allowRetryOn401 && refreshHandler != nil {
            guard await shouldRetryAfterUnauthorized(epoch: epoch) else {
                throw NetworkingError.accessTokenUnavailable
            }
            let freshBearer = try await validBearer(
                epoch: epoch,
                forceRefresh: true,
                refreshHandler: refreshHandler
            )
            return try await operation(freshBearer)
        }
    }

    /// Detaches caller cancellation from the shared single-flight refresh task so cancelling one
    /// caller never aborts a single-use refresh-token rotation for concurrent callers.
    private static func awaitCancellably<T: Sendable>(_ sharedTask: Task<T, Error>) async throws -> T {
        try Task.checkCancellation()
        let gate = ContinuationGate<T>()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                gate.install(continuation)
                Task {
                    let result = await sharedTask.result
                    gate.resume(result)
                }
            }
        } onCancel: {
            gate.resume(.failure(NetworkingError.cancelled))
        }
    }
}

private final class ContinuationGate<T: Sendable>: @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock<(continuation: CheckedContinuation<T, Error>?, pendingResult: Result<T, Error>?)>(
        initialState: (nil, nil)
    )

    func install(_ cont: CheckedContinuation<T, Error>) {
        let immediate: Result<T, Error>? = lock.withLock { state in
            if let pending = state.pendingResult {
                state.pendingResult = nil
                return pending
            }
            state.continuation = cont
            return nil
        }
        if let immediate {
            cont.resume(with: immediate)
        }
    }

    func resume(_ result: Result<T, Error>) {
        let cont: CheckedContinuation<T, Error>? = lock.withLock { state in
            if let c = state.continuation {
                state.continuation = nil
                return c
            }
            if state.pendingResult == nil {
                state.pendingResult = result
            }
            return nil
        }
        cont?.resume(with: result)
    }
}
