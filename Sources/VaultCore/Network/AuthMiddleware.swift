import Foundation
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

/// Authentication middleware providing generation fencing across lock/switch/logout boundaries,
/// single-flight proactive token refresh coalescing concurrent callers, and single-flight 401 retry.
public actor AuthMiddleware {
    private struct InFlightRefresh {
        let id: UUID
        let task: Task<Void, Never>
        var waiters: [UUID: CheckedContinuation<AccessGrant, Error>]
    }

    private struct AccountAuthState {
        var generation: UInt64
        var grant: AccessGrant?
        var inFlightRefresh: InFlightRefresh?
        var lastCompletedRefresh: (id: UUID, result: Result<AccessGrant, Error>)?
    }

    private var grants: [String: AccountAuthState] = [:]
    private var pendingWaiters: Set<UUID> = []
    private let nowProvider: @Sendable () -> ContinuousClock.Instant

    public init(now: @escaping @Sendable () -> ContinuousClock.Instant = { .now }) {
        self.nowProvider = now
    }

    deinit {
        for state in grants.values {
            if let active = state.inFlightRefresh {
                active.task.cancel()
                for continuation in active.waiters.values {
                    continuation.resume(throwing: NetworkingError.cancelled)
                }
            }
        }
    }

    /// Registers a session generation for `accountID` without an initial grant.
    /// Idempotent when `accountID` already holds the same generation.
    public func registerSession(accountID: String, generation: UInt64) {
        if let existing = grants[accountID] {
            if existing.generation == generation {
                return
            }
            let oldInFlight = existing.inFlightRefresh
            grants[accountID] = AccountAuthState(generation: generation, grant: nil, inFlightRefresh: nil)
            if let oldInFlight {
                oldInFlight.task.cancel()
                for continuation in oldInFlight.waiters.values {
                    continuation.resume(throwing: NetworkingError.accessTokenUnavailable)
                }
            }
            return
        }
        grants[accountID] = AccountAuthState(generation: generation, grant: nil, inFlightRefresh: nil)
    }

    /// Installs an access grant bound to `generation`.
    public func installGrant(
        accountID: String,
        generation: UInt64,
        grant: AccessGrant
    ) {
        let existing = grants[accountID]
        let sameGeneration = existing?.generation == generation
        let oldInFlight = existing?.inFlightRefresh

        grants[accountID] = AccountAuthState(
            generation: generation,
            grant: grant,
            inFlightRefresh: nil
        )

        if let oldInFlight {
            oldInFlight.task.cancel()
            for continuation in oldInFlight.waiters.values {
                if sameGeneration {
                    continuation.resume(returning: grant)
                } else {
                    continuation.resume(throwing: NetworkingError.accessTokenUnavailable)
                }
            }
        }
    }

    public func revoke(accountID: String) {
        if let existing = grants.removeValue(forKey: accountID),
           let active = existing.inFlightRefresh {
            active.task.cancel()
            for continuation in active.waiters.values {
                continuation.resume(throwing: NetworkingError.accessTokenUnavailable)
            }
        }
    }

    public func revokeAll() {
        let existing = grants
        grants.removeAll()
        for state in existing.values {
            if let active = state.inFlightRefresh {
                active.task.cancel()
                for continuation in active.waiters.values {
                    continuation.resume(throwing: NetworkingError.accessTokenUnavailable)
                }
            }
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
        if !forceRefresh,
           let grant = state.grant,
           !grant.needsRenewal(at: now) {
            return grant.token
        }

        let refreshID: UUID
        if let existing = state.inFlightRefresh {
            refreshID = existing.id
        } else {
            let newID = UUID()
            let task = Task<Void, Never> { [weak self] in
                do {
                    let grant = try await refreshHandler(accountID, generation)
                    await self?.completeRefresh(
                        accountID: accountID,
                        refreshID: newID,
                        expectedGeneration: generation,
                        result: .success(grant)
                    )
                } catch {
                    await self?.completeRefresh(
                        accountID: accountID,
                        refreshID: newID,
                        expectedGeneration: generation,
                        result: .failure(error)
                    )
                }
            }
            state.inFlightRefresh = InFlightRefresh(id: newID, task: task, waiters: [:])
            grants[accountID] = state
            refreshID = newID
        }

        let waiterID = UUID()
        pendingWaiters.insert(waiterID)

        let refreshedGrant: AccessGrant = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                self.attachWaiter(
                    accountID: accountID,
                    refreshID: refreshID,
                    expectedGeneration: generation,
                    waiterID: waiterID,
                    continuation: continuation
                )
            }
        } onCancel: {
            Task { [weak self] in
                await self?.cancelWaiter(
                    accountID: accountID,
                    refreshID: refreshID,
                    waiterID: waiterID
                )
            }
        }

        guard let current = grants[accountID], current.generation == generation else {
            throw NetworkingError.accessTokenUnavailable
        }
        return current.grant?.token ?? refreshedGrant.token
    }

    private func attachWaiter(
        accountID: String,
        refreshID: UUID,
        expectedGeneration: UInt64,
        waiterID: UUID,
        continuation: CheckedContinuation<AccessGrant, Error>
    ) {
        let wasPending = pendingWaiters.remove(waiterID) != nil
        guard wasPending, !Task.isCancelled else {
            continuation.resume(throwing: CancellationError())
            return
        }

        guard var current = grants[accountID], current.generation == expectedGeneration else {
            continuation.resume(throwing: NetworkingError.accessTokenUnavailable)
            return
        }

        if var active = current.inFlightRefresh, active.id == refreshID {
            active.waiters[waiterID] = continuation
            current.inFlightRefresh = active
            grants[accountID] = current
            return
        }

        if let completed = current.lastCompletedRefresh, completed.id == refreshID {
            continuation.resume(with: completed.result)
            return
        }

        if let grant = current.grant, !grant.isExpired(at: nowProvider()) {
            continuation.resume(returning: grant)
        } else {
            continuation.resume(throwing: NetworkingError.accessTokenUnavailable)
        }
    }

    private func cancelWaiter(
        accountID: String,
        refreshID: UUID,
        waiterID: UUID
    ) {
        if pendingWaiters.remove(waiterID) != nil {
            return
        }
        guard var current = grants[accountID],
              var active = current.inFlightRefresh,
              active.id == refreshID,
              let continuation = active.waiters.removeValue(forKey: waiterID) else {
            return
        }

        // Keep `active.task` running even when the last waiter cancels so rotated single-use
        // Vaultwarden refresh tokens are persisted cleanly instead of bricking the session.
        current.inFlightRefresh = active
        grants[accountID] = current
        continuation.resume(throwing: CancellationError())
    }

    private func completeRefresh(
        accountID: String,
        refreshID: UUID,
        expectedGeneration: UInt64,
        result: Result<AccessGrant, Error>
    ) {
        guard var current = grants[accountID],
              let active = current.inFlightRefresh,
              active.id == refreshID else {
            return
        }

        current.inFlightRefresh = nil

        switch result {
        case .success(let refreshedGrant):
            guard current.generation == expectedGeneration else {
                grants[accountID] = current
                for continuation in active.waiters.values {
                    continuation.resume(throwing: NetworkingError.accessTokenUnavailable)
                }
                return
            }
            current.grant = refreshedGrant
            current.lastCompletedRefresh = (refreshID, .success(refreshedGrant))
            grants[accountID] = current
            for continuation in active.waiters.values {
                continuation.resume(returning: refreshedGrant)
            }

        case .failure(let error):
            let mappedError: Error = (error is CancellationError) ? NetworkingError.cancelled : error
            if let existingGrant = current.grant, existingGrant.needsRenewal(at: nowProvider()) {
                current.grant = nil
            }
            current.lastCompletedRefresh = (refreshID, .failure(mappedError))
            grants[accountID] = current
            for continuation in active.waiters.values {
                continuation.resume(throwing: mappedError)
            }
        }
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
}
