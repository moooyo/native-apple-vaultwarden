import Foundation
import VaultProtocol

/// Short-lived OAuth bearer access grant with a proactive renewal threshold.
public struct AccessGrant: Sendable, Equatable {
    public let token: String
    public let expiresAt: ContinuousClock.Instant
    public let renewAt: ContinuousClock.Instant

    /// Initializes an `AccessGrant` with explicit expiration and renewal instants.
    public init(
        token: String,
        expiresAt: ContinuousClock.Instant,
        renewAt: ContinuousClock.Instant
    ) {
        self.token = token
        self.expiresAt = expiresAt
        self.renewAt = renewAt
    }

    /// Initializes an `AccessGrant` from a token lifetime in seconds, computing a proactive
    /// renewal margin of `min(30s, lifetime / 10)`.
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

    /// Returns `true` when the grant has reached or passed its expiration instant.
    public func isExpired(at now: ContinuousClock.Instant = .now) -> Bool {
        now >= expiresAt
    }

    /// Returns `true` when the grant has reached or passed its proactive renewal instant.
    public func needsRenewal(at now: ContinuousClock.Instant = .now) -> Bool {
        now >= renewAt
    }
}

/// Async closure invoked by `AuthMiddleware` to obtain a fresh `AccessGrant` for an account.
public typealias TokenRefreshHandler = @Sendable (
    _ accountID: String,
    _ lease: AccountSessionLease
) async throws -> AccessGrant

/// Multi-account authentication middleware providing:
/// - ABA session-lease fencing across logout/re-login boundaries,
/// - Single-flight proactive token refresh coalescing concurrent callers, and
/// - Centralized authenticated execution with single-flight 401 retry.
public actor AuthMiddleware {
    private struct InFlightRefresh {
        let id: UUID
        let task: Task<AccessGrant, Error>
    }

    private struct AccountAuthState {
        var lease: AccountSessionLease
        var grant: AccessGrant?
        var inFlightRefresh: InFlightRefresh?
    }

    private var grants: [String: AccountAuthState] = [:]
    private let nowProvider: @Sendable () -> ContinuousClock.Instant

    public init(now: @escaping @Sendable () -> ContinuousClock.Instant = { .now }) {
        self.nowProvider = now
    }

    /// Registers a session lease for `accountID` without an initial access grant,
    /// allowing the next authenticated call to fetch a grant via the refresh handler.
    ///
    /// Idempotent when `accountID` already holds a matching lease so an active grant
    /// or single-flight refresh is never clobbered or orphaned.
    public func registerLease(accountID: String, lease: AccountSessionLease) {
        guard lease.accountID == accountID else { return }
        if let existing = grants[accountID] {
            if existing.lease.matches(lease) {
                return
            }
            existing.inFlightRefresh?.task.cancel()
        }
        grants[accountID] = AccountAuthState(lease: lease, grant: nil, inFlightRefresh: nil)
    }

    /// Installs an access grant bound to a specific account session lease.
    public func installGrant(
        accountID: String,
        lease: AccountSessionLease,
        grant: AccessGrant
    ) {
        guard lease.accountID == accountID else { return }
        if let existing = grants[accountID] {
            existing.inFlightRefresh?.task.cancel()
        }
        grants[accountID] = AccountAuthState(
            lease: lease,
            grant: grant,
            inFlightRefresh: nil
        )
    }

    /// Revokes the active grant and cancels any in-flight refresh for `accountID`.
    public func revoke(accountID: String) {
        if let existing = grants.removeValue(forKey: accountID) {
            existing.inFlightRefresh?.task.cancel()
        }
    }

    /// Revokes all active grants and cancels every in-flight refresh across all accounts.
    public func revokeAll() {
        let existing = grants
        grants.removeAll()
        for state in existing.values {
            state.inFlightRefresh?.task.cancel()
        }
    }

    /// Returns the currently registered session lease for `accountID`, if any.
    public func currentLease(accountID: String) -> AccountSessionLease? {
        grants[accountID]?.lease
    }

    /// Returns a valid bearer token for `accountID`, performing a single-flight proactive
    /// refresh if the grant is missing, past `renewAt`, or `forceRefresh` is `true`.
    ///
    /// Enforces ABA session-lease matching both before and after any async refresh suspension
    /// so a revoked or rotated session can never install a stale token.
    public func validBearer(
        accountID: String,
        expectedLease: AccountSessionLease,
        forceRefresh: Bool = false,
        refreshHandler: @escaping TokenRefreshHandler
    ) async throws -> String {
        guard expectedLease.accountID == accountID,
              var state = grants[accountID],
              state.lease.matches(expectedLease) else {
            throw NetworkingError.accessTokenUnavailable
        }

        let now = nowProvider()
        if !forceRefresh,
           let grant = state.grant,
           !grant.needsRenewal(at: now) {
            return grant.token
        }

        let inFlight: InFlightRefresh
        if let existing = state.inFlightRefresh {
            inFlight = existing
        } else {
            let task = Task<AccessGrant, Error> {
                try await refreshHandler(accountID, expectedLease)
            }
            let created = InFlightRefresh(id: UUID(), task: task)
            state.inFlightRefresh = created
            grants[accountID] = state
            inFlight = created
        }

        let refreshedGrant: AccessGrant
        do {
            refreshedGrant = try await inFlight.task.value
        } catch {
            if var current = grants[accountID],
               current.inFlightRefresh?.id == inFlight.id {
                current.inFlightRefresh = nil
                grants[accountID] = current
            }
            if error is CancellationError {
                throw NetworkingError.cancelled
            }
            throw error
        }

        // Post-await ABA lease check: reject stale refresh if account was revoked or rotated.
        guard var current = grants[accountID],
              current.lease.matches(expectedLease) else {
            throw NetworkingError.accessTokenUnavailable
        }

        if current.inFlightRefresh?.id == inFlight.id {
            current.inFlightRefresh = nil
            current.grant = refreshedGrant
            grants[accountID] = current
        }

        return refreshedGrant.token
    }

    /// Executes an authenticated operation with automatic proactive bearer refresh and
    /// optional single-flight 401 retry.
    ///
    /// Non-idempotent requests (such as cipher creation) pass `allowRetryOn401: false`
    /// while still benefiting from pre-flight proactive refresh.
    public func executeAuthenticated<T: Sendable>(
        accountID: String,
        expectedLease: AccountSessionLease,
        allowRetryOn401: Bool = true,
        refreshHandler: @escaping TokenRefreshHandler,
        operation: @Sendable (_ bearerToken: String) async throws -> T
    ) async throws -> T {
        let bearer = try await validBearer(
            accountID: accountID,
            expectedLease: expectedLease,
            forceRefresh: false,
            refreshHandler: refreshHandler
        )

        do {
            return try await operation(bearer)
        } catch let error as NetworkingError {
            guard allowRetryOn401, case .unauthorized = error else {
                throw error
            }

            // Re-verify lease before attempting 401 recovery.
            guard let state = grants[accountID],
                  state.lease.matches(expectedLease) else {
                throw NetworkingError.accessTokenUnavailable
            }

            // If a sibling concurrent request already refreshed to a newer valid token,
            // reuse it without triggering a redundant second refresh.
            let nextBearer: String
            let now = nowProvider()
            if let currentGrant = state.grant,
               currentGrant.token != bearer,
               !currentGrant.needsRenewal(at: now) {
                nextBearer = currentGrant.token
            } else {
                nextBearer = try await validBearer(
                    accountID: accountID,
                    expectedLease: expectedLease,
                    forceRefresh: true,
                    refreshHandler: refreshHandler
                )
            }

            return try await operation(nextBearer)
        }
    }
}
