import Foundation
import os
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("AuthMiddleware")
struct AuthMiddlewareTests {

    @Test("AccessGrant computes renewal margin min(30s, lifetime / 10)")
    func accessGrantRenewalMargin() {
        let base = ContinuousClock.now

        // Long lifetime (3600s) -> margin capped at 30s
        let longGrant = AccessGrant(token: "t-long", expiresIn: 3600, now: base)
        #expect(longGrant.needsRenewal(at: base.advanced(by: .seconds(3569))) == false)
        #expect(longGrant.needsRenewal(at: base.advanced(by: .seconds(3570))) == true)
        #expect(longGrant.isExpired(at: base.advanced(by: .seconds(3599))) == false)
        #expect(longGrant.isExpired(at: base.advanced(by: .seconds(3600))) == true)

        // Short lifetime (60s) -> margin is 60 / 10 = 6s
        let shortGrant = AccessGrant(token: "t-short", expiresIn: 60, now: base)
        #expect(shortGrant.needsRenewal(at: base.advanced(by: .seconds(53))) == false)
        #expect(shortGrant.needsRenewal(at: base.advanced(by: .seconds(54))) == true)
    }

    @Test("Proactive refresh triggers before expiry when past renewAt")
    func proactiveRefresh() async throws {
        let base = ContinuousClock.now
        let clock = OSAllocatedUnfairLock<ContinuousClock.Instant>(initialState: base)
        let middleware = AuthMiddleware(now: { clock.withLock { $0 } })

        let lease = UInt64(1)
        let initialGrant = AccessGrant(token: "tok-1", expiresIn: 100, now: base) // renewAt = base + 90s
        await middleware.installGrant(accountID: "acct-1", generation: lease, grant: initialGrant)

        let refreshCount = OSAllocatedUnfairLock<Int>(initialState: 0)
        let handler: TokenRefreshHandler = { _, _ in
            refreshCount.withLock { $0 += 1 }
            let now = clock.withLock { $0 }
            return AccessGrant(token: "tok-2", expiresIn: 300, now: now)
        }

        // Before renewAt -> no refresh
        let token1 = try await middleware.validBearer(
            accountID: "acct-1",
            generation: lease,
            refreshHandler: handler
        )
        #expect(token1 == "tok-1")
        #expect(refreshCount.withLock { $0 } == 0)

        // Advance past renewAt (90s) but before expiresAt (100s) -> proactive refresh
        clock.withLock { $0 = base.advanced(by: .seconds(92)) }
        let token2 = try await middleware.validBearer(
            accountID: "acct-1",
            generation: lease,
            refreshHandler: handler
        )
        #expect(token2 == "tok-2")
        #expect(refreshCount.withLock { $0 } == 1)

        // Subsequent call uses cached tok-2 without another refresh
        let token3 = try await middleware.validBearer(
            accountID: "acct-1",
            generation: lease,
            refreshHandler: handler
        )
        #expect(token3 == "tok-2")
        #expect(refreshCount.withLock { $0 } == 1)
    }

    @Test("Concurrent single-flight coalescing collapses 10 callers into 1 refresh")
    func concurrentSingleFlightCoalescing() async throws {
        let base = ContinuousClock.now
        let middleware = AuthMiddleware(now: { base.advanced(by: .seconds(95)) })
        let lease = UInt64(0)
        await middleware.installGrant(
            accountID: "acct-coalesce",
            generation: lease,
            grant: AccessGrant(token: "stale", expiresIn: 100, now: base)
        )

        let refreshCalls = OSAllocatedUnfairLock<Int>(initialState: 0)
        let handler: TokenRefreshHandler = { _, _ in
            refreshCalls.withLock { $0 += 1 }
            try await Task.sleep(for: .milliseconds(50))
            return AccessGrant(token: "fresh-single-flight", expiresIn: 600, now: base.advanced(by: .seconds(95)))
        }

        let tokens = try await withThrowingTaskGroup(of: String.self) { group in
            for _ in 0..<10 {
                group.addTask {
                    try await middleware.validBearer(
                        accountID: "acct-coalesce",
                        generation: lease,
                        refreshHandler: handler
                    )
                }
            }
            var collected: [String] = []
            for try await token in group {
                collected.append(token)
            }
            return collected
        }

        #expect(refreshCalls.withLock { $0 } == 1)
        #expect(tokens.count == 10)
        #expect(tokens.allSatisfy { $0 == "fresh-single-flight" })
    }

    @Test("401 single-retry refreshes once, succeeds on retry, and respects allowRetryOn401 false")
    func unauthorizedSingleRetry() async throws {
        let middleware = AuthMiddleware()
        let lease = UInt64(0)
        await middleware.installGrant(
            accountID: "acct-401",
            generation: lease,
            grant: AccessGrant(token: "tok-old", expiresIn: 3600)
        )

        let refreshCalls = OSAllocatedUnfairLock<Int>(initialState: 0)
        let opCalls = OSAllocatedUnfairLock<[String]>(initialState: [])

        let handler: TokenRefreshHandler = { _, _ in
            let count = refreshCalls.withLock { c -> Int in
                c += 1
                return c
            }
            return AccessGrant(token: "tok-refreshed-\(count)", expiresIn: 3600)
        }

        let result: String = try await middleware.executeAuthenticated(
            accountID: "acct-401",
            generation: lease,
            allowRetryOn401: true,
            refreshHandler: handler
        ) { bearer in
            opCalls.withLock { $0.append(bearer) }
            if bearer == "tok-old" {
                throw NetworkingError.unauthorized(message: "Expired on server")
            }
            return "ok:\(bearer)"
        }

        #expect(result == "ok:tok-refreshed-1")
        #expect(refreshCalls.withLock { $0 } == 1)
        #expect(opCalls.withLock { $0 } == ["tok-old", "tok-refreshed-1"])

        // When allowRetryOn401 is false (e.g. non-idempotent cipher create), never retries
        let noRetryCalls = OSAllocatedUnfairLock<Int>(initialState: 0)
        await #expect(throws: NetworkingError.unauthorized(message: "Rejected")) {
            _ = try await middleware.executeAuthenticated(
                accountID: "acct-401",
                generation: lease,
                allowRetryOn401: false,
                refreshHandler: handler
            ) { _ in
                noRetryCalls.withLock { $0 += 1 }
                throw NetworkingError.unauthorized(message: "Rejected")
            } as String
        }
        #expect(noRetryCalls.withLock { $0 } == 1)
        #expect(refreshCalls.withLock { $0 } == 1)

        // Persistent 401 only retries once (no infinite loop)
        let persistentCalls = OSAllocatedUnfairLock<Int>(initialState: 0)
        await #expect(throws: NetworkingError.unauthorized(message: "Always rejected")) {
            _ = try await middleware.executeAuthenticated(
                accountID: "acct-401",
                generation: lease,
                allowRetryOn401: true,
                refreshHandler: handler
            ) { _ in
                persistentCalls.withLock { $0 += 1 }
                throw NetworkingError.unauthorized(message: "Always rejected")
            } as String
        }
        #expect(persistentCalls.withLock { $0 } == 2)
        #expect(refreshCalls.withLock { $0 } == 2)
    }

    @Test("Concurrent 401 responses coalesce onto a single refresh and all succeed on retry")
    func concurrent401Coalescing() async throws {
        let middleware = AuthMiddleware()
        let lease = UInt64(0)
        await middleware.installGrant(
            accountID: "acct-c401",
            generation: lease,
            grant: AccessGrant(token: "tok-expired-on-server", expiresIn: 3600)
        )

        let refreshCalls = OSAllocatedUnfairLock<Int>(initialState: 0)
        let handler: TokenRefreshHandler = { _, _ in
            refreshCalls.withLock { $0 += 1 }
            try await Task.sleep(for: .milliseconds(40))
            return AccessGrant(token: "tok-recovered", expiresIn: 3600)
        }

        let results = try await withThrowingTaskGroup(of: String.self) { group in
            for idx in 0..<5 {
                group.addTask {
                    try await middleware.executeAuthenticated(
                        accountID: "acct-c401",
                        generation: lease,
                        allowRetryOn401: true,
                        refreshHandler: handler
                    ) { bearer in
                        if bearer == "tok-expired-on-server" {
                            throw NetworkingError.unauthorized(message: "Expired")
                        }
                        return "ok-\(idx)-\(bearer)"
                    }
                }
            }
            var collected: [String] = []
            for try await value in group {
                collected.append(value)
            }
            return collected
        }

        #expect(refreshCalls.withLock { $0 } == 1)
        #expect(results.count == 5)
        #expect(results.allSatisfy { $0.hasSuffix("-tok-recovered") })
    }

    @Test("ABA session lease rejects stale callers before and after in-flight refresh")
    func abaLeaseRejection() async throws {
        let base = ContinuousClock.now
        let middleware = AuthMiddleware(now: { base.advanced(by: .seconds(95)) })

        let leaseA = UInt64(1)
        let leaseB = UInt64(2)
        await middleware.installGrant(
            accountID: "acct-aba",
            generation: leaseA,
            grant: AccessGrant(token: "tok-a-stale", expiresIn: 100, now: base)
        )

        // 1. Pre-await lease mismatch fails immediately without calling refreshHandler
        let wrongLeaseCalls = OSAllocatedUnfairLock<Int>(initialState: 0)
        await #expect(throws: NetworkingError.accessTokenUnavailable) {
            _ = try await middleware.validBearer(
                accountID: "acct-aba",
                generation: leaseB,
                refreshHandler: { _, _ in
                    wrongLeaseCalls.withLock { $0 += 1 }
                    return AccessGrant(token: "should-not-happen", expiresIn: 300)
                }
            )
        }
        #expect(wrongLeaseCalls.withLock { $0 } == 0)

        // 2. Post-await lease rotation while refresh is in-flight prevents stale install
        let refreshStarted = AsyncStream<Void>.makeStream()
        let allowRefreshFinish = AsyncStream<Void>.makeStream()

        let staleTask = Task {
            try await middleware.validBearer(
                accountID: "acct-aba",
                generation: leaseA,
                refreshHandler: { _, _ in
                    refreshStarted.continuation.yield()
                    for await _ in allowRefreshFinish.stream {
                        break
                    }
                    return AccessGrant(token: "stale-from-lease-a", expiresIn: 600, now: base.advanced(by: .seconds(95)))
                }
            )
        }

        // Wait until leaseA's refresh is in-flight
        for await _ in refreshStarted.stream {
            break
        }

        // Rotate account to leaseB with a fresh token while leaseA's refresh is mid-flight
        await middleware.installGrant(
            accountID: "acct-aba",
            generation: leaseB,
            grant: AccessGrant(token: "fresh-lease-b", expiresIn: 600, now: base.advanced(by: .seconds(95)))
        )

        // Let leaseA's refresh complete
        allowRefreshFinish.continuation.yield()
        allowRefreshFinish.continuation.finish()

        do {
            _ = try await staleTask.value
            Issue.record("Expected stale leaseA task to fail with accessTokenUnavailable or cancelled")
        } catch let error as NetworkingError {
            #expect(error == .accessTokenUnavailable || error == .cancelled)
        }

        // Confirm leaseB's grant was NOT clobbered by leaseA's stale refresh
        #expect(await middleware.currentGeneration(accountID: "acct-aba") == leaseB)
        let activeToken = try await middleware.validBearer(
            accountID: "acct-aba",
            generation: leaseB,
            refreshHandler: { _, _ in
                Issue.record("Unexpected refresh for valid leaseB")
                return AccessGrant(token: "unexpected", expiresIn: 600)
            }
        )
        #expect(activeToken == "fresh-lease-b")

        // 3. Revoke clears account state
        await middleware.revoke(accountID: "acct-aba")
        #expect(await middleware.currentGeneration(accountID: "acct-aba") == nil)
        await #expect(throws: NetworkingError.accessTokenUnavailable) {
            _ = try await middleware.validBearer(
                accountID: "acct-aba",
                generation: leaseB,
                refreshHandler: { _, _ in AccessGrant(token: "x", expiresIn: 60) }
            )
        }
    }

    @Test("registerLease with matching lease preserves in-flight single-flight refresh")
    func registerMatchingLeasePreservesInFlightRefresh() async throws {
        let base = ContinuousClock.now
        let middleware = AuthMiddleware(now: { base })
        let lease = UInt64(1)
        await middleware.registerSession(accountID: "acct-sf", generation: lease)

        let refreshStarted = AsyncStream<Void>.makeStream()
        let allowFinish = AsyncStream<Void>.makeStream()
        let callCount = OSAllocatedUnfairLock(initialState: 0)

        let task1 = Task {
            try await middleware.validBearer(
                accountID: "acct-sf",
                generation: lease,
                refreshHandler: { _, _ in
                    callCount.withLock { $0 += 1 }
                    refreshStarted.continuation.yield()
                    for await _ in allowFinish.stream { break }
                    return AccessGrant(token: "single-flight-token", expiresIn: 300, now: base)
                }
            )
        }

        for await _ in refreshStarted.stream { break }

        // Re-registering the same lease while refresh is in flight must not orphan or duplicate it.
        await middleware.registerSession(accountID: "acct-sf", generation: lease)

        let task2 = Task {
            try await middleware.validBearer(
                accountID: "acct-sf",
                generation: lease,
                refreshHandler: { _, _ in
                    callCount.withLock { $0 += 1 }
                    return AccessGrant(token: "duplicate-should-not-run", expiresIn: 300, now: base)
                }
            )
        }

        try await Task.sleep(for: .milliseconds(25))
        allowFinish.continuation.yield()
        allowFinish.continuation.finish()

        #expect(try await task1.value == "single-flight-token")
        #expect(try await task2.value == "single-flight-token")
        #expect(callCount.withLock { $0 } == 1)
    }

    @Test("Cancelling sole refresh waiter does not cancel in-flight single-use token rotation")
    func cancellingSoleWaiterPreservesTokenRotation() async throws {
        let base = ContinuousClock.now
        let middleware = AuthMiddleware(now: { base.advanced(by: .seconds(95)) })
        let lease = UInt64(1)
        await middleware.installGrant(
            accountID: "acct-cancel",
            generation: lease,
            grant: AccessGrant(token: "tok-stale", expiresIn: 100, now: base)
        )

        let refreshStarted = AsyncStream<Void>.makeStream()
        let allowFinish = AsyncStream<Void>.makeStream()
        let refreshCompleted = OSAllocatedUnfairLock(initialState: false)
        let sawCancellation = OSAllocatedUnfairLock(initialState: false)

        let callerTask = Task {
            try await middleware.validBearer(
                accountID: "acct-cancel",
                generation: lease,
                refreshHandler: { _, _ in
                    refreshStarted.continuation.yield()
                    for await _ in allowFinish.stream { break }
                    if Task.isCancelled {
                        sawCancellation.withLock { $0 = true }
                    }
                    refreshCompleted.withLock { $0 = true }
                    return AccessGrant(token: "tok-rotated", expiresIn: 600, now: base.advanced(by: .seconds(95)))
                }
            )
        }

        for await _ in refreshStarted.stream { break }
        callerTask.cancel()

        await #expect(throws: CancellationError.self) {
            _ = try await callerTask.value
        }

        // Let the shielded in-flight refresh finish and persist the rotated grant.
        allowFinish.continuation.yield()
        allowFinish.continuation.finish()
        try await Task.sleep(for: .milliseconds(30))

        #expect(sawCancellation.withLock { $0 } == false)
        #expect(refreshCompleted.withLock { $0 } == true)

        // Subsequent request immediately reuses the persisted rotated token without another refresh.
        let reused = try await middleware.validBearer(
            accountID: "acct-cancel",
            generation: lease,
            refreshHandler: { _, _ in
                Issue.record("Should reuse rotated grant instead of refreshing again")
                return AccessGrant(token: "unexpected", expiresIn: 600)
            }
        )
        #expect(reused == "tok-rotated")
    }

    @Test("Failed token refresh propagates error and clears stale expired grant instead of returning it")
    func failedRefreshNeverReturnsExpiredGrant() async throws {
        let base = ContinuousClock.now
        let middleware = AuthMiddleware(now: { base.advanced(by: .seconds(120)) })
        let lease = UInt64(1)
        await middleware.installGrant(
            accountID: "acct-fail",
            generation: lease,
            grant: AccessGrant(token: "tok-expired", expiresIn: 60, now: base)
        )

        await #expect(throws: NetworkingError.unauthorized(message: "Refresh token revoked")) {
            _ = try await middleware.validBearer(
                accountID: "acct-fail",
                generation: lease,
                refreshHandler: { _, _ in
                    throw NetworkingError.unauthorized(message: "Refresh token revoked")
                }
            )
        }
    }
}
