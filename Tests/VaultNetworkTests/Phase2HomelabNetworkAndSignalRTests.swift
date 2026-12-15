import Foundation
import os
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("Phase 2 Track 2C: Homelab Networking & AuthMiddleware")
struct Phase2HomelabNetworkAndSignalRTests {

    // MARK: - Custom Headers & New BitwardenAPIClient Endpoints

    @Test("Custom headers are sanitized, injected onto outgoing requests, and never override Authorization or Content-Type")
    func customHeadersInjectionAndProtection() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let env = try ServerEnvironment(
            baseURL: URL(string: "https://\(host)")!,
            customHeaders: [
                "CF-Access-Client-Id": "cf-id-123",
                "X-Homelab-Proxy": "tailnet",
                "Authorization": "Bearer evil-override",
                "content-type": "text/evil",
                "   ": "blank-name",
                "Injected\r\nHeader": "bad",
                "X-Bad-Value": "ok\r\nEvil: 1",
            ]
        )

        #expect(env.customHeaders["CF-Access-Client-Id"] == "cf-id-123")
        #expect(env.customHeaders["X-Homelab-Proxy"] == "tailnet")
        #expect(env.customHeaders["Authorization"] == nil)
        #expect(env.customHeaders["content-type"] == nil)
        #expect(env.customHeaders.count == 2)

        let capturedHeaders = OSAllocatedUnfairLock<[[String: String]]>(initialState: [])
        let capturedPaths = OSAllocatedUnfairLock<[(method: String, path: String, body: String)]>(initialState: [])

        StubURLProtocol.register(host: host) { request, body in
            capturedHeaders.withLock { $0.append(request.allHTTPHeaderFields ?? [:]) }
            capturedPaths.withLock {
                $0.append((
                    method: request.httpMethod ?? "",
                    path: request.url?.path ?? "",
                    body: String(decoding: body, as: UTF8.self)
                ))
            }
            if request.url?.path == "/api/ciphers/cipher-42" {
                let json = """
                {
                    "id": "cipher-42",
                    "type": 1,
                    "name": "2.aXY=|Y3Q=|bWFj",
                    "favorite": false,
                    "reprompt": 0,
                    "revisionDate": "2026-01-01T00:00:00Z"
                }
                """
                return .response(statusCode: 200, headers: ["Content-Type": "application/json"], body: Data(json.utf8))
            }
            return .response(statusCode: 200, headers: ["Content-Type": "application/json"], body: Data("{}".utf8))
        }

        let transport = HTTPTransport(
            environment: env,
            baseConfiguration: StubURLProtocol.makeStubSessionConfiguration()
        )
        let auth = AuthMiddleware()
        let lease = AccountSessionLease(accountID: "acct-homelab", sessionID: UUID(), generation: 1)
        await auth.installGrant(
            accountID: "acct-homelab",
            lease: lease,
            grant: AccessGrant(token: "real-bearer-token", expiresIn: 3600)
        )

        let client = BitwardenAPIClient(
            environment: env,
            transport: transport,
            authMiddleware: auth
        )

        // 1. GET /api/ciphers/{id}
        let fetched = try await client.fetchCipher(id: "cipher-42", accountID: "acct-homelab", lease: lease)
        #expect(fetched.id == "cipher-42")

        // 2. PUT /api/ciphers/{id}/collections
        try await client.updateCipherCollections(
            id: "cipher-42",
            collectionIDs: ["col-a", "col-b"],
            accountID: "acct-homelab",
            lease: lease
        )

        let recordedHeaders = capturedHeaders.withLock { $0 }
        let recordedRequests = capturedPaths.withLock { $0 }
        #expect(recordedRequests.count == 2)
        #expect(recordedRequests[0].method == "GET")
        #expect(recordedRequests[0].path == "/api/ciphers/cipher-42")
        #expect(recordedRequests[1].method == "PUT")
        #expect(recordedRequests[1].path == "/api/ciphers/cipher-42/collections")
        #expect(recordedRequests[1].body.contains("col-a"))
        #expect(recordedRequests[1].body.contains("col-b"))

        for headerMap in recordedHeaders {
            let folded = Dictionary(headerMap.map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { a, _ in a })
            #expect(folded["cf-access-client-id"] == "cf-id-123")
            #expect(folded["x-homelab-proxy"] == "tailnet")
            #expect(folded["authorization"] == "Bearer real-bearer-token")
        }
        let putFolded = Dictionary(recordedHeaders[1].map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { a, _ in a })
        #expect(putFolded["content-type"] == "application/json")
    }

    // MARK: - AuthMiddleware Caller Cancellation & Latest-Grant Return

    @Test("AuthMiddleware immediately throws CancellationError for a cancelled caller while keeping shared refresh alive for other waiters")
    func authMiddlewareCallerCancellationDoesNotStallOrBreakOtherWaiters() async throws {
        let base = ContinuousClock.now
        let middleware = AuthMiddleware(now: { base.advanced(by: .seconds(95)) })
        let lease = AccountSessionLease(accountID: "acct-cancel", sessionID: UUID(), generation: 1)
        await middleware.installGrant(
            accountID: "acct-cancel",
            lease: lease,
            grant: AccessGrant(token: "stale-tok", expiresIn: 100, now: base)
        )

        let refreshStarted = AsyncStream<Void>.makeStream()
        let allowFinish = AsyncStream<Void>.makeStream()
        let refreshCalls = OSAllocatedUnfairLock<Int>(initialState: 0)

        let handler: TokenRefreshHandler = { _, _ in
            refreshCalls.withLock { $0 += 1 }
            refreshStarted.continuation.yield()
            for await _ in allowFinish.stream { break }
            return AccessGrant(token: "fresh-shared-tok", expiresIn: 600, now: base.advanced(by: .seconds(95)))
        }

        let caller1 = Task {
            try await middleware.validBearer(
                accountID: "acct-cancel",
                expectedLease: lease,
                refreshHandler: handler
            )
        }
        for await _ in refreshStarted.stream { break }

        let caller2 = Task {
            try await middleware.validBearer(
                accountID: "acct-cancel",
                expectedLease: lease,
                refreshHandler: handler
            )
        }
        try await Task.sleep(for: .milliseconds(25))

        // Cancel caller1 while the shared refresh is still suspended.
        let cancelStart = ContinuousClock.now
        caller1.cancel()

        do {
            _ = try await caller1.value
            Issue.record("Expected caller1 to throw CancellationError")
        } catch is CancellationError {
            // Expected immediate cancellation propagation.
        }
        let elapsed = ContinuousClock.now - cancelStart
        #expect(elapsed < .milliseconds(150))

        // Shared refresh remains alive for caller2.
        allowFinish.continuation.yield()
        allowFinish.continuation.finish()

        #expect(try await caller2.value == "fresh-shared-tok")
        #expect(refreshCalls.withLock { $0 } == 1)
    }

    @Test("AuthMiddleware returns newer token installed concurrently via installGrant for the same lease")
    func authMiddlewareReturnsLatestInstalledGrantOnSameLease() async throws {
        let base = ContinuousClock.now
        let middleware = AuthMiddleware(now: { base.advanced(by: .seconds(95)) })
        let lease = AccountSessionLease(accountID: "acct-latest", sessionID: UUID(), generation: 1)
        await middleware.installGrant(
            accountID: "acct-latest",
            lease: lease,
            grant: AccessGrant(token: "stale-tok", expiresIn: 100, now: base)
        )

        let refreshStarted = AsyncStream<Void>.makeStream()
        let allowFinish = AsyncStream<Void>.makeStream()

        let waitingCaller = Task {
            try await middleware.validBearer(
                accountID: "acct-latest",
                expectedLease: lease,
                refreshHandler: { _, _ in
                    refreshStarted.continuation.yield()
                    for await _ in allowFinish.stream { break }
                    return AccessGrant(token: "older-refreshed-tok", expiresIn: 600, now: base.advanced(by: .seconds(95)))
                }
            )
        }

        for await _ in refreshStarted.stream { break }

        // Concurrently install a newer token for the SAME lease while refresh is in flight.
        await middleware.installGrant(
            accountID: "acct-latest",
            lease: lease,
            grant: AccessGrant(token: "newer-installed-tok", expiresIn: 600, now: base.advanced(by: .seconds(95)))
        )

        allowFinish.continuation.yield()
        allowFinish.continuation.finish()

        let returned = try await waitingCaller.value
        #expect(returned == "newer-installed-tok")
    }

    @Test("ServerEnvironment strips Host, Content-Length, Transfer-Encoding, Cookie, Authorization, and Content-Type custom headers")
    func forbiddenCustomHeadersStripped() throws {
        let sanitized = ServerEnvironment.sanitizeCustomHeaders([
            "Host": "evil.example.com",
            "content-length": "9999",
            "Transfer-Encoding": "chunked",
            "Cookie": "session=hijack",
            "Authorization": "Bearer evil",
            "Content-Type": "text/plain",
            "X-Allowed-Proxy": "tailnet-ok",
        ])
        #expect(sanitized == ["X-Allowed-Proxy": "tailnet-ok"])
    }
}
