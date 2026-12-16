import Foundation
import Testing
import VaultBase
@testable import VaultCore

@Suite("VaultNetwork V9 (ServerEnvironment, Streaming HTTPTransport, AuthMiddleware, APIClient)")
struct VaultNetworkV9Tests {
    @Test("ServerEnvironment validates RFC 7230 header names and blocks non-HTTPS / traversal")
    func serverEnvironmentValidation() throws {
        #expect(throws: NetworkingError.insecureScheme) {
            _ = try ServerEnvironment(baseURL: URL(string: "http://vault.example.com")!)
        }
        let env = try ServerEnvironment(
            baseURL: URL(string: "https://vault.example.com")!,
            customHeaders: [
                "CF-Access-Client-Id": "id-123",
                "Bad(Header)": "nope",
                "Authorization": "should-be-dropped",
            ]
        )
        #expect(env.customHeaders == ["CF-Access-Client-Id": "id-123"])
        #expect(throws: NetworkingError.invalidPathComponent("..")) {
            _ = try env.apiURL(pathComponents: ["ciphers", "..", "admin"])
        }
    }

    @Test("HTTPTransport cancels oversized chunked responses mid-stream and blocks redirects")
    func httpTransportMidStreamCapAndRedirectBlock() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        StubURLProtocol.register(host: host) { req, _ in
            if req.url?.path == "/redirect" {
                return .redirect(location: URL(string: "https://evil.example.com/steal")!)
            }
            return .chunked(
                statusCode: 200,
                chunks: [Data(repeating: 0x41, count: 600), Data(repeating: 0x42, count: 600)]
            )
        }

        let transport = HTTPTransport(baseConfiguration: StubURLProtocol.makeStubSessionConfiguration())

        await #expect(throws: NetworkingError.redirectBlocked) {
            _ = try await transport.perform(URLRequest(url: URL(string: "https://\(host)/redirect")!))
        }

        await #expect(throws: HTTPTransport.responseTooLargeError) {
            _ = try await transport.perform(
                URLRequest(url: URL(string: "https://\(host)/big")!),
                maximumResponseBytes: 512
            )
        }
    }

    @Test("AuthMiddleware coalesces concurrent refreshes and fences stale epochs")
    func authMiddlewareSingleFlightAndEpochFencing() async throws {
        let middleware = AuthMiddleware()
        await middleware.registerSession(epoch: 1)

        actor Counter {
            var count = 0
            func inc() -> Int { count += 1; return count }
        }
        let counter = Counter()

        let results = try await withThrowingTaskGroup(of: String.self) { group in
            for _ in 0..<8 {
                group.addTask {
                    try await middleware.executeAuthenticated(
                        epoch: 1,
                        refreshHandler: { _ in
                            try await Task.sleep(for: .milliseconds(25))
                            let n = await counter.inc()
                            return AccessGrant(token: "tok-\(n)", expiresIn: 300)
                        }
                    ) { bearer in
                        bearer
                    }
                }
            }
            var tokens: [String] = []
            for try await t in group { tokens.append(t) }
            return tokens
        }

        #expect(await counter.count == 1)
        #expect(results.allSatisfy { $0 == "tok-1" })

        // Stale epoch must be rejected immediately.
        await middleware.registerSession(epoch: 2)
        await #expect(throws: NetworkingError.accessTokenUnavailable) {
            _ = try await middleware.executeAuthenticated(epoch: 1, refreshHandler: nil) { $0 }
        }
    }
}
