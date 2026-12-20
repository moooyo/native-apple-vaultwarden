import Foundation
import Testing
import VaultBase
@testable import VaultCore

@Suite("VaultNetwork (ServerEnvironment, Streaming HTTPTransport, BitwardenAPIClient)")
struct VaultNetworkTests {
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

        // Bare hostnames (with optional port/path) default to https:// while explicit http:// stays rejected.
        let bareHost = try #require(ServerEnvironment.parseServerURL("password.bf16.dev"))
        #expect(try ServerEnvironment(baseURL: bareHost).baseURL.absoluteString == "https://password.bf16.dev")

        let bareHostPortPath = try #require(ServerEnvironment.parseServerURL("  password.bf16.dev:8443/vault/  "))
        #expect(try ServerEnvironment(baseURL: bareHostPortPath).baseURL.absoluteString == "https://password.bf16.dev:8443/vault")

        let explicitHTTP = try #require(ServerEnvironment.parseServerURL("http://password.bf16.dev"))
        #expect(throws: NetworkingError.insecureScheme) {
            _ = try ServerEnvironment(baseURL: explicitHTTP)
        }
        #expect(ServerEnvironment.parseServerURL("   ") == nil)
        #expect(ServerEnvironment.parseServerURL("password.bf16.dev invalid") == nil)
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

    @Test("BitwardenAPIClient coalesces concurrent token refreshes via single-flight TokenCache")
    func apiClientSingleFlightTokenRefresh() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let lock = NSLock()
        nonisolated(unsafe) var tokenHits = 0

        StubURLProtocol.register(host: host) { req, _ in
            if req.url?.path.contains("/identity/connect/token") == true {
                lock.withLock { tokenHits += 1 }
                return .response(
                    statusCode: 200,
                    body: Data(#"{"access_token":"tok-1","expires_in":3600,"token_type":"Bearer"}"#.utf8)
                )
            }
            if req.url?.path.contains("/api/accounts/revision-date") == true {
                #expect(req.value(forHTTPHeaderField: "Authorization") == "Bearer tok-1")
                return .response(statusCode: 200, body: Data("1715509230123".utf8))
            }
            return .response(statusCode: 404, body: Data("{}".utf8))
        }

        let env = try ServerEnvironment(baseURL: URL(string: "https://\(host)")!)
        let transport = HTTPTransport(baseConfiguration: StubURLProtocol.makeStubSessionConfiguration())
        let unauth = BitwardenAPIClient(environment: env, transport: transport)
        let client = BitwardenAPIClient(
            environment: env,
            transport: transport,
            refreshHandler: {
                let token = try await unauth.refreshToken("ref-1", device: VaultEngine.Configuration().device)
                return AccessGrant(token: token.accessToken, expiresIn: TimeInterval(token.expiresIn))
            }
        )

        let revisions = try await withThrowingTaskGroup(of: Int64?.self) { group in
            for _ in 0..<8 {
                group.addTask { try await client.revisionDate().rawMilliseconds }
            }
            var out: [Int64?] = []
            for try await v in group { out.append(v) }
            return out
        }

        #expect(lock.withLock { tokenHits } == 1)
        #expect(revisions.allSatisfy { $0 == 1_715_509_230_123 })
    }
}
