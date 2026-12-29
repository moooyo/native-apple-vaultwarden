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
        let bareHost = try #require(ServerEnvironment.parseServerURL("password.zshrc.dev"))
        #expect(try ServerEnvironment(baseURL: bareHost).baseURL.absoluteString == "https://password.zshrc.dev")

        let bareHostPortPath = try #require(ServerEnvironment.parseServerURL("  password.zshrc.dev:8443/vault/  "))
        #expect(try ServerEnvironment(baseURL: bareHostPortPath).baseURL.absoluteString == "https://password.zshrc.dev:8443/vault")

        let explicitHTTP = try #require(ServerEnvironment.parseServerURL("http://password.zshrc.dev"))
        #expect(throws: NetworkingError.insecureScheme) {
            _ = try ServerEnvironment(baseURL: explicitHTTP)
        }
        #expect(ServerEnvironment.parseServerURL("   ") == nil)
        #expect(ServerEnvironment.parseServerURL("password.zshrc.dev invalid") == nil)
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

        await #expect(throws: NetworkingError.responseTooLarge(maximumBytes: 512)) {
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

    @Test("HTTPTransport incrementally aborts oversized streams before buffering unbounded chunks and scopes custom headers by origin")
    func httpTransportIncrementalStreamCancellationAndOriginScoping() async throws {
        let hostA = TestFixtures.uniqueHost()
        let hostB = TestFixtures.uniqueHost()
        defer {
            StubURLProtocol.unregister(host: hostA)
            StubURLProtocol.unregister(host: hostB)
        }

        let stateLock = NSLock()
        nonisolated(unsafe) var chunksDelivered = 0
        nonisolated(unsafe) var didStopEarly = false
        nonisolated(unsafe) var hostASawHeader = false
        nonisolated(unsafe) var hostBSawHeader = false

        StubURLProtocol.register(host: hostA) { req, _ in
            if req.value(forHTTPHeaderField: "X-Homelab-Secret") == "top-secret" {
                stateLock.withLock { hostASawHeader = true }
            }
            if req.url?.path == "/stream-huge" {
                return .streamingChunks(
                    statusCode: 200,
                    chunkSize: 512,
                    totalChunks: 200,
                    onChunkSent: { count in
                        stateLock.withLock { chunksDelivered = max(chunksDelivered, count) }
                    },
                    onStop: {
                        stateLock.withLock { didStopEarly = true }
                    }
                )
            }
            if req.url?.path == "/error-download" {
                return .response(statusCode: 404, body: Data(#"{"message":"Attachment gone"}"#.utf8))
            }
            return .response(statusCode: 200, body: Data("ok".utf8))
        }

        StubURLProtocol.register(host: hostB) { req, _ in
            if req.value(forHTTPHeaderField: "X-Homelab-Secret") != nil {
                stateLock.withLock { hostBSawHeader = true }
            }
            return .response(statusCode: 200, body: Data("cross-origin".utf8))
        }

        let env = try ServerEnvironment(
            baseURL: URL(string: "https://\(hostA)")!,
            customHeaders: ["X-Homelab-Secret": "top-secret"]
        )
        let transport = HTTPTransport(
            environment: env,
            baseConfiguration: StubURLProtocol.makeStubSessionConfiguration()
        )

        // 1. Incremental size cap aborts mid-stream well before all 200 chunks are sent.
        await #expect(throws: NetworkingError.responseTooLarge(maximumBytes: 1024)) {
            _ = try await transport.perform(
                URLRequest(url: URL(string: "https://\(hostA)/stream-huge")!),
                maximumResponseBytes: 1024
            )
        }
        #expect(stateLock.withLock { chunksDelivered } < 50)
        #expect(stateLock.withLock { didStopEarly } == true)

        // 2. Origin-scoped custom headers attach to hostA but NEVER leak to cross-origin hostB.
        _ = try await transport.perform(URLRequest(url: URL(string: "https://\(hostA)/ok")!))
        _ = try await transport.perform(URLRequest(url: URL(string: "https://\(hostB)/other")!))
        #expect(stateLock.withLock { hostASawHeader } == true)
        #expect(stateLock.withLock { hostBSawHeader } == false)

        // 3. downloadAttachment preserves pre-existing destination on 4xx and surfaces server error message.
        let dir = try TempTestDirectory.make(prefix: "ov-net-dl")
        defer { TempTestDirectory.remove(dir) }
        let dest = dir.appendingPathComponent("keep-me.bin")
        try Data("EXISTING".utf8).write(to: dest)

        let client = BitwardenAPIClient(environment: env, transport: transport)
        do {
            try await client.downloadAttachment(
                from: URL(string: "https://\(hostA)/error-download")!,
                to: dest,
                maximumBytes: 1024 * 1024
            )
            Issue.record("Expected HTTP 404 error from downloadAttachment.")
        } catch NetworkingError.httpStatus(404, let message) {
            #expect(message == "Attachment gone")
        }
        #expect(try String(contentsOf: dest, encoding: .utf8) == "EXISTING")
    }

    @Test("ServerEnvironment normalizes host casing, trailing dot, default ports, subpath downloads, and RFC 9110 headers")
    func serverEnvironmentNormalizationAndHeaderHardening() throws {
        let env1 = try ServerEnvironment(baseURL: URL(string: "https://Vault.Example.COM.:443/vault/")!)
        let env2 = try ServerEnvironment(baseURL: URL(string: "https://vault.example.com/vault")!)
        #expect(env1.baseURL == env2.baseURL)
        #expect(env1.baseURL.absoluteString == "https://vault.example.com/vault")

        let httpEnv = try ServerEnvironment(
            baseURL: URL(string: "http://LOCALHOST.:80/sub/")!,
            allowLoopbackHTTPPort: 80
        )
        #expect(httpEnv.baseURL.absoluteString == "http://localhost/sub")

        // Relative attachment URL under subpath deployment preserves `/vault/`.
        let (resolved, isSameOrigin) = try env1.validateDownloadURL(URL(string: "attachments/c1/a1")!)
        #expect(resolved.absoluteString == "https://vault.example.com/vault/attachments/c1/a1")
        #expect(isSameOrigin == true)

        // Forbidden hop-by-hop headers, control chars, and leading/trailing whitespace values are stripped;
        // duplicate case variants deduplicate deterministically.
        let sanitized = ServerEnvironment.sanitizeCustomHeaders([
            "Proxy-Authorization": "Basic abc",
            "Connection": "keep-alive",
            "Upgrade": "h2c",
            "TE": "trailers",
            "Trailer": "Expires",
            "Keep-Alive": "timeout=5",
            "Proxy-Connection": "keep-alive",
            "Expect": "100-continue",
            "X-Bad-Leading": " value",
            "X-Bad-Trailing": "value ",
            "X-Bad-Control": "val\u{0007}ue",
            "x-dup": "lower",
            "X-Dup": "upper",
            "X-Valid": "ok-123",
        ])
        #expect(sanitized.count == 2)
        #expect(sanitized["X-Valid"] == "ok-123")
        // Sorted lexicographically: "X-Dup" < "x-dup" in ASCII, so "X-Dup" always wins deterministically.
        #expect(sanitized["X-Dup"] == "upper")
    }

    @Test("HTTPTransport.invalidateAndCancel resumes in-flight continuations and download cancellation cleans up staging temp files")
    func httpTransportInvalidateAndCancelAndStagingCleanup() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let tempDir = FileManager.default.temporaryDirectory
        func existingStagingFiles() -> Set<String> {
            let names = (try? FileManager.default.contentsOfDirectory(atPath: tempDir.path)) ?? []
            return Set(names.filter { $0.hasPrefix("openvault-dl-") && $0.hasSuffix(".tmp") })
        }

        // 1. In-flight perform() resumes promptly with NetworkingError.cancelled when invalidateAndCancel() fires.
        let (startedPerformStream, startedPerformCont) = AsyncStream.makeStream(of: Void.self)
        StubURLProtocol.register(host: host) { _, _ in
            .suspendUntilCancelled(onStart: { startedPerformCont.yield(); startedPerformCont.finish() }, onStop: {})
        }
        let cfg = StubURLProtocol.makeStubSessionConfiguration()
        let transport = HTTPTransport(baseConfiguration: cfg)
        let req = URLRequest(url: URL(string: "https://\(host)/slow")!)
        let performTask = Task {
            try await transport.perform(req, maximumResponseBytes: 1024)
        }
        var performIter = startedPerformStream.makeAsyncIterator()
        _ = await performIter.next()
        transport.invalidateAndCancel()
        await #expect(throws: NetworkingError.cancelled) {
            _ = try await performTask.value
        }

        // 2. Cancelling downloadToFile mid-stream cleans up any `openvault-dl-*.tmp` staging file.
        let beforeFiles = existingStagingFiles()
        let destDir = try TempTestDirectory.make(prefix: "ov-dl-cancel")
        defer { TempTestDirectory.remove(destDir) }
        let destURL = destDir.appendingPathComponent("file.bin")

        let (startedDownloadStream, startedDownloadCont) = AsyncStream.makeStream(of: Void.self)
        StubURLProtocol.register(host: host) { _, _ in
            .suspendUntilCancelled(onStart: { startedDownloadCont.yield(); startedDownloadCont.finish() }, onStop: {})
        }
        let transport2 = HTTPTransport(baseConfiguration: cfg)
        defer { transport2.invalidateAndCancel() }
        let downloadTask = Task {
            try await transport2.downloadToFile(req, destinationURL: destURL, maximumResponseBytes: 1024)
        }
        var downloadIter = startedDownloadStream.makeAsyncIterator()
        _ = await downloadIter.next()
        downloadTask.cancel()
        await #expect(throws: NetworkingError.cancelled) {
            _ = try await downloadTask.value
        }
        let leakedAfterCancel = existingStagingFiles().subtracting(beforeFiles)
        #expect(leakedAfterCancel.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: destURL.path))
    }
}
