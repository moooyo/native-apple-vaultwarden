import CryptoKit
import Foundation
import os
import Testing
@testable import VaultCore

@Suite("ServerEnvironment and HTTPTransport")
struct ServerEnvironmentAndTransportTests {

    // MARK: - ServerEnvironment Tests

    @Test("Single-origin Vaultwarden routing")
    func singleOriginRouting() throws {
        let env = try ServerEnvironment(baseURL: URL(string: "https://vault.example.com/")!)
        #expect(env.baseURL.absoluteString == "https://vault.example.com")
        #expect(try env.apiURL(pathComponents: ["sync"]).absoluteString == "https://vault.example.com/api/sync")
        #expect(
            try env.apiURL(
                pathComponents: ["sync"],
                queryItems: [URLQueryItem(name: "excludeDomains", value: "true")]
            ).absoluteString == "https://vault.example.com/api/sync?excludeDomains=true"
        )
        #expect(
            try env.identityURL(pathComponents: ["connect", "token"]).absoluteString
                == "https://vault.example.com/identity/connect/token"
        )
    }

    @Test("Split-origin Bitwarden routing")
    func splitOriginRouting() throws {
        let env = try ServerEnvironment(
            baseURL: URL(string: "https://vault.bitwarden.com")!,
            identityURL: URL(string: "https://identity.bitwarden.com")!,
            apiURL: URL(string: "https://api.bitwarden.com")!
        )

        #expect(try env.apiURL(pathComponents: ["sync"]).absoluteString == "https://api.bitwarden.com/sync")
        #expect(
            try env.identityURL(pathComponents: ["connect", "token"]).absoluteString
                == "https://identity.bitwarden.com/connect/token"
        )
    }

    @Test("HTTPS enforcement and explicit loopback HTTP override")
    func schemeEnforcement() throws {
        #expect(throws: NetworkingError.insecureScheme) {
            _ = try ServerEnvironment(baseURL: URL(string: "http://vault.example.com")!)
        }
        #expect(throws: NetworkingError.insecureScheme) {
            _ = try ServerEnvironment(baseURL: URL(string: "http://127.0.0.1:8080")!)
        }
        #expect(throws: NetworkingError.insecureScheme) {
            _ = try ServerEnvironment(
                baseURL: URL(string: "http://vault.example.com:8080")!,
                allowLoopbackHTTPPort: 8080
            )
        }
        #expect(throws: NetworkingError.insecureScheme) {
            _ = try ServerEnvironment(
                baseURL: URL(string: "http://127.0.0.1:9090")!,
                allowLoopbackHTTPPort: 8080
            )
        }

        let loopbackEnv = try ServerEnvironment(
            baseURL: URL(string: "http://127.0.0.1:8080")!,
            allowLoopbackHTTPPort: 8080
        )
        #expect(try loopbackEnv.apiURL(pathComponents: ["sync"]).absoluteString == "http://127.0.0.1:8080/api/sync")
    }

    @Test("Rejects userinfo, query, and fragment on base URLs")
    func rejectsDisallowedBaseURLComponents() {
        #expect(throws: NetworkingError.invalidServerURL) {
            _ = try ServerEnvironment(baseURL: URL(string: "https://user:pass@vault.example.com")!)
        }
        #expect(throws: NetworkingError.invalidServerURL) {
            _ = try ServerEnvironment(baseURL: URL(string: "https://vault.example.com?foo=bar")!)
        }
        #expect(throws: NetworkingError.invalidServerURL) {
            _ = try ServerEnvironment(baseURL: URL(string: "https://vault.example.com#section")!)
        }
    }

    @Test("Path traversal and illegal character rejection on dynamic path components")
    func pathTraversalRejection() throws {
        let env = try ServerEnvironment(baseURL: URL(string: "https://vault.example.com")!)
        let maliciousIDs = [
            "",
            ".",
            "..",
            "../admin",
            "a/b",
            "a\\b",
            "id%2f..%2fadmin",
            "id with space",
            "id\nheader",
            "id\r\n",
            "id\u{00}null",
            "id?extra=1",
            "id#frag",
            "foo..bar",
        ]

        for badID in maliciousIDs {
            #expect(throws: NetworkingError.invalidPathComponent(badID)) {
                _ = try env.apiURL(pathComponents: ["ciphers", badID])
            }
        }
    }

    // MARK: - HTTPTransport Tests

    @Test("Ephemeral URLSession configuration and zero-cookie enforcement")
    func ephemeralConfigAndZeroCookies() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let receivedCookieHeaders = OSAllocatedUnfairLock<[String?]>(initialState: [])
        StubURLProtocol.register(host: host) { request, _ in
            receivedCookieHeaders.withLock { $0.append(request.value(forHTTPHeaderField: "Cookie")) }
            return .response(
                statusCode: 200,
                headers: ["Set-Cookie": "session=secret-cookie; Path=/; HttpOnly; Secure"],
                body: Data("ok".utf8)
            )
        }

        // Deliberately pass a .default configuration to confirm HTTPTransport still enforces ephemeral invariants.
        let baseConfig = URLSessionConfiguration.default
        baseConfig.protocolClasses = [StubURLProtocol.self]
        baseConfig.httpShouldSetCookies = true
        baseConfig.httpCookieAcceptPolicy = .always

        let transport = HTTPTransport(baseConfiguration: baseConfig)
        let activeConfig = transport.sessionConfiguration
        #expect(activeConfig.httpShouldSetCookies == false)
        #expect(activeConfig.httpCookieAcceptPolicy == .never)
        #expect(activeConfig.urlCache == nil)
        #expect(activeConfig.urlCredentialStorage == nil)

        let url = URL(string: "https://\(host)/api/alive")!
        let _ = try await transport.perform(URLRequest(url: url))
        let _ = try await transport.perform(URLRequest(url: url))

        let cookies = receivedCookieHeaders.withLock { $0 }
        #expect(cookies.count == 2)
        #expect(cookies.allSatisfy { $0 == nil })
    }

    @Test("Blocks HTTP redirects and mismatched response URLs")
    func blocksRedirectsAndURLMismatch() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let transport = HTTPTransport(baseConfiguration: StubURLProtocol.makeStubSessionConfiguration())
        let requestURL = URL(string: "https://\(host)/api/sync")!

        // 1. Live HTTP 302 redirect callback
        StubURLProtocol.register(host: host) { _, _ in
            .redirect(statusCode: 302, location: URL(string: "https://evil.example.com/steal")!)
        }
        await #expect(throws: NetworkingError.redirectBlocked) {
            _ = try await transport.perform(URLRequest(url: requestURL))
        }

        // 2. Bare 307 response without redirect callback
        StubURLProtocol.register(host: host) { _, _ in
            .response(statusCode: 307, headers: ["Location": "https://evil.example.com/steal"])
        }
        await #expect(throws: NetworkingError.redirectBlocked) {
            _ = try await transport.perform(URLRequest(url: requestURL))
        }

        // 3. Unexpected response URL mismatch
        StubURLProtocol.register(host: host) { _, _ in
            .mismatchedURL(statusCode: 200, responseURL: URL(string: "https://other.example.com/api/sync")!)
        }
        await #expect(throws: NetworkingError.redirectBlocked) {
            _ = try await transport.perform(URLRequest(url: requestURL))
        }
    }

    @Test("isCipherCreate strictly separates pre-connect errors from cipherCreateUnconfirmed")
    func cipherCreateErrorClassification() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let transport = HTTPTransport(baseConfiguration: StubURLProtocol.makeStubSessionConfiguration())
        let url = URL(string: "https://\(host)/api/ciphers")!

        // Pre-connect offline -> .offline (safe to retry)
        for offlineCode in [URLError.Code.notConnectedToInternet, .dataNotAllowed] {
            StubURLProtocol.register(host: host) { _, _ in
                .error(URLError(offlineCode))
            }
            await #expect(throws: NetworkingError.offline) {
                _ = try await transport.perform(URLRequest(url: url), isCipherCreate: true)
            }
        }

        // Pre-connect DNS / TCP / TLS -> .transport (NOT .cipherCreateUnconfirmed)
        for preConnectCode in [
            URLError.Code.cannotFindHost,
            .dnsLookupFailed,
            .cannotConnectToHost,
            .secureConnectionFailed,
            .serverCertificateUntrusted,
        ] {
            StubURLProtocol.register(host: host) { _, _ in
                .error(URLError(preConnectCode))
            }
            do {
                _ = try await transport.perform(URLRequest(url: url), isCipherCreate: true)
                Issue.record("Expected error for \(preConnectCode)")
            } catch let error as NetworkingError {
                guard case .transport(let code, _) = error else {
                    Issue.record("Expected .transport for \(preConnectCode), got \(error)")
                    continue
                }
                #expect(code == preConnectCode.rawValue)
            }
        }

        // Post-connect / ambiguous errors -> .cipherCreateUnconfirmed when isCipherCreate == true
        for ambiguousCode in [
            URLError.Code.timedOut,
            .networkConnectionLost,
            .badServerResponse,
            .cannotParseResponse,
            .zeroByteResource,
        ] {
            StubURLProtocol.register(host: host) { _, _ in
                .error(URLError(ambiguousCode))
            }
            await #expect(throws: NetworkingError.cipherCreateUnconfirmed) {
                _ = try await transport.perform(URLRequest(url: url), isCipherCreate: true)
            }

            // Same errors when isCipherCreate == false -> standard .transport
            do {
                _ = try await transport.perform(URLRequest(url: url), isCipherCreate: false)
                Issue.record("Expected transport error for \(ambiguousCode)")
            } catch let error as NetworkingError {
                guard case .transport(let code, _) = error else {
                    Issue.record("Expected .transport when isCipherCreate is false, got \(error)")
                    continue
                }
                #expect(code == ambiguousCode.rawValue)
            }
        }
    }

    @Test("DirectHTTPDelegate cancels non-server-trust challenges and blocks response caching")
    func directDelegateCancelsNonServerTrustAndCaching() async {
        let delegate = DirectHTTPDelegate()
        let session = URLSession(configuration: .ephemeral)
        defer { session.invalidateAndCancel() }
        let dummyTask = session.dataTask(with: URL(string: "https://vault.example.com/api/alive")!)

        // Non-server-trust auth challenge -> must cancel
        let protectionSpace = URLProtectionSpace(
            host: "vault.example.com",
            port: 443,
            protocol: "https",
            realm: "Restricted",
            authenticationMethod: NSURLAuthenticationMethodHTTPBasic
        )
        let challenge = URLAuthenticationChallenge(
            protectionSpace: protectionSpace,
            proposedCredential: nil,
            previousFailureCount: 0,
            failureResponse: nil,
            error: nil,
            sender: DummyAuthChallengeSender()
        )
        let disposition = await withCheckedContinuation { continuation in
            delegate.urlSession(session, task: dummyTask, didReceive: challenge) { disposition, _ in
                continuation.resume(returning: disposition)
            }
        }
        #expect(disposition == .cancelAuthenticationChallenge)

        // Response caching -> must return nil
        let response = HTTPURLResponse(
            url: URL(string: "https://vault.example.com/api/alive")!,
            statusCode: 200,
            httpVersion: "HTTP/1.1",
            headerFields: nil
        )!
        let proposed = CachedURLResponse(response: response, data: Data("ok".utf8))
        let cached = await withCheckedContinuation { continuation in
            delegate.urlSession(session, dataTask: dummyTask, willCacheResponse: proposed) { result in
                continuation.resume(returning: result)
            }
        }
        #expect(cached == nil)
    }

    @Test("ServerEnvironment rejects percent-encoded dot-dot traversal and encodes non-ASCII path segments")
    func serverEnvironmentRejectsEncodedDotDotAndEncodesUnicode() throws {
        #expect(throws: NetworkingError.invalidServerURL) {
            _ = try ServerEnvironment(baseURL: URL(string: "https://vault.example.com/%2e%2e/admin")!)
        }
        #expect(throws: NetworkingError.invalidServerURL) {
            _ = try ServerEnvironment(baseURL: URL(string: "https://vault.example.com/%2E%2E/admin")!)
        }

        let env = try ServerEnvironment(baseURL: URL(string: "https://vault.example.com/caf%C3%A9")!)
        let url = try env.apiURL(pathComponents: ["alive"])
        #expect(url.absoluteString == "https://vault.example.com/caf%C3%A9/api/alive")
    }

    @Test("validateExternalURL rejects IP literals and local/private/internal hosts while allowing public storage URLs")
    func validateExternalURLSSRFHardening() throws {
        let env = try ServerEnvironment(baseURL: URL(string: "https://vault.example.com")!)

        let rejectedURLs = [
            "https://127.0.0.1/x",
            "https://169.254.169.254/latest",
            "https://0177.0.0.1/x",
            "https://0x7f000001/x",
            "https://2130706433/x",
            "https://[::1]/x",
            "https://[fe80::1]/x",
            "https://localhost/x",
            "https://sub.localhost/x",
            "https://printer.local/x",
            "https://service.internal/x",
            "https://router.lan/x",
            "https://nas.home/x",
            "https://box.home.arpa/x",
            "https://1.0.0.127.in-addr.arpa/x",
            "https://internal/x",
        ]

        for raw in rejectedURLs {
            let candidate = try #require(URL(string: raw))
            #expect(throws: NetworkingError.invalidServerURL, "Expected rejected: \(raw)") {
                _ = try env.validateExternalURL(candidate)
            }
        }

        let insecureExternal = URL(string: "http://account.blob.core.windows.net/container/blob")!
        #expect(throws: NetworkingError.insecureScheme) {
            _ = try env.validateExternalURL(insecureExternal)
        }

        let validAzure = URL(string: "https://account.blob.core.windows.net/container/blob")!
        #expect(try env.validateExternalURL(validAzure) == validAzure)
    }

    @Test("HTTPTransport enforces maximumResponseBytes across Content-Length, chunked streaming, and uploadFile")
    func transportEnforcesMaximumResponseBytes() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let transport = HTTPTransport(baseConfiguration: StubURLProtocol.makeStubSessionConfiguration())
        let expectedTooLarge = NetworkingError.transport(
            code: -1,
            description: "Response exceeded maximum allowed size."
        )

        // 1. Exact boundary succeeds
        let exactURL = URL(string: "https://\(host)/api/exact")!
        StubURLProtocol.register(host: host) { request, _ in
            switch request.url?.path {
            case "/api/exact":
                return .response(statusCode: 200, body: Data(repeating: 0x41, count: 128))
            case "/api/content-length-overflow":
                return .response(
                    statusCode: 200,
                    headers: ["Content-Length": "256"],
                    body: Data(repeating: 0x42, count: 256)
                )
            case "/api/chunked-overflow":
                let chunk = Data(repeating: 0x43, count: 64)
                return .chunked(statusCode: 200, chunks: [chunk, chunk, chunk])
            case "/api/upload-overflow":
                return .chunked(statusCode: 200, chunks: [Data(repeating: 0x44, count: 200)])
            default:
                return .response(statusCode: 404)
            }
        }

        let (exactData, exactResponse) = try await transport.perform(
            URLRequest(url: exactURL),
            maximumResponseBytes: 128
        )
        #expect(exactResponse.statusCode == 200)
        #expect(exactData.count == 128)

        // 2. Content-Length exceeding cap is rejected
        let clURL = URL(string: "https://\(host)/api/content-length-overflow")!
        await #expect(throws: expectedTooLarge) {
            _ = try await transport.perform(URLRequest(url: clURL), maximumResponseBytes: 128)
        }

        // 3. Chunked response without Content-Length exceeding cap is rejected mid-stream
        let chunkedURL = URL(string: "https://\(host)/api/chunked-overflow")!
        await #expect(throws: expectedTooLarge) {
            _ = try await transport.perform(URLRequest(url: chunkedURL), maximumResponseBytes: 128)
        }

        // 4. uploadFile response exceeding cap is also rejected
        let tempFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("http-transport-cap-\(UUID().uuidString).bin")
        try Data("upload-body".utf8).write(to: tempFile)
        defer { try? FileManager.default.removeItem(at: tempFile) }

        var uploadRequest = URLRequest(url: URL(string: "https://\(host)/api/upload-overflow")!)
        uploadRequest.httpMethod = "PUT"
        await #expect(throws: expectedTooLarge) {
            _ = try await transport.uploadFile(
                uploadRequest,
                fileURL: tempFile,
                maximumResponseBytes: 128
            )
        }
    }

    @Test("HTTPTransport.invalidateAndCancel() concurrent with perform/downloadToFile throws NetworkingError.cancelled without ObjC crash")
    func invalidateAndCancelConcurrentWithPerformAndDownload() async throws {
        let host = TestFixtures.uniqueHost()
        StubURLProtocol.register(host: host) { _, _ in
            .response(statusCode: 200, body: Data(repeating: 0x41, count: 64))
        }
        defer { StubURLProtocol.unregister(host: host) }

        let transport = HTTPTransport(baseConfiguration: StubURLProtocol.makeStubSessionConfiguration())

        let url = URL(string: "https://\(host)/api/ping")!
        let destURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("http-invalidate-\(UUID().uuidString).bin")
        FileManager.default.createFile(atPath: destURL.path, contents: nil)
        defer { try? FileManager.default.removeItem(at: destURL) }

        // Race invalidateAndCancel() against concurrent perform() and downloadToFile() calls.
        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                transport.invalidateAndCancel()
            }
            for idx in 0..<16 {
                group.addTask {
                    if idx.isMultiple(of: 2) {
                        _ = try? await transport.perform(URLRequest(url: url))
                    } else {
                        let tmp = FileManager.default.temporaryDirectory
                            .appendingPathComponent("http-invalidate-\(idx)-\(UUID().uuidString).bin")
                        FileManager.default.createFile(atPath: tmp.path, contents: nil)
                        defer { try? FileManager.default.removeItem(at: tmp) }
                        _ = try? await transport.downloadToFile(
                            URLRequest(url: url),
                            destinationURL: tmp,
                            maximumResponseBytes: 1024
                        )
                    }
                }
            }
        }

        // After invalidation, subsequent perform(), uploadFile(), and downloadToFile() MUST throw `.cancelled`.
        await #expect(throws: NetworkingError.cancelled) {
            _ = try await transport.perform(URLRequest(url: url))
        }
        await #expect(throws: NetworkingError.cancelled) {
            _ = try await transport.downloadToFile(
                URLRequest(url: url),
                destinationURL: destURL,
                maximumResponseBytes: 1024
            )
        }
        await #expect(throws: NetworkingError.cancelled) {
            _ = try await transport.uploadFile(
                URLRequest(url: url),
                fileURL: destURL,
                maximumResponseBytes: 1024
            )
        }
    }

    @Test("BitwardenAPIClient.parseRetryAfter rejects NaN, negative, and infinite numeric values")
    func parseRetryAfterRejectsNonFiniteAndNegativeValues() {
        let url = URL(string: "https://vault.example/api/sync")!
        for invalid in ["NaN", "nan", "-5", "-0.1", "inf", "+inf", "-inf", "Infinity", "-Infinity"] {
            let response = HTTPURLResponse(
                url: url,
                statusCode: 429,
                httpVersion: "HTTP/1.1",
                headerFields: ["Retry-After": invalid]
            )!
            #expect(
                BitwardenAPIClient.parseRetryAfter(from: response) == nil,
                "Expected nil for Retry-After=\(invalid)"
            )
        }

        let zeroResponse = HTTPURLResponse(
            url: url,
            statusCode: 429,
            httpVersion: "HTTP/1.1",
            headerFields: ["Retry-After": "0"]
        )!
        #expect(BitwardenAPIClient.parseRetryAfter(from: zeroResponse) == 0)

        let validResponse = HTTPURLResponse(
            url: url,
            statusCode: 429,
            httpVersion: "HTTP/1.1",
            headerFields: ["Retry-After": "2.5"]
        )!
        #expect(BitwardenAPIClient.parseRetryAfter(from: validResponse) == 2.5)
    }

    @Test("SignalRProtocol parses multi-frame Vaultwarden push notifications, pings, and close frames")
    func signalRProtocolFrameParsing() {
        let raw = [
            "{}",
            #"{"type":6}"#,
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":0,"payload":{"id":"cipher-42"}}]}"#,
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":2,"payload":{"Id":"cipher-del"}}]}"#,
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":4}]}"#,
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":11}]}"#,
            #"{"type":7,"error":"token expired"}"#,
        ].joined(separator: "\u{1e}") + "\u{1e}"

        let frames = SignalRProtocol.parseFrames(from: raw)
        #expect(frames == [
            .ignored,
            .ping,
            .push(.syncCipherUpdate(cipherID: "cipher-42")),
            .push(.syncCipherDelete(cipherID: "cipher-del")),
            .push(.syncVault),
            .push(.logOut),
            .close(error: "token expired"),
        ])
    }

    @Test("ServerEnvironment builds SignalR WebSocket URLs and honors homelab allowedExternalHosts")
    func homelabWebSocketURLAndExternalHostAllowlist() throws {
        let env = try ServerEnvironment(
            baseURL: URL(string: "https://vault.home.lan")!,
            allowedExternalHosts: ["s3.home.lan"]
        )
        let wsURL = try env.notificationsWebSocketURL(accessToken: "jwt-123")
        #expect(wsURL.absoluteString == "wss://vault.home.lan/notifications/hub?access_token=jwt-123")

        let allowedMinio = URL(string: "https://s3.home.lan/attachments/a1")!
        #expect(try env.validateExternalURL(allowedMinio) == allowedMinio)

        let unwhitelisted = URL(string: "https://other.home.lan/attachments/a1")!
        #expect(throws: NetworkingError.invalidServerURL) {
            _ = try env.validateExternalURL(unwhitelisted)
        }
    }

    @Test("BitwardenAPIClient retries idempotent GET on transient HTTP 503 with backoff and reports download progress")
    func transient503RetryAndChunkedDownloadProgress() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let attempts = OSAllocatedUnfairLock<Int>(initialState: 0)
        StubURLProtocol.register(host: host) { request, _ in
            if request.url?.path == "/api/accounts/revision-date" {
                let n = attempts.withLock { c -> Int in c += 1; return c }
                if n == 1 {
                    return .response(statusCode: 503, body: Data("restarting".utf8))
                }
                return .response(statusCode: 200, body: Data(#""2026-12-17T00:00:00Z""#.utf8))
            }
            return .response(statusCode: 200, headers: ["Content-Length": "4096"], body: Data(repeating: 0x5A, count: 4096))
        }

        let env = try ServerEnvironment(baseURL: URL(string: "https://\(host)")!)
        let transport = HTTPTransport(environment: env, baseConfiguration: StubURLProtocol.makeStubSessionConfiguration())
        let middleware = AuthMiddleware()
        await middleware.installGrant(accountID: "acct-503", generation: 1, grant: AccessGrant(token: "tok", expiresIn: 300))
        let client = BitwardenAPIClient(environment: env, transport: transport, authMiddleware: middleware)

        let rev = try await client.revisionDate(accountID: "acct-503", generation: 1)
        #expect(rev.revisionDate != nil)
        #expect(attempts.withLock { $0 } == 2)

        let dest = FileManager.default.temporaryDirectory.appendingPathComponent("ov-prog-\(UUID().uuidString).bin")
        FileManager.default.createFile(atPath: dest.path, contents: nil)
        defer { try? FileManager.default.removeItem(at: dest) }
        let lastReceived = OSAllocatedUnfairLock<Int64>(initialState: 0)
        _ = try await transport.downloadToFile(
            URLRequest(url: URL(string: "https://\(host)/blob")!),
            destinationURL: dest,
            maximumResponseBytes: 10_000,
            onProgress: { received, _ in lastReceived.withLock { $0 = received } }
        )
        #expect(lastReceived.withLock { $0 } == 4096)
        #expect(try Data(contentsOf: dest).count == 4096)
    }

    @Test("HTTPTransport.webSocketTask attaches TLS/redirect delegate and extractSPKIData matches OpenSSL X.509 SPKI SHA-256")
    func webSocketDelegateAndCanonicalSPKIExtraction() throws {
        // 1. WebSocket task MUST carry a DirectHTTPDelegate so Homelab TLS & redirect blocking apply
        let transport = HTTPTransport()
        defer { transport.invalidateAndCancel() }
        let wsTask = try transport.webSocketTask(with: URL(string: "wss://vault.example.com/notifications/hub?access_token=abc")!)
        #expect(wsTask.delegate is DirectHTTPDelegate)
        wsTask.cancel()

        // 2. Canonical ASN.1 DER SubjectPublicKeyInfo extraction matches OpenSSL x509 -pubkey | pkey -pubin -outform der | sha256
        #if os(macOS)
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-spki-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let keyURL = dir.appendingPathComponent("key.pem")
        let certDERURL = dir.appendingPathComponent("cert.der")
        let spkiDERURL = dir.appendingPathComponent("spki.der")

        let gen = Process()
        gen.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        gen.arguments = [
            "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", keyURL.path,
            "-outform", "DER", "-out", certDERURL.path,
            "-days", "1", "-subj", "/CN=vault.home.lan"
        ]
        gen.standardOutput = Pipe()
        gen.standardError = Pipe()
        try gen.run()
        gen.waitUntilExit()
        #expect(gen.terminationStatus == 0)

        let pub = Process()
        pub.executableURL = URL(fileURLWithPath: "/bin/sh")
        pub.arguments = [
            "-c",
            "/usr/bin/openssl x509 -inform DER -in \"\(certDERURL.path)\" -pubkey -noout | /usr/bin/openssl pkey -pubin -outform DER -out \"\(spkiDERURL.path)\""
        ]
        pub.standardOutput = Pipe()
        pub.standardError = Pipe()
        try pub.run()
        pub.waitUntilExit()
        #expect(pub.terminationStatus == 0)

        let certDER = try Data(contentsOf: certDERURL)
        let expectedSPKI = try Data(contentsOf: spkiDERURL)
        let extractedSPKI = try #require(DirectHTTPDelegate.extractSPKIData(from: certDER))
        #expect(extractedSPKI == expectedSPKI)
        #expect(Data(SHA256.hash(data: extractedSPKI)) == Data(SHA256.hash(data: expectedSPKI)))
        #endif
    }
}

private final class DummyAuthChallengeSender: NSObject, URLAuthenticationChallengeSender {
    func use(_ credential: URLCredential, for challenge: URLAuthenticationChallenge) {}
    func continueWithoutCredential(for challenge: URLAuthenticationChallenge) {}
    func cancel(_ challenge: URLAuthenticationChallenge) {}
}
