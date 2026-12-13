import CryptoKit
import Foundation
import os
import Security
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("Phase 2 Track 2C: Homelab Networking, AuthMiddleware, SignalR & WebsiteIconFetcher")
struct Phase2HomelabNetworkAndSignalRTests {

    // MARK: - Self-Signed SPKI Pinning & Custom Root CA Tests

    @Test("DirectHTTPDelegate accepts self-signed leaf matching explicit SPKI pin and rejects mismatched pin")
    func selfSignedLeafAcceptedByExplicitSPKIPin() throws {
        let leafKey = P256.Signing.PrivateKey()
        let selfSignedDER = try Self.makeX509CertificateDER(
            subjectCN: "vault.homelab.local",
            issuerCN: "vault.homelab.local",
            subjectPublicKey: leafKey.publicKey,
            signingKey: leafKey,
            isCA: false,
            sanDNS: "vault.homelab.local"
        )
        let leafCert = try #require(SecCertificateCreateWithData(nil, selfSignedDER as CFData))
        let leafPin = try #require(DirectHTTPDelegate.spkiSHA256(for: leafCert))

        let policy = SecPolicyCreateSSL(true, "vault.homelab.local" as CFString)
        var trustRef: SecTrust?
        let status = SecTrustCreateWithCertificates([leafCert] as CFArray, policy, &trustRef)
        #expect(status == errSecSuccess)
        let trust = try #require(trustRef)

        // Baseline: system trust rejects the untrusted self-signed certificate.
        var baselineError: CFError?
        #expect(SecTrustEvaluateWithError(trust, &baselineError) == false)

        // Explicit matching SPKI pin accepts the self-signed homelab leaf certificate.
        #expect(DirectHTTPDelegate.evaluateServerTrust(
            trust,
            pinnedSPKISHA256: [leafPin],
            customRootCADER: []
        ) == true)
        #expect(DirectHTTPDelegate.evaluatePinnedTrust(trust, against: [leafPin]) == true)

        // Mismatched SPKI pin must still reject.
        let wrongPin = Data(repeating: 0xEE, count: 32)
        #expect(DirectHTTPDelegate.evaluateServerTrust(
            trust,
            pinnedSPKISHA256: [wrongPin],
            customRootCADER: []
        ) == false)

        // String-based pin initializer on ServerEnvironment decodes sha256/ Base64 and hex pins.
        let env = try ServerEnvironment(
            baseURL: URL(string: "https://vault.homelab.local")!,
            pinnedSPKISHA256: ["sha256/\(leafPin.base64EncodedString())"]
        )
        #expect(env.pinnedSPKISHA256 == [leafPin])
    }

    @Test("DirectHTTPDelegate rejects MITM chain appending pinned victim cert behind untrusted attacker leaf")
    func spkiPinningRejectsUnverifiedAppendedPinnedCertAndWrongHostname() throws {
        let victimKey = P256.Signing.PrivateKey()
        let attackerKey = P256.Signing.PrivateKey()

        let victimDER = try Self.makeX509CertificateDER(
            subjectCN: "vault.homelab.local",
            issuerCN: "vault.homelab.local",
            subjectPublicKey: victimKey.publicKey,
            signingKey: victimKey,
            isCA: false,
            sanDNS: "vault.homelab.local"
        )
        let attackerDER = try Self.makeX509CertificateDER(
            subjectCN: "vault.homelab.local",
            issuerCN: "vault.homelab.local",
            subjectPublicKey: attackerKey.publicKey,
            signingKey: attackerKey,
            isCA: false,
            sanDNS: "vault.homelab.local"
        )
        let victimCert = try #require(SecCertificateCreateWithData(nil, victimDER as CFData))
        let attackerCert = try #require(SecCertificateCreateWithData(nil, attackerDER as CFData))
        let victimPin = try #require(DirectHTTPDelegate.spkiSHA256(for: victimCert))

        // Attack 1: MITM presents [attackerLeaf, victimPinnedCert] in unverified peer chain.
        let sslPolicy = SecPolicyCreateSSL(true, "vault.homelab.local" as CFString)
        var mitmTrustRef: SecTrust?
        #expect(SecTrustCreateWithCertificates([attackerCert, victimCert] as CFArray, sslPolicy, &mitmTrustRef) == errSecSuccess)
        let mitmTrust = try #require(mitmTrustRef)
        #expect(DirectHTTPDelegate.evaluateServerTrust(
            mitmTrust,
            pinnedSPKISHA256: [victimPin],
            customRootCADER: []
        ) == false)

        // Attack 2: Pinned self-signed leaf presented for a mismatched hostname must also fail.
        let wrongHostPolicy = SecPolicyCreateSSL(true, "other.example.com" as CFString)
        var wrongHostTrustRef: SecTrust?
        #expect(SecTrustCreateWithCertificates([victimCert] as CFArray, wrongHostPolicy, &wrongHostTrustRef) == errSecSuccess)
        let wrongHostTrust = try #require(wrongHostTrustRef)
        #expect(DirectHTTPDelegate.evaluateServerTrust(
            wrongHostTrust,
            pinnedSPKISHA256: [victimPin],
            customRootCADER: []
        ) == false)
    }

    @Test("DirectHTTPDelegate trusts leaf certificate signed by configured customRootCADER")
    func customRootCAAcceptsPrivateCAIssuedLeaf() throws {
        let caKey = P256.Signing.PrivateKey()
        let leafKey = P256.Signing.PrivateKey()

        let rootCADER = try Self.makeX509CertificateDER(
            subjectCN: "Homelab Private Root CA",
            issuerCN: "Homelab Private Root CA",
            subjectPublicKey: caKey.publicKey,
            signingKey: caKey,
            isCA: true,
            sanDNS: nil
        )
        let leafDER = try Self.makeX509CertificateDER(
            subjectCN: "vault.homelab.local",
            issuerCN: "Homelab Private Root CA",
            subjectPublicKey: leafKey.publicKey,
            signingKey: caKey,
            isCA: false,
            sanDNS: "vault.homelab.local"
        )

        let leafCert = try #require(SecCertificateCreateWithData(nil, leafDER as CFData))

        // Without custom Root CA -> system trust fails.
        do {
            let policy = SecPolicyCreateSSL(true, "vault.homelab.local" as CFString)
            var untrustedRef: SecTrust?
            #expect(SecTrustCreateWithCertificates([leafCert] as CFArray, policy, &untrustedRef) == errSecSuccess)
            let untrusted = try #require(untrustedRef)
            var err: CFError?
            #expect(SecTrustEvaluateWithError(untrusted, &err) == false)
        }

        // With matching custom Root CA -> accepted.
        do {
            let policy = SecPolicyCreateSSL(true, "vault.homelab.local" as CFString)
            var trustRef: SecTrust?
            #expect(SecTrustCreateWithCertificates([leafCert] as CFArray, policy, &trustRef) == errSecSuccess)
            let trust = try #require(trustRef)
            #expect(DirectHTTPDelegate.evaluateServerTrust(
                trust,
                pinnedSPKISHA256: [],
                customRootCADER: [rootCADER]
            ) == true)
        }

        // With an unrelated Root CA -> rejected.
        do {
            let otherCAKey = P256.Signing.PrivateKey()
            let otherCADER = try Self.makeX509CertificateDER(
                subjectCN: "Unrelated Root CA",
                issuerCN: "Unrelated Root CA",
                subjectPublicKey: otherCAKey.publicKey,
                signingKey: otherCAKey,
                isCA: true,
                sanDNS: nil
            )
            let policy = SecPolicyCreateSSL(true, "vault.homelab.local" as CFString)
            var trustRef: SecTrust?
            #expect(SecTrustCreateWithCertificates([leafCert] as CFArray, policy, &trustRef) == errSecSuccess)
            let trust = try #require(trustRef)
            #expect(DirectHTTPDelegate.evaluateServerTrust(
                trust,
                pinnedSPKISHA256: [],
                customRootCADER: [otherCADER]
            ) == false)
        }
    }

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

    // MARK: - SignalRMessagePack Invalid Framing Tests

    @Test("SignalRMessagePack.drainFrames throws invalidFrameLength on zero, oversized, and >5-byte varints")
    func signalRMessagePackThrowsOnInvalidFrameLength() throws {
        // 1. Zero-length frame prefix (0x00)
        var zeroBuffer = Data([0x00, 0x91, 0x06])
        #expect(throws: SignalRMessagePackError.invalidFrameLength) {
            _ = try SignalRMessagePack.drainFrames(from: &zeroBuffer)
        }
        #expect(zeroBuffer.isEmpty)

        // 2. Oversized frame length (> 1 MiB)
        var oversizedBuffer = SignalRMessagePack.encodeVarInt(SignalRMessagePack.maximumFrameBytes + 1)
        oversizedBuffer.append(Data([0x91, 0x06]))
        #expect(throws: SignalRMessagePackError.invalidFrameLength) {
            _ = try SignalRMessagePack.drainFrames(from: &oversizedBuffer)
        }
        #expect(oversizedBuffer.isEmpty)

        // 3. Invalid 5-byte all-continuation varint
        var badVarIntBuffer = Data([0x80, 0x80, 0x80, 0x80, 0x80])
        #expect(throws: SignalRMessagePackError.invalidFrameLength) {
            _ = try SignalRMessagePack.drainFrames(from: &badVarIntBuffer)
        }
        #expect(badVarIntBuffer.isEmpty)

        // 4. Incomplete 2-byte varint waits cleanly without throwing
        var partialVarInt = Data([0x81, 0x82])
        let drained = try SignalRMessagePack.drainFrames(from: &partialVarInt)
        #expect(drained.isEmpty)
        #expect(partialVarInt.count == 2)
    }

    // MARK: - SignalR /negotiate, MessagePack -> JSON Fallback, Handshake Validation & Ping Timeout

    @Test("SignalRClient negotiates connectionToken, falls back on 404/405, and throws unauthorized on 401")
    func signalRNegotiateBehavior() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let env = try ServerEnvironment(
            baseURL: URL(string: "https://\(host)")!,
            customHeaders: ["X-Proxy": "homelab"]
        )

        // 1. 200 with connectionToken -> appended as ?id=
        let negotiateRequestSeen = OSAllocatedUnfairLock<URLRequest?>(initialState: nil)
        StubURLProtocol.register(host: host) { request, _ in
            negotiateRequestSeen.withLock { $0 = request }
            let body = Data(#"{"connectionToken":"ct-abc-123","negotiateVersion":1}"#.utf8)
            return .response(statusCode: 200, headers: ["Content-Type": "application/json"], body: body)
        }

        let capturedWSURLs = OSAllocatedUnfairLock<[URL?]>(initialState: [])
        let client200 = SignalRClient(
            environment: env,
            protocolMode: .json,
            baseConfiguration: StubURLProtocol.makeStubSessionConfiguration(),
            webSocketFactory: { request in
                capturedWSURLs.withLock { $0.append(request.url) }
                return FakeSignalRWebSocket(inbound: [.string("{}\u{1E}"), .string(#"{"type":7}"# + "\u{1E}")])
            }
        )
        let stream200 = try await client200.connect(accessToken: "tok-200")
        for await _ in stream200 {}
        await client200.disconnect()

        let req = try #require(negotiateRequestSeen.withLock { $0 })
        #expect(req.httpMethod == "POST")
        #expect(req.url?.absoluteString == "https://\(host)/notifications/hub/negotiate?negotiateVersion=1")
        #expect(req.value(forHTTPHeaderField: "Authorization") == "Bearer tok-200")
        #expect(req.value(forHTTPHeaderField: "X-Proxy") == "homelab")
        #expect(capturedWSURLs.withLock { $0.first ?? nil }?.absoluteString == "wss://\(host)/notifications/hub?id=ct-abc-123")

        // 2. 404/405 fallback -> direct WebSocket connect without ?id=
        StubURLProtocol.register(host: host) { _, _ in
            .response(statusCode: 404)
        }
        let fallbackWSURLs = OSAllocatedUnfairLock<[URL?]>(initialState: [])
        let client404 = SignalRClient(
            environment: env,
            protocolMode: .json,
            baseConfiguration: StubURLProtocol.makeStubSessionConfiguration(),
            webSocketFactory: { request in
                fallbackWSURLs.withLock { $0.append(request.url) }
                return FakeSignalRWebSocket(inbound: [.string("{}\u{1E}"), .string(#"{"type":7}"# + "\u{1E}")])
            }
        )
        let stream404 = try await client404.connect(accessToken: "tok-404")
        for await _ in stream404 {}
        await client404.disconnect()
        #expect(fallbackWSURLs.withLock { $0.first ?? nil }?.absoluteString == "wss://\(host)/notifications/hub")

        // 3. 401 -> throws NetworkingError.unauthorized & marks lastDisconnectWasUnauthorized
        StubURLProtocol.register(host: host) { _, _ in
            .response(statusCode: 401)
        }
        let client401 = SignalRClient(
            environment: env,
            protocolMode: .messagePack,
            baseConfiguration: StubURLProtocol.makeStubSessionConfiguration(),
            webSocketFactory: { _ in FakeSignalRWebSocket(inbound: []) }
        )
        do {
            _ = try await client401.connect(accessToken: "expired-tok")
            Issue.record("Expected NetworkingError.unauthorized on /negotiate 401")
        } catch let error as NetworkingError {
            guard case .unauthorized = error else {
                Issue.record("Expected .unauthorized, got \(error)")
                return
            }
        }
        #expect(await client401.lastDisconnectWasUnauthorized == true)
    }

    @Test("SignalRClient falls back from MessagePack to JSON on handshake rejection and rejects garbage handshakes")
    func signalRMessagePackToJSONFallbackAndGarbageRejection() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }
        StubURLProtocol.register(host: host) { _, _ in .response(statusCode: 404) }

        let env = try ServerEnvironment(baseURL: URL(string: "https://\(host)")!)

        // 1. MessagePack rejected -> automatic single retry with JSON protocol
        let sentHandshakes = OSAllocatedUnfairLock<[String]>(initialState: [])
        let socketIndex = OSAllocatedUnfairLock<Int>(initialState: 0)

        let fallbackClient = SignalRClient(
            environment: env,
            protocolMode: .messagePack,
            baseConfiguration: StubURLProtocol.makeStubSessionConfiguration(),
            webSocketFactory: { _ in
                let idx = socketIndex.withLock { i -> Int in
                    let current = i
                    i += 1
                    return current
                }
                if idx == 0 {
                    return FakeSignalRWebSocket(
                        inbound: [.string(#"{"error":"The protocol 'messagepack' is not supported."}"# + "\u{1E}")],
                        onSend: { msg in
                            if case .string(let s) = msg {
                                sentHandshakes.withLock { $0.append(s) }
                            }
                        }
                    )
                } else {
                    let notifFrame = #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":0,"payload":{"id":"c-json-fallback"}}]}"# + "\u{1E}"
                    return FakeSignalRWebSocket(
                        inbound: [
                            .string("{}\u{1E}"),
                            .string(notifFrame),
                            .string(#"{"type":7}"# + "\u{1E}"),
                        ],
                        onSend: { msg in
                            if case .string(let s) = msg {
                                sentHandshakes.withLock { $0.append(s) }
                            }
                        }
                    )
                }
            }
        )

        let stream = try await fallbackClient.connect(accessToken: "tok-fallback")
        var received: [PushNotification] = []
        for await notif in stream {
            received.append(notif)
        }
        await fallbackClient.disconnect()

        #expect(sentHandshakes.withLock { $0 } == [
            SignalRClient.messagePackHandshakePayload,
            SignalRClient.jsonHandshakePayload,
        ])
        #expect(received == [.syncCipherUpdate(id: "c-json-fallback")])

        // 2. Non-JSON garbage during MessagePack handshake must NOT set handshakeCompleted = true
        let trailingPayload = SignalRMessagePack.frame(SignalRMessagePack.encode(.array([
            .uint(1),
            .map([]),
            .nil,
            .string("ReceiveMessage"),
            .array([.map([(.string("Type"), .uint(5)), (.string("Payload"), .nil)])]),
        ])))
        let garbageClient = SignalRClient(
            environment: env,
            protocolMode: .messagePack,
            baseConfiguration: StubURLProtocol.makeStubSessionConfiguration(),
            webSocketFactory: { _ in
                FakeSignalRWebSocket(inbound: [
                    .data(Data("GARBAGE-NOT-JSON\u{1E}".utf8) + trailingPayload),
                ])
            }
        )
        let garbageStream = try await garbageClient.connect(accessToken: "tok-garbage")
        var garbageReceived: [PushNotification] = []
        for await notif in garbageStream {
            garbageReceived.append(notif)
        }
        await garbageClient.disconnect()
        #expect(garbageReceived.isEmpty)
    }

    @Test("SignalRClient active ping and receive timeout terminate silent half-open WebSockets promptly")
    func signalRReceiveTimeoutClosesHalfOpenSocket() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }
        StubURLProtocol.register(host: host) { _, _ in .response(statusCode: 404) }

        let env = try ServerEnvironment(baseURL: URL(string: "https://\(host)")!)
        let pingCount = OSAllocatedUnfairLock<Int>(initialState: 0)

        let client = SignalRClient(
            environment: env,
            protocolMode: .json,
            baseConfiguration: StubURLProtocol.makeStubSessionConfiguration(),
            pingInterval: .milliseconds(30),
            receiveTimeout: .milliseconds(100),
            webSocketFactory: { _ in
                FakeSignalRWebSocket(
                    inbound: [.string("{}\u{1E}")],
                    hangAfterInbound: true,
                    onPing: { pingCount.withLock { $0 += 1 } }
                )
            }
        )

        let start = ContinuousClock.now
        let stream = try await client.connect(accessToken: "tok-timeout")
        for await _ in stream {}
        let elapsed = ContinuousClock.now - start
        await client.disconnect()

        #expect(elapsed < .seconds(2))
        #expect(pingCount.withLock { $0 } >= 1)
    }

    // MARK: - WebsiteIconFetcher SSRF Expansion, Negative Cache & Concurrency Cap

    @Test("WebsiteIconFetcher blocks homelab/wildcard SSRF domains (.ts.net, .box, .fritz.box, nip.io, sslip.io, xip.io)")
    func iconFetcherBlocksExpandedSSRFDomains() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let networkCalls = OSAllocatedUnfairLock<Int>(initialState: 0)
        StubURLProtocol.register(host: host) { _, _ in
            networkCalls.withLock { $0 += 1 }
            return .response(statusCode: 200, headers: ["Content-Type": "image/png"], body: TestFixtures.makePNG(width: 32, height: 32))
        }

        let env = try ServerEnvironment(baseURL: URL(string: "https://\(host)")!)
        let fetcher = WebsiteIconFetcher(
            environment: env,
            enabled: true,
            baseConfiguration: StubURLProtocol.makeStubSessionConfiguration()
        )

        let blockedHomelabDomains = [
            "ts.net",
            "nas.tail1234.ts.net",
            "https://vault.tail1234.ts.net/login",
            "router.box",
            "fritz.box",
            "my.fritz.box",
            "nip.io",
            "10.0.0.1.nip.io",
            "sslip.io",
            "192-168-1-1.sslip.io",
            "xip.io",
            "127.0.0.1.xip.io",
        ]

        for candidate in blockedHomelabDomains {
            #expect(WebsiteIconFetcher.isAllowedDomain(candidate) == false, "Expected blocked: \(candidate)")
            #expect(await fetcher.iconData(for: candidate) == nil)
        }
        #expect(networkCalls.withLock { $0 } == 0)
    }

    @Test("WebsiteIconFetcher negative-caches 404 failures for TTL and retries after expiry")
    func iconFetcherNegativeCache() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let base = ContinuousClock.now
        let clock = OSAllocatedUnfairLock<ContinuousClock.Instant>(initialState: base)
        let calls = OSAllocatedUnfairLock<Int>(initialState: 0)

        StubURLProtocol.register(host: host) { _, _ in
            let count = calls.withLock { c -> Int in
                c += 1
                return c
            }
            if count == 1 {
                return .response(statusCode: 404)
            }
            return .response(
                statusCode: 200,
                headers: ["Content-Type": "image/png"],
                body: TestFixtures.makePNG(width: 32, height: 32)
            )
        }

        let env = try ServerEnvironment(baseURL: URL(string: "https://\(host)")!)
        let fetcher = WebsiteIconFetcher(
            environment: env,
            enabled: true,
            negativeCacheTTL: .seconds(600),
            baseConfiguration: StubURLProtocol.makeStubSessionConfiguration(),
            now: { clock.withLock { $0 } }
        )

        // First call -> 404, cached negatively.
        #expect(await fetcher.iconData(for: "missing-icon.com") == nil)
        #expect(calls.withLock { $0 } == 1)

        // Second call within TTL -> served from negative cache with zero network requests.
        clock.withLock { $0 = base.advanced(by: .seconds(300)) }
        #expect(await fetcher.iconData(for: "missing-icon.com") == nil)
        #expect(calls.withLock { $0 } == 1)

        // After TTL expires -> retries network and succeeds.
        clock.withLock { $0 = base.advanced(by: .seconds(601)) }
        #expect(await fetcher.iconData(for: "missing-icon.com") != nil)
        #expect(calls.withLock { $0 } == 2)
    }

    @Test("WebsiteIconFetcher enforces bounded concurrency cap across parallel domain fetches")
    func iconFetcherBoundedConcurrencyCap() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let state = OSAllocatedUnfairLock<(started: Int, active: Int, peak: Int)>(initialState: (0, 0, 0))
        let startedStream = AsyncStream<Int>.makeStream()

        StubURLProtocol.register(host: host) { _, _ in
            return .suspendUntilCancelled(
                onStart: {
                    let count = state.withLock { st -> Int in
                        st.started += 1
                        st.active += 1
                        st.peak = max(st.peak, st.active)
                        return st.started
                    }
                    startedStream.continuation.yield(count)
                },
                onStop: {
                    state.withLock { st in
                        st.active = max(0, st.active - 1)
                    }
                }
            )
        }

        let env = try ServerEnvironment(baseURL: URL(string: "https://\(host)")!)
        let fetcher = WebsiteIconFetcher(
            environment: env,
            enabled: true,
            maxConcurrentFetches: 3,
            baseConfiguration: StubURLProtocol.makeStubSessionConfiguration()
        )

        let tasks: [Task<Data?, Never>] = (0..<10).map { idx in
            Task {
                await fetcher.iconData(for: "domain-\(idx).example.org")
            }
        }

        // Wait until the first 3 slots have started network downloads.
        for await started in startedStream.stream {
            if started >= 3 {
                break
            }
        }
        try await Task.sleep(for: .milliseconds(60))

        let midSnapshot = state.withLock { $0 }
        #expect(midSnapshot.started == 3)
        #expect(midSnapshot.active == 3)
        #expect(midSnapshot.peak == 3)

        // Cancel all tasks and confirm clean teardown without exceeding the cap.
        for task in tasks {
            task.cancel()
        }
        for task in tasks {
            _ = await task.value
        }

        let finalSnapshot = state.withLock { $0 }
        #expect(finalSnapshot.peak <= 3)
    }

    // MARK: - Fake SignalR WebSocket Connection

    private final class FakeSignalRWebSocket: SignalRWebSocketConnection, @unchecked Sendable {
        private struct State {
            var queue: [URLSessionWebSocketTask.Message]
            var cancelled: Bool = false
            var pendingReceive: CheckedContinuation<URLSessionWebSocketTask.Message, Error>?
        }

        let httpStatusCode: Int?
        private let hangAfterInbound: Bool
        private let onSend: (@Sendable (URLSessionWebSocketTask.Message) -> Void)?
        private let onPing: (@Sendable () -> Void)?
        private let state: OSAllocatedUnfairLock<State>

        init(
            inbound: [URLSessionWebSocketTask.Message],
            httpStatusCode: Int? = 101,
            hangAfterInbound: Bool = false,
            onSend: (@Sendable (URLSessionWebSocketTask.Message) -> Void)? = nil,
            onPing: (@Sendable () -> Void)? = nil
        ) {
            self.httpStatusCode = httpStatusCode
            self.hangAfterInbound = hangAfterInbound
            self.onSend = onSend
            self.onPing = onPing
            self.state = OSAllocatedUnfairLock(initialState: State(queue: inbound))
        }

        func resume() {}

        func send(_ message: URLSessionWebSocketTask.Message) async throws {
            let isCancelled = state.withLock { $0.cancelled }
            if isCancelled {
                throw URLError(.cancelled)
            }
            onSend?(message)
        }

        func receive() async throws -> URLSessionWebSocketTask.Message {
            let next: Result<URLSessionWebSocketTask.Message?, Error> = state.withLock { st in
                if st.cancelled {
                    return .failure(URLError(.cancelled))
                }
                if !st.queue.isEmpty {
                    return .success(st.queue.removeFirst())
                }
                if hangAfterInbound {
                    return .success(nil)
                }
                return .failure(URLError(.networkConnectionLost))
            }

            switch next {
            case .failure(let error):
                throw error
            case .success(let message?):
                return message
            case .success(nil):
                return try await withCheckedThrowingContinuation { continuation in
                    let alreadyCancelled = state.withLock { st -> Bool in
                        if st.cancelled {
                            return true
                        }
                        st.pendingReceive = continuation
                        return false
                    }
                    if alreadyCancelled {
                        continuation.resume(throwing: URLError(.cancelled))
                    }
                }
            }
        }

        func sendPing() async throws {
            let isCancelled = state.withLock { $0.cancelled }
            if isCancelled {
                throw URLError(.cancelled)
            }
            onPing?()
        }

        func cancel(with closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?) {
            let pending = state.withLock { st -> CheckedContinuation<URLSessionWebSocketTask.Message, Error>? in
                st.cancelled = true
                let cont = st.pendingReceive
                st.pendingReceive = nil
                return cont
            }
            pending?.resume(throwing: URLError(.cancelled))
        }
    }

    // MARK: - Minimal Pure-Swift DER X.509 v3 Certificate Generator (P-256)

    private static func makeX509CertificateDER(
        subjectCN: String,
        issuerCN: String,
        subjectPublicKey: P256.Signing.PublicKey,
        signingKey: P256.Signing.PrivateKey,
        isCA: Bool,
        sanDNS: String?
    ) throws -> Data {
        // v3 version: [0] EXPLICIT INTEGER 2
        let version = derExplicitTag(0, derInteger(Data([0x02])))
        // Random positive 8-byte serial number (MSB cleared)
        var serialBytes = (0..<8).map { _ in UInt8.random(in: 0...255) }
        serialBytes[0] = (serialBytes[0] & 0x7F) | 0x01
        let serial = derInteger(Data(serialBytes))
        // AlgorithmIdentifier: ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
        let sigAlg = derSequence(derOID([1, 2, 840, 10045, 4, 3, 2]))
        let issuer = derName(commonName: issuerCN)
        // Validity: CA 2020-2035; leaf <= 365 days around current date (Apple TLS policy enforces <= 825 days on leaves).
        let validity: Data
        if isCA {
            validity = derSequence(
                derUTCTime("200101000000Z") + derUTCTime("350101000000Z")
            )
        } else {
            let fmt = DateFormatter()
            fmt.calendar = Calendar(identifier: .gregorian)
            fmt.locale = Locale(identifier: "en_US_POSIX")
            fmt.timeZone = TimeZone(secondsFromGMT: 0)
            fmt.dateFormat = "yyMMddHHmmss'Z'"
            let now = Date()
            let notBefore = fmt.string(from: now.addingTimeInterval(-86_400))
            let notAfter = fmt.string(from: now.addingTimeInterval(365 * 86_400))
            validity = derSequence(derUTCTime(notBefore) + derUTCTime(notAfter))
        }
        let subject = derName(commonName: subjectCN)

        // SubjectPublicKeyInfo for P-256 (uncompressed x963 point: 0x04 || X || Y)
        let spkiPrefix = Data([
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86,
            0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
            0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03,
            0x42, 0x00,
        ])
        let spki = spkiPrefix + subjectPublicKey.x963Representation

        // X.509 v3 Extensions
        var extList = Data()
        // BasicConstraints (OID 2.5.29.19), critical = true
        let bcValue = isCA ? derSequence(Data([0x01, 0x01, 0xFF])) : derSequence(Data())
        extList.append(derExtension(oid: [2, 5, 29, 19], critical: true, value: bcValue))

        // KeyUsage (OID 2.5.29.15), critical = true
        let kuBitString: Data = isCA
            ? Data([0x03, 0x02, 0x01, 0x06]) // keyCertSign (bit 5) + cRLSign (bit 6)
            : Data([0x03, 0x02, 0x07, 0x80]) // digitalSignature (bit 0)
        extList.append(derExtension(oid: [2, 5, 29, 15], critical: true, value: kuBitString))

        if !isCA {
            // ExtendedKeyUsage (OID 2.5.29.37): id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
            let eku = derSequence(derOID([1, 3, 6, 1, 5, 5, 7, 3, 1]))
            extList.append(derExtension(oid: [2, 5, 29, 37], critical: false, value: eku))
        }

        if let sanDNS {
            // SubjectAlternativeName (OID 2.5.29.17): dNSName [2] IMPLICIT IA5String
            let dnsBytes = Data(sanDNS.utf8)
            var dnsEntry = Data([0x82])
            dnsEntry.append(derLength(dnsBytes.count))
            dnsEntry.append(dnsBytes)
            extList.append(derExtension(oid: [2, 5, 29, 17], critical: false, value: derSequence(dnsEntry)))
        }

        let extensions = derExplicitTag(3, derSequence(extList))
        let tbs = derSequence(version + serial + sigAlg + issuer + validity + subject + spki + extensions)

        let signature = try signingKey.signature(for: tbs).derRepresentation
        return derSequence(tbs + sigAlg + derBitString(signature))
    }

    private static func derLength(_ length: Int) -> Data {
        if length < 0x80 {
            return Data([UInt8(length)])
        }
        var bytes: [UInt8] = []
        var rem = length
        while rem > 0 {
            bytes.insert(UInt8(rem & 0xFF), at: 0)
            rem >>= 8
        }
        return Data([0x80 | UInt8(bytes.count)] + bytes)
    }

    private static func derTLV(tag: UInt8, content: Data) -> Data {
        var out = Data([tag])
        out.append(derLength(content.count))
        out.append(content)
        return out
    }

    private static func derSequence(_ content: Data) -> Data {
        derTLV(tag: 0x30, content: content)
    }

    private static func derSet(_ content: Data) -> Data {
        derTLV(tag: 0x31, content: content)
    }

    private static func derInteger(_ bytes: Data) -> Data {
        derTLV(tag: 0x02, content: bytes)
    }

    private static func derBitString(_ content: Data) -> Data {
        derTLV(tag: 0x03, content: Data([0x00]) + content)
    }

    private static func derOctetString(_ content: Data) -> Data {
        derTLV(tag: 0x04, content: content)
    }

    private static func derExplicitTag(_ tagNumber: UInt8, _ content: Data) -> Data {
        derTLV(tag: 0xA0 | tagNumber, content: content)
    }

    private static func derUTCTime(_ ascii: String) -> Data {
        derTLV(tag: 0x17, content: Data(ascii.utf8))
    }

    private static func derUTF8String(_ text: String) -> Data {
        derTLV(tag: 0x0C, content: Data(text.utf8))
    }

    private static func derOID(_ arcs: [UInt64]) -> Data {
        precondition(arcs.count >= 2)
        var body = Data([UInt8(arcs[0] * 40 + arcs[1])])
        for arc in arcs.dropFirst(2) {
            if arc < 0x80 {
                body.append(UInt8(arc))
            } else {
                var encoded: [UInt8] = [UInt8(arc & 0x7F)]
                var remaining = arc >> 7
                while remaining > 0 {
                    encoded.insert(UInt8((remaining & 0x7F) | 0x80), at: 0)
                    remaining >>= 7
                }
                body.append(contentsOf: encoded)
            }
        }
        return derTLV(tag: 0x06, content: body)
    }

    private static func derName(commonName: String) -> Data {
        // RDNSequence -> SET -> SEQUENCE { OID 2.5.4.3 (CN), UTF8String }
        let atv = derSequence(derOID([2, 5, 4, 3]) + derUTF8String(commonName))
        return derSequence(derSet(atv))
    }

    private static func derExtension(oid: [UInt64], critical: Bool, value: Data) -> Data {
        var content = derOID(oid)
        if critical {
            content.append(Data([0x01, 0x01, 0xFF]))
        }
        content.append(derOctetString(value))
        return derSequence(content)
    }
}
