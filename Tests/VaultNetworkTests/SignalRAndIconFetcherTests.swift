import Foundation
import ImageIO
import os
import Testing
@testable import VaultNetwork

@Suite("SignalRClient and WebsiteIconFetcher")
struct SignalRAndIconFetcherTests {

    // MARK: - SignalRClient MessagePack Tests

    @Test("SignalRClient.parseMessagePackFrames decodes LEB128-framed MessagePack Bitwarden notifications")
    func signalRParseMessagePackNotifications() {
        let pingFrame = SignalRMessagePack.pingFrame

        let createPayload = SignalRMessagePack.encode(.array([
            .uint(1),
            .map([]),
            .nil,
            .string("ReceiveMessage"),
            .array([
                .map([
                    (.string("ContextId"), .string("ctx-1")),
                    (.string("Type"), .uint(1)),
                    (.string("Payload"), .map([
                        (.string("Id"), .string("cipher-mp-1")),
                        (.string("UserId"), .string("user-1")),
                    ])),
                ]),
            ]),
        ]))

        let uuidBytes = Data([
            0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        ])
        let updatePayload = SignalRMessagePack.encode(.array([
            .uint(1),
            .map([]),
            .nil,
            .string("ReceiveMessage"),
            .array([
                .map([
                    (.string("Type"), .uint(0)),
                    (.string("Payload"), .map([
                        (.string("Id"), .binary(uuidBytes)),
                    ])),
                ]),
            ]),
        ]))

        let logoutPayload = SignalRMessagePack.encode(.array([
            .uint(1),
            .map([]),
            .nil,
            .string("ReceiveMessage"),
            .array([
                .map([
                    (.string("Type"), .uint(11)),
                    (.string("Payload"), .nil),
                ]),
            ]),
        ]))

        let wire = pingFrame
            + SignalRMessagePack.frame(createPayload)
            + SignalRMessagePack.frame(updatePayload)
            + SignalRMessagePack.frame(logoutPayload)

        let parsed = SignalRClient.parseMessagePackFrames(wire)
        #expect(parsed == [
            .syncCipherCreate(id: "cipher-mp-1"),
            .syncCipherUpdate(id: "12345678-9abc-def0-1122-334455667788"),
            .logOut,
        ])
    }

    // MARK: - SignalRClient.parseFrames Tests

    @Test("SignalRClient.parseFrames decodes all Bitwarden notification types and ignores non-notification frames")
    func signalRParseAllNotificationTypes() {
        let sep = SignalRClient.recordSeparator
        let frames: [String] = [
            // Handshake, ping, close, non-matching invocation -> ignored
            "{}",
            #"{"type":6}"#,
            #"{"type":7}"#,
            #"{"type":1,"target":"Heartbeat","arguments":[]}"#,
            // 0: SyncCipherUpdate (camelCase)
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":0,"payload":{"id":"c-upd"}}]}"#,
            // 1: SyncCipherCreate (PascalCase)
            #"{"Type":1,"Target":"ReceiveMessage","Arguments":[{"Type":1,"Payload":{"Id":"c-new"}}]}"#,
            // 2: SyncLoginDelete -> .syncCipherDelete
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":2,"payload":{"id":"c-ldel"}}]}"#,
            // 3: SyncFolderDelete
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":3,"payload":{"id":"f-del"}}]}"#,
            // 4: SyncCiphers
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":4}]}"#,
            // 5: SyncVault
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":5}]}"#,
            // 6: SyncOrgKeys -> .syncVault
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":6}]}"#,
            // 7: SyncFolderCreate -> .syncFolderUpdate
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":7,"payload":{"id":"f-new"}}]}"#,
            // 8: SyncFolderUpdate (stringified JSON payload)
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":8,"payload":"{\"Id\":\"f-upd\"}"}]}"#,
            // 9: SyncCipherDelete
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":9,"payload":{"id":"c-del"}}]}"#,
            // 10: SyncSettings
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":10}]}"#,
            // 11: LogOut
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":11}]}"#,
            // 12: SyncSendCreate
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":12,"payload":{"id":"s-new"}}]}"#,
            // 13: SyncSendUpdate
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":13,"payload":{"id":"s-upd"}}]}"#,
            // 14: SyncSendDelete
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":14,"payload":{"id":"s-del"}}]}"#,
            // 15: AuthRequest
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":15,"payload":{"id":"ar-1"}}]}"#,
            // 16: AuthRequestResponse -> .authRequest
            #"{"type":1,"target":"ReceiveMessage","arguments":[{"type":16,"payload":{"id":"ar-2"}}]}"#,
        ]

        let wire = frames.joined(separator: sep) + sep
        let parsed = SignalRClient.parseFrames(wire)

        #expect(parsed == [
            .syncCipherUpdate(id: "c-upd"),
            .syncCipherCreate(id: "c-new"),
            .syncCipherDelete(id: "c-ldel"),
            .syncFolderDelete(id: "f-del"),
            .syncCiphers,
            .syncVault,
            .syncVault,
            .syncFolderUpdate(id: "f-new"),
            .syncFolderUpdate(id: "f-upd"),
            .syncCipherDelete(id: "c-del"),
            .syncSettings,
            .logOut,
            .syncSendCreate(id: "s-new"),
            .syncSendUpdate(id: "s-upd"),
            .syncSendDelete(id: "s-del"),
            .authRequest(id: "ar-1"),
            .authRequest(id: "ar-2"),
        ])
    }

    // MARK: - WebsiteIconFetcher Tests

    @Test("WebsiteIconFetcher defaults to disabled (privacy-first opt-in)")
    func iconFetcherDefaultsToDisabled() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let networkCalls = OSAllocatedUnfairLock<Int>(initialState: 0)
        StubURLProtocol.register(host: host) { _, _ in
            networkCalls.withLock { $0 += 1 }
            return .response(
                statusCode: 200,
                headers: ["Content-Type": "image/png"],
                body: TestFixtures.makePNG(width: 64, height: 64)
            )
        }

        let env = try ServerEnvironment(baseURL: URL(string: "https://\(host)")!)
        let fetcher = WebsiteIconFetcher(
            environment: env,
            baseConfiguration: StubURLProtocol.makeStubSessionConfiguration()
        )
        #expect(await fetcher.enabled == false)
        #expect(await fetcher.iconData(for: "github.com") == nil)
        #expect(networkCalls.withLock { $0 } == 0)
    }

    @Test("Privacy toggle disabled performs zero network requests")
    func iconFetcherPrivacyToggle() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let networkCalls = OSAllocatedUnfairLock<Int>(initialState: 0)
        StubURLProtocol.register(host: host) { _, _ in
            networkCalls.withLock { $0 += 1 }
            return .response(statusCode: 200, headers: ["Content-Type": "image/png"], body: TestFixtures.makePNG(width: 64, height: 64))
        }

        let env = try ServerEnvironment(baseURL: URL(string: "https://\(host)")!)
        let fetcher = WebsiteIconFetcher(
            environment: env,
            enabled: false,
            baseConfiguration: StubURLProtocol.makeStubSessionConfiguration()
        )

        // Verify ephemeral config even when disabled
        let cfg = await fetcher.sessionConfiguration
        #expect(cfg.httpShouldSetCookies == false)
        #expect(cfg.httpCookieAcceptPolicy == .never)
        #expect(cfg.urlCache == nil)
        #expect(cfg.urlCredentialStorage == nil)

        let disabledResult = await fetcher.iconData(for: "github.com")
        #expect(disabledResult == nil)
        #expect(networkCalls.withLock { $0 } == 0)

        // Enabling allows fetching
        await fetcher.setEnabled(true)
        let enabledResult = await fetcher.iconData(for: "github.com")
        #expect(enabledResult != nil)
        #expect(networkCalls.withLock { $0 } == 1)
    }

    @Test("Private, internal, IP-literal, and malformed hosts are blocked with zero network requests")
    func iconFetcherBlocksPrivateHosts() async throws {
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

        let blockedInputs = [
            "",
            "localhost",
            "intranet",
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.5",
            "8.8.8.8",
            "[::1]",
            "::1",
            "nas.local",
            "service.localhost",
            "wiki.internal",
            "router.lan",
            "printer.home",
            "box.home.arpa",
            "host.corp",
            "db.intranet",
            "app.localdomain",
            "site.test",
            "hidden.onion",
            "../etc/passwd",
            "github.com/../../evil",
            "github.com%2ficon",
            "http://192.168.0.1/admin",
            "https://nas.local:8443/login",
        ]

        for input in blockedInputs {
            #expect(WebsiteIconFetcher.isAllowedDomain(input) == false, "Expected blocked: \(input)")
            let data = await fetcher.iconData(for: input)
            #expect(data == nil)
        }
        #expect(networkCalls.withLock { $0 } == 0)

        // Valid public domains / URIs are allowed
        #expect(WebsiteIconFetcher.normalizedAllowedHost(from: "GitHub.com") == "github.com")
        #expect(WebsiteIconFetcher.normalizedAllowedHost(from: "https://sub.GitHub.com/login") == "sub.github.com")
    }

    @Test("Blocks invalid MIME types, SVG payloads, oversized downloads (>256KB), oversized dimensions (>1024px), and >16 frames; downsamples to <=128px")
    func iconFetcherValidatesAndSanitizesImages() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let png256 = TestFixtures.makePNG(width: 256, height: 256)
        let pngOversizedDim = TestFixtures.makePNG(width: 1025, height: 64)
        let gifTooManyFrames = TestFixtures.makeAnimatedGIF(width: 32, height: 32, frameCount: 17)
        let gifValid = TestFixtures.makeAnimatedGIF(width: 64, height: 64, frameCount: 2)
        let svgData = Data(#"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><rect width="64" height="64"/></svg>"#.utf8)

        // Direct sanitizeImageData checks
        let sanitized256 = try #require(WebsiteIconFetcher.sanitizeImageData(png256))
        let src = try #require(CGImageSourceCreateWithData(sanitized256 as CFData, nil))
        let props = try #require(CGImageSourceCopyPropertiesAtIndex(src, 0, nil) as? [CFString: Any])
        #expect((props[kCGImagePropertyPixelWidth] as? NSNumber)?.intValue == 128)
        #expect((props[kCGImagePropertyPixelHeight] as? NSNumber)?.intValue == 128)

        #expect(WebsiteIconFetcher.sanitizeImageData(pngOversizedDim) == nil)
        #expect(WebsiteIconFetcher.sanitizeImageData(gifTooManyFrames) == nil)
        // GIF is excluded from the hardened ImageIO allowlist (PNG/JPEG/WebP/ICO only).
        #expect(WebsiteIconFetcher.sanitizeImageData(gifValid) == nil)
        #expect(WebsiteIconFetcher.sanitizeImageData(svgData) == nil)

        // Wire-level MIME / SVG / chunked >256KB enforcement
        StubURLProtocol.register(host: host) { request, _ in
            let path = request.url?.path ?? ""
            if path.contains("/svgmime.com/") {
                return .response(statusCode: 200, headers: ["Content-Type": "image/svg+xml"], body: svgData)
            }
            if path.contains("/svgdisguised.com/") {
                return .response(statusCode: 200, headers: ["Content-Type": "image/png"], body: svgData)
            }
            if path.contains("/html.com/") {
                return .response(statusCode: 200, headers: ["Content-Type": "text/html"], body: Data("<html></html>".utf8))
            }
            if path.contains("/huge.com/") {
                // Deliver 300 KB across chunks without Content-Length header
                let chunk = Data(repeating: 0xAA, count: 60 * 1024)
                return .chunked(statusCode: 200, headers: ["Content-Type": "image/png"], chunks: Array(repeating: chunk, count: 5))
            }
            if path.contains("/valid.com/") {
                return .response(statusCode: 200, headers: ["Content-Type": "image/png"], body: png256)
            }
            return .response(statusCode: 404)
        }

        let env = try ServerEnvironment(baseURL: URL(string: "https://\(host)")!)
        let fetcher = WebsiteIconFetcher(
            environment: env,
            enabled: true,
            maxCacheEntries: 2,
            baseConfiguration: StubURLProtocol.makeStubSessionConfiguration()
        )

        #expect(await fetcher.iconData(for: "svgmime.com") == nil)
        #expect(await fetcher.iconData(for: "svgdisguised.com") == nil)
        #expect(await fetcher.iconData(for: "html.com") == nil)
        #expect(await fetcher.iconData(for: "huge.com") == nil)

        let validData = try #require(await fetcher.iconData(for: "valid.com"))
        let validSrc = try #require(CGImageSourceCreateWithData(validData as CFData, nil))
        let validProps = try #require(CGImageSourceCopyPropertiesAtIndex(validSrc, 0, nil) as? [CFString: Any])
        #expect((validProps[kCGImagePropertyPixelWidth] as? NSNumber)?.intValue == 128)
    }

    @Test("Bounded LRU cache evicts least recently used entries")
    func iconFetcherLRUCache() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let hits = OSAllocatedUnfairLock<[String]>(initialState: [])
        let png = TestFixtures.makePNG(width: 32, height: 32)
        StubURLProtocol.register(host: host) { request, _ in
            hits.withLock { $0.append(request.url?.path ?? "") }
            return .response(statusCode: 200, headers: ["Content-Type": "image/png"], body: png)
        }

        let env = try ServerEnvironment(baseURL: URL(string: "https://\(host)")!)
        let fetcher = WebsiteIconFetcher(
            environment: env,
            enabled: true,
            maxCacheEntries: 2,
            baseConfiguration: StubURLProtocol.makeStubSessionConfiguration()
        )

        #expect(await fetcher.iconData(for: "alpha.com") != nil)
        #expect(await fetcher.iconData(for: "beta.com") != nil)
        #expect(await fetcher.cachedCount == 2)

        // Touch alpha.com so beta.com becomes LRU
        #expect(await fetcher.iconData(for: "alpha.com") != nil)
        #expect(hits.withLock { $0.count } == 2)

        // Inserting gamma.com evicts beta.com, keeping alpha.com & gamma.com
        #expect(await fetcher.iconData(for: "gamma.com") != nil)
        #expect(await fetcher.cachedCount == 2)
        #expect(hits.withLock { $0.count } == 3)

        // alpha.com still cached (no new hit)
        #expect(await fetcher.iconData(for: "alpha.com") != nil)
        #expect(hits.withLock { $0.count } == 3)

        // beta.com was evicted -> triggers new fetch
        #expect(await fetcher.iconData(for: "beta.com") != nil)
        #expect(hits.withLock { $0.count } == 4)
    }

    @Test("True withTaskCancellationHandler per-waiter cancellation wakes immediately and cancels sole download")
    func iconFetcherWaiterCancellation() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let startedStream = AsyncStream<Void>.makeStream()
        let stoppedStream = AsyncStream<Void>.makeStream()
        let png = TestFixtures.makePNG(width: 48, height: 48)

        StubURLProtocol.register(host: host) { request, _ in
            let path = request.url?.path ?? ""
            if path.contains("/solo-cancel.com/") {
                return .suspendUntilCancelled(
                    onStart: { startedStream.continuation.yield() },
                    onStop: { stoppedStream.continuation.yield() }
                )
            }
            if path.contains("/shared-cancel.com/") {
                return .delayed(
                    nanoseconds: 150_000_000,
                    statusCode: 200,
                    headers: ["Content-Type": "image/png"],
                    body: png
                )
            }
            return .response(statusCode: 404)
        }

        let env = try ServerEnvironment(baseURL: URL(string: "https://\(host)")!)
        let fetcher = WebsiteIconFetcher(
            environment: env,
            enabled: true,
            baseConfiguration: StubURLProtocol.makeStubSessionConfiguration()
        )

        // Case 1: Sole waiter cancels -> wakes up immediately AND cancels underlying URLSessionDataTask
        let soloTask = Task {
            await fetcher.iconData(for: "solo-cancel.com")
        }
        for await _ in startedStream.stream {
            break
        }
        soloTask.cancel()
        let soloResult = await soloTask.value
        #expect(soloResult == nil)

        for await _ in stoppedStream.stream {
            break
        }

        // Case 2: Two concurrent waiters -> cancelling waiter1 wakes waiter1 immediately while waiter2 still gets the icon
        let waiter1 = Task {
            await fetcher.iconData(for: "shared-cancel.com")
        }
        let waiter2 = Task {
            await fetcher.iconData(for: "shared-cancel.com")
        }

        try await Task.sleep(for: .milliseconds(25))
        waiter1.cancel()

        let start = ContinuousClock.now
        let r1 = await waiter1.value
        let elapsedForCancelledWaiter = ContinuousClock.now - start
        #expect(r1 == nil)
        #expect(elapsedForCancelledWaiter < .milliseconds(100))

        let r2 = await waiter2.value
        #expect(r2 != nil)
    }

    @Test("SignalR JSON parser survives case-colliding keys and MessagePack handles non-zero startIndex slices")
    func signalRCaseCollisionAndMessagePackSlice() throws {
        let collidingJSON = #"{"type":1,"Type":99,"target":"ReceiveMessage","arguments":[{"type":5,"Type":0,"payload":{"id":"a","ID":"b"}}]}"# + "\u{1E}"
        let parsed = SignalRClient.parseFrames(collidingJSON)
        #expect(parsed.count <= 1)

        let payload = SignalRMessagePack.encode(.array([.uint(6)]))
        var framed = Data([0xAA, 0xBB, 0xCC])
        framed.append(UInt8(payload.count))
        framed.append(payload)
        var slice = framed.dropFirst(3)
        #expect(slice.startIndex == 3)
        let drained = try SignalRMessagePack.drainFrames(from: &slice)
        #expect(drained == [.array([.uint(6)])])
        #expect(slice.isEmpty)
    }

    @Test("SignalRClient authenticates via Authorization header without placing access_token in the WebSocket URL query string")
    func signalRUsesAuthorizationHeaderInsteadOfQueryToken() throws {
        let env = try ServerEnvironment(baseURL: URL(string: "https://vault.example.com")!)
        let client = SignalRClient(environment: env)
        let token = "tok-super-secret-signalr-123"

        let request = try client.makeWebSocketRequest(accessToken: token)
        #expect(request.url?.absoluteString == "wss://vault.example.com/notifications/hub")
        #expect(request.url?.query == nil)
        #expect(request.url?.absoluteString.contains("access_token") == false)
        #expect(request.url?.absoluteString.contains(token) == false)
        #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer \(token)")
        #expect(request.httpShouldHandleCookies == false)
    }

    @Test("WebsiteIconFetcher rejects hexadecimal and shorthand IPv4 literals")
    func iconFetcherRejectsHexAndShorthandIPv4() {
        #expect(WebsiteIconFetcher.normalizedAllowedHost(from: "http://127.0.0.0x1") == nil)
        #expect(WebsiteIconFetcher.normalizedAllowedHost(from: "http://10.0.0.0x1") == nil)
        #expect(WebsiteIconFetcher.normalizedAllowedHost(from: "http://0x7f000001") == nil)
        #expect(WebsiteIconFetcher.normalizedAllowedHost(from: "http://127.1") == nil)
        #expect(WebsiteIconFetcher.normalizedAllowedHost(from: "https://github.com") == "github.com")
    }
}
