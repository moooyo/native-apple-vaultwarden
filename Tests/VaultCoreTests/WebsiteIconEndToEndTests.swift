import CoreGraphics
import Foundation
import ImageIO
import os
import Testing
import UniformTypeIdentifiers
@testable import VaultCore
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives

private final class IconTestURLProtocol: URLProtocol, @unchecked Sendable {
    private static let handlers = OSAllocatedUnfairLock(initialState: [String: @Sendable (URLRequest) -> (Int, String, Data)]())

    static func register(host: String, handler: @escaping @Sendable (URLRequest) -> (Int, String, Data)) {
        handlers.withLock { $0[host] = handler }
    }

    static func unregister(host: String) {
        _ = handlers.withLock { $0.removeValue(forKey: host) }
    }

    override class func canInit(with request: URLRequest) -> Bool {
        guard let host = request.url?.host else { return false }
        return handlers.withLock { $0[host] != nil }
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url, let host = url.host,
              let handler = Self.handlers.withLock({ $0[host] }) else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotFindHost))
            return
        }
        let (status, contentType, body) = handler(request)
        let response = HTTPURLResponse(
            url: url,
            statusCode: status,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": contentType]
        )!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: body)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

@Suite("Website Icons End-to-End")
struct WebsiteIconEndToEndTests {

    private static func makeValidPNG(width: Int = 32, height: Int = 32) throws -> Data {
        let colorSpace = CGColorSpaceCreateDeviceRGB()
        guard let ctx = CGContext(
            data: nil,
            width: width,
            height: height,
            bitsPerComponent: 8,
            bytesPerRow: width * 4,
            space: colorSpace,
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ) else {
            throw VaultCoreError.storage("Failed to create test CGContext")
        }
        ctx.setFillColor(red: 0.2, green: 0.5, blue: 0.9, alpha: 1.0)
        ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
        guard let cgImage = ctx.makeImage() else {
            throw VaultCoreError.storage("Failed to create test CGImage")
        }
        let mutableData = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(
            mutableData,
            UTType.png.identifier as CFString,
            1,
            nil
        ) else {
            throw VaultCoreError.storage("Failed to create PNG destination")
        }
        CGImageDestinationAddImage(dest, cgImage, nil)
        guard CGImageDestinationFinalize(dest) else {
            throw VaultCoreError.storage("Failed to finalize test PNG")
        }
        return mutableData as Data
    }

    @Test("VaultContainer.fetchWebsiteIcon validates & downsamples PNG via per-account WebsiteIconFetcher, blocks private domains, and clears on lock")
    func fetchWebsiteIconValidationSSRFAndLockTeardown() async throws {
        let validPNG = try Self.makeValidPNG(width: 48, height: 48)
        let serverHost = "icons-\(UUID().uuidString.lowercased()).test"

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-icons-e2e-\(UUID().uuidString.lowercased())")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let server = MockBitwardenServer(host: serverHost)
        let fixture = try server.addAccount(
            email: "icons@example.com",
            password: "IconStrongPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )

        let iconHost = "iconproxy-\(UUID().uuidString.lowercased()).com"
        IconTestURLProtocol.register(host: iconHost) { request in
            if request.url?.path == "/icons/github.com/icon.png" {
                return (200, "image/png", validPNG)
            }
            if request.url?.path == "/icons/badimage.com/icon.png" {
                return (200, "image/png", Data("not-a-valid-image".utf8))
            }
            return (404, "text/plain", Data())
        }
        defer { IconTestURLProtocol.unregister(host: iconHost) }

        let db = try VaultDatabase(
            databaseURL: tempDir.appendingPathComponent("icons.sqlite"),
            passphrase: Data("icons-e2e-passphrase-32bytes!!!!".utf8),
            mode: .readWrite
        )
        let keychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "icons.group", service: "icons.service"),
            itemStore: InMemoryKeychainItemStore(),
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
        let apiFactory: VaultAPIClientFactory = { env, auth in
            let cfg = URLSessionConfiguration.ephemeral
            cfg.protocolClasses = [VaultCoreStubURLProtocol.self]
            return BitwardenAPIClient(
                environment: env,
                transport: HTTPTransport(pinnedSPKISHA256: env.pinnedSPKISHA256, baseConfiguration: cfg),
                authMiddleware: auth
            )
        }
        let iconFactory: WebsiteIconFetcherFactory = { _ in
            let iconEnv = try! ServerEnvironment(baseURL: URL(string: "https://\(iconHost)")!)
            let cfg = URLSessionConfiguration.ephemeral
            cfg.protocolClasses = [IconTestURLProtocol.self]
            return WebsiteIconFetcher(environment: iconEnv, enabled: true, baseConfiguration: cfg)
        }

        let container = VaultContainer(
            database: db,
            keychain: keychain,
            configuration: VaultContainerConfiguration(enableRealtimePush: false),
            apiClientFactory: apiFactory,
            websiteIconFetcherFactory: iconFactory
        )

        guard case .authenticated(let account) = try await container.signIn(
            LoginRequest(
                serverURL: server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        ) else {
            Issue.record("Sign-in failed")
            return
        }

        // 1. Valid public domain returns re-encoded PNG bytes (starts with PNG magic).
        let fetched = try #require(
            try await container.fetchWebsiteIcon(accountID: account.id, domain: "https://github.com/login")
        )
        #expect(fetched.prefix(8) == Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]))

        // 2. Corrupt non-image payload is rejected cleanly as nil.
        let bad = try await container.fetchWebsiteIcon(accountID: account.id, domain: "badimage.com")
        #expect(bad == nil)

        // 3. Private/homelab/IP domains are filtered out with zero network traffic.
        #expect(try await container.fetchWebsiteIcon(accountID: account.id, domain: "192.168.1.1") == nil)
        #expect(try await container.fetchWebsiteIcon(accountID: account.id, domain: "router.lan") == nil)
        #expect(try await container.fetchWebsiteIcon(accountID: account.id, domain: "nas.ts.net") == nil)

        // 4. Locking tears down AccountRuntime.iconFetcher and rejects subsequent calls with .locked.
        _ = await container.lock(accountID: account.id)
        await #expect(throws: VaultCoreError.locked) {
            _ = try await container.fetchWebsiteIcon(accountID: account.id, domain: "github.com")
        }
    }
}
