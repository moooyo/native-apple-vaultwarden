import Foundation
import VaultPrimitives

/// Short-lived scoped upload grant published by the host app into the shared Data Protection
/// Keychain so the hybrid AutoFill extension can immediately upload newly created passkeys,
/// saved passwords, or `signCount` updates directly to Vaultwarden without EVER holding the
/// account's OAuth refresh token or 2FA remembered-device secret.
public struct AutoFillUploadGrant: Codable, Sendable, Equatable {
    public let apiBaseURL: URL
    public let accessToken: String
    public let expiresAt: Date

    public init(apiBaseURL: URL, accessToken: String, expiresAt: Date) {
        self.apiBaseURL = apiBaseURL
        self.accessToken = accessToken
        self.expiresAt = expiresAt
    }

    public func isUsable(at now: Date = Date()) -> Bool {
        !accessToken.isEmpty && expiresAt.timeIntervalSince(now) > 5
    }
}

/// Shared-Keychain store for short-lived AutoFill upload grants.
public actor AutoFillUploadGrantStore {
    private static let keyPrefix = "ov.af.upload-grant."
    private let keychain: KeychainBridge

    public init(keychain: KeychainBridge) {
        self.keychain = keychain
    }

    public func publish(_ grant: AutoFillUploadGrant, accountID: String) async {
        guard !accountID.isEmpty, let data = try? JSONEncoder().encode(grant) else { return }
        try? await keychain.setSecret(data, account: Self.keyPrefix + accountID)
    }

    public func loadValid(accountID: String, at now: Date = Date()) async -> AutoFillUploadGrant? {
        guard !accountID.isEmpty,
              let data = (try? await keychain.getSecret(account: Self.keyPrefix + accountID)) ?? nil,
              let grant = try? JSONDecoder().decode(AutoFillUploadGrant.self, from: data),
              grant.isUsable(at: now) else {
            return nil
        }
        return grant
    }

    public func clear(accountID: String) async {
        guard !accountID.isEmpty else { return }
        try? await keychain.removeSecret(account: Self.keyPrefix + accountID)
    }
}

/// Seam for best-effort direct Vaultwarden cipher upload from the hybrid AutoFill extension.
///
/// Returning `nil` or throwing causes `VaultReader` to fall back seamlessly to the already-queued
/// SQLite `outbox_mutations` row (zero data loss, zero duplicate writes).
public protocol AutoFillDirectUploader: Sendable {
    func createCipher(_ request: CipherRequest, accountID: String) async -> CipherResponse?
    func updateCipher(id: String, request: CipherRequest, accountID: String) async -> CipherResponse?
}

/// Strict delegate rejecting all HTTP 3xx redirects, non-server-trust challenges, and caching
/// so Bearer tokens and E2EE cipher payloads can never be redirected to an unintended host.
private final class DirectUploadSessionDelegate: NSObject, URLSessionDataDelegate, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(
        _: URLSession,
        task _: URLSessionTask,
        willPerformHTTPRedirection _: HTTPURLResponse,
        newRequest _: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }

    func urlSession(
        _: URLSession,
        task _: URLSessionTask,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.performDefaultHandling, nil)
    }

    func urlSession(
        _: URLSession,
        dataTask _: URLSessionDataTask,
        willCacheResponse _: CachedURLResponse,
        completionHandler: @escaping (CachedURLResponse?) -> Void
    ) {
        completionHandler(nil)
    }
}

/// Zero-dependency direct Vaultwarden uploader using an ephemeral, redirect-blocking `URLSession`
/// with a strict 2.5-second timeout so AutoFill UI never stalls when offline or behind a slow VPN.
public final class URLSessionAutoFillDirectUploader: AutoFillDirectUploader, Sendable {
    private let grantStore: AutoFillUploadGrantStore
    private let timeoutSeconds: TimeInterval
    private let session: URLSession

    public init(
        grantStore: AutoFillUploadGrantStore,
        timeoutSeconds: TimeInterval = 2.5,
        sessionConfiguration: URLSessionConfiguration? = nil
    ) {
        self.grantStore = grantStore
        self.timeoutSeconds = timeoutSeconds
        let config = sessionConfiguration ?? .ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieAcceptPolicy = .never
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = timeoutSeconds
        config.timeoutIntervalForResource = timeoutSeconds
        self.session = URLSession(configuration: config, delegate: DirectUploadSessionDelegate(), delegateQueue: nil)
    }

    deinit {
        session.invalidateAndCancel()
    }

    public func createCipher(_ request: CipherRequest, accountID: String) async -> CipherResponse? {
        await send(method: "POST", path: "ciphers", body: request, accountID: accountID)
    }

    public func updateCipher(id: String, request: CipherRequest, accountID: String) async -> CipherResponse? {
        guard !id.isEmpty,
              !id.contains("/"),
              !id.contains(".."),
              let encodedID = id.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) else {
            return nil
        }
        return await send(method: "PUT", path: "ciphers/\(encodedID)", body: request, accountID: accountID)
    }

    /// Validates that direct upload targets use `https://`, or `http://` strictly on loopback.
    package static func isAllowedUploadURL(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased(),
              let host = url.host?.lowercased(),
              !host.isEmpty else {
            return false
        }
        if scheme == "https" { return true }
        if scheme == "http" {
            return host == "localhost" || host == "127.0.0.1" || host == "::1"
        }
        return false
    }

    private func send(
        method: String,
        path: String,
        body: CipherRequest,
        accountID: String
    ) async -> CipherResponse? {
        guard let grant = await grantStore.loadValid(accountID: accountID) else { return nil }
        guard let url = URL(string: path, relativeTo: normalizedAPIBase(grant.apiBaseURL))?.absoluteURL,
              Self.isAllowedUploadURL(url) else {
            return nil
        }
        guard let encoded = try? BitwardenJSON.encoder().encode(body) else { return nil }

        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeoutSeconds)
        req.httpMethod = method
        req.httpBody = encoded
        req.httpShouldHandleCookies = false
        req.setValue("Bearer \(grant.accessToken)", forHTTPHeaderField: "Authorization")
        req.setValue("application/json; charset=utf-8", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.setValue("OpenVault-AutoFill", forHTTPHeaderField: "Bitwarden-Client-Name")
        req.setValue("2026.12.0", forHTTPHeaderField: "Bitwarden-Client-Version")

        guard let (data, response) = try? await session.data(for: req),
              let http = response as? HTTPURLResponse,
              (200..<300).contains(http.statusCode),
              let decoded = try? BitwardenJSON.decoder().decode(CipherResponse.self, from: data) else {
            return nil
        }
        return decoded
    }

    private func normalizedAPIBase(_ url: URL) -> URL {
        url.absoluteString.hasSuffix("/") ? url : url.appendingPathComponent("")
    }
}
