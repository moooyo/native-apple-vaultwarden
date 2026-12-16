import Darwin
import Foundation
import os
import VaultPrimitives

/// Complete Bitwarden / Vaultwarden REST API client routing every authenticated request
/// through `AuthMiddleware` (proactive refresh, single-flight 401 retry, ABA lease fencing)
/// and `HTTPTransport` (ephemeral session, zero cookies, redirect blocking, path validation).
public final class BitwardenAPIClient: Sendable {
    static let unauthenticatedMaximumResponseBytes = HTTPTransport.defaultUploadMaximumResponseBytes

    /// Payloads larger than 64 KiB (and all `SyncResponse` payloads) are decoded on
    /// `NonCooperativeWorkerPool.shared` so large JSON parses never stall Swift's cooperative pool.
    private static let decodingOffloadThresholdBytes = 64 * 1024

    /// Maximum `Retry-After` delay (seconds) honored automatically for a single idempotent-GET retry.
    static let maxRetryAfterBackoffSeconds: TimeInterval = 5.0

    public let environment: ServerEnvironment
    public let transport: HTTPTransport
    public let authMiddleware: AuthMiddleware
    private let refreshHandlerLock: OSAllocatedUnfairLock<TokenRefreshHandler?>

    public init(
        environment: ServerEnvironment,
        transport: HTTPTransport? = nil,
        authMiddleware: AuthMiddleware = AuthMiddleware(),
        refreshHandler: TokenRefreshHandler? = nil
    ) {
        self.environment = environment
        self.transport = transport ?? HTTPTransport(environment: environment)
        self.authMiddleware = authMiddleware
        self.refreshHandlerLock = OSAllocatedUnfairLock(initialState: refreshHandler)
    }

    /// Updates the token refresh handler used by authenticated endpoints.
    public func setRefreshHandler(_ handler: @escaping TokenRefreshHandler) {
        refreshHandlerLock.withLock { $0 = handler }
    }

    /// Explicitly invalidates the underlying `URLSession` and cancels all in-flight requests
    /// (for example on sign-out or Homelab TLS configuration rotation).
    public func invalidateAndCancel() {
        transport.invalidateAndCancel()
    }

    private func currentRefreshHandler() -> TokenRefreshHandler {
        if let handler = refreshHandlerLock.withLock({ $0 }) {
            return handler
        }
        return { @Sendable _, _ in
            throw NetworkingError.accessTokenUnavailable
        }
    }

    // MARK: - Authenticated Execution Helpers

    func performAuthenticatedJSON<Response: Decodable & Sendable>(
        url: URL,
        method: String,
        body: Data? = nil,
        accountID: String,
        generation: UInt64,
        isCipherCreate: Bool = false,
        allowRetryOn401: Bool = true,
        allowRetryOn429: Bool = false
    ) async throws -> Response {
        let data = try await withBounded429Retry(enabled: allowRetryOn429) {
            let transport = self.transport
            let handler = self.currentRefreshHandler()
            return try await self.authMiddleware.executeAuthenticated(
                accountID: accountID,
                generation: generation,
                allowRetryOn401: allowRetryOn401,
                refreshHandler: handler
            ) { bearer in
                var request = Self.buildRequest(
                    url: url,
                    method: method,
                    contentType: body != nil ? "application/json" : nil,
                    body: body
                )
                request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
                let (data, response) = try await transport.perform(request, isCipherCreate: isCipherCreate)
                try Self.checkHTTPStatus(response, data: data)
                return data
            }
        }
        return try await decodeJSON(Response.self, from: data)
    }

    func performAuthenticatedList<Element: Decodable & Sendable>(
        url: URL,
        accountID: String,
        generation: UInt64,
        allowRetryOn429: Bool = true
    ) async throws -> [Element] {
        let envelope: ListResponse<Element> = try await performAuthenticatedJSON(
            url: url,
            method: "GET",
            accountID: accountID,
            generation: generation,
            allowRetryOn429: allowRetryOn429
        )
        if let token = envelope.continuationToken, !token.isEmpty {
            throw NetworkingError.paginationUnsupported
        }
        return envelope.data
    }

    func performAuthenticatedVoid(
        url: URL,
        method: String,
        body: Data? = nil,
        accountID: String,
        generation: UInt64,
        allowRetryOn401: Bool = true
    ) async throws {
        let transport = self.transport
        let handler = self.currentRefreshHandler()
        _ = try await authMiddleware.executeAuthenticated(
            accountID: accountID,
            generation: generation,
            allowRetryOn401: allowRetryOn401,
            refreshHandler: handler
        ) { bearer in
            var request = Self.buildRequest(
                url: url,
                method: method,
                contentType: body != nil ? "application/json" : nil,
                body: body
            )
            request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
            let (data, response) = try await transport.perform(request)
            try Self.checkHTTPStatus(response, data: data)
        }
    }

    func performAuthenticatedMultipartUpload(
        url: URL,
        fileURL: URL,
        fileName: String = "data",
        accountID: String,
        generation: UInt64,
        allowRetryOn401: Bool = false
    ) async throws {
        let boundary = "OpenVault-\(UUID().uuidString)"
        let multipartURL = try await Self.writeMultipartTempFile(
            from: fileURL,
            boundary: boundary,
            fileName: fileName
        )
        defer {
            try? FileManager.default.removeItem(at: multipartURL)
        }

        let transport = self.transport
        let handler = self.currentRefreshHandler()
        _ = try await authMiddleware.executeAuthenticated(
            accountID: accountID,
            generation: generation,
            allowRetryOn401: allowRetryOn401,
            refreshHandler: handler
        ) { bearer in
            var request = Self.buildRequest(
                url: url,
                method: "POST",
                contentType: "multipart/form-data; boundary=\(boundary)"
            )
            request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
            let (data, response) = try await transport.uploadFile(request, fileURL: multipartURL)
            try Self.checkHTTPStatus(response, data: data)
        }
    }

    /// Executes an idempotent read with bounded retries on HTTP 429 (`Retry-After <= 5s`) and
    /// transient homelab reverse-proxy gateway errors (`502`/`503`/`504`) using short backoff.
    /// Non-idempotent writes (`enabled: false`) never sleep or retry.
    func withBounded429Retry<T: Sendable>(
        enabled: Bool,
        operation: () async throws -> T
    ) async throws -> T {
        guard enabled else {
            return try await operation()
        }
        let gatewayBackoffsMS: [UInt64] = [200, 500]
        var gatewayAttempt = 0
        var retried429 = false

        while true {
            do {
                return try await operation()
            } catch NetworkingError.httpStatus(429, _, let delay?)
                where !retried429 && delay >= 0 && delay <= Self.maxRetryAfterBackoffSeconds {
                retried429 = true
                if delay > 0 {
                    do { try await Task.sleep(for: .seconds(delay)) }
                    catch { throw NetworkingError.cancelled }
                }
                if Task.isCancelled { throw NetworkingError.cancelled }
            } catch NetworkingError.httpStatus(let code, _, _)
                where (code == 502 || code == 503 || code == 504) && gatewayAttempt < gatewayBackoffsMS.count {
                let backoff = gatewayBackoffsMS[gatewayAttempt]
                gatewayAttempt += 1
                do { try await Task.sleep(for: .milliseconds(backoff)) }
                catch { throw NetworkingError.cancelled }
                if Task.isCancelled { throw NetworkingError.cancelled }
            }
        }
    }

    // MARK: - Request / Response Utilities

    func makeRequest(
        url: URL,
        method: String,
        contentType: String? = nil,
        body: Data? = nil
    ) -> URLRequest {
        Self.buildRequest(
            url: url,
            method: method,
            contentType: contentType,
            body: body
        )
    }

    static func buildRequest(
        url: URL,
        method: String,
        contentType: String? = nil,
        body: Data? = nil
    ) -> URLRequest {
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.httpShouldHandleCookies = false
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        #if os(iOS)
        request.setValue("mobile", forHTTPHeaderField: "Bitwarden-Client-Name")
        #else
        request.setValue("desktop", forHTTPHeaderField: "Bitwarden-Client-Name")
        #endif
        request.setValue("2026.12.0", forHTTPHeaderField: "Bitwarden-Client-Version")
        if let contentType {
            request.setValue(contentType, forHTTPHeaderField: "Content-Type")
        }
        request.httpBody = body
        return request
    }

    func encodeJSON<T: Encodable>(_ value: T) throws -> Data {
        do {
            return try BitwardenJSON.encoder().encode(value)
        } catch {
            throw NetworkingError.encodingFailed(String(describing: error))
        }
    }

    /// Decodes JSON responses, offloading `SyncResponse` and payloads larger than 64 KiB
    /// onto `NonCooperativeWorkerPool.shared` so large parses never occupy Swift's
    /// cooperative thread pool.
    func decodeJSON<T: Decodable & Sendable>(_ type: T.Type, from data: Data) async throws -> T {
        let preserveSyncScopes = (T.self == SyncResponse.self)
        if preserveSyncScopes || data.count > Self.decodingOffloadThresholdBytes {
            do {
                return try await NonCooperativeWorkerPool.shared.run {
                    do {
                        return try BitwardenJSON
                            .decoder(preservingSyncScopes: preserveSyncScopes)
                            .decode(T.self, from: data)
                    } catch {
                        throw NetworkingError.decodingFailed(String(describing: error))
                    }
                }
            } catch is CancellationError {
                throw NetworkingError.cancelled
            }
        }

        do {
            return try BitwardenJSON.decoder(preservingSyncScopes: false).decode(T.self, from: data)
        } catch {
            throw NetworkingError.decodingFailed(String(describing: error))
        }
    }

    func validateHTTPStatus(
        _ response: HTTPURLResponse,
        data: Data,
        parseTwoFactorChallenge: Bool = false,
        treatInvalidGrantAsUnauthorized: Bool = false
    ) throws {
        try Self.checkHTTPStatus(
            response,
            data: data,
            parseTwoFactorChallenge: parseTwoFactorChallenge,
            treatInvalidGrantAsUnauthorized: treatInvalidGrantAsUnauthorized
        )
    }

    static func checkHTTPStatus(
        _ response: HTTPURLResponse,
        data: Data,
        parseTwoFactorChallenge: Bool = false,
        treatInvalidGrantAsUnauthorized: Bool = false
    ) throws {
        let status = response.statusCode
        if (200...299).contains(status) {
            return
        }

        if parseTwoFactorChallenge,
           status == 400,
           let twoFactorError = parseTwoFactorError(from: data) {
            throw twoFactorError
        }

        let extractedMessage = extractErrorMessage(from: data)
        if status == 401 {
            throw NetworkingError.unauthorized(message: extractedMessage)
        }

        if treatInvalidGrantAsUnauthorized,
           status == 400,
           isInvalidGrantError(from: data) {
            throw NetworkingError.unauthorized(message: extractedMessage)
        }

        let retryAfter = parseRetryAfter(from: response)
        throw NetworkingError.httpStatus(status, message: extractedMessage, retryAfter: retryAfter)
    }

    private static func parseTwoFactorError(from data: Data) -> NetworkingError? {
        guard !data.isEmpty,
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        let folded = Dictionary(
            json.map { ($0.key.lowercased(), $0.value) },
            uniquingKeysWith: { first, _ in first }
        )
        guard let rawProviders = folded["twofactorproviders"] as? [Any], !rawProviders.isEmpty else {
            return nil
        }

        var providers: [TwoFactorProvider] = []
        for entry in rawProviders {
            if let intVal = entry as? Int, let provider = TwoFactorProvider(rawValue: intVal) {
                providers.append(provider)
            } else if let strVal = entry as? String,
                      let intVal = Int(strVal),
                      let provider = TwoFactorProvider(rawValue: intVal) {
                providers.append(provider)
            }
        }
        guard !providers.isEmpty else { return nil }

        var details: [String: String] = [:]
        if let providers2 = folded["twofactorproviders2"] as? [String: Any] {
            for (providerKey, rawValue) in providers2 {
                // Preserve the full WebAuthn (`"7"`) challenge payload intact so nested
                // `allowCredentials` arrays and provider-scoped keys are never lost or clobbered.
                if providerKey == String(TwoFactorProvider.webAuthn.rawValue),
                   let jsonPayload = stringifyJSONValue(rawValue) {
                    details[WebAuthnTwoFactorChallenge.rawPayloadDetailKey] = jsonPayload
                }
                if let dict = rawValue as? [String: Any] {
                    for (k, v) in dict {
                        if let str = stringifyJSONValue(v) {
                            details[k] = str
                        }
                    }
                } else if let str = stringifyJSONValue(rawValue) {
                    details[providerKey] = str
                }
            }
        }

        return .twoFactorRequired(providers: providers, details: details)
    }

    private static func stringifyJSONValue(_ value: Any) -> String? {
        if value is NSNull { return nil }
        if let str = value as? String { return str }
        if let num = value as? NSNumber { return num.stringValue }
        if JSONSerialization.isValidJSONObject(value),
           let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]),
           let encoded = String(data: data, encoding: .utf8) {
            return encoded
        }
        return nil
    }

    private static func isInvalidGrantError(from data: Data) -> Bool {
        guard !data.isEmpty,
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return false
        }
        let folded = Dictionary(
            json.map { ($0.key.lowercased(), $0.value) },
            uniquingKeysWith: { first, _ in first }
        )
        return (folded["error"] as? String)?.lowercased() == "invalid_grant"
    }

    private static func extractErrorMessage(from data: Data) -> String? {
        guard !data.isEmpty else { return nil }
        if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            let folded = Dictionary(
                json.map { ($0.key.lowercased(), $0.value) },
                uniquingKeysWith: { first, _ in first }
            )
            if let errorModel = folded["errormodel"] as? [String: Any] {
                let modelFolded = Dictionary(
                    errorModel.map { ($0.key.lowercased(), $0.value) },
                    uniquingKeysWith: { first, _ in first }
                )
                if let msg = modelFolded["message"] as? String, !msg.isEmpty {
                    return msg
                }
            }
            for key in ["message", "error_description", "exceptionmessage", "error"] {
                if let msg = folded[key] as? String, !msg.isEmpty {
                    return msg
                }
            }
        }
        return nil
    }

    private static let retryAfterDateLock = NSLock()
    private static let retryAfterDateFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
        return formatter
    }()

    static func parseRetryAfter(from response: HTTPURLResponse) -> TimeInterval? {
        guard let raw = response.value(forHTTPHeaderField: "Retry-After")?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return nil
        }
        if let seconds = TimeInterval(raw) {
            guard seconds.isFinite, seconds >= 0 else {
                return nil
            }
            return seconds
        }
        retryAfterDateLock.lock()
        let parsed = retryAfterDateFormatter.date(from: raw)
        retryAfterDateLock.unlock()
        if let date = parsed {
            return max(0, date.timeIntervalSinceNow)
        }
        return nil
    }

    static func clientID(for device: DeviceMetadata) -> String {
        device.type == DeviceMetadata.DeviceType.iOS ? "mobile" : "desktop"
    }

    private static let formURLEncodeAllowed: CharacterSet = {
        var set = CharacterSet.alphanumerics
        set.insert(charactersIn: "-._~")
        return set
    }()

    static func formURLEncoded(_ fields: [(String, String)]) -> Data {
        let encoded = fields.map { key, value in
            let k = key.addingPercentEncoding(withAllowedCharacters: formURLEncodeAllowed) ?? key
            let v = value.addingPercentEncoding(withAllowedCharacters: formURLEncodeAllowed) ?? value
            return "\(k)=\(v)"
        }.joined(separator: "&")
        return Data(encoded.utf8)
    }

    /// Stages a multipart upload body off Swift's cooperative thread pool inside `<tmp>/openvault-multipart-staging/`.
    static func writeMultipartTempFile(
        from fileURL: URL,
        boundary: String,
        fileName: String = "data"
    ) async throws -> URL {
        do {
            return try await NonCooperativeWorkerPool.shared.run { context in
                let fm = FileManager.default
                let stagingDir = fm.temporaryDirectory
                    .appendingPathComponent("openvault-multipart-staging", isDirectory: true)
                try fm.createDirectory(
                    at: stagingDir,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: NSNumber(value: Int16(0o700))]
                )

                let tempURL = stagingDir.appendingPathComponent("openvault-upload-\(UUID().uuidString).multipart")
                var committed = false
                defer { if !committed { try? fm.removeItem(at: tempURL) } }

                var attrs: [FileAttributeKey: Any] = [.posixPermissions: NSNumber(value: Int16(0o600))]
                #if os(iOS)
                attrs[.protectionKey] = FileProtectionType.complete
                #endif
                guard fm.createFile(atPath: tempURL.path, contents: nil, attributes: attrs) else {
                    throw NetworkingError.encodingFailed("Unable to create temporary multipart upload file.")
                }
                var mutableURL = tempURL
                var res = URLResourceValues()
                res.isExcludedFromBackup = true
                try? mutableURL.setResourceValues(res)

                let input = try FileHandle(forReadingFrom: fileURL)
                defer { try? input.close() }
                let output = try FileHandle(forWritingTo: tempURL)
                defer { try? output.close() }

                let safeFileName = fileName
                    .replacingOccurrences(of: "\\", with: "\\\\")
                    .replacingOccurrences(of: "\"", with: "\\\"")
                    .replacingOccurrences(of: "\r", with: "")
                    .replacingOccurrences(of: "\n", with: "")
                let header = "--\(boundary)\r\nContent-Disposition: form-data; name=\"data\"; filename=\"\(safeFileName)\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                try output.write(contentsOf: Data(header.utf8))

                while let chunk = try input.read(upToCount: 64 * 1024), !chunk.isEmpty {
                    if context.isCancelled { throw NetworkingError.cancelled }
                    try output.write(contentsOf: chunk)
                }

                try output.write(contentsOf: Data("\r\n--\(boundary)--\r\n".utf8))
                committed = true
                return tempURL
            }
        } catch is CancellationError {
            throw NetworkingError.cancelled
        } catch let netError as NetworkingError {
            throw netError
        } catch {
            throw NetworkingError.encodingFailed("Failed staging multipart upload file: \(error.localizedDescription)")
        }
    }
}
