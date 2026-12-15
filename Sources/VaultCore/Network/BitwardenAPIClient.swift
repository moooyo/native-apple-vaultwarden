#if canImport(Darwin)
import Darwin
#endif
import Dispatch
import Foundation
import os
import VaultPrimitives

/// Complete Bitwarden / Vaultwarden REST API client routing every authenticated request
/// through `AuthMiddleware` (proactive refresh, single-flight 401 retry, ABA lease fencing)
/// and `HTTPTransport` (ephemeral session, zero cookies, redirect blocking, path validation).
public final class BitwardenAPIClient: Sendable {
    static let unauthenticatedMaximumResponseBytes = HTTPTransport.defaultUploadMaximumResponseBytes

    /// Payloads larger than 64 KiB (and all `SyncResponse` payloads) are decoded on a
    /// non-cooperative concurrent queue so large JSON parses never stall Swift's cooperative pool.
    private static let decodingOffloadThresholdBytes = 64 * 1024

    /// Maximum `Retry-After` delay (seconds) honored automatically for a single idempotent-GET retry.
    static let maxRetryAfterBackoffSeconds: TimeInterval = 5.0

    private static let decodingQueue = DispatchQueue(
        label: "dev.moooyo.openvault.network.json-decode",
        qos: .userInitiated,
        attributes: .concurrent
    )

    private static let stagingQueue = DispatchQueue(
        label: "dev.moooyo.openvault.network.multipart-staging",
        qos: .utility
    )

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
        lease: AccountSessionLease,
        isCipherCreate: Bool = false,
        allowRetryOn401: Bool = true,
        allowRetryOn429: Bool = false
    ) async throws -> Response {
        let data = try await withBounded429Retry(enabled: allowRetryOn429) {
            let transport = self.transport
            let handler = self.currentRefreshHandler()
            return try await self.authMiddleware.executeAuthenticated(
                accountID: accountID,
                expectedLease: lease,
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
        lease: AccountSessionLease,
        allowRetryOn429: Bool = true
    ) async throws -> [Element] {
        let envelope: ListResponse<Element> = try await performAuthenticatedJSON(
            url: url,
            method: "GET",
            accountID: accountID,
            lease: lease,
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
        lease: AccountSessionLease,
        allowRetryOn401: Bool = true
    ) async throws {
        let transport = self.transport
        let handler = self.currentRefreshHandler()
        _ = try await authMiddleware.executeAuthenticated(
            accountID: accountID,
            expectedLease: lease,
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
        lease: AccountSessionLease,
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
            expectedLease: lease,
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

    /// Executes an idempotent read with at most one bounded retry when the server responds
    /// with HTTP 429 and a `Retry-After` delay within `maxRetryAfterBackoffSeconds`.
    /// Non-idempotent writes (`enabled: false`) never sleep or retry.
    func withBounded429Retry<T: Sendable>(
        enabled: Bool,
        operation: () async throws -> T
    ) async throws -> T {
        guard enabled else {
            return try await operation()
        }
        do {
            return try await operation()
        } catch NetworkingError.httpStatus(429, _, let delay?)
            where delay >= 0 && delay <= Self.maxRetryAfterBackoffSeconds {
            if delay > 0 {
                do {
                    try await Task.sleep(for: .seconds(delay))
                } catch {
                    throw NetworkingError.cancelled
                }
            }
            if Task.isCancelled {
                throw NetworkingError.cancelled
            }
            return try await operation()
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
        request.setValue("2025.12.0", forHTTPHeaderField: "Bitwarden-Client-Version")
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
    /// onto a dedicated concurrent `DispatchQueue` so large parses never occupy Swift's
    /// cooperative thread pool.
    func decodeJSON<T: Decodable & Sendable>(_ type: T.Type, from data: Data) async throws -> T {
        let preserveSyncScopes = (T.self == SyncResponse.self)
        if preserveSyncScopes || data.count > Self.decodingOffloadThresholdBytes {
            return try await withCheckedThrowingContinuation { continuation in
                Self.decodingQueue.async {
                    do {
                        let decoded = try BitwardenJSON
                            .decoder(preservingSyncScopes: preserveSyncScopes)
                            .decode(T.self, from: data)
                        continuation.resume(returning: decoded)
                    } catch {
                        continuation.resume(throwing: NetworkingError.decodingFailed(String(describing: error)))
                    }
                }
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
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
        if let date = formatter.date(from: raw) {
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

    /// Stages a multipart upload body off Swift's cooperative thread pool inside a dedicated
    /// `<tmp>/openvault-multipart-staging/` directory using `O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY`
    /// (`0o600`, `FileProtectionType.complete` on iOS, and `isExcludedFromBackup = true`).
    static func writeMultipartTempFile(
        from fileURL: URL,
        boundary: String,
        fileName: String = "data"
    ) async throws -> URL {
        let cancelFlag = OSAllocatedUnfairLock<Bool>(initialState: Task.isCancelled)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                Self.stagingQueue.async {
                    do {
                        let stagedURL = try Self.writeMultipartTempFileSync(
                            from: fileURL,
                            boundary: boundary,
                            fileName: fileName,
                            isCancelled: { cancelFlag.withLock { $0 } }
                        )
                        continuation.resume(returning: stagedURL)
                    } catch {
                        continuation.resume(throwing: error)
                    }
                }
            }
        } onCancel: {
            cancelFlag.withLock { $0 = true }
        }
    }

    private static func writeMultipartTempFileSync(
        from fileURL: URL,
        boundary: String,
        fileName: String,
        isCancelled: () -> Bool
    ) throws -> URL {
        if isCancelled() {
            throw NetworkingError.cancelled
        }

        let fm = FileManager.default
        let stagingDir = fm.temporaryDirectory
            .appendingPathComponent("openvault-multipart-staging", isDirectory: true)
            .standardizedFileURL
        try prepareStagingDirectory(stagingDir)

        let tempURL = stagingDir
            .appendingPathComponent("openvault-upload-\(UUID().uuidString).multipart")
            .standardizedFileURL

        var committed = false
        defer {
            if !committed {
                try? fm.removeItem(at: tempURL)
            }
        }

        #if canImport(Darwin)
        let outFD = Darwin.open(
            tempURL.path,
            O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY,
            mode_t(0o600)
        )
        guard outFD >= 0 else {
            throw NetworkingError.encodingFailed("Unable to create temporary multipart upload file (errno \(errno)).")
        }
        var outClosed = false
        defer {
            if !outClosed {
                _ = Darwin.close(outFD)
            }
        }
        guard Darwin.fchmod(outFD, mode_t(0o600)) == 0 else {
            throw NetworkingError.encodingFailed("Unable to set permissions on temporary multipart file (errno \(errno)).")
        }
        applyStagingFileAttributes(at: tempURL)

        let inFD = Darwin.open(fileURL.path, O_RDONLY)
        guard inFD >= 0 else {
            throw NetworkingError.encodingFailed("Unable to open upload source file (errno \(errno)).")
        }
        defer { _ = Darwin.close(inFD) }

        let safeFileName = sanitizeMultipartFileName(fileName)
        let header = "--\(boundary)\r\nContent-Disposition: form-data; name=\"data\"; filename=\"\(safeFileName)\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        try writeAll(Data(header.utf8), toFD: outFD, isCancelled: isCancelled)

        let chunkSize = 64 * 1024
        let rawBuffer = UnsafeMutableRawBufferPointer.allocate(
            byteCount: chunkSize,
            alignment: MemoryLayout<UInt64>.alignment
        )
        defer { rawBuffer.deallocate() }

        guard let base = rawBuffer.baseAddress else {
            throw NetworkingError.encodingFailed("Failed to allocate multipart staging buffer.")
        }

        while true {
            if isCancelled() {
                throw NetworkingError.cancelled
            }
            let bytesRead = Darwin.read(inFD, base, chunkSize)
            if bytesRead < 0 {
                if errno == EINTR { continue }
                throw NetworkingError.encodingFailed("Failed reading upload source file (errno \(errno)).")
            }
            if bytesRead == 0 {
                break
            }
            try writeAll(
                UnsafeRawBufferPointer(start: base, count: bytesRead),
                toFD: outFD,
                isCancelled: isCancelled
            )
        }

        let footer = "\r\n--\(boundary)--\r\n"
        try writeAll(Data(footer.utf8), toFD: outFD, isCancelled: isCancelled)

        guard Darwin.close(outFD) == 0 else {
            outClosed = true
            throw NetworkingError.encodingFailed("Failed closing temporary multipart file (errno \(errno)).")
        }
        outClosed = true
        #else
        guard fm.createFile(
            atPath: tempURL.path,
            contents: nil,
            attributes: [.posixPermissions: NSNumber(value: Int16(0o600))]
        ) else {
            throw NetworkingError.encodingFailed("Unable to create temporary multipart upload file.")
        }
        let output = try FileHandle(forWritingTo: tempURL)
        defer { try? output.close() }
        let input = try FileHandle(forReadingFrom: fileURL)
        defer { try? input.close() }

        let safeFileName = sanitizeMultipartFileName(fileName)
        let header = "--\(boundary)\r\nContent-Disposition: form-data; name=\"data\"; filename=\"\(safeFileName)\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        try output.write(contentsOf: Data(header.utf8))
        while true {
            if isCancelled() { throw NetworkingError.cancelled }
            guard let chunk = try input.read(upToCount: 64 * 1024), !chunk.isEmpty else { break }
            try output.write(contentsOf: chunk)
        }
        let footer = "\r\n--\(boundary)--\r\n"
        try output.write(contentsOf: Data(footer.utf8))
        #endif

        committed = true
        return tempURL
    }

    private static func sanitizeMultipartFileName(_ fileName: String) -> String {
        fileName
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: "\n", with: "")
    }

    private static func prepareStagingDirectory(_ directoryURL: URL) throws {
        let fm = FileManager.default
        if !fm.fileExists(atPath: directoryURL.path) {
            var attrs: [FileAttributeKey: Any] = [.posixPermissions: NSNumber(value: Int16(0o700))]
            #if os(iOS)
            attrs[.protectionKey] = FileProtectionType.complete
            #endif
            do {
                try fm.createDirectory(at: directoryURL, withIntermediateDirectories: true, attributes: attrs)
            } catch {
                throw NetworkingError.encodingFailed("Unable to create multipart staging directory: \(error.localizedDescription)")
            }
        }
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var mutableURL = directoryURL
        try? mutableURL.setResourceValues(values)
    }

    private static func applyStagingFileAttributes(at url: URL) {
        var attrs: [FileAttributeKey: Any] = [.posixPermissions: NSNumber(value: Int16(0o600))]
        #if os(iOS)
        attrs[.protectionKey] = FileProtectionType.complete
        #endif
        try? FileManager.default.setAttributes(attrs, ofItemAtPath: url.path)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var mutableURL = url
        try? mutableURL.setResourceValues(values)
    }

    #if canImport(Darwin)
    private static func writeAll(
        _ data: Data,
        toFD fd: Int32,
        isCancelled: () -> Bool
    ) throws {
        try data.withUnsafeBytes { raw in
            try writeAll(raw, toFD: fd, isCancelled: isCancelled)
        }
    }

    private static func writeAll(
        _ buffer: UnsafeRawBufferPointer,
        toFD fd: Int32,
        isCancelled: () -> Bool
    ) throws {
        guard let base = buffer.baseAddress, !buffer.isEmpty else { return }
        var offset = 0
        while offset < buffer.count {
            if isCancelled() {
                throw NetworkingError.cancelled
            }
            let written = Darwin.write(fd, base.advanced(by: offset), buffer.count - offset)
            if written < 0 {
                if errno == EINTR { continue }
                throw NetworkingError.encodingFailed("Failed writing temporary multipart upload file (errno \(errno)).")
            }
            guard written > 0 else {
                throw NetworkingError.encodingFailed("Unexpected zero-byte write to temporary multipart upload file.")
            }
            offset += written
        }
    }
    #endif
}
