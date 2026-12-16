import Foundation
import os

/// Per-request `URLSessionTaskDelegate` / `URLSessionDataDelegate` that blocks all HTTP redirects,
/// disables response caching, and cancels non-server-trust authentication challenges.
final class DirectHTTPDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let redirectBlocked = OSAllocatedUnfairLock<Bool>(initialState: false)

    var didBlockRedirect: Bool {
        redirectBlocked.withLock { $0 }
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        redirectBlocked.withLock { $0 = true }
        completionHandler(nil)
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust {
            completionHandler(.performDefaultHandling, nil)
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        willCacheResponse proposedResponse: CachedURLResponse,
        completionHandler: @escaping @Sendable (CachedURLResponse?) -> Void
    ) {
        completionHandler(nil)
    }
}

/// Hardened ephemeral `URLSession` wrapper enforcing zero cookies, zero HTTP cache,
/// strict redirect blocking, response size caps, and origin-scoped custom headers.
public final class HTTPTransport: Sendable {
    public static let defaultMaximumResponseBytes = 50 * 1024 * 1024
    public static let defaultUploadMaximumResponseBytes = 4 * 1024 * 1024
    private static let responseTooLargeError = NetworkingError.transport(
        code: -1,
        description: "Response exceeded maximum allowed size."
    )

    public let customHeaders: [String: String]
    private let session: URLSession
    private let invalidated = OSAllocatedUnfairLock<Bool>(initialState: false)

    public var sessionConfiguration: URLSessionConfiguration {
        session.configuration
    }

    public init(
        customHeaders: [String: String] = [:],
        baseConfiguration: URLSessionConfiguration? = nil
    ) {
        self.customHeaders = ServerEnvironment.sanitizeCustomHeaders(customHeaders)
        let config = Self.makeEphemeralConfiguration(basedOn: baseConfiguration)
        self.session = URLSession(configuration: config)
    }

    public convenience init(
        environment: ServerEnvironment,
        baseConfiguration: URLSessionConfiguration? = nil
    ) {
        self.init(customHeaders: environment.customHeaders, baseConfiguration: baseConfiguration)
    }

    deinit {
        session.finishTasksAndInvalidate()
    }

    public func invalidateAndCancel() {
        invalidated.withLock { $0 = true }
        session.invalidateAndCancel()
    }

    public static func makeEphemeralConfiguration(
        basedOn base: URLSessionConfiguration? = nil
    ) -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        if let base {
            config.protocolClasses = base.protocolClasses
            config.httpAdditionalHeaders = base.httpAdditionalHeaders
            config.timeoutIntervalForRequest = base.timeoutIntervalForRequest
            config.timeoutIntervalForResource = base.timeoutIntervalForResource
        } else {
            config.timeoutIntervalForRequest = 30
            config.timeoutIntervalForResource = 120
        }
        config.httpShouldSetCookies = false
        config.httpCookieAcceptPolicy = .never
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.urlCredentialStorage = nil
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.waitsForConnectivity = false
        return config
    }

    // MARK: - Requests

    public func perform(
        _ request: URLRequest,
        isCipherCreate: Bool = false,
        maximumResponseBytes: Int = HTTPTransport.defaultMaximumResponseBytes
    ) async throws -> (Data, HTTPURLResponse) {
        let (sanitized, expectedURL) = try prepareRequest(request, applyCustomHeaders: true)
        let delegate = DirectHTTPDelegate()
        let limit = max(0, maximumResponseBytes)

        do {
            let (bytes, response) = try await session.bytes(for: sanitized, delegate: delegate)
            let http = try Self.validateResponse(response, expectedURL: expectedURL, delegate: delegate)
            if http.expectedContentLength > 0 && Int64(limit) < http.expectedContentLength {
                throw Self.responseTooLargeError
            }
            var data = Data()
            if http.expectedContentLength > 0 {
                data.reserveCapacity(min(Int(http.expectedContentLength), min(limit, 1024 * 1024)))
            }
            for try await byte in bytes {
                if data.count >= limit {
                    throw Self.responseTooLargeError
                }
                data.append(byte)
            }
            return (data, http)
        } catch let netError as NetworkingError {
            throw netError
        } catch {
            throw Self.mapTransportError(error, isCipherCreate: isCipherCreate, delegate: delegate)
        }
    }

    public func uploadFile(
        _ request: URLRequest,
        fileURL: URL,
        applyCustomHeaders: Bool = true,
        maximumResponseBytes: Int = HTTPTransport.defaultUploadMaximumResponseBytes
    ) async throws -> (Data, HTTPURLResponse) {
        let (sanitized, expectedURL) = try prepareRequest(request, applyCustomHeaders: applyCustomHeaders)
        let delegate = DirectHTTPDelegate()
        let limit = max(0, maximumResponseBytes)

        do {
            let (data, response) = try await session.upload(for: sanitized, fromFile: fileURL, delegate: delegate)
            let http = try Self.validateResponse(response, expectedURL: expectedURL, delegate: delegate)
            guard data.count <= limit else {
                throw Self.responseTooLargeError
            }
            return (data, http)
        } catch let netError as NetworkingError {
            throw netError
        } catch {
            throw Self.mapTransportError(error, isCipherCreate: false, delegate: delegate)
        }
    }

    public func downloadToFile(
        _ request: URLRequest,
        destinationURL: URL,
        applyCustomHeaders: Bool = true,
        maximumResponseBytes: Int
    ) async throws -> HTTPURLResponse {
        let (sanitized, expectedURL) = try prepareRequest(request, applyCustomHeaders: applyCustomHeaders)
        let delegate = DirectHTTPDelegate()
        let limit = max(0, maximumResponseBytes)

        let output: FileHandle
        do {
            output = try FileHandle(forWritingTo: destinationURL)
            try output.truncate(atOffset: 0)
        } catch {
            throw NetworkingError.transport(code: -1, description: "Unable to open download destination: \(error.localizedDescription)")
        }
        defer { try? output.close() }

        do {
            let (bytes, response) = try await session.bytes(for: sanitized, delegate: delegate)
            let http = try Self.validateResponse(response, expectedURL: expectedURL, delegate: delegate)
            if http.expectedContentLength > 0 && Int64(limit) < http.expectedContentLength {
                throw Self.responseTooLargeError
            }
            var total = 0
            var chunk = Data()
            chunk.reserveCapacity(64 * 1024)
            for try await byte in bytes {
                total += 1
                if total > limit {
                    throw Self.responseTooLargeError
                }
                chunk.append(byte)
                if chunk.count >= 64 * 1024 {
                    try output.write(contentsOf: chunk)
                    chunk.removeAll(keepingCapacity: true)
                }
            }
            if !chunk.isEmpty {
                try output.write(contentsOf: chunk)
            }
            return http
        } catch let netError as NetworkingError {
            throw netError
        } catch {
            throw Self.mapTransportError(error, isCipherCreate: false, delegate: delegate)
        }
    }

    // MARK: - Helpers

    private func prepareRequest(
        _ request: URLRequest,
        applyCustomHeaders: Bool
    ) throws -> (URLRequest, URL) {
        guard let expectedURL = request.url else {
            throw NetworkingError.invalidServerURL
        }
        if Task.isCancelled || invalidated.withLock({ $0 }) {
            throw NetworkingError.cancelled
        }
        var sanitized = request
        sanitized.httpShouldHandleCookies = false
        sanitized.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        if applyCustomHeaders {
            ServerEnvironment.applySanitizedCustomHeaders(customHeaders, to: &sanitized)
        }
        return (sanitized, expectedURL)
    }

    private static func validateResponse(
        _ response: URLResponse,
        expectedURL: URL,
        delegate: DirectHTTPDelegate
    ) throws -> HTTPURLResponse {
        if delegate.didBlockRedirect {
            throw NetworkingError.redirectBlocked
        }
        guard let http = response as? HTTPURLResponse else {
            throw NetworkingError.transport(code: -1, description: "Non-HTTP response received.")
        }
        if (300...399).contains(http.statusCode) || http.url != expectedURL {
            throw NetworkingError.redirectBlocked
        }
        return http
    }

    private static func mapTransportError(
        _ error: Error,
        isCipherCreate: Bool,
        delegate: DirectHTTPDelegate
    ) -> NetworkingError {
        if delegate.didBlockRedirect { return .redirectBlocked }
        if error is CancellationError { return .cancelled }
        if let urlError = error as? URLError {
            if urlError.code == .cancelled { return .cancelled }
            switch urlError.code {
            case .notConnectedToInternet, .dataNotAllowed, .internationalRoamingOff, .callIsActive:
                return .offline
            default:
                break
            }
            if isDefinitePreConnectURLErrorCode(urlError.errorCode) {
                return .transport(code: urlError.errorCode, description: urlError.localizedDescription)
            }
            if isCipherCreate { return .cipherCreateUnconfirmed }
            return .transport(code: urlError.errorCode, description: urlError.localizedDescription)
        }
        if isCipherCreate { return .cipherCreateUnconfirmed }
        let nsError = error as NSError
        return .transport(code: nsError.code, description: nsError.localizedDescription)
    }

    public static func isDefinitePreConnectURLErrorCode(_ rawCode: Int) -> Bool {
        switch URLError.Code(rawValue: rawCode) {
        case .badURL, .unsupportedURL, .cannotFindHost, .dnsLookupFailed, .cannotConnectToHost,
             .secureConnectionFailed, .serverCertificateHasBadDate, .serverCertificateUntrusted,
             .serverCertificateHasUnknownRoot, .serverCertificateNotYetValid,
             .clientCertificateRejected, .clientCertificateRequired,
             .appTransportSecurityRequiresSecureConnection:
            return true
        default:
            return false
        }
    }
}
