import Foundation
import os

/// Per-request `URLSession` delegate blocking all redirects, disabling response caching,
/// enforcing standard system TLS trust, and cancelling oversized transfers mid-stream.
class DirectHTTPDelegate: NSObject, URLSessionDataDelegate, URLSessionDownloadDelegate, @unchecked Sendable {
    private struct State {
        var didBlockRedirect = false
        var didExceedLimit = false
        var receivedBytes: Int64 = 0
    }

    private let state = OSAllocatedUnfairLock<State>(initialState: State())
    private let maximumResponseBytes: Int64
    private let progressHandler: (@Sendable (Int64, Int64?) -> Void)?

    init(
        maximumResponseBytes: Int,
        onProgress: (@Sendable (Int64, Int64?) -> Void)? = nil
    ) {
        self.maximumResponseBytes = Int64(max(0, maximumResponseBytes))
        self.progressHandler = onProgress
        super.init()
    }

    var didBlockRedirect: Bool { state.withLock { $0.didBlockRedirect } }
    var didExceedLimit: Bool { state.withLock { $0.didExceedLimit } }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        state.withLock { $0.didBlockRedirect = true }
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
        didReceive response: URLResponse,
        completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void
    ) {
        if response.expectedContentLength > maximumResponseBytes {
            state.withLock { $0.didExceedLimit = true }
            completionHandler(.cancel)
            return
        }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        let exceeded = state.withLock { s -> Bool in
            s.receivedBytes += Int64(data.count)
            if s.receivedBytes > maximumResponseBytes {
                s.didExceedLimit = true
                return true
            }
            return false
        }
        if exceeded {
            dataTask.cancel()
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

    func urlSession(
        _ session: URLSession,
        downloadTask: URLSessionDownloadTask,
        didWriteData bytesWritten: Int64,
        totalBytesWritten: Int64,
        totalBytesExpectedToWrite: Int64
    ) {
        if totalBytesWritten > maximumResponseBytes
            || (totalBytesExpectedToWrite > 0 && totalBytesExpectedToWrite > maximumResponseBytes) {
            state.withLock { $0.didExceedLimit = true }
            downloadTask.cancel()
            return
        }
        let expected: Int64? = totalBytesExpectedToWrite > 0 ? totalBytesExpectedToWrite : nil
        progressHandler?(totalBytesWritten, expected)
    }

    func urlSession(
        _ session: URLSession,
        downloadTask: URLSessionDownloadTask,
        didFinishDownloadingTo location: URL
    ) {}
}

/// Ephemeral `URLSession` wrapper enforcing zero cookies, zero HTTP cache, strict redirect
/// blocking, mid-stream response size caps, and origin-scoped custom headers.
public final class HTTPTransport: Sendable {
    public static let defaultMaximumResponseBytes = 50 * 1024 * 1024
    public static let defaultUploadMaximumResponseBytes = 4 * 1024 * 1024
    static let responseTooLargeError = NetworkingError.transport(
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
        self.init(
            customHeaders: environment.customHeaders,
            baseConfiguration: baseConfiguration
        )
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
        let limit = max(0, maximumResponseBytes)
        let delegate = DirectHTTPDelegate(maximumResponseBytes: limit)

        do {
            let (data, response) = try await session.data(for: sanitized, delegate: delegate)
            let http = try Self.validateResponse(response, expectedURL: expectedURL, delegate: delegate)
            guard !delegate.didExceedLimit, data.count <= limit else {
                throw Self.responseTooLargeError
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
        let limit = max(0, maximumResponseBytes)
        let delegate = DirectHTTPDelegate(maximumResponseBytes: limit)

        do {
            let (data, response) = try await session.upload(for: sanitized, fromFile: fileURL, delegate: delegate)
            let http = try Self.validateResponse(response, expectedURL: expectedURL, delegate: delegate)
            guard !delegate.didExceedLimit, data.count <= limit else {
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
        maximumResponseBytes: Int,
        onProgress: (@Sendable (Int64, Int64?) -> Void)? = nil
    ) async throws -> HTTPURLResponse {
        let (sanitized, expectedURL) = try prepareRequest(request, applyCustomHeaders: applyCustomHeaders)
        let limit = max(0, maximumResponseBytes)
        let delegate = DirectHTTPDelegate(maximumResponseBytes: limit, onProgress: onProgress)

        do {
            let (tempURL, response) = try await session.download(for: sanitized, delegate: delegate)
            defer { try? FileManager.default.removeItem(at: tempURL) }

            let http = try Self.validateResponse(response, expectedURL: expectedURL, delegate: delegate)
            let attrs = try FileManager.default.attributesOfItem(atPath: tempURL.path)
            let fileSize = (attrs[.size] as? NSNumber)?.int64Value ?? 0
            guard !delegate.didExceedLimit, fileSize <= Int64(limit) else {
                throw Self.responseTooLargeError
            }

            if FileManager.default.fileExists(atPath: destinationURL.path) {
                try FileManager.default.removeItem(at: destinationURL)
            }
            try FileManager.default.moveItem(at: tempURL, to: destinationURL)
            onProgress?(fileSize, http.expectedContentLength > 0 ? http.expectedContentLength : fileSize)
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

    static func validateResponse(
        _ response: URLResponse,
        expectedURL: URL,
        delegate: DirectHTTPDelegate
    ) throws -> HTTPURLResponse {
        if delegate.didBlockRedirect { throw NetworkingError.redirectBlocked }
        if delegate.didExceedLimit { throw Self.responseTooLargeError }
        guard let http = response as? HTTPURLResponse else {
            throw NetworkingError.transport(code: -1, description: "Non-HTTP response received.")
        }
        if (300...399).contains(http.statusCode) || !urlsMatchIgnoringDefaultPort(http.url, expectedURL) {
            throw NetworkingError.redirectBlocked
        }
        return http
    }

    private static func urlsMatchIgnoringDefaultPort(_ actual: URL?, _ expected: URL) -> Bool {
        guard let actual else { return false }
        if actual == expected { return true }
        guard let a = URLComponents(url: actual, resolvingAgainstBaseURL: true),
              let b = URLComponents(url: expected, resolvingAgainstBaseURL: true) else {
            return false
        }
        let aScheme = a.scheme?.lowercased()
        let bScheme = b.scheme?.lowercased()
        let defaultPort = aScheme == "https" ? 443 : (aScheme == "http" ? 80 : nil)
        return aScheme == bScheme
            && a.host?.lowercased() == b.host?.lowercased()
            && (a.port ?? defaultPort) == (b.port ?? defaultPort)
            && a.percentEncodedPath == b.percentEncodedPath
            && a.percentEncodedQuery == b.percentEncodedQuery
    }

    static func mapTransportError(
        _ error: Error,
        isCipherCreate: Bool,
        delegate: DirectHTTPDelegate
    ) -> NetworkingError {
        if delegate.didExceedLimit { return Self.responseTooLargeError }
        if delegate.didBlockRedirect { return .redirectBlocked }
        if error is CancellationError { return .cancelled }
        if let netError = error as? NetworkingError { return netError }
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
