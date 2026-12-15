import Foundation
import os

/// Strict `URLSession` delegate enforcing zero redirects, zero caching, default system TLS
/// trust evaluation, and cancellation of all other authentication challenges.
public final class DirectHTTPDelegate: NSObject, URLSessionTaskDelegate, URLSessionDataDelegate, Sendable {
    private struct State: @unchecked Sendable {
        var redirectWasBlocked = false
        var task: URLSessionTask?
    }

    private let state = OSAllocatedUnfairLock(initialState: State())
    private let onTaskCreated: (@Sendable (URLSessionTask) -> Void)?

    public var redirectWasBlocked: Bool {
        state.withLock { $0.redirectWasBlocked }
    }

    public override init() {
        self.onTaskCreated = nil
        super.init()
    }

    init(onTaskCreated: @escaping @Sendable (URLSessionTask) -> Void) {
        self.onTaskCreated = onTaskCreated
        super.init()
    }

    func takeCreatedTask() -> URLSessionTask? {
        state.withLock { state in
            let task = state.task
            state.task = nil
            return task
        }
    }

    public func urlSession(_ session: URLSession, didCreateTask task: URLSessionTask) {
        state.withLock { $0.task = task }
        onTaskCreated?(task)
    }

    // MARK: - Redirect & Cache Blocking

    public func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        state.withLock { $0.redirectWasBlocked = true }
        completionHandler(nil)
    }

    public func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        willCacheResponse proposedResponse: CachedURLResponse,
        completionHandler: @escaping @Sendable (CachedURLResponse?) -> Void
    ) {
        completionHandler(nil)
    }

    // MARK: - TLS Trust & Auth Challenge Handling

    public func urlSession(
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
}

/// Hardened ephemeral HTTP transport with strict redirect blocking, zero cookie/cache persistence,
/// optional custom HTTP headers (e.g. Cloudflare Access), streaming response byte caps,
/// streaming file uploads, and non-idempotent cipher create classification.
public final class HTTPTransport: Sendable {
    /// Default upper bound (64 MiB) on buffered HTTP response bodies.
    public static let defaultMaximumResponseBytes = 64 * 1024 * 1024

    /// Default upper bound (4 MiB) on buffered HTTP response bodies for file uploads
    /// and small unauthenticated metadata endpoints.
    public static let defaultUploadMaximumResponseBytes = 4 * 1024 * 1024

    private struct LifecycleState: @unchecked Sendable {
        var isInvalidated = false
        var activeTasks: [ObjectIdentifier: URLSessionTask] = [:]
    }

    private static let maxInitialBufferCapacity = 4 * 1024 * 1024
    private static let downloadChunkBytes = 64 * 1024
    private static let responseTooLargeError = NetworkingError.transport(
        code: -1,
        description: "Response exceeded maximum allowed size."
    )

    public let customHeaders: [String: String]
    private let session: URLSession
    private let lifecycleLock = OSAllocatedUnfairLock<LifecycleState>(initialState: LifecycleState())

    /// Exposes a snapshot of the session's active `URLSessionConfiguration` for verification.
    public var sessionConfiguration: URLSessionConfiguration {
        session.configuration
    }

    /// Creates an ephemeral `HTTPTransport`.
    ///
    /// - Parameters:
    ///   - customHeaders: Optional sanitized custom HTTP headers injected onto outgoing requests.
    ///   - baseConfiguration: Optional configuration (e.g. with `protocolClasses` for unit testing).
    ///     Ephemeral security invariants (no cookies, no cache, no credential storage) are always enforced.
    public init(
        customHeaders: [String: String] = [:],
        baseConfiguration: URLSessionConfiguration? = nil
    ) {
        self.customHeaders = ServerEnvironment.sanitizeCustomHeaders(customHeaders)
        let config = Self.makeEphemeralConfiguration(basedOn: baseConfiguration)
        // Every request attaches its own `DirectHTTPDelegate` via the async `delegate:` parameter,
        // so a redundant session-level delegate is unnecessary.
        self.session = URLSession(configuration: config, delegate: nil, delegateQueue: nil)
    }

    /// Convenience initializer adopting custom header settings from `environment`.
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

    /// Explicitly marks the transport invalidated and cancels all in-flight requests.
    public func invalidateAndCancel() {
        let tasksToCancel = lifecycleLock.withLock { state -> [URLSessionTask] in
            state.isInvalidated = true
            let tasks = Array(state.activeTasks.values)
            state.activeTasks.removeAll()
            return tasks
        }
        for task in tasksToCancel {
            task.cancel()
        }
        session.getAllTasks { tasks in
            for task in tasks {
                task.cancel()
            }
        }
    }

    private func prepareRequest(
        _ request: URLRequest,
        applyCustomHeaders: Bool
    ) throws -> (URLRequest, URL) {
        guard let expectedURL = request.url else {
            throw NetworkingError.invalidServerURL
        }
        if Task.isCancelled || lifecycleLock.withLock({ $0.isInvalidated }) {
            throw NetworkingError.cancelled
        }
        var sanitizedRequest = request
        sanitizedRequest.httpShouldHandleCookies = false
        sanitizedRequest.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        if applyCustomHeaders {
            ServerEnvironment.applySanitizedCustomHeaders(customHeaders, to: &sanitizedRequest)
        }
        return (sanitizedRequest, expectedURL)
    }

    private func makeTaskDelegate() -> DirectHTTPDelegate {
        DirectHTTPDelegate { [weak self] task in
            self?.registerTask(task)
        }
    }

    private func registerTask(_ task: URLSessionTask) {
        let shouldCancel = lifecycleLock.withLock { state -> Bool in
            if state.isInvalidated {
                return true
            }
            state.activeTasks[ObjectIdentifier(task)] = task
            return false
        }
        if shouldCancel {
            task.cancel()
        }
    }

    private func unregisterTask(_ task: URLSessionTask) {
        lifecycleLock.withLock { state in
            _ = state.activeTasks.removeValue(forKey: ObjectIdentifier(task))
        }
    }

    /// Builds a hardened `.ephemeral` `URLSessionConfiguration` that never persists cookies,
    /// HTTP cache entries, or URL credentials.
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

    /// Executes an HTTP request with redirect blocking, streaming response byte cap enforcement,
    /// and strict error classification.
    ///
    /// When `isCipherCreate` is `true`, transport failures that occur after a connection may have
    /// transmitted the request body are classified as `NetworkingError.cipherCreateUnconfirmed`
    /// rather than retried blindly, preventing duplicate vault items.
    public func perform(
        _ request: URLRequest,
        isCipherCreate: Bool = false,
        maximumResponseBytes: Int = HTTPTransport.defaultMaximumResponseBytes
    ) async throws -> (Data, HTTPURLResponse) {
        let (sanitizedRequest, expectedURL) = try prepareRequest(request, applyCustomHeaders: true)
        let limit = max(0, maximumResponseBytes)

        return try await streamBytes(
            sanitizedRequest,
            expectedURL: expectedURL,
            isCipherCreate: isCipherCreate,
            limit: limit
        ) { asyncBytes, httpResponse in
            var buffer = Data()
            if httpResponse.expectedContentLength > 0 {
                let expected = Int(clamping: httpResponse.expectedContentLength)
                buffer.reserveCapacity(min(expected, min(limit, Self.maxInitialBufferCapacity)))
            }

            for try await byte in asyncBytes {
                if buffer.count >= limit {
                    throw Self.responseTooLargeError
                }
                buffer.append(byte)
            }
            return (buffer, httpResponse)
        }
    }

    /// Streams a file from disk as the request body without buffering the full file in memory,
    /// while capping the buffered response body to `maximumResponseBytes`.
    /// Set `applyCustomHeaders` to `false` for external third-party upload targets (such as Azure
    /// Blob Storage) so private reverse-proxy headers are never leaked cross-origin.
    public func uploadFile(
        _ request: URLRequest,
        fileURL: URL,
        applyCustomHeaders: Bool = true,
        maximumResponseBytes: Int = HTTPTransport.defaultUploadMaximumResponseBytes
    ) async throws -> (Data, HTTPURLResponse) {
        let (sanitizedRequest, expectedURL) = try prepareRequest(
            request,
            applyCustomHeaders: applyCustomHeaders
        )
        let limit = max(0, maximumResponseBytes)
        let delegate = makeTaskDelegate()
        defer {
            if let task = delegate.takeCreatedTask() {
                unregisterTask(task)
            }
        }

        do {
            let (data, response) = try await session.upload(
                for: sanitizedRequest,
                fromFile: fileURL,
                delegate: delegate
            )
            let httpResponse = try Self.validateResponse(
                response,
                expectedURL: expectedURL,
                taskDelegate: delegate
            )
            if response.expectedContentLength > Int64(limit) || data.count > limit {
                throw Self.responseTooLargeError
            }
            return (data, httpResponse)
        } catch let error as NetworkingError {
            throw error
        } catch {
            throw Self.mapTransportError(
                error,
                isCipherCreate: false,
                taskDelegate: delegate
            )
        }
    }

    /// Streams an HTTP response body directly to `destinationURL` on disk without buffering the
    /// full payload in memory, enforcing redirect blocking, optional same-origin custom headers,
    /// and a strict `maximumResponseBytes` ceiling.
    public func downloadToFile(
        _ request: URLRequest,
        destinationURL: URL,
        applyCustomHeaders: Bool = true,
        maximumResponseBytes: Int
    ) async throws -> HTTPURLResponse {
        let (sanitizedRequest, expectedURL) = try prepareRequest(
            request,
            applyCustomHeaders: applyCustomHeaders
        )
        let limit = max(0, maximumResponseBytes)

        let outputHandle: FileHandle
        do {
            outputHandle = try FileHandle(forWritingTo: destinationURL)
            try outputHandle.truncate(atOffset: 0)
        } catch {
            throw NetworkingError.transport(
                code: -1,
                description: "Unable to open destination file for download: \(error.localizedDescription)"
            )
        }
        defer { try? outputHandle.close() }

        return try await streamBytes(
            sanitizedRequest,
            expectedURL: expectedURL,
            isCipherCreate: false,
            limit: limit
        ) { asyncBytes, httpResponse in
            var chunk = Data()
            chunk.reserveCapacity(min(limit, Self.downloadChunkBytes))
            var bytesWritten = 0

            func flushChunk() throws {
                guard !chunk.isEmpty else { return }
                do {
                    try outputHandle.write(contentsOf: chunk)
                } catch {
                    throw NetworkingError.transport(
                        code: -1,
                        description: "Unable to write downloaded response chunk: \(error.localizedDescription)"
                    )
                }
                chunk.removeAll(keepingCapacity: true)
            }

            for try await byte in asyncBytes {
                if bytesWritten >= limit {
                    throw Self.responseTooLargeError
                }
                chunk.append(byte)
                bytesWritten += 1
                if chunk.count >= Self.downloadChunkBytes {
                    try flushChunk()
                }
            }
            try flushChunk()
            return httpResponse
        }
    }

    private func streamBytes<Result>(
        _ request: URLRequest,
        expectedURL: URL,
        isCipherCreate: Bool,
        limit: Int,
        consume: (URLSession.AsyncBytes, HTTPURLResponse) async throws -> Result
    ) async throws -> Result {
        let delegate = makeTaskDelegate()
        defer {
            if let task = delegate.takeCreatedTask() {
                unregisterTask(task)
            }
        }

        do {
            let (asyncBytes, response) = try await session.bytes(for: request, delegate: delegate)
            var completed = false
            defer {
                if !completed {
                    asyncBytes.task.cancel()
                }
            }

            let httpResponse = try Self.validateResponse(
                response,
                expectedURL: expectedURL,
                taskDelegate: delegate
            )
            if response.expectedContentLength > Int64(limit) {
                throw Self.responseTooLargeError
            }

            let result = try await consume(asyncBytes, httpResponse)
            completed = true
            return result
        } catch let error as NetworkingError {
            throw error
        } catch {
            throw Self.mapTransportError(
                error,
                isCipherCreate: isCipherCreate,
                taskDelegate: delegate
            )
        }
    }

    // MARK: - Response Validation & Error Classification

    private static func validateResponse(
        _ response: URLResponse,
        expectedURL: URL,
        taskDelegate: DirectHTTPDelegate
    ) throws -> HTTPURLResponse {
        if taskDelegate.redirectWasBlocked {
            throw NetworkingError.redirectBlocked
        }
        guard let httpResponse = response as? HTTPURLResponse else {
            throw NetworkingError.transport(code: -1, description: "Non-HTTP response received.")
        }
        if (300...399).contains(httpResponse.statusCode) {
            throw NetworkingError.redirectBlocked
        }
        guard httpResponse.url == expectedURL else {
            throw NetworkingError.redirectBlocked
        }
        return httpResponse
    }

    private static func mapTransportError(
        _ error: Error,
        isCipherCreate: Bool,
        taskDelegate: DirectHTTPDelegate
    ) -> NetworkingError {
        if taskDelegate.redirectWasBlocked {
            return .redirectBlocked
        }
        if error is CancellationError {
            return .cancelled
        }

        if let urlError = error as? URLError {
            if urlError.code == .cancelled {
                return .cancelled
            }

            // Definitely pre-connect offline conditions (request was never transmitted).
            switch urlError.code {
            case .notConnectedToInternet,
                 .dataNotAllowed,
                 .internationalRoamingOff,
                 .callIsActive:
                return .offline
            default:
                break
            }

            // Definitely pre-connect DNS / TCP / TLS handshake failures (safe to retry even for cipher create).
            if Self.isDefinitePreConnectURLErrorCode(urlError.errorCode) {
                return .transport(code: urlError.errorCode, description: urlError.localizedDescription)
            }

            // Ambiguous / post-connect failures (timedOut, networkConnectionLost, badServerResponse,
            // cannotParseResponse, zeroByteResource, etc.).
            if isCipherCreate {
                return .cipherCreateUnconfirmed
            }

            return .transport(code: urlError.errorCode, description: urlError.localizedDescription)
        }

        if isCipherCreate {
            return .cipherCreateUnconfirmed
        }

        let nsError = error as NSError
        return .transport(code: nsError.code, description: nsError.localizedDescription)
    }

    /// Returns `true` strictly for `URLError` codes that fail before any HTTP request bytes
    /// can reach the remote server (DNS, TCP connect, or TLS handshake).
    public static func isDefinitePreConnectURLErrorCode(_ rawCode: Int) -> Bool {
        switch URLError.Code(rawValue: rawCode) {
        case .badURL,
             .unsupportedURL,
             .cannotFindHost,
             .dnsLookupFailed,
             .cannotConnectToHost,
             .secureConnectionFailed,
             .serverCertificateHasBadDate,
             .serverCertificateUntrusted,
             .serverCertificateHasUnknownRoot,
             .serverCertificateNotYetValid,
             .clientCertificateRejected,
             .clientCertificateRequired,
             .appTransportSecurityRequiresSecureConnection:
            return true
        default:
            return false
        }
    }
}
