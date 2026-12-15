import Foundation
import os

/// Strict `URLSession` delegate enforcing zero redirects, zero caching, default system TLS
/// trust evaluation, and cancellation of all other authentication challenges.
public final class DirectHTTPDelegate: NSObject, URLSessionTaskDelegate, URLSessionDataDelegate, Sendable {
    private let redirectBlockedLock = OSAllocatedUnfairLock(initialState: false)

    public var redirectWasBlocked: Bool {
        redirectBlockedLock.withLock { $0 }
    }

    public override init() {
        super.init()
    }

    // MARK: - Redirect & Cache Blocking

    public func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        redirectBlockedLock.withLock { $0 = true }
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

    public let customHeaders: [String: String]
    private let session: URLSession
    private let lifecycleLock = OSAllocatedUnfairLock<Bool>(initialState: false)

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
        // Every task attaches its own `BoundedHTTPDelegate` via `task.delegate`, so a
        // redundant session-level delegate is unnecessary.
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

    /// Explicitly invalidates the underlying `URLSession` and cancels in-flight requests.
    public func invalidateAndCancel() {
        lifecycleLock.withLock { isInvalidated in
            isInvalidated = true
        }
        session.invalidateAndCancel()
    }

    private func makeDataTask(with request: URLRequest) throws -> URLSessionDataTask {
        try lifecycleLock.withLock { isInvalidated in
            guard !isInvalidated else {
                throw NetworkingError.cancelled
            }
            return session.dataTask(with: request)
        }
    }

    private func makeUploadTask(with request: URLRequest, fromFile fileURL: URL) throws -> URLSessionUploadTask {
        try lifecycleLock.withLock { isInvalidated in
            guard !isInvalidated else {
                throw NetworkingError.cancelled
            }
            return session.uploadTask(with: request, fromFile: fileURL)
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
        guard let expectedURL = request.url else {
            throw NetworkingError.invalidServerURL
        }
        var sanitizedRequest = request
        sanitizedRequest.httpShouldHandleCookies = false
        sanitizedRequest.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        ServerEnvironment.applySanitizedCustomHeaders(customHeaders, to: &sanitizedRequest)

        let dataTask = try makeDataTask(with: sanitizedRequest)
        return try await executeBoundedTask(
            dataTask,
            expectedURL: expectedURL,
            isCipherCreate: isCipherCreate,
            maximumResponseBytes: maximumResponseBytes
        )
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
        guard let expectedURL = request.url else {
            throw NetworkingError.invalidServerURL
        }
        var sanitizedRequest = request
        sanitizedRequest.httpShouldHandleCookies = false
        sanitizedRequest.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        if applyCustomHeaders {
            ServerEnvironment.applySanitizedCustomHeaders(customHeaders, to: &sanitizedRequest)
        }

        let uploadTask = try makeUploadTask(with: sanitizedRequest, fromFile: fileURL)
        return try await executeBoundedTask(
            uploadTask,
            expectedURL: expectedURL,
            isCipherCreate: false,
            maximumResponseBytes: maximumResponseBytes
        )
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
        guard let expectedURL = request.url else {
            throw NetworkingError.invalidServerURL
        }
        guard !lifecycleLock.withLock({ $0 }) else {
            throw NetworkingError.cancelled
        }
        var sanitizedRequest = request
        sanitizedRequest.httpShouldHandleCookies = false
        sanitizedRequest.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        if applyCustomHeaders {
            ServerEnvironment.applySanitizedCustomHeaders(customHeaders, to: &sanitizedRequest)
        }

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

        let dataTask: URLSessionDataTask
        do {
            dataTask = try makeDataTask(with: sanitizedRequest)
        } catch {
            try? outputHandle.close()
            throw error
        }
        let (_, response) = try await executeBoundedTask(
            dataTask,
            expectedURL: expectedURL,
            isCipherCreate: false,
            maximumResponseBytes: maximumResponseBytes,
            outputFileHandle: outputHandle
        )
        return response
    }

    private func executeBoundedTask(
        _ task: URLSessionDataTask,
        expectedURL: URL,
        isCipherCreate: Bool,
        maximumResponseBytes: Int,
        outputFileHandle: FileHandle? = nil
    ) async throws -> (Data, HTTPURLResponse) {
        let delegate = BoundedHTTPDelegate(
            expectedURL: expectedURL,
            maximumResponseBytes: max(0, maximumResponseBytes),
            isCipherCreate: isCipherCreate,
            outputFileHandle: outputFileHandle
        )
        task.delegate = delegate

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                delegate.start(task: task, continuation: continuation)
            }
        } onCancel: {
            delegate.cancel(task: task)
        }
    }

    // MARK: - Response Validation & Error Classification

    fileprivate static func validateResponse(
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

    fileprivate static func mapTransportError(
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

// MARK: - Streaming Bounded Response Delegate

private final class BoundedHTTPDelegate: NSObject, URLSessionDataDelegate, URLSessionTaskDelegate, Sendable {
    private struct State: @unchecked Sendable {
        var continuation: CheckedContinuation<(Data, HTTPURLResponse), Error>?
        var pendingCancelContinuation: CheckedContinuation<(Data, HTTPURLResponse), Error>?
        var httpResponse: HTTPURLResponse?
        var buffer = Data()
        var bytesWritten: Int = 0
        var outputFileHandle: FileHandle?
        var activeFileWrites: Int = 0
        var finished = false
        var cancelled = false

        mutating func takeHandleToCloseIfIdle() -> FileHandle? {
            guard activeFileWrites == 0, finished || cancelled else { return nil }
            let handle = outputFileHandle
            outputFileHandle = nil
            return handle
        }
    }

    private static let maxInitialBufferCapacity = 4 * 1024 * 1024
    private static let responseTooLargeError = NetworkingError.transport(
        code: -1,
        description: "Response exceeded maximum allowed size."
    )

    private let expectedURL: URL
    private let maximumResponseBytes: Int
    private let isCipherCreate: Bool
    private let securityDelegate: DirectHTTPDelegate
    private let state: OSAllocatedUnfairLock<State>

    init(
        expectedURL: URL,
        maximumResponseBytes: Int,
        isCipherCreate: Bool,
        outputFileHandle: FileHandle? = nil
    ) {
        self.expectedURL = expectedURL
        self.maximumResponseBytes = maximumResponseBytes
        self.isCipherCreate = isCipherCreate
        self.securityDelegate = DirectHTTPDelegate()
        self.state = OSAllocatedUnfairLock(initialState: State(outputFileHandle: outputFileHandle))
        super.init()
    }

    deinit {
        let handle = state.withLock { state -> FileHandle? in
            let existing = state.outputFileHandle
            state.outputFileHandle = nil
            return existing
        }
        try? handle?.close()
    }

    func start(
        task: URLSessionDataTask,
        continuation: CheckedContinuation<(Data, HTTPURLResponse), Error>
    ) {
        let (shouldCancel, handleToClose) = state.withLock { state -> (Bool, FileHandle?) in
            if state.cancelled || state.finished {
                state.finished = true
                return (true, state.takeHandleToCloseIfIdle())
            }
            state.continuation = continuation
            return (false, nil)
        }
        try? handleToClose?.close()
        if shouldCancel {
            task.cancel()
            continuation.resume(throwing: NetworkingError.cancelled)
            return
        }
        task.resume()
    }

    func cancel(task: URLSessionDataTask) {
        let (continuationToResume, handleToClose) = state.withLock {
            state -> (CheckedContinuation<(Data, HTTPURLResponse), Error>?, FileHandle?) in
            state.cancelled = true
            let cont: CheckedContinuation<(Data, HTTPURLResponse), Error>?
            if !state.finished {
                state.finished = true
                let existing = state.continuation
                state.continuation = nil
                state.buffer.removeAll(keepingCapacity: false)
                if state.activeFileWrites > 0 {
                    // Defer resuming the cancellation continuation until in-flight file writes
                    // complete and `outputFileHandle` is closed so callers never unlink/reuse
                    // `destinationURL` mid-write.
                    state.pendingCancelContinuation = existing
                    cont = nil
                } else {
                    cont = existing
                }
            } else {
                cont = nil
            }
            return (cont, state.takeHandleToCloseIfIdle())
        }
        try? handleToClose?.close()
        task.cancel()
        continuationToResume?.resume(throwing: NetworkingError.cancelled)
    }

    private func claimContinuationForFailure() -> (CheckedContinuation<(Data, HTTPURLResponse), Error>?, FileHandle?) {
        state.withLock { state in
            let cont: CheckedContinuation<(Data, HTTPURLResponse), Error>?
            if !state.finished {
                state.finished = true
                cont = state.continuation
                state.continuation = nil
                state.buffer.removeAll(keepingCapacity: false)
            } else {
                cont = nil
            }
            return (cont, state.takeHandleToCloseIfIdle())
        }
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        securityDelegate.urlSession(
            session,
            task: task,
            willPerformHTTPRedirection: response,
            newRequest: request,
            completionHandler: completionHandler
        )
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        willCacheResponse proposedResponse: CachedURLResponse,
        completionHandler: @escaping @Sendable (CachedURLResponse?) -> Void
    ) {
        securityDelegate.urlSession(
            session,
            dataTask: dataTask,
            willCacheResponse: proposedResponse,
            completionHandler: completionHandler
        )
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        securityDelegate.urlSession(
            session,
            task: task,
            didReceive: challenge,
            completionHandler: completionHandler
        )
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        didReceive response: URLResponse,
        completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void
    ) {
        let httpResponse: HTTPURLResponse
        do {
            httpResponse = try HTTPTransport.validateResponse(
                response,
                expectedURL: expectedURL,
                taskDelegate: securityDelegate
            )
        } catch let error as NetworkingError {
            let (cont, handleToClose) = claimContinuationForFailure()
            try? handleToClose?.close()
            completionHandler(.cancel)
            cont?.resume(throwing: error)
            return
        } catch {
            let (cont, handleToClose) = claimContinuationForFailure()
            try? handleToClose?.close()
            completionHandler(.cancel)
            cont?.resume(throwing: HTTPTransport.mapTransportError(
                error,
                isCipherCreate: isCipherCreate,
                taskDelegate: securityDelegate
            ))
            return
        }

        if response.expectedContentLength > Int64(maximumResponseBytes) {
            let (cont, handleToClose) = claimContinuationForFailure()
            try? handleToClose?.close()
            completionHandler(.cancel)
            cont?.resume(throwing: Self.responseTooLargeError)
            return
        }

        let shouldAllow = state.withLock { state -> Bool in
            guard !state.cancelled, !state.finished else { return false }
            state.httpResponse = httpResponse
            if state.outputFileHandle == nil, response.expectedContentLength > 0 {
                let expected = Int(clamping: response.expectedContentLength)
                let capacity = min(expected, min(maximumResponseBytes, Self.maxInitialBufferCapacity))
                state.buffer.reserveCapacity(capacity)
            }
            return true
        }

        if shouldAllow {
            completionHandler(.allow)
        } else {
            let (cont, handleToClose) = claimContinuationForFailure()
            try? handleToClose?.close()
            completionHandler(.cancel)
            cont?.resume(throwing: NetworkingError.cancelled)
        }
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        didReceive data: Data
    ) {
        enum Action {
            case none
            case fail(CheckedContinuation<(Data, HTTPURLResponse), Error>, Error, FileHandle?)
            case writeToFile(FileHandle)
        }

        let action: Action = state.withLock { state in
            guard !state.cancelled, !state.finished, state.httpResponse != nil else {
                return .none
            }
            if let handle = state.outputFileHandle {
                if data.count > maximumResponseBytes - state.bytesWritten {
                    state.finished = true
                    let cont = state.continuation
                    state.continuation = nil
                    let handleToClose = state.takeHandleToCloseIfIdle()
                    return cont.map { .fail($0, Self.responseTooLargeError, handleToClose) } ?? .none
                }
                state.bytesWritten += data.count
                if data.isEmpty { return .none }
                state.activeFileWrites += 1
                return .writeToFile(handle)
            }

            if data.count > maximumResponseBytes - state.buffer.count {
                state.finished = true
                state.buffer.removeAll(keepingCapacity: false)
                let cont = state.continuation
                state.continuation = nil
                return cont.map { .fail($0, Self.responseTooLargeError, nil) } ?? .none
            }
            state.buffer.append(data)
            return .none
        }

        switch action {
        case .none:
            break
        case .fail(let cont, let error, let handleToClose):
            try? handleToClose?.close()
            dataTask.cancel()
            cont.resume(throwing: error)
        case .writeToFile(let handle):
            // Perform blocking filesystem write outside the unfair lock while keeping
            // `activeFileWrites > 0` so concurrent cancellation cannot close `handle` mid-write.
            var writeError: Error?
            do {
                try handle.write(contentsOf: data)
            } catch {
                writeError = error
            }
            let (handleToClose, deferredCancelContinuation) = state.withLock {
                state -> (FileHandle?, CheckedContinuation<(Data, HTTPURLResponse), Error>?) in
                state.activeFileWrites -= 1
                let handle = state.takeHandleToCloseIfIdle()
                let pendingCancel: CheckedContinuation<(Data, HTTPURLResponse), Error>?
                if state.activeFileWrites == 0 {
                    pendingCancel = state.pendingCancelContinuation
                    state.pendingCancelContinuation = nil
                } else {
                    pendingCancel = nil
                }
                return (handle, pendingCancel)
            }
            try? handleToClose?.close()
            if let deferredCancelContinuation {
                dataTask.cancel()
                deferredCancelContinuation.resume(throwing: NetworkingError.cancelled)
                return
            }
            if let writeError {
                let (cont, deferredClose) = claimContinuationForFailure()
                try? deferredClose?.close()
                dataTask.cancel()
                let mapped = NetworkingError.transport(
                    code: -1,
                    description: "Unable to write downloaded response chunk: \(writeError.localizedDescription)"
                )
                cont?.resume(throwing: mapped)
            }
        }
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        didCompleteWithError error: Error?
    ) {
        let outcome = state.withLock { state -> (
            CheckedContinuation<(Data, HTTPURLResponse), Error>?,
            Result<(Data, HTTPURLResponse), NetworkingError>,
            FileHandle?
        ) in
            guard !state.finished else {
                return (nil, .failure(.cancelled), state.takeHandleToCloseIfIdle())
            }
            state.finished = true
            let cont = state.continuation
            state.continuation = nil
            let handleToClose = state.takeHandleToCloseIfIdle()

            if let error {
                state.buffer.removeAll(keepingCapacity: false)
                let mapped = HTTPTransport.mapTransportError(
                    error,
                    isCipherCreate: isCipherCreate,
                    taskDelegate: securityDelegate
                )
                return (cont, .failure(mapped), handleToClose)
            }

            if securityDelegate.redirectWasBlocked {
                state.buffer.removeAll(keepingCapacity: false)
                return (cont, .failure(.redirectBlocked), handleToClose)
            }

            guard !state.cancelled else {
                state.buffer.removeAll(keepingCapacity: false)
                return (cont, .failure(.cancelled), handleToClose)
            }

            guard let httpResponse = state.httpResponse else {
                state.buffer.removeAll(keepingCapacity: false)
                return (cont, .failure(.transport(code: -1, description: "Non-HTTP response received.")), handleToClose)
            }

            let payload = state.buffer
            state.buffer.removeAll(keepingCapacity: false)
            return (cont, .success((payload, httpResponse)), handleToClose)
        }

        try? outcome.2?.close()
        if let cont = outcome.0 {
            switch outcome.1 {
            case .success(let value):
                cont.resume(returning: value)
            case .failure(let error):
                cont.resume(throwing: error)
            }
        }
    }
}
