import Foundation
import os
import VaultBase

/// Session-level `URLSessionDataDelegate` enforcing strict redirect blocking, zero response
/// caching, system TLS trust, and real incremental streaming response byte caps across
/// `perform`, `uploadFile`, and `downloadToFile`.
private final class StreamingHTTPDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    final class TaskState: @unchecked Sendable {
        let sessionID: ObjectIdentifier
        let maximumResponseBytes: Int
        let destinationFileHandle: FileHandle?
        var buffer = Data()
        var response: HTTPURLResponse?
        var receivedBytes: Int64 = 0
        var didBlockRedirect = false
        var didExceedLimit = false
        var writeError: Error?
        var continuation: CheckedContinuation<(Data, HTTPURLResponse), Error>?

        init(
            sessionID: ObjectIdentifier,
            maximumResponseBytes: Int,
            destinationFileHandle: FileHandle?,
            continuation: CheckedContinuation<(Data, HTTPURLResponse), Error>
        ) {
            self.sessionID = sessionID
            self.maximumResponseBytes = maximumResponseBytes
            self.destinationFileHandle = destinationFileHandle
            self.continuation = continuation
        }
    }

    private let tasks = OSAllocatedUnfairLock<[ObjectIdentifier: TaskState]>(initialState: [:])

    func register(
        session: URLSession,
        task: URLSessionTask,
        maximumResponseBytes: Int,
        destinationFileHandle: FileHandle?,
        continuation: CheckedContinuation<(Data, HTTPURLResponse), Error>
    ) {
        let state = TaskState(
            sessionID: ObjectIdentifier(session),
            maximumResponseBytes: maximumResponseBytes,
            destinationFileHandle: destinationFileHandle,
            continuation: continuation
        )
        tasks.withLock { $0[ObjectIdentifier(task)] = state }
    }

    func removeUnstarted(task: URLSessionTask) -> TaskState? {
        tasks.withLock { $0.removeValue(forKey: ObjectIdentifier(task)) }
    }

    func urlSession(_ session: URLSession, didBecomeInvalidWithError error: (any Error)?) {
        let targetSessionID = ObjectIdentifier(session)
        let orphaned: [TaskState] = tasks.withLock { map in
            let keys = map.compactMap { key, state in
                state.sessionID == targetSessionID ? key : nil
            }
            var removed: [TaskState] = []
            removed.reserveCapacity(keys.count)
            for key in keys {
                if let state = map.removeValue(forKey: key) {
                    removed.append(state)
                }
            }
            return removed
        }
        for state in orphaned {
            try? state.destinationFileHandle?.close()
            if let continuation = state.continuation {
                state.continuation = nil
                continuation.resume(throwing: NetworkingError.cancelled)
            }
        }
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        tasks.withLock { $0[ObjectIdentifier(task)]?.didBlockRedirect = true }
        task.cancel()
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
        let disposition: URLSession.ResponseDisposition = tasks.withLock { map in
            guard let state = map[ObjectIdentifier(dataTask)] else { return .cancel }
            if state.didBlockRedirect { return .cancel }
            guard let http = response as? HTTPURLResponse else { return .cancel }
            if (300...399).contains(http.statusCode) {
                state.didBlockRedirect = true
                return .cancel
            }
            if response.expectedContentLength > 0 && response.expectedContentLength > Int64(state.maximumResponseBytes) {
                state.didExceedLimit = true
                return .cancel
            }
            state.response = http
            if state.destinationFileHandle == nil && response.expectedContentLength > 0 {
                let reserve = Int(min(response.expectedContentLength, min(Int64(state.maximumResponseBytes), 4 * 1024 * 1024)))
                if reserve > 0 { state.buffer.reserveCapacity(reserve) }
            }
            return .allow
        }
        completionHandler(disposition)
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        didReceive data: Data
    ) {
        let action: (shouldCancel: Bool, state: TaskState?) = tasks.withLock { map in
            guard let state = map[ObjectIdentifier(dataTask)] else { return (true, nil) }
            if state.didExceedLimit || state.didBlockRedirect || state.writeError != nil {
                return (true, nil)
            }
            let (nextTotal, overflow) = state.receivedBytes.addingReportingOverflow(Int64(data.count))
            if overflow || nextTotal > Int64(state.maximumResponseBytes) {
                state.didExceedLimit = true
                state.buffer.removeAll(keepingCapacity: false)
                return (true, nil)
            }
            state.receivedBytes = nextTotal
            if state.destinationFileHandle != nil {
                return (false, state)
            }
            state.buffer.append(data)
            return (false, nil)
        }

        if action.shouldCancel {
            dataTask.cancel()
            return
        }

        if let handle = action.state?.destinationFileHandle {
            do {
                try handle.write(contentsOf: data)
            } catch {
                tasks.withLock { $0[ObjectIdentifier(dataTask)]?.writeError = error }
                dataTask.cancel()
            }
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
        task: URLSessionTask,
        didCompleteWithError error: (any Error)?
    ) {
        guard let state = tasks.withLock({ $0.removeValue(forKey: ObjectIdentifier(task)) }) else {
            return
        }
        try? state.destinationFileHandle?.close()
        guard let continuation = state.continuation else { return }
        state.continuation = nil

        if state.didBlockRedirect {
            continuation.resume(throwing: NetworkingError.redirectBlocked)
            return
        }
        if state.didExceedLimit {
            continuation.resume(throwing: NetworkingError.responseTooLarge(maximumBytes: state.maximumResponseBytes))
            return
        }
        if let writeError = state.writeError {
            continuation.resume(throwing: NetworkingError.makeTransport(code: -1, description: writeError.localizedDescription))
            return
        }
        if let error {
            continuation.resume(throwing: HTTPTransport.mapTransportError(error))
            return
        }
        guard let http = state.response else {
            continuation.resume(throwing: NetworkingError.makeTransport(code: -1, description: "Non-HTTP response received."))
            return
        }
        if (300...399).contains(http.statusCode) {
            continuation.resume(throwing: NetworkingError.redirectBlocked)
            return
        }
        continuation.resume(returning: (state.buffer, http))
    }
}

/// Ephemeral `URLSession` wrapper enforcing zero cookies, zero HTTP cache, strict redirect
/// blocking, incremental streaming size caps, and origin-scoped custom headers.
public final class HTTPTransport: Sendable {
    public static let defaultMaximumResponseBytes = 50 * 1024 * 1024
    public static let defaultUploadMaximumResponseBytes = 4 * 1024 * 1024
    public static let defaultAPIResourceTimeout: TimeInterval = 120
    public static let defaultTransferResourceTimeout: TimeInterval = 600
    private static let maximumErrorBodyBytes = 64 * 1024

    public let customHeaders: [String: String]
    private let originEnvironment: ServerEnvironment?
    private let delegate: StreamingHTTPDelegate
    private let apiSession: URLSession
    private let transferSession: URLSession
    private let invalidated = OSAllocatedUnfairLock<Bool>(initialState: false)

    public init(
        customHeaders: [String: String] = [:],
        baseConfiguration: URLSessionConfiguration? = nil
    ) {
        self.customHeaders = ServerEnvironment.sanitizeCustomHeaders(customHeaders)
        self.originEnvironment = nil
        let delegate = StreamingHTTPDelegate()
        self.delegate = delegate
        let delegateQueue = Self.makeDelegateQueue()
        self.apiSession = URLSession(
            configuration: Self.makeEphemeralConfiguration(
                basedOn: baseConfiguration,
                defaultResourceTimeout: Self.defaultAPIResourceTimeout
            ),
            delegate: delegate,
            delegateQueue: delegateQueue
        )
        self.transferSession = URLSession(
            configuration: Self.makeEphemeralConfiguration(
                basedOn: baseConfiguration,
                defaultResourceTimeout: Self.defaultTransferResourceTimeout
            ),
            delegate: delegate,
            delegateQueue: delegateQueue
        )
    }

    public init(
        environment: ServerEnvironment,
        baseConfiguration: URLSessionConfiguration? = nil
    ) {
        self.customHeaders = environment.customHeaders
        self.originEnvironment = environment
        let delegate = StreamingHTTPDelegate()
        self.delegate = delegate
        let delegateQueue = Self.makeDelegateQueue()
        self.apiSession = URLSession(
            configuration: Self.makeEphemeralConfiguration(
                basedOn: baseConfiguration,
                defaultResourceTimeout: Self.defaultAPIResourceTimeout
            ),
            delegate: delegate,
            delegateQueue: delegateQueue
        )
        self.transferSession = URLSession(
            configuration: Self.makeEphemeralConfiguration(
                basedOn: baseConfiguration,
                defaultResourceTimeout: Self.defaultTransferResourceTimeout
            ),
            delegate: delegate,
            delegateQueue: delegateQueue
        )
    }

    deinit {
        apiSession.finishTasksAndInvalidate()
        transferSession.finishTasksAndInvalidate()
    }

    public func invalidateAndCancel() {
        invalidated.withLock { $0 = true }
        apiSession.invalidateAndCancel()
        transferSession.invalidateAndCancel()
    }

    private static func makeDelegateQueue() -> OperationQueue {
        let queue = OperationQueue()
        queue.name = "dev.moooyo.openvault.http-transport"
        queue.maxConcurrentOperationCount = 1
        queue.qualityOfService = .userInitiated
        return queue
    }

    public static func makeEphemeralConfiguration(
        basedOn base: URLSessionConfiguration? = nil
    ) -> URLSessionConfiguration {
        makeEphemeralConfiguration(basedOn: base, defaultResourceTimeout: defaultAPIResourceTimeout)
    }

    private static func makeEphemeralConfiguration(
        basedOn base: URLSessionConfiguration?,
        defaultResourceTimeout: TimeInterval
    ) -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        if let base {
            config.protocolClasses = base.protocolClasses
            // Intentionally do NOT copy `base.httpAdditionalHeaders` to avoid leaking headers across origins.
            config.timeoutIntervalForRequest = base.timeoutIntervalForRequest
            config.timeoutIntervalForResource = base.timeoutIntervalForResource
        } else {
            config.timeoutIntervalForRequest = 30
            config.timeoutIntervalForResource = defaultResourceTimeout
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

    public func perform(
        _ request: URLRequest,
        maximumResponseBytes: Int = HTTPTransport.defaultMaximumResponseBytes
    ) async throws -> (Data, HTTPURLResponse) {
        let sanitized = try prepareRequest(request, applyCustomHeaders: true)
        let task = apiSession.dataTask(with: sanitized)
        return try await executeStreamingTask(
            task,
            session: apiSession,
            maximumResponseBytes: max(0, maximumResponseBytes),
            destinationFileHandle: nil
        )
    }

    public func uploadFile(
        _ request: URLRequest,
        fileURL: URL,
        applyCustomHeaders: Bool = true,
        maximumResponseBytes: Int = HTTPTransport.defaultUploadMaximumResponseBytes
    ) async throws -> (Data, HTTPURLResponse) {
        let sanitized = try prepareRequest(request, applyCustomHeaders: applyCustomHeaders)
        let task = transferSession.uploadTask(with: sanitized, fromFile: fileURL)
        return try await executeStreamingTask(
            task,
            session: transferSession,
            maximumResponseBytes: max(0, maximumResponseBytes),
            destinationFileHandle: nil
        )
    }

    public func downloadToFile(
        _ request: URLRequest,
        destinationURL: URL,
        applyCustomHeaders: Bool = true,
        maximumResponseBytes: Int
    ) async throws -> HTTPURLResponse {
        let (http, _) = try await downloadToFileWithErrorBody(
            request,
            destinationURL: destinationURL,
            applyCustomHeaders: applyCustomHeaders,
            maximumResponseBytes: maximumResponseBytes
        )
        return http
    }

    /// Streams a download to a staging temp file enforcing `maximumResponseBytes` incrementally.
    /// Commits atomically to `destinationURL` ONLY for HTTP 2xx responses; for non-2xx responses
    /// leaves any pre-existing `destinationURL` untouched and returns up to 64 KB of the error body.
    func downloadToFileWithErrorBody(
        _ request: URLRequest,
        destinationURL: URL,
        applyCustomHeaders: Bool = true,
        maximumResponseBytes: Int
    ) async throws -> (HTTPURLResponse, Data) {
        let sanitized = try prepareRequest(request, applyCustomHeaders: applyCustomHeaders)
        let limit = max(0, maximumResponseBytes)

        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-dl-\(UUID().uuidString.lowercased()).tmp")
        guard FileManager.default.createFile(
            atPath: tempURL.path,
            contents: nil,
            attributes: [.posixPermissions: 0o600]
        ) else {
            throw NetworkingError.makeTransport(code: -1, description: "Unable to create download staging file.")
        }
        defer { try? FileManager.default.removeItem(at: tempURL) }

        let fileHandle: FileHandle
        do {
            fileHandle = try FileHandle(forWritingTo: tempURL)
        } catch {
            throw NetworkingError.makeTransport(code: -1, description: error.localizedDescription)
        }

        let task = transferSession.dataTask(with: sanitized)
        let http: HTTPURLResponse
        do {
            (_, http) = try await executeStreamingTask(
                task,
                session: transferSession,
                maximumResponseBytes: limit,
                destinationFileHandle: fileHandle
            )
        } catch {
            try? fileHandle.close()
            throw error
        }

        if (200...299).contains(http.statusCode) {
            do {
                try await offloadBlocking {
                    try Self.commitStagedFile(from: tempURL, to: destinationURL)
                }
                return (http, Data())
            } catch let netError as NetworkingError {
                throw netError
            } catch {
                throw Self.mapTransportError(error)
            }
        } else {
            let errorBody: Data = (try? await offloadBlocking {
                let reader = try FileHandle(forReadingFrom: tempURL)
                defer { try? reader.close() }
                return (try reader.read(upToCount: Self.maximumErrorBodyBytes)) ?? Data()
            }) ?? Data()
            return (http, errorBody)
        }
    }

    private func executeStreamingTask(
        _ task: URLSessionTask,
        session: URLSession,
        maximumResponseBytes: Int,
        destinationFileHandle: FileHandle?
    ) async throws -> (Data, HTTPURLResponse) {
        let control = OSAllocatedUnfairLock<(started: Bool, cancelled: Bool)>(initialState: (false, false))
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                delegate.register(
                    session: session,
                    task: task,
                    maximumResponseBytes: maximumResponseBytes,
                    destinationFileHandle: destinationFileHandle,
                    continuation: continuation
                )
                let shouldAbort: Bool = control.withLock { state in
                    if state.cancelled || Task.isCancelled || invalidated.withLock({ $0 }) {
                        state.cancelled = true
                        return true
                    }
                    state.started = true
                    task.resume()
                    if invalidated.withLock({ $0 }) {
                        state.cancelled = true
                        task.cancel()
                    }
                    return false
                }
                if shouldAbort {
                    if let removed = delegate.removeUnstarted(task: task) {
                        try? removed.destinationFileHandle?.close()
                        removed.continuation?.resume(throwing: NetworkingError.cancelled)
                        removed.continuation = nil
                    }
                }
            }
        } onCancel: {
            control.withLock { state in
                state.cancelled = true
                if state.started {
                    task.cancel()
                }
            }
        }
    }

    private static func commitStagedFile(from tempURL: URL, to destinationURL: URL) throws {
        let fm = FileManager.default
        let parent = destinationURL.deletingLastPathComponent()
        try fm.createDirectory(at: parent, withIntermediateDirectories: true)

        if fm.fileExists(atPath: destinationURL.path) {
            do {
                _ = try fm.replaceItemAt(destinationURL, withItemAt: tempURL)
                return
            } catch {
                // Cross-volume replace fallback: stage a sibling copy on the destination volume first
                // so any pre-existing destination file is replaced atomically without clobbering on error.
                let sibling = parent.appendingPathComponent(".openvault-stage-\(UUID().uuidString.lowercased()).tmp")
                defer { try? fm.removeItem(at: sibling) }
                try fm.copyItem(at: tempURL, to: sibling)
                _ = try fm.replaceItemAt(destinationURL, withItemAt: sibling)
            }
        } else {
            try fm.moveItem(at: tempURL, to: destinationURL)
        }
    }

    private func prepareRequest(_ request: URLRequest, applyCustomHeaders: Bool) throws -> URLRequest {
        guard let url = request.url else { throw NetworkingError.invalidServerURL }
        if Task.isCancelled || invalidated.withLock({ $0 }) { throw NetworkingError.cancelled }
        var sanitized = request
        sanitized.httpShouldHandleCookies = false
        sanitized.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        if applyCustomHeaders && (originEnvironment == nil || originEnvironment!.matchesOrigin(url)) {
            ServerEnvironment.applySanitizedCustomHeaders(customHeaders, to: &sanitized)
        }
        return sanitized
    }

    static func mapTransportError(_ error: Error) -> NetworkingError {
        if error is CancellationError { return .cancelled }
        if let netError = error as? NetworkingError { return netError }
        if let urlError = error as? URLError {
            if urlError.code == .cancelled { return .cancelled }
            switch urlError.code {
            case .notConnectedToInternet, .dataNotAllowed, .internationalRoamingOff, .callIsActive:
                return .offline
            default:
                return .makeTransport(code: urlError.errorCode, description: urlError.localizedDescription)
            }
        }
        let nsError = error as NSError
        return .makeTransport(code: nsError.code, description: nsError.localizedDescription)
    }
}
