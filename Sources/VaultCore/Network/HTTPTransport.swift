import CryptoKit
import Foundation
import os
import Security

/// Optional homelab TLS settings for self-hosted Vaultwarden deployments (custom Root CA anchors,
/// optional leaf/chain SPKI SHA-256 pinning, and mTLS client certificates).
public struct HomelabTLSConfiguration: Sendable {
    public let additionalAnchorCertificatesDER: [Data]
    public let pinnedSPKISHA256Hashes: Set<Data>
    public let clientCredentialProvider: (@Sendable () -> URLCredential?)?

    public static let `default` = HomelabTLSConfiguration()

    public init(
        additionalAnchorCertificatesDER: [Data] = [],
        pinnedSPKISHA256Hashes: Set<Data> = [],
        clientCredentialProvider: (@Sendable () -> URLCredential?)? = nil
    ) {
        self.additionalAnchorCertificatesDER = additionalAnchorCertificatesDER
        self.pinnedSPKISHA256Hashes = pinnedSPKISHA256Hashes
        self.clientCredentialProvider = clientCredentialProvider
    }

    var hasCustomServerTrust: Bool {
        !additionalAnchorCertificatesDER.isEmpty || !pinnedSPKISHA256Hashes.isEmpty
    }
}

/// Per-request `URLSessionTaskDelegate` / `URLSessionDataDelegate` that blocks all HTTP redirects,
/// disables response caching, enforces optional homelab CA / SPKI / mTLS TLS policies, and cancels
/// all other authentication challenges (Basic/Digest/NTLM).
class DirectHTTPDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let redirectBlocked = OSAllocatedUnfairLock<Bool>(initialState: false)
    let tlsConfiguration: HomelabTLSConfiguration

    init(tlsConfiguration: HomelabTLSConfiguration = .default) {
        self.tlsConfiguration = tlsConfiguration
        super.init()
    }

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
        let method = challenge.protectionSpace.authenticationMethod
        if method == NSURLAuthenticationMethodServerTrust {
            guard tlsConfiguration.hasCustomServerTrust else {
                completionHandler(.performDefaultHandling, nil)
                return
            }
            guard let serverTrust = challenge.protectionSpace.serverTrust else {
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
            if Self.evaluateCustomTrust(serverTrust, config: tlsConfiguration) {
                completionHandler(.useCredential, URLCredential(trust: serverTrust))
            } else {
                completionHandler(.cancelAuthenticationChallenge, nil)
            }
            return
        }

        if method == NSURLAuthenticationMethodClientCertificate,
           let provider = tlsConfiguration.clientCredentialProvider,
           let credential = provider() {
            completionHandler(.useCredential, credential)
            return
        }

        completionHandler(.cancelAuthenticationChallenge, nil)
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        willCacheResponse proposedResponse: CachedURLResponse,
        completionHandler: @escaping @Sendable (CachedURLResponse?) -> Void
    ) {
        completionHandler(nil)
    }

    private static func evaluateCustomTrust(_ trust: SecTrust, config: HomelabTLSConfiguration) -> Bool {
        if !config.additionalAnchorCertificatesDER.isEmpty {
            let anchors = config.additionalAnchorCertificatesDER.compactMap {
                SecCertificateCreateWithData(nil, $0 as CFData)
            }
            guard anchors.count == config.additionalAnchorCertificatesDER.count else {
                return false
            }
            guard SecTrustSetAnchorCertificates(trust, anchors as CFArray) == errSecSuccess,
                  SecTrustSetAnchorCertificatesOnly(trust, false) == errSecSuccess else {
                return false
            }
        }
        var trustError: CFError?
        guard SecTrustEvaluateWithError(trust, &trustError) else {
            return false
        }
        if !config.pinnedSPKISHA256Hashes.isEmpty {
            guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], !chain.isEmpty else {
                return false
            }
            let matched = chain.contains { cert in
                let certDER = SecCertificateCopyData(cert) as Data
                guard let spkiDER = Self.extractSPKIData(from: certDER) else {
                    return false
                }
                let digest = Data(SHA256.hash(data: spkiDER))
                return config.pinnedSPKISHA256Hashes.contains(digest)
            }
            guard matched else { return false }
        }
        return true
    }

    /// Extracts the canonical ASN.1 DER `SubjectPublicKeyInfo` TLV directly from a DER-encoded
    /// X.509 certificate (`Certificate -> tbsCertificate -> [version] serial signature issuer validity subject spki`)
    /// so `SHA256(spkiDER)` matches standard RFC 7469 / `openssl x509 -pubkey` SPKI pins across RSA, ECDSA, and Ed25519.
    package static func extractSPKIData(from certificateDER: Data) -> Data? {
        let bytes = Array(certificateDER)

        func readTLV(at offset: Int) -> (tag: UInt8, valueStart: Int, nextOffset: Int)? {
            guard offset < bytes.count else { return nil }
            let tag = bytes[offset]
            var pos = offset + 1
            guard pos < bytes.count else { return nil }
            let firstLen = bytes[pos]
            pos += 1
            let length: Int
            if (firstLen & 0x80) == 0 {
                length = Int(firstLen)
            } else {
                let lenCount = Int(firstLen & 0x7F)
                guard lenCount >= 1, lenCount <= 4, pos + lenCount <= bytes.count else { return nil }
                var acc = 0
                for _ in 0..<lenCount {
                    acc = (acc << 8) | Int(bytes[pos])
                    pos += 1
                }
                length = acc
            }
            guard length >= 0, pos + length <= bytes.count else { return nil }
            return (tag, pos, pos + length)
        }

        // Outer Certificate SEQUENCE
        guard let certSeq = readTLV(at: 0), certSeq.tag == 0x30 else { return nil }
        // First child: tbsCertificate SEQUENCE
        guard let tbs = readTLV(at: certSeq.valueStart), tbs.tag == 0x30 else { return nil }

        var cursor = tbs.valueStart
        // Optional explicit [0] version tag (0xA0)
        if let first = readTLV(at: cursor), first.tag == 0xA0 {
            cursor = first.nextOffset
        }
        // Skip 5 fixed TBSCertificate fields: serialNumber, signature, issuer, validity, subject
        for _ in 0..<5 {
            guard let field = readTLV(at: cursor) else { return nil }
            cursor = field.nextOffset
        }
        // Next field is SubjectPublicKeyInfo SEQUENCE (0x30)
        guard let spki = readTLV(at: cursor), spki.tag == 0x30 else { return nil }
        return Data(bytes[cursor..<spki.nextOffset])
    }
}

/// Chunked streaming `URLSessionDataDelegate` delivering OS-sized multi-KB `Data` chunks directly
/// into memory or a `FileHandle` without per-byte `AsyncSequence` overhead.
private final class ChunkedStreamDelegate: DirectHTTPDelegate, @unchecked Sendable {
    enum Sink {
        case memory(Data)
        case file(FileHandle)
    }

    private struct State {
        var sink: Sink
        var response: HTTPURLResponse?
        var totalBytes: Int = 0
        var expectedBytes: Int64?
        var terminalError: Error?
        var continuation: CheckedContinuation<(Data, HTTPURLResponse), Error>?
        var completed: Bool = false
    }

    private let expectedURL: URL
    private let limit: Int
    private let isCipherCreate: Bool
    private let onProgress: (@Sendable (Int64, Int64?) -> Void)?
    private let state: OSAllocatedUnfairLock<State>

    init(
        expectedURL: URL,
        limit: Int,
        isCipherCreate: Bool,
        sink: Sink,
        tlsConfiguration: HomelabTLSConfiguration,
        onProgress: (@Sendable (Int64, Int64?) -> Void)?
    ) {
        self.expectedURL = expectedURL
        self.limit = limit
        self.isCipherCreate = isCipherCreate
        self.onProgress = onProgress
        self.state = OSAllocatedUnfairLock(initialState: State(sink: sink))
        super.init(tlsConfiguration: tlsConfiguration)
    }

    func attachContinuation(_ continuation: CheckedContinuation<(Data, HTTPURLResponse), Error>) {
        let immediate: Result<(Data, HTTPURLResponse), Error>? = state.withLock { st in
            if st.completed {
                if let err = st.terminalError {
                    return .failure(err)
                }
                if let http = st.response {
                    let data = (try? extractMemoryData(&st)) ?? Data()
                    return .success((data, http))
                }
                return .failure(NetworkingError.transport(code: -1, description: "Stream completed without response."))
            }
            st.continuation = continuation
            return nil
        }
        if let immediate {
            continuation.resume(with: immediate)
        }
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        didReceive response: URLResponse,
        completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void
    ) {
        do {
            let http = try HTTPTransport.validateResponse(response, expectedURL: expectedURL, delegate: self)
            if http.expectedContentLength > 0 && Int64(limit) < http.expectedContentLength {
                state.withLock { st in
                    st.terminalError = HTTPTransport.responseTooLargeError
                }
                completionHandler(.cancel)
                return
            }
            state.withLock { st in
                st.response = http
                st.expectedBytes = http.expectedContentLength > 0 ? http.expectedContentLength : nil
                if case .memory(var buf) = st.sink, http.expectedContentLength > 0 {
                    buf.reserveCapacity(min(Int(http.expectedContentLength), min(limit, 1024 * 1024)))
                    st.sink = .memory(buf)
                }
            }
            completionHandler(.allow)
        } catch {
            state.withLock { st in
                st.terminalError = error
            }
            completionHandler(.cancel)
        }
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard !data.isEmpty else { return }
        let progressSnapshot: (Int64, Int64?)? = state.withLock { st in
            if st.terminalError != nil { return nil }
            let (nextTotal, overflow) = st.totalBytes.addingReportingOverflow(data.count)
            if overflow || nextTotal > limit {
                st.terminalError = HTTPTransport.responseTooLargeError
                dataTask.cancel()
                return nil
            }
            st.totalBytes = nextTotal
            switch st.sink {
            case .memory(var buf):
                buf.append(data)
                st.sink = .memory(buf)
            case .file(let handle):
                do {
                    try handle.write(contentsOf: data)
                } catch {
                    st.terminalError = NetworkingError.transport(
                        code: -1,
                        description: "Failed writing download chunk: \(error.localizedDescription)"
                    )
                    dataTask.cancel()
                    return nil
                }
            }
            return (Int64(st.totalBytes), st.expectedBytes)
        }
        if let progressSnapshot, let onProgress {
            onProgress(progressSnapshot.0, progressSnapshot.1)
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: (any Error)?) {
        let outcome: (CheckedContinuation<(Data, HTTPURLResponse), Error>?, Result<(Data, HTTPURLResponse), Error>) =
            state.withLock { st in
                st.completed = true
                let cont = st.continuation
                st.continuation = nil

                if let existingError = st.terminalError {
                    return (cont, .failure(existingError))
                }
                if let error {
                    let mapped = HTTPTransport.mapTransportError(error, isCipherCreate: isCipherCreate, delegate: self)
                    st.terminalError = mapped
                    return (cont, .failure(mapped))
                }
                if didBlockRedirect {
                    st.terminalError = NetworkingError.redirectBlocked
                    return (cont, .failure(NetworkingError.redirectBlocked))
                }
                guard let http = st.response else {
                    let err = NetworkingError.transport(code: -1, description: "Missing HTTP response.")
                    st.terminalError = err
                    return (cont, .failure(err))
                }
                let data = (try? extractMemoryData(&st)) ?? Data()
                return (cont, .success((data, http)))
            }
        outcome.0?.resume(with: outcome.1)
    }

    private func extractMemoryData(_ st: inout State) throws -> Data {
        switch st.sink {
        case .memory(let data):
            st.sink = .memory(Data())
            return data
        case .file:
            return Data()
        }
    }
}

/// Hardened ephemeral `URLSession` wrapper enforcing zero cookies, zero HTTP cache,
/// strict redirect blocking, chunked response size caps, origin-scoped custom headers,
/// and optional homelab TLS (custom CA, SPKI pins, mTLS).
public final class HTTPTransport: Sendable {
    public static let defaultMaximumResponseBytes = 50 * 1024 * 1024
    public static let defaultUploadMaximumResponseBytes = 4 * 1024 * 1024
    static let responseTooLargeError = NetworkingError.transport(
        code: -1,
        description: "Response exceeded maximum allowed size."
    )

    public let customHeaders: [String: String]
    public let tlsConfiguration: HomelabTLSConfiguration
    private let session: URLSession
    private let invalidated = OSAllocatedUnfairLock<Bool>(initialState: false)

    public var sessionConfiguration: URLSessionConfiguration {
        session.configuration
    }

    public init(
        customHeaders: [String: String] = [:],
        baseConfiguration: URLSessionConfiguration? = nil,
        tlsConfiguration: HomelabTLSConfiguration = .default
    ) {
        self.customHeaders = ServerEnvironment.sanitizeCustomHeaders(customHeaders)
        self.tlsConfiguration = tlsConfiguration
        let config = Self.makeEphemeralConfiguration(basedOn: baseConfiguration)
        self.session = URLSession(configuration: config)
    }

    public convenience init(
        environment: ServerEnvironment,
        baseConfiguration: URLSessionConfiguration? = nil,
        tlsConfiguration: HomelabTLSConfiguration = .default
    ) {
        self.init(
            customHeaders: environment.customHeaders,
            baseConfiguration: baseConfiguration,
            tlsConfiguration: tlsConfiguration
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

    // MARK: - Chunked Streaming Requests

    public func perform(
        _ request: URLRequest,
        isCipherCreate: Bool = false,
        maximumResponseBytes: Int = HTTPTransport.defaultMaximumResponseBytes
    ) async throws -> (Data, HTTPURLResponse) {
        let (sanitized, expectedURL) = try prepareRequest(request, applyCustomHeaders: true)
        let limit = max(0, maximumResponseBytes)
        let delegate = ChunkedStreamDelegate(
            expectedURL: expectedURL,
            limit: limit,
            isCipherCreate: isCipherCreate,
            sink: .memory(Data()),
            tlsConfiguration: tlsConfiguration,
            onProgress: nil
        )
        let task = session.dataTask(with: sanitized)
        task.delegate = delegate

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                if invalidated.withLock({ $0 }) {
                    task.cancel()
                    continuation.resume(throwing: NetworkingError.cancelled)
                    return
                }
                delegate.attachContinuation(continuation)
                task.resume()
            }
        } onCancel: {
            task.cancel()
        }
    }

    public func uploadFile(
        _ request: URLRequest,
        fileURL: URL,
        applyCustomHeaders: Bool = true,
        maximumResponseBytes: Int = HTTPTransport.defaultUploadMaximumResponseBytes
    ) async throws -> (Data, HTTPURLResponse) {
        let (sanitized, expectedURL) = try prepareRequest(request, applyCustomHeaders: applyCustomHeaders)
        let delegate = DirectHTTPDelegate(tlsConfiguration: tlsConfiguration)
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
        maximumResponseBytes: Int,
        onProgress: (@Sendable (Int64, Int64?) -> Void)? = nil
    ) async throws -> HTTPURLResponse {
        let (sanitized, expectedURL) = try prepareRequest(request, applyCustomHeaders: applyCustomHeaders)
        let limit = max(0, maximumResponseBytes)

        let output: FileHandle
        do {
            output = try FileHandle(forWritingTo: destinationURL)
            try output.truncate(atOffset: 0)
        } catch {
            throw NetworkingError.transport(
                code: -1,
                description: "Unable to open download destination: \(error.localizedDescription)"
            )
        }
        defer { try? output.close() }

        let delegate = ChunkedStreamDelegate(
            expectedURL: expectedURL,
            limit: limit,
            isCipherCreate: false,
            sink: .file(output),
            tlsConfiguration: tlsConfiguration,
            onProgress: onProgress
        )
        let task = session.dataTask(with: sanitized)
        task.delegate = delegate

        let (_, response): (Data, HTTPURLResponse) = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<(Data, HTTPURLResponse), Error>) in
                if invalidated.withLock({ $0 }) {
                    task.cancel()
                    continuation.resume(throwing: NetworkingError.cancelled)
                    return
                }
                delegate.attachContinuation(continuation)
                task.resume()
            }
        } onCancel: {
            task.cancel()
        }
        return response
    }

    /// Creates a `URLSessionWebSocketTask` sharing this transport's ephemeral configuration,
    /// custom headers, redirect-blocking delegate, and Homelab TLS configuration.
    public func webSocketTask(with url: URL) throws -> URLSessionWebSocketTask {
        let (sanitized, _) = try prepareRequest(URLRequest(url: url), applyCustomHeaders: true)
        let task = session.webSocketTask(with: sanitized)
        task.delegate = DirectHTTPDelegate(tlsConfiguration: tlsConfiguration)
        return task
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
        if delegate.didBlockRedirect {
            throw NetworkingError.redirectBlocked
        }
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
