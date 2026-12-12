import CryptoKit
import Foundation
import os
import Security

/// Strict `URLSession` delegate enforcing zero redirects, zero caching,
/// optional SPKI SHA-256 certificate pinning, and cancellation of all non-server-trust challenges.
public final class DirectHTTPDelegate: NSObject, URLSessionTaskDelegate, URLSessionDataDelegate, Sendable {
    private struct Flags: Sendable {
        var pinningDidFail: Bool = false
        var redirectWasBlocked: Bool = false
    }

    public let pinnedSPKISHA256: Set<Data>
    private let flags = OSAllocatedUnfairLock(initialState: Flags())

    public var pinningDidFail: Bool {
        flags.withLock { $0.pinningDidFail }
    }

    public var redirectWasBlocked: Bool {
        flags.withLock { $0.redirectWasBlocked }
    }

    public init(pinnedSPKISHA256: Set<Data> = []) {
        self.pinnedSPKISHA256 = pinnedSPKISHA256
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
        flags.withLock { $0.redirectWasBlocked = true }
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
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        if pinnedSPKISHA256.isEmpty {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        guard let serverTrust = challenge.protectionSpace.serverTrust else {
            flags.withLock { $0.pinningDidFail = true }
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        guard Self.evaluatePinnedTrust(serverTrust, against: pinnedSPKISHA256) else {
            flags.withLock { $0.pinningDidFail = true }
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        completionHandler(.useCredential, URLCredential(trust: serverTrust))
    }

    // MARK: - SPKI SHA-256 Pinning Helpers

    /// Evaluates standard system trust and verifies that at least one certificate in the
    /// verified chain matches one of the pinned SPKI SHA-256 digests.
    public static func evaluatePinnedTrust(_ trust: SecTrust, against pins: Set<Data>) -> Bool {
        guard !pins.isEmpty else { return true }

        var trustError: CFError?
        guard SecTrustEvaluateWithError(trust, &trustError) else {
            return false
        }

        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate] else {
            return false
        }

        for certificate in chain {
            if let digest = spkiSHA256(for: certificate), pins.contains(digest) {
                return true
            }
        }
        return false
    }

    /// Computes the SHA-256 digest of the DER-encoded SubjectPublicKeyInfo (SPKI) for a certificate.
    public static func spkiSHA256(for certificate: SecCertificate) -> Data? {
        guard let publicKey = SecCertificateCopyKey(certificate),
              let spki = spkiDER(for: publicKey) else {
            return nil
        }
        return Data(SHA256.hash(data: spki))
    }

    /// Reconstructs the DER-encoded ASN.1 `SubjectPublicKeyInfo` for an RSA or EC public key.
    public static func spkiDER(for publicKey: SecKey) -> Data? {
        guard let attributes = SecKeyCopyAttributes(publicKey) as? [CFString: Any],
              let keyType = attributes[kSecAttrKeyType] as? String,
              let keyData = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else {
            return nil
        }

        if keyType == (kSecAttrKeyTypeRSA as String) {
            // AlgorithmIdentifier for rsaEncryption (OID 1.2.840.113549.1.1.1, NULL parameters)
            let rsaAlgorithmID = Data([
                0x30, 0x0D,
                0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01,
                0x05, 0x00,
            ])
            let bitString = derBitString(keyData)
            return derSequence(rsaAlgorithmID + bitString)
        }

        if keyType == (kSecAttrKeyTypeECSECPrimeRandom as String) {
            let keySize = attributes[kSecAttrKeySizeInBits] as? Int
            let ecPrefix: [UInt8]
            switch keySize {
            case 256:
                ecPrefix = [
                    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86,
                    0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
                    0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03,
                    0x42, 0x00,
                ]
            case 384:
                ecPrefix = [
                    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2A, 0x86,
                    0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05, 0x2B,
                    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
                ]
            case 521:
                ecPrefix = [
                    0x30, 0x81, 0x9B, 0x30, 0x10, 0x06, 0x07, 0x2A,
                    0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05,
                    0x2B, 0x81, 0x04, 0x00, 0x23, 0x03, 0x81, 0x86,
                    0x00,
                ]
            default:
                return nil
            }
            var result = Data(ecPrefix)
            result.append(keyData)
            return result
        }

        return nil
    }

    private static func derLength(_ length: Int) -> Data {
        if length < 0x80 {
            return Data([UInt8(length)])
        }
        var bytes: [UInt8] = []
        var remaining = length
        while remaining > 0 {
            bytes.insert(UInt8(remaining & 0xFF), at: 0)
            remaining >>= 8
        }
        return Data([0x80 | UInt8(bytes.count)] + bytes)
    }

    private static func derSequence(_ content: Data) -> Data {
        var data = Data([0x30])
        data.append(derLength(content.count))
        data.append(content)
        return data
    }

    private static func derBitString(_ content: Data) -> Data {
        var payload = Data([0x00]) // zero unused bits
        payload.append(content)
        var data = Data([0x03])
        data.append(derLength(payload.count))
        data.append(payload)
        return data
    }
}

/// Hardened ephemeral HTTP transport with strict redirect blocking, zero cookie/cache persistence,
/// optional SPKI SHA-256 pinning, streaming file uploads, and non-idempotent cipher create classification.
public final class HTTPTransport: Sendable {
    public let pinnedSPKISHA256: Set<Data>
    private let session: URLSession
    private let sessionDelegate: DirectHTTPDelegate

    /// Exposes a snapshot of the session's active `URLSessionConfiguration` for verification.
    public var sessionConfiguration: URLSessionConfiguration {
        session.configuration
    }

    /// Creates an ephemeral `HTTPTransport`.
    ///
    /// - Parameters:
    ///   - pinnedSPKISHA256: Optional set of SHA-256 digests of pinned SPKI certificates.
    ///   - baseConfiguration: Optional configuration (e.g. with `protocolClasses` for unit testing).
    ///     Ephemeral security invariants (no cookies, no cache, no credential storage) are always enforced.
    public init(
        pinnedSPKISHA256: Set<Data> = [],
        baseConfiguration: URLSessionConfiguration? = nil
    ) {
        self.pinnedSPKISHA256 = pinnedSPKISHA256
        let delegate = DirectHTTPDelegate(pinnedSPKISHA256: pinnedSPKISHA256)
        self.sessionDelegate = delegate
        let config = Self.makeEphemeralConfiguration(basedOn: baseConfiguration)
        self.session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    }

    deinit {
        session.finishTasksAndInvalidate()
    }

    /// Explicitly invalidates the underlying `URLSession` and cancels in-flight requests.
    public func invalidateAndCancel() {
        session.invalidateAndCancel()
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

    /// Executes an HTTP request with redirect blocking and strict error classification.
    ///
    /// When `isCipherCreate` is `true`, transport failures that occur after a connection may have
    /// transmitted the request body are classified as `NetworkingError.cipherCreateUnconfirmed`
    /// rather than retried blindly, preventing duplicate vault items.
    public func perform(
        _ request: URLRequest,
        isCipherCreate: Bool = false
    ) async throws -> (Data, HTTPURLResponse) {
        guard let expectedURL = request.url else {
            throw NetworkingError.invalidServerURL
        }
        var sanitizedRequest = request
        sanitizedRequest.httpShouldHandleCookies = false
        sanitizedRequest.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData

        let taskDelegate = DirectHTTPDelegate(pinnedSPKISHA256: pinnedSPKISHA256)
        do {
            let (data, response) = try await session.data(for: sanitizedRequest, delegate: taskDelegate)
            let httpResponse = try validateResponse(
                response,
                expectedURL: expectedURL,
                taskDelegate: taskDelegate
            )
            return (data, httpResponse)
        } catch let error as NetworkingError {
            throw error
        } catch {
            throw mapTransportError(error, isCipherCreate: isCipherCreate, taskDelegate: taskDelegate)
        }
    }

    /// Streams a file from disk as the request body without buffering the full file in memory.
    /// Set `applyServerPin` to `false` for external third-party upload targets (such as Azure Blob Storage)
    /// that present their own TLS certificate chain rather than the Bitwarden server's SPKI pin.
    public func uploadFile(
        _ request: URLRequest,
        fileURL: URL,
        applyServerPin: Bool = true
    ) async throws -> (Data, HTTPURLResponse) {
        guard let expectedURL = request.url else {
            throw NetworkingError.invalidServerURL
        }
        var sanitizedRequest = request
        sanitizedRequest.httpShouldHandleCookies = false
        sanitizedRequest.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData

        let taskDelegate = DirectHTTPDelegate(
            pinnedSPKISHA256: applyServerPin ? pinnedSPKISHA256 : []
        )
        do {
            let (data, response) = try await session.upload(
                for: sanitizedRequest,
                fromFile: fileURL,
                delegate: taskDelegate
            )
            let httpResponse = try validateResponse(
                response,
                expectedURL: expectedURL,
                taskDelegate: taskDelegate
            )
            return (data, httpResponse)
        } catch let error as NetworkingError {
            throw error
        } catch {
            throw mapTransportError(error, isCipherCreate: false, taskDelegate: taskDelegate)
        }
    }

    // MARK: - Response Validation & Error Classification

    private func validateResponse(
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

    private func mapTransportError(
        _ error: Error,
        isCipherCreate: Bool,
        taskDelegate: DirectHTTPDelegate
    ) -> NetworkingError {
        if taskDelegate.pinningDidFail {
            return .pinningFailed
        }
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
