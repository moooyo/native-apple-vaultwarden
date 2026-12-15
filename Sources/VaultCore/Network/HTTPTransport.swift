import CryptoKit
import Foundation
import os
import Security

/// Strict `URLSession` delegate enforcing zero redirects, zero caching,
/// optional SPKI SHA-256 certificate pinning (including self-signed homelab leaves),
/// optional private Root CA anchors, optional mTLS client certificates, and cancellation
/// of all other authentication challenges.
public final class DirectHTTPDelegate: NSObject, URLSessionTaskDelegate, URLSessionDataDelegate, Sendable {
    private struct Flags: Sendable {
        var pinningDidFail: Bool = false
        var redirectWasBlocked: Bool = false
    }

    public let pinnedSPKISHA256: Set<Data>
    public let customRootCADER: [Data]
    public let clientCertificatePKCS12: Data?
    public let clientCertificatePassword: String?
    private let flags = OSAllocatedUnfairLock(initialState: Flags())

    public var pinningDidFail: Bool {
        flags.withLock { $0.pinningDidFail }
    }

    public var redirectWasBlocked: Bool {
        flags.withLock { $0.redirectWasBlocked }
    }

    public init(
        pinnedSPKISHA256: Set<Data> = [],
        customRootCADER: [Data] = [],
        clientCertificatePKCS12: Data? = nil,
        clientCertificatePassword: String? = nil
    ) {
        self.pinnedSPKISHA256 = pinnedSPKISHA256
        self.customRootCADER = customRootCADER
        self.clientCertificatePKCS12 = clientCertificatePKCS12
        self.clientCertificatePassword = clientCertificatePassword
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
        let method = challenge.protectionSpace.authenticationMethod

        if method == NSURLAuthenticationMethodClientCertificate {
            guard let pkcs12 = clientCertificatePKCS12,
                  let credential = Self.importClientCredential(
                      pkcs12: pkcs12,
                      password: clientCertificatePassword ?? ""
                  ) else {
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
            completionHandler(.useCredential, credential)
            return
        }

        guard method == NSURLAuthenticationMethodServerTrust else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        if pinnedSPKISHA256.isEmpty && customRootCADER.isEmpty {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        guard let serverTrust = challenge.protectionSpace.serverTrust else {
            flags.withLock { $0.pinningDidFail = true }
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        guard Self.evaluateServerTrust(
            serverTrust,
            pinnedSPKISHA256: pinnedSPKISHA256,
            customRootCADER: customRootCADER
        ) else {
            flags.withLock { $0.pinningDidFail = true }
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        completionHandler(.useCredential, URLCredential(trust: serverTrust))
    }

    // MARK: - SPKI SHA-256 Pinning, Private Root CA & mTLS Helpers

    /// Evaluates server TLS trust against optional explicit SPKI SHA-256 pins and/or custom
    /// Evaluates a `SecTrust` against optional SPKI SHA-256 certificate pins and optional
    /// DER-encoded Root CA certificates.
    ///
    /// - Always runs `SecTrustEvaluateWithError` first (with `customRootCADER` installed as
    ///   additional trust anchors when provided). When `pinnedSPKISHA256` is non-empty, at least
    ///   one certificate in the resulting **verified** chain must match a configured pin.
    /// - If standard/custom-CA evaluation fails while `pinnedSPKISHA256` is non-empty, a
    ///   self-signed leaf certificate (homelab Vaultwarden) is accepted ONLY if the **leaf**
    ///   certificate's own SPKI digest matches a pin AND re-evaluating `SecTrustEvaluateWithError`
    ///   with `[leaf]` as the sole anchor succeeds (enforcing signature, validity, and hostname).
    ///   Unverified non-leaf certificates in peer-supplied chains are never trusted.
    public static func evaluateServerTrust(
        _ trust: SecTrust,
        pinnedSPKISHA256: Set<Data>,
        customRootCADER: [Data]
    ) -> Bool {
        if !customRootCADER.isEmpty {
            let anchors = customRootCADER.compactMap { der in
                SecCertificateCreateWithData(nil, der as CFData)
            }
            guard !anchors.isEmpty else {
                return false
            }
            guard SecTrustSetAnchorCertificates(trust, anchors as CFArray) == errSecSuccess,
                  SecTrustSetAnchorCertificatesOnly(trust, false) == errSecSuccess else {
                return false
            }
        }

        var trustError: CFError?
        if SecTrustEvaluateWithError(trust, &trustError) {
            guard !pinnedSPKISHA256.isEmpty else {
                return true
            }
            guard let verifiedChain = SecTrustCopyCertificateChain(trust) as? [SecCertificate] else {
                return false
            }
            return verifiedChain.contains { certificate in
                guard let digest = spkiSHA256(for: certificate) else { return false }
                return pinnedSPKISHA256.contains(digest)
            }
        }

        guard !pinnedSPKISHA256.isEmpty,
              let rawChain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let leaf = rawChain.first,
              let leafDigest = spkiSHA256(for: leaf),
              pinnedSPKISHA256.contains(leafDigest) else {
            return false
        }

        guard SecTrustSetAnchorCertificates(trust, [leaf] as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess else {
            return false
        }

        var pinnedLeafError: CFError?
        return SecTrustEvaluateWithError(trust, &pinnedLeafError)
    }

    /// Verifies that at least one certificate in the presented chain matches one of the pinned
    /// SPKI SHA-256 digests (accepting explicitly pinned self-signed leaves, rejecting mismatches).
    public static func evaluatePinnedTrust(_ trust: SecTrust, against pins: Set<Data>) -> Bool {
        guard !pins.isEmpty else { return true }
        return evaluateServerTrust(trust, pinnedSPKISHA256: pins, customRootCADER: [])
    }

    /// Imports a PKCS#12 client identity for mutual TLS (mTLS) authentication.
    public static func importClientCredential(
        pkcs12: Data,
        password: String = ""
    ) -> URLCredential? {
        let options: [CFString: Any] = [
            kSecImportExportPassphrase: password,
        ]
        var rawItems: CFArray?
        let status = SecPKCS12Import(pkcs12 as CFData, options as CFDictionary, &rawItems)
        guard status == errSecSuccess,
              let items = rawItems as? [[CFString: Any]],
              let first = items.first,
              let rawIdentity = first[kSecImportItemIdentity] else {
            return nil
        }
        // CoreFoundation toll-free cast: kSecImportItemIdentity is guaranteed to be SecIdentity.
        let identity = rawIdentity as! SecIdentity
        let certChain = first[kSecImportItemCertChain] as? [SecCertificate]
        return URLCredential(
            identity: identity,
            certificates: certChain,
            persistence: .forSession
        )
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
/// optional SPKI SHA-256 pinning, streaming response byte caps, streaming file uploads, and
/// non-idempotent cipher create classification.
public final class HTTPTransport: Sendable {
    /// Default upper bound (64 MiB) on buffered HTTP response bodies.
    public static let defaultMaximumResponseBytes = 64 * 1024 * 1024

    /// Default upper bound (4 MiB) on buffered HTTP response bodies for file uploads
    /// and small unauthenticated metadata endpoints.
    public static let defaultUploadMaximumResponseBytes = 4 * 1024 * 1024

    public let pinnedSPKISHA256: Set<Data>
    public let customHeaders: [String: String]
    public let customRootCADER: [Data]
    public let clientCertificatePKCS12: Data?
    public let clientCertificatePassword: String?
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
    ///   - customHeaders: Optional sanitized custom HTTP headers injected onto outgoing requests.
    ///   - customRootCADER: Optional DER-encoded private Root CA certificates trusted alongside system roots.
    ///   - clientCertificatePKCS12: Optional PKCS#12 identity archive for mTLS client authentication.
    ///   - clientCertificatePassword: Optional passphrase for `clientCertificatePKCS12`.
    ///   - baseConfiguration: Optional configuration (e.g. with `protocolClasses` for unit testing).
    ///     Ephemeral security invariants (no cookies, no cache, no credential storage) are always enforced.
    public init(
        pinnedSPKISHA256: Set<Data> = [],
        customHeaders: [String: String] = [:],
        customRootCADER: [Data] = [],
        clientCertificatePKCS12: Data? = nil,
        clientCertificatePassword: String? = nil,
        baseConfiguration: URLSessionConfiguration? = nil
    ) {
        self.pinnedSPKISHA256 = pinnedSPKISHA256
        self.customHeaders = ServerEnvironment.sanitizeCustomHeaders(customHeaders)
        self.customRootCADER = customRootCADER
        self.clientCertificatePKCS12 = clientCertificatePKCS12
        self.clientCertificatePassword = clientCertificatePassword
        let delegate = DirectHTTPDelegate(
            pinnedSPKISHA256: pinnedSPKISHA256,
            customRootCADER: customRootCADER,
            clientCertificatePKCS12: clientCertificatePKCS12,
            clientCertificatePassword: clientCertificatePassword
        )
        self.sessionDelegate = delegate
        let config = Self.makeEphemeralConfiguration(basedOn: baseConfiguration)
        self.session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    }

    /// Convenience initializer adopting all TLS pinning, private CA, mTLS, and custom header
    /// settings from `environment`.
    public convenience init(
        environment: ServerEnvironment,
        baseConfiguration: URLSessionConfiguration? = nil
    ) {
        self.init(
            pinnedSPKISHA256: environment.pinnedSPKISHA256,
            customHeaders: environment.customHeaders,
            customRootCADER: environment.customRootCADER,
            clientCertificatePKCS12: environment.clientCertificatePKCS12,
            clientCertificatePassword: environment.clientCertificatePassword,
            baseConfiguration: baseConfiguration
        )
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
        ServerEnvironment.applyCustomHeaders(customHeaders, to: &sanitizedRequest)

        let dataTask = session.dataTask(with: sanitizedRequest)
        return try await executeBoundedTask(
            dataTask,
            expectedURL: expectedURL,
            isCipherCreate: isCipherCreate,
            pinnedSPKISHA256: pinnedSPKISHA256,
            customRootCADER: customRootCADER,
            clientCertificatePKCS12: clientCertificatePKCS12,
            clientCertificatePassword: clientCertificatePassword,
            maximumResponseBytes: maximumResponseBytes
        )
    }

    /// Streams a file from disk as the request body without buffering the full file in memory,
    /// while capping the buffered response body to `maximumResponseBytes`.
    /// Set `applyServerPin` to `false` for external third-party upload targets (such as Azure Blob Storage)
    /// that present their own TLS certificate chain rather than the Bitwarden server's SPKI pin.
    public func uploadFile(
        _ request: URLRequest,
        fileURL: URL,
        applyServerPin: Bool = true,
        maximumResponseBytes: Int = HTTPTransport.defaultUploadMaximumResponseBytes
    ) async throws -> (Data, HTTPURLResponse) {
        guard let expectedURL = request.url else {
            throw NetworkingError.invalidServerURL
        }
        var sanitizedRequest = request
        sanitizedRequest.httpShouldHandleCookies = false
        sanitizedRequest.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        if applyServerPin {
            ServerEnvironment.applyCustomHeaders(customHeaders, to: &sanitizedRequest)
        }

        let uploadTask = session.uploadTask(with: sanitizedRequest, fromFile: fileURL)
        return try await executeBoundedTask(
            uploadTask,
            expectedURL: expectedURL,
            isCipherCreate: false,
            pinnedSPKISHA256: applyServerPin ? pinnedSPKISHA256 : [],
            customRootCADER: applyServerPin ? customRootCADER : [],
            clientCertificatePKCS12: applyServerPin ? clientCertificatePKCS12 : nil,
            clientCertificatePassword: applyServerPin ? clientCertificatePassword : nil,
            maximumResponseBytes: maximumResponseBytes
        )
    }

    /// Streams an HTTP response body directly to `destinationURL` on disk without buffering the
    /// full payload in memory, enforcing redirect blocking, optional server SPKI/CA/mTLS pinning,
    /// and a strict `maximumResponseBytes` ceiling.
    public func downloadToFile(
        _ request: URLRequest,
        destinationURL: URL,
        applyServerPin: Bool = true,
        maximumResponseBytes: Int
    ) async throws -> HTTPURLResponse {
        guard let expectedURL = request.url else {
            throw NetworkingError.invalidServerURL
        }
        var sanitizedRequest = request
        sanitizedRequest.httpShouldHandleCookies = false
        sanitizedRequest.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        if applyServerPin {
            ServerEnvironment.applyCustomHeaders(customHeaders, to: &sanitizedRequest)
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

        let dataTask = session.dataTask(with: sanitizedRequest)
        let (_, response) = try await executeBoundedTask(
            dataTask,
            expectedURL: expectedURL,
            isCipherCreate: false,
            pinnedSPKISHA256: applyServerPin ? pinnedSPKISHA256 : [],
            customRootCADER: applyServerPin ? customRootCADER : [],
            clientCertificatePKCS12: applyServerPin ? clientCertificatePKCS12 : nil,
            clientCertificatePassword: applyServerPin ? clientCertificatePassword : nil,
            maximumResponseBytes: maximumResponseBytes,
            outputFileHandle: outputHandle
        )
        return response
    }

    private func executeBoundedTask(
        _ task: URLSessionDataTask,
        expectedURL: URL,
        isCipherCreate: Bool,
        pinnedSPKISHA256: Set<Data>,
        customRootCADER: [Data],
        clientCertificatePKCS12: Data?,
        clientCertificatePassword: String?,
        maximumResponseBytes: Int,
        outputFileHandle: FileHandle? = nil
    ) async throws -> (Data, HTTPURLResponse) {
        let delegate = BoundedHTTPDelegate(
            expectedURL: expectedURL,
            maximumResponseBytes: max(0, maximumResponseBytes),
            isCipherCreate: isCipherCreate,
            pinnedSPKISHA256: pinnedSPKISHA256,
            customRootCADER: customRootCADER,
            clientCertificatePKCS12: clientCertificatePKCS12,
            clientCertificatePassword: clientCertificatePassword,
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

// MARK: - Streaming Bounded Response Delegate

private final class BoundedHTTPDelegate: NSObject, URLSessionDataDelegate, URLSessionTaskDelegate, Sendable {
    private struct State: @unchecked Sendable {
        var continuation: CheckedContinuation<(Data, HTTPURLResponse), Error>?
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
        pinnedSPKISHA256: Set<Data>,
        customRootCADER: [Data] = [],
        clientCertificatePKCS12: Data? = nil,
        clientCertificatePassword: String? = nil,
        outputFileHandle: FileHandle? = nil
    ) {
        self.expectedURL = expectedURL
        self.maximumResponseBytes = maximumResponseBytes
        self.isCipherCreate = isCipherCreate
        self.securityDelegate = DirectHTTPDelegate(
            pinnedSPKISHA256: pinnedSPKISHA256,
            customRootCADER: customRootCADER,
            clientCertificatePKCS12: clientCertificatePKCS12,
            clientCertificatePassword: clientCertificatePassword
        )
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
                cont = state.continuation
                state.continuation = nil
                state.buffer.removeAll(keepingCapacity: false)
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
            let handleToClose = state.withLock { state -> FileHandle? in
                state.activeFileWrites -= 1
                return state.takeHandleToCloseIfIdle()
            }
            try? handleToClose?.close()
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

            if securityDelegate.pinningDidFail {
                state.buffer.removeAll(keepingCapacity: false)
                return (cont, .failure(.pinningFailed), handleToClose)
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
