import CoreGraphics
import Foundation
import ImageIO
import os
import UniformTypeIdentifiers

/// Hardened website icon fetcher with:
/// - Privacy-first default (`enabled == false`),
/// - Ephemeral `URLSession` + `DirectHTTPDelegate` (zero cookies, zero redirects, optional SPKI pinning / custom CA / mTLS),
/// - Private/internal TLD, homelab/wildcard DNS suffix, and IP-literal domain filter,
/// - Bounded concurrency limiter (default max 6 concurrent downloads),
/// - Negative caching (10-minute TTL for 404/failed domains),
/// - Chunked download capped at 256 KB (no byte-by-byte loop),
/// - True `withTaskCancellationHandler` per-waiter cancellation and single-flight coalescing,
/// - Strict `CGImageSource` raster validation (PNG/JPEG/WebP/ICO only, <= 1024 px, <= 16 frames, downsampled to 128 px PNG),
/// - Bounded LRU cache (max 128 entries).
public actor WebsiteIconFetcher {
    public static let maxDownloadBytes = 256 * 1024
    public static let maxImageDimension = 1024
    public static let maxFrameCount = 16
    public static let targetMaxPixelSize = 128
    public static let defaultMaxCacheEntries = 128
    public static let defaultMaxConcurrentFetches = 6
    public static let defaultNegativeCacheTTL: Duration = .seconds(600)

    private static let allowedRasterUTIs: Set<String> = [
        "public.png",
        "public.jpeg",
        "org.webmproject.webp",
        "com.microsoft.ico",
    ]

    private static let allowedRasterMIMETypes: Set<String> = [
        "image/png",
        "image/jpeg",
        "image/jpg",
        "image/webp",
        "image/x-icon",
        "image/vnd.microsoft.icon",
        "application/octet-stream",
    ]

    private static let blockedTLDs: Set<String> = [
        "local",
        "localhost",
        "internal",
        "lan",
        "home",
        "arpa",
        "corp",
        "intranet",
        "localdomain",
        "invalid",
        "test",
        "example",
        "onion",
        "i2p",
        "private",
        "workgroup",
        "box",
    ]

    private static let blockedSuffixes: [String] = [
        "ts.net",
        "fritz.box",
        "nip.io",
        "sslip.io",
        "xip.io",
    ]

    private struct InFlightFetch {
        let id: UUID
        let downloadTask: Task<Void, Never>
        var waiters: [UUID: CheckedContinuation<Data?, Never>]
    }

    private struct SlotWaiter {
        let id: UUID
        let continuation: CheckedContinuation<Bool, Never>
    }

    public let environment: ServerEnvironment
    public let maxCacheEntries: Int
    public let maxConcurrentFetches: Int
    public let negativeCacheTTL: Duration
    public private(set) var enabled: Bool

    private let nowProvider: @Sendable () -> ContinuousClock.Instant
    private let session: URLSession
    private let sessionDelegate: DirectHTTPDelegate
    private let pinnedSPKISHA256: Set<Data>
    private let customRootCADER: [Data]
    private let clientCertificatePKCS12: Data?
    private let clientCertificatePassword: String?

    private var cache: [String: Data] = [:]
    private var lruOrder: [String] = []
    private var negativeCache: [String: ContinuousClock.Instant] = [:]
    private var negativeLRUOrder: [String] = []
    private var pendingWaiters: Set<UUID> = []
    private var inFlight: [String: InFlightFetch] = [:]
    private var activeDownloadCount: Int = 0
    private var pendingSlotWaiters: Set<UUID> = []
    private var slotWaiters: [SlotWaiter] = []

    public var cachedCount: Int {
        cache.count
    }

    /// Exposes a snapshot of the session's active `URLSessionConfiguration` for verification.
    public var sessionConfiguration: URLSessionConfiguration {
        session.configuration
    }

    public init(
        environment: ServerEnvironment,
        enabled: Bool = false,
        maxCacheEntries: Int = WebsiteIconFetcher.defaultMaxCacheEntries,
        maxConcurrentFetches: Int = WebsiteIconFetcher.defaultMaxConcurrentFetches,
        negativeCacheTTL: Duration = WebsiteIconFetcher.defaultNegativeCacheTTL,
        baseConfiguration: URLSessionConfiguration? = nil,
        now: @escaping @Sendable () -> ContinuousClock.Instant = { .now }
    ) {
        self.environment = environment
        self.enabled = enabled
        self.maxCacheEntries = max(1, maxCacheEntries)
        self.maxConcurrentFetches = max(1, maxConcurrentFetches)
        self.negativeCacheTTL = negativeCacheTTL
        self.nowProvider = now
        self.pinnedSPKISHA256 = environment.pinnedSPKISHA256
        self.customRootCADER = environment.customRootCADER
        self.clientCertificatePKCS12 = environment.clientCertificatePKCS12
        self.clientCertificatePassword = environment.clientCertificatePassword

        let delegate = DirectHTTPDelegate(
            pinnedSPKISHA256: environment.pinnedSPKISHA256,
            customRootCADER: environment.customRootCADER,
            clientCertificatePKCS12: environment.clientCertificatePKCS12,
            clientCertificatePassword: environment.clientCertificatePassword
        )
        self.sessionDelegate = delegate
        let config = HTTPTransport.makeEphemeralConfiguration(basedOn: baseConfiguration)
        self.session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    }

    deinit {
        for waiter in slotWaiters {
            waiter.continuation.resume(returning: false)
        }
        for entry in inFlight.values {
            entry.downloadTask.cancel()
            for continuation in entry.waiters.values {
                continuation.resume(returning: nil)
            }
        }
        session.finishTasksAndInvalidate()
    }

    /// Enables or disables icon fetching. Disabling cancels all active downloads so zero
    /// network traffic occurs while disabled.
    public func setEnabled(_ newValue: Bool) {
        self.enabled = newValue
        if !newValue {
            cancelAllInFlight()
        }
    }

    /// Clears the in-memory positive and negative LRU icon caches.
    public func clearCache() {
        cache.removeAll()
        lruOrder.removeAll()
        negativeCache.removeAll()
        negativeLRUOrder.removeAll()
    }

    /// Fetches, validates, downsamples, and caches the icon for `domain` (or a URI containing a domain).
    ///
    /// Returns `nil` with zero network requests if `enabled == false`, if `domain` is negatively cached,
    /// or if `domain` is private, internal, an IP literal, or malformed. Supports true per-waiter task cancellation.
    public func iconData(for domain: String) async -> Data? {
        guard enabled else { return nil }
        guard let host = Self.normalizedAllowedHost(from: domain) else { return nil }

        if let cached = cacheLookup(host) {
            return cached
        }

        if isNegativelyCached(host) {
            return nil
        }

        if Task.isCancelled {
            return nil
        }

        let waiterID = UUID()
        pendingWaiters.insert(waiterID)

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                self.attachWaiter(host: host, waiterID: waiterID, continuation: continuation)
            }
        } onCancel: {
            Task {
                await self.cancelWaiter(host: host, waiterID: waiterID)
            }
        }
    }

    // MARK: - Domain Filtering

    /// Returns `true` when `domain` resolves to a public DNS hostname permitted for icon lookup.
    public static func isAllowedDomain(_ domain: String) -> Bool {
        normalizedAllowedHost(from: domain) != nil
    }

    /// Extracts and validates a public DNS hostname from a bare domain or HTTP(S) URI.
    public static func normalizedAllowedHost(from input: String) -> String? {
        guard !input.isEmpty else { return nil }

        // Reject any control character or whitespace upfront.
        for scalar in input.unicodeScalars {
            if scalar.value <= 0x20 || scalar.value == 0x7F
                || CharacterSet.whitespacesAndNewlines.contains(scalar)
                || CharacterSet.controlCharacters.contains(scalar) {
                return nil
            }
        }

        let rawHost: String
        if input.contains("://") {
            guard let components = URLComponents(string: input),
                  let scheme = components.scheme?.lowercased(),
                  (scheme == "https" || scheme == "http"),
                  let extracted = components.host,
                  !extracted.isEmpty else {
                return nil
            }
            rawHost = extracted
        } else {
            rawHost = input
        }

        var host = rawHost.lowercased()
        if host.hasSuffix(".") {
            host.removeLast()
        }

        guard !host.isEmpty,
              host.utf8.count <= 253,
              !host.contains(":"),
              !host.contains("["),
              !host.contains("]"),
              (try? ServerEnvironment.validatePathComponent(host)) != nil else {
            return nil
        }

        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        // Require at least two labels (blocks single-label intranet hosts like `localhost` or `router`).
        guard labels.count >= 2 else { return nil }

        for label in labels {
            guard !label.isEmpty,
                  label.utf8.count <= 63,
                  !label.hasPrefix("-"),
                  !label.hasSuffix("-") else {
                return nil
            }
            for byte in label.utf8 {
                let isLowerAlpha = (byte >= 97 && byte <= 122)
                let isDigit = (byte >= 48 && byte <= 57)
                let isHyphen = (byte == 45)
                guard isLowerAlpha || isDigit || isHyphen else {
                    return nil
                }
            }
        }

        guard let tld = labels.last else { return nil }
        let tldString = String(tld)

        // All-numeric TLD catches all dotted-quad IPv4 literals (decimal, octal, etc.).
        if tldString.allSatisfy(\.isNumber) {
            return nil
        }

        // Reject hex/octal/shorthand IPv4 encodings (`inet_aton`) and strict IPv4/IPv6 literals (`inet_pton`).
        var ipv4Addr = in_addr()
        if inet_pton(AF_INET, host, &ipv4Addr) == 1 || inet_aton(host, &ipv4Addr) != 0 {
            return nil
        }
        var ipv6Addr = in6_addr()
        if inet_pton(AF_INET6, host, &ipv6Addr) == 1 {
            return nil
        }

        if blockedTLDs.contains(tldString) {
            return nil
        }

        if blockedSuffixes.contains(where: { host == $0 || host.hasSuffix(".\($0)") }) {
            return nil
        }

        return host
    }

    // MARK: - Image Validation & Downsampling

    /// Validates raw image bytes via `CGImageSource`, rejecting non-raster types (including SVG),
    /// images exceeding 1024 px in either dimension, or animations exceeding 16 frames,
    /// and returns a downsampled (<= 128 px) re-encoded PNG.
    public static func sanitizeImageData(_ data: Data) -> Data? {
        guard !data.isEmpty, data.count <= maxDownloadBytes else {
            return nil
        }

        let sourceOptions: [CFString: Any] = [
            kCGImageSourceShouldCache: false,
            kCGImageSourceShouldAllowFloat: false,
        ]
        guard let source = CGImageSourceCreateWithData(data as CFData, sourceOptions as CFDictionary) else {
            return nil
        }

        guard let uti = CGImageSourceGetType(source) as String?,
              allowedRasterUTIs.contains(uti) else {
            return nil
        }

        let frameCount = CGImageSourceGetCount(source)
        guard frameCount >= 1, frameCount <= maxFrameCount else {
            return nil
        }

        guard let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let width = (properties[kCGImagePropertyPixelWidth] as? NSNumber)?.intValue,
              let height = (properties[kCGImagePropertyPixelHeight] as? NSNumber)?.intValue,
              width > 0, height > 0,
              width <= maxImageDimension, height <= maxImageDimension else {
            return nil
        }

        let maxPixel = min(targetMaxPixelSize, max(width, height))
        let thumbnailOptions: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: maxPixel,
        ]
        guard let cgImage = CGImageSourceCreateThumbnailAtIndex(
            source,
            0,
            thumbnailOptions as CFDictionary
        ) else {
            return nil
        }

        let output = NSMutableData()
        guard let destination = CGImageDestinationCreateWithData(
            output,
            UTType.png.identifier as CFString,
            1,
            nil
        ) else {
            return nil
        }
        CGImageDestinationAddImage(destination, cgImage, nil)
        guard CGImageDestinationFinalize(destination) else {
            return nil
        }
        return output as Data
    }

    // MARK: - Single-Flight Waiter Management

    private func attachWaiter(
        host: String,
        waiterID: UUID,
        continuation: CheckedContinuation<Data?, Never>
    ) {
        let wasPending = pendingWaiters.remove(waiterID) != nil
        guard wasPending, enabled, !Task.isCancelled else {
            continuation.resume(returning: nil)
            return
        }

        if let cached = cacheLookup(host) {
            continuation.resume(returning: cached)
            return
        }

        if isNegativelyCached(host) {
            continuation.resume(returning: nil)
            return
        }

        if var existing = inFlight[host] {
            existing.waiters[waiterID] = continuation
            inFlight[host] = existing
            return
        }

        let fetchID = UUID()
        let downloadTask = Task<Void, Never> { [weak self] in
            guard let self else { return }
            let acquired = await self.acquireDownloadSlot()
            guard acquired else {
                await self.finishInFlight(host: host, fetchID: fetchID, result: nil, wasCancelled: true)
                return
            }
            let result = await self.performDownloadAndSanitize(host: host)
            let wasCancelled = Task.isCancelled
            await self.releaseDownloadSlot()
            await self.finishInFlight(host: host, fetchID: fetchID, result: result, wasCancelled: wasCancelled)
        }

        inFlight[host] = InFlightFetch(
            id: fetchID,
            downloadTask: downloadTask,
            waiters: [waiterID: continuation]
        )
    }

    private func cancelWaiter(host: String, waiterID: UUID) {
        if pendingWaiters.remove(waiterID) != nil {
            return
        }
        guard var entry = inFlight[host],
              let continuation = entry.waiters.removeValue(forKey: waiterID) else {
            return
        }

        if entry.waiters.isEmpty {
            inFlight.removeValue(forKey: host)
            entry.downloadTask.cancel()
        } else {
            inFlight[host] = entry
        }

        continuation.resume(returning: nil)
    }

    private func finishInFlight(
        host: String,
        fetchID: UUID,
        result: Data?,
        wasCancelled: Bool
    ) {
        guard let current = inFlight[host], current.id == fetchID else {
            return
        }
        let entry = inFlight.removeValue(forKey: host) ?? current
        if enabled {
            if let result {
                negativeCache.removeValue(forKey: host)
                if let idx = negativeLRUOrder.firstIndex(of: host) {
                    negativeLRUOrder.remove(at: idx)
                }
                cacheInsert(host: host, data: result)
            } else if !wasCancelled {
                recordNegativeCache(host: host)
            }
        }
        for continuation in entry.waiters.values {
            continuation.resume(returning: enabled ? result : nil)
        }
    }

    private func cancelAllInFlight() {
        let active = inFlight
        inFlight.removeAll()
        pendingWaiters.removeAll()
        pendingSlotWaiters.removeAll()
        let queuedSlots = slotWaiters
        slotWaiters.removeAll()
        for waiter in queuedSlots {
            waiter.continuation.resume(returning: false)
        }
        for entry in active.values {
            entry.downloadTask.cancel()
            for continuation in entry.waiters.values {
                continuation.resume(returning: nil)
            }
        }
    }

    // MARK: - Bounded Concurrency Limiter

    private func acquireDownloadSlot() async -> Bool {
        guard enabled, !Task.isCancelled else { return false }
        if activeDownloadCount < maxConcurrentFetches {
            activeDownloadCount += 1
            return true
        }

        let slotWaiterID = UUID()
        pendingSlotWaiters.insert(slotWaiterID)

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                self.attachSlotWaiter(id: slotWaiterID, continuation: continuation)
            }
        } onCancel: {
            Task { [weak self] in
                await self?.cancelSlotWaiter(id: slotWaiterID)
            }
        }
    }

    private func attachSlotWaiter(id: UUID, continuation: CheckedContinuation<Bool, Never>) {
        let wasPending = pendingSlotWaiters.remove(id) != nil
        guard wasPending, enabled, !Task.isCancelled else {
            continuation.resume(returning: false)
            return
        }
        if activeDownloadCount < maxConcurrentFetches {
            activeDownloadCount += 1
            continuation.resume(returning: true)
            return
        }
        slotWaiters.append(SlotWaiter(id: id, continuation: continuation))
    }

    private func cancelSlotWaiter(id: UUID) {
        if pendingSlotWaiters.remove(id) != nil {
            return
        }
        if let index = slotWaiters.firstIndex(where: { $0.id == id }) {
            let removed = slotWaiters.remove(at: index)
            removed.continuation.resume(returning: false)
        }
    }

    private func releaseDownloadSlot() {
        while !slotWaiters.isEmpty {
            let next = slotWaiters.removeFirst()
            if enabled {
                next.continuation.resume(returning: true)
                return
            } else {
                next.continuation.resume(returning: false)
            }
        }
        activeDownloadCount = max(0, activeDownloadCount - 1)
    }

    // MARK: - Chunked Download (Capped at 256 KB)

    private nonisolated func performDownloadAndSanitize(host: String) async -> Data? {
        guard let iconURL = try? environment.iconURL(domain: host) else {
            return nil
        }

        var request = URLRequest(url: iconURL)
        request.httpMethod = "GET"
        request.httpShouldHandleCookies = false
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        ServerEnvironment.applyCustomHeaders(environment.customHeaders, to: &request)

        let rawData = await downloadChunked(
            request: request,
            expectedURL: iconURL,
            maxBytes: Self.maxDownloadBytes
        )
        guard let rawData, !Task.isCancelled else {
            return nil
        }
        return Self.sanitizeImageData(rawData)
    }

    private nonisolated func downloadChunked(
        request: URLRequest,
        expectedURL: URL,
        maxBytes: Int
    ) async -> Data? {
        let delegate = ChunkedIconDownloadDelegate(
            expectedURL: expectedURL,
            maxBytes: maxBytes,
            allowedMIMETypes: Self.allowedRasterMIMETypes,
            pinnedSPKISHA256: pinnedSPKISHA256,
            customRootCADER: customRootCADER,
            clientCertificatePKCS12: clientCertificatePKCS12,
            clientCertificatePassword: clientCertificatePassword
        )
        let dataTask = session.dataTask(with: request)
        dataTask.delegate = delegate

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                delegate.start(task: dataTask, continuation: continuation)
            }
        } onCancel: {
            delegate.cancel(task: dataTask)
        }
    }

    // MARK: - Bounded LRU Cache & Negative Cache

    private func cacheLookup(_ host: String) -> Data? {
        guard let data = cache[host] else { return nil }
        if let index = lruOrder.firstIndex(of: host) {
            lruOrder.remove(at: index)
        }
        lruOrder.append(host)
        return data
    }

    private func cacheInsert(host: String, data: Data) {
        if cache[host] != nil, let index = lruOrder.firstIndex(of: host) {
            lruOrder.remove(at: index)
        }
        cache[host] = data
        lruOrder.append(host)

        while lruOrder.count > maxCacheEntries {
            let evicted = lruOrder.removeFirst()
            cache.removeValue(forKey: evicted)
        }
    }

    private func isNegativelyCached(_ host: String) -> Bool {
        guard let expiresAt = negativeCache[host] else { return false }
        if nowProvider() < expiresAt {
            return true
        }
        negativeCache.removeValue(forKey: host)
        if let idx = negativeLRUOrder.firstIndex(of: host) {
            negativeLRUOrder.remove(at: idx)
        }
        return false
    }

    private func recordNegativeCache(host: String) {
        let expiresAt = nowProvider().advanced(by: negativeCacheTTL)
        if negativeCache[host] != nil, let idx = negativeLRUOrder.firstIndex(of: host) {
            negativeLRUOrder.remove(at: idx)
        }
        negativeCache[host] = expiresAt
        negativeLRUOrder.append(host)

        let maxNegativeEntries = max(maxCacheEntries * 2, 256)
        while negativeLRUOrder.count > maxNegativeEntries {
            let evicted = negativeLRUOrder.removeFirst()
            negativeCache.removeValue(forKey: evicted)
        }
    }
}

// MARK: - Chunked Download Delegate

private final class ChunkedIconDownloadDelegate: NSObject, URLSessionDataDelegate, URLSessionTaskDelegate, Sendable {
    private struct State: Sendable {
        var continuation: CheckedContinuation<Data?, Never>?
        var buffer = Data()
        var acceptedResponse = false
        var failed = false
        var finished = false
        var cancelled = false
    }

    private let expectedURL: URL
    private let maxBytes: Int
    private let allowedMIMETypes: Set<String>
    private let securityDelegate: DirectHTTPDelegate
    private let state = OSAllocatedUnfairLock(initialState: State())

    init(
        expectedURL: URL,
        maxBytes: Int,
        allowedMIMETypes: Set<String>,
        pinnedSPKISHA256: Set<Data>,
        customRootCADER: [Data] = [],
        clientCertificatePKCS12: Data? = nil,
        clientCertificatePassword: String? = nil
    ) {
        self.expectedURL = expectedURL
        self.maxBytes = maxBytes
        self.allowedMIMETypes = allowedMIMETypes
        self.securityDelegate = DirectHTTPDelegate(
            pinnedSPKISHA256: pinnedSPKISHA256,
            customRootCADER: customRootCADER,
            clientCertificatePKCS12: clientCertificatePKCS12,
            clientCertificatePassword: clientCertificatePassword
        )
        super.init()
    }

    func start(task: URLSessionDataTask, continuation: CheckedContinuation<Data?, Never>) {
        let shouldCancel = state.withLock { state -> Bool in
            if state.cancelled || state.finished {
                state.finished = true
                return true
            }
            state.continuation = continuation
            return false
        }
        if shouldCancel {
            task.cancel()
            continuation.resume(returning: nil)
            return
        }
        task.resume()
    }

    func cancel(task: URLSessionDataTask) {
        let continuationToResume = state.withLock { state -> CheckedContinuation<Data?, Never>? in
            state.cancelled = true
            state.failed = true
            guard !state.finished else { return nil }
            state.finished = true
            let cont = state.continuation
            state.continuation = nil
            state.buffer.removeAll(keepingCapacity: false)
            return cont
        }
        task.cancel()
        continuationToResume?.resume(returning: nil)
    }

    private func complete(with result: Data?) {
        let continuationToResume = state.withLock { state -> CheckedContinuation<Data?, Never>? in
            guard !state.finished else { return nil }
            state.finished = true
            let cont = state.continuation
            state.continuation = nil
            if result == nil {
                state.buffer.removeAll(keepingCapacity: false)
            }
            return cont
        }
        continuationToResume?.resume(returning: result)
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        state.withLock { $0.failed = true }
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
        completionHandler(nil)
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
        guard let http = response as? HTTPURLResponse,
              http.statusCode == 200,
              http.url == expectedURL,
              !securityDelegate.redirectWasBlocked else {
            state.withLock { $0.failed = true }
            completionHandler(.cancel)
            complete(with: nil)
            return
        }

        if response.expectedContentLength > Int64(maxBytes) {
            state.withLock { $0.failed = true }
            completionHandler(.cancel)
            complete(with: nil)
            return
        }

        if let mime = http.mimeType?.lowercased(), !mime.isEmpty {
            guard allowedMIMETypes.contains(mime) else {
                state.withLock { $0.failed = true }
                completionHandler(.cancel)
                complete(with: nil)
                return
            }
        }

        let allow = state.withLock { state -> Bool in
            guard !state.cancelled, !state.failed else { return false }
            state.acceptedResponse = true
            if response.expectedContentLength > 0 {
                state.buffer.reserveCapacity(min(Int(response.expectedContentLength), maxBytes))
            }
            return true
        }

        if allow {
            completionHandler(.allow)
        } else {
            completionHandler(.cancel)
            complete(with: nil)
        }
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        didReceive data: Data
    ) {
        let exceeded = state.withLock { state -> Bool in
            guard state.acceptedResponse, !state.failed, !state.cancelled else { return true }
            if state.buffer.count + data.count > maxBytes {
                state.failed = true
                state.buffer.removeAll(keepingCapacity: false)
                return true
            }
            state.buffer.append(data)
            return false
        }

        if exceeded {
            dataTask.cancel()
            complete(with: nil)
        }
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        didCompleteWithError error: Error?
    ) {
        let payload = state.withLock { state -> Data? in
            guard error == nil,
                  state.acceptedResponse,
                  !state.failed,
                  !state.cancelled,
                  !securityDelegate.redirectWasBlocked,
                  !securityDelegate.pinningDidFail else {
                return nil
            }
            return state.buffer
        }
        complete(with: payload)
    }
}
