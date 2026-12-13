#if canImport(Darwin)
import Darwin
#endif
import Foundation

/// Validated Bitwarden / Vaultwarden server environment supporting both single-origin
/// self-hosted deployments and split-origin Bitwarden Cloud deployments.
public struct ServerEnvironment: Sendable, Equatable, Hashable {
    public let baseURL: URL
    public let identityBaseURL: URL
    public let apiBaseURL: URL
    public let notificationsBaseURL: URL
    public let iconsBaseURL: URL
    public let pinnedSPKISHA256: Set<Data>
    public let allowLoopbackHTTPPort: Int?
    /// Per-account sanitized custom HTTP headers injected onto outgoing server requests
    /// (for example, Cloudflare Access or homelab reverse-proxy headers). Never overrides
    /// `Authorization` or `Content-Type`.
    public let customHeaders: [String: String]
    /// Additional DER-encoded private/homelab Root CA certificates trusted alongside system roots.
    public let customRootCADER: [Data]
    /// Optional PKCS#12 identity archive used for mutual TLS (mTLS) client certificate auth.
    public let clientCertificatePKCS12: Data?
    /// Optional passphrase unlocking `clientCertificatePKCS12`.
    public let clientCertificatePassword: String?

    /// Base64-encoded view of `pinnedSPKISHA256` digests.
    public var pinnedSPKISHA256Strings: Set<String> {
        Set(pinnedSPKISHA256.map { $0.base64EncodedString() })
    }

    /// Initializes a single-origin Vaultwarden / self-hosted Bitwarden environment.
    ///
    /// Routes:
    /// - Identity: `<baseURL>/identity`
    /// - API: `<baseURL>/api`
    /// - Notifications: `<baseURL>/notifications`
    /// - Icons: `<baseURL>/icons`
    public init(
        baseURL: URL,
        pinnedSPKISHA256: Set<Data> = [],
        allowLoopbackHTTPPort: Int? = nil,
        customHeaders: [String: String] = [:],
        customRootCADER: [Data] = [],
        clientCertificatePKCS12: Data? = nil,
        clientCertificatePassword: String? = nil
    ) throws {
        try self.init(
            baseURL: baseURL,
            identityURL: nil,
            apiURL: nil,
            notificationsURL: nil,
            iconsURL: nil,
            pinnedSPKISHA256: pinnedSPKISHA256,
            allowLoopbackHTTPPort: allowLoopbackHTTPPort,
            customHeaders: customHeaders,
            customRootCADER: customRootCADER,
            clientCertificatePKCS12: clientCertificatePKCS12,
            clientCertificatePassword: clientCertificatePassword
        )
    }

    /// Convenience single-origin initializer accepting Base64 (optional `sha256/` prefix) or
    /// 64-character hex SPKI SHA-256 pin strings.
    public init(
        baseURL: URL,
        pinnedSPKISHA256: Set<String>,
        allowLoopbackHTTPPort: Int? = nil,
        customHeaders: [String: String] = [:],
        customRootCADER: [Data] = [],
        clientCertificatePKCS12: Data? = nil,
        clientCertificatePassword: String? = nil
    ) throws {
        try self.init(
            baseURL: baseURL,
            identityURL: nil,
            apiURL: nil,
            notificationsURL: nil,
            iconsURL: nil,
            pinnedSPKISHA256: Self.decodeSPKIPins(pinnedSPKISHA256),
            allowLoopbackHTTPPort: allowLoopbackHTTPPort,
            customHeaders: customHeaders,
            customRootCADER: customRootCADER,
            clientCertificatePKCS12: clientCertificatePKCS12,
            clientCertificatePassword: clientCertificatePassword
        )
    }

    /// Initializes a split-origin Bitwarden environment (or single-origin with selective overrides).
    ///
    /// Any omitted service URL defaults to the standard single-origin path derived from `baseURL`.
    public init(
        baseURL: URL,
        identityURL: URL?,
        apiURL: URL?,
        notificationsURL: URL?,
        iconsURL: URL?,
        pinnedSPKISHA256: Set<Data> = [],
        allowLoopbackHTTPPort: Int? = nil,
        customHeaders: [String: String] = [:],
        customRootCADER: [Data] = [],
        clientCertificatePKCS12: Data? = nil,
        clientCertificatePassword: String? = nil
    ) throws {
        if let port = allowLoopbackHTTPPort, !(1...65535).contains(port) {
            throw NetworkingError.invalidServerURL
        }

        let normalizedBase = try Self.validateBaseURL(
            baseURL,
            allowLoopbackHTTPPort: allowLoopbackHTTPPort
        )

        let normalizedIdentity: URL
        if let identityURL {
            normalizedIdentity = try Self.validateBaseURL(
                identityURL,
                allowLoopbackHTTPPort: allowLoopbackHTTPPort
            )
        } else {
            normalizedIdentity = try Self.appendValidatedComponents(["identity"], to: normalizedBase)
        }

        let normalizedAPI: URL
        if let apiURL {
            normalizedAPI = try Self.validateBaseURL(
                apiURL,
                allowLoopbackHTTPPort: allowLoopbackHTTPPort
            )
        } else {
            normalizedAPI = try Self.appendValidatedComponents(["api"], to: normalizedBase)
        }

        let normalizedNotifications: URL
        if let notificationsURL {
            normalizedNotifications = try Self.validateBaseURL(
                notificationsURL,
                allowLoopbackHTTPPort: allowLoopbackHTTPPort
            )
        } else {
            normalizedNotifications = try Self.appendValidatedComponents(["notifications"], to: normalizedBase)
        }

        let normalizedIcons: URL
        if let iconsURL {
            normalizedIcons = try Self.validateBaseURL(
                iconsURL,
                allowLoopbackHTTPPort: allowLoopbackHTTPPort
            )
        } else {
            normalizedIcons = try Self.appendValidatedComponents(["icons"], to: normalizedBase)
        }

        self.baseURL = normalizedBase
        self.identityBaseURL = normalizedIdentity
        self.apiBaseURL = normalizedAPI
        self.notificationsBaseURL = normalizedNotifications
        self.iconsBaseURL = normalizedIcons
        self.pinnedSPKISHA256 = pinnedSPKISHA256
        self.allowLoopbackHTTPPort = allowLoopbackHTTPPort
        self.customHeaders = Self.sanitizeCustomHeaders(customHeaders)
        self.customRootCADER = customRootCADER
        self.clientCertificatePKCS12 = clientCertificatePKCS12
        self.clientCertificatePassword = clientCertificatePassword
    }

    /// Convenience split-origin initializer accepting Base64 (optional `sha256/` prefix) or
    /// 64-character hex SPKI SHA-256 pin strings.
    public init(
        baseURL: URL,
        identityURL: URL?,
        apiURL: URL?,
        notificationsURL: URL?,
        iconsURL: URL?,
        pinnedSPKISHA256: Set<String>,
        allowLoopbackHTTPPort: Int? = nil,
        customHeaders: [String: String] = [:],
        customRootCADER: [Data] = [],
        clientCertificatePKCS12: Data? = nil,
        clientCertificatePassword: String? = nil
    ) throws {
        try self.init(
            baseURL: baseURL,
            identityURL: identityURL,
            apiURL: apiURL,
            notificationsURL: notificationsURL,
            iconsURL: iconsURL,
            pinnedSPKISHA256: Self.decodeSPKIPins(pinnedSPKISHA256),
            allowLoopbackHTTPPort: allowLoopbackHTTPPort,
            customHeaders: customHeaders,
            customRootCADER: customRootCADER,
            clientCertificatePKCS12: clientCertificatePKCS12,
            clientCertificatePassword: clientCertificatePassword
        )
    }

    // MARK: - Homelab Header & SPKI Pin Helpers

    private static let forbiddenCustomHeaderNames: Set<String> = [
        "authorization",
        "content-type",
    ]

    /// Sanitizes user-configured custom headers by trimming names, skipping empty or malformed
    /// names/values (including CR/LF header-injection attempts), and stripping protected headers
    /// (`Authorization`, `Content-Type`).
    public static func sanitizeCustomHeaders(_ headers: [String: String]) -> [String: String] {
        var sanitized: [String: String] = [:]
        sanitized.reserveCapacity(headers.count)
        var seenLower = Set<String>()
        for (rawName, rawValue) in headers {
            let name = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty else { continue }
            let lower = name.lowercased()
            guard !forbiddenCustomHeaderNames.contains(lower) else { continue }
            guard isValidHeaderName(name), isValidHeaderValue(rawValue) else { continue }
            if seenLower.insert(lower).inserted {
                sanitized[name] = rawValue
            }
        }
        return sanitized
    }

    /// Injects sanitized custom headers onto `request` without overwriting headers already set
    /// explicitly on the request and never overriding `Authorization` or `Content-Type`.
    public static func applyCustomHeaders(_ headers: [String: String], to request: inout URLRequest) {
        guard !headers.isEmpty else { return }
        for (name, value) in sanitizeCustomHeaders(headers) {
            if request.value(forHTTPHeaderField: name) == nil {
                request.setValue(value, forHTTPHeaderField: name)
            }
        }
    }

    /// Decodes a single Base64 (with optional `sha256/` prefix) or 64-char hex SPKI SHA-256 pin.
    public static func decodeSPKIPin(_ raw: String) -> Data? {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.lowercased().hasPrefix("sha256/") {
            trimmed = String(trimmed.dropFirst("sha256/".count))
        }
        if let decoded = Data(base64Encoded: trimmed), decoded.count == 32 {
            return decoded
        }
        let hexClean = trimmed.replacingOccurrences(of: ":", with: "")
        if hexClean.count == 64 {
            var bytes = Data()
            bytes.reserveCapacity(32)
            var index = hexClean.startIndex
            while index < hexClean.endIndex {
                let next = hexClean.index(index, offsetBy: 2)
                guard let byte = UInt8(hexClean[index..<next], radix: 16) else { return nil }
                bytes.append(byte)
                index = next
            }
            return bytes
        }
        return nil
    }

    /// Decodes a set of string SPKI SHA-256 pins into 32-byte `Data` digests.
    public static func decodeSPKIPins(_ pins: Set<String>) -> Set<Data> {
        Set(pins.compactMap(decodeSPKIPin))
    }

    private static func isValidHeaderName(_ name: String) -> Bool {
        for scalar in name.unicodeScalars {
            // RFC 7230 token characters: visible ASCII excluding delimiters and whitespace/control.
            if scalar.value <= 0x20 || scalar.value >= 0x7F {
                return false
            }
            switch scalar {
            case ":", "\r", "\n":
                return false
            default:
                break
            }
        }
        return true
    }

    private static func isValidHeaderValue(_ value: String) -> Bool {
        for scalar in value.unicodeScalars {
            if scalar == "\r" || scalar == "\n" || scalar.value == 0x00 {
                return false
            }
        }
        return true
    }

    // MARK: - Safe URL Builders

    /// Builds an API endpoint URL after validating every path component.
    public func apiURL(
        pathComponents: [String],
        queryItems: [URLQueryItem] = []
    ) throws -> URL {
        try Self.appendValidatedComponents(
            pathComponents,
            queryItems: queryItems,
            to: apiBaseURL
        )
    }

    /// Builds an Identity endpoint URL after validating every path component.
    public func identityURL(pathComponents: [String]) throws -> URL {
        try Self.appendValidatedComponents(
            pathComponents,
            queryItems: [],
            to: identityBaseURL
        )
    }

    /// Builds the SignalR notifications WebSocket URL (`wss://.../hub`, or `ws://` for an
    /// explicit loopback HTTP test override) without embedding credentials in the query string.
    public func notificationsWebSocketURL(connectionToken: String? = nil) throws -> URL {
        let queryItems: [URLQueryItem]
        if let connectionToken, !connectionToken.isEmpty {
            queryItems = [URLQueryItem(name: "id", value: connectionToken)]
        } else {
            queryItems = []
        }
        let httpHub = try Self.appendValidatedComponents(
            ["hub"],
            queryItems: queryItems,
            to: notificationsBaseURL
        )
        guard var components = URLComponents(url: httpHub, resolvingAgainstBaseURL: false) else {
            throw NetworkingError.invalidServerURL
        }
        switch components.scheme?.lowercased() {
        case "https":
            components.scheme = "wss"
        case "http":
            guard allowLoopbackHTTPPort != nil else {
                throw NetworkingError.insecureScheme
            }
            components.scheme = "ws"
        default:
            throw NetworkingError.insecureScheme
        }
        guard let url = components.url else {
            throw NetworkingError.invalidServerURL
        }
        return url
    }

    /// Builds the SignalR `/negotiate` endpoint URL (`https://.../hub/negotiate?negotiateVersion=1`,
    /// or `http://` for an explicit loopback HTTP test override).
    public func notificationsNegotiateURL() throws -> URL {
        try Self.appendValidatedComponents(
            ["hub", "negotiate"],
            queryItems: [URLQueryItem(name: "negotiateVersion", value: "1")],
            to: notificationsBaseURL
        )
    }

    /// Builds a website icon URL (`<iconsBaseURL>/<domain>/icon.png`) after validating `domain`.
    public func iconURL(domain: String) throws -> URL {
        let validated = try Self.validatePathComponent(domain)
        return try Self.appendValidatedComponents([validated, "icon.png"], to: iconsBaseURL)
    }

    /// Validates an external URL (for example, a server-issued Azure Blob upload or download URL)
    /// against this environment's transport security policy and SSRF host restrictions.
    public func validateExternalURL(_ url: URL) throws -> URL {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: true),
              let rawScheme = components.scheme?.lowercased(),
              !rawScheme.isEmpty else {
            throw NetworkingError.invalidServerURL
        }
        guard let host = components.host, !host.isEmpty else {
            throw NetworkingError.invalidServerURL
        }
        guard components.user == nil, components.password == nil else {
            throw NetworkingError.invalidServerURL
        }
        try Self.validateScheme(
            rawScheme,
            host: host,
            port: components.port,
            allowLoopbackHTTPPort: allowLoopbackHTTPPort
        )
        try Self.validateExternalHost(host)
        return url
    }

    /// Validates an attachment download URL (which may be relative to `baseURL`, same-origin
    /// with a homelab/loopback server, or an external signed cloud storage URL such as Azure/S3).
    ///
    /// - Same-origin URLs inherit the configured server's trust policy (allowing homelab private
    ///   hosts and configured loopback test ports) and return `isSameOrigin = true`.
    /// - Cross-origin URLs enforce full `validateExternalHost` SSRF restrictions and return
    ///   `isSameOrigin = false`.
    public func validateDownloadURL(_ rawURL: URL) throws -> (url: URL, isSameOrigin: Bool) {
        let resolved: URL
        if rawURL.scheme == nil {
            guard let absolute = URL(string: rawURL.absoluteString, relativeTo: baseURL)?.absoluteURL else {
                throw NetworkingError.invalidServerURL
            }
            resolved = absolute
        } else {
            resolved = rawURL
        }

        guard let components = URLComponents(url: resolved, resolvingAgainstBaseURL: true),
              let rawScheme = components.scheme?.lowercased(),
              !rawScheme.isEmpty,
              let host = components.host,
              !host.isEmpty,
              components.user == nil,
              components.password == nil else {
            throw NetworkingError.invalidServerURL
        }

        try Self.validateScheme(
            rawScheme,
            host: host,
            port: components.port,
            allowLoopbackHTTPPort: allowLoopbackHTTPPort
        )

        let sameOrigin = Self.matchesOrigin(components, base: baseURL)
            || Self.matchesOrigin(components, base: apiBaseURL)
        if !sameOrigin {
            try Self.validateExternalHost(host)
        }
        return (resolved, sameOrigin)
    }

    private static func matchesOrigin(_ candidate: URLComponents, base: URL) -> Bool {
        guard let baseComponents = URLComponents(url: base, resolvingAgainstBaseURL: true),
              let candidateScheme = candidate.scheme?.lowercased(),
              let baseScheme = baseComponents.scheme?.lowercased(),
              candidateScheme == baseScheme,
              var candidateHost = candidate.host?.lowercased(),
              var baseHost = baseComponents.host?.lowercased() else {
            return false
        }
        if candidateHost.hasSuffix(".") { candidateHost.removeLast() }
        if baseHost.hasSuffix(".") { baseHost.removeLast() }
        guard !candidateHost.isEmpty, candidateHost == baseHost else {
            return false
        }
        let defaultPort = candidateScheme == "https" ? 443 : 80
        let candidatePort = candidate.port ?? defaultPort
        let basePort = baseComponents.port ?? defaultPort
        return candidatePort == basePort
    }

    // MARK: - Path Component Validation

    /// Validates a single dynamic URL path component against traversal, separators,
    /// percent-encoding smuggling, whitespace, and control characters.
    @discardableResult
    public static func validatePathComponent(_ component: String) throws -> String {
        guard !component.isEmpty else {
            throw NetworkingError.invalidPathComponent(component)
        }
        guard component != ".", !component.contains("..") else {
            throw NetworkingError.invalidPathComponent(component)
        }
        for scalar in component.unicodeScalars {
            // Reject ASCII control chars (0x00...0x1F), space (0x20), DEL (0x7F),
            // Unicode whitespace / control characters, and URL structural / encoding delimiters.
            if scalar.value <= 0x20 || scalar.value == 0x7F {
                throw NetworkingError.invalidPathComponent(component)
            }
            if CharacterSet.whitespacesAndNewlines.contains(scalar)
                || CharacterSet.controlCharacters.contains(scalar) {
                throw NetworkingError.invalidPathComponent(component)
            }
            switch scalar {
            case "/", "\\", "%", "?", "#":
                throw NetworkingError.invalidPathComponent(component)
            default:
                break
            }
        }
        return component
    }

    // MARK: - Internal Validation Helpers

    private static func validateBaseURL(
        _ url: URL,
        allowLoopbackHTTPPort: Int?
    ) throws -> URL {
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: true),
              let rawScheme = components.scheme?.lowercased(),
              !rawScheme.isEmpty else {
            throw NetworkingError.invalidServerURL
        }
        guard let host = components.host, !host.isEmpty else {
            throw NetworkingError.invalidServerURL
        }
        guard components.user == nil,
              components.password == nil,
              components.query == nil,
              components.percentEncodedQuery == nil,
              components.fragment == nil,
              components.percentEncodedFragment == nil else {
            throw NetworkingError.invalidServerURL
        }

        try validateScheme(
            rawScheme,
            host: host,
            port: components.port,
            allowLoopbackHTTPPort: allowLoopbackHTTPPort
        )

        // Normalize scheme to lowercase and trim trailing slashes on path.
        components.scheme = rawScheme
        var path = components.percentEncodedPath
        if path.contains("..") || components.path.contains("..") {
            throw NetworkingError.invalidServerURL
        }
        while path.hasSuffix("/") {
            path.removeLast()
        }
        components.percentEncodedPath = path

        guard let normalized = components.url else {
            throw NetworkingError.invalidServerURL
        }
        return normalized
    }

    private static func validateScheme(
        _ lowercasedScheme: String,
        host: String,
        port: Int?,
        allowLoopbackHTTPPort: Int?
    ) throws {
        if lowercasedScheme == "https" {
            return
        }
        if lowercasedScheme == "http",
           let allowedPort = allowLoopbackHTTPPort,
           port == allowedPort,
           isLoopbackHost(host) {
            return
        }
        throw NetworkingError.insecureScheme
    }

    private static let blockedExternalHostTLDs: Set<String> = [
        "localhost",
        "local",
        "internal",
        "lan",
        "home",
        "arpa",
        "corp",
        "intranet",
        "localdomain",
        "private",
        "workgroup",
    ]

    private static func validateExternalHost(_ rawHost: String) throws {
        // Reject whitespace, control characters, and percent-encoded host smuggling.
        for scalar in rawHost.unicodeScalars {
            if scalar.value <= 0x20 || scalar.value == 0x7F
                || CharacterSet.whitespacesAndNewlines.contains(scalar)
                || CharacterSet.controlCharacters.contains(scalar)
                || scalar == "%" {
                throw NetworkingError.invalidServerURL
            }
        }

        // Reject IPv6 bracketed or colon-delimited literals immediately.
        if rawHost.contains(":") || rawHost.contains("[") || rawHost.contains("]") {
            throw NetworkingError.invalidServerURL
        }

        var host = rawHost.lowercased()
        if host.hasSuffix(".") {
            host.removeLast()
        }
        guard !host.isEmpty else {
            throw NetworkingError.invalidServerURL
        }

        // Reject IPv4 (decimal, octal, hex, integer, shorthand) and IPv6 literals.
        var ipv4Addr = in_addr()
        if inet_pton(AF_INET, host, &ipv4Addr) == 1 || inet_aton(host, &ipv4Addr) != 0 {
            throw NetworkingError.invalidServerURL
        }
        var ipv6Addr = in6_addr()
        if inet_pton(AF_INET6, host, &ipv6Addr) == 1 {
            throw NetworkingError.invalidServerURL
        }

        // Require at least two non-empty DNS labels (blocks single-label hosts like `localhost` or `internal`).
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2, !labels.contains(where: \.isEmpty) else {
            throw NetworkingError.invalidServerURL
        }

        guard let tld = labels.last else {
            throw NetworkingError.invalidServerURL
        }
        let tldString = String(tld)
        if tldString.allSatisfy(\.isNumber) || blockedExternalHostTLDs.contains(tldString) {
            throw NetworkingError.invalidServerURL
        }
    }

    private static func isLoopbackHost(_ host: String) -> Bool {
        let lower = host.lowercased()
        return lower == "127.0.0.1"
            || lower == "localhost"
            || lower == "::1"
            || lower == "[::1]"
    }

    private static func appendValidatedComponents(
        _ pathComponents: [String],
        queryItems: [URLQueryItem] = [],
        to base: URL
    ) throws -> URL {
        for component in pathComponents {
            _ = try validatePathComponent(component)
        }
        guard var components = URLComponents(url: base, resolvingAgainstBaseURL: false) else {
            throw NetworkingError.invalidServerURL
        }

        var segments: [String] = []
        let existingPath = components.path
        if !existingPath.isEmpty {
            segments.append(contentsOf: existingPath.split(separator: "/").map(String.init))
        }
        segments.append(contentsOf: pathComponents)

        let encodedPath = "/" + segments.map { encodePathSegment($0) }.joined(separator: "/")
        components.percentEncodedPath = segments.isEmpty ? "" : encodedPath

        if !queryItems.isEmpty {
            components.queryItems = queryItems
        }

        guard let url = components.url else {
            throw NetworkingError.invalidServerURL
        }
        return url
    }

    /// Strictly RFC 3986 ASCII unreserved characters (`ALPHA / DIGIT / "-" / "." / "_" / "~"`).
    private static let pathSegmentAllowed = CharacterSet(
        charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
    )

    private static func encodePathSegment(_ segment: String) -> String {
        segment.addingPercentEncoding(withAllowedCharacters: pathSegmentAllowed) ?? segment
    }
}
