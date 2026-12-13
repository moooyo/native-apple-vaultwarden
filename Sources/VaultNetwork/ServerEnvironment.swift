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
        allowLoopbackHTTPPort: Int? = nil
    ) throws {
        try self.init(
            baseURL: baseURL,
            identityURL: nil,
            apiURL: nil,
            notificationsURL: nil,
            iconsURL: nil,
            pinnedSPKISHA256: pinnedSPKISHA256,
            allowLoopbackHTTPPort: allowLoopbackHTTPPort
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
        allowLoopbackHTTPPort: Int? = nil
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
    public func notificationsWebSocketURL() throws -> URL {
        let httpHub = try Self.appendValidatedComponents(["hub"], to: notificationsBaseURL)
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
