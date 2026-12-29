import Foundation

/// Validated single-origin Vaultwarden server environment with optional Homelab / Cloudflare custom HTTP headers.
public struct ServerEnvironment: Sendable, Equatable, Hashable {
    public let baseURL: URL
    public let identityBaseURL: URL
    public let apiBaseURL: URL
    public let allowLoopbackHTTPPort: Int?
    public let customHeaders: [String: String]

    public init(
        baseURL: URL,
        allowLoopbackHTTPPort: Int? = nil,
        customHeaders: [String: String] = [:]
    ) throws {
        if let port = allowLoopbackHTTPPort, !(1...65535).contains(port) {
            throw NetworkingError.invalidServerURL
        }
        let normalizedBase = try Self.validateBaseURL(baseURL, allowLoopbackHTTPPort: allowLoopbackHTTPPort)
        self.baseURL = normalizedBase
        self.identityBaseURL = try Self.appendValidatedComponents(["identity"], to: normalizedBase)
        self.apiBaseURL = try Self.appendValidatedComponents(["api"], to: normalizedBase)
        self.allowLoopbackHTTPPort = allowLoopbackHTTPPort
        self.customHeaders = Self.sanitizeCustomHeaders(customHeaders)
    }

    /// Parses a user-entered server address, defaulting bare hostnames (e.g. `password.zshrc.dev` or
    /// `password.zshrc.dev:8443/vault`) to `https://` while preserving explicit schemes so non-HTTPS
    /// inputs still flow through `ServerEnvironment` scheme validation.
    public static func parseServerURL(_ raw: String) -> URL? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains(where: \.isWhitespace) else { return nil }
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        return URL(string: candidate)
    }

    // MARK: - Custom Header Helpers

    public static let forbiddenCustomHeaderNames: Set<String> = [
        "authorization", "content-type", "host", "content-length", "transfer-encoding", "cookie",
        "proxy-authorization", "connection", "upgrade", "te", "trailer", "keep-alive",
        "proxy-connection", "expect",
    ]

    public static func sanitizeCustomHeaders(_ headers: [String: String]) -> [String: String] {
        var sanitized: [String: String] = [:]
        var seenLower = Set<String>()
        for (rawName, rawValue) in headers.sorted(by: { $0.key < $1.key }) {
            let name = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty else { continue }
            let lower = name.lowercased()
            guard !forbiddenCustomHeaderNames.contains(lower),
                  isValidHeaderName(name),
                  isValidHeaderValue(rawValue),
                  seenLower.insert(lower).inserted else { continue }
            sanitized[name] = rawValue
        }
        return sanitized
    }

    public static func isValidHeaderName(_ name: String) -> Bool {
        guard !name.isEmpty else { return false }
        return name.unicodeScalars.allSatisfy { s in
            let v = s.value
            if (v >= 0x30 && v <= 0x39) || (v >= 0x41 && v <= 0x5A) || (v >= 0x61 && v <= 0x7A) {
                return true
            }
            return "!#$%&'*+-.^_`|~".unicodeScalars.contains(s)
        }
    }

    /// Validates an RFC 9110 / HTTP/2 header field value: printable ASCII (`0x20...0x7E`),
    /// HTAB (`0x09`), or obs-text (`0x80...0xFF`), with no control characters and no leading/trailing whitespace.
    public static func isValidHeaderValue(_ value: String) -> Bool {
        let scalars = value.unicodeScalars
        if let first = scalars.first, first.value == 0x20 || first.value == 0x09 { return false }
        if let last = scalars.last, last.value == 0x20 || last.value == 0x09 { return false }
        return scalars.allSatisfy { s in
            let v = s.value
            return v == 0x09 || (v >= 0x20 && v <= 0x7E) || (v >= 0x80 && v <= 0xFF)
        }
    }

    static func applySanitizedCustomHeaders(_ headers: [String: String], to request: inout URLRequest) {
        for (name, value) in headers where request.value(forHTTPHeaderField: name) == nil {
            request.setValue(value, forHTTPHeaderField: name)
        }
    }

    // MARK: - Safe URL Builders

    public func apiURL(pathComponents: [String], queryItems: [URLQueryItem] = []) throws -> URL {
        try Self.appendValidatedComponents(pathComponents, queryItems: queryItems, to: apiBaseURL)
    }

    public func identityURL(pathComponents: [String]) throws -> URL {
        try Self.appendValidatedComponents(pathComponents, to: identityBaseURL)
    }

    public func matchesOrigin(_ url: URL) -> Bool {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: true) else {
            return false
        }
        return Self.matchesOrigin(components, base: baseURL)
    }

    public func validateDownloadURL(_ rawURL: URL) throws -> (url: URL, isSameOrigin: Bool) {
        let resolved: URL
        if rawURL.scheme == nil {
            let baseForRelative: URL = baseURL.absoluteString.hasSuffix("/")
                ? baseURL
                : (URL(string: baseURL.absoluteString + "/") ?? baseURL)
            guard let absolute = URL(string: rawURL.absoluteString, relativeTo: baseForRelative)?.absoluteURL else {
                throw NetworkingError.invalidServerURL
            }
            resolved = absolute
        } else {
            resolved = rawURL
        }

        guard let components = URLComponents(url: resolved, resolvingAgainstBaseURL: true),
              let rawScheme = components.scheme?.lowercased(), !rawScheme.isEmpty,
              let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil else {
            throw NetworkingError.invalidServerURL
        }
        try Self.validateScheme(rawScheme, host: host, port: components.port, allowLoopbackHTTPPort: allowLoopbackHTTPPort)
        let sameOrigin = Self.matchesOrigin(components, base: baseURL)
        return (resolved, sameOrigin)
    }

    @discardableResult
    public static func validatePathComponent(_ component: String) throws -> String {
        guard !component.isEmpty, component != ".", !component.contains("..") else {
            throw NetworkingError.invalidPathComponent(component)
        }
        for scalar in component.unicodeScalars {
            if scalar.value <= 0x20 || scalar.value == 0x7F
                || CharacterSet.whitespacesAndNewlines.contains(scalar)
                || CharacterSet.controlCharacters.contains(scalar)
                || "/\\%?#".unicodeScalars.contains(scalar) {
                throw NetworkingError.invalidPathComponent(component)
            }
        }
        return component
    }

    private static func matchesOrigin(_ candidate: URLComponents, base: URL) -> Bool {
        guard let baseComp = URLComponents(url: base, resolvingAgainstBaseURL: true),
              let cs = candidate.scheme?.lowercased(), let bs = baseComp.scheme?.lowercased(), cs == bs,
              var ch = candidate.host?.lowercased(), var bh = baseComp.host?.lowercased() else {
            return false
        }
        if ch.hasSuffix(".") { ch.removeLast() }
        if bh.hasSuffix(".") { bh.removeLast() }
        let defaultPort = cs == "https" ? 443 : 80
        return !ch.isEmpty && ch == bh && (candidate.port ?? defaultPort) == (baseComp.port ?? defaultPort)
    }

    private static func validateBaseURL(_ url: URL, allowLoopbackHTTPPort: Int?) throws -> URL {
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: true),
              let rawScheme = components.scheme?.lowercased(), !rawScheme.isEmpty,
              let rawHost = components.host, !rawHost.isEmpty,
              components.user == nil, components.password == nil,
              components.query == nil, components.percentEncodedQuery == nil,
              components.fragment == nil, components.percentEncodedFragment == nil else {
            throw NetworkingError.invalidServerURL
        }
        var normalizedHost = rawHost.lowercased()
        while normalizedHost.hasSuffix(".") { normalizedHost.removeLast() }
        guard !normalizedHost.isEmpty else { throw NetworkingError.invalidServerURL }

        try validateScheme(rawScheme, host: normalizedHost, port: components.port, allowLoopbackHTTPPort: allowLoopbackHTTPPort)
        components.scheme = rawScheme
        components.host = normalizedHost
        if (rawScheme == "https" && components.port == 443) || (rawScheme == "http" && components.port == 80) {
            components.port = nil
        }

        var path = components.percentEncodedPath
        if path.contains("..") || components.path.contains("..") { throw NetworkingError.invalidServerURL }
        while path.hasSuffix("/") { path.removeLast() }
        components.percentEncodedPath = path
        guard let normalized = components.url else { throw NetworkingError.invalidServerURL }
        return normalized
    }

    private static func validateScheme(_ scheme: String, host: String, port: Int?, allowLoopbackHTTPPort: Int?) throws {
        if scheme == "https" { return }
        let effectivePort = port ?? (scheme == "http" ? 80 : 443)
        if scheme == "http", let allowedPort = allowLoopbackHTTPPort, effectivePort == allowedPort {
            let lower = host.lowercased()
            if lower == "127.0.0.1" || lower == "localhost" || lower == "::1" || lower == "[::1]" { return }
        }
        throw NetworkingError.insecureScheme
    }

    private static let pathSegmentAllowed = CharacterSet(
        charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
    )

    private static func appendValidatedComponents(
        _ pathComponents: [String],
        queryItems: [URLQueryItem] = [],
        to base: URL
    ) throws -> URL {
        for component in pathComponents { _ = try validatePathComponent(component) }
        guard var components = URLComponents(url: base, resolvingAgainstBaseURL: false) else {
            throw NetworkingError.invalidServerURL
        }
        var segments = components.path.split(separator: "/").map(String.init)
        segments.append(contentsOf: pathComponents)
        components.percentEncodedPath = segments.isEmpty
            ? ""
            : "/" + segments.map { $0.addingPercentEncoding(withAllowedCharacters: pathSegmentAllowed) ?? $0 }.joined(separator: "/")
        if !queryItems.isEmpty { components.queryItems = queryItems }
        guard let url = components.url else { throw NetworkingError.invalidServerURL }
        return url
    }
}
