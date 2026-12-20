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

    /// Parses a user-entered server address, defaulting bare hostnames (e.g. `password.bf16.dev` or
    /// `password.bf16.dev:8443/vault`) to `https://` while preserving explicit schemes so non-HTTPS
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
    ]

    public static func sanitizeCustomHeaders(_ headers: [String: String]) -> [String: String] {
        var sanitized: [String: String] = [:]
        var seenLower = Set<String>()
        for (rawName, rawValue) in headers {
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

    public static func isValidHeaderValue(_ value: String) -> Bool {
        !value.unicodeScalars.contains { $0 == "\r" || $0 == "\n" || $0.value == 0x00 }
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
              let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil,
              components.query == nil, components.percentEncodedQuery == nil,
              components.fragment == nil, components.percentEncodedFragment == nil else {
            throw NetworkingError.invalidServerURL
        }
        try validateScheme(rawScheme, host: host, port: components.port, allowLoopbackHTTPPort: allowLoopbackHTTPPort)
        components.scheme = rawScheme
        var path = components.percentEncodedPath
        if path.contains("..") || components.path.contains("..") { throw NetworkingError.invalidServerURL }
        while path.hasSuffix("/") { path.removeLast() }
        components.percentEncodedPath = path
        guard let normalized = components.url else { throw NetworkingError.invalidServerURL }
        return normalized
    }

    private static func validateScheme(_ scheme: String, host: String, port: Int?, allowLoopbackHTTPPort: Int?) throws {
        if scheme == "https" { return }
        if scheme == "http", let allowedPort = allowLoopbackHTTPPort, port == allowedPort {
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
