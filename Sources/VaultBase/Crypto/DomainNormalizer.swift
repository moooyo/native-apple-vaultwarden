#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Foundation

/// Normalized host and registrable domain (eTLD+1) extracted from a URL or hostname.
public struct NormalizedDomain: Sendable, Equatable, Hashable {
    public let host: String
    public let registrableDomain: String

    public init(host: String, registrableDomain: String) {
        self.host = host
        self.registrableDomain = registrableDomain
    }
}

/// Domain, URI, and WebAuthn RP ID normalization helpers.
public enum DomainNormalizer {
    /// Extracts a normalized lowercase ASCII/Punycode host and registrable domain (eTLD+1)
    /// from a URL or hostname using `PublicSuffixList`.
    ///
    /// Pass `includeAppSchemes: true` (or use `normalizeURI(_:)`) to also extract bundle/package
    /// identifiers from `iosapp://` and `androidapp://` mobile app URIs.
    public static func normalizeDomain(
        _ raw: String,
        includeAppSchemes: Bool = false
    ) -> NormalizedDomain? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        if includeAppSchemes, let appIdentifier = extractMobileAppIdentifier(from: trimmed) {
            return NormalizedDomain(host: appIdentifier, registrableDomain: appIdentifier)
        }

        guard let extracted = extractNormalizedHost(from: trimmed) else { return nil }
        let host = extracted.host

        if extracted.isIP || !host.contains(".") {
            return NormalizedDomain(host: host, registrableDomain: host)
        }

        let registrable = PublicSuffixList.registrableDomain(forHost: host)
        return NormalizedDomain(host: host, registrableDomain: registrable)
    }

    /// Normalizes a Bitwarden login URI including web (`http://`, `https://`, bare hostnames)
    /// and mobile app schemes (`iosapp://`, `androidapp://`).
    public static func normalizeURI(_ raw: String) -> NormalizedDomain? {
        normalizeDomain(raw, includeAppSchemes: true)
    }

    /// Normalizes a WebAuthn Relying Party ID (RP ID) to canonical lowercase hostname form.
    /// Rejects non-domain inputs, whitespace, schemes with invalid hosts, ports, and paths.
    public static func normalizeRPID(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        var candidate = trimmed
        let knownIP: Bool
        if candidate.contains("://") {
            guard let extracted = extractNormalizedHost(from: candidate) else { return nil }
            candidate = extracted.host
            knownIP = extracted.isIP
        } else {
            // Bare RP IDs must not contain path, query, fragment, userinfo, or port separators.
            if candidate.contains("/") || candidate.contains("?") || candidate.contains("#")
                || candidate.contains("@") || candidate.contains(":") {
                return nil
            }
            guard let ascii = PublicSuffixList.toASCIIHostname(candidate) else { return nil }
            candidate = ascii
            knownIP = isIPAddress(candidate)
        }

        guard !candidate.isEmpty, candidate.utf8.count <= 253 else { return nil }
        guard !knownIP else { return nil }

        let labels = candidate.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return nil }
        for label in labels {
            guard !label.isEmpty, label.utf8.count <= 63 else { return nil }
            guard label.first != "-", label.last != "-" else { return nil }
            for scalar in label.unicodeScalars {
                let valid = (scalar.value >= 0x61 && scalar.value <= 0x7A) // a-z
                    || (scalar.value >= 0x30 && scalar.value <= 0x39)      // 0-9
                    || scalar.value == 0x2D                                // '-'
                if !valid { return nil }
            }
        }

        return candidate
    }

    private static func extractMobileAppIdentifier(from input: String) -> String? {
        guard let schemeEnd = input.range(of: "://") else { return nil }
        let scheme = input[..<schemeEnd.lowerBound].lowercased()
        guard scheme == "iosapp" || scheme == "androidapp" else { return nil }

        let remainder = input[schemeEnd.upperBound...]
        let identifierEnd = remainder.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) ?? remainder.endIndex
        var identifier = remainder[..<identifierEnd]
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        while identifier.hasSuffix(".") {
            identifier.removeLast()
        }
        guard !identifier.isEmpty, identifier.utf8.count <= 253 else { return nil }

        let segments = identifier.split(separator: ".", omittingEmptySubsequences: false)
        guard !segments.isEmpty, segments.allSatisfy({ !$0.isEmpty }) else { return nil }
        for scalar in identifier.unicodeScalars {
            let valid = (scalar.value >= 0x61 && scalar.value <= 0x7A) // a-z
                || (scalar.value >= 0x30 && scalar.value <= 0x39)      // 0-9
                || scalar.value == 0x2E                                // '.'
                || scalar.value == 0x2D                                // '-'
                || scalar.value == 0x5F                                // '_'
            if !valid { return nil }
        }
        return identifier
    }

    private static func extractNormalizedHost(from input: String) -> (host: String, isIP: Bool)? {
        let authorityEnd = input.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) ?? input.endIndex
        let schemeEnd = input.range(of: "://").flatMap { $0.lowerBound < authorityEnd ? $0 : nil }

        let withScheme: String
        if let schemeEnd {
            // Only treat HTTP/HTTPS URIs as web domains; mobile app schemes (`iosapp://`,
            // `androidapp://`) are handled separately by `extractMobileAppIdentifier`.
            let scheme = input[..<schemeEnd.lowerBound].lowercased()
            guard scheme == "http" || scheme == "https" else {
                return nil
            }
            withScheme = input
        } else {
            // Inspect only the authority segment before any `/`, `?`, or `#` so colons inside
            // paths/queries (e.g. `en.wikipedia.org/wiki/Special:UserLogin`) are preserved while
            // non-hierarchical schemes (`mailto:`, `tel:`, `javascript:`, `data:`) are rejected.
            let authority = input[..<authorityEnd]
            if let colon = authority.firstIndex(of: ":") {
                let prefix = authority[..<colon]
                let afterColon = authority[authority.index(after: colon)...]
                let isPort = !afterColon.isEmpty
                    && afterColon.allSatisfy(\.isNumber)
                    && !prefix.isEmpty
                    && prefix.allSatisfy { $0.isLetter || $0.isNumber || $0 == "." || $0 == "-" }
                if !isPort && !authority.hasPrefix("[") {
                    return nil
                }
            }
            withScheme = "https://\(input)"
        }

        guard let components = URLComponents(string: withScheme),
              var host = components.host,
              !host.isEmpty else {
            return nil
        }

        host = host.lowercased()
        if host.hasPrefix("[") || host.hasSuffix("]") {
            guard host.hasPrefix("[") && host.hasSuffix("]") else { return nil }
            let inner = String(host.dropFirst().dropLast())
            guard !inner.isEmpty, let canonicalIP = canonicalizeIPAddress(inner) else { return nil }
            return (canonicalIP, true)
        }
        if let canonicalIP = canonicalizeIPAddress(host) {
            return (canonicalIP, true)
        }
        guard let asciiHost = PublicSuffixList.toASCIIHostname(host) else { return nil }
        return (asciiHost, false)
    }

    /// Canonicalizes standard IPv4 and IPv6 literals via POSIX `inet_pton` + `inet_ntop`
    /// so equivalent forms (such as `0:0:0:0:0:0:0:1` and `::1`) normalize identically.
    public static func canonicalizeIPAddress(_ host: String) -> String? {
        let utf8 = host.utf8
        guard !utf8.isEmpty else { return nil }

        var hasColon = false
        var canBeIPv4 = true
        for byte in utf8 {
            if byte == 0 || byte <= 0x20 || byte == 0x7F {
                return nil
            }
            if byte >= 0x80 {
                // Non-ASCII characters cannot form an IPv4/IPv6 literal (and may include Unicode whitespace).
                return nil
            }
            if byte == 0x3A { // ':'
                hasColon = true
                canBeIPv4 = false
            } else if canBeIPv4 {
                // IPv4 literals (decimal, octal, hex, or integer forms) only use [0-9a-fA-FxX.].
                let isDigit = byte >= 0x30 && byte <= 0x39
                let isHexLower = byte >= 0x61 && byte <= 0x66
                let isHexUpper = byte >= 0x41 && byte <= 0x46
                let isDotOrX = byte == 0x2E || byte == 0x78 || byte == 0x58
                if !(isDigit || isHexLower || isHexUpper || isDotOrX) {
                    canBeIPv4 = false
                }
            }
        }

        if !hasColon && !canBeIPv4 {
            return nil
        }

        if canBeIPv4, let ipv4 = host.withCString({ cString -> String? in
            var addr4 = in_addr()
            // Use `inet_aton` first so BSD/WHATWG octal, hex, and integer IPv4 literals
            // (e.g. `0177.0.0.1`, `0x7f000001`, `2130706433`) canonicalize accurately to `127.0.0.1`
            // rather than Darwin's `inet_pton` misinterpreting leading-zero octets as decimal.
            guard inet_aton(cString, &addr4) != 0 || inet_pton(AF_INET, cString, &addr4) == 1 else {
                return nil
            }
            var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &addr4, &buffer, socklen_t(buffer.count)) != nil else { return nil }
            return decodeNullTerminatedUTF8(buffer)
        }) {
            return ipv4
        }

        guard hasColon else { return nil }

        let baseHost: String
        let zoneSuffix: String
        if let percentIndex = host.firstIndex(of: "%") {
            baseHost = String(host[..<percentIndex])
            zoneSuffix = String(host[percentIndex...])
        } else {
            baseHost = host
            zoneSuffix = ""
        }

        if !baseHost.isEmpty,
           let ipv6 = baseHost.withCString({ cString -> String? in
               var addr6 = in6_addr()
               guard inet_pton(AF_INET6, cString, &addr6) == 1 else { return nil }
               var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
               guard inet_ntop(AF_INET6, &addr6, &buffer, socklen_t(buffer.count)) != nil else { return nil }
               return decodeNullTerminatedUTF8(buffer).lowercased()
           }) {
            return ipv6 + zoneSuffix
        }

        return nil
    }

    private static func decodeNullTerminatedUTF8(_ buffer: [CChar]) -> String {
        let length = buffer.firstIndex(of: 0) ?? buffer.count
        let bytes = buffer[..<length].map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }

    static func isIPAddress(_ host: String) -> Bool {
        canonicalizeIPAddress(host) != nil
    }
}
