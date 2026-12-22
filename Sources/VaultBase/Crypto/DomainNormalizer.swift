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

    /// Extracts only the normalized lowercase ASCII/Punycode host (or canonical IP / app ID)
    /// without loading `PublicSuffixList` — ideal for cold-start UI labels such as AutoFill.
    public static func extractHost(
        _ raw: String,
        includeAppSchemes: Bool = false
    ) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        if includeAppSchemes, let appIdentifier = extractMobileAppIdentifier(from: trimmed) {
            return appIdentifier
        }
        return extractNormalizedHost(from: trimmed)?.host
    }

    /// Normalizes a Bitwarden login URI including web (`http://`, `https://`, bare hostnames)
    /// and mobile app schemes (`iosapp://`, `androidapp://`).
    public static func normalizeURI(_ raw: String) -> NormalizedDomain? {
        normalizeDomain(raw, includeAppSchemes: true)
    }

    /// Normalizes a WebAuthn Relying Party ID (RP ID) to canonical lowercase hostname form.
    /// Accepts either a bare hostname or a bare `http://` / `https://` origin without
    /// userinfo, port, query, fragment, or non-trivial path.
    public static func normalizeRPID(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let lowerPrefix = trimmed.prefix(8).lowercased()
        let candidate: String
        let knownIP: Bool
        if lowerPrefix.hasPrefix("https://") || lowerPrefix.hasPrefix("http://") {
            let schemeLen = lowerPrefix.hasPrefix("https://") ? 8 : 7
            let afterScheme = trimmed.dropFirst(schemeLen)
            let authorityEnd = afterScheme.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) ?? afterScheme.endIndex
            let authority = afterScheme[..<authorityEnd]
            // Reject WHATWG/RFC 3986 backslash confusion, userinfo, and ports in RP ID URLs.
            guard !authority.contains("\\"), !authority.contains("@"), !authority.contains(":") else {
                return nil
            }
            guard let components = URLComponents(string: trimmed),
                  components.user == nil,
                  components.password == nil,
                  components.port == nil,
                  components.query == nil,
                  components.fragment == nil,
                  components.path.isEmpty || components.path == "/",
                  let rawHost = components.host,
                  !rawHost.isEmpty else {
                return nil
            }
            let lowered = rawHost.lowercased()
            if lowered.hasPrefix("[") || lowered.hasSuffix("]") || isIPAddress(lowered) {
                return nil
            }
            guard let ascii = PublicSuffixList.toASCIIHostname(lowered) else { return nil }
            candidate = ascii
            knownIP = isIPAddress(candidate)
        } else {
            // Bare RP IDs must not contain path, backslash, query, fragment, userinfo, or port separators.
            if trimmed.contains("/") || trimmed.contains("\\") || trimmed.contains("?")
                || trimmed.contains("#") || trimmed.contains("@") || trimmed.contains(":") {
                return nil
            }
            guard let ascii = PublicSuffixList.toASCIIHostname(trimmed) else { return nil }
            candidate = ascii
            knownIP = isIPAddress(candidate)
        }

        guard !candidate.isEmpty, candidate.utf8.count <= 253 else { return nil }
        guard !knownIP, !endsInANumber(candidate) else { return nil }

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

    private static let nonHierarchicalSchemes: Set<String> = [
        "tel", "sms", "smsto", "mms", "mailto", "urn", "javascript", "data",
        "about", "blob", "file", "geo", "sip", "sips", "xmpp", "cid", "mid",
    ]

    private static func extractMobileAppIdentifier(from input: String) -> String? {
        guard let schemeEnd = input.range(of: "://") else { return nil }
        let scheme = input[..<schemeEnd.lowerBound].lowercased()
        guard scheme == "iosapp" || scheme == "androidapp" else { return nil }

        let remainder = input[schemeEnd.upperBound...]
        let identifierEnd = remainder.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) ?? remainder.endIndex
        var identifier = remainder[..<identifierEnd]
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        if identifier.hasSuffix(".") {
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
            let afterScheme = input[schemeEnd.upperBound...]
            let remAuthorityEnd = afterScheme.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) ?? afterScheme.endIndex
            // Reject backslashes in authority to prevent WHATWG vs RFC 3986 host confusion.
            guard !afterScheme[..<remAuthorityEnd].contains("\\") else {
                return nil
            }
            withScheme = input
        } else {
            // Inspect only the authority segment before any `/`, `?`, or `#` so colons inside
            // paths/queries (e.g. `en.wikipedia.org/wiki/Special:UserLogin`) are preserved while
            // non-hierarchical schemes (`mailto:`, `tel:`, `sms:`, `javascript:`, `data:`) are rejected.
            let authority = input[..<authorityEnd]
            guard !authority.contains("\\") else {
                return nil
            }
            if let colon = authority.firstIndex(of: ":") {
                let prefix = authority[..<colon]
                let afterColon = authority[authority.index(after: colon)...]
                let isKnownNonHierarchical = nonHierarchicalSchemes.contains(prefix.lowercased())
                let isValidASCIIDigits = !afterColon.isEmpty
                    && afterColon.utf8.allSatisfy { $0 >= 0x30 && $0 <= 0x39 }
                let validPort: Bool
                if isValidASCIIDigits, let parsedPort = UInt16(afterColon), parsedPort >= 1 {
                    validPort = true
                } else {
                    validPort = false
                }
                let isPort = !isKnownNonHierarchical
                    && validPort
                    && !prefix.isEmpty
                    && prefix.allSatisfy { $0.isLetter || $0.isNumber || $0 == "." || $0 == "-" || $0 == "_" }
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
        // Re-check IP literals after IDNA / trailing-dot normalization (e.g. `127.0.0.1.`, fullwidth digits).
        if let canonicalIP = canonicalizeIPAddress(asciiHost) {
            return (canonicalIP, true)
        }
        guard !endsInANumber(asciiHost) else { return nil }
        return (asciiHost, false)
    }

    /// Canonicalizes standard IPv4 and IPv6 literals via POSIX `inet_aton`/`inet_pton` + `inet_ntop`
    /// so equivalent forms (such as `0:0:0:0:0:0:0:1` and `::1`, or `0177.0.0.1` and `127.0.0.1`)
    /// normalize identically, while rejecting invalid octal octets (`08.0.0.1`) and >32-bit integers.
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

        if canBeIPv4, isValidBoundedIPv4Literal(host), let ipv4 = host.withCString({ cString -> String? in
            var addr4 = in_addr()
            guard inet_aton(cString, &addr4) != 0 else {
                return nil
            }
            var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard let cStr = inet_ntop(AF_INET, &addr4, &buffer, socklen_t(buffer.count)) else { return nil }
            return String(cString: cStr)
        }) {
            return ipv4
        }

        guard hasColon else { return nil }

        let baseHost: String
        let zoneSuffix: String
        if let percentIndex = host.firstIndex(of: "%") {
            baseHost = String(host[..<percentIndex])
            let rawZone = host[host.index(after: percentIndex)...]
            guard !rawZone.isEmpty, isValidIPv6ZoneID(rawZone) else { return nil }
            zoneSuffix = "%" + rawZone.lowercased()
        } else {
            baseHost = host
            zoneSuffix = ""
        }

        if !baseHost.isEmpty,
           let ipv6 = baseHost.withCString({ cString -> String? in
               var addr6 = in6_addr()
               guard inet_pton(AF_INET6, cString, &addr6) == 1 else { return nil }
               var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
               guard let cStr = inet_ntop(AF_INET6, &addr6, &buffer, socklen_t(buffer.count)) else { return nil }
               return String(cString: cStr).lowercased()
           }) {
            return ipv6 + zoneSuffix
        }

        return nil
    }

    /// Validates that each component of a 1..4-part IPv4 literal (decimal, octal, or `0x` hex)
    /// contains only valid digits for its radix and fits within its exact 32-bit BSD/WHATWG range
    /// (preventing `inet_aton` silent truncation of >32-bit integers like `4294967296` or `0x17f000001`).
    private static func isValidBoundedIPv4Literal(_ host: String) -> Bool {
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard !parts.isEmpty, parts.count <= 4 else { return false }

        for (index, part) in parts.enumerated() {
            let utf8 = part.utf8
            guard !utf8.isEmpty else { return false }

            let value: UInt64
            if utf8.count >= 2, utf8.first == 0x30 { // leading '0'
                let second = utf8[utf8.index(after: utf8.startIndex)]
                if second == 0x78 || second == 0x58 { // "0x" / "0X"
                    let hexDigits = utf8.dropFirst(2)
                    guard !hexDigits.isEmpty,
                          let parsed = parseUnsigned(hexDigits, radix: 16, max: UInt64(UInt32.max)) else {
                        return false
                    }
                    value = parsed
                } else {
                    // Octal: only digits 0-7 allowed (rejects invalid octal such as `08` or `09`).
                    guard let parsed = parseUnsigned(utf8, radix: 8, max: UInt64(UInt32.max)) else {
                        return false
                    }
                    value = parsed
                }
            } else {
                guard let parsed = parseUnsigned(utf8, radix: 10, max: UInt64(UInt32.max)) else {
                    return false
                }
                value = parsed
            }

            let isLast = index == parts.count - 1
            if isLast {
                let maxLast: UInt64
                switch parts.count {
                case 1: maxLast = 0xFFFF_FFFF
                case 2: maxLast = 0x00FF_FFFF
                case 3: maxLast = 0x0000_FFFF
                default: maxLast = 0x0000_00FF
                }
                guard value <= maxLast else { return false }
            } else {
                guard value <= 0xFF else { return false }
            }
        }
        return true
    }

    private static func parseUnsigned(
        _ bytes: Substring.UTF8View,
        radix: UInt64,
        max: UInt64
    ) -> UInt64? {
        var acc: UInt64 = 0
        for byte in bytes {
            let digit: UInt64
            if byte >= 0x30 && byte <= 0x39 {
                digit = UInt64(byte - 0x30)
            } else if radix == 16 && byte >= 0x61 && byte <= 0x66 {
                digit = UInt64(byte - 0x61 + 10)
            } else if radix == 16 && byte >= 0x41 && byte <= 0x46 {
                digit = UInt64(byte - 0x41 + 10)
            } else {
                return nil
            }
            guard digit < radix else { return nil }
            let (shifted, ov1) = acc.multipliedReportingOverflow(by: radix)
            let (next, ov2) = shifted.addingReportingOverflow(digit)
            guard !ov1, !ov2, next <= max else { return nil }
            acc = next
        }
        return acc
    }

    private static func isValidIPv6ZoneID(_ zone: Substring) -> Bool {
        for byte in zone.utf8 {
            let isAlpha = (byte >= 0x41 && byte <= 0x5A) || (byte >= 0x61 && byte <= 0x7A)
            let isDigit = byte >= 0x30 && byte <= 0x39
            let isSafePunct = byte == 0x2D || byte == 0x2E || byte == 0x5F || byte == 0x7E // - . _ ~
            guard isAlpha || isDigit || isSafePunct else { return false }
        }
        return true
    }

    /// WHATWG URL §3.5 "ends in a number" check: rejects hosts whose last non-empty dot-separated
    /// label is purely ASCII digits (`0-9`) or starts with `0x`/`0X` followed by ASCII hex digits,
    /// preventing overflowed/invalid IPv4 literals from falling through to DNS hostnames or RP IDs.
    private static func endsInANumber(_ host: String) -> Bool {
        var parts = host.split(separator: ".", omittingEmptySubsequences: false)
        if parts.last?.isEmpty == true {
            guard parts.count > 1 else { return false }
            parts.removeLast()
        }
        guard let last = parts.last, !last.isEmpty else { return false }
        let utf8 = last.utf8
        if utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }) {
            return true
        }
        if utf8.count >= 2, utf8.first == 0x30 {
            let second = utf8[utf8.index(after: utf8.startIndex)]
            if second == 0x78 || second == 0x58 {
                return utf8.dropFirst(2).allSatisfy { byte in
                    (byte >= 0x30 && byte <= 0x39)
                        || (byte >= 0x61 && byte <= 0x66)
                        || (byte >= 0x41 && byte <= 0x46)
                }
            }
        }
        return false
    }

    static func isIPAddress(_ host: String) -> Bool {
        canonicalizeIPAddress(host) != nil
    }
}
