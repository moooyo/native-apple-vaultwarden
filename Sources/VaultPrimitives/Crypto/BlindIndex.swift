import CryptoKit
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

/// Keyed blind-index token generator derived via HKDF-SHA256 from a `SymmetricCryptoKey`.
public struct BlindIndexKey: Sendable, Equatable {
    public static let hkdfInfo = "OpenVault.BlindIndex.v1"

    private let storage: ErasableBuffer

    public init(derivingFrom key: SymmetricCryptoKey) throws {
        let buffer = ErasableBuffer(count: 32)
        try key.withLiveCombinedBytes { combined in
            let derived = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: combined),
                info: Data(Self.hkdfInfo.utf8),
                outputByteCount: 32
            )
            derived.withUnsafeBytes { source in
                buffer.withUnsafeMutableBytes { destination in
                    destination.copyMemory(from: source)
                }
            }
        }
        self.storage = buffer
    }

    private init(storage: ErasableBuffer) {
        self.storage = storage
    }

    public var isErased: Bool {
        storage.isErased
    }

    /// Computes a 16-byte truncated HMAC-SHA256 blind-index token for `(scope, value)`
    /// using length-prefixed framing to eliminate cross-field ambiguity.
    /// Throws `CryptoError.keyErased` if this key has been erased so erased keys never
    /// produce attacker-predictable zero-key or empty HMAC tokens.
    public func token(scope: String, value: String) throws -> Data {
        var keyCopy = InlineArray<32, UInt8>(repeating: 0)
        defer {
            var keySpan = keyCopy.mutableSpan
            SecureBytes.erase(&keySpan)
        }
        try storage.withLiveSpan { keySpan in
            guard keySpan.count == 32 else {
                throw CryptoError.invalidKeyLength
            }
            for i in 0..<32 {
                keyCopy[i] = keySpan[unchecked: i]
            }
        }
        return keyCopy.span.withUnsafeBytes { keyBytes in
            var hmac = HMAC<SHA256>(key: SymmetricKey(data: keyBytes))
            Self.updateLengthPrefixedUTF8(scope, into: &hmac)
            Self.updateLengthPrefixedUTF8(value, into: &hmac)
            let digest = hmac.finalize()
            return digest.withUnsafeBytes { Data($0.prefix(16)) }
        }
    }

    @inline(__always)
    private static func updateLengthPrefixedUTF8(
        _ string: String,
        into hmac: inout HMAC<SHA256>
    ) {
        let streamed: Bool = string.utf8.withContiguousStorageIfAvailable { buf in
            var len = UInt32(buf.count).littleEndian
            withUnsafeBytes(of: &len) { hmac.update(data: $0) }
            if !buf.isEmpty {
                hmac.update(data: UnsafeRawBufferPointer(buf))
            }
            return true
        } ?? false
        if !streamed {
            var copy = string
            copy.withUTF8 { buf in
                var len = UInt32(buf.count).littleEndian
                withUnsafeBytes(of: &len) { hmac.update(data: $0) }
                if !buf.isEmpty {
                    hmac.update(data: UnsafeRawBufferPointer(buf))
                }
            }
        }
    }

    public func isolatedCopy() -> BlindIndexKey {
        BlindIndexKey(storage: storage.isolatedCopy())
    }

    public func erase() {
        storage.erase()
    }

    public static func == (lhs: BlindIndexKey, rhs: BlindIndexKey) -> Bool {
        if lhs.storage === rhs.storage {
            return !lhs.storage.isErased
        }
        var lhsCopy = InlineArray<32, UInt8>(repeating: 0)
        defer {
            var mutableSpan = lhsCopy.mutableSpan
            SecureBytes.erase(&mutableSpan)
        }
        let lhsCount: Int
        do {
            lhsCount = try lhs.storage.withLiveSpan { lhsSpan -> Int in
                let copyCount = min(32, lhsSpan.count)
                for i in 0..<copyCount {
                    lhsCopy[i] = lhsSpan[unchecked: i]
                }
                return copyCount
            }
        } catch {
            return false
        }
        guard lhsCount == 32 else { return false }
        do {
            return try rhs.storage.withLiveSpan { rhsSpan in
                SecureBytes.constantTimeEqual(lhsCopy.span, rhsSpan)
            }
        } catch {
            return false
        }
    }

    /// Normalizes a URL or host string into its canonical lowercase host and registrable domain (eTLD+1).
    public static func normalizeDomain(_ raw: String) -> NormalizedDomain? {
        BlindIndex.normalizeDomain(raw)
    }

    /// Normalizes a WebAuthn Relying Party ID (RP ID) to canonical lowercase ASCII hostname form.
    public static func normalizeRPID(_ raw: String) -> String? {
        BlindIndex.normalizeRPID(raw)
    }
}

/// Domain and WebAuthn RP ID normalization helpers for blind-index lookups.
public enum BlindIndex {
    /// Fixed sentinel value hashed under `BlindIndexScope.regexURI` to tag login ciphers
    /// containing `.regex` URI rules for bounded O(1) discovery in read-only extensions.
    public static let regexSentinelValue = "__regex__"

    private static let awsRegionDirections: Set<String> = [
        "east", "west", "north", "south", "central",
        "northeast", "northwest", "southeast", "southwest",
    ]

    /// Dynamic DNS, developer tunnel, and legacy blogspot country suffixes not yet present in
    /// upstream `psl.bin` that must always isolate distinct tenants without affecting first-party
    /// SaaS domains (such as `squarespace.com`).
    private static let ddnsAndTunnelSuffixes: Set<String> = [
        "asuscomm.com",
        "azurecontainerapps.io",
        "blogspot.co.uk", "blogspot.jp", "blogspot.de", "blogspot.fr",
        "blogspot.ca", "blogspot.com.au", "blogspot.com.br", "blogspot.in",
        "blogspot.it", "blogspot.nl", "blogspot.es", "blogspot.kr",
        "blogspot.tw", "blogspot.hk", "blogspot.sg",
        "devtunnels.ms",
        "koyeb.app",
        "nip.io",
        "sslip.io",
    ]

    /// Extracts a normalized lowercase ASCII/Punycode host and registrable domain (eTLD+1)
    /// from a URL or hostname using the compiled Mozilla Public Suffix List.
    ///
    /// Pass `includeAppSchemes: true` (or use `normalizeURI(_:)`) to also extract bundle/package
    /// identifiers from `iosapp://` and `androidapp://` mobile app URIs.
    /// Pass `includeSupplementalMultiTenant: true` to opt into strict supplemental SaaS isolation.
    public static func normalizeDomain(
        _ raw: String,
        includeAppSchemes: Bool = false,
        includeSupplementalMultiTenant: Bool = false
    ) -> NormalizedDomain? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        if includeAppSchemes, let appIdentifier = extractMobileAppIdentifier(from: trimmed) {
            return NormalizedDomain(host: appIdentifier, registrableDomain: appIdentifier)
        }

        guard let host = extractNormalizedHost(from: trimmed) else { return nil }

        if isIPAddress(host) || !host.contains(".") {
            return NormalizedDomain(host: host, registrableDomain: host)
        }

        let labels = host.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard labels.allSatisfy({ !$0.isEmpty }) else { return nil }

        let registrable = registrableDomain(
            for: labels,
            host: host,
            includeSupplementalMultiTenant: includeSupplementalMultiTenant
        )
        return NormalizedDomain(host: host, registrableDomain: registrable)
    }

    /// Normalizes a Bitwarden login URI including web (`http://`, `https://`, bare hostnames)
    /// and mobile app schemes (`iosapp://`, `androidapp://`).
    public static func normalizeURI(
        _ raw: String,
        includeSupplementalMultiTenant: Bool = false
    ) -> NormalizedDomain? {
        normalizeDomain(
            raw,
            includeAppSchemes: true,
            includeSupplementalMultiTenant: includeSupplementalMultiTenant
        )
    }

    private static func registrableDomain(
        for labels: [String],
        host: String,
        includeSupplementalMultiTenant: Bool
    ) -> String {
        var matchedSuffixLength = PublicSuffixList.publicSuffixLabelCount(
            for: labels,
            includeSupplementalMultiTenant: includeSupplementalMultiTenant
        )

        if let awsSuffixLength = regionalAWSPublicSuffixLength(for: labels) {
            matchedSuffixLength = max(matchedSuffixLength, awsSuffixLength)
        }

        let maxCheck = min(labels.count, 3)
        if maxCheck >= 2 {
            for suffixLen in stride(from: maxCheck, through: 2, by: -1) where suffixLen > matchedSuffixLength {
                let candidate = labels.suffix(suffixLen).joined(separator: ".")
                if ddnsAndTunnelSuffixes.contains(candidate) {
                    matchedSuffixLength = suffixLen
                    break
                }
            }
        }

        if labels.count <= matchedSuffixLength {
            // Exact public suffix (e.g. `s3.amazonaws.com` or `github.io`):
            // never collapse a public suffix down to its parent domain.
            return host
        }
        return labels.suffix(matchedSuffixLength + 1).joined(separator: ".")
    }

    /// Matches regional AWS multi-tenant wildcard public suffixes so distinct tenant
    /// buckets, APIs, EC2 instances, ELBs, and Elastic Beanstalk apps are isolated.
    private static func regionalAWSPublicSuffixLength(for labels: [String]) -> Int? {
        let n = labels.count
        guard n >= 3 else { return nil }

        if labels[n - 2] == "amazonaws" && labels[n - 1] == "com" {
            // *.s3.dualstack.<region>.amazonaws.com / *.s3-fips.dualstack.<region>.amazonaws.com
            if n >= 5,
               (labels[n - 5] == "s3" || labels[n - 5] == "s3-fips"),
               labels[n - 4] == "dualstack",
               isAWSRegionLabel(labels[n - 3]) {
                return 5
            }

            // *.s3.<region>.amazonaws.com
            // *.s3-fips.<region>.amazonaws.com
            // *.s3-website.<region>.amazonaws.com
            // *.execute-api.<region>.amazonaws.com
            if n >= 4,
               (labels[n - 4] == "s3"
                    || labels[n - 4] == "s3-fips"
                    || labels[n - 4] == "s3-website"
                    || labels[n - 4] == "execute-api"),
               isAWSRegionLabel(labels[n - 3]) {
                return 4
            }

            // *.<region>.compute.amazonaws.com / *.<region>.elb.amazonaws.com
            if n >= 4,
               (labels[n - 3] == "compute" || labels[n - 3] == "elb"),
               isAWSRegionLabel(labels[n - 4]) {
                return 4
            }

            // *.s3-website-<region>.amazonaws.com / *.s3-<region>.amazonaws.com
            let thirdFromEnd = labels[n - 3]
            if thirdFromEnd.hasPrefix("s3-website-"),
               isAWSRegionLabel(String(thirdFromEnd.dropFirst("s3-website-".count))) {
                return 3
            }
            if thirdFromEnd.hasPrefix("s3-"),
               isAWSRegionLabel(String(thirdFromEnd.dropFirst("s3-".count))) {
                return 3
            }
        } else if labels[n - 2] == "elasticbeanstalk" && labels[n - 1] == "com" {
            // *.<region>.elasticbeanstalk.com
            if isAWSRegionLabel(labels[n - 3]) {
                return 3
            }
        }

        return nil
    }

    private static func isAWSRegionLabel(_ label: String) -> Bool {
        let parts = label.split(separator: "-", omittingEmptySubsequences: false)
        guard parts.count == 3 || parts.count == 4 else { return false }

        let geo = parts[0]
        guard geo.count == 2,
              geo.unicodeScalars.allSatisfy({ $0.value >= 0x61 && $0.value <= 0x7A }) else {
            return false
        }

        if parts.count == 4 {
            let partition = parts[1]
            guard partition == "gov" || partition.hasPrefix("iso") else {
                return false
            }
        }

        let direction = String(parts[parts.count - 2])
        guard awsRegionDirections.contains(direction) else {
            return false
        }

        let number = parts[parts.count - 1]
        guard !number.isEmpty,
              number.unicodeScalars.allSatisfy({ $0.value >= 0x30 && $0.value <= 0x39 }) else {
            return false
        }

        return true
    }

    /// Normalizes a WebAuthn Relying Party ID (RP ID) to canonical lowercase hostname form.
    /// Rejects non-domain inputs, whitespace, schemes with invalid hosts, ports, and paths.
    public static func normalizeRPID(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        var candidate = trimmed
        if candidate.contains("://") {
            guard let extracted = extractNormalizedHost(from: candidate) else { return nil }
            candidate = extracted
        } else {
            // Bare RP IDs must not contain path, query, fragment, userinfo, or port separators.
            if candidate.contains("/") || candidate.contains("?") || candidate.contains("#")
                || candidate.contains("@") || candidate.contains(":") {
                return nil
            }
            guard let ascii = PublicSuffixList.toASCIIHostname(candidate) else { return nil }
            candidate = ascii
        }

        guard !candidate.isEmpty, candidate.utf8.count <= 253 else { return nil }
        guard !isIPAddress(candidate) else { return nil }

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

    private static func extractNormalizedHost(from input: String) -> String? {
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
            guard !inner.isEmpty, isIPAddress(inner) else { return nil }
            return canonicalizeIPAddress(inner) ?? inner
        }
        if let canonicalIP = canonicalizeIPAddress(host) {
            return canonicalIP
        }
        if isIPAddress(host) {
            return host
        }
        return PublicSuffixList.toASCIIHostname(host)
    }

    /// Canonicalizes standard IPv4 and IPv6 literals via POSIX `inet_pton` + `inet_ntop`
    /// so equivalent forms (such as `0:0:0:0:0:0:0:1` and `::1`) normalize identically.
    public static func canonicalizeIPAddress(_ host: String) -> String? {
        guard !host.isEmpty,
              !host.utf8.contains(0),
              !host.contains(where: \.isWhitespace) else {
            return nil
        }

        if let ipv4 = host.withCString({ cString -> String? in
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
        guard !host.isEmpty,
              !host.utf8.contains(0),
              !host.contains(where: \.isWhitespace) else {
            return false
        }

        let isIPv4OrIPv6 = host.withCString { cString -> Bool in
            var addr4 = in_addr()
            if inet_pton(AF_INET, cString, &addr4) == 1 {
                return true
            }
            var addr6 = in6_addr()
            if inet_pton(AF_INET6, cString, &addr6) == 1 {
                return true
            }
            // Also detect legacy BSD/POSIX IPv4 forms (octal `0177.0.0.1`,
            // hex `0x7f000001`, integer `2130706433`, shorthand `127.1`).
            if inet_aton(cString, &addr4) != 0 {
                return true
            }
            return false
        }
        if isIPv4OrIPv6 {
            return true
        }

        // Handle IPv6 literals with a zone identifier (e.g. `fe80::1%en0`).
        if let percentIndex = host.firstIndex(of: "%") {
            let base = String(host[..<percentIndex])
            if !base.isEmpty {
                return base.withCString { cString in
                    var addr6 = in6_addr()
                    return inet_pton(AF_INET6, cString, &addr6) == 1
                }
            }
        }
        return false
    }
}
