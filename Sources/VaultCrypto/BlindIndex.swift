import CryptoKit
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

    public init(derivingFrom key: SymmetricCryptoKey) {
        let buffer = ErasableBuffer(count: 32)
        key.withCombinedBytes { combined in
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

    /// Computes a 16-byte truncated HMAC-SHA256 blind-index token for `(scope, value)`
    /// using length-prefixed framing to eliminate cross-field ambiguity.
    public func token(scope: String, value: String) -> Data {
        storage.withUnsafeBytes { keyBytes in
            var hmac = HMAC<SHA256>(key: SymmetricKey(data: keyBytes))
            let scopeData = Data(scope.utf8)
            let valueData = Data(value.utf8)
            var scopeLen = UInt32(scopeData.count).littleEndian
            var valueLen = UInt32(valueData.count).littleEndian
            withUnsafeBytes(of: &scopeLen) { hmac.update(data: $0) }
            hmac.update(data: scopeData)
            withUnsafeBytes(of: &valueLen) { hmac.update(data: $0) }
            hmac.update(data: valueData)
            let digest = hmac.finalize()
            return digest.withUnsafeBytes { Data($0.prefix(16)) }
        }
    }

    public func isolatedCopy() -> BlindIndexKey {
        BlindIndexKey(storage: storage.isolatedCopy())
    }

    public func erase() {
        storage.erase()
    }

    public static func == (lhs: BlindIndexKey, rhs: BlindIndexKey) -> Bool {
        if lhs.storage === rhs.storage { return true }
        let lhsKey = lhs.storage.withUnsafeBytes { SymmetricKey(data: $0) }
        return rhs.storage.withUnsafeBytes { lhsKey == SymmetricKey(data: $0) }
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

    private static let multiLabelPublicSuffixes: Set<String> = [
        // UK
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
        // Australia & New Zealand
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", "asn.au",
        "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "gen.nz", "geek.nz",
        // Japan, Korea, China, Taiwan, Hong Kong, Singapore
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp", "gr.jp", "lg.jp",
        "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr", "re.kr",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
        "com.tw", "org.tw", "net.tw", "edu.tw", "gov.tw", "idv.tw",
        "com.hk", "org.hk", "net.hk", "edu.hk", "gov.hk", "idv.hk",
        "com.sg", "org.sg", "net.sg", "edu.sg", "gov.sg",
        // South & Southeast Asia
        "co.in", "net.in", "org.in", "gov.in", "ac.in", "nic.in", "firm.in",
        "co.id", "or.id", "ac.id", "go.id", "web.id", "my.id",
        "com.my", "net.my", "org.my", "gov.my", "edu.my",
        "com.ph", "net.ph", "org.ph", "gov.ph", "edu.ph",
        "com.vn", "net.vn", "org.vn", "gov.vn", "edu.vn",
        "co.th", "or.th", "ac.th", "go.th", "in.th",
        // Americas, Europe, Middle East, Africa
        "com.br", "net.br", "org.br", "gov.br", "edu.br",
        "com.mx", "org.mx", "gob.mx", "edu.mx",
        "com.ar", "org.ar", "gov.ar", "edu.ar",
        "co.za", "org.za", "net.za", "gov.za", "ac.za",
        "co.il", "org.il", "net.il", "gov.il", "ac.il",
        "com.tr", "org.tr", "net.tr", "gov.tr", "edu.tr",
        "com.ua", "org.ua", "net.ua", "gov.ua",
        "com.pl", "net.pl", "org.pl", "gov.pl",
        "com.es", "nom.es", "org.es", "gob.es", "edu.es",
        "com.sa", "net.sa", "org.sa", "gov.sa", "edu.sa",
        // Common hosted multi-tenant public suffixes
        "github.io", "gitlab.io", "pages.dev", "workers.dev",
        "vercel.app", "netlify.app", "herokuapp.com", "appspot.com",
        "cloudfront.net", "s3.amazonaws.com", "azurewebsites.net",
        "firebaseapp.com", "web.app", "fly.dev", "onrender.com",
        "blogspot.com", "r2.dev", "supabase.co", "myshopify.com",
        "pythonanywhere.com",
    ]

    /// Extracts a normalized lowercase host and registrable domain (eTLD+1) from a URL or hostname.
    public static func normalizeDomain(_ raw: String) -> NormalizedDomain? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        guard let host = extractNormalizedHost(from: trimmed) else { return nil }

        if isIPAddress(host) || !host.contains(".") {
            return NormalizedDomain(host: host, registrableDomain: host)
        }

        let labels = host.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard labels.allSatisfy({ !$0.isEmpty }) else { return nil }

        let registrable: String
        if labels.count <= 2 {
            registrable = host
        } else {
            let lastThree = labels.suffix(3).joined(separator: ".")
            let lastTwo = labels.suffix(2).joined(separator: ".")
            if labels.count >= 4, multiLabelPublicSuffixes.contains(lastThree) {
                registrable = labels.suffix(4).joined(separator: ".")
            } else if labels.count == 3, multiLabelPublicSuffixes.contains(lastThree) {
                // Exact 3-label public suffix (e.g. `s3.amazonaws.com`): do not collapse to `amazonaws.com`.
                registrable = host
            } else if multiLabelPublicSuffixes.contains(lastTwo) {
                registrable = labels.suffix(3).joined(separator: ".")
            } else {
                registrable = lastTwo
            }
        }

        return NormalizedDomain(host: host, registrableDomain: registrable)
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
            candidate = candidate.lowercased()
            while candidate.hasSuffix(".") {
                candidate.removeLast()
            }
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

    private static func extractNormalizedHost(from input: String) -> String? {
        let withScheme: String
        if input.contains("://") {
            // Only treat HTTP/HTTPS URIs as web domains; reject mobile app schemes
            // (`androidapp://`, `iosapp://`) and non-web schemes (`ssh://`, `file://`, etc.).
            guard let schemeEnd = input.range(of: "://") else { return nil }
            let scheme = input[..<schemeEnd.lowerBound].lowercased()
            guard scheme == "http" || scheme == "https" else {
                return nil
            }
            withScheme = input
        } else {
            // Reject non-hierarchical schemes like mailto:, tel:, javascript:, data:
            if let colon = input.firstIndex(of: ":") {
                let prefix = input[..<colon]
                let afterColon = input[input.index(after: colon)...]
                let isPort = afterColon.prefix(while: { $0.isNumber }).count > 0
                    && !prefix.isEmpty
                    && prefix.allSatisfy { $0.isLetter || $0.isNumber || $0 == "." || $0 == "-" }
                if !isPort && !input.hasPrefix("[") {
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
        if host.hasPrefix("[") && host.hasSuffix("]") {
            host = String(host.dropFirst().dropLast())
        }
        while host.hasSuffix(".") {
            host.removeLast()
        }
        guard !host.isEmpty else { return nil }
        return host
    }

    private static func isIPAddress(_ host: String) -> Bool {
        if host.contains(":") {
            // IPv6 literal
            return host.unicodeScalars.allSatisfy { scalar in
                (scalar.value >= 0x30 && scalar.value <= 0x39)
                    || (scalar.value >= 0x61 && scalar.value <= 0x66)
                    || scalar.value == 0x3A
                    || scalar.value == 0x2E
            }
        }
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        return parts.allSatisfy { part in
            guard let value = UInt8(part) else { return false }
            return String(value) == part
        }
    }
}
