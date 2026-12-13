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
    /// Returns empty `Data` if this key has been erased so erased keys never produce
    /// attacker-predictable zero-key HMAC tokens.
    public func token(scope: String, value: String) -> Data {
        do {
            return try storage.withLiveBytes { keyBytes in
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
        } catch {
            return Data()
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

    private static let maxStaticSuffixLabels = 4

    private static let awsRegionDirections: Set<String> = [
        "east", "west", "north", "south", "central",
        "northeast", "northwest", "southeast", "southwest",
    ]

    private static let multiLabelPublicSuffixes: Set<String> = [
        // UK & Europe
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
        "uk.com", "eu.org",
        "com.pt", "org.pt", "edu.pt", "gov.pt",
        "com.pl", "net.pl", "org.pl", "gov.pl",
        "com.es", "nom.es", "org.es", "gob.es", "edu.es",
        "com.ua", "org.ua", "net.ua", "gov.ua",
        "com.cy", "net.cy", "org.cy", "gov.cy", "ac.cy",
        "com.mt", "net.mt", "org.mt", "gov.mt", "edu.mt",
        "com.tr", "org.tr", "net.tr", "gov.tr", "edu.tr",
        // Australia & New Zealand
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", "asn.au",
        "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "gen.nz", "geek.nz",
        // East Asia
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp", "gr.jp", "lg.jp",
        "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr", "re.kr",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
        "com.tw", "org.tw", "net.tw", "edu.tw", "gov.tw", "idv.tw",
        "com.hk", "org.hk", "net.hk", "edu.hk", "gov.hk", "idv.hk",
        "com.sg", "org.sg", "net.sg", "edu.sg", "gov.sg",
        // South & Southeast Asia
        "co.in", "net.in", "org.in", "gov.in", "ac.in", "nic.in", "firm.in",
        "com.pk", "net.pk", "org.pk", "gov.pk", "edu.pk",
        "com.bd", "net.bd", "org.bd", "gov.bd", "edu.bd",
        "co.id", "or.id", "ac.id", "go.id", "web.id", "my.id",
        "com.my", "net.my", "org.my", "gov.my", "edu.my",
        "com.ph", "net.ph", "org.ph", "gov.ph", "edu.ph",
        "com.vn", "net.vn", "org.vn", "gov.vn", "edu.vn",
        "co.th", "or.th", "ac.th", "go.th", "in.th",
        // Americas
        "com.br", "net.br", "org.br", "gov.br", "edu.br",
        "com.mx", "org.mx", "gob.mx", "edu.mx",
        "com.ar", "org.ar", "gov.ar", "edu.ar",
        "com.co", "net.co", "org.co", "gov.co", "edu.co",
        "com.pe", "net.pe", "org.pe", "gob.pe", "edu.pe",
        "com.ec", "net.ec", "org.ec", "gob.ec", "edu.ec",
        "com.uy", "net.uy", "org.uy", "gub.uy", "edu.uy",
        "com.ve", "net.ve", "org.ve", "gob.ve", "edu.ve",
        "com.do", "net.do", "org.do", "gob.do", "edu.do",
        "com.gt", "net.gt", "org.gt", "gob.gt", "edu.gt",
        "com.py", "net.py", "org.py", "gov.py", "edu.py",
        "com.bo", "net.bo", "org.bo", "gob.bo", "edu.bo",
        "com.sv", "org.sv", "gob.sv", "edu.sv",
        "com.hn", "net.hn", "org.hn", "gob.hn", "edu.hn",
        "com.ni", "net.ni", "org.ni", "gob.ni", "edu.ni",
        "com.pa", "net.pa", "org.pa", "gob.pa", "edu.pa",
        "com.pr", "net.pr", "org.pr", "gov.pr", "edu.pr",
        "com.cu", "net.cu", "org.cu", "gob.cu", "edu.cu",
        "co.cr", "or.cr", "go.cr", "ac.cr",
        // Middle East & Africa
        "co.za", "org.za", "net.za", "gov.za", "ac.za",
        "co.il", "org.il", "net.il", "gov.il", "ac.il",
        "com.sa", "net.sa", "org.sa", "gov.sa", "edu.sa",
        "com.eg", "net.eg", "org.eg", "gov.eg", "edu.eg",
        "com.ng", "net.ng", "org.ng", "gov.ng", "edu.ng",
        "co.ke", "or.ke", "ne.ke", "go.ke", "ac.ke",
        "com.gh", "org.gh", "gov.gh", "edu.gh",
        "com.jo", "net.jo", "org.jo", "gov.jo", "edu.jo",
        "com.kw", "net.kw", "org.kw", "gov.kw", "edu.kw",
        "com.lb", "net.lb", "org.lb", "gov.lb", "edu.lb",
        "com.na", "org.na", "gov.na", "edu.na",
        "com.om", "net.om", "org.om", "gov.om", "edu.om",
        "com.qa", "net.qa", "org.qa", "gov.qa", "edu.qa",
        "com.tn", "net.tn", "org.tn", "gov.tn", "ens.tn",
        "co.tz", "or.tz", "go.tz", "ac.tz",
        "co.ug", "or.ug", "go.ug", "ac.ug",
        "co.zw", "org.zw", "gov.zw", "ac.zw",
        // Blogspot regional suffixes
        "blogspot.com", "blogspot.co.uk", "blogspot.jp", "blogspot.de", "blogspot.fr",
        "blogspot.ca", "blogspot.com.au", "blogspot.com.br", "blogspot.in",
        "blogspot.it", "blogspot.nl", "blogspot.es", "blogspot.kr",
        "blogspot.tw", "blogspot.hk", "blogspot.sg",
        // Multi-tenant Cloud, PaaS, SaaS, CDN, Dynamic DNS & Tunneling suffixes
        "run.app", "googleusercontent.com", "storage.googleapis.com",
        "cloudfunctions.net", "appspot.com", "web.app", "firebaseapp.com", "firebaseio.com",
        "up.railway.app", "railway.app", "ondigitalocean.app",
        "azurecontainerapps.io", "cloudapp.azure.com", "azurewebsites.net",
        "azureedge.net", "azurestaticapps.net", "blob.core.windows.net",
        "trycloudflare.com", "pages.dev", "workers.dev", "r2.dev",
        "ngrok-free.app", "ngrok.io", "ngrok.app",
        "duckdns.org", "ddns.net", "no-ip.org", "hopto.org", "zapto.org",
        "replit.app", "repl.co", "hf.space", "deno.dev", "amplifyapp.com",
        "sharepoint.com", "my.salesforce.com", "force.com", "zendesk.com",
        "herokuapp.com", "vercel.app", "netlify.app", "fly.dev", "onrender.com",
        "github.io", "gitlab.io", "bitbucket.io",
        "s3.amazonaws.com", "cloudfront.net", "elasticbeanstalk.com",
        "execute-api.amazonaws.com", "elb.amazonaws.com", "compute.amazonaws.com",
        "pythonanywhere.com", "glitch.me", "surge.sh", "supabase.co",
        "myshopify.com", "wordpress.com", "tumblr.com", "wixsite.com",
        "webflow.io", "squarespace.com", "notion.site", "substack.com", "ghost.io",
        "fastly.net", "akamaized.net", "edgekey.net",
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

        let registrable = registrableDomain(for: labels, host: host)
        return NormalizedDomain(host: host, registrableDomain: registrable)
    }

    private static func registrableDomain(for labels: [String], host: String) -> String {
        if labels.count <= 2 {
            return host
        }

        var matchedSuffixLength = 1

        if let awsSuffixLength = regionalAWSPublicSuffixLength(for: labels) {
            matchedSuffixLength = max(matchedSuffixLength, awsSuffixLength)
        }

        let maxCheck = min(labels.count, maxStaticSuffixLabels)
        if maxCheck >= 2 {
            for suffixLength in stride(from: maxCheck, through: 2, by: -1) {
                if suffixLength <= matchedSuffixLength {
                    break
                }
                let candidate = labels.suffix(suffixLength).joined(separator: ".")
                if multiLabelPublicSuffixes.contains(candidate) {
                    matchedSuffixLength = suffixLength
                    break
                }
            }
        }

        if labels.count <= matchedSuffixLength {
            // Exact public suffix (e.g. `s3.amazonaws.com` or `blob.core.windows.net`):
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
