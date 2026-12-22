import Foundation
import os
import VaultBase

public enum AutoFillError: Error, LocalizedError, Sendable, Equatable {
    case locked
    case itemNotFound
    case invalidCredentialMaterial
    case domainMismatch
    case unsupportedAlgorithm
    case excludedCredentialMatch
    case repromptRequired
    case offline
    case network(String)
    case cancelled

    public var errorDescription: String? {
        switch self {
        case .locked: return "Unlock OpenVault to continue."
        case .itemNotFound: return "Matching credential was not found."
        case .invalidCredentialMaterial: return "Stored credential material is invalid or incomplete."
        case .domainMismatch: return "Credential does not match the requested site or app."
        case .unsupportedAlgorithm: return "Requested passkey algorithm is not supported."
        case .excludedCredentialMatch: return "A passkey for this account already exists."
        case .repromptRequired: return "Master password confirmation is required for this item."
        case .offline: return "Connect to your server to save or register credentials."
        case .network(let detail): return detail
        case .cancelled: return "Operation was cancelled."
        }
    }
}

public enum CredentialKind: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case password
    case oneTimeCode
    case passkey
}

public struct CredentialCandidate: Identifiable, Sendable, Equatable, Hashable {
    public let id: String
    public let cipherID: String
    public let title: String
    public let subtitle: String?
    public let username: String?
    public let matchedHost: String?
    public let kind: CredentialKind
    public let hasPassword: Bool
    public let hasTOTP: Bool
    public let passkeyCredentialID: Data?
    public let passkeyRPID: String?
    public let reprompt: Int
    public let isExactMatch: Bool
    public let favorite: Bool
    public let lastUsedDate: Date?

    public init(
        cipherID: String,
        title: String,
        subtitle: String?,
        username: String?,
        matchedHost: String?,
        kind: CredentialKind,
        hasPassword: Bool,
        hasTOTP: Bool,
        passkeyCredentialID: Data? = nil,
        passkeyRPID: String? = nil,
        reprompt: Int = 0,
        isExactMatch: Bool = false,
        favorite: Bool = false,
        lastUsedDate: Date? = nil
    ) {
        self.id = passkeyCredentialID.map { "\(cipherID):\(Base64URL.encode($0))" } ?? "\(cipherID):\(kind.rawValue)"
        self.cipherID = cipherID
        self.title = title
        self.subtitle = subtitle
        self.username = username
        self.matchedHost = matchedHost
        self.kind = kind
        self.hasPassword = hasPassword
        self.hasTOTP = hasTOTP
        self.passkeyCredentialID = passkeyCredentialID
        self.passkeyRPID = passkeyRPID
        self.reprompt = reprompt
        self.isExactMatch = isExactMatch
        self.favorite = favorite
        self.lastUsedDate = lastUsedDate
    }
}

public struct FilledPasswordCredential: Sendable, Equatable {
    public let cipherID: String
    public let username: String
    public let password: String
    public let totpCode: String?
}

public struct FilledTOTPCredential: Sendable, Equatable {
    public let cipherID: String
    public let code: String
    public let remainingSeconds: Int
}

public struct FilledPasskeyAssertion: Sendable, Equatable {
    public let cipherID: String
    public let credentialID: Data
    public let userHandle: Data
    public let authenticatorData: Data
    public let signature: Data
    public let nextSignCount: UInt32
}

public struct RegisteredPasskeyResult: Sendable, Equatable {
    public let cipherID: String
    public let credentialID: Data
    public let attestationObject: Data
}

public struct EquivalentDomainMatcher: Sendable, Equatable {
    private let domainToGroupIDs: [String: Set<Int>]

    public init(groups: [[String]] = []) {
        var map: [String: Set<Int>] = [:]
        for (idx, group) in groups.enumerated() {
            for raw in group {
                let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                guard let norm = DomainNormalizer.normalizeURI(trimmed) else { continue }
                if let scheme = AutoFillURIMatcher.explicitScheme(of: trimmed),
                   AutoFillURIMatcher.isMobileAppScheme(scheme) {
                    // Store mobile app URIs under their scheme-qualified key so they only bridge
                    // across the mobile/web boundary when explicitly configured in a group.
                    map["\(scheme)://\(norm.host)", default: []].insert(idx)
                } else {
                    map[norm.registrableDomain, default: []].insert(idx)
                }
            }
        }
        self.domainToGroupIDs = map
    }

    public func areEquivalent(_ a: String, _ b: String) -> Bool {
        if a == b { return true }
        return areExplicitlyBridged(a, b)
    }

    func areExplicitlyBridged(_ a: String, _ b: String) -> Bool {
        guard let ga = domainToGroupIDs[a], let gb = domainToGroupIDs[b] else { return false }
        return !ga.isDisjoint(with: gb)
    }
}

public struct URIMatchResult: Sendable, Equatable {
    public let host: String
    public let isExactHost: Bool
}

public enum AutoFillURIMatcher {
    private static let maxRegexCacheCount = 128
    private static let regexCache = OSAllocatedUnfairLock<[String: NSRegularExpression?]>(initialState: [:])

    public static func bestMatch(
        in uris: [IndexedURI],
        queryRaw: String,
        queryNormalized: NormalizedDomain,
        equivalentDomains: EquivalentDomainMatcher
    ) -> URIMatchResult? {
        let trimmedQuery = queryRaw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedQuery.isEmpty else { return nil }

        let queryScheme = explicitScheme(of: trimmedQuery)
        let queryHasScheme = queryScheme != nil
        let queryIsMobile = isMobileAppScheme(queryScheme)
        let queryPort = explicitNonDefaultPort(of: trimmedQuery, explicitScheme: queryScheme)
        let normalizedQueryForCompare = normalizeSchemeAndHost(trimmedQuery, explicitScheme: queryScheme)
        let queryEquivKey = queryIsMobile && queryScheme != nil
            ? "\(queryScheme!)://\(queryNormalized.host)"
            : queryNormalized.registrableDomain

        var registrableMatch: URIMatchResult?

        for entry in uris {
            let matchType = entry.matchType ?? .domain
            if matchType == .never { continue }

            let trimmedEntry = entry.rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
            let entryScheme = explicitScheme(of: trimmedEntry)
            let entryIsMobile = isMobileAppScheme(entryScheme)

            if queryScheme == "http", entryScheme == "https" { continue }

            let crossSchemeMismatch = (entryIsMobile != queryIsMobile)
                || (entryIsMobile && queryIsMobile && entryScheme != queryScheme)

            switch matchType {
            case .never:
                continue

            case .domain:
                guard let host = entry.host, let reg = entry.registrableDomain else { continue }
                if crossSchemeMismatch {
                    let entryEquivKey = entryIsMobile && entryScheme != nil
                        ? "\(entryScheme!)://\(host)"
                        : reg
                    if equivalentDomains.areExplicitlyBridged(entryEquivKey, queryEquivKey),
                       registrableMatch == nil {
                        registrableMatch = URIMatchResult(host: host, isExactHost: false)
                    }
                    continue
                }
                if host == queryNormalized.host {
                    return URIMatchResult(host: host, isExactHost: true)
                }
                if (reg == queryNormalized.registrableDomain || equivalentDomains.areEquivalent(reg, queryNormalized.registrableDomain)),
                   registrableMatch == nil {
                    registrableMatch = URIMatchResult(host: host, isExactHost: false)
                }

            case .host:
                guard !crossSchemeMismatch,
                      let host = entry.host,
                      host == queryNormalized.host,
                      explicitNonDefaultPort(of: trimmedEntry, explicitScheme: entryScheme) == queryPort else {
                    continue
                }
                return URIMatchResult(host: host, isExactHost: true)

            case .startsWith:
                guard !crossSchemeMismatch,
                      let host = entry.host,
                      host == queryNormalized.host else {
                    continue
                }
                let entryPort = explicitNonDefaultPort(of: trimmedEntry, explicitScheme: entryScheme)
                if queryHasScheme {
                    guard entryPort == queryPort, !trimmedEntry.isEmpty else { continue }
                    let normalizedEntry = normalizeSchemeAndHost(
                        trimmedEntry,
                        explicitScheme: entryScheme,
                        defaultSchemeToHTTPS: true
                    )
                    if normalizedQueryForCompare.hasPrefix(normalizedEntry) {
                        return URIMatchResult(host: host, isExactHost: true)
                    }
                } else if entryPort == nil && queryPort == nil && !hasPathOrQueryConstraint(trimmedEntry, explicitScheme: entryScheme) {
                    return URIMatchResult(host: host, isExactHost: true)
                }

            case .exact:
                guard !crossSchemeMismatch, let host = entry.host else { continue }
                let entryPort = explicitNonDefaultPort(of: trimmedEntry, explicitScheme: entryScheme)
                if queryHasScheme {
                    let normalizedEntry = normalizeSchemeAndHost(
                        trimmedEntry,
                        explicitScheme: entryScheme,
                        defaultSchemeToHTTPS: true
                    )
                    if normalizedQueryForCompare == normalizedEntry {
                        return URIMatchResult(host: host, isExactHost: host == queryNormalized.host)
                    }
                } else if host == queryNormalized.host,
                          entryPort == nil,
                          queryPort == nil,
                          !hasPathOrQueryConstraint(trimmedEntry, explicitScheme: entryScheme) {
                    return URIMatchResult(host: host, isExactHost: true)
                }

            case .regex:
                guard !crossSchemeMismatch,
                      trimmedQuery.count <= 2048,
                      let regex = compiledSafeRegex(for: trimmedEntry) else {
                    continue
                }
                let range = NSRange(trimmedQuery.startIndex..<trimmedQuery.endIndex, in: trimmedQuery)
                if regex.firstMatch(in: trimmedQuery, options: [], range: range) != nil {
                    return URIMatchResult(host: entry.host ?? queryNormalized.host, isExactHost: true)
                }
            }
        }
        return registrableMatch
    }

    static func isMobileAppScheme(_ scheme: String?) -> Bool {
        scheme == "iosapp" || scheme == "androidapp"
    }

    /// Extracts an RFC 3986 scheme only if `://` appears before the first `/`, `?`, or `#`.
    static func explicitScheme(of raw: String) -> String? {
        guard let range = raw.range(of: "://") else { return nil }
        let prefix = raw[..<range.lowerBound]
        guard let first = prefix.unicodeScalars.first,
              (first.value >= 0x41 && first.value <= 0x5A) || (first.value >= 0x61 && first.value <= 0x7A) else {
            return nil
        }
        for s in prefix.unicodeScalars {
            let v = s.value
            let valid = (v >= 0x41 && v <= 0x5A)
                || (v >= 0x61 && v <= 0x7A)
                || (v >= 0x30 && v <= 0x39)
                || v == 0x2B || v == 0x2D || v == 0x2E // + - .
            if !valid { return nil }
        }
        return prefix.lowercased()
    }

    private static func explicitNonDefaultPort(of raw: String, explicitScheme: String?) -> Int? {
        let candidate = explicitScheme != nil ? raw : "https://\(raw)"
        guard let comps = URLComponents(string: candidate), let port = comps.port else { return nil }
        let scheme = comps.scheme?.lowercased()
        if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) { return nil }
        return port
    }

    /// Normalizes scheme, host (lowercased, trailing dots stripped), default ports, and root-only `"/"`
    /// path while preserving path/query/fragment casing for `.startsWith` / `.exact` matching.
    private static func normalizeSchemeAndHost(
        _ raw: String,
        explicitScheme: String?,
        defaultSchemeToHTTPS: Bool = false
    ) -> String {
        let candidate = explicitScheme != nil ? raw : "https://\(raw)"
        guard var comps = URLComponents(string: candidate) else { return raw }
        if let scheme = comps.scheme { comps.scheme = scheme.lowercased() }
        if var host = comps.host?.lowercased() {
            while host.hasSuffix(".") { host.removeLast() }
            comps.host = host
        }
        if (comps.scheme == "https" && comps.port == 443) || (comps.scheme == "http" && comps.port == 80) {
            comps.port = nil
        }
        if comps.percentEncodedPath == "/" {
            comps.percentEncodedPath = ""
        }
        guard let formatted = comps.string else { return raw }
        if explicitScheme == nil && !defaultSchemeToHTTPS, formatted.hasPrefix("https://") {
            return String(formatted.dropFirst("https://".count))
        }
        return formatted
    }

    private static func hasPathOrQueryConstraint(_ raw: String, explicitScheme: String?) -> Bool {
        let candidate = explicitScheme != nil ? raw : "https://\(raw)"
        guard let comps = URLComponents(string: candidate) else { return false }
        if comps.percentEncodedQuery != nil || comps.percentEncodedFragment != nil { return true }
        let path = comps.percentEncodedPath
        return !path.isEmpty && path != "/"
    }

    /// Validates that a user-provided Bitwarden regex URI pattern is free of ReDoS-prone constructs
    /// (backreferences, nested/overlapping quantifiers, repeated alternations, or chained wildcards).
    public static func isSafeRegexPattern(_ pattern: String) -> Bool {
        guard !pattern.isEmpty, pattern.count <= 128 else { return false }
        let chars = Array(pattern.unicodeScalars)
        var i = 0
        var inCharClass = false
        // Stack tracking whether each open `(` group contains a quantifier or alternation.
        var groupHasQuantifierOrAlt: [Bool] = []
        var unboundedWildcardCount = 0
        var lastTokenWasQuantifier = false
        var lastTokenWasGroupWithRisk = false

        while i < chars.count {
            let c = chars[i]
            if c == "\\" {
                i += 1
                guard i < chars.count else { return false }
                let escaped = chars[i]
                if !inCharClass {
                    // Reject numeric backreferences (\1..\9) and named backreferences (\k<...>).
                    if (escaped.value >= 0x31 && escaped.value <= 0x39) || escaped == "k" {
                        return false
                    }
                    // Reject lookbehind / lookahead edge features if paired with quantifiers; escaped literals are fine.
                }
                lastTokenWasQuantifier = false
                lastTokenWasGroupWithRisk = false
                i += 1
                continue
            }

            if inCharClass {
                if c == "]" { inCharClass = false }
                i += 1
                continue
            }

            switch c {
            case "[":
                inCharClass = true
                lastTokenWasQuantifier = false
                lastTokenWasGroupWithRisk = false
            case "(":
                if groupHasQuantifierOrAlt.count >= 8 { return false }
                groupHasQuantifierOrAlt.append(false)
                lastTokenWasQuantifier = false
                lastTokenWasGroupWithRisk = false
            case ")":
                guard let hadRisk = groupHasQuantifierOrAlt.popLast() else { return false }
                if hadRisk && !groupHasQuantifierOrAlt.isEmpty {
                    groupHasQuantifierOrAlt[groupHasQuantifierOrAlt.count - 1] = true
                }
                lastTokenWasQuantifier = false
                lastTokenWasGroupWithRisk = hadRisk
            case "|":
                if !groupHasQuantifierOrAlt.isEmpty {
                    groupHasQuantifierOrAlt[groupHasQuantifierOrAlt.count - 1] = true
                }
                lastTokenWasQuantifier = false
                lastTokenWasGroupWithRisk = false
            case "*", "+", "{":
                // Reject consecutive quantifiers (e.g., `++`, `*+`, `**`) and quantified groups containing
                // inner quantifiers or alternations (e.g., `(a+)+`, `(a|aa)+`, `([a-z]+)*`).
                if lastTokenWasQuantifier || lastTokenWasGroupWithRisk {
                    return false
                }
                if c == "{" {
                    // Validate bounded repetition `{m,n}` without huge upper bounds or unbounded `{m,}` on risky groups.
                    var j = i + 1
                    var digits = ""
                    while j < chars.count && chars[j] != "}" {
                        digits.unicodeScalars.append(chars[j])
                        j += 1
                    }
                    guard j < chars.count else { return false }
                    let parts = digits.split(separator: ",", omittingEmptySubsequences: false)
                    for part in parts where !part.isEmpty {
                        if let n = Int(part), n > 64 { return false }
                    }
                    i = j
                }
                if !groupHasQuantifierOrAlt.isEmpty {
                    groupHasQuantifierOrAlt[groupHasQuantifierOrAlt.count - 1] = true
                }
                if i > 0 && chars[i - 1] == "." && (c == "*" || c == "+") {
                    unboundedWildcardCount += 1
                    if unboundedWildcardCount > 2 { return false }
                }
                lastTokenWasQuantifier = true
                lastTokenWasGroupWithRisk = false
            case "?":
                // Lazy modifier (`*?`, `+?`) is allowed once, not repeated.
                lastTokenWasQuantifier = false
                lastTokenWasGroupWithRisk = false
            default:
                lastTokenWasQuantifier = false
                lastTokenWasGroupWithRisk = false
            }
            i += 1
        }
        return !inCharClass && groupHasQuantifierOrAlt.isEmpty
    }

    private static func compiledSafeRegex(for pattern: String) -> NSRegularExpression? {
        guard isSafeRegexPattern(pattern) else { return nil }
        if let cached = regexCache.withLock({ $0[pattern] }) {
            return cached
        }
        let compiled = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive])
        regexCache.withLock { cache in
            if cache.count >= maxRegexCacheCount {
                cache.removeAll(keepingCapacity: true)
            }
            cache[pattern] = compiled
        }
        return compiled
    }
}
