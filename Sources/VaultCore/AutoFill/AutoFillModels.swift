import Foundation
import VaultBase

// MARK: - AutoFill Errors

public enum AutoFillError: Error, LocalizedError, Sendable, Equatable {
    case noAccount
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
        case .noAccount:
            return "Sign in to OpenVault first."
        case .locked:
            return "Unlock OpenVault to continue."
        case .itemNotFound:
            return "Matching credential was not found."
        case .invalidCredentialMaterial:
            return "Stored credential material is invalid or incomplete."
        case .domainMismatch:
            return "Credential does not match the requested site or app."
        case .unsupportedAlgorithm:
            return "Requested passkey algorithm is not supported."
        case .excludedCredentialMatch:
            return "A passkey for this account already exists."
        case .repromptRequired:
            return "Master password confirmation is required for this item."
        case .offline:
            return "Connect to your server to save or register credentials."
        case .network(let detail):
            return detail
        case .cancelled:
            return "Operation was cancelled."
        }
    }
}

// MARK: - AutoFill Candidate & Fill Result Models

public enum CredentialKind: String, Sendable, Equatable, Hashable, CaseIterable {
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
        favorite: Bool = false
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

public struct TextInsertableItemSummary: Identifiable, Sendable, Equatable, Hashable {
    public let id: String
    public let type: CipherType
    public let title: String
    public let subtitle: String?
    public let matchedHost: String?
}

public struct TextInsertableField: Identifiable, Sendable, Equatable, Hashable {
    public let id: String
    public let label: String
    public let value: String
    public let displayValue: String
    public let isSensitive: Bool

    public init(id: String, label: String, value: String, displayValue: String? = nil, isSensitive: Bool = false) {
        self.id = id
        self.label = label
        self.value = value
        self.displayValue = displayValue ?? (isSensitive ? "••••••••" : value)
        self.isSensitive = isSensitive
    }
}

// MARK: - Equivalent Domain & URI Matching

public struct EquivalentDomainMatcher: Sendable, Equatable {
    private let domainToGroupID: [String: Int]

    public init(groups: [[String]] = []) {
        var map: [String: Int] = [:]
        for (idx, group) in groups.enumerated() {
            for raw in group {
                if let norm = DomainNormalizer.normalizeURI(raw) {
                    map[norm.registrableDomain] = idx
                }
            }
        }
        self.domainToGroupID = map
    }

    public func areEquivalent(_ a: String, _ b: String) -> Bool {
        if a == b { return true }
        guard let ga = domainToGroupID[a], let gb = domainToGroupID[b] else { return false }
        return ga == gb
    }
}

public struct URIMatchResult: Sendable, Equatable {
    public let host: String
    public let isExactHost: Bool
}

public enum AutoFillURIMatcher {
    public static func bestMatch(
        in uris: [IndexedURI],
        queryRaw: String,
        queryNormalized: NormalizedDomain,
        equivalentDomains: EquivalentDomainMatcher
    ) -> URIMatchResult? {
        let queryScheme = explicitScheme(of: queryRaw)
        let queryHasScheme = queryScheme != nil
        var registrableMatch: URIMatchResult?

        for entry in uris {
            let matchType = entry.matchType ?? .domain
            if matchType == .never { continue }
            if queryScheme == "http", explicitScheme(of: entry.rawURI) == "https" { continue }

            switch matchType {
            case .never:
                continue

            case .domain:
                guard let host = entry.host, let reg = entry.registrableDomain else { continue }
                if host == queryNormalized.host {
                    return URIMatchResult(host: host, isExactHost: true)
                }
                if reg == queryNormalized.registrableDomain, registrableMatch == nil {
                    registrableMatch = URIMatchResult(host: host, isExactHost: false)
                } else if equivalentDomains.areEquivalent(reg, queryNormalized.registrableDomain), registrableMatch == nil {
                    registrableMatch = URIMatchResult(host: host, isExactHost: false)
                }

            case .host:
                guard let host = entry.host, host == queryNormalized.host else { continue }
                if explicitNonDefaultPort(of: entry.rawURI) != explicitNonDefaultPort(of: queryRaw) { continue }
                return URIMatchResult(host: host, isExactHost: true)

            case .startsWith:
                guard let host = entry.host, host == queryNormalized.host else { continue }
                if queryHasScheme {
                    if explicitNonDefaultPort(of: entry.rawURI) != explicitNonDefaultPort(of: queryRaw) { continue }
                    if !entry.rawURI.isEmpty && queryRaw.hasPrefix(entry.rawURI) {
                        return URIMatchResult(host: host, isExactHost: true)
                    }
                } else if explicitNonDefaultPort(of: entry.rawURI) == nil && explicitNonDefaultPort(of: queryRaw) == nil {
                    return URIMatchResult(host: host, isExactHost: true)
                }

            case .exact:
                guard let host = entry.host else { continue }
                if queryHasScheme {
                    if queryRaw == entry.rawURI {
                        return URIMatchResult(host: host, isExactHost: host == queryNormalized.host)
                    }
                } else if host == queryNormalized.host,
                          explicitNonDefaultPort(of: entry.rawURI) == nil,
                          explicitNonDefaultPort(of: queryRaw) == nil {
                    return URIMatchResult(host: host, isExactHost: true)
                }

            case .regex:
                guard queryRaw.count <= 2048,
                      !entry.rawURI.isEmpty,
                      entry.rawURI.count <= 128,
                      let regex = try? Regex(entry.rawURI).ignoresCase() else {
                    continue
                }
                if (try? regex.firstMatch(in: queryRaw)) != nil {
                    return URIMatchResult(host: entry.host ?? queryNormalized.host, isExactHost: true)
                }
            }
        }
        return registrableMatch
    }

    private static func explicitScheme(of raw: String) -> String? {
        guard let idx = raw.range(of: "://")?.lowerBound else { return nil }
        return raw[..<idx].lowercased()
    }

    private static func explicitNonDefaultPort(of raw: String) -> Int? {
        let candidate = raw.contains("://") ? raw : "https://\(raw)"
        guard let comps = URLComponents(string: candidate), let port = comps.port else { return nil }
        let scheme = comps.scheme?.lowercased()
        if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) { return nil }
        return port
    }
}
