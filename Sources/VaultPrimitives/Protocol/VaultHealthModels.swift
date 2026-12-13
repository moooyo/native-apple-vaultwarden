import Foundation

/// Overall or per-finding severity tier for local password health diagnostics.
public enum PasswordHealthSeverity: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case critical
    case warning
    case good
}

/// Specific weakness signals identified while evaluating a login password offline.
public enum WeaknessReason: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case tooShort
    case lowEntropy
    case commonPattern
    case containsUsernameOrEmail
}

/// A weak-password audit finding for an active login cipher.
///
/// By architectural invariant, this finding NEVER contains the plaintext password.
public struct WeakPasswordFinding: Identifiable, Codable, Sendable, Equatable, Hashable {
    public var id: String { cipherID }

    public let cipherID: String
    public let cipherName: String
    public let username: String?
    /// Strength score in the inclusive range `0...4` (`0` = critically weak, `4` = very strong).
    public let score: Int
    public let reasons: [WeaknessReason]

    public var severity: PasswordHealthSeverity {
        switch score {
        case ...1:
            return .critical
        case 2:
            return .warning
        default:
            return .good
        }
    }

    public init(
        cipherID: String,
        cipherName: String,
        username: String? = nil,
        score: Int,
        reasons: [WeaknessReason]
    ) {
        self.cipherID = cipherID
        self.cipherName = cipherName
        self.username = username
        self.score = min(max(score, 0), 4)
        self.reasons = reasons
    }
}

/// A cluster of two or more active login ciphers that share the same password.
///
/// The group `id` is an ephemeral opaque identifier generated per analysis run and
/// NEVER contains or exposes the underlying password.
public struct ReusedPasswordGroup: Identifiable, Codable, Sendable, Equatable, Hashable {
    public let id: String
    public let cipherIDs: [String]
    public let cipherNames: [String]
    public let count: Int

    public init(
        id: String,
        cipherIDs: [String],
        cipherNames: [String],
        count: Int
    ) {
        self.id = id
        self.cipherIDs = cipherIDs
        self.cipherNames = cipherNames
        self.count = count
    }
}

/// An active login cipher exposed to cleartext HTTP URIs (and optionally missing TOTP protection).
public struct UnprotectedLoginFinding: Identifiable, Codable, Sendable, Equatable, Hashable {
    public var id: String { cipherID }

    public let cipherID: String
    public let cipherName: String
    public let missingTOTP: Bool
    public let insecureHTTPURLs: [String]

    public init(
        cipherID: String,
        cipherName: String,
        missingTOTP: Bool,
        insecureHTTPURLs: [String]
    ) {
        self.cipherID = cipherID
        self.cipherName = cipherName
        self.missingTOTP = missingTOTP
        self.insecureHTTPURLs = insecureHTTPURLs
    }
}

/// An active HTTPS login cipher that has neither a TOTP authenticator seed nor any FIDO2 passkey.
public struct MissingTwoFactorFinding: Identifiable, Codable, Sendable, Equatable, Hashable {
    public var id: String { cipherID }

    public let cipherID: String
    public let cipherName: String
    public let username: String?
    public let httpsURLs: [String]

    public init(
        cipherID: String,
        cipherName: String,
        username: String? = nil,
        httpsURLs: [String]
    ) {
        self.cipherID = cipherID
        self.cipherName = cipherName
        self.username = username
        self.httpsURLs = httpsURLs
    }
}

/// An active payment card cipher that is already expired or will expire within 60 days.
public struct ExpiringCardFinding: Identifiable, Codable, Sendable, Equatable, Hashable {
    public var id: String { cipherID }

    public let cipherID: String
    public let cipherName: String
    public let brand: String?
    public let expMonth: Int
    public let expYear: Int
    public let isExpired: Bool
    /// Whole days until expiration (negative or zero when already expired).
    public let daysUntilExpiration: Int

    public init(
        cipherID: String,
        cipherName: String,
        brand: String? = nil,
        expMonth: Int,
        expYear: Int,
        isExpired: Bool,
        daysUntilExpiration: Int
    ) {
        self.cipherID = cipherID
        self.cipherName = cipherName
        self.brand = brand
        self.expMonth = expMonth
        self.expYear = expYear
        self.isExpired = isExpired
        self.daysUntilExpiration = daysUntilExpiration
    }
}

/// Complete offline vault health report produced by `VaultHealthAnalyzer`.
///
/// Contains only UI-safe metadata, opaque group identifiers, and counts — never
/// plaintext passwords, TOTP seeds, or secret key material.
public struct VaultHealthReport: Codable, Sendable, Equatable {
    public let accountID: String
    public let scannedLoginCount: Int
    public let weakFindings: [WeakPasswordFinding]
    public let reusedGroups: [ReusedPasswordGroup]
    public let insecureURLFindings: [UnprotectedLoginFinding]
    /// Active HTTPS login items lacking both TOTP and Passkeys.
    public let missingTwoFactorItems: [MissingTwoFactorFinding]
    /// Active payment card items that are already expired or expire within 60 days.
    public let expiringCardItems: [ExpiringCardFinding]
    /// Count of active personal ciphers (of any type) lacking a per-item `encCipherKey`.
    public let legacyUserKeyedCount: Int
    public let generatedAt: Date

    /// Aggregate severity across all report findings.
    public var overallSeverity: PasswordHealthSeverity {
        if !reusedGroups.isEmpty || weakFindings.contains(where: { $0.severity == .critical }) {
            return .critical
        }
        if !weakFindings.isEmpty || !insecureURLFindings.isEmpty {
            return .warning
        }
        return .good
    }

    public init(
        accountID: String,
        scannedLoginCount: Int,
        weakFindings: [WeakPasswordFinding],
        reusedGroups: [ReusedPasswordGroup],
        insecureURLFindings: [UnprotectedLoginFinding],
        legacyUserKeyedCount: Int,
        generatedAt: Date,
        missingTwoFactorItems: [MissingTwoFactorFinding] = [],
        expiringCardItems: [ExpiringCardFinding] = []
    ) {
        self.accountID = accountID
        self.scannedLoginCount = scannedLoginCount
        self.weakFindings = weakFindings
        self.reusedGroups = reusedGroups
        self.insecureURLFindings = insecureURLFindings
        self.legacyUserKeyedCount = legacyUserKeyedCount
        self.generatedAt = generatedAt
        self.missingTwoFactorItems = missingTwoFactorItems
        self.expiringCardItems = expiringCardItems
    }

    private enum CodingKeys: String, CodingKey {
        case accountID
        case scannedLoginCount
        case weakFindings
        case reusedGroups
        case insecureURLFindings
        case missingTwoFactorItems
        case expiringCardItems
        case legacyUserKeyedCount
        case generatedAt
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.accountID = try container.decode(String.self, forKey: .accountID)
        self.scannedLoginCount = try container.decode(Int.self, forKey: .scannedLoginCount)
        self.weakFindings = try container.decode([WeakPasswordFinding].self, forKey: .weakFindings)
        self.reusedGroups = try container.decode([ReusedPasswordGroup].self, forKey: .reusedGroups)
        self.insecureURLFindings = try container.decode([UnprotectedLoginFinding].self, forKey: .insecureURLFindings)
        self.missingTwoFactorItems = try container.decodeIfPresent([MissingTwoFactorFinding].self, forKey: .missingTwoFactorItems) ?? []
        self.expiringCardItems = try container.decodeIfPresent([ExpiringCardFinding].self, forKey: .expiringCardItems) ?? []
        self.legacyUserKeyedCount = try container.decode(Int.self, forKey: .legacyUserKeyedCount)
        self.generatedAt = try container.decode(Date.self, forKey: .generatedAt)
    }
}
