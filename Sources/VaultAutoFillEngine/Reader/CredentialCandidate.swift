import Foundation
import VaultPrimitives

/// Credential modality surfaced by `VaultReader` for AutoFill discovery and manual picking.
public enum CredentialCandidateKind: String, Sendable, Equatable, Hashable, Codable, CaseIterable {
    case password
    case oneTimeCode
    case passkey

    var recordIdentifierKind: CredentialRecordIdentifier.Kind {
        switch self {
        case .password:
            return .password
        case .oneTimeCode:
            return .oneTimeCode
        case .passkey:
            return .passkey
        }
    }
}

/// Display-only AutoFill credential candidate.
///
/// By architectural invariant, `CredentialCandidate` never carries plaintext passwords,
/// TOTP seeds, or FIDO2 private keys.
public struct CredentialCandidate: Identifiable, Sendable, Equatable {
    /// Opaque v4 record identifier or deterministic `cipherID:kind` identifier.
    public let id: String
    /// Backing cipher identifier (or staged handoff entry identifier when `isPendingHandoff == true`).
    public let cipherID: String
    /// Owning account identifier.
    public let accountID: String
    /// Credential modality.
    public let kind: CredentialCandidateKind
    /// Human-readable item or relying party display title.
    public let title: String
    /// Optional login username or passkey user name.
    public let username: String?
    /// Normalized service domain associated with the candidate, when available.
    public let domain: String?
    /// Normalized WebAuthn Relying Party ID (non-nil for `.passkey` candidates).
    public let rpID: String?
    /// Raw WebAuthn credential identifier bytes (non-nil for `.passkey` candidates).
    public let credentialID: Data?
    /// Indicates whether the backing login has an attached TOTP authenticator seed.
    public let hasTOTP: Bool
    /// Indicates whether this passkey is served from the un-drained `PasskeyRegistrationHandoff` queue.
    public let isPendingHandoff: Bool
    /// Indicates whether the backing cipher appears in the account's recent usage list.
    public let recentlyUsed: Bool
    /// Indicates whether the candidate matched the exact requesting host/RP ID rather than a parent/sibling domain.
    public let isExactDomainMatch: Bool

    /// Unique SwiftUI list identity distinguishing multiple modalities and passkeys sharing one cipher.
    public var rowID: String {
        if let credentialID {
            return "\(id)|\(kind.rawValue)|\(Base64URL.encode(credentialID))"
        }
        return "\(id)|\(kind.rawValue)"
    }

    public init(
        id: String,
        cipherID: String,
        accountID: String,
        kind: CredentialCandidateKind,
        title: String,
        username: String? = nil,
        domain: String? = nil,
        rpID: String? = nil,
        credentialID: Data? = nil,
        hasTOTP: Bool = false,
        isPendingHandoff: Bool = false,
        recentlyUsed: Bool = false,
        isExactDomainMatch: Bool = true
    ) {
        self.id = id
        self.cipherID = cipherID
        self.accountID = accountID
        self.kind = kind
        self.title = title
        self.username = username
        self.domain = domain
        self.rpID = rpID
        self.credentialID = credentialID
        self.hasTOTP = hasTOTP
        self.isPendingHandoff = isPendingHandoff
        self.recentlyUsed = recentlyUsed
        self.isExactDomainMatch = isExactDomainMatch
    }
}

/// Just-in-time decrypted username and password payload for AutoFill completion.
public struct FilledPasswordCredential: Sendable, Equatable {
    public let cipherID: String
    public let username: String
    public let password: String
    /// Optional freshly computed TOTP code when the caller requests `includeTOTP` (e.g. `copyCodeAfterFill`).
    public let oneTimeCode: String?

    public init(
        cipherID: String,
        username: String,
        password: String,
        oneTimeCode: String? = nil
    ) {
        self.cipherID = cipherID
        self.username = username
        self.password = password
        self.oneTimeCode = oneTimeCode
    }
}

/// Just-in-time computed RFC 6238 / Steam Guard one-time code for AutoFill completion.
public struct FilledOneTimeCodeCredential: Sendable, Equatable {
    public let cipherID: String
    public let code: String
    public let secondsRemaining: Int

    public init(
        cipherID: String,
        code: String,
        secondsRemaining: Int
    ) {
        self.cipherID = cipherID
        self.code = code
        self.secondsRemaining = secondsRemaining
    }
}

/// Signed WebAuthn assertion output for AutoFill passkey authentication.
public struct FilledPasskeyAssertion: Sendable, Equatable {
    public let credentialID: Data
    public let userHandle: Data
    public let authenticatorData: Data
    public let signature: Data
    public let nextSignCount: UInt32

    public init(
        credentialID: Data,
        userHandle: Data,
        authenticatorData: Data,
        signature: Data,
        nextSignCount: UInt32
    ) {
        self.credentialID = credentialID
        self.userHandle = userHandle
        self.authenticatorData = authenticatorData
        self.signature = signature
        self.nextSignCount = nextSignCount
    }
}

/// Attestation output returned after durably staging a newly registered WebAuthn passkey.
public struct RegisteredPasskeyOutput: Sendable, Equatable {
    public let credentialID: Data
    public let attestationObject: Data
    public let stagedEntryID: UUID
    public let recordIdentifier: String

    public init(
        credentialID: Data,
        attestationObject: Data,
        stagedEntryID: UUID,
        recordIdentifier: String = ""
    ) {
        self.credentialID = credentialID
        self.attestationObject = attestationObject
        self.stagedEntryID = stagedEntryID
        self.recordIdentifier = recordIdentifier
    }
}

/// Non-secret context extracted immediately after a biometric password AutoFill so the
/// extension can authorize a one-time background conditional passkey upgrade ticket.
public struct ConditionalPasskeyUpgradeContext: Sendable, Equatable {
    public let accountID: String
    public let cipherID: String
    public let domain: String
    public let username: String
    public let existingCredentialIDs: [Data]

    public init(
        accountID: String,
        cipherID: String,
        domain: String,
        username: String,
        existingCredentialIDs: [Data]
    ) {
        self.accountID = accountID
        self.cipherID = cipherID
        self.domain = domain
        self.username = username
        self.existingCredentialIDs = existingCredentialIDs
    }
}

/// Vault item category exposed to iOS `ProvidesTextToInsert` (excludes SSH keys by design).
public enum TextInsertableItemCategory: String, Sendable, Equatable, Hashable, CaseIterable {
    case login
    case card
    case identity
    case secureNote
}

/// Stage-1 display-only summary for iOS `ProvidesTextToInsert`.
/// Strictly carries zero passwords, card numbers, CVVs, SSNs, or note bodies.
public struct TextInsertableItemSummary: Identifiable, Sendable, Equatable {
    public let id: String
    public let cipherID: String
    public let accountID: String
    public let category: TextInsertableItemCategory
    public let title: String
    public let subtitle: String?
    public let recentlyUsed: Bool

    public init(
        cipherID: String,
        accountID: String,
        category: TextInsertableItemCategory,
        title: String,
        subtitle: String? = nil,
        recentlyUsed: Bool = false
    ) {
        self.id = cipherID
        self.cipherID = cipherID
        self.accountID = accountID
        self.category = category
        self.title = title
        self.subtitle = subtitle
        self.recentlyUsed = recentlyUsed
    }
}

/// Stage-2 single-item JIT-decrypted field offered for iOS `ProvidesTextToInsert`.
public struct TextInsertableField: Identifiable, Sendable, Equatable {
    public let id: String
    public let label: String
    /// Raw text inserted into the target field when tapped.
    public let value: String
    /// Masked or truncated display preview shown in the picker row.
    public let displayValue: String
    /// Whether this field carries sensitive secret material (masked in list UI).
    public let isSensitive: Bool

    public init(
        id: String,
        label: String,
        value: String,
        displayValue: String? = nil,
        isSensitive: Bool = false
    ) {
        self.id = id
        self.label = label
        self.value = value
        self.displayValue = displayValue ?? (isSensitive ? "••••••••" : value)
        self.isSensitive = isSensitive
    }
}
