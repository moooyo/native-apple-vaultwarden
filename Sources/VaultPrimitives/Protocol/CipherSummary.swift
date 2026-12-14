import Foundation

/// Lightweight, UI-safe projection of a vault cipher for list rendering, search,
/// filtering, and badges.
///
/// By architectural invariant, `CipherSummary` NEVER holds secret material
/// (passwords, notes, CVVs, SSNs, TOTP seeds, passkey private keys, or SSH private keys).
public struct CipherSummary: Identifiable, Codable, Sendable, Equatable, Hashable {
    public package(set) var id: String
    public let accountID: String
    public let type: CipherType
    public let name: String
    public let subtitle: String?
    public package(set) var folderID: String?
    public let organizationID: String?
    public let collectionIDs: [String]
    public let favorite: Bool
    public let reprompt: Int
    public let hasTOTP: Bool
    public let hasPasskey: Bool
    public let hasAttachments: Bool
    public let domains: [String]
    public let iconDomain: String?
    public let revisionDate: Date
    public let creationDate: Date?
    public let deletedDate: Date?
    public let archivedDate: Date?
    public let hasPendingChanges: Bool
    public let pendingIssue: OutboxIssue?

    public var isTrashed: Bool { deletedDate != nil }
    public var isArchived: Bool { archivedDate != nil && deletedDate == nil }
    public var isActive: Bool { deletedDate == nil && archivedDate == nil }

    public init(
        id: String,
        accountID: String,
        type: CipherType,
        name: String,
        subtitle: String? = nil,
        folderID: String? = nil,
        organizationID: String? = nil,
        collectionIDs: [String] = [],
        favorite: Bool = false,
        reprompt: Int = 0,
        hasTOTP: Bool = false,
        hasPasskey: Bool = false,
        hasAttachments: Bool = false,
        domains: [String] = [],
        iconDomain: String? = nil,
        revisionDate: Date,
        creationDate: Date? = nil,
        deletedDate: Date? = nil,
        archivedDate: Date? = nil,
        hasPendingChanges: Bool = false,
        pendingIssue: OutboxIssue? = nil
    ) {
        self.id = id
        self.accountID = accountID
        self.type = type
        self.name = name
        self.subtitle = subtitle
        self.folderID = folderID
        self.organizationID = organizationID
        self.collectionIDs = collectionIDs
        self.favorite = favorite
        self.reprompt = reprompt
        self.hasTOTP = hasTOTP
        self.hasPasskey = hasPasskey
        self.hasAttachments = hasAttachments
        self.domains = domains
        self.iconDomain = iconDomain
        self.revisionDate = revisionDate
        self.creationDate = creationDate
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
        self.hasPendingChanges = hasPendingChanges
        self.pendingIssue = pendingIssue
    }
}

/// Lightweight UI-safe projection of a vault folder.
public struct FolderSummary: Identifiable, Codable, Sendable, Equatable, Hashable {
    public let id: String
    public let accountID: String
    public let name: String
    public let itemCount: Int
    public let revisionDate: Date?

    public init(
        id: String,
        accountID: String,
        name: String,
        itemCount: Int = 0,
        revisionDate: Date? = nil
    ) {
        self.id = id
        self.accountID = accountID
        self.name = name
        self.itemCount = itemCount
        self.revisionDate = revisionDate
    }
}

/// Lightweight UI-safe projection of an organization membership.
public struct OrganizationSummary: Identifiable, Codable, Sendable, Equatable, Hashable {
    public let id: String
    public let accountID: String
    public let name: String
    public let enabled: Bool
    public let status: Int

    public init(
        id: String,
        accountID: String,
        name: String,
        enabled: Bool = true,
        status: Int = 2
    ) {
        self.id = id
        self.accountID = accountID
        self.name = name
        self.enabled = enabled
        self.status = status
    }
}

/// Lightweight UI-safe projection of an organization collection.
public struct CollectionSummary: Identifiable, Codable, Sendable, Equatable, Hashable {
    public let id: String
    public let accountID: String
    public let organizationID: String
    public let name: String
    public let readOnly: Bool
    public let hidePasswords: Bool

    public init(
        id: String,
        accountID: String,
        organizationID: String,
        name: String,
        readOnly: Bool = false,
        hidePasswords: Bool = false
    ) {
        self.id = id
        self.accountID = accountID
        self.organizationID = organizationID
        self.name = name
        self.readOnly = readOnly
        self.hidePasswords = hidePasswords
    }
}

/// Visibility filter for querying ciphers from local storage.
public enum VaultScope: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case active
    case archived
    case trashed
    case all
}

/// HKDF domain-separation scopes for truncated HMAC-SHA256 blind indexes in `cipher_blind_index`.
public enum BlindIndexScope: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case domain
    case etldPlusOne
    case rpID
    case credentialID
    /// Sentinel tag marking login ciphers that own at least one `.regex` URI match rule
    /// without storing plaintext regex patterns in the blind-index table.
    case regexURI
}
