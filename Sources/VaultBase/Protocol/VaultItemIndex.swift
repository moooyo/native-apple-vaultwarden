import Foundation

/// Canonical passkey `credentialId` codec accepting UUID, Base64URL (padded or unpadded),
/// or standard Base64 (padded or unpadded).
public enum CredentialIDCodec {
    public static func decode(_ raw: String) -> Data? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.count == 36, trimmed.contains("-"), let uuid = UUID(uuidString: trimmed) {
            return withUnsafeBytes(of: uuid.uuid) { Data($0) }
        }
        return decodeBinary(trimmed)
    }

    /// Decodes padded or unpadded Base64URL / standard Base64 into non-empty binary data.
    internal static func decodeBinary(_ raw: String) -> Data? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let b64url = Base64URL.decode(trimmed), !b64url.isEmpty {
            return b64url
        }
        let hasURLChars = trimmed.contains("-") || trimmed.contains("_")
        let hasStdChars = trimmed.contains("+") || trimmed.contains("/")
        guard !(hasURLChars && hasStdChars) else { return nil }

        var standard = hasURLChars
            ? trimmed.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            : trimmed
        let rem = standard.count % 4
        guard rem != 1 else { return nil }
        if rem != 0 {
            standard.append(String(repeating: "=", count: 4 - rem))
        }
        guard let decoded = Data(base64Encoded: standard), !decoded.isEmpty else {
            return nil
        }
        return decoded
    }

    public static func canonicalize(_ raw: String) -> String? {
        guard let bytes = decode(raw) else { return nil }
        return Base64URL.encode(bytes)
    }
}

/// Non-secret URI descriptor stored inside `VaultItemIndex`.
public struct IndexedURI: Sendable, Equatable, Hashable {
    public let rawURI: String
    public let host: String?
    public let registrableDomain: String?
    public let matchType: UriMatchType?

    public init(
        rawURI: String,
        host: String?,
        registrableDomain: String?,
        matchType: UriMatchType?
    ) {
        self.rawURI = rawURI
        self.host = host
        self.registrableDomain = registrableDomain
        self.matchType = matchType
    }

    public static func from(_ uri: PlaintextUri) -> IndexedURI? {
        let raw = uri.uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { return nil }
        let normalized = DomainNormalizer.normalizeURI(raw)
        return IndexedURI(
            rawURI: raw,
            host: normalized?.host,
            registrableDomain: normalized?.registrableDomain,
            matchType: uri.match
        )
    }
}

/// Non-secret passkey descriptor stored inside `VaultItemIndex`.
public struct IndexedPasskey: Sendable, Equatable, Hashable {
    public let credentialID: Data
    public let rawCredentialID: String
    public let rpID: String
    public let rpName: String?
    public let userHandle: String?
    public let userName: String?
    public let userDisplayName: String?
    public let isDiscoverable: Bool
    public let hasValidPrivateKey: Bool

    public init(
        credentialID: Data,
        rawCredentialID: String,
        rpID: String,
        rpName: String? = nil,
        userHandle: String? = nil,
        userName: String? = nil,
        userDisplayName: String? = nil,
        isDiscoverable: Bool = true,
        hasValidPrivateKey: Bool = true
    ) {
        self.credentialID = credentialID
        self.rawCredentialID = rawCredentialID
        self.rpID = rpID
        self.rpName = rpName
        self.userHandle = userHandle
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.isDiscoverable = isDiscoverable
        self.hasValidPrivateKey = hasValidPrivateKey
    }
}

/// Unified zero-secret projection of a personal vault cipher.
public struct VaultItemIndex: Identifiable, Sendable, Equatable, Hashable {
    public var id: String
    public let type: CipherType
    public let name: String
    public let subtitle: String?
    public var folderID: String?
    public var favorite: Bool
    public let reprompt: Int
    public let username: String?
    public let uris: [IndexedURI]
    public let domains: [String]
    public let hasPassword: Bool
    public let hasTOTP: Bool
    public let hasValidTOTP: Bool
    public let passkeys: [IndexedPasskey]
    public let hasAttachments: Bool
    public let searchTerms: [String]
    public var revisionDate: Date
    public let creationDate: Date?
    public let deletedDate: Date?
    public let archivedDate: Date?

    public var isTrashed: Bool { deletedDate != nil }
    public var isArchived: Bool { archivedDate != nil && deletedDate == nil }
    public var isActive: Bool { deletedDate == nil && archivedDate == nil }
    public var hasPasskey: Bool { !passkeys.isEmpty }

    public init(
        id: String,
        type: CipherType,
        name: String,
        subtitle: String? = nil,
        folderID: String? = nil,
        favorite: Bool = false,
        reprompt: Int = 0,
        username: String? = nil,
        uris: [IndexedURI] = [],
        domains: [String] = [],
        hasPassword: Bool = false,
        hasTOTP: Bool = false,
        hasValidTOTP: Bool = false,
        passkeys: [IndexedPasskey] = [],
        hasAttachments: Bool = false,
        searchTerms: [String] = [],
        revisionDate: Date,
        creationDate: Date? = nil,
        deletedDate: Date? = nil,
        archivedDate: Date? = nil
    ) {
        self.id = id
        self.type = type
        self.name = name
        self.subtitle = subtitle
        self.folderID = folderID
        self.favorite = favorite
        self.reprompt = reprompt
        self.username = username
        self.uris = uris
        self.domains = domains
        self.hasPassword = hasPassword
        self.hasTOTP = hasTOTP
        self.hasValidTOTP = hasValidTOTP
        self.passkeys = passkeys
        self.hasAttachments = hasAttachments
        self.searchTerms = searchTerms
        self.revisionDate = revisionDate
        self.creationDate = creationDate
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
    }
}

/// Lightweight UI-safe projection of a personal vault folder.
public struct FolderSummary: Identifiable, Sendable, Equatable, Hashable {
    public let id: String
    public let name: String
    public let itemCount: Int
    public let revisionDate: Date?

    public init(
        id: String,
        name: String,
        itemCount: Int = 0,
        revisionDate: Date? = nil
    ) {
        self.id = id
        self.name = name
        self.itemCount = itemCount
        self.revisionDate = revisionDate
    }
}

public enum VaultScope: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case active
    case archived
    case trashed
    case all
}
