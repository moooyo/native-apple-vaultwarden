import Foundation
import VaultProtocol

/// Account metadata and encrypted key material stored in the `account` table.
public struct AccountRow: Sendable, Equatable {
    public let id: String
    public let email: String?
    public let serverURL: String?
    public let identityURL: String?
    public let apiURL: String?
    public let kdfType: Int?
    public let kdfIterations: Int?
    public let kdfMemory: Int?
    public let kdfParallelism: Int?
    public let revisionDate: String?
    public let securityStamp: String?
    public let encUserKey: String?
    public let encPrivateKey: String?

    public init(
        id: String,
        email: String? = nil,
        serverURL: String? = nil,
        identityURL: String? = nil,
        apiURL: String? = nil,
        kdfType: Int? = nil,
        kdfIterations: Int? = nil,
        kdfMemory: Int? = nil,
        kdfParallelism: Int? = nil,
        revisionDate: String? = nil,
        securityStamp: String? = nil,
        encUserKey: String? = nil,
        encPrivateKey: String? = nil
    ) {
        self.id = id
        self.email = email
        self.serverURL = serverURL
        self.identityURL = identityURL
        self.apiURL = apiURL
        self.kdfType = kdfType
        self.kdfIterations = kdfIterations
        self.kdfMemory = kdfMemory
        self.kdfParallelism = kdfParallelism
        self.revisionDate = revisionDate
        self.securityStamp = securityStamp
        self.encUserKey = encUserKey
        self.encPrivateKey = encPrivateKey
    }
}

/// Multi-account session row stored in `account_session`.
///
/// OAuth refresh tokens and 2FA remembered-device tokens are strictly excluded from SQLCipher
/// and live in Core-private `SessionTokenStoring`.
public struct AccountSessionRow: Sendable, Equatable {
    public let accountID: String
    public let sessionID: UUID
    public let biometricEnvelope: Data?
    public let isActive: Bool
    public let updatedAt: Date

    public init(
        accountID: String,
        sessionID: UUID,
        biometricEnvelope: Data? = nil,
        isActive: Bool = false,
        updatedAt: Date = Date()
    ) {
        self.accountID = accountID
        self.sessionID = sessionID
        self.biometricEnvelope = biometricEnvelope
        self.isActive = isActive
        self.updatedAt = updatedAt
    }
}

/// Persisted encrypted cipher row stored in `cipher`.
public struct CipherRow: Sendable, Equatable {
    public let id: String
    public let accountID: String
    public let type: Int
    public let folderID: String?
    public let organizationID: String?
    public let favorite: Bool
    public let reprompt: Int
    public let edit: Bool
    public let viewPassword: Bool
    public let revisionDate: String
    public let creationDate: String
    public let deletedDate: String?
    public let archivedDate: String?
    public let encName: String?
    public let encNotes: String?
    public let encBlob: String?
    public let encCipherKey: String?

    public init(
        id: String,
        accountID: String,
        type: Int,
        folderID: String? = nil,
        organizationID: String? = nil,
        favorite: Bool = false,
        reprompt: Int = 0,
        edit: Bool = true,
        viewPassword: Bool = true,
        revisionDate: String,
        creationDate: String,
        deletedDate: String? = nil,
        archivedDate: String? = nil,
        encName: String? = nil,
        encNotes: String? = nil,
        encBlob: String? = nil,
        encCipherKey: String? = nil
    ) {
        self.id = id
        self.accountID = accountID
        self.type = type
        self.folderID = folderID
        self.organizationID = organizationID
        self.favorite = favorite
        self.reprompt = reprompt
        self.edit = edit
        self.viewPassword = viewPassword
        self.revisionDate = revisionDate
        self.creationDate = creationDate
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
        self.encName = encName
        self.encNotes = encNotes
        self.encBlob = encBlob
        self.encCipherKey = encCipherKey
    }
}

/// Persisted encrypted folder row stored in `folder`.
public struct FolderRow: Sendable, Equatable {
    public let id: String
    public let accountID: String
    public let encName: String?
    public let revisionDate: String

    public init(
        id: String,
        accountID: String,
        encName: String? = nil,
        revisionDate: String
    ) {
        self.id = id
        self.accountID = accountID
        self.encName = encName
        self.revisionDate = revisionDate
    }
}

/// Persisted organization membership row stored in `organization`.
public struct OrganizationRow: Sendable, Equatable {
    public let id: String
    public let accountID: String
    public let name: String?
    public let encOrgKey: String?
    public let status: Int
    public let enabled: Bool

    public init(
        id: String,
        accountID: String,
        name: String? = nil,
        encOrgKey: String? = nil,
        status: Int = 2,
        enabled: Bool = true
    ) {
        self.id = id
        self.accountID = accountID
        self.name = name
        self.encOrgKey = encOrgKey
        self.status = status
        self.enabled = enabled
    }
}

/// Persisted organization collection row stored in `collection`.
public struct CollectionRow: Sendable, Equatable {
    public let id: String
    public let accountID: String
    public let organizationID: String
    public let encName: String?

    public init(
        id: String,
        accountID: String,
        organizationID: String,
        encName: String? = nil
    ) {
        self.id = id
        self.accountID = accountID
        self.organizationID = organizationID
        self.encName = encName
    }
}

/// Persisted attachment metadata row stored in `attachment`.
public struct AttachmentRow: Sendable, Equatable {
    public let id: String
    public let accountID: String
    public let cipherID: String
    public let encKey: String?
    public let encFileName: String?
    public let fileSize: Int64?
    public let url: String?

    public init(
        id: String,
        accountID: String,
        cipherID: String,
        encKey: String? = nil,
        encFileName: String? = nil,
        fileSize: Int64? = nil,
        url: String? = nil
    ) {
        self.id = id
        self.accountID = accountID
        self.cipherID = cipherID
        self.encKey = encKey
        self.encFileName = encFileName
        self.fileSize = fileSize
        self.url = url
    }
}

/// Persisted Send cache row stored in `send`.
public struct SendRow: Sendable, Equatable {
    public let id: String
    public let accountID: String
    public let encBlob: String

    public init(id: String, accountID: String, encBlob: String) {
        self.id = id
        self.accountID = accountID
        self.encBlob = encBlob
    }
}

/// Per-account sync watermark stored in `sync_state`.
public struct SyncStateRow: Sendable, Equatable {
    public let accountID: String
    public let lastRevisionDate: String?
    public let lastSecurityStamp: String?
    public let lastFullSyncAt: String?

    public init(
        accountID: String,
        lastRevisionDate: String? = nil,
        lastSecurityStamp: String? = nil,
        lastFullSyncAt: String? = nil
    ) {
        self.accountID = accountID
        self.lastRevisionDate = lastRevisionDate
        self.lastSecurityStamp = lastSecurityStamp
        self.lastFullSyncAt = lastFullSyncAt
    }
}

/// Keyed blind-index token entry stored in `cipher_blind_index`.
public struct BlindIndexEntry: Sendable, Equatable, Hashable {
    public let scope: BlindIndexScope
    public let tokenHash: Data

    public init(scope: BlindIndexScope, tokenHash: Data) {
        self.scope = scope
        self.tokenHash = tokenHash
    }
}

/// Recent cipher usage record stored in `recent_use`.
public struct RecentUseRow: Sendable, Equatable {
    public let accountID: String
    public let cipherID: String
    public let context: String
    public let usedAt: Date

    public init(accountID: String, cipherID: String, context: String, usedAt: Date) {
        self.accountID = accountID
        self.cipherID = cipherID
        self.context = context
        self.usedAt = usedAt
    }
}

/// Display-only SSH public identity cached in `ssh_agent_public_identity`.
/// Never contains private key material.
public struct SSHPublicIdentityRow: Sendable, Equatable {
    public let accountID: String
    public let cipherID: String
    public let name: String
    public let publicKey: String

    public init(accountID: String, cipherID: String, name: String, publicKey: String) {
        self.accountID = accountID
        self.cipherID = cipherID
        self.name = name
        self.publicKey = publicKey
    }
}

/// Scope of a Send cache update used for generation CAS tracking.
public enum SendCacheUpdate: Sendable, Equatable {
    case completeListing
    case partialListing
    case mutation
}
