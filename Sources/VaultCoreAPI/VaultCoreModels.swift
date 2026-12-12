import Foundation
import VaultProtocol

/// UI-safe account metadata and runtime lock/biometric status.
public struct AccountInfo: Identifiable, Codable, Sendable, Equatable, Hashable {
    public let id: String
    public let email: String
    public let serverURL: String
    public let kdfType: KdfType
    public let kdfIterations: Int
    public let kdfMemory: Int?
    public let kdfParallelism: Int?
    public let isActive: Bool
    public let isUnlocked: Bool
    public let biometricEnabled: Bool
    public let isKdfBelowRecommendation: Bool
    public let lastSyncedAt: Date?

    public init(
        id: String,
        email: String,
        serverURL: String,
        kdfType: KdfType,
        kdfIterations: Int,
        kdfMemory: Int? = nil,
        kdfParallelism: Int? = nil,
        isActive: Bool,
        isUnlocked: Bool,
        biometricEnabled: Bool,
        isKdfBelowRecommendation: Bool,
        lastSyncedAt: Date? = nil
    ) {
        self.id = id
        self.email = email
        self.serverURL = serverURL
        self.kdfType = kdfType
        self.kdfIterations = kdfIterations
        self.kdfMemory = kdfMemory
        self.kdfParallelism = kdfParallelism
        self.isActive = isActive
        self.isUnlocked = isUnlocked
        self.biometricEnabled = biometricEnabled
        self.isKdfBelowRecommendation = isKdfBelowRecommendation
        self.lastSyncedAt = lastSyncedAt
    }
}

/// Credentials and endpoint configuration required to sign in to a Bitwarden or Vaultwarden account.
public struct LoginRequest: Codable, Sendable, Equatable {
    public let serverURL: String
    public let identityURL: String?
    public let apiURL: String?
    public let email: String
    public let password: String
    public let twoFactorProvider: TwoFactorProvider?
    public let twoFactorToken: String?
    public let rememberTwoFactor: Bool

    public init(
        serverURL: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        email: String,
        password: String,
        twoFactorProvider: TwoFactorProvider? = nil,
        twoFactorToken: String? = nil,
        rememberTwoFactor: Bool = false
    ) {
        self.serverURL = serverURL
        self.identityURL = identityURL
        self.apiURL = apiURL
        self.email = email
        self.password = password
        self.twoFactorProvider = twoFactorProvider
        self.twoFactorToken = twoFactorToken
        self.rememberTwoFactor = rememberTwoFactor
    }
}

/// Outcome of a `signIn(_:)` attempt.
public enum LoginOutcome: Codable, Sendable, Equatable {
    case authenticated(AccountInfo)
    case twoFactorRequired(providers: [TwoFactorProvider], details: [String: String])
}

/// Codable bridge representation for `VaultSync.SyncOutcome` used across session events and XPC wire envelopes.
package struct SyncOutcomeWireDTO: Codable, Sendable, Equatable {
    let skippedUnchanged: Bool
    let syncedCiphers: Int
    let deletedCiphers: Int
    let syncedFolders: Int
    let syncedOrganizations: Int
    let syncedCollections: Int
    let reconciledCreates: Int
    let flushedOutboxOperations: Int
    let droppedMessages: [String]
    let accountKeyChanged: Bool
    let revisionDate: String?

    init(_ outcome: SyncOutcome) {
        self.skippedUnchanged = outcome.skippedUnchanged
        self.syncedCiphers = outcome.syncedCiphers
        self.deletedCiphers = outcome.deletedCiphers
        self.syncedFolders = outcome.syncedFolders
        self.syncedOrganizations = outcome.syncedOrganizations
        self.syncedCollections = outcome.syncedCollections
        self.reconciledCreates = outcome.reconciledCreates
        self.flushedOutboxOperations = outcome.flushedOutboxOperations
        self.droppedMessages = outcome.droppedMessages
        self.accountKeyChanged = outcome.accountKeyChanged
        self.revisionDate = outcome.revisionDate
    }

    var domainValue: SyncOutcome {
        SyncOutcome(
            skippedUnchanged: skippedUnchanged,
            syncedCiphers: syncedCiphers,
            deletedCiphers: deletedCiphers,
            syncedFolders: syncedFolders,
            syncedOrganizations: syncedOrganizations,
            syncedCollections: syncedCollections,
            reconciledCreates: reconciledCreates,
            flushedOutboxOperations: flushedOutboxOperations,
            droppedMessages: droppedMessages,
            accountKeyChanged: accountKeyChanged,
            revisionDate: revisionDate
        )
    }
}

/// Multicast session and vault lifecycle events broadcast by `VaultCoreServicing.events()`.
public enum VaultSessionEvent: Codable, Sendable, Equatable {
    case signedIn(AccountInfo)
    case unlocked(accountID: String)
    case locked(accountID: String)
    case signedOut(accountID: String)
    case activeAccountChanged(accountID: String?)
    case syncCompleted(accountID: String, outcome: SyncOutcome)
    case vaultChanged(accountID: String)

    private enum CodingKeys: String, CodingKey {
        case kind
        case account
        case accountID
        case outcome
    }

    private enum Kind: String, Codable {
        case signedIn
        case unlocked
        case locked
        case signedOut
        case activeAccountChanged
        case syncCompleted
        case vaultChanged
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try container.decode(Kind.self, forKey: .kind)
        switch kind {
        case .signedIn:
            let account = try container.decode(AccountInfo.self, forKey: .account)
            self = .signedIn(account)
        case .unlocked:
            let accountID = try container.decode(String.self, forKey: .accountID)
            self = .unlocked(accountID: accountID)
        case .locked:
            let accountID = try container.decode(String.self, forKey: .accountID)
            self = .locked(accountID: accountID)
        case .signedOut:
            let accountID = try container.decode(String.self, forKey: .accountID)
            self = .signedOut(accountID: accountID)
        case .activeAccountChanged:
            let accountID = try container.decodeIfPresent(String.self, forKey: .accountID)
            self = .activeAccountChanged(accountID: accountID)
        case .syncCompleted:
            let accountID = try container.decode(String.self, forKey: .accountID)
            let dto = try container.decode(SyncOutcomeWireDTO.self, forKey: .outcome)
            self = .syncCompleted(accountID: accountID, outcome: dto.domainValue)
        case .vaultChanged:
            let accountID = try container.decode(String.self, forKey: .accountID)
            self = .vaultChanged(accountID: accountID)
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .signedIn(let account):
            try container.encode(Kind.signedIn, forKey: .kind)
            try container.encode(account, forKey: .account)
        case .unlocked(let accountID):
            try container.encode(Kind.unlocked, forKey: .kind)
            try container.encode(accountID, forKey: .accountID)
        case .locked(let accountID):
            try container.encode(Kind.locked, forKey: .kind)
            try container.encode(accountID, forKey: .accountID)
        case .signedOut(let accountID):
            try container.encode(Kind.signedOut, forKey: .kind)
            try container.encode(accountID, forKey: .accountID)
        case .activeAccountChanged(let accountID):
            try container.encode(Kind.activeAccountChanged, forKey: .kind)
            try container.encodeIfPresent(accountID, forKey: .accountID)
        case .syncCompleted(let accountID, let outcome):
            try container.encode(Kind.syncCompleted, forKey: .kind)
            try container.encode(accountID, forKey: .accountID)
            try container.encode(SyncOutcomeWireDTO(outcome), forKey: .outcome)
        case .vaultChanged(let accountID):
            try container.encode(Kind.vaultChanged, forKey: .kind)
            try container.encode(accountID, forKey: .accountID)
        }
    }
}

/// Summary-first snapshot of an unlocked account's vault metadata.
/// Contains zero secret fields (passwords, notes, TOTP seeds, CVVs, SSNs, or private keys).
public struct VaultSnapshot: Codable, Sendable, Equatable {
    public let accountID: String
    public let summaries: [CipherSummary]
    public let folders: [FolderSummary]
    public let organizations: [OrganizationSummary]
    public let collections: [CollectionSummary]
    public let pendingOutboxCount: Int
    public let outboxIssuesCount: Int
    public let archivedCount: Int
    public let trashedCount: Int

    public init(
        accountID: String,
        summaries: [CipherSummary],
        folders: [FolderSummary],
        organizations: [OrganizationSummary],
        collections: [CollectionSummary],
        pendingOutboxCount: Int,
        outboxIssuesCount: Int,
        archivedCount: Int = 0,
        trashedCount: Int = 0
    ) {
        self.accountID = accountID
        self.summaries = summaries
        self.folders = folders
        self.organizations = organizations
        self.collections = collections
        self.pendingOutboxCount = pendingOutboxCount
        self.outboxIssuesCount = outboxIssuesCount
        self.archivedCount = archivedCount
        self.trashedCount = trashedCount
    }
}

/// Identifies a single secret field to decrypt just-in-time on explicit user request.
public enum SecretFieldKind: Codable, Sendable, Equatable, Hashable {
    case password
    case totp
    case notes
    case cardNumber
    case cardCode
    case sshPrivateKey
    case customField(name: String)
}

/// Point-in-time TOTP verification code generated for a login cipher.
public struct TOTPCodeSnapshot: Identifiable, Codable, Sendable, Equatable, Hashable {
    public var id: String { cipherID }
    public let cipherID: String
    public let code: String
    public let secondsRemaining: Int
    public let period: Int

    public init(
        cipherID: String,
        code: String,
        secondsRemaining: Int,
        period: Int
    ) {
        self.cipherID = cipherID
        self.code = code
        self.secondsRemaining = secondsRemaining
        self.period = period
    }
}

/// Resolution choice for a conflicted or blocked outbox mutation.
public enum OutboxResolutionAction: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case useServer
    case keepLocalCopy
}

/// Progress summary returned after upgrading legacy user-keyed ciphers to per-item keys.
public struct CipherKeyUpgradeSummary: Codable, Sendable, Equatable, Hashable {
    public let upgradedCount: Int
    public let skippedCount: Int
    public let stoppedEarly: Bool

    public init(
        upgradedCount: Int,
        skippedCount: Int,
        stoppedEarly: Bool
    ) {
        self.upgradedCount = upgradedCount
        self.skippedCount = skippedCount
        self.stoppedEarly = stoppedEarly
    }
}

/// Runtime status of the embedded OpenSSH agent socket server.
public struct SSHAgentStatus: Codable, Sendable, Equatable, Hashable {
    public let isEnabled: Bool
    public let isRunning: Bool
    public let socketPath: String
    public let useBitwardenCompatPath: Bool
    public let indexedKeyCount: Int

    public init(
        isEnabled: Bool,
        isRunning: Bool,
        socketPath: String,
        useBitwardenCompatPath: Bool,
        indexedKeyCount: Int
    ) {
        self.isEnabled = isEnabled
        self.isRunning = isRunning
        self.socketPath = socketPath
        self.useBitwardenCompatPath = useBitwardenCompatPath
        self.indexedKeyCount = indexedKeyCount
    }
}

/// Serializable draft input for creating or updating a Bitwarden Send.
public struct SendDraftInput: Codable, Sendable, Equatable {
    public var type: SendType
    public var name: String
    public var notes: String?
    public var text: String?
    public var textHidden: Bool
    public var fileName: String?
    public var deletionDate: Date
    public var expirationDate: Date?
    public var maxAccessCount: Int?
    public var password: String?
    public var disabled: Bool
    public var hideEmail: Bool

    public init(
        type: SendType,
        name: String,
        notes: String? = nil,
        text: String? = nil,
        textHidden: Bool = false,
        fileName: String? = nil,
        deletionDate: Date,
        expirationDate: Date? = nil,
        maxAccessCount: Int? = nil,
        password: String? = nil,
        disabled: Bool = false,
        hideEmail: Bool = false
    ) {
        self.type = type
        self.name = name
        self.notes = notes
        self.text = text
        self.textHidden = textHidden
        self.fileName = fileName
        self.deletionDate = deletionDate
        self.expirationDate = expirationDate
        self.maxAccessCount = maxAccessCount
        self.password = password
        self.disabled = disabled
        self.hideEmail = hideEmail
    }
}

/// Decrypted password/passphrase generator history entry.
public struct GeneratorHistoryItem: Identifiable, Codable, Sendable, Equatable, Hashable {
    public let id: UUID
    public let value: String
    public let createdAt: Date

    public init(
        id: UUID = UUID(),
        value: String,
        createdAt: Date = Date()
    ) {
        self.id = id
        self.value = value
        self.createdAt = createdAt
    }
}

/// Signing and entitlement runtime profile governing Keychain & biometric wrapping paths.
public enum CoreRuntimeProfile: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    /// Local / unsigned macOS builds using Login Keychain and SQLCipher-backed local biometric envelopes.
    case local
    /// Signed iOS and macOS builds using shared Data Protection Keychain & Secure Enclave access groups.
    case signed
}
