import Foundation
import VaultPrimitives

// MARK: - Storage Errors

public enum VaultStorageError: Error, LocalizedError, Sendable, Equatable {
    case invalidAccountID
    case directoryCreationFailed(String)
    case databaseOpenFailed(String)
    case corruptDatabase(String)
    case queryFailed(String)
    case encodingFailed(String)
    case decodingFailed(String)

    public var errorDescription: String? {
        switch self {
        case .invalidAccountID:
            return "Invalid account identifier."
        case .directoryCreationFailed(let detail):
            return "Unable to prepare storage directory: \(detail)"
        case .databaseOpenFailed(let detail):
            return "Unable to open vault database: \(detail)"
        case .corruptDatabase(let detail):
            return "Vault database is unreadable or corrupt: \(detail)"
        case .queryFailed(let detail):
            return "Vault database operation failed: \(detail)"
        case .encodingFailed(let detail):
            return "Unable to encode vault record: \(detail)"
        case .decodingFailed(let detail):
            return "Unable to decode vault record: \(detail)"
        }
    }
}

// MARK: - Shared Policy & Account Enums

/// AutoFill extension unlock policy for an account.
public enum AutoFillAccessMode: String, Codable, Sendable, Equatable, Hashable {
    case activeAppSession
    case independentBiometric
}

/// Remote authentication status of a locally stored account.
public enum AccountSessionStatus: String, Codable, Sendable, Equatable, Hashable {
    case active
    case reauthenticationRequired
}

public enum VaultAppearanceMode: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case system
    case light
    case dark
}

public enum SSHApprovalPolicyPreference: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case askEveryTime
    case cache15Minutes
    case untilVaultLocks
}

/// Persisted global user preferences stored in SQLite `preferences`.
public struct CorePolicySnapshot: Codable, Sendable, Equatable {
    public var autoLockPolicy: AutoLockPolicy
    public var autoLockMinutes: Int
    public var lockOnSleep: Bool
    public var lockOnScreenLock: Bool
    public var clipboardClearSeconds: Int
    public var appearanceMode: VaultAppearanceMode
    public var syncIntervalSeconds: Int
    public var sshAgentEnabled: Bool
    public var sshApprovalPolicy: SSHApprovalPolicyPreference

    public init(
        autoLockPolicy: AutoLockPolicy? = nil,
        autoLockMinutes: Int = 15,
        lockOnSleep: Bool = true,
        lockOnScreenLock: Bool = true,
        clipboardClearSeconds: Int = 30,
        appearanceMode: VaultAppearanceMode = .system,
        syncIntervalSeconds: Int = 300,
        sshAgentEnabled: Bool = false,
        sshApprovalPolicy: SSHApprovalPolicyPreference = .cache15Minutes
    ) {
        if let autoLockPolicy {
            self.autoLockPolicy = autoLockPolicy
            self.autoLockMinutes = Self.minutes(for: autoLockPolicy)
        } else {
            let clamped = max(0, autoLockMinutes)
            self.autoLockMinutes = clamped
            self.autoLockPolicy = clamped == 0 ? .never : .minutes(clamped)
        }
        self.lockOnSleep = lockOnSleep
        self.lockOnScreenLock = lockOnScreenLock
        self.clipboardClearSeconds = max(0, clipboardClearSeconds)
        self.appearanceMode = appearanceMode
        self.syncIntervalSeconds = max(30, syncIntervalSeconds)
        self.sshAgentEnabled = sshAgentEnabled
        self.sshApprovalPolicy = sshApprovalPolicy
    }

    public static func minutes(for policy: AutoLockPolicy) -> Int {
        switch policy {
        case .minutes(let m), .onSystemIdle(let m):
            return max(1, m)
        case .immediately, .onSleep, .onScreenLock, .onRestart, .never:
            return 0
        }
    }
}

// MARK: - Account & Vault Records

/// Account metadata persisted in SQLite `accounts`.
///
/// Security boundary: NEVER stores OAuth refresh tokens, 2FA remembered-device tokens,
/// Homelab custom header secrets, or unwrapped UserKeys (those live strictly in Keychain).
public struct StoredAccount: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public var email: String
    public var name: String?
    public var serverURL: String
    public var identityURL: String?
    public var apiURL: String?
    public var kdfConfig: KdfParameters
    /// Optional Bitwarden v2 `userDecryptionOptions.masterPasswordUnlock.salt` (defaults to `email` when nil).
    public var kdfSalt: String?
    /// Bitwarden server-protected UserKey (`EncString`, Type 2). Encrypted under stretched MasterKey.
    public var protectedUserKey: String
    public var securityStamp: String?
    public var biometricUnlockEnabled: Bool
    /// Random session incarnation UUID bound to Keychain refresh token envelope.
    public var sessionID: UUID
    public var sessionStatus: AccountSessionStatus
    public var createdAt: Date
    public var lastSyncDate: Date?

    public var kdfType: Int { kdfConfig.kdfType }
    public var kdfIterations: Int { kdfConfig.iterations }
    public var kdfMemory: Int? { kdfConfig.memoryMiB }
    public var kdfParallelism: Int? { kdfConfig.parallelism }

    public var effectiveKdfSalt: String {
        if let kdfSalt, !kdfSalt.isEmpty {
            return kdfSalt
        }
        return email
    }

    public init(
        id: String,
        email: String,
        name: String? = nil,
        serverURL: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        kdfConfig: KdfParameters,
        kdfSalt: String? = nil,
        protectedUserKey: String,
        securityStamp: String? = nil,
        biometricUnlockEnabled: Bool = false,
        sessionID: UUID = UUID(),
        sessionStatus: AccountSessionStatus = .active,
        createdAt: Date = Date(),
        lastSyncDate: Date? = nil
    ) {
        self.id = id
        self.email = email
        self.name = name
        self.serverURL = serverURL
        self.identityURL = identityURL
        self.apiURL = apiURL
        self.kdfConfig = kdfConfig
        self.kdfSalt = kdfSalt
        self.protectedUserKey = protectedUserKey
        self.securityStamp = securityStamp
        self.biometricUnlockEnabled = biometricUnlockEnabled
        self.sessionID = sessionID
        self.sessionStatus = sessionStatus
        self.createdAt = createdAt
        self.lastSyncDate = lastSyncDate
    }

    public init(
        id: String,
        email: String,
        name: String? = nil,
        serverURL: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        kdfType: Int = 0,
        kdfIterations: Int = KDF.recommendedPBKDF2Iterations,
        kdfMemory: Int? = nil,
        kdfParallelism: Int? = nil,
        kdfSalt: String? = nil,
        protectedUserKey: String,
        securityStamp: String? = nil,
        biometricUnlockEnabled: Bool = false,
        sessionID: UUID = UUID(),
        sessionStatus: AccountSessionStatus = .active,
        createdAt: Date = Date(),
        lastSyncDate: Date? = nil
    ) {
        let parsedKDF = KdfParameters.fromWire(
            kdf: kdfType,
            iterations: kdfIterations,
            memory: kdfMemory,
            parallelism: kdfParallelism
        ) ?? .pbkdf2(iterations: kdfIterations)
        self.init(
            id: id,
            email: email,
            name: name,
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            kdfConfig: parsedKDF,
            kdfSalt: kdfSalt,
            protectedUserKey: protectedUserKey,
            securityStamp: securityStamp,
            biometricUnlockEnabled: biometricUnlockEnabled,
            sessionID: sessionID,
            sessionStatus: sessionStatus,
            createdAt: createdAt,
            lastSyncDate: lastSyncDate
        )
    }
}

/// Snapshot of registered accounts and the currently active account ID.
public struct AccountsRegistry: Codable, Sendable, Equatable {
    public var activeAccountID: String?
    public var accounts: [String: StoredAccount]

    public init(
        activeAccountID: String? = nil,
        accounts: [String: StoredAccount] = [:]
    ) {
        self.activeAccountID = activeAccountID
        self.accounts = accounts
    }
}

/// Per-account sync metadata.
public struct VaultSyncState: Codable, Sendable, Equatable {
    public var lastSyncDate: Date?
    public var lastRevisionDate: String?

    public init(lastSyncDate: Date? = nil, lastRevisionDate: String? = nil) {
        self.lastSyncDate = lastSyncDate
        self.lastRevisionDate = lastRevisionDate
    }
}

/// Snapshot of an account's server-mirrored E2EE ciphers, folders, sync cursor, and equivalent domains.
public struct VaultCache: Codable, Sendable, Equatable {
    public var ciphers: [String: CipherResponse]
    public var folders: [String: FolderResponse]
    public var syncState: VaultSyncState
    public var equivalentDomains: [[String]]

    public init(
        ciphers: [String: CipherResponse] = [:],
        folders: [String: FolderResponse] = [:],
        syncState: VaultSyncState = VaultSyncState(),
        equivalentDomains: [[String]] = []
    ) {
        self.ciphers = ciphers
        self.folders = folders
        self.syncState = syncState
        self.equivalentDomains = equivalentDomains
    }
}

/// E2EE encrypted password generator history entry (encrypted under the account's `UserKey`).
public struct EncryptedGeneratorHistoryItem: Identifiable, Codable, Sendable, Equatable, Hashable {
    public let id: String
    public let encryptedValue: EncString
    public let createdAt: Date

    public init(id: String = UUID().uuidString.lowercased(), encryptedValue: EncString, createdAt: Date = Date()) {
        self.id = id
        self.encryptedValue = encryptedValue
        self.createdAt = createdAt
    }
}

/// Cached non-secret SSH public key identity advertised by the macOS SSH agent while locked.
public struct SSHPublicIdentityRecord: Codable, Sendable, Equatable, Hashable {
    public let cipherID: String
    public let itemName: String
    public let publicKeyBlobBase64: String
    public let revisionDate: String

    public init(
        cipherID: String,
        itemName: String,
        publicKeyBlobBase64: String,
        revisionDate: String
    ) {
        self.cipherID = cipherID
        self.itemName = itemName
        self.publicKeyBlobBase64 = publicKeyBlobBase64
        self.revisionDate = revisionDate
    }
}

/// Per-account device-local metadata persisted in SQLite `local_state`.
public struct AccountLocalState: Codable, Sendable, Equatable {
    public var recentUse: [String: Date]
    public var generatorHistory: [EncryptedGeneratorHistoryItem]
    public var passkeyImportReceipts: [String: Date]
    public var sshPublicIdentities: [SSHPublicIdentityRecord]
    public var autoFillAccessMode: AutoFillAccessMode
    public var autoFillSnapshotPublishedAt: Date?

    public init(
        recentUse: [String: Date] = [:],
        generatorHistory: [EncryptedGeneratorHistoryItem] = [],
        passkeyImportReceipts: [String: Date] = [:],
        sshPublicIdentities: [SSHPublicIdentityRecord] = [],
        autoFillAccessMode: AutoFillAccessMode = .activeAppSession,
        autoFillSnapshotPublishedAt: Date? = nil
    ) {
        self.recentUse = recentUse
        self.generatorHistory = generatorHistory
        self.passkeyImportReceipts = passkeyImportReceipts
        self.sshPublicIdentities = sshPublicIdentities
        self.autoFillAccessMode = autoFillAccessMode
        self.autoFillSnapshotPublishedAt = autoFillSnapshotPublishedAt
    }
}

// MARK: - Offline Outbox Queue

public enum OutboxEntityType: String, Codable, Sendable, Equatable, Hashable {
    case cipher
    case folder
    case passkeySignCount
    case credentialUpdate
}

public enum OutboxOperation: String, Codable, Sendable, Equatable, Hashable {
    case create
    case update
    case softDelete
    case permanentDelete
    case restore
}

/// Durable encrypted mutation queued atomically in SQLite `outbox_mutations` when offline
/// or when an AutoFill direct upload falls back to host sync.
public struct OutboxMutation: Identifiable, Codable, Sendable, Equatable {
    public var id: String { mutationID }
    public let mutationID: String
    public let accountID: String
    public let entityType: OutboxEntityType
    public let entityID: String
    public let operation: OutboxOperation
    /// Exact server revision opened before editing (`lastKnownRevisionDate` on PUT).
    public let openedRevision: String?
    /// AES-256-GCM sealed payload (e.g. encrypted `CipherRequest` / `FolderRequest` / signCount).
    public let encPayload: Data
    public let createdAt: Date
    public var attempts: Int
    public var lastError: String?

    public init(
        mutationID: String = UUID().uuidString.lowercased(),
        accountID: String,
        entityType: OutboxEntityType,
        entityID: String,
        operation: OutboxOperation,
        openedRevision: String? = nil,
        encPayload: Data,
        createdAt: Date = Date(),
        attempts: Int = 0,
        lastError: String? = nil
    ) {
        self.mutationID = mutationID
        self.accountID = accountID
        self.entityType = entityType
        self.entityID = entityID
        self.operation = operation
        self.openedRevision = openedRevision
        self.encPayload = encPayload
        self.createdAt = createdAt
        self.attempts = attempts
        self.lastError = lastError
    }
}

// MARK: - Sealed AutoFill Display Index

public enum DisplayIndexTokenKind: Int, Codable, Sendable, Equatable, Hashable {
    case baseDomain = 1
    case host = 2
    case rpID = 3
    case credentialID = 4
}

public struct DisplayIndexToken: Sendable, Equatable, Hashable {
    public let kind: DisplayIndexTokenKind
    /// Keyed HMAC-SHA256 digest of the normalized domain / RP ID / credential ID.
    public let hash: Data

    public init(kind: DisplayIndexTokenKind, hash: Data) {
        self.kind = kind
        self.hash = hash
    }
}

/// Per-cipher AES-256-GCM sealed non-secret display metadata stored in SQLite `display_index`
/// so AutoFill extensions can resolve candidates in O(1) with ~1-2 MB peak RAM.
public struct SealedDisplayIndexRow: Sendable, Equatable {
    public let cipherID: String
    /// Bitmask of credential modalities (`1 = password`, `2 = totp`, `4 = passkey`, `8 = textInsert`).
    public let kindFlags: Int
    public let encIndexBlob: Data
    public let updatedAt: Date

    public init(
        cipherID: String,
        kindFlags: Int,
        encIndexBlob: Data,
        updatedAt: Date = Date()
    ) {
        self.cipherID = cipherID
        self.kindFlags = kindFlags
        self.encIndexBlob = encIndexBlob
        self.updatedAt = updatedAt
    }
}
