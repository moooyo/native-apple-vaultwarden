import Foundation
import VaultBase

// MARK: - Storage Errors

public enum VaultStorageError: Error, LocalizedError, Sendable, Equatable {
    case directoryCreationFailed(String)
    case databaseOpenFailed(String)
    case queryFailed(String)
    case encodingFailed(String)
    case decodingFailed(String)

    public var errorDescription: String? {
        switch self {
        case .directoryCreationFailed(let detail): return "Unable to prepare storage directory: \(detail)"
        case .databaseOpenFailed(let detail): return "Unable to open vault database: \(detail)"
        case .queryFailed(let detail): return "Vault database operation failed: \(detail)"
        case .encodingFailed(let detail): return "Unable to encode vault record: \(detail)"
        case .decodingFailed(let detail): return "Unable to decode vault record: \(detail)"
        }
    }
}

// MARK: - Policy & Account Enums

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

/// Persisted global user preferences stored in SQLite `kv`.
public struct CorePolicySnapshot: Codable, Sendable, Equatable {
    public var autoLockPolicy: AutoLockPolicy
    public var timeoutAction: TimeoutAction
    public var lockOnSleep: Bool
    public var lockOnScreenLock: Bool
    public var clipboardClearSeconds: Int
    public var appearanceMode: VaultAppearanceMode
    public var syncIntervalSeconds: Int
    public var sshAgentEnabled: Bool
    public var sshApprovalPolicy: SSHApprovalPolicyPreference
    public var autoCopyTOTPOnFill: Bool
    public var globalLockHotKeyEnabled: Bool
    public var showInMenuBar: Bool
    public var showUsernamesInList: Bool

    public var autoLockMinutes: Int {
        Self.minutes(for: autoLockPolicy)
    }

    public init(
        autoLockPolicy: AutoLockPolicy? = nil,
        autoLockMinutes: Int = 15,
        timeoutAction: TimeoutAction = .lock,
        lockOnSleep: Bool = true,
        lockOnScreenLock: Bool = true,
        clipboardClearSeconds: Int = 30,
        appearanceMode: VaultAppearanceMode = .system,
        syncIntervalSeconds: Int = 300,
        sshAgentEnabled: Bool = false,
        sshApprovalPolicy: SSHApprovalPolicyPreference = .cache15Minutes,
        autoCopyTOTPOnFill: Bool = true,
        globalLockHotKeyEnabled: Bool = false,
        showInMenuBar: Bool = true,
        showUsernamesInList: Bool = true
    ) {
        if let autoLockPolicy {
            self.autoLockPolicy = autoLockPolicy
        } else {
            let clamped = max(0, autoLockMinutes)
            self.autoLockPolicy = clamped == 0 ? .never : .minutes(clamped)
        }
        self.timeoutAction = timeoutAction
        self.lockOnSleep = lockOnSleep
        self.lockOnScreenLock = lockOnScreenLock
        self.clipboardClearSeconds = max(0, clipboardClearSeconds)
        self.appearanceMode = appearanceMode
        self.syncIntervalSeconds = max(30, syncIntervalSeconds)
        self.sshAgentEnabled = sshAgentEnabled
        self.sshApprovalPolicy = sshApprovalPolicy
        self.autoCopyTOTPOnFill = autoCopyTOTPOnFill
        self.globalLockHotKeyEnabled = globalLockHotKeyEnabled
        self.showInMenuBar = showInMenuBar
        self.showUsernamesInList = showUsernamesInList
    }

    public static func minutes(for policy: AutoLockPolicy) -> Int {
        switch policy {
        case .minutes(let m), .onSystemIdle(let m): return max(1, m)
        case .immediately, .onSleep, .onScreenLock, .onRestart, .never: return 0
        }
    }
}

// MARK: - Single Personal Account & Local State Records

/// Personal account metadata persisted in SQLite `kv`.
/// Security boundary: NEVER stores OAuth refresh tokens, 2FA remembered-device tokens,
/// Homelab custom header secrets, or unwrapped UserKeys (those live strictly in Keychain).
public struct StoredAccount: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public var email: String
    public var name: String?
    public var serverURL: String
    public var kdfConfig: KdfParameters
    public var kdfSalt: String?
    public var protectedUserKey: String
    public var securityStamp: String?
    public var biometricUnlockEnabled: Bool
    public var sessionStatus: AccountSessionStatus
    public var createdAt: Date
    public var lastSyncDate: Date?
    public var lastRevisionDate: String?

    public var effectiveKdfSalt: String {
        if let kdfSalt, !kdfSalt.isEmpty { return kdfSalt }
        return email
    }

    public init(
        id: String,
        email: String,
        name: String? = nil,
        serverURL: String,
        kdfConfig: KdfParameters,
        kdfSalt: String? = nil,
        protectedUserKey: String,
        securityStamp: String? = nil,
        biometricUnlockEnabled: Bool = false,
        sessionStatus: AccountSessionStatus = .active,
        createdAt: Date = Date(),
        lastSyncDate: Date? = nil,
        lastRevisionDate: String? = nil
    ) {
        self.id = id
        self.email = email
        self.name = name
        self.serverURL = serverURL
        self.kdfConfig = kdfConfig
        self.kdfSalt = kdfSalt
        self.protectedUserKey = protectedUserKey
        self.securityStamp = securityStamp
        self.biometricUnlockEnabled = biometricUnlockEnabled
        self.sessionStatus = sessionStatus
        self.createdAt = createdAt
        self.lastSyncDate = lastSyncDate
        self.lastRevisionDate = lastRevisionDate
    }
}

public struct VaultSyncState: Codable, Sendable, Equatable {
    public var lastSyncDate: Date?
    public var lastRevisionDate: String?

    public init(lastSyncDate: Date? = nil, lastRevisionDate: String? = nil) {
        self.lastSyncDate = lastSyncDate
        self.lastRevisionDate = lastRevisionDate
    }
}

/// E2EE encrypted password generator history entry (encrypted under `UserKey`).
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

/// Device-local metadata persisted in SQLite `kv`.
public struct AccountLocalState: Codable, Sendable, Equatable {
    public var equivalentDomains: [[String]]
    public var recentUse: [String: Date]
    public var generatorHistory: [EncryptedGeneratorHistoryItem]
    public var sshPublicIdentities: [SSHPublicIdentityRecord]

    public init(
        equivalentDomains: [[String]] = [],
        recentUse: [String: Date] = [:],
        generatorHistory: [EncryptedGeneratorHistoryItem] = [],
        sshPublicIdentities: [SSHPublicIdentityRecord] = []
    ) {
        self.equivalentDomains = equivalentDomains
        self.recentUse = recentUse
        self.generatorHistory = generatorHistory
        self.sshPublicIdentities = sshPublicIdentities
    }
}
