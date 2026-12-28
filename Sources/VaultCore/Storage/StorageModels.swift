import Foundation
import VaultBase

// MARK: - Storage Errors

public enum VaultStorageError: Error, LocalizedError, Sendable, Equatable {
    case directoryCreationFailed(String)
    case databaseOpenFailed(String)
    case databaseSuspended
    case queryFailed(String)
    case encodingFailed(String)
    case decodingFailed(String)

    public var errorDescription: String? {
        switch self {
        case .directoryCreationFailed(let detail): return "Unable to prepare storage directory: \(detail)"
        case .databaseOpenFailed(let detail): return "Unable to open vault database: \(detail)"
        case .databaseSuspended: return "Vault database is suspended while the app is in the background."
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
    case cache30Minutes
    case cache1Hour
    case cache6Hours
    case untilVaultLocks

    /// Duration in seconds for timed approval caches, or `nil` for `.askEveryTime` / `.untilVaultLocks`.
    public var cacheDurationSeconds: Int? {
        switch self {
        case .askEveryTime, .untilVaultLocks: return nil
        case .cache15Minutes: return 15 * 60
        case .cache30Minutes: return 30 * 60
        case .cache1Hour: return 60 * 60
        case .cache6Hours: return 6 * 60 * 60
        }
    }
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
    public var sshAgentBitwardenCompatEnabled: Bool
    public var sshApprovalPolicy: SSHApprovalPolicyPreference
    public var autoCopyTOTPOnFill: Bool
    public var globalLockHotKeyEnabled: Bool
    public var showInMenuBar: Bool
    public var detectActiveWebsiteInMenuBar: Bool
    public var showUsernamesInList: Bool
    public var showWebsiteIcons: Bool

    public init(
        autoLockPolicy: AutoLockPolicy = .minutes(15),
        timeoutAction: TimeoutAction = .lock,
        lockOnSleep: Bool = true,
        lockOnScreenLock: Bool = true,
        clipboardClearSeconds: Int = 30,
        appearanceMode: VaultAppearanceMode = .system,
        syncIntervalSeconds: Int = 300,
        sshAgentEnabled: Bool = false,
        sshAgentBitwardenCompatEnabled: Bool = false,
        sshApprovalPolicy: SSHApprovalPolicyPreference = .cache15Minutes,
        autoCopyTOTPOnFill: Bool = true,
        globalLockHotKeyEnabled: Bool = false,
        showInMenuBar: Bool = true,
        detectActiveWebsiteInMenuBar: Bool = true,
        showUsernamesInList: Bool = true,
        showWebsiteIcons: Bool = true
    ) {
        self.autoLockPolicy = autoLockPolicy
        self.timeoutAction = timeoutAction
        self.lockOnSleep = lockOnSleep
        self.lockOnScreenLock = lockOnScreenLock
        self.clipboardClearSeconds = max(0, clipboardClearSeconds)
        self.appearanceMode = appearanceMode
        self.syncIntervalSeconds = max(30, syncIntervalSeconds)
        self.sshAgentEnabled = sshAgentEnabled
        self.sshAgentBitwardenCompatEnabled = sshAgentBitwardenCompatEnabled
        self.sshApprovalPolicy = sshApprovalPolicy
        self.autoCopyTOTPOnFill = autoCopyTOTPOnFill
        self.globalLockHotKeyEnabled = globalLockHotKeyEnabled
        self.showInMenuBar = showInMenuBar
        self.detectActiveWebsiteInMenuBar = detectActiveWebsiteInMenuBar
        self.showUsernamesInList = showUsernamesInList
        self.showWebsiteIcons = showWebsiteIcons
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = CorePolicySnapshot()
        self.autoLockPolicy = try c.decodeIfPresent(AutoLockPolicy.self, forKey: .autoLockPolicy) ?? d.autoLockPolicy
        self.timeoutAction = try c.decodeIfPresent(TimeoutAction.self, forKey: .timeoutAction) ?? d.timeoutAction
        self.lockOnSleep = try c.decodeIfPresent(Bool.self, forKey: .lockOnSleep) ?? d.lockOnSleep
        self.lockOnScreenLock = try c.decodeIfPresent(Bool.self, forKey: .lockOnScreenLock) ?? d.lockOnScreenLock
        self.clipboardClearSeconds = max(0, try c.decodeIfPresent(Int.self, forKey: .clipboardClearSeconds) ?? d.clipboardClearSeconds)
        self.appearanceMode = try c.decodeIfPresent(VaultAppearanceMode.self, forKey: .appearanceMode) ?? d.appearanceMode
        self.syncIntervalSeconds = max(30, try c.decodeIfPresent(Int.self, forKey: .syncIntervalSeconds) ?? d.syncIntervalSeconds)
        self.sshAgentEnabled = try c.decodeIfPresent(Bool.self, forKey: .sshAgentEnabled) ?? d.sshAgentEnabled
        self.sshAgentBitwardenCompatEnabled = try c.decodeIfPresent(Bool.self, forKey: .sshAgentBitwardenCompatEnabled) ?? d.sshAgentBitwardenCompatEnabled
        self.sshApprovalPolicy = try c.decodeIfPresent(SSHApprovalPolicyPreference.self, forKey: .sshApprovalPolicy) ?? d.sshApprovalPolicy
        self.autoCopyTOTPOnFill = try c.decodeIfPresent(Bool.self, forKey: .autoCopyTOTPOnFill) ?? d.autoCopyTOTPOnFill
        self.globalLockHotKeyEnabled = try c.decodeIfPresent(Bool.self, forKey: .globalLockHotKeyEnabled) ?? d.globalLockHotKeyEnabled
        self.showInMenuBar = try c.decodeIfPresent(Bool.self, forKey: .showInMenuBar) ?? d.showInMenuBar
        self.detectActiveWebsiteInMenuBar = try c.decodeIfPresent(Bool.self, forKey: .detectActiveWebsiteInMenuBar) ?? d.detectActiveWebsiteInMenuBar
        self.showUsernamesInList = try c.decodeIfPresent(Bool.self, forKey: .showUsernamesInList) ?? d.showUsernamesInList
        self.showWebsiteIcons = try c.decodeIfPresent(Bool.self, forKey: .showWebsiteIcons) ?? d.showWebsiteIcons
    }
}

/// Non-secret record of a previously used Vaultwarden/Bitwarden server URL.
public struct RecentServerRecord: Codable, Sendable, Equatable, Hashable, Identifiable {
    public var id: String { url }
    public let url: String
    public let host: String
    public var lastUsedAt: Date

    public init(url: String, host: String, lastUsedAt: Date = Date()) {
        self.url = url
        self.host = host
        self.lastUsedAt = lastUsedAt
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

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(String.self, forKey: .id)
        self.email = try c.decode(String.self, forKey: .email)
        self.name = try c.decodeIfPresent(String.self, forKey: .name)
        self.serverURL = try c.decode(String.self, forKey: .serverURL)
        self.kdfConfig = try c.decode(KdfParameters.self, forKey: .kdfConfig)
        self.kdfSalt = try c.decodeIfPresent(String.self, forKey: .kdfSalt)
        self.protectedUserKey = try c.decode(String.self, forKey: .protectedUserKey)
        self.securityStamp = try c.decodeIfPresent(String.self, forKey: .securityStamp)
        self.biometricUnlockEnabled = try c.decodeIfPresent(Bool.self, forKey: .biometricUnlockEnabled) ?? false
        self.sessionStatus = try c.decodeIfPresent(AccountSessionStatus.self, forKey: .sessionStatus) ?? .active
        self.createdAt = try c.decodeIfPresent(Date.self, forKey: .createdAt) ?? Date(timeIntervalSince1970: 0)
        self.lastSyncDate = try c.decodeIfPresent(Date.self, forKey: .lastSyncDate)
        self.lastRevisionDate = try c.decodeIfPresent(String.self, forKey: .lastRevisionDate)
    }
}

/// E2EE encrypted password generator history entry (encrypted under `UserKey`).
public struct EncryptedGeneratorHistoryItem: Identifiable, Codable, Sendable, Equatable, Hashable {
    public let id: String
    public let encryptedValue: EncString
    public let createdAt: Date
    public let mode: String?

    public init(
        id: String = UUID().uuidString.lowercased(),
        encryptedValue: EncString,
        createdAt: Date = Date(),
        mode: String? = nil
    ) {
        self.id = id
        self.encryptedValue = encryptedValue
        self.createdAt = createdAt
        self.mode = mode
    }
}

/// Cached non-secret SSH public key identity advertised by the macOS SSH agent while locked.
public struct SSHPublicIdentityRecord: Codable, Sendable, Equatable, Hashable {
    public let cipherID: String
    public let itemName: String
    public let publicKeyBlobBase64: String
    public let revisionDate: String
    public let reprompt: Int

    public init(
        cipherID: String,
        itemName: String,
        publicKeyBlobBase64: String,
        revisionDate: String,
        reprompt: Int = 0
    ) {
        self.cipherID = cipherID
        self.itemName = itemName
        self.publicKeyBlobBase64 = publicKeyBlobBase64
        self.revisionDate = revisionDate
        self.reprompt = reprompt
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.cipherID = try c.decode(String.self, forKey: .cipherID)
        self.itemName = try c.decode(String.self, forKey: .itemName)
        self.publicKeyBlobBase64 = try c.decode(String.self, forKey: .publicKeyBlobBase64)
        self.revisionDate = try c.decode(String.self, forKey: .revisionDate)
        self.reprompt = try c.decodeIfPresent(Int.self, forKey: .reprompt) ?? 0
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

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.equivalentDomains = try c.decodeIfPresent([[String]].self, forKey: .equivalentDomains) ?? []
        self.recentUse = try c.decodeIfPresent([String: Date].self, forKey: .recentUse) ?? [:]
        self.generatorHistory = try c.decodeIfPresent([EncryptedGeneratorHistoryItem].self, forKey: .generatorHistory) ?? []
        self.sshPublicIdentities = try c.decodeIfPresent([SSHPublicIdentityRecord].self, forKey: .sshPublicIdentities) ?? []
    }
}
