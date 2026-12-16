import Foundation
import VaultAutoFillEngine
import VaultPrimitives

// MARK: - Account & Session Models

/// Remote authentication status of a locally stored account.
public enum AccountSessionStatus: String, Codable, Sendable, Equatable, Hashable {
    case active
    case reauthenticationRequired
}

/// UI-facing summary of a stored account.
public struct AccountInfo: Identifiable, Codable, Sendable, Equatable, Hashable {
    public let id: String
    public let email: String
    public let name: String?
    public let serverURL: String
    public let identityURL: String?
    public let apiURL: String?
    public let customHeaderNames: [String]
    public let isActive: Bool
    public let isUnlocked: Bool
    public let biometricUnlockEnabled: Bool
    public let kdfConfig: KdfParameters
    public let autoFillAccessMode: AutoFillAccessMode
    public let autoFillKeyAvailable: Bool
    public let sessionStatus: AccountSessionStatus
    public let lastSyncDate: Date?

    public var displayName: String {
        if let name, !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return name
        }
        return email
    }

    public var biometricEnabled: Bool { biometricUnlockEnabled }
    public var lastSyncedAt: Date? { lastSyncDate }
    public var kdfType: KdfType { KdfType(rawValue: kdfConfig.kdfType) ?? .pbkdf2 }
    public var kdfIterations: Int { kdfConfig.iterations }
    public var isKdfBelowRecommendation: Bool {
        kdfType == .pbkdf2 && KDF.isPBKDF2BelowRecommendation(iterations: kdfIterations)
    }

    public init(
        id: String,
        email: String,
        name: String? = nil,
        serverURL: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        customHeaderNames: [String] = [],
        isActive: Bool = false,
        isUnlocked: Bool = false,
        biometricUnlockEnabled: Bool = false,
        kdfConfig: KdfParameters = .pbkdf2(iterations: KDF.recommendedPBKDF2Iterations),
        autoFillAccessMode: AutoFillAccessMode = .activeAppSession,
        autoFillKeyAvailable: Bool = false,
        sessionStatus: AccountSessionStatus = .active,
        lastSyncDate: Date? = nil
    ) {
        self.id = id
        self.email = email
        self.name = name
        self.serverURL = serverURL
        self.identityURL = identityURL
        self.apiURL = apiURL
        self.customHeaderNames = customHeaderNames
        self.isActive = isActive
        self.isUnlocked = isUnlocked
        self.biometricUnlockEnabled = biometricUnlockEnabled
        self.kdfConfig = kdfConfig
        self.autoFillAccessMode = autoFillAccessMode
        self.autoFillKeyAvailable = autoFillKeyAvailable
        self.sessionStatus = sessionStatus
        self.lastSyncDate = lastSyncDate
    }
}

/// Two-factor challenge returned during sign-in when the server requires a second factor.
public struct TwoFactorChallenge: Codable, Sendable, Equatable {
    public let providers: [TwoFactorProvider]
    public let details: [String: String]

    public var emailHint: String? {
        details["Email"] ?? details["email"]
    }

    public func webAuthnChallenge(fallbackServerURL: String? = nil) -> WebAuthnTwoFactorChallenge? {
        WebAuthnTwoFactorChallenge(fromTwoFactorDetails: details, fallbackServerURL: fallbackServerURL)
    }

    public init(providers: [TwoFactorProvider], details: [String: String] = [:]) {
        self.providers = providers
        self.details = details
    }
}

/// Result of a sign-in attempt.
public enum SignInOutcome: Sendable, Equatable {
    case authenticated(AccountInfo)
    case twoFactorRequired(TwoFactorChallenge)
}

// MARK: - Policy & Appearance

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

/// Persisted global user preferences stored in `preferences.json`.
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

/// Partial update applied to `CorePolicySnapshot`.
public struct CorePolicyPatch: Sendable, Equatable {
    public var autoLockPolicy: AutoLockPolicy?
    public var autoLockMinutes: Int?
    public var lockOnSleep: Bool?
    public var lockOnScreenLock: Bool?
    public var clipboardClearSeconds: Int?
    public var appearanceMode: VaultAppearanceMode?
    public var syncIntervalSeconds: Int?
    public var sshAgentEnabled: Bool?
    public var sshApprovalPolicy: SSHApprovalPolicyPreference?

    public init(
        autoLockPolicy: AutoLockPolicy? = nil,
        autoLockMinutes: Int? = nil,
        lockOnSleep: Bool? = nil,
        lockOnScreenLock: Bool? = nil,
        clipboardClearSeconds: Int? = nil,
        appearanceMode: VaultAppearanceMode? = nil,
        syncIntervalSeconds: Int? = nil,
        sshAgentEnabled: Bool? = nil,
        sshApprovalPolicy: SSHApprovalPolicyPreference? = nil
    ) {
        self.autoLockPolicy = autoLockPolicy
        self.autoLockMinutes = autoLockMinutes
        self.lockOnSleep = lockOnSleep
        self.lockOnScreenLock = lockOnScreenLock
        self.clipboardClearSeconds = clipboardClearSeconds
        self.appearanceMode = appearanceMode
        self.syncIntervalSeconds = syncIntervalSeconds
        self.sshAgentEnabled = sshAgentEnabled
        self.sshApprovalPolicy = sshApprovalPolicy
    }
}

// MARK: - Homelab Network Configuration

/// Non-secret custom reverse-proxy / Cloudflare Access configuration summary.
public struct HomelabNetworkConfig: Codable, Sendable, Equatable {
    public let customHeaderNames: [String]

    public var hasCustomSettings: Bool { !customHeaderNames.isEmpty }
    public var hasCustomConfiguration: Bool { !customHeaderNames.isEmpty }

    public init(customHeaderNames: [String] = []) {
        self.customHeaderNames = customHeaderNames
    }
}

/// Patch for updating per-account custom HTTP headers stored in Core's private Keychain.
public struct HomelabNetworkConfigPatch: Sendable, Equatable {
    /// When `nil`, leaves existing headers untouched; when non-nil, replaces all custom headers.
    public var customHeaders: [String: String]?

    public init(customHeaders: [String: String]? = nil) {
        self.customHeaders = customHeaders
    }
}

/// Result of testing connectivity to a Bitwarden / Vaultwarden server.
public struct ServerConnectionTestResult: Sendable, Equatable {
    public let reachable: Bool
    public let serverVersion: String?
    public let latencyMilliseconds: Int

    public init(reachable: Bool, serverVersion: String? = nil, latencyMilliseconds: Int = 0) {
        self.reachable = reachable
        self.serverVersion = serverVersion
        self.latencyMilliseconds = latencyMilliseconds
    }
}

// MARK: - Vault Filtering, Sorting & Live TOTP

public enum VaultSortOrder: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case nameAscending
    case nameDescending
    case recentlyUsed
    case recentlyModified
    case recentlyCreated
}

/// Direct in-memory query filter evaluated over the active unlocked account's summaries.
public struct VaultFilter: Sendable, Equatable, Hashable {
    public var scope: VaultScope
    public var type: CipherType?
    public var folderID: String?
    public var unfiledOnly: Bool
    public var onlyFavorites: Bool
    public var onlyWithTOTP: Bool
    public var onlyWithPasskeys: Bool
    public var searchQuery: String

    public init(
        scope: VaultScope = .active,
        type: CipherType? = nil,
        folderID: String? = nil,
        unfiledOnly: Bool = false,
        onlyFavorites: Bool = false,
        onlyWithTOTP: Bool = false,
        onlyWithPasskeys: Bool = false,
        searchQuery: String = ""
    ) {
        self.scope = scope
        self.type = type
        self.folderID = folderID
        self.unfiledOnly = unfiledOnly
        self.onlyFavorites = onlyFavorites
        self.onlyWithTOTP = onlyWithTOTP
        self.onlyWithPasskeys = onlyWithPasskeys
        self.searchQuery = searchQuery
    }
}

/// Live TOTP code snapshot computed for a login item.
public struct TOTPCodeSnapshot: Identifiable, Sendable, Equatable, Hashable {
    public var id: String { cipherID }
    public let cipherID: String
    public let name: String
    public let username: String?
    public let code: String
    public let period: Int
    public let remainingSeconds: Int
    public let generatedAt: Date

    public init(
        cipherID: String,
        name: String,
        username: String? = nil,
        code: String,
        period: Int,
        remainingSeconds: Int,
        generatedAt: Date = Date()
    ) {
        self.cipherID = cipherID
        self.name = name
        self.username = username
        self.code = code
        self.period = period
        self.remainingSeconds = remainingSeconds
        self.generatedAt = generatedAt
    }
}

/// Decrypted attachment bytes returned by `VaultSession.downloadAttachment`.
public struct DownloadedAttachment: Sendable, Equatable {
    public let attachmentID: String
    public let fileName: String
    public let data: Data

    public init(attachmentID: String, fileName: String, data: Data) {
        self.attachmentID = attachmentID
        self.fileName = fileName
        self.data = data
    }
}

/// Decrypted password generator history entry returned to the unlocked UI.
public struct GeneratorHistoryItem: Identifiable, Codable, Sendable, Equatable, Hashable {
    public let id: String
    public let value: String
    public let createdAt: Date

    public init(id: String = UUID().uuidString.lowercased(), value: String, createdAt: Date = Date()) {
        self.id = id
        self.value = value
        self.createdAt = createdAt
    }
}

/// Encrypted-at-rest password generator history entry stored in `local-state.json`.
public struct EncryptedGeneratorHistoryItem: Identifiable, Codable, Sendable, Equatable, Hashable {
    public let id: String
    public let encryptedValue: EncString
    public let createdAt: Date

    public init(
        id: String = UUID().uuidString.lowercased(),
        encryptedValue: EncString,
        createdAt: Date = Date()
    ) {
        self.id = id
        self.encryptedValue = encryptedValue
        self.createdAt = createdAt
    }
}

// MARK: - Sync & AutoFill Handoff Status

/// Outcome summary of a completed vault sync run.
public struct SyncOutcome: Codable, Sendable, Equatable {
    public let accountID: String
    public let skippedUnchanged: Bool
    public let fullSyncPerformed: Bool
    public let cipherCount: Int
    public let folderCount: Int
    public let skippedOrganizationCipherCount: Int
    public let droppedMalformedCiphers: Int
    public let accountKeyChanged: Bool
    public let syncedAt: Date

    public init(
        accountID: String,
        skippedUnchanged: Bool = false,
        fullSyncPerformed: Bool = false,
        cipherCount: Int = 0,
        folderCount: Int = 0,
        skippedOrganizationCipherCount: Int = 0,
        droppedMalformedCiphers: Int = 0,
        accountKeyChanged: Bool = false,
        syncedAt: Date = Date()
    ) {
        self.accountID = accountID
        self.skippedUnchanged = skippedUnchanged
        self.fullSyncPerformed = fullSyncPerformed
        self.cipherCount = cipherCount
        self.folderCount = folderCount
        self.skippedOrganizationCipherCount = skippedOrganizationCipherCount
        self.droppedMalformedCiphers = droppedMalformedCiphers
        self.accountKeyChanged = accountKeyChanged
        self.syncedAt = syncedAt
    }
}

/// Pending AutoFill extension events awaiting host-app drain.
public struct PendingAutoFillHandoffStatus: Codable, Sendable, Equatable {
    public let passkeyRegistrations: Int
    public let passkeySignCountUpdates: Int
    public let passwordSaves: Int
    public let passwordUpdates: Int

    public var totalPendingCount: Int {
        passkeyRegistrations + passkeySignCountUpdates + passwordSaves + passwordUpdates
    }

    public var hasPendingEvents: Bool { totalPendingCount > 0 }

    public init(
        passkeyRegistrations: Int = 0,
        passkeySignCountUpdates: Int = 0,
        passwordSaves: Int = 0,
        passwordUpdates: Int = 0
    ) {
        self.passkeyRegistrations = passkeyRegistrations
        self.passkeySignCountUpdates = passkeySignCountUpdates
        self.passwordSaves = passwordSaves
        self.passwordUpdates = passwordUpdates
    }
}

/// Diagnostic snapshot shown in Sync Status UI.
public struct SyncStatusReport: Codable, Sendable, Equatable {
    public let accountID: String
    public let lastSyncDate: Date?
    public let lastRevisionDate: String?
    public let totalCiphers: Int
    public let totalFolders: Int
    public let autoFillAccessMode: AutoFillAccessMode
    public let autoFillSnapshotPublishedAt: Date?
    public let pendingHandoffs: PendingAutoFillHandoffStatus
    public let lastError: String?

    public var needsAttention: Bool {
        lastError != nil || pendingHandoffs.hasPendingEvents
    }

    public init(
        accountID: String,
        lastSyncDate: Date? = nil,
        lastRevisionDate: String? = nil,
        totalCiphers: Int = 0,
        totalFolders: Int = 0,
        autoFillAccessMode: AutoFillAccessMode = .activeAppSession,
        autoFillSnapshotPublishedAt: Date? = nil,
        pendingHandoffs: PendingAutoFillHandoffStatus = PendingAutoFillHandoffStatus(),
        lastError: String? = nil
    ) {
        self.accountID = accountID
        self.lastSyncDate = lastSyncDate
        self.lastRevisionDate = lastRevisionDate
        self.totalCiphers = totalCiphers
        self.totalFolders = totalFolders
        self.autoFillAccessMode = autoFillAccessMode
        self.autoFillSnapshotPublishedAt = autoFillSnapshotPublishedAt
        self.pendingHandoffs = pendingHandoffs
        self.lastError = lastError
    }
}

// MARK: - Bitwarden Send Models

/// List summary for a Bitwarden Send. Detail and editor screens work directly with `PlaintextSend`.
public struct SendSummary: Identifiable, Codable, Sendable, Equatable, Hashable {
    public let id: String
    public let accessID: String
    public let type: SendType
    public let name: String
    public let hasNotes: Bool
    public let hasText: Bool
    public let textHidden: Bool
    public let fileName: String?
    public let fileSizeName: String?
    public let hasPassword: Bool
    public let maxAccessCount: Int?
    public let accessCount: Int
    public let disabled: Bool
    public let hideEmail: Bool
    public let revisionDate: Date
    public let expirationDate: Date?
    public let deletionDate: Date
    public let hasShareLink: Bool

    public init(from plaintext: PlaintextSend) {
        self.id = plaintext.id
        self.accessID = plaintext.accessID
        self.type = plaintext.type
        self.name = plaintext.name
        self.hasNotes = !(plaintext.notes?.isEmpty ?? true)
        self.hasText = !(plaintext.text?.isEmpty ?? true)
        self.textHidden = plaintext.textHidden
        self.fileName = plaintext.fileName
        self.fileSizeName = plaintext.fileSizeName
        self.hasPassword = plaintext.hasPassword
        self.maxAccessCount = plaintext.maxAccessCount
        self.accessCount = plaintext.accessCount
        self.disabled = plaintext.disabled
        self.hideEmail = plaintext.hideEmail
        self.revisionDate = plaintext.revisionDate
        self.expirationDate = plaintext.expirationDate
        self.deletionDate = plaintext.deletionDate
        self.hasShareLink = !(plaintext.shareURL?.isEmpty ?? true)
    }

    public init(
        id: String,
        accessID: String,
        type: SendType,
        name: String,
        hasNotes: Bool = false,
        hasText: Bool = false,
        textHidden: Bool = false,
        fileName: String? = nil,
        fileSizeName: String? = nil,
        hasPassword: Bool = false,
        maxAccessCount: Int? = nil,
        accessCount: Int = 0,
        disabled: Bool = false,
        hideEmail: Bool = false,
        revisionDate: Date = Date(),
        expirationDate: Date? = nil,
        deletionDate: Date = Date().addingTimeInterval(7 * 86_400),
        hasShareLink: Bool = true
    ) {
        self.id = id
        self.accessID = accessID
        self.type = type
        self.name = name
        self.hasNotes = hasNotes
        self.hasText = hasText
        self.textHidden = textHidden
        self.fileName = fileName
        self.fileSizeName = fileSizeName
        self.hasPassword = hasPassword
        self.maxAccessCount = maxAccessCount
        self.accessCount = accessCount
        self.disabled = disabled
        self.hideEmail = hideEmail
        self.revisionDate = revisionDate
        self.expirationDate = expirationDate
        self.deletionDate = deletionDate
        self.hasShareLink = hasShareLink
    }
}

/// Input payload for creating or updating a Bitwarden Send.
public struct SendDraftInput: Sendable, Equatable {
    public var type: SendType
    public var name: String
    public var notes: String?
    public var text: String?
    public var textHidden: Bool
    public var fileName: String?
    public var password: String?
    public var maxAccessCount: Int?
    public var expirationDate: Date?
    public var deletionDate: Date
    public var hideEmail: Bool
    public var disabled: Bool

    public init(
        type: SendType = .text,
        name: String = "",
        notes: String? = nil,
        text: String? = nil,
        textHidden: Bool = false,
        fileName: String? = nil,
        password: String? = nil,
        maxAccessCount: Int? = nil,
        expirationDate: Date? = nil,
        deletionDate: Date = Date().addingTimeInterval(7 * 86_400),
        hideEmail: Bool = false,
        disabled: Bool = false
    ) {
        self.type = type
        self.name = name
        self.notes = notes
        self.text = text
        self.textHidden = textHidden
        self.fileName = fileName
        self.password = password
        self.maxAccessCount = maxAccessCount
        self.expirationDate = expirationDate
        self.deletionDate = deletionDate
        self.hideEmail = hideEmail
        self.disabled = disabled
    }
}

// MARK: - SSH Agent Status

public struct SSHAgentStatus: Codable, Sendable, Equatable {
    public let enabled: Bool
    public let running: Bool
    public let socketPath: String
    public let approvalPolicy: SSHApprovalPolicyPreference
    public let indexedKeyCount: Int
    public let cachedApprovalCount: Int
    public let activeConnectionCount: Int
    public let lastError: String?

    public var isEnabled: Bool { enabled }
    public var isRunning: Bool { running }

    public init(
        enabled: Bool = false,
        running: Bool = false,
        socketPath: String = "",
        approvalPolicy: SSHApprovalPolicyPreference = .cache15Minutes,
        indexedKeyCount: Int = 0,
        cachedApprovalCount: Int = 0,
        activeConnectionCount: Int = 0,
        lastError: String? = nil
    ) {
        self.enabled = enabled
        self.running = running
        self.socketPath = socketPath
        self.approvalPolicy = approvalPolicy
        self.indexedKeyCount = indexedKeyCount
        self.cachedApprovalCount = cachedApprovalCount
        self.activeConnectionCount = activeConnectionCount
        self.lastError = lastError
    }
}

// MARK: - Session Events

/// Minimal event stream emitted by `VaultSession` for `VaultStore` observation.
public enum VaultEvent: Sendable, Equatable {
    case sessionChanged
    case vaultChanged(accountID: String)
    case syncCompleted(accountID: String, outcome: SyncOutcome)
    case policyChanged(CorePolicySnapshot)
    case sshAgentChanged(SSHAgentStatus)
}
