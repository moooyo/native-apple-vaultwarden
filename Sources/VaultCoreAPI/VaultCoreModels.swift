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

/// Multicast session and vault lifecycle events broadcast by `VaultCoreServicing.events()`.
public enum VaultSessionEvent: Codable, Sendable, Equatable {
    case signedIn(AccountInfo)
    case unlocked(accountID: String)
    case locked(accountID: String)
    case coreConnectionInterrupted
    case signedOut(accountID: String)
    case activeAccountChanged(accountID: String?)
    case syncCompleted(accountID: String, outcome: SyncOutcome)
    case vaultChanged(accountID: String)
}

/// Post-lock account snapshot returned atomically by `lock(accountID:)` and `lockAll()`
/// so UI coordinators never need to issue follow-up `accounts()` RPCs that would immediately
/// respawn a newly terminated macOS `OpenVaultCore.xpc` process.
public struct LockResult: Codable, Sendable, Equatable {
    public let accounts: [AccountInfo]
    public let activeAccountID: String?
    public let anyAccountRemainsUnlocked: Bool
    public let sshAgentShouldStayListening: Bool

    public init(
        accounts: [AccountInfo] = [],
        activeAccountID: String? = nil,
        anyAccountRemainsUnlocked: Bool = false,
        sshAgentShouldStayListening: Bool = false
    ) {
        self.accounts = accounts
        self.activeAccountID = activeAccountID
        self.anyAccountRemainsUnlocked = anyAccountRemainsUnlocked
        self.sshAgentShouldStayListening = sshAgentShouldStayListening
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
    case identitySSN
    case identityPassportNumber
    case identityLicenseNumber
    case sshPrivateKey
    case customField(index: Int)
    case passwordHistory(index: Int)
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

/// Core-persisted SSH signing approval duration preference shared across Core and UI.
public enum SSHApprovalPolicyPreference: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case askEveryTime
    case cache15Minutes
    case untilVaultLocks
}

/// Core-owned policy preferences stored in SQLCipher `app_preference` and mirrored to the
/// shared App Group `UserDefaults` for `OpenVaultAutoFill.appex` without granting `OpenVault.app`
/// direct App Group entitlements.
public struct CorePolicySnapshot: Codable, Sendable, Equatable {
    public var autoFillIndependentBiometric: Bool
    public var conditionalPasskeyUpgradeEnabled: Bool
    public var copyCodeAfterFill: Bool
    public var sshAgentEnabled: Bool
    public var sshAgentUseCompatPath: Bool
    public var sshApprovalPolicy: SSHApprovalPolicyPreference

    public init(
        autoFillIndependentBiometric: Bool = false,
        conditionalPasskeyUpgradeEnabled: Bool = true,
        copyCodeAfterFill: Bool = true,
        sshAgentEnabled: Bool = false,
        sshAgentUseCompatPath: Bool = false,
        sshApprovalPolicy: SSHApprovalPolicyPreference = .askEveryTime
    ) {
        self.autoFillIndependentBiometric = autoFillIndependentBiometric
        self.conditionalPasskeyUpgradeEnabled = conditionalPasskeyUpgradeEnabled
        self.copyCodeAfterFill = copyCodeAfterFill
        self.sshAgentEnabled = sshAgentEnabled
        self.sshAgentUseCompatPath = sshAgentUseCompatPath
        self.sshApprovalPolicy = sshApprovalPolicy
    }
}

/// Partial update patch for `CorePolicySnapshot`.
public struct CorePolicyPatch: Codable, Sendable, Equatable {
    public var autoFillIndependentBiometric: Bool?
    public var conditionalPasskeyUpgradeEnabled: Bool?
    public var copyCodeAfterFill: Bool?
    public var sshAgentEnabled: Bool?
    public var sshAgentUseCompatPath: Bool?
    public var sshApprovalPolicy: SSHApprovalPolicyPreference?

    public init(
        autoFillIndependentBiometric: Bool? = nil,
        conditionalPasskeyUpgradeEnabled: Bool? = nil,
        copyCodeAfterFill: Bool? = nil,
        sshAgentEnabled: Bool? = nil,
        sshAgentUseCompatPath: Bool? = nil,
        sshApprovalPolicy: SSHApprovalPolicyPreference? = nil
    ) {
        self.autoFillIndependentBiometric = autoFillIndependentBiometric
        self.conditionalPasskeyUpgradeEnabled = conditionalPasskeyUpgradeEnabled
        self.copyCodeAfterFill = copyCodeAfterFill
        self.sshAgentEnabled = sshAgentEnabled
        self.sshAgentUseCompatPath = sshAgentUseCompatPath
        self.sshApprovalPolicy = sshApprovalPolicy
    }
}
