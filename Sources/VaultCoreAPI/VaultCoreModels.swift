import Foundation
import VaultPrimitives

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

/// Redacted per-account Homelab networking configuration safe for UI display.
/// Sensitive custom HTTP header values, mTLS PKCS#12 archives, and passphrases never leave
/// Core's private Keychain and are surfaced only as header names and `hasClientCertificate`.
public struct HomelabNetworkConfig: Codable, Sendable, Equatable, Hashable {
    public let notificationsURL: String?
    public let iconsURL: String?
    public let pinnedSPKISHA256: [String]
    public let customRootCADER: [Data]
    public let customHeaderNames: [String]
    public let hasClientCertificate: Bool

    public var hasCustomConfiguration: Bool {
        notificationsURL != nil
            || iconsURL != nil
            || !pinnedSPKISHA256.isEmpty
            || !customRootCADER.isEmpty
            || !customHeaderNames.isEmpty
            || hasClientCertificate
    }

    public init(
        notificationsURL: String? = nil,
        iconsURL: String? = nil,
        pinnedSPKISHA256: [String] = [],
        customRootCADER: [Data] = [],
        customHeaderNames: [String] = [],
        hasClientCertificate: Bool = false
    ) {
        self.notificationsURL = notificationsURL
        self.iconsURL = iconsURL
        self.pinnedSPKISHA256 = pinnedSPKISHA256
        self.customRootCADER = customRootCADER
        self.customHeaderNames = customHeaderNames
        self.hasClientCertificate = hasClientCertificate
    }
}

/// Write-only patch updating per-account Homelab networking configuration.
/// Omitted (`nil`) properties preserve existing stored values.
public struct HomelabNetworkConfigPatch: Codable, Sendable, Equatable {
    public let notificationsURL: String??
    public let iconsURL: String??
    public let pinnedSPKISHA256: [String]?
    public let customRootCADER: [Data]?
    public let customHeaders: [String: String]?
    public let clientCertificatePKCS12: Data??
    public let clientCertificatePassword: String??

    public init(
        notificationsURL: String?? = nil,
        iconsURL: String?? = nil,
        pinnedSPKISHA256: [String]? = nil,
        customRootCADER: [Data]? = nil,
        customHeaders: [String: String]? = nil,
        clientCertificatePKCS12: Data?? = nil,
        clientCertificatePassword: String?? = nil
    ) {
        self.notificationsURL = notificationsURL
        self.iconsURL = iconsURL
        self.pinnedSPKISHA256 = pinnedSPKISHA256
        self.customRootCADER = customRootCADER
        self.customHeaders = customHeaders
        self.clientCertificatePKCS12 = clientCertificatePKCS12
        self.clientCertificatePassword = clientCertificatePassword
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
    public let homelabConfig: HomelabNetworkConfigPatch?

    public init(
        serverURL: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        email: String,
        password: String,
        twoFactorProvider: TwoFactorProvider? = nil,
        twoFactorToken: String? = nil,
        rememberTwoFactor: Bool = false,
        homelabConfig: HomelabNetworkConfigPatch? = nil
    ) {
        self.serverURL = serverURL
        self.identityURL = identityURL
        self.apiURL = apiURL
        self.email = email
        self.password = password
        self.twoFactorProvider = twoFactorProvider
        self.twoFactorToken = twoFactorToken
        self.rememberTwoFactor = rememberTwoFactor
        self.homelabConfig = homelabConfig
    }
}

/// Outcome of a `signIn(_:)` attempt.
public enum LoginOutcome: Codable, Sendable, Equatable {
    case authenticated(AccountInfo)
    case twoFactorRequired(providers: [TwoFactorProvider], details: [String: String])
}

/// Redacted handle returned when initiating Login with Device (`POST /api/auth-requests`).
/// The ephemeral RSA-2048 private key and access code remain strictly inside `VaultContainer`.
public struct PendingDeviceLoginRequest: Codable, Sendable, Equatable {
    public let requestID: String
    public let email: String
    public let fingerprintPhrase: String
    public let createdAt: Date

    public init(
        requestID: String,
        email: String,
        fingerprintPhrase: String,
        createdAt: Date = Date()
    ) {
        self.requestID = requestID
        self.email = email
        self.fingerprintPhrase = fingerprintPhrase
        self.createdAt = createdAt
    }
}

/// Result of polling an active Login with Device request.
public enum DeviceLoginPollOutcome: Codable, Sendable, Equatable {
    case pending
    case denied
    case expired
    case authenticated(AccountInfo)
    case twoFactorRequired(providers: [TwoFactorProvider], details: [String: String])
}

/// UI-safe summary of a pending Login with Device approval request for an unlocked account.
public struct PendingDeviceApproval: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public let fingerprintPhrase: String
    public let requestDeviceType: String?
    public let requestIPAddress: String?
    public let origin: String?
    public let creationDate: Date?

    public init(
        id: String,
        fingerprintPhrase: String,
        requestDeviceType: String? = nil,
        requestIPAddress: String? = nil,
        origin: String? = nil,
        creationDate: Date? = nil
    ) {
        self.id = id
        self.fingerprintPhrase = fingerprintPhrase
        self.requestDeviceType = requestDeviceType
        self.requestIPAddress = requestIPAddress
        self.origin = origin
        self.creationDate = creationDate
    }
}

/// Configured two-factor authentication provider status for an unlocked account.
public struct TwoFactorProviderStatus: Identifiable, Codable, Sendable, Equatable {
    public let provider: TwoFactorProvider
    public let enabled: Bool

    public var id: Int { provider.rawValue }

    public init(provider: TwoFactorProvider, enabled: Bool) {
        self.provider = provider
        self.enabled = enabled
    }
}

/// Ephemeral TOTP authenticator setup payload returned by Core after verifying master password.
/// Note: server `userVerificationToken` JWTs remain strictly inside `VaultCore` and never cross XPC.
public struct AuthenticatorTwoFactorSetup: Codable, Sendable, Equatable {
    public let enabled: Bool
    public let secretKey: String
    public let otpauthURI: String

    public init(
        enabled: Bool,
        secretKey: String,
        otpauthURI: String
    ) {
        self.enabled = enabled
        self.secretKey = secretKey
        self.otpauthURI = otpauthURI
    }
}

/// Ephemeral two-factor recovery code returned by Core after verifying master password.
public struct TwoFactorRecoveryCode: Codable, Sendable, Equatable {
    public let code: String

    public init(code: String) {
        self.code = code
    }
}

/// Single login item whose password appeared in a Have I Been Pwned k-anonymity range lookup.
public struct BreachFinding: Identifiable, Codable, Sendable, Equatable, Hashable {
    public var id: String { cipherID }
    public let cipherID: String
    public let cipherName: String
    public let username: String?
    public let exposureCount: Int

    public init(
        cipherID: String,
        cipherName: String,
        username: String?,
        exposureCount: Int
    ) {
        self.cipherID = cipherID
        self.cipherName = cipherName
        self.username = username
        self.exposureCount = exposureCount
    }
}

/// Aggregated result of an opt-in Have I Been Pwned k-anonymity vault breach check.
public struct VaultBreachReport: Codable, Sendable, Equatable, Hashable {
    public let scannedLoginCount: Int
    public let checkedUniquePasswords: Int
    public let findings: [BreachFinding]
    public let skippedCount: Int
    public let generatedAt: Date

    public init(
        scannedLoginCount: Int,
        checkedUniquePasswords: Int,
        findings: [BreachFinding],
        skippedCount: Int,
        generatedAt: Date
    ) {
        self.scannedLoginCount = scannedLoginCount
        self.checkedUniquePasswords = checkedUniquePasswords
        self.findings = findings
        self.skippedCount = skippedCount
        self.generatedAt = generatedAt
    }
}

/// Result of an opt-in single-item HIBP k-anonymity password breach check.
public struct PasswordBreachCheckResult: Codable, Sendable, Equatable, Hashable {
    public let isBreached: Bool
    public let exposureCount: Int
    public let checkedAt: Date

    public init(
        isBreached: Bool,
        exposureCount: Int,
        checkedAt: Date
    ) {
        self.isBreached = isBreached
        self.exposureCount = exposureCount
        self.checkedAt = checkedAt
    }
}

/// Result returned after changing master password or KDF parameters on the server.
public struct AccountCredentialChangeResult: Codable, Sendable, Equatable {
    public let account: AccountInfo
    /// `true` when the server rotated the security stamp and silent token refresh could not
    /// re-establish OAuth tokens (e.g. account has 2FA enabled without a remembered device token),
    /// meaning the user should sign in again on the next sync.
    public let sessionRequiresReauth: Bool

    public init(account: AccountInfo, sessionRequiresReauth: Bool) {
        self.account = account
        self.sessionRequiresReauth = sessionRequiresReauth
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
    case deviceApprovalRequested(accountID: String, requestID: String)
}

/// Post-lock account snapshot returned atomically by `lock(accountID:)` and `lockAll()`.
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

/// Sort order for SQL-backed paginated summary queries.
public enum SummarySortOrder: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case name
    case modifiedDate
    case type
}

/// Opaque pagination cursor returned by `querySummaries(accountID:request:)`.
public enum SummaryPageCursor: Codable, Sendable, Equatable, Hashable {
    /// Keyset cursor for O(log N) deterministic browse pagination without OFFSET drift.
    case keyset(
        favorite: Bool,
        nameFolded: String,
        revisionEpoch: Double,
        cipherTypeRaw: Int,
        cipherID: String
    )
    /// Position within authoritative rows, used only inside a bound recovery cursor.
    case direct(revisionDate: String, cipherID: String)
    /// Ranked offset cursor for BM25 / short-token search result pagination.
    case searchOffset(Int)
    /// A continuation is valid only for its original account, query and index revision.
    indirect case bound(accountID: String, fingerprint: String, revision: Int64, position: SummaryPageCursor)
}

/// Bounded filter, sort, search, and pagination descriptor for `querySummaries(accountID:request:)`.
public struct SummaryQueryRequest: Codable, Sendable, Equatable, Hashable {
    public static let defaultPageSize = 100
    public static let maximumPageSize = 500

    public let scope: VaultScope
    public let typeFilter: CipherType?
    public package(set) var folderID: String?
    public let unfiledOnly: Bool
    public let favoritesOnly: Bool
    public let codesOnly: Bool
    public let organizationID: String?
    public let collectionID: String?
    public let searchQuery: String?
    public let sortOrder: SummarySortOrder
    public let sortPinnedFirst: Bool
    public let cursor: SummaryPageCursor?
    public let limit: Int

    public init(
        scope: VaultScope = .active,
        typeFilter: CipherType? = nil,
        folderID: String? = nil,
        unfiledOnly: Bool = false,
        favoritesOnly: Bool = false,
        codesOnly: Bool = false,
        organizationID: String? = nil,
        collectionID: String? = nil,
        searchQuery: String? = nil,
        sortOrder: SummarySortOrder = .name,
        sortPinnedFirst: Bool = false,
        cursor: SummaryPageCursor? = nil,
        limit: Int = SummaryQueryRequest.defaultPageSize
    ) {
        self.scope = scope
        self.typeFilter = typeFilter
        self.folderID = folderID
        self.unfiledOnly = unfiledOnly
        self.favoritesOnly = favoritesOnly
        self.codesOnly = codesOnly
        self.organizationID = organizationID
        self.collectionID = collectionID
        self.searchQuery = searchQuery
        self.sortOrder = sortOrder
        self.sortPinnedFirst = sortPinnedFirst
        self.cursor = cursor
        self.limit = min(max(limit, 1), Self.maximumPageSize)
    }
}

/// Bounded page of UI-safe `CipherSummary` items returned by `querySummaries(accountID:request:)`.
public struct SummaryPageResponse: Codable, Sendable, Equatable {
    public let items: [CipherSummary]
    public let nextCursor: SummaryPageCursor?
    public let totalMatchedCount: Int
    public let isSearchResult: Bool
    public let didRestartPagination: Bool

    public init(
        items: [CipherSummary],
        nextCursor: SummaryPageCursor? = nil,
        totalMatchedCount: Int? = nil,
        isSearchResult: Bool = false,
        didRestartPagination: Bool = false
    ) {
        self.items = items
        self.nextCursor = nextCursor
        self.totalMatchedCount = totalMatchedCount ?? items.count
        self.isSearchResult = isSearchResult
        self.didRestartPagination = didRestartPagination
    }
}

/// Decrypted cipher attachment payload returned by `downloadAttachment(...)`.
/// Over macOS XPC, `data` is streamed out-of-band via an anonymous unlinked `FileHandle`
/// so large attachments never hit the 4 MiB OVRP binary-plist frame cap.
public struct DownloadedAttachment: Codable, Sendable, Equatable {
    public let id: String
    public let fileName: String
    public let data: Data

    public init(id: String, fileName: String, data: Data) {
        self.id = id
        self.fileName = fileName
        self.data = data
    }
}

/// Compact (~1–2 KiB) SQL-aggregated sidebar/overview snapshot for an unlocked account.
/// Eliminates transferring the entire vault summary list across XPC on unlock and sync.
public struct VaultOverview: Codable, Sendable, Equatable {
    public let accountID: String
    public let totalActiveCount: Int
    public let pinnedCount: Int
    public let codesCount: Int
    public let unfiledCount: Int
    public let archivedCount: Int
    public let trashedCount: Int
    public let typeCounts: [CipherType: Int]
    public let folders: [FolderSummary]
    public let organizations: [OrganizationSummary]
    public let collections: [CollectionSummary]
    public let pendingOutboxCount: Int
    public let outboxIssuesCount: Int
    public let pinnedSummaries: [CipherSummary]
    public let recentActiveSummaries: [CipherSummary]

    public init(
        accountID: String,
        totalActiveCount: Int = 0,
        pinnedCount: Int = 0,
        codesCount: Int = 0,
        unfiledCount: Int = 0,
        archivedCount: Int = 0,
        trashedCount: Int = 0,
        typeCounts: [CipherType: Int] = [:],
        folders: [FolderSummary] = [],
        organizations: [OrganizationSummary] = [],
        collections: [CollectionSummary] = [],
        pendingOutboxCount: Int = 0,
        outboxIssuesCount: Int = 0,
        pinnedSummaries: [CipherSummary] = [],
        recentActiveSummaries: [CipherSummary] = []
    ) {
        self.accountID = accountID
        self.totalActiveCount = totalActiveCount
        self.pinnedCount = pinnedCount
        self.codesCount = codesCount
        self.unfiledCount = unfiledCount
        self.archivedCount = archivedCount
        self.trashedCount = trashedCount
        self.typeCounts = typeCounts
        self.folders = folders
        self.organizations = organizations
        self.collections = collections
        self.pendingOutboxCount = pendingOutboxCount
        self.outboxIssuesCount = outboxIssuesCount
        self.pinnedSummaries = pinnedSummaries
        self.recentActiveSummaries = recentActiveSummaries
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

public enum DeliveryStatus: String, Sendable, Equatable {
    case queued, inFlight, uncertain, retryScheduled, blocked, conflict
}

/// Read-only command status. Excludes serialized commands and merge bases.
public struct PendingChangeSummary: Identifiable, Sendable, Equatable {
    public let id: Int64
    public let opType: OutboxOpType
    public let entityType: OutboxEntityType
    public let entityID: String
    public let issue: OutboxIssue?
    public let createdAt: Date?

    public let status: DeliveryStatus
    public let attemptCount: Int
    public let retryAt: Date?

    public init(_ row: OutboxRow) {
        self.init(id: row.id, opType: row.opType, entityType: row.entityType,
                  entityID: row.entityID, issue: row.issue, createdAt: row.createdAt)
    }

    public init(
        id: Int64, opType: OutboxOpType, entityType: OutboxEntityType, entityID: String,
        issue: OutboxIssue?, createdAt: Date?, attemptState: DeliveryStatus? = nil,
        attemptCount: Int = 0, retryAt: Date? = nil
    ) {
        self.id = id
        self.opType = opType
        self.entityType = entityType
        self.entityID = entityID
        self.issue = issue
        self.createdAt = createdAt
        self.attemptCount = attemptCount
        self.retryAt = retryAt
        status = switch issue {
        case .unconfirmedCreate: attemptState == .inFlight ? .inFlight : .uncertain
        case .updateConflict, .deleteConflict: .conflict
        case .accountKeyChanged, .validationRejected: .blocked
        case nil: attemptState ?? .queued
        }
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

/// Core-persisted SSH signing approval duration preference shared across Core and UI.
public enum SSHApprovalPolicyPreference: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case askEveryTime
    case cache15Minutes
    case untilVaultLocks
}

/// Core-owned policy preferences stored in SQLCipher `app_preference` and mirrored to the
/// shared App Group `UserDefaults` for `OpenVaultAutoFill.appex`.
public struct CorePolicySnapshot: Codable, Sendable, Equatable {
    public var version: UInt64 = 0
    public var autoFillIndependentBiometric: Bool
    public var conditionalPasskeyUpgradeEnabled: Bool
    public var copyCodeAfterFill: Bool
    public var sshAgentEnabled: Bool
    public var sshAgentUseCompatPath: Bool
    public var sshApprovalPolicy: SSHApprovalPolicyPreference
    /// JSON-encoded `AutoLockPolicy` payload persisted as the single source of truth across platforms.
    public var autoLockPolicyJSON: String?

    public init(
        autoFillIndependentBiometric: Bool = false,
        conditionalPasskeyUpgradeEnabled: Bool = true,
        copyCodeAfterFill: Bool = true,
        sshAgentEnabled: Bool = false,
        sshAgentUseCompatPath: Bool = false,
        sshApprovalPolicy: SSHApprovalPolicyPreference = .askEveryTime,
        autoLockPolicyJSON: String? = nil
    ) {
        self.autoFillIndependentBiometric = autoFillIndependentBiometric
        self.conditionalPasskeyUpgradeEnabled = conditionalPasskeyUpgradeEnabled
        self.copyCodeAfterFill = copyCodeAfterFill
        self.sshAgentEnabled = sshAgentEnabled
        self.sshAgentUseCompatPath = sshAgentUseCompatPath
        self.sshApprovalPolicy = sshApprovalPolicy
        self.autoLockPolicyJSON = autoLockPolicyJSON
    }
}

/// Partial update patch for `CorePolicySnapshot`.
public struct CorePolicyPatch: Codable, Sendable, Equatable {
    public var expectedVersion: UInt64?
    public var autoFillIndependentBiometric: Bool?
    public var conditionalPasskeyUpgradeEnabled: Bool?
    public var copyCodeAfterFill: Bool?
    public var sshAgentEnabled: Bool?
    public var sshAgentUseCompatPath: Bool?
    public var sshApprovalPolicy: SSHApprovalPolicyPreference?
    public var autoLockPolicyJSON: String?

    public init(
        autoFillIndependentBiometric: Bool? = nil,
        conditionalPasskeyUpgradeEnabled: Bool? = nil,
        copyCodeAfterFill: Bool? = nil,
        sshAgentEnabled: Bool? = nil,
        sshAgentUseCompatPath: Bool? = nil,
        sshApprovalPolicy: SSHApprovalPolicyPreference? = nil,
        autoLockPolicyJSON: String? = nil
    ) {
        self.autoFillIndependentBiometric = autoFillIndependentBiometric
        self.conditionalPasskeyUpgradeEnabled = conditionalPasskeyUpgradeEnabled
        self.copyCodeAfterFill = copyCodeAfterFill
        self.sshAgentEnabled = sshAgentEnabled
        self.sshAgentUseCompatPath = sshAgentUseCompatPath
        self.sshApprovalPolicy = sshApprovalPolicy
        self.autoLockPolicyJSON = autoLockPolicyJSON
    }
}
