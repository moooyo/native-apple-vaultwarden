import Foundation
import VaultBase

// MARK: - Domain Errors

public enum VaultCoreError: Error, LocalizedError, Sendable, Equatable {
    case noAccount
    case locked
    case invalidCredentials
    case reauthenticationRequired
    case twoFactorRequired(TwoFactorChallenge)
    case repromptRequired
    case itemNotFound
    case folderNotFound
    case invalidInput(String)
    case offline
    case network(String)
    case conflict(String)
    case crypto(String)
    case storage(String)
    case securityBridge(SecurityBridgeError)
    case attachmentTooLarge(maximumBytes: Int)
    case cancelled

    public var errorDescription: String? {
        switch self {
        case .noAccount:
            return "No account is signed in."
        case .locked:
            return "Vault is locked. Unlock it to continue."
        case .invalidCredentials:
            return "Incorrect email or master password."
        case .reauthenticationRequired:
            return "Your session expired. Sign in again to reconnect."
        case .twoFactorRequired:
            return "Two-factor authentication is required."
        case .repromptRequired:
            return "Master password confirmation is required for this item."
        case .itemNotFound:
            return "The requested vault item could not be found."
        case .folderNotFound:
            return "The requested folder could not be found."
        case .invalidInput(let msg):
            return msg
        case .offline:
            return "You appear to be offline. Connect to your server to make changes."
        case .network(let msg):
            return msg
        case .conflict(let msg):
            return msg
        case .crypto(let msg):
            return "Cryptographic error: \(msg)"
        case .storage(let msg):
            return "Storage error: \(msg)"
        case .securityBridge(let err):
            return err.localizedDescription
        case .attachmentTooLarge(let maxBytes):
            let mb = max(1, maxBytes / (1024 * 1024))
            return "Attachment exceeds the \(mb) MB limit."
        case .cancelled:
            return "The operation was cancelled."
        }
    }

    public static func map(_ error: Error) -> VaultCoreError {
        if let core = error as? VaultCoreError { return core }
        if error is CancellationError { return .cancelled }
        if let bridge = error as? SecurityBridgeError { return .securityBridge(bridge) }
        if let storage = error as? VaultStorageError { return .storage(storage.localizedDescription) }
        if let crypto = error as? CryptoError { return .crypto(crypto.localizedDescription) }
        if let net = error as? NetworkingError {
            switch net {
            case .offline:
                return .offline
            case .cancelled:
                return .cancelled
            case .unauthorized, .accessTokenUnavailable:
                return .reauthenticationRequired
            case .twoFactorRequired(let providers, let details):
                return .twoFactorRequired(TwoFactorChallenge(providers: providers, details: details))
            case .invalidServerURL, .insecureScheme, .invalidPathComponent:
                return .invalidInput(net.localizedDescription)
            case .httpStatus(let code, let message, _):
                if code == 404 { return .itemNotFound }
                if code == 409 { return .conflict(message ?? "Item was modified on another device. Sync and retry.") }
                return .network(message ?? net.localizedDescription)
            default:
                return .network(net.localizedDescription)
            }
        }
        return .network(LogRedaction.redact(error.localizedDescription))
    }
}

// MARK: - Auth & Account Models

public struct TwoFactorChallenge: Sendable, Equatable {
    public let providers: [TwoFactorProvider]
    public let details: [String: String]

    public init(providers: [TwoFactorProvider], details: [String: String] = [:]) {
        self.providers = providers
        self.details = details
    }

    public var webAuthnChallenge: WebAuthnTwoFactorChallenge? {
        WebAuthnTwoFactorChallenge(fromTwoFactorDetails: details)
    }
}

public struct AccountInfo: Identifiable, Sendable, Equatable, Hashable {
    public let id: String
    public let email: String
    public let name: String?
    public let serverURL: String
    public let identityURL: String?
    public let apiURL: String?
    public let biometricUnlockEnabled: Bool
    public let sessionStatus: AccountSessionStatus
    public let lastSyncDate: Date?
    public let lastRevisionDate: String?

    public init(from stored: StoredAccount) {
        self.id = stored.id
        self.email = stored.email
        self.name = stored.name
        self.serverURL = stored.serverURL
        self.identityURL = stored.identityURL
        self.apiURL = stored.apiURL
        self.biometricUnlockEnabled = stored.biometricUnlockEnabled
        self.sessionStatus = stored.sessionStatus
        self.lastSyncDate = stored.lastSyncDate
        self.lastRevisionDate = stored.lastRevisionDate
    }

    public init(
        id: String,
        email: String,
        name: String? = nil,
        serverURL: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        biometricUnlockEnabled: Bool = false,
        sessionStatus: AccountSessionStatus = .active,
        lastSyncDate: Date? = nil,
        lastRevisionDate: String? = nil
    ) {
        self.id = id
        self.email = email
        self.name = name
        self.serverURL = serverURL
        self.identityURL = identityURL
        self.apiURL = apiURL
        self.biometricUnlockEnabled = biometricUnlockEnabled
        self.sessionStatus = sessionStatus
        self.lastSyncDate = lastSyncDate
        self.lastRevisionDate = lastRevisionDate
    }
}

public struct HomelabNetworkConfig: Sendable, Equatable {
    public var customHeaders: [String: String]

    public var hasCustomConfiguration: Bool { !customHeaders.isEmpty }

    public init(customHeaders: [String: String] = [:]) {
        self.customHeaders = customHeaders
    }
}

// MARK: - Sync & Projection Models

public struct SyncOutcome: Sendable, Equatable {
    public let skippedUnchanged: Bool
    public let cipherCount: Int
    public let folderCount: Int
    public let syncedAt: Date
    public let revisionDate: String?

    public init(
        skippedUnchanged: Bool,
        cipherCount: Int,
        folderCount: Int,
        syncedAt: Date = Date(),
        revisionDate: String? = nil
    ) {
        self.skippedUnchanged = skippedUnchanged
        self.cipherCount = cipherCount
        self.folderCount = folderCount
        self.syncedAt = syncedAt
        self.revisionDate = revisionDate
    }
}

public struct SyncStatus: Sendable, Equatable {
    public let lastSyncDate: Date?
    public let lastRevisionDate: String?
    public let isSyncing: Bool
    public let pendingHeadlessEvents: Int
    public let lastError: String?

    public init(
        lastSyncDate: Date? = nil,
        lastRevisionDate: String? = nil,
        isSyncing: Bool = false,
        pendingHeadlessEvents: Int = 0,
        lastError: String? = nil
    ) {
        self.lastSyncDate = lastSyncDate
        self.lastRevisionDate = lastRevisionDate
        self.isSyncing = isSyncing
        self.pendingHeadlessEvents = pendingHeadlessEvents
        self.lastError = lastError
    }
}

public struct VaultSnapshot: Sendable, Equatable {
    public let revision: UInt64
    public let items: [VaultItemIndex]
    public let folders: [FolderSummary]

    public init(revision: UInt64, items: [VaultItemIndex], folders: [FolderSummary]) {
        self.revision = revision
        self.items = items
        self.folders = folders
    }
}

// MARK: - TOTP, Generator History, Attachments & SSH Status

public struct TOTPCodeSnapshot: Identifiable, Sendable, Equatable, Hashable {
    public var id: String { cipherID }
    public let cipherID: String
    public let name: String
    public let subtitle: String?
    public let reprompt: Int
    /// Nil when `reprompt != 0` and caller did not verify master password.
    public let code: String?
    public let period: Int
    public let remainingSeconds: Int
    public let expirationDate: Date

    public init(
        cipherID: String,
        name: String,
        subtitle: String?,
        reprompt: Int,
        code: String?,
        period: Int,
        remainingSeconds: Int,
        expirationDate: Date
    ) {
        self.cipherID = cipherID
        self.name = name
        self.subtitle = subtitle
        self.reprompt = reprompt
        self.code = code
        self.period = period
        self.remainingSeconds = remainingSeconds
        self.expirationDate = expirationDate
    }
}

public struct GeneratorHistoryItem: Identifiable, Sendable, Equatable, Hashable {
    public let id: String
    public let value: String
    public let createdAt: Date

    public init(id: String, value: String, createdAt: Date) {
        self.id = id
        self.value = value
        self.createdAt = createdAt
    }
}

public struct DownloadedAttachment: Sendable, Equatable {
    public let fileName: String
    public let data: Data

    public init(fileName: String, data: Data) {
        self.fileName = fileName
        self.data = data
    }
}

public struct SSHAgentStatus: Sendable, Equatable {
    public let enabled: Bool
    public let running: Bool
    public let socketPath: String
    public let identityCount: Int
    public let approvalPolicy: SSHApprovalPolicyPreference
    public let errorMessage: String?

    public init(
        enabled: Bool = false,
        running: Bool = false,
        socketPath: String = "",
        identityCount: Int = 0,
        approvalPolicy: SSHApprovalPolicyPreference = .cache15Minutes,
        errorMessage: String? = nil
    ) {
        self.enabled = enabled
        self.running = running
        self.socketPath = socketPath
        self.identityCount = identityCount
        self.approvalPolicy = approvalPolicy
        self.errorMessage = errorMessage
    }
}

public enum VaultEvent: Sendable, Equatable {
    case sessionChanged
    case vaultChanged
    case policyChanged(CorePolicySnapshot)
    case syncCompleted(SyncOutcome)
}
