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
        case .noAccount: return "No account is signed in."
        case .locked: return "Vault is locked. Unlock it to continue."
        case .invalidCredentials: return "Incorrect email or master password."
        case .reauthenticationRequired: return "Your session expired. Sign in again to reconnect."
        case .twoFactorRequired: return "Two-factor authentication is required."
        case .repromptRequired: return "Master password confirmation is required for this item."
        case .itemNotFound: return "The requested vault item could not be found."
        case .invalidInput(let msg): return msg
        case .offline: return "You appear to be offline. Connect to your server to make changes."
        case .network(let msg): return msg
        case .conflict(let msg): return msg
        case .crypto(let msg): return "Cryptographic error: \(msg)"
        case .storage(let msg): return "Storage error: \(msg)"
        case .securityBridge(let err): return err.localizedDescription
        case .attachmentTooLarge(let maxBytes):
            return "Attachment exceeds the \(max(1, maxBytes / (1024 * 1024))) MB limit."
        case .cancelled: return "The operation was cancelled."
        }
    }

    public static func map(_ error: Error, maximumAttachmentBytes: Int = 100 * 1024 * 1024) -> VaultCoreError {
        if let core = error as? VaultCoreError { return core }
        if error is CancellationError { return .cancelled }
        if let cocoa = error as? CocoaError, cocoa.code == .fileReadTooLarge {
            return .attachmentTooLarge(maximumBytes: maximumAttachmentBytes)
        }
        if let importError = error as? VaultImportError {
            return .invalidInput(importError.localizedDescription)
        }
        if let bridge = error as? SecurityBridgeError { return .securityBridge(bridge) }
        if let storage = error as? VaultStorageError { return .storage(storage.localizedDescription) }
        if let crypto = error as? CryptoError {
            if case .keyErased = crypto { return .locked }
            return .crypto(crypto.localizedDescription)
        }
        if let net = error as? NetworkingError {
            switch net {
            case .offline: return .offline
            case .cancelled: return .cancelled
            case .unauthorized, .accessTokenUnavailable: return .reauthenticationRequired
            case .twoFactorRequired(let providers, let webAuthn):
                return .twoFactorRequired(TwoFactorChallenge(providers: providers, webAuthnChallenge: webAuthn))
            case .invalidServerURL, .insecureScheme, .invalidPathComponent:
                return .invalidInput(net.localizedDescription)
            case .responseTooLarge(let maxBytes):
                return .attachmentTooLarge(maximumBytes: maxBytes)
            case .httpStatus(let code, let message):
                let redacted = message.map(LogRedaction.redact)
                if code == 404 { return .itemNotFound }
                if code == 409 { return .conflict(redacted ?? "Item was modified on another device. Sync and retry.") }
                return .network(redacted ?? net.localizedDescription)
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
    public let webAuthnChallenge: WebAuthnTwoFactorChallenge?

    public init(
        providers: [TwoFactorProvider],
        webAuthnChallenge: WebAuthnTwoFactorChallenge? = nil
    ) {
        self.providers = providers
        self.webAuthnChallenge = webAuthnChallenge
    }
}

public struct AccountInfo: Identifiable, Sendable, Equatable, Hashable {
    public let id: String
    public let email: String
    public let name: String?
    public let serverURL: String
    public let kdfConfig: KdfParameters
    public let biometricUnlockEnabled: Bool
    public let sessionStatus: AccountSessionStatus
    public let lastSyncDate: Date?
    public let lastRevisionDate: String?

    public init(from stored: StoredAccount) {
        self.id = stored.id
        self.email = stored.email
        self.name = stored.name
        self.serverURL = stored.serverURL
        self.kdfConfig = stored.kdfConfig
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
        kdfConfig: KdfParameters = .pbkdf2(iterations: 600_000),
        biometricUnlockEnabled: Bool = false,
        sessionStatus: AccountSessionStatus = .active,
        lastSyncDate: Date? = nil,
        lastRevisionDate: String? = nil
    ) {
        self.id = id
        self.email = email
        self.name = name
        self.serverURL = serverURL
        self.kdfConfig = kdfConfig
        self.biometricUnlockEnabled = biometricUnlockEnabled
        self.sessionStatus = sessionStatus
        self.lastSyncDate = lastSyncDate
        self.lastRevisionDate = lastRevisionDate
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
    public let lastError: String?

    public init(
        lastSyncDate: Date? = nil,
        lastRevisionDate: String? = nil,
        isSyncing: Bool = false,
        lastError: String? = nil
    ) {
        self.lastSyncDate = lastSyncDate
        self.lastRevisionDate = lastRevisionDate
        self.isSyncing = isSyncing
        self.lastError = lastError
    }
}

public struct VaultSnapshot: Sendable, Equatable {
    public let revision: UInt64
    public let items: [VaultItemIndex]
    public let folders: [FolderSummary]
    public let sends: [SendSummary]

    public init(
        revision: UInt64,
        items: [VaultItemIndex],
        folders: [FolderSummary],
        sends: [SendSummary] = []
    ) {
        self.revision = revision
        self.items = items
        self.folders = folders
        self.sends = sends
    }
}

public struct ImportOutcome: Sendable, Equatable {
    public let importedCount: Int
    public let createdFolderCount: Int

    public init(importedCount: Int, createdFolderCount: Int) {
        self.importedCount = importedCount
        self.createdFolderCount = createdFolderCount
    }
}

public struct ExportArtifact: Sendable, Equatable {
    public let data: Data
    public let suggestedFilename: String

    public init(data: Data, suggestedFilename: String) {
        self.data = data
        self.suggestedFilename = suggestedFilename
    }
}

public enum ImportTargetFolder: Sendable, Equatable, Hashable {
    case preserveOriginal
    case existing(id: String)
    case createNew(name: String)
}

// MARK: - TOTP, Generator History, Attachments & SSH Status

public struct TOTPCodeSnapshot: Identifiable, Sendable, Equatable, Hashable {
    public var id: String { cipherID }
    public let cipherID: String
    public let name: String
    public let subtitle: String?
    public let primaryWebsiteHost: String?
    public let primaryWebsiteURL: String?
    public let reprompt: Int
    public let code: String?
    public let nextCode: String?
    public let period: Int
    public let remainingSeconds: Int
    public let expirationDate: Date
    public let lastUsedDate: Date?

    public init(
        cipherID: String,
        name: String,
        subtitle: String?,
        primaryWebsiteHost: String? = nil,
        primaryWebsiteURL: String? = nil,
        reprompt: Int,
        code: String?,
        nextCode: String? = nil,
        period: Int,
        remainingSeconds: Int,
        expirationDate: Date,
        lastUsedDate: Date? = nil
    ) {
        self.cipherID = cipherID
        self.name = name
        self.subtitle = subtitle
        self.primaryWebsiteHost = primaryWebsiteHost
        self.primaryWebsiteURL = primaryWebsiteURL
        self.reprompt = reprompt
        self.code = code
        self.nextCode = nextCode
        self.period = period
        self.remainingSeconds = remainingSeconds
        self.expirationDate = expirationDate
        self.lastUsedDate = lastUsedDate
    }
}

public struct GeneratorHistoryItem: Identifiable, Sendable, Equatable, Hashable {
    public let id: String
    public let value: String
    public let createdAt: Date
    public let mode: String?

    public init(id: String, value: String, createdAt: Date, mode: String? = nil) {
        self.id = id
        self.value = value
        self.createdAt = createdAt
        self.mode = mode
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
    public let bitwardenCompatEnabled: Bool
    public let bitwardenCompatRunning: Bool
    public let bitwardenCompatSocketPath: String
    public let bitwardenCompatConflict: Bool
    public let identityCount: Int
    public let approvalPolicy: SSHApprovalPolicyPreference
    public let errorMessage: String?

    public init(
        enabled: Bool = false,
        running: Bool = false,
        socketPath: String = "",
        bitwardenCompatEnabled: Bool = false,
        bitwardenCompatRunning: Bool = false,
        bitwardenCompatSocketPath: String = "",
        bitwardenCompatConflict: Bool = false,
        identityCount: Int = 0,
        approvalPolicy: SSHApprovalPolicyPreference = .cache15Minutes,
        errorMessage: String? = nil
    ) {
        self.enabled = enabled
        self.running = running
        self.socketPath = socketPath
        self.bitwardenCompatEnabled = bitwardenCompatEnabled
        self.bitwardenCompatRunning = bitwardenCompatRunning
        self.bitwardenCompatSocketPath = bitwardenCompatSocketPath
        self.bitwardenCompatConflict = bitwardenCompatConflict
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
