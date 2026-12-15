import Foundation
import VaultPrimitives

// MARK: - Narrow Feature Capabilities

/// Narrow event-stream capability for feature models that observe lifecycle and vault changes
/// without requiring authentication or session-mutation authority.
public protocol VaultEventServicing: Sendable {
    func events() async -> AsyncStream<VaultSessionEvent>
}

/// Narrow capability bundle required by `SyncStatusViewModel`.
public struct SyncStatusCapabilities: Sendable {
    public let sync: any VaultSyncServicing
    public let eventStream: (@Sendable () async -> AsyncStream<VaultSessionEvent>)?

    public init(
        sync: any VaultSyncServicing,
        events: (any VaultEventServicing)? = nil
    ) {
        self.sync = sync
        if let events {
            self.eventStream = { await events.events() }
        } else if let eventService = sync as? any VaultEventServicing {
            self.eventStream = { await eventService.events() }
        } else {
            self.eventStream = nil
        }
    }
}

/// Narrow summary-browsing and list-mutation capability required by `VaultListViewModel`.
/// Excludes secret reveal, edit-draft decryption, TOTP generation, attachments, sync, Send,
/// session management, tools, and SSH agent access.
public protocol VaultListServicing: Sendable {
    func vaultOverview(accountID: String) async throws -> VaultOverview
    func querySummaries(accountID: String, request: SummaryQueryRequest) async throws -> SummaryPageResponse
    func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView
    func patchCipher(accountID: String, patch: CipherPatch) async throws -> CipherSummary
    func cloneCipher(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherSummary
    func trashCipher(accountID: String, cipherID: String) async throws
    func restoreCipher(accountID: String, cipherID: String) async throws
    func archiveCipher(accountID: String, cipherID: String) async throws
    func unarchiveCipher(accountID: String, cipherID: String) async throws
    func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws
    func emptyTrash(accountID: String) async throws -> Int
    func createFolder(accountID: String, name: String) async throws -> FolderSummary
    func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary
    func deleteFolder(accountID: String, folderID: String) async throws
}

/// Narrow capability bundle required by `VaultListViewModel`.
public struct VaultListCapabilities: Sendable {
    public let list: any VaultListServicing

    public init(list: any VaultListServicing) {
        self.list = list
    }

    public init(items: any VaultItemServicing) {
        self.list = items
    }
}

/// Narrow cipher creation and patch capability required by `ItemEditViewModel`.
public protocol ItemEditorServicing: Sendable {
    func createCipher(accountID: String, draft: CipherCreateInput) async throws -> CipherSummary
    func patchCipher(accountID: String, patch: CipherPatch) async throws -> CipherSummary
    func updateCipherCollections(
        accountID: String,
        cipherID: String,
        collectionIDs: [String],
        repromptPassword: String?
    ) async throws -> CipherSummary
    func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView
}

/// Narrow TOTP authenticator capability required by `CodesViewModel`.
public protocol CodesServicing: Sendable {
    func querySummaries(accountID: String, request: SummaryQueryRequest) async throws -> SummaryPageResponse
    func activeTOTPCodes(accountID: String, at: Date) async throws -> [TOTPCodeSnapshot]
}

/// Narrow encrypted generator-history capability required by `GeneratorViewModel`.
public protocol GeneratorHistoryServicing: Sendable {
    func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem]
    func recordGeneratedSecret(accountID: String, value: String) async throws
    func clearGeneratorHistory(accountID: String) async throws
}

/// Narrow unlock capability required by `UnlockViewModel`.
public protocol VaultUnlockServicing: Sendable {
    func unlockWithMasterPassword(accountID: String, password: String) async throws -> AccountInfo
    func unlockWithBiometrics(accountID: String, reason: String) async throws -> AccountInfo
}
