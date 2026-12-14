import Foundation
import VaultPrimitives

// MARK: - Narrow Feature Capabilities (Package G)

/// Narrow event-stream capability for feature models that observe lifecycle and vault changes
/// without requiring authentication or session-mutation authority.
public protocol VaultEventServicing: Sendable {
    func events() async -> AsyncStream<VaultSessionEvent>
}

/// Narrow capability bundle required by `SyncStatusViewModel`.
/// Never grants item decryption, Send, transfer, audit, or SSH agent access.
public struct SyncStatusCapabilities: Sendable {
    public let sync: any VaultSyncServicing
    public let eventStream: (@Sendable () async -> AsyncStream<VaultSessionEvent>)?
    public let statusSampler: (any SyncStatusSamplingServicing)?
    public let projectionHealth: (any ProjectionHealthServicing)?
    public let fileUploadRecovery: (any FileUploadRecoveryServicing)?
    public let searchRecovery: (any SearchRecoveryServicing)?
    /// Sources explicitly designated as not applicable by the composition root.
    /// A missing runtime service for any source NOT listed here is treated as unavailable,
    /// never as proof of success.
    public let unsupportedSources: Set<SyncStatusSource>

    public init(
        sync: any VaultSyncServicing,
        events: (any VaultEventServicing)? = nil,
        statusSampler: (any SyncStatusSamplingServicing)? = nil,
        projectionHealth: (any ProjectionHealthServicing)? = nil,
        fileUploadRecovery: (any FileUploadRecoveryServicing)? = nil,
        searchRecovery: (any SearchRecoveryServicing)? = nil,
        unsupportedSources: Set<SyncStatusSource> = []
    ) {
        self.sync = sync
        if let events {
            self.eventStream = { await events.events() }
        } else if let eventService = sync as? any VaultEventServicing {
            self.eventStream = { await eventService.events() }
        } else if let sessionService = sync as? any VaultSessionServicing {
            self.eventStream = { await sessionService.events() }
        } else {
            self.eventStream = nil
        }
        self.statusSampler = statusSampler ?? (sync as? any SyncStatusSamplingServicing)
        self.projectionHealth = projectionHealth ?? (sync as? any ProjectionHealthServicing)
        self.fileUploadRecovery = fileUploadRecovery ?? (sync as? any FileUploadRecoveryServicing)
        self.searchRecovery = searchRecovery ?? (sync as? any SearchRecoveryServicing)
        self.unsupportedSources = unsupportedSources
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

public extension VaultListServicing {
    func cloneCipher(
        accountID: String,
        cipherID: String,
        repromptPassword: String? = nil
    ) async throws -> CipherSummary {
        _ = (accountID, cipherID, repromptPassword)
        throw VaultCoreError.invalidInput("Cloning items is unavailable.")
    }
}

/// Adapts any `VaultItemServicing` to `VaultListServicing` without exposing unrelated item operations.
public struct VaultItemListServiceAdapter: VaultListServicing {
    private let items: any VaultItemServicing

    public init(items: any VaultItemServicing) {
        self.items = items
    }

    public func vaultOverview(accountID: String) async throws -> VaultOverview {
        try await items.vaultOverview(accountID: accountID)
    }

    public func querySummaries(
        accountID: String,
        request: SummaryQueryRequest
    ) async throws -> SummaryPageResponse {
        try await items.querySummaries(accountID: accountID, request: request)
    }

    public func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView {
        try await items.cipherDetail(accountID: accountID, cipherID: cipherID)
    }

    public func patchCipher(accountID: String, patch: CipherPatch) async throws -> CipherSummary {
        try await items.patchCipher(accountID: accountID, patch: patch)
    }

    public func cloneCipher(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherSummary {
        try await items.cloneCipher(
            accountID: accountID,
            cipherID: cipherID,
            repromptPassword: repromptPassword
        )
    }

    public func trashCipher(accountID: String, cipherID: String) async throws {
        try await items.trashCipher(accountID: accountID, cipherID: cipherID)
    }

    public func restoreCipher(accountID: String, cipherID: String) async throws {
        try await items.restoreCipher(accountID: accountID, cipherID: cipherID)
    }

    public func archiveCipher(accountID: String, cipherID: String) async throws {
        try await items.archiveCipher(accountID: accountID, cipherID: cipherID)
    }

    public func unarchiveCipher(accountID: String, cipherID: String) async throws {
        try await items.unarchiveCipher(accountID: accountID, cipherID: cipherID)
    }

    public func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {
        try await items.permanentlyDeleteCipher(accountID: accountID, cipherID: cipherID)
    }

    public func emptyTrash(accountID: String) async throws -> Int {
        try await items.emptyTrash(accountID: accountID)
    }

    public func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        try await items.createFolder(accountID: accountID, name: name)
    }

    public func renameFolder(
        accountID: String,
        folderID: String,
        name: String
    ) async throws -> FolderSummary {
        try await items.renameFolder(accountID: accountID, folderID: folderID, name: name)
    }

    public func deleteFolder(accountID: String, folderID: String) async throws {
        try await items.deleteFolder(accountID: accountID, folderID: folderID)
    }
}

/// Narrow capability bundle required by `VaultListViewModel`.
public struct VaultListCapabilities: Sendable {
    public let list: any VaultListServicing
    public let searchRecovery: (any SearchRecoveryServicing)?

    public init(
        list: any VaultListServicing,
        searchRecovery: (any SearchRecoveryServicing)? = nil
    ) {
        self.list = list
        self.searchRecovery = searchRecovery ?? (list as? any SearchRecoveryServicing)
    }

    public init(
        items: any VaultItemServicing,
        searchRecovery: (any SearchRecoveryServicing)? = nil
    ) {
        if let existing = items as? any VaultListServicing {
            self.list = existing
        } else {
            self.list = VaultItemListServiceAdapter(items: items)
        }
        self.searchRecovery = searchRecovery ?? (items as? any SearchRecoveryServicing)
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

public extension ItemEditorServicing {
    func updateCipherCollections(
        accountID: String,
        cipherID: String,
        collectionIDs: [String],
        repromptPassword: String? = nil
    ) async throws -> CipherSummary {
        _ = (accountID, cipherID, collectionIDs, repromptPassword)
        throw VaultCoreError.invalidInput("Updating organization collections is unavailable.")
    }
}

/// Adapts `VaultItemServicing` to `ItemEditorServicing`.
public struct VaultItemEditorServiceAdapter: ItemEditorServicing {
    private let items: any VaultItemServicing

    public init(items: any VaultItemServicing) {
        self.items = items
    }

    public func createCipher(accountID: String, draft: CipherCreateInput) async throws -> CipherSummary {
        try await items.createCipher(accountID: accountID, draft: draft)
    }

    public func patchCipher(accountID: String, patch: CipherPatch) async throws -> CipherSummary {
        try await items.patchCipher(accountID: accountID, patch: patch)
    }

    public func updateCipherCollections(
        accountID: String,
        cipherID: String,
        collectionIDs: [String],
        repromptPassword: String?
    ) async throws -> CipherSummary {
        try await items.updateCipherCollections(
            accountID: accountID,
            cipherID: cipherID,
            collectionIDs: collectionIDs,
            repromptPassword: repromptPassword
        )
    }

    public func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView {
        try await items.cipherDetail(accountID: accountID, cipherID: cipherID)
    }
}

/// Narrow TOTP authenticator capability required by `CodesViewModel`.
public protocol CodesServicing: Sendable {
    func querySummaries(accountID: String, request: SummaryQueryRequest) async throws -> SummaryPageResponse
    func activeTOTPCodes(accountID: String, at: Date) async throws -> [TOTPCodeSnapshot]
}

/// Adapts `VaultItemServicing` to `CodesServicing`.
public struct VaultCodesServiceAdapter: CodesServicing {
    private let items: any VaultItemServicing

    public init(items: any VaultItemServicing) {
        self.items = items
    }

    public func querySummaries(
        accountID: String,
        request: SummaryQueryRequest
    ) async throws -> SummaryPageResponse {
        try await items.querySummaries(accountID: accountID, request: request)
    }

    public func activeTOTPCodes(accountID: String, at: Date) async throws -> [TOTPCodeSnapshot] {
        try await items.activeTOTPCodes(accountID: accountID, at: at)
    }
}

/// Narrow security-audit capability required by `AuditViewModel`.
public protocol VaultAuditServicing: Sendable {
    func healthReport(accountID: String) async throws -> VaultHealthReport
    func upgradeLegacyCipherKeys(accountID: String) async throws -> CipherKeyUpgradeSummary
    func checkVaultBreaches(accountID: String) async throws -> VaultBreachReport
}

public extension VaultAuditServicing {
    func checkVaultBreaches(accountID: String) async throws -> VaultBreachReport {
        _ = accountID
        throw VaultCoreError.invalidInput("Breach check is unavailable.")
    }
}

/// Adapts `VaultToolsServicing` to `VaultAuditServicing`.
public struct VaultToolsAuditServiceAdapter: VaultAuditServicing {
    private let tools: any VaultToolsServicing

    public init(tools: any VaultToolsServicing) {
        self.tools = tools
    }

    public func healthReport(accountID: String) async throws -> VaultHealthReport {
        try await tools.healthReport(accountID: accountID)
    }

    public func upgradeLegacyCipherKeys(accountID: String) async throws -> CipherKeyUpgradeSummary {
        try await tools.upgradeLegacyCipherKeys(accountID: accountID)
    }

    public func checkVaultBreaches(accountID: String) async throws -> VaultBreachReport {
        try await tools.checkVaultBreaches(accountID: accountID)
    }
}

/// Narrow encrypted generator-history capability required by `GeneratorViewModel`.
public protocol GeneratorHistoryServicing: Sendable {
    func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem]
    func recordGeneratedSecret(accountID: String, value: String) async throws
    func clearGeneratorHistory(accountID: String) async throws
}

/// Adapts `VaultToolsServicing` to `GeneratorHistoryServicing`.
public struct VaultGeneratorHistoryServiceAdapter: GeneratorHistoryServicing {
    private let tools: any VaultToolsServicing

    public init(tools: any VaultToolsServicing) {
        self.tools = tools
    }

    public func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem] {
        try await tools.generatorHistory(accountID: accountID)
    }

    public func recordGeneratedSecret(accountID: String, value: String) async throws {
        try await tools.recordGeneratedSecret(accountID: accountID, value: value)
    }

    public func clearGeneratorHistory(accountID: String) async throws {
        try await tools.clearGeneratorHistory(accountID: accountID)
    }
}

/// Narrow unlock capability required by `UnlockViewModel`.
public protocol VaultUnlockServicing: Sendable {
    func unlockWithMasterPassword(accountID: String, password: String) async throws -> AccountInfo
    func unlockWithBiometrics(accountID: String, reason: String) async throws -> AccountInfo
}

/// Adapts `VaultSessionServicing` to `VaultUnlockServicing`.
public struct VaultSessionUnlockServiceAdapter: VaultUnlockServicing {
    private let session: any VaultSessionServicing

    public init(session: any VaultSessionServicing) {
        self.session = session
    }

    public func unlockWithMasterPassword(accountID: String, password: String) async throws -> AccountInfo {
        try await session.unlockWithMasterPassword(accountID: accountID, password: password)
    }

    public func unlockWithBiometrics(accountID: String, reason: String) async throws -> AccountInfo {
        try await session.unlockWithBiometrics(accountID: accountID, reason: reason)
    }
}

/// Narrow single-item password breach-check capability used optionally by `ItemDetailViewModel`.
public protocol PasswordBreachCheckingServicing: Sendable {
    func checkCipherPasswordBreach(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> PasswordBreachCheckResult
}

/// Adapts `VaultToolsServicing` to `PasswordBreachCheckingServicing`.
public struct VaultPasswordBreachCheckAdapter: PasswordBreachCheckingServicing {
    private let tools: any VaultToolsServicing

    public init(tools: any VaultToolsServicing) {
        self.tools = tools
    }

    public func checkCipherPasswordBreach(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> PasswordBreachCheckResult {
        try await tools.checkCipherPasswordBreach(
            accountID: accountID,
            cipherID: cipherID,
            repromptPassword: repromptPassword
        )
    }
}
