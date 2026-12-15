import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

// MARK: - Unified Reprompt Action, Folder Dialog, Destructive Confirmation & New Item Defaults

/// Unified master-password reprompt action covering all protected item operations across
/// macOS and iOS/iPadOS host shells.
public enum WorkspaceRepromptAction: Identifiable, Sendable, Equatable {
    case copySecret(
        id: UUID = UUID(),
        accountID: String,
        cipherID: String,
        field: SecretFieldKind,
        context: String,
        toastMessage: String
    )
    case revealSecret(
        id: UUID = UUID(),
        accountID: String,
        cipherID: String,
        field: SecretFieldKind
    )
    case editCipher(
        id: UUID = UUID(),
        accountID: String,
        cipherID: String
    )
    case cloneCipher(
        id: UUID = UUID(),
        accountID: String,
        cipherID: String
    )
    case deletePasskey(
        id: UUID = UUID(),
        accountID: String,
        cipherID: String,
        credentialID: String
    )
    case uploadAttachment(
        id: UUID = UUID(),
        accountID: String,
        cipherID: String,
        fileURL: URL,
        fileName: String?
    )
    case downloadAttachment(
        id: UUID = UUID(),
        accountID: String,
        cipherID: String,
        attachmentID: String,
        fileName: String
    )
    case deleteAttachment(
        id: UUID = UUID(),
        accountID: String,
        cipherID: String,
        attachmentID: String
    )

    public var id: UUID {
        switch self {
        case .copySecret(let id, _, _, _, _, _),
             .revealSecret(let id, _, _, _),
             .editCipher(let id, _, _),
             .cloneCipher(let id, _, _),
             .deletePasskey(let id, _, _, _),
             .uploadAttachment(let id, _, _, _, _),
             .downloadAttachment(let id, _, _, _, _),
             .deleteAttachment(let id, _, _, _):
            return id
        }
    }
}

/// Folder management dialog state shared across macOS & iOS/iPadOS workspaces.
public enum WorkspaceFolderDialog: Identifiable, Sendable, Equatable {
    case create
    case rename(FolderSummary)
    case delete(FolderSummary)

    public var id: String {
        switch self {
        case .create:
            return "create"
        case .rename(let folder):
            return "rename:\(folder.id)"
        case .delete(let folder):
            return "delete:\(folder.id)"
        }
    }
}

/// Destructive trash/delete confirmation state shared across macOS & iOS/iPadOS workspaces.
public enum WorkspaceDestructiveConfirmation: Identifiable, Sendable, Equatable {
    case emptyTrash
    case permanentlyDeleteCipher(id: String)
    case bulkPermanentlyDelete(ids: Set<String>)

    public var id: String {
        switch self {
        case .emptyTrash:
            return "emptyTrash"
        case .permanentlyDeleteCipher(let cipherID):
            return "delete:\(cipherID)"
        case .bulkPermanentlyDelete(let ids):
            return "bulkDelete:\(ids.sorted().joined(separator: ","))"
        }
    }
}

/// Resolved defaults for creating a new vault item given the active workspace filter/navigation state.
public struct NewItemDefaults: Sendable, Equatable {
    public let type: CipherType
    public let folderID: String?
    public let organizationID: String?
    public let collectionIDs: [String]

    public init(
        type: CipherType = .login,
        folderID: String? = nil,
        organizationID: String? = nil,
        collectionIDs: [String] = []
    ) {
        self.type = type
        self.folderID = folderID
        self.organizationID = organizationID
        self.collectionIDs = collectionIDs
    }

    @MainActor
    public static func resolve(
        from vaultListModel: VaultListViewModel,
        overview: VaultOverviewStore? = nil,
        preferredType: CipherType? = nil
    ) -> NewItemDefaults {
        let collections = overview?.collections.isEmpty == false
            ? (overview?.collections ?? vaultListModel.collections)
            : vaultListModel.collections
        return resolve(
            typeFilter: vaultListModel.typeFilter,
            folderFilter: vaultListModel.folderFilter,
            organizationFilter: vaultListModel.organizationFilter,
            collectionFilter: vaultListModel.collectionFilter,
            collections: collections,
            preferredType: preferredType
        )
    }

    public static func resolve(
        typeFilter: CipherType? = nil,
        folderFilter: String? = nil,
        organizationFilter: String? = nil,
        collectionFilter: String? = nil,
        collections: [CollectionSummary] = [],
        preferredType: CipherType? = nil
    ) -> NewItemDefaults {
        if let collectionID = collectionFilter {
            if let collection = collections.first(where: { $0.id == collectionID }), !collection.readOnly {
                return NewItemDefaults(
                    type: preferredType ?? .login,
                    folderID: nil,
                    organizationID: collection.organizationID,
                    collectionIDs: [collection.id]
                )
            }
            return NewItemDefaults(type: preferredType ?? .login)
        }

        if let organizationID = organizationFilter {
            let writable = collections.first(where: { $0.organizationID == organizationID && !$0.readOnly })
            return NewItemDefaults(
                type: preferredType ?? .login,
                folderID: nil,
                organizationID: organizationID,
                collectionIDs: writable.map { [$0.id] } ?? []
            )
        }

        if let folderID = folderFilter {
            return NewItemDefaults(
                type: preferredType ?? .login,
                folderID: folderID
            )
        }

        return NewItemDefaults(
            type: preferredType ?? typeFilter ?? .login
        )
    }
}

// MARK: - Shared Workspace Command Coordinator

/// Unified cross-platform command coordinator owned by macOS (`MacAppState`) and iOS/iPadOS
/// (`IOSUnlockedWorkspace`) host shells.
///
/// Centralizes:
/// - `⌘L` lock semantics (clear owned clipboard + platform hook + `lockAll()`).
/// - Manual sync semantics (drain AutoFill handoffs BEFORE `sync`, then standardized toast).
/// - Unified master-password reprompt flow (`WorkspaceRepromptAction`).
/// - Shared folder create/rename/delete dialogs and empty-trash / permanent-delete confirmations.
@MainActor
@Observable
public final class WorkspaceCommandCoordinator {
    public let core: any VaultCoreServicing
    public let sessionModel: AppSessionViewModel
    public let settingsModel: SettingsViewModel
    public let syncModel: SyncStatusViewModel
    public let vaultListModel: VaultListViewModel
    public let toastCoordinator: VaultToastCoordinator
    public let platformBridge: any PlatformBridge

    public var pendingRepromptAction: WorkspaceRepromptAction?
    public var activeFolderDialog: WorkspaceFolderDialog?
    public var folderDialogName: String = ""
    public var destructiveConfirmation: WorkspaceDestructiveConfirmation?

    // MARK: - Platform Hooks

    @ObservationIgnored public var localeProvider: (@MainActor () -> Locale?)?
    @ObservationIgnored public var onEditDraftLoaded: (@MainActor (_ draft: CipherEditDraft, _ repromptPassword: String?) -> Void)?
    @ObservationIgnored public var onCipherCloned: (@MainActor (CipherSummary) -> Void)?
    @ObservationIgnored public var onSecretCopied: (@MainActor () -> Void)?
    @ObservationIgnored public var onSecretRevealed: (@MainActor (_ cipherID: String, _ field: SecretFieldKind, _ value: String) -> Void)?
    @ObservationIgnored public var onDetailUpdated: (@MainActor (CipherDetailView) -> Void)?
    @ObservationIgnored public var onAttachmentDownloaded: (@MainActor (DownloadedAttachment) async -> Void)?
    @ObservationIgnored public var onFolderDeleted: (@MainActor (_ folderID: String) -> Void)?
    @ObservationIgnored public var onCipherPermanentlyDeleted: (@MainActor (_ cipherIDs: Set<String>) -> Void)?
    @ObservationIgnored public var onTrashEmptied: (@MainActor () -> Void)?

    public init(
        core: any VaultCoreServicing,
        sessionModel: AppSessionViewModel,
        settingsModel: SettingsViewModel,
        syncModel: SyncStatusViewModel,
        vaultListModel: VaultListViewModel,
        toastCoordinator: VaultToastCoordinator,
        platformBridge: any PlatformBridge
    ) {
        self.core = core
        self.sessionModel = sessionModel
        self.settingsModel = settingsModel
        self.syncModel = syncModel
        self.vaultListModel = vaultListModel
        self.toastCoordinator = toastCoordinator
        self.platformBridge = platformBridge
    }

    // MARK: - Unified Lock & Sync Commands

    /// Unified `⌘L` vault lock: clears owned clipboard, runs optional platform hook (e.g. macOS
    /// `makeFirstResponder(nil)`), and calls `sessionModel.lockAll()`.
    public func lockVault(beforeLock: (@MainActor () -> Void)? = nil) async {
        platformBridge.clearClipboardIfOwned()
        beforeLock?()
        await sessionModel.lockAll()
    }

    /// Unified manual sync (`⌘R` / toolbar): drains staged AutoFill handoffs BEFORE syncing and
    /// surfaces standardized `"Synced"` / `"Sync needs attention"` feedback.
    public func syncVault(accountID: String, forceFullSync: Bool = false) async {
        do {
            _ = try? await syncModel.drainPasskeyHandoffs(
                accountID: accountID,
                queueSyncAfterImport: false
            )
            _ = try await syncModel.sync(accountID: accountID, forceFullSync: forceFullSync)
            if syncModel.statusReport.needsAttention {
                showToast(localized("Sync needs attention"))
            } else {
                showToast(localized("Synced"))
            }
        } catch {
            showToast(error.localizedDescription)
        }
    }

    // MARK: - Copy, Edit & Clone with Unified Reprompt

    private func isSessionActive(accountID: String, generation: UUID) -> Bool {
        guard sessionModel.contentGeneration == generation,
              case .unlocked(let current) = sessionModel.phase,
              current.id == accountID else {
            return false
        }
        return true
    }

    public func copyUsername(
        accountID: String,
        cipherID: String,
        context: String = "command.username"
    ) async {
        let generation = sessionModel.contentGeneration
        guard isSessionActive(accountID: accountID, generation: generation) else { return }
        if let detail = try? await core.cipherDetail(accountID: accountID, cipherID: cipherID),
           let username = detail.login?.username,
           !username.isEmpty {
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            platformBridge.copySecret(username, lifetime: settingsModel.clipboardLifetime.timeInterval)
            try? await core.recordUse(accountID: accountID, cipherID: cipherID, context: context)
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            onSecretCopied?()
            showToast(localized("Copied username"))
        }
    }

    public func copyTOTP(
        accountID: String,
        cipherID: String,
        context: String = "command.totp"
    ) async {
        let generation = sessionModel.contentGeneration
        guard isSessionActive(accountID: accountID, generation: generation) else { return }
        do {
            let snapshot = try await core.totpCode(accountID: accountID, cipherID: cipherID, at: Date())
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            platformBridge.copySecret(snapshot.code, lifetime: settingsModel.clipboardLifetime.timeInterval)
            try? await core.recordUse(accountID: accountID, cipherID: cipherID, context: context)
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            onSecretCopied?()
            showToast(localized("Copied verification code"))
        } catch {
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            showToast(error.localizedDescription)
        }
    }

    public func requestCopySecret(
        accountID: String,
        cipherID: String,
        reprompt: Int,
        field: SecretFieldKind,
        context: String,
        toastMessage: String
    ) {
        if reprompt != 0 {
            pendingRepromptAction = .copySecret(
                accountID: accountID,
                cipherID: cipherID,
                field: field,
                context: context,
                toastMessage: toastMessage
            )
            return
        }
        let generation = sessionModel.contentGeneration
        Task { @MainActor in
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            do {
                let secret = try await core.revealSecret(
                    accountID: accountID,
                    cipherID: cipherID,
                    field: field
                )
                guard isSessionActive(accountID: accountID, generation: generation) else { return }
                platformBridge.copySecret(secret, lifetime: settingsModel.clipboardLifetime.timeInterval)
                try? await core.recordUse(accountID: accountID, cipherID: cipherID, context: context)
                guard isSessionActive(accountID: accountID, generation: generation) else { return }
                onSecretCopied?()
                showToast(toastMessage)
            } catch {
                guard isSessionActive(accountID: accountID, generation: generation) else { return }
                showToast(error.localizedDescription)
            }
        }
    }

    public func requestEditCipher(
        accountID: String,
        summary: CipherSummary,
        canEdit: Bool = true
    ) {
        guard !summary.isTrashed, canEdit else { return }
        if summary.reprompt != 0 {
            pendingRepromptAction = .editCipher(accountID: accountID, cipherID: summary.id)
            return
        }
        let generation = sessionModel.contentGeneration
        Task { @MainActor in
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            do {
                let detail = try await core.cipherDetail(accountID: accountID, cipherID: summary.id)
                guard isSessionActive(accountID: accountID, generation: generation) else { return }
                guard detail.edit, detail.deletedDate == nil else { return }
                let draft = try await core.cipherEditDraft(
                    accountID: accountID,
                    cipherID: summary.id,
                    repromptPassword: nil
                )
                guard isSessionActive(accountID: accountID, generation: generation) else { return }
                onEditDraftLoaded?(draft, nil)
            } catch {
                guard isSessionActive(accountID: accountID, generation: generation) else { return }
                showToast(error.localizedDescription)
            }
        }
    }

    public func requestCloneCipher(
        accountID: String,
        summary: CipherSummary,
        canViewPassword: Bool = true
    ) {
        guard !summary.isTrashed, canViewPassword else { return }
        if summary.reprompt != 0 {
            pendingRepromptAction = .cloneCipher(accountID: accountID, cipherID: summary.id)
            return
        }
        let generation = sessionModel.contentGeneration
        Task { @MainActor in
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            await performClone(accountID: accountID, cipherID: summary.id, repromptPassword: nil)
        }
    }

    public func performClone(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async {
        let generation = sessionModel.contentGeneration
        guard isSessionActive(accountID: accountID, generation: generation) else { return }
        do {
            let cloned = try await vaultListModel.cloneCipher(
                accountID: accountID,
                cipherID: cipherID,
                repromptPassword: repromptPassword
            )
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            onCipherCloned?(cloned)
            showToast(localized("Cloned \"\(cloned.name)\""))
        } catch {
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            showToast(error.localizedDescription)
        }
    }

    /// Executes `action` with the master password supplied by `RepromptPasswordSheet`.
    /// Clears `pendingRepromptAction` on success; rethrows on verification failure so the sheet remains open.
    public func performPendingRepromptAction(
        _ action: WorkspaceRepromptAction,
        password: String
    ) async throws {
        let generation = sessionModel.contentGeneration
        switch action {
        case .copySecret(_, let accountID, let cipherID, let field, let context, let toastMessage):
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            let secret = try await core.revealSecret(
                accountID: accountID,
                cipherID: cipherID,
                field: field,
                repromptPassword: password
            )
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            platformBridge.copySecret(secret, lifetime: settingsModel.clipboardLifetime.timeInterval)
            try? await core.recordUse(accountID: accountID, cipherID: cipherID, context: context)
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            pendingRepromptAction = nil
            onSecretCopied?()
            showToast(toastMessage)

        case .revealSecret(_, let accountID, let cipherID, let field):
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            let secret = try await core.revealSecret(
                accountID: accountID,
                cipherID: cipherID,
                field: field,
                repromptPassword: password
            )
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            pendingRepromptAction = nil
            onSecretRevealed?(cipherID, field, secret)

        case .editCipher(_, let accountID, let cipherID):
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            let draft = try await core.cipherEditDraft(
                accountID: accountID,
                cipherID: cipherID,
                repromptPassword: password
            )
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            pendingRepromptAction = nil
            onEditDraftLoaded?(draft, draft.reprompt != 0 ? password : nil)

        case .cloneCipher(_, let accountID, let cipherID):
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            let cloned = try await vaultListModel.cloneCipher(
                accountID: accountID,
                cipherID: cipherID,
                repromptPassword: password
            )
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            pendingRepromptAction = nil
            onCipherCloned?(cloned)
            showToast(localized("Cloned \"\(cloned.name)\""))

        case .deletePasskey(_, let accountID, let cipherID, let credentialID):
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            let updated = try await core.deletePasskey(
                accountID: accountID,
                cipherID: cipherID,
                credentialID: credentialID,
                repromptPassword: password
            )
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            pendingRepromptAction = nil
            onDetailUpdated?(updated)
            showToast(localized("Passkey deleted"))

        case .uploadAttachment(_, let accountID, let cipherID, let fileURL, let fileName):
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            let updated = try await core.uploadAttachment(
                accountID: accountID,
                cipherID: cipherID,
                fileURL: fileURL,
                fileName: fileName,
                repromptPassword: password
            )
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            pendingRepromptAction = nil
            onDetailUpdated?(updated)
            showToast(localized("Attachment uploaded"))

        case .downloadAttachment(_, let accountID, let cipherID, let attachmentID, _):
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            let downloaded = try await core.downloadAttachment(
                accountID: accountID,
                cipherID: cipherID,
                attachmentID: attachmentID,
                repromptPassword: password
            )
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            pendingRepromptAction = nil
            await onAttachmentDownloaded?(downloaded)

        case .deleteAttachment(_, let accountID, let cipherID, let attachmentID):
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            let updated = try await core.deleteAttachment(
                accountID: accountID,
                cipherID: cipherID,
                attachmentID: attachmentID,
                repromptPassword: password
            )
            guard isSessionActive(accountID: accountID, generation: generation) else { return }
            pendingRepromptAction = nil
            onDetailUpdated?(updated)
            showToast(localized("Attachment deleted"))
        }
    }

    // MARK: - Folder Dialog Actions

    public func presentCreateFolder() {
        folderDialogName = ""
        activeFolderDialog = .create
    }

    public func presentRenameFolder(_ folder: FolderSummary) {
        folderDialogName = folder.name
        activeFolderDialog = .rename(folder)
    }

    public func requestDeleteFolder(_ folder: FolderSummary, accountID: String) {
        if folder.itemCount == 0 {
            Task { @MainActor in
                await performDeleteFolder(accountID: accountID, folder: folder)
            }
        } else {
            activeFolderDialog = .delete(folder)
        }
    }

    public func confirmCreateFolder(accountID: String) async {
        let name = folderDialogName.trimmingCharacters(in: .whitespacesAndNewlines)
        folderDialogName = ""
        activeFolderDialog = nil
        guard !name.isEmpty else { return }
        do {
            _ = try await vaultListModel.createFolder(accountID: accountID, name: name)
        } catch {
            showToast(error.localizedDescription)
        }
    }

    public func confirmRenameFolder(accountID: String, folder: FolderSummary) async {
        let updatedName = folderDialogName.trimmingCharacters(in: .whitespacesAndNewlines)
        folderDialogName = ""
        activeFolderDialog = nil
        guard !updatedName.isEmpty else { return }
        do {
            _ = try await vaultListModel.renameFolder(
                accountID: accountID,
                folderID: folder.id,
                name: updatedName
            )
        } catch {
            showToast(error.localizedDescription)
        }
    }

    public func performDeleteFolder(accountID: String, folder: FolderSummary) async {
        activeFolderDialog = nil
        do {
            try await vaultListModel.deleteFolder(accountID: accountID, folderID: folder.id)
            onFolderDeleted?(folder.id)
        } catch {
            showToast(error.localizedDescription)
        }
    }

    // MARK: - Destructive Confirmation Actions

    public func requestEmptyTrash() {
        destructiveConfirmation = .emptyTrash
    }

    public func requestPermanentDelete(cipherID: String) {
        destructiveConfirmation = .permanentlyDeleteCipher(id: cipherID)
    }

    public func requestBulkPermanentDelete(cipherIDs: Set<String>) {
        guard !cipherIDs.isEmpty else { return }
        destructiveConfirmation = .bulkPermanentlyDelete(ids: cipherIDs)
    }

    public func confirmEmptyTrash(accountID: String) async {
        destructiveConfirmation = nil
        do {
            _ = try await vaultListModel.emptyTrash(accountID: accountID)
            onTrashEmptied?()
            showToast(localized("Trash emptied"))
        } catch {
            showToast(error.localizedDescription)
        }
    }

    public func confirmPermanentDelete(accountID: String, cipherID: String) async {
        destructiveConfirmation = nil
        do {
            try await vaultListModel.permanentlyDeleteCipher(accountID: accountID, cipherID: cipherID)
            onCipherPermanentlyDeleted?([cipherID])
            showToast(localized("Deleted permanently"))
        } catch {
            showToast(error.localizedDescription)
        }
    }

    public func confirmBulkPermanentDelete(accountID: String, cipherIDs: Set<String>) async {
        destructiveConfirmation = nil
        let result = await vaultListModel.bulkPermanentlyDelete(accountID: accountID, cipherIDs: cipherIDs)
        onCipherPermanentlyDeleted?(cipherIDs)
        showToast(
            VaultFeedbackFormatter.bulkToast(
                action: .deletedPermanently,
                result: result,
                locale: localeProvider?()
            )
        )
    }

    // MARK: - Helpers

    public func showToast(_ message: String) {
        vaultListModel.dismissUndoBanner()
        toastCoordinator.show(message: message, duration: VaultMotion.resultToastDuration)
    }

    public func clearTransientState() {
        pendingRepromptAction = nil
        activeFolderDialog = nil
        folderDialogName = ""
        destructiveConfirmation = nil
    }

    private func localized(_ key: String.LocalizationValue) -> String {
        VaultFeedbackFormatter.localized(key, locale: localeProvider?())
    }
}
