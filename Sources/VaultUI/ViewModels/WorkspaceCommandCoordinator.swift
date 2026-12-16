import Foundation
import Observation
import VaultCore
import VaultPrimitives

/// Unified master-password reprompt action covering protected item operations across macOS & iOS.
public enum WorkspaceRepromptAction: Identifiable, Sendable, Equatable {
    case copySecret(
        id: UUID = UUID(),
        cipherID: String,
        field: SecretFieldKind,
        toastMessage: String
    )
    case editCipher(
        id: UUID = UUID(),
        cipherID: String
    )
    case cloneCipher(
        id: UUID = UUID(),
        cipherID: String
    )

    public var id: UUID {
        switch self {
        case .copySecret(let id, _, _, _),
             .editCipher(let id, _),
             .cloneCipher(let id, _):
            return id
        }
    }
}

public enum WorkspaceFolderDialog: Identifiable, Sendable, Equatable {
    case create
    case rename(FolderSummary)
    case delete(FolderSummary)

    public var id: String {
        switch self {
        case .create: return "create"
        case .rename(let folder): return "rename:\(folder.id)"
        case .delete(let folder): return "delete:\(folder.id)"
        }
    }
}

public enum WorkspaceDestructiveConfirmation: Identifiable, Sendable, Equatable {
    case emptyTrash
    case permanentlyDeleteCipher(id: String)
    case bulkPermanentlyDelete(ids: Set<String>)

    public var id: String {
        switch self {
        case .emptyTrash: return "emptyTrash"
        case .permanentlyDeleteCipher(let id): return "delete:\(id)"
        case .bulkPermanentlyDelete(let ids): return "bulkDelete:\(ids.sorted().joined(separator: ","))"
        }
    }
}

/// Resolved defaults for creating a new personal vault item from the active filter state.
public struct NewItemDefaults: Sendable, Equatable {
    public let type: CipherType
    public let folderID: String?
    public let favorite: Bool

    public init(type: CipherType = .login, folderID: String? = nil, favorite: Bool = false) {
        self.type = type
        self.folderID = folderID
        self.favorite = favorite
    }

    @MainActor
    public static func resolve(
        from vaultListModel: VaultListViewModel,
        preferredType: CipherType? = nil
    ) -> NewItemDefaults {
        NewItemDefaults(
            type: preferredType ?? vaultListModel.typeFilter ?? .login,
            folderID: vaultListModel.folderFilter,
            favorite: vaultListModel.onlyFavorites
        )
    }
}

/// Coordinates cross-screen dialogs, reprompt checks, folder CRUD, and destructive confirmations.
@MainActor
@Observable
public final class WorkspaceCommandCoordinator {
    public let store: VaultStore
    public var session: VaultSession { store.session }

    public var pendingRepromptAction: WorkspaceRepromptAction?
    public var activeFolderDialog: WorkspaceFolderDialog?
    public var folderDialogName: String = ""
    public var destructiveConfirmation: WorkspaceDestructiveConfirmation?
    public var toastMessage: String?
    public var errorMessage: String?

    @ObservationIgnored public var onCopySecret: ((_ value: String, _ toastMessage: String) -> Void)?
    @ObservationIgnored public var onOpenEditDraft: ((_ draft: PlaintextCipher) -> Void)?
    @ObservationIgnored public var onItemCloned: ((_ summary: CipherSummary) -> Void)?
    @ObservationIgnored public var onItemsMutated: (() async -> Void)?

    public init(store: VaultStore) {
        self.store = store
    }

    public func beginCreateFolder() {
        folderDialogName = ""
        activeFolderDialog = .create
    }

    public func beginRenameFolder(_ folder: FolderSummary) {
        folderDialogName = folder.name
        activeFolderDialog = .rename(folder)
    }

    public func beginDeleteFolder(_ folder: FolderSummary) {
        activeFolderDialog = .delete(folder)
    }

    public func performPendingRepromptAction(
        _ action: WorkspaceRepromptAction,
        password: String
    ) async throws {
        let valid = try await session.verifyMasterPassword(password)
        guard valid else {
            throw VaultCoreError.invalidMasterPassword
        }
        switch action {
        case .copySecret(_, let cipherID, let field, let toast):
            let detail = try await session.cipherDetail(id: cipherID, repromptPassword: password)
            if let secret = Self.extractSecret(field, from: detail), !secret.isEmpty {
                onCopySecret?(secret, toast)
            }
        case .editCipher(_, let cipherID):
            let detail = try await session.cipherDetail(id: cipherID, repromptPassword: password)
            onOpenEditDraft?(detail)
        case .cloneCipher(_, let cipherID):
            let cloned = try await session.cloneCipher(id: cipherID, repromptPassword: password)
            await store.refreshVaultProjections()
            onItemCloned?(cloned)
            await onItemsMutated?()
        }
        pendingRepromptAction = nil
    }

    public func confirmCreateFolder(accountID: String = "") async {
        _ = accountID
        let trimmed = folderDialogName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        do {
            _ = try await session.createFolder(name: trimmed)
            activeFolderDialog = nil
            folderDialogName = ""
            await store.refreshVaultProjections()
            await onItemsMutated?()
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    public func confirmRenameFolder(accountID: String = "", folder: FolderSummary) async {
        _ = accountID
        let trimmed = folderDialogName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        do {
            _ = try await session.renameFolder(id: folder.id, name: trimmed)
            activeFolderDialog = nil
            folderDialogName = ""
            await store.refreshVaultProjections()
            await onItemsMutated?()
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    public func performDeleteFolder(accountID: String = "", folder: FolderSummary) async {
        _ = accountID
        do {
            try await session.deleteFolder(id: folder.id)
            activeFolderDialog = nil
            await store.refreshVaultProjections()
            await onItemsMutated?()
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    public func confirmEmptyTrash(accountID: String = "") async {
        _ = accountID
        let trashed = store.allSummaries.filter(\.isTrashed)
        do {
            for item in trashed {
                try await session.deleteCipherPermanently(id: item.id)
            }
            destructiveConfirmation = nil
            await store.refreshVaultProjections()
            await onItemsMutated?()
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    public func confirmPermanentDelete(accountID: String = "", cipherID: String) async {
        _ = accountID
        do {
            try await session.deleteCipherPermanently(id: cipherID)
            destructiveConfirmation = nil
            await store.refreshVaultProjections()
            await onItemsMutated?()
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    public func confirmBulkPermanentDelete(accountID: String = "", cipherIDs: Set<String>) async {
        _ = accountID
        do {
            for id in cipherIDs {
                try await session.deleteCipherPermanently(id: id)
            }
            destructiveConfirmation = nil
            await store.refreshVaultProjections()
            await onItemsMutated?()
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    public func clear() {
        pendingRepromptAction = nil
        activeFolderDialog = nil
        folderDialogName = ""
        destructiveConfirmation = nil
        toastMessage = nil
        errorMessage = nil
    }

    private static func extractSecret(_ field: SecretFieldKind, from cipher: PlaintextCipher) -> String? {
        switch field {
        case .password: return cipher.login?.password
        case .totp: return cipher.login?.totp
        case .cardNumber: return cipher.card?.number
        case .cardCode: return cipher.card?.code
        case .identitySSN: return cipher.identity?.ssn
        case .identityPassportNumber: return cipher.identity?.passportNumber
        case .identityLicenseNumber: return cipher.identity?.licenseNumber
        case .sshPrivateKey: return cipher.sshKey?.privateKey
        case .notes: return cipher.notes
        case .customField(let idx): return cipher.fields.indices.contains(idx) ? cipher.fields[idx].value : nil
        case .passwordHistory(let idx): return cipher.passwordHistory.indices.contains(idx) ? cipher.passwordHistory[idx].password : nil
        }
    }
}
