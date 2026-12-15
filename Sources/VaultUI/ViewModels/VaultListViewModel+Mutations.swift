import Foundation
import VaultCoreAPI
import VaultPrimitives

/// Reversible list action tracked by `UndoBannerState`.
public enum UndoActionKind: Equatable, Sendable {
    case trashed(cipherID: String, cipherName: String)
    case restored(cipherID: String, cipherName: String)
    case archived(cipherID: String, cipherName: String)
    case unarchived(cipherID: String, cipherName: String)

    public var cipherID: String {
        switch self {
        case .trashed(let id, _),
             .restored(let id, _),
             .archived(let id, _),
             .unarchived(let id, _):
            return id
        }
    }
}

/// Transient undo banner descriptor presented after reversible item lifecycle changes.
public struct UndoBannerState: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let kind: UndoActionKind
    public let message: String

    public init(id: UUID = UUID(), kind: UndoActionKind, message: String) {
        self.id = id
        self.kind = kind
        self.message = message
    }
}

// MARK: - Single-Item, Folder & Bulk Mutations

public extension VaultListViewModel {
    private func withBatchIfAttached<T>(
        accountID: String,
        body: () async throws -> T
    ) async rethrows -> T {
        if let dispatcher {
            return try await dispatcher.withMutationBatch(accountID: accountID, body: body)
        }
        return try await body()
    }

    private func runMutation<T>(
        accountID: String,
        body: () async throws -> T,
        afterCommit: (T) -> Void = { _ in }
    ) async throws -> T {
        errorMessage = nil
        do {
            let result = try await withBatchIfAttached(accountID: accountID, body: body)
            afterCommit(result)
            await reloadDirectlyIfUnattached(accountID: accountID)
            return result
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    // MARK: - Single-Item Mutations

    /// Toggles the pinned (`favorite`) flag on `cipherID` via a minimal `CipherPatch`.
    func toggleFavorite(accountID: String, cipherID: String) async throws {
        let knownFavorite = (rawSummaries.first(where: { $0.id == cipherID })
            ?? overviewStore.pinnedSummaries.first(where: { $0.id == cipherID }))?.favorite
        try await runMutation(accountID: accountID) {
            let currentFavorite: Bool
            if let knownFavorite {
                currentFavorite = knownFavorite
            } else {
                currentFavorite = try await listService.cipherDetail(
                    accountID: accountID,
                    cipherID: cipherID
                ).favorite
            }
            _ = try await listService.patchCipher(
                accountID: accountID,
                patch: CipherPatch(cipherID: cipherID, favorite: !currentFavorite)
            )
        }
    }

    func archiveCipher(accountID: String, cipherID: String) async throws {
        let name = cipherName(for: cipherID)
        try await runMutation(
            accountID: accountID,
            body: {
                try await listService.archiveCipher(accountID: accountID, cipherID: cipherID)
            },
            afterCommit: { _ in
                undoBanner = UndoBannerState(
                    kind: .archived(cipherID: cipherID, cipherName: name),
                    message: "Archived \"\(name)\""
                )
                selectedCipherIDs.remove(cipherID)
                if selectedCipherID == cipherID && query.scope == .active {
                    selectedCipherID = nil
                }
            }
        )
    }

    func unarchiveCipher(accountID: String, cipherID: String) async throws {
        let name = cipherName(for: cipherID)
        try await runMutation(
            accountID: accountID,
            body: {
                try await listService.unarchiveCipher(accountID: accountID, cipherID: cipherID)
            },
            afterCommit: { _ in
                undoBanner = UndoBannerState(
                    kind: .unarchived(cipherID: cipherID, cipherName: name),
                    message: "Unarchived \"\(name)\""
                )
                selectedCipherIDs.remove(cipherID)
                if selectedCipherID == cipherID && query.scope == .archived {
                    selectedCipherID = nil
                }
            }
        )
    }

    func trashCipher(accountID: String, cipherID: String) async throws {
        let name = cipherName(for: cipherID)
        try await runMutation(
            accountID: accountID,
            body: {
                try await listService.trashCipher(accountID: accountID, cipherID: cipherID)
            },
            afterCommit: { _ in
                undoBanner = UndoBannerState(
                    kind: .trashed(cipherID: cipherID, cipherName: name),
                    message: "Moved \"\(name)\" to Trash"
                )
                selectedCipherIDs.remove(cipherID)
                if selectedCipherID == cipherID && query.scope != .trashed {
                    selectedCipherID = nil
                }
            }
        )
    }

    func restoreCipher(accountID: String, cipherID: String) async throws {
        let name = cipherName(for: cipherID)
        try await runMutation(
            accountID: accountID,
            body: {
                try await listService.restoreCipher(accountID: accountID, cipherID: cipherID)
            },
            afterCommit: { _ in
                undoBanner = UndoBannerState(
                    kind: .restored(cipherID: cipherID, cipherName: name),
                    message: "Restored \"\(name)\""
                )
                selectedCipherIDs.remove(cipherID)
                if selectedCipherID == cipherID && query.scope == .trashed {
                    selectedCipherID = nil
                }
            }
        )
    }

    func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {
        try await runMutation(
            accountID: accountID,
            body: {
                try await listService.permanentlyDeleteCipher(accountID: accountID, cipherID: cipherID)
            },
            afterCommit: { _ in
                if undoBanner?.kind.cipherID == cipherID {
                    undoBanner = nil
                }
                selectedCipherIDs.remove(cipherID)
                if selectedCipherID == cipherID {
                    selectedCipherID = nil
                }
            }
        )
    }

    @discardableResult
    func emptyTrash(accountID: String) async throws -> Int {
        try await runMutation(
            accountID: accountID,
            body: {
                try await listService.emptyTrash(accountID: accountID)
            },
            afterCommit: { _ in
                undoBanner = nil
                if query.scope == .trashed {
                    selectedCipherID = nil
                    exitMultiSelectMode()
                }
            }
        )
    }

    /// Reverses the action described by the active `undoBanner`.
    func performUndo(accountID: String) async throws {
        guard let banner = undoBanner else { return }
        undoBanner = nil
        try await runMutation(accountID: accountID) {
            switch banner.kind {
            case .trashed(let cipherID, _):
                try await listService.restoreCipher(accountID: accountID, cipherID: cipherID)
            case .restored(let cipherID, _):
                try await listService.trashCipher(accountID: accountID, cipherID: cipherID)
            case .archived(let cipherID, _):
                try await listService.unarchiveCipher(accountID: accountID, cipherID: cipherID)
            case .unarchived(let cipherID, _):
                try await listService.archiveCipher(accountID: accountID, cipherID: cipherID)
            }
        }
    }

    func dismissUndoBanner() {
        undoBanner = nil
    }

    /// Creates a personal duplicate of `cipherID`, fenced by `sessionGeneration`.
    @discardableResult
    func cloneCipher(
        accountID: String,
        cipherID: String,
        repromptPassword: String? = nil
    ) async throws -> CipherSummary {
        let capturedSession = sessionGeneration
        errorMessage = nil
        do {
            let cloned = try await withBatchIfAttached(accountID: accountID) {
                try await listService.cloneCipher(
                    accountID: accountID,
                    cipherID: cipherID,
                    repromptPassword: repromptPassword
                )
            }
            guard sessionGeneration == capturedSession else {
                throw VaultCoreError.locked
            }
            if query.scope != .active
                || query.favoritesOnly
                || query.organizationFilter != nil
                || query.collectionFilter != nil {
                applyFilters(
                    scope: .active,
                    typeFilter: nil,
                    folderFilter: cloned.folderID
                )
            }
            if dispatcher == nil {
                await load(accountID: accountID)
                guard sessionGeneration == capturedSession else {
                    throw VaultCoreError.locked
                }
                if summaries.contains(where: { $0.id == cloned.id }) {
                    selectedCipherID = cloned.id
                    selectedCipherIDs = [cloned.id]
                }
            } else {
                selectedCipherID = cloned.id
                selectedCipherIDs = [cloned.id]
            }
            return cloned
        } catch {
            if sessionGeneration == capturedSession {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    // MARK: - Folder Mutations

    @discardableResult
    func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            let error = VaultCoreError.invalidInput("Folder name is required.")
            errorMessage = error.localizedDescription
            throw error
        }
        return try await runMutation(accountID: accountID) {
            try await listService.createFolder(accountID: accountID, name: trimmed)
        }
    }

    @discardableResult
    func renameFolder(
        accountID: String,
        folderID: String,
        name: String
    ) async throws -> FolderSummary {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            let error = VaultCoreError.invalidInput("Folder name is required.")
            errorMessage = error.localizedDescription
            throw error
        }
        return try await runMutation(accountID: accountID) {
            try await listService.renameFolder(accountID: accountID, folderID: folderID, name: trimmed)
        }
    }

    func deleteFolder(accountID: String, folderID: String) async throws {
        try await runMutation(
            accountID: accountID,
            body: {
                try await listService.deleteFolder(accountID: accountID, folderID: folderID)
            },
            afterCommit: { _ in
                if folderFilter == folderID {
                    folderFilter = nil
                }
            }
        )
    }

    // MARK: - Bulk Operations

    /// Moves all `cipherIDs` to `folderID` (`nil` = Unfiled).
    @discardableResult
    func bulkMoveToFolder(
        accountID: String,
        cipherIDs: Set<String>,
        folderID: String?
    ) async -> BulkOperationResult {
        await runBulkOperation(accountID: accountID, cipherIDs: cipherIDs) { id in
            let folderPatch: SecretPatch<String> = if let folderID { .replace(folderID) } else { .clear }
            let patch = CipherPatch(cipherID: id, folderID: folderPatch)
            _ = try await listService.patchCipher(accountID: accountID, patch: patch)
        }
    }

    /// Archives all `cipherIDs`.
    @discardableResult
    func bulkArchive(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await runBulkOperation(accountID: accountID, cipherIDs: cipherIDs) { id in
            try await listService.archiveCipher(accountID: accountID, cipherID: id)
        }
    }

    /// Unarchives all `cipherIDs`.
    @discardableResult
    func bulkUnarchive(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await runBulkOperation(accountID: accountID, cipherIDs: cipherIDs) { id in
            try await listService.unarchiveCipher(accountID: accountID, cipherID: id)
        }
    }

    /// Moves all `cipherIDs` to Trash.
    @discardableResult
    func bulkTrash(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await runBulkOperation(accountID: accountID, cipherIDs: cipherIDs) { id in
            try await listService.trashCipher(accountID: accountID, cipherID: id)
        }
    }

    /// Restores all `cipherIDs` from Trash.
    @discardableResult
    func bulkRestore(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await runBulkOperation(accountID: accountID, cipherIDs: cipherIDs) { id in
            try await listService.restoreCipher(accountID: accountID, cipherID: id)
        }
    }

    /// Permanently destroys all `cipherIDs`.
    @discardableResult
    func bulkPermanentlyDelete(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await runBulkOperation(accountID: accountID, cipherIDs: cipherIDs) { id in
            try await listService.permanentlyDeleteCipher(accountID: accountID, cipherID: id)
        }
    }

    private func runBulkOperation(
        accountID: String,
        cipherIDs: Set<String>,
        operation: (String) async throws -> Void
    ) async -> BulkOperationResult {
        guard !cipherIDs.isEmpty, !isPerformingBulkAction else {
            return BulkOperationResult(succeededCount: 0, failedCount: 0)
        }
        let capturedSession = sessionGeneration
        isPerformingBulkAction = true
        errorMessage = nil
        undoBanner = nil
        defer {
            if sessionGeneration == capturedSession {
                isPerformingBulkAction = false
            }
        }

        var succeeded = 0
        var failed = 0
        var firstError: String?
        await withBatchIfAttached(accountID: accountID) {
            for id in cipherIDs.sorted() {
                guard sessionGeneration == capturedSession else {
                    return
                }
                do {
                    try await operation(id)
                    succeeded += 1
                } catch {
                    failed += 1
                    if firstError == nil {
                        firstError = error.localizedDescription
                    }
                }
            }
        }
        guard sessionGeneration == capturedSession else {
            return BulkOperationResult(succeededCount: succeeded, failedCount: failed)
        }
        if let selected = selectedCipherID, cipherIDs.contains(selected) {
            selectedCipherID = nil
        }
        selectedCipherIDs.subtract(cipherIDs)
        isMultiSelectMode = false
        await reloadDirectlyIfUnattached(accountID: accountID)
        guard sessionGeneration == capturedSession else {
            return BulkOperationResult(succeededCount: succeeded, failedCount: failed)
        }
        if let firstError, failed > 0 {
            errorMessage = firstError
        }
        return BulkOperationResult(succeededCount: succeeded, failedCount: failed)
    }
}
