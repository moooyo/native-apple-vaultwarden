import Foundation
import Observation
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

/// Controller owning single-item mutations, folder CRUD, bulk operations, and transient
/// undo banner state, batching Core emissions via `VaultEventDispatcher.withMutationBatch`.
@MainActor
@Observable
public final class VaultMutationController {
    /// Summary of a sequential bulk mutation across multiple selected vault items.
    public struct BulkOperationResult: Sendable, Equatable {
        public let succeededCount: Int
        public let failedCount: Int

        public init(succeededCount: Int, failedCount: Int) {
            self.succeededCount = succeededCount
            self.failedCount = failedCount
        }
    }

    public private(set) var undoBanner: UndoBannerState?
    public private(set) var isPerformingBulkAction: Bool = false
    public var errorMessage: String?

    @ObservationIgnored private let service: any VaultItemServicing
    @ObservationIgnored private let dispatcher: VaultEventDispatcher?
    @ObservationIgnored private var sessionGeneration: UInt64 = 0

    public init(
        core: any VaultItemServicing,
        dispatcher: VaultEventDispatcher? = nil
    ) {
        self.service = core
        self.dispatcher = dispatcher
    }

    private func withBatchIfAttached<T>(
        accountID: String,
        body: () async throws -> T
    ) async rethrows -> T {
        if let dispatcher {
            return try await dispatcher.withMutationBatch(accountID: accountID, body: body)
        }
        return try await body()
    }

    // MARK: - Lifecycle & Fencing

    /// Advances the internal session generation to fence in-flight clone or bulk operations.
    public func invalidateSession() {
        sessionGeneration &+= 1
    }

    /// Clears transient undo banner, bulk action state, and errors, and fences in-flight mutations.
    public func clear() {
        sessionGeneration &+= 1
        undoBanner = nil
        isPerformingBulkAction = false
        errorMessage = nil
    }

    public func dismissUndoBanner() {
        undoBanner = nil
    }

    // MARK: - Single-Item Mutations

    /// Toggles the pinned (`favorite`) flag on `cipherID` via a minimal `CipherPatch`.
    public func toggleFavorite(
        accountID: String,
        cipherID: String,
        knownFavorite: Bool? = nil
    ) async throws {
        errorMessage = nil
        do {
            try await withBatchIfAttached(accountID: accountID) {
                let currentFavorite: Bool
                if let knownFavorite {
                    currentFavorite = knownFavorite
                } else {
                    currentFavorite = try await service.cipherDetail(
                        accountID: accountID,
                        cipherID: cipherID
                    ).favorite
                }
                _ = try await service.patchCipher(
                    accountID: accountID,
                    patch: CipherPatch(cipherID: cipherID, favorite: !currentFavorite)
                )
            }
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func archiveCipher(
        accountID: String,
        cipherID: String,
        cipherName: String = "Item"
    ) async throws {
        errorMessage = nil
        do {
            try await withBatchIfAttached(accountID: accountID) {
                try await service.archiveCipher(accountID: accountID, cipherID: cipherID)
            }
            undoBanner = UndoBannerState(
                kind: .archived(cipherID: cipherID, cipherName: cipherName),
                message: "Archived \"\(cipherName)\""
            )
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func unarchiveCipher(
        accountID: String,
        cipherID: String,
        cipherName: String = "Item"
    ) async throws {
        errorMessage = nil
        do {
            try await withBatchIfAttached(accountID: accountID) {
                try await service.unarchiveCipher(accountID: accountID, cipherID: cipherID)
            }
            undoBanner = UndoBannerState(
                kind: .unarchived(cipherID: cipherID, cipherName: cipherName),
                message: "Unarchived \"\(cipherName)\""
            )
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func trashCipher(
        accountID: String,
        cipherID: String,
        cipherName: String = "Item"
    ) async throws {
        errorMessage = nil
        do {
            try await withBatchIfAttached(accountID: accountID) {
                try await service.trashCipher(accountID: accountID, cipherID: cipherID)
            }
            undoBanner = UndoBannerState(
                kind: .trashed(cipherID: cipherID, cipherName: cipherName),
                message: "Moved \"\(cipherName)\" to Trash"
            )
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func restoreCipher(
        accountID: String,
        cipherID: String,
        cipherName: String = "Item"
    ) async throws {
        errorMessage = nil
        do {
            try await withBatchIfAttached(accountID: accountID) {
                try await service.restoreCipher(accountID: accountID, cipherID: cipherID)
            }
            undoBanner = UndoBannerState(
                kind: .restored(cipherID: cipherID, cipherName: cipherName),
                message: "Restored \"\(cipherName)\""
            )
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {
        errorMessage = nil
        do {
            try await withBatchIfAttached(accountID: accountID) {
                try await service.permanentlyDeleteCipher(accountID: accountID, cipherID: cipherID)
            }
            if undoBanner?.kind.cipherID == cipherID {
                undoBanner = nil
            }
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    @discardableResult
    public func emptyTrash(accountID: String) async throws -> Int {
        errorMessage = nil
        do {
            let deletedCount = try await withBatchIfAttached(accountID: accountID) {
                try await service.emptyTrash(accountID: accountID)
            }
            undoBanner = nil
            return deletedCount
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Reverses the action described by the active `undoBanner`.
    public func performUndo(accountID: String) async throws {
        guard let banner = undoBanner else { return }
        undoBanner = nil
        errorMessage = nil

        do {
            try await withBatchIfAttached(accountID: accountID) {
                switch banner.kind {
                case .trashed(let cipherID, _):
                    try await service.restoreCipher(accountID: accountID, cipherID: cipherID)
                case .restored(let cipherID, _):
                    try await service.trashCipher(accountID: accountID, cipherID: cipherID)
                case .archived(let cipherID, _):
                    try await service.unarchiveCipher(accountID: accountID, cipherID: cipherID)
                case .unarchived(let cipherID, _):
                    try await service.archiveCipher(accountID: accountID, cipherID: cipherID)
                }
            }
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Creates a personal duplicate of `cipherID`, fenced by `sessionGeneration`.
    @discardableResult
    public func cloneCipher(
        accountID: String,
        cipherID: String,
        repromptPassword: String? = nil
    ) async throws -> CipherSummary {
        let capturedSession = sessionGeneration
        errorMessage = nil
        do {
            let cloned = try await withBatchIfAttached(accountID: accountID) {
                try await service.cloneCipher(
                    accountID: accountID,
                    cipherID: cipherID,
                    repromptPassword: repromptPassword
                )
            }
            guard sessionGeneration == capturedSession else {
                throw VaultCoreError.locked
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
    public func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            let error = VaultCoreError.invalidInput("Folder name is required.")
            errorMessage = error.localizedDescription
            throw error
        }
        errorMessage = nil
        do {
            return try await withBatchIfAttached(accountID: accountID) {
                try await service.createFolder(accountID: accountID, name: trimmed)
            }
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    @discardableResult
    public func renameFolder(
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
        errorMessage = nil
        do {
            return try await withBatchIfAttached(accountID: accountID) {
                try await service.renameFolder(accountID: accountID, folderID: folderID, name: trimmed)
            }
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func deleteFolder(accountID: String, folderID: String) async throws {
        errorMessage = nil
        do {
            try await withBatchIfAttached(accountID: accountID) {
                try await service.deleteFolder(accountID: accountID, folderID: folderID)
            }
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    // MARK: - Bulk Operations

    /// Moves all `cipherIDs` to `folderID` (`nil` = Unfiled).
    @discardableResult
    public func bulkMoveToFolder(
        accountID: String,
        cipherIDs: Set<String>,
        folderID: String?
    ) async -> BulkOperationResult {
        await runBulkOperation(accountID: accountID, cipherIDs: cipherIDs) { id in
            let folderPatch: SecretPatch<String> = if let folderID { .replace(folderID) } else { .clear }
            let patch = CipherPatch(cipherID: id, folderID: folderPatch)
            _ = try await service.patchCipher(accountID: accountID, patch: patch)
        }
    }

    /// Archives all `cipherIDs`.
    @discardableResult
    public func bulkArchive(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await runBulkOperation(accountID: accountID, cipherIDs: cipherIDs) { id in
            try await service.archiveCipher(accountID: accountID, cipherID: id)
        }
    }

    /// Unarchives all `cipherIDs`.
    @discardableResult
    public func bulkUnarchive(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await runBulkOperation(accountID: accountID, cipherIDs: cipherIDs) { id in
            try await service.unarchiveCipher(accountID: accountID, cipherID: id)
        }
    }

    /// Moves all `cipherIDs` to Trash.
    @discardableResult
    public func bulkTrash(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await runBulkOperation(accountID: accountID, cipherIDs: cipherIDs) { id in
            try await service.trashCipher(accountID: accountID, cipherID: id)
        }
    }

    /// Restores all `cipherIDs` from Trash.
    @discardableResult
    public func bulkRestore(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await runBulkOperation(accountID: accountID, cipherIDs: cipherIDs) { id in
            try await service.restoreCipher(accountID: accountID, cipherID: id)
        }
    }

    /// Permanently destroys all `cipherIDs`.
    @discardableResult
    public func bulkPermanentlyDelete(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await runBulkOperation(accountID: accountID, cipherIDs: cipherIDs) { id in
            try await service.permanentlyDeleteCipher(accountID: accountID, cipherID: id)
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
        if let firstError, failed > 0 {
            errorMessage = firstError
        }
        return BulkOperationResult(succeededCount: succeeded, failedCount: failed)
    }
}
