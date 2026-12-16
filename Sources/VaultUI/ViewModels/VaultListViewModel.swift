import Foundation
import Observation
import VaultCore
import VaultPrimitives

/// Reversable single-item action surfaced in undo toast banners.
public enum UndoActionKind: Sendable, Equatable {
    case archived(cipherID: String, name: String)
    case unarchived(cipherID: String, name: String)
    case trashed(cipherID: String, name: String)
    case restored(cipherID: String, name: String)
}

public struct UndoBannerState: Identifiable, Sendable, Equatable {
    public let id: UUID
    public let kind: UndoActionKind

    public init(id: UUID = UUID(), kind: UndoActionKind) {
        self.id = id
        self.kind = kind
    }
}

/// Direct in-memory list/search ViewModel for the active personal vault.
///
/// Zero keyset pagination, zero duplicate client-side filtering, zero organization/collection facets.
@MainActor
@Observable
public final class VaultListViewModel {
    public struct BulkOperationResult: Sendable, Equatable {
        public let succeededIDs: [String]
        public let failedIDs: [String]

        public var succeededCount: Int { succeededIDs.count }
        public var failedCount: Int { failedIDs.count }

        public init(succeededIDs: [String] = [], failedIDs: [String] = []) {
            self.succeededIDs = succeededIDs
            self.failedIDs = failedIDs
        }
    }

    public let store: VaultStore
    public var session: VaultSession { store.session }

    // Filter & sort state
    public var scope: VaultScope = .active
    public var typeFilter: CipherType?
    public var folderFilter: String?
    public var unfiledOnly: Bool = false
    public var onlyFavorites: Bool = false
    public var onlyWithTOTP: Bool = false
    public var onlyWithPasskeys: Bool = false
    public var searchQuery: String = ""
    public var sortOrder: VaultSortOrder = .nameAscending

    // Projected results & selection
    public private(set) var items: [CipherSummary] = []
    public var selectedCipherID: String?
    public var selectedCipherIDs: Set<String> = []
    public var isMultiSelectMode: Bool = false
    public private(set) var isLoading: Bool = false
    public private(set) var isMutating: Bool = false
    public private(set) var undoBanner: UndoBannerState?
    public var errorMessage: String?

    public var folders: [FolderSummary] { store.folders }
    public var pinnedSummaries: [CipherSummary] { store.activeSummaries.filter(\.favorite) }
    public var activeCount: Int { store.activeCount }
    public var favoritesCount: Int { store.favoritesCount }
    public var totpCount: Int { store.totpCount }
    public var passkeysCount: Int { store.passkeysCount }
    public var archivedCount: Int { store.archivedCount }
    public var trashedCount: Int { store.trashedCount }
    public var unfiledCount: Int { store.unfiledCount }
    public func count(for type: CipherType) -> Int { store.count(for: type) }

    public var areAllDisplayedSelected: Bool {
        !items.isEmpty && items.allSatisfy { selectedCipherIDs.contains($0.id) }
    }

    public func selectAllDisplayed() {
        selectedCipherIDs = Set(items.map(\.id))
    }

    public func exitMultiSelectMode() {
        isMultiSelectMode = false
        selectedCipherIDs.removeAll()
    }

    public var currentFilter: VaultFilter {
        VaultFilter(
            scope: scope,
            type: typeFilter,
            folderID: folderFilter,
            unfiledOnly: unfiledOnly,
            onlyFavorites: onlyFavorites,
            onlyWithTOTP: onlyWithTOTP,
            onlyWithPasskeys: onlyWithPasskeys,
            searchQuery: searchQuery
        )
    }

    public init(store: VaultStore) {
        self.store = store
    }

    public func reload() async {
        guard store.isUnlocked else {
            items = []
            return
        }
        isLoading = true
        defer { isLoading = false }
        do {
            items = try await session.queryCiphers(filter: currentFilter, sort: sortOrder)
            errorMessage = nil
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    public func resetFilters(keepingScope: Bool = false) {
        if !keepingScope { scope = .active }
        typeFilter = nil
        folderFilter = nil
        unfiledOnly = false
        onlyFavorites = false
        onlyWithTOTP = false
        onlyWithPasskeys = false
        searchQuery = ""
    }

    public func clear() {
        items = []
        selectedCipherID = nil
        selectedCipherIDs = []
        undoBanner = nil
        errorMessage = nil
    }

    public func bulkMoveToFolder(cipherIDs: Set<String>, folderID: String?) async -> BulkOperationResult {
        isMutating = true
        defer { isMutating = false }
        var ok: [String] = []
        var fail: [String] = []
        for id in cipherIDs {
            do {
                var detail = try await session.cipherDetail(id: id)
                detail.folderID = folderID
                _ = try await session.updateCipher(detail)
                ok.append(id)
            } catch {
                fail.append(id)
            }
        }
        await store.refreshVaultProjections()
        await reload()
        return BulkOperationResult(succeededIDs: ok, failedIDs: fail)
    }

    public func bulkArchive(cipherIDs: Set<String>) async -> BulkOperationResult {
        await runBulk(cipherIDs) { try await self.session.archiveCipher(id: $0) }
    }

    public func bulkUnarchive(cipherIDs: Set<String>) async -> BulkOperationResult {
        await runBulk(cipherIDs) { try await self.session.unarchiveCipher(id: $0) }
    }

    public func bulkSoftDelete(cipherIDs: Set<String>) async -> BulkOperationResult {
        await runBulk(cipherIDs) { try await self.session.softDeleteCipher(id: $0) }
    }

    public func bulkRestore(cipherIDs: Set<String>) async -> BulkOperationResult {
        await runBulk(cipherIDs) { try await self.session.restoreCipher(id: $0) }
    }

    public func bulkDeletePermanently(cipherIDs: Set<String>) async -> BulkOperationResult {
        await runBulk(cipherIDs) { try await self.session.deleteCipherPermanently(id: $0) }
    }

    private func runBulk(
        _ ids: Set<String>,
        _ op: (String) async throws -> Void
    ) async -> BulkOperationResult {
        isMutating = true
        defer { isMutating = false }
        var ok: [String] = []
        var fail: [String] = []
        for id in ids {
            do {
                try await op(id)
                ok.append(id)
            } catch {
                fail.append(id)
            }
        }
        await store.refreshVaultProjections()
        await reload()
        return BulkOperationResult(succeededIDs: ok, failedIDs: fail)
    }

    public func dismissUndoBanner() {
        undoBanner = nil
    }

    public func performUndo(accountID: String = "") async throws {
        _ = accountID
        guard let banner = undoBanner else { return }
        undoBanner = nil
        switch banner.kind {
        case .archived(let id, _):
            _ = try await unarchiveCipher(cipherID: id)
        case .unarchived(let id, _):
            _ = try await archiveCipher(cipherID: id)
        case .trashed(let id, _):
            _ = try await restoreCipher(cipherID: id)
        case .restored(let id, _):
            try await softDeleteCipher(cipherID: id)
        }
    }

    // MARK: - Cipher & Folder Mutations

    @discardableResult
    public func toggleFavorite(cipherID: String) async throws -> CipherSummary {
        isMutating = true
        defer { isMutating = false }
        let updated = try await session.toggleFavorite(id: cipherID)
        await store.refreshVaultProjections()
        await reload()
        return updated
    }

    public func softDeleteCipher(cipherID: String, repromptPassword: String? = nil) async throws {
        isMutating = true
        defer { isMutating = false }
        let name = store.allSummaries.first(where: { $0.id == cipherID })?.name ?? ""
        try await session.softDeleteCipher(id: cipherID, repromptPassword: repromptPassword)
        undoBanner = UndoBannerState(kind: .trashed(cipherID: cipherID, name: name))
        await store.refreshVaultProjections()
        await reload()
    }

    @discardableResult
    public func restoreCipher(cipherID: String) async throws -> CipherSummary {
        isMutating = true
        defer { isMutating = false }
        let restored = try await session.restoreCipher(id: cipherID)
        undoBanner = UndoBannerState(kind: .restored(cipherID: cipherID, name: restored.name))
        await store.refreshVaultProjections()
        await reload()
        return restored
    }

    public func deleteCipherPermanently(cipherID: String, repromptPassword: String? = nil) async throws {
        isMutating = true
        defer { isMutating = false }
        try await session.deleteCipherPermanently(id: cipherID, repromptPassword: repromptPassword)
        await store.refreshVaultProjections()
        await reload()
    }

    @discardableResult
    public func emptyTrash() async throws -> Int {
        isMutating = true
        defer { isMutating = false }
        let trashed = store.allSummaries.filter(\.isTrashed)
        for item in trashed {
            try await session.deleteCipherPermanently(id: item.id)
        }
        await store.refreshVaultProjections()
        await reload()
        return trashed.count
    }

    @discardableResult
    public func archiveCipher(cipherID: String) async throws -> CipherSummary {
        isMutating = true
        defer { isMutating = false }
        let archived = try await session.archiveCipher(id: cipherID)
        undoBanner = UndoBannerState(kind: .archived(cipherID: cipherID, name: archived.name))
        await store.refreshVaultProjections()
        await reload()
        return archived
    }

    @discardableResult
    public func unarchiveCipher(cipherID: String) async throws -> CipherSummary {
        isMutating = true
        defer { isMutating = false }
        let unarchived = try await session.unarchiveCipher(id: cipherID)
        undoBanner = UndoBannerState(kind: .unarchived(cipherID: cipherID, name: unarchived.name))
        await store.refreshVaultProjections()
        await reload()
        return unarchived
    }

    @discardableResult
    public func createFolder(name: String) async throws -> FolderSummary {
        isMutating = true
        defer { isMutating = false }
        let created = try await session.createFolder(name: name)
        await store.refreshVaultProjections()
        await reload()
        return created
    }

    @discardableResult
    public func renameFolder(id: String, name: String) async throws -> FolderSummary {
        isMutating = true
        defer { isMutating = false }
        let updated = try await session.renameFolder(id: id, name: name)
        await store.refreshVaultProjections()
        await reload()
        return updated
    }

    public func deleteFolder(id: String) async throws {
        isMutating = true
        defer { isMutating = false }
        try await session.deleteFolder(id: id)
        if folderFilter == id {
            folderFilter = nil
        }
        await store.refreshVaultProjections()
        await reload()
    }
}
