import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

/// Sort order for the summary-first vault list.
public enum VaultSortOrder: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case name
    case modifiedDate
    case type
}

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

/// Summary-first vault list ViewModel shared across iOS and macOS.
///
/// Architectural invariant: holds ONLY `[CipherSummary]`, `[FolderSummary]`,
/// `[OrganizationSummary]`, and `[CollectionSummary]` — NEVER `[PlaintextCipher]`.
/// Search is delegated to `core.searchSummaries(...)` so iOS and macOS have identical semantics.
@MainActor
@Observable
public final class VaultListViewModel {
    public private(set) var summaries: [CipherSummary] = []
    public private(set) var folders: [FolderSummary] = []
    public private(set) var organizations: [OrganizationSummary] = []
    public private(set) var collections: [CollectionSummary] = []
    public private(set) var pendingOutboxCount: Int = 0
    public private(set) var outboxIssuesCount: Int = 0

    // Live counts derived from the active snapshot for filter chips and sidebar badges.
    public private(set) var totalActiveCount: Int = 0
    public private(set) var pinnedCount: Int = 0
    public private(set) var codesCount: Int = 0
    public private(set) var unfiledCount: Int = 0
    public private(set) var archivedCount: Int = 0
    public private(set) var trashedCount: Int = 0
    public private(set) var typeCounts: [CipherType: Int] = [:]
    public private(set) var pinnedSummaries: [CipherSummary] = []
    public private(set) var recentActiveSummaries: [CipherSummary] = []

    /// When enabled (e.g. iPad Vault list per §6.3), pinned items sort above unpinned items.
    public var sortPinnedFirst: Bool = false {
        didSet {
            if oldValue != sortPinnedFirst {
                recomputeDisplayedSummaries()
            }
        }
    }

    public func count(for type: CipherType) -> Int {
        typeCounts[type] ?? 0
    }

    public var scope: VaultScope = .active
    public var typeFilter: CipherType? {
        didSet {
            if !isBatchUpdatingFilters && oldValue != typeFilter {
                recomputeDisplayedSummaries()
            }
        }
    }
    public var folderFilter: String? {
        didSet {
            if !isBatchUpdatingFilters && oldValue != folderFilter {
                if folderFilter != nil {
                    unfiledOnly = false
                }
                recomputeDisplayedSummaries()
            }
        }
    }
    public var unfiledOnly: Bool = false {
        didSet {
            if !isBatchUpdatingFilters && oldValue != unfiledOnly {
                if unfiledOnly {
                    folderFilter = nil
                }
                recomputeDisplayedSummaries()
            }
        }
    }
    public var favoritesOnly: Bool = false {
        didSet {
            if !isBatchUpdatingFilters && oldValue != favoritesOnly {
                recomputeDisplayedSummaries()
            }
        }
    }
    public var codesOnly: Bool = false {
        didSet {
            if !isBatchUpdatingFilters && oldValue != codesOnly {
                recomputeDisplayedSummaries()
            }
        }
    }
    public var sortOrder: VaultSortOrder = .name {
        didSet {
            if !isBatchUpdatingFilters && oldValue != sortOrder {
                recomputeDisplayedSummaries()
            }
        }
    }
    public var searchQuery: String = ""
    public var selectedCipherID: String?
    public private(set) var isLoading: Bool = false
    public var errorMessage: String?
    public private(set) var undoBanner: UndoBannerState?

    private let core: any VaultCoreServicing
    private var rawSummaries: [CipherSummary] = []
    private var cachedSnapshotSummaries: [CipherSummary] = []
    private var loadedAccountID: String?
    private var loadedScope: VaultScope?
    private var isSearchResult: Bool = false
    private var searchAppliedTypeFilter: CipherType?
    private var searchAppliedFolderFilter: String?
    private var isBatchUpdatingFilters: Bool = false
    private var requestID: UInt64 = 0

    public init(core: any VaultCoreServicing) {
        self.core = core
    }

    /// Updates scope and all list filters in one pass so displayed summaries are filtered and sorted once.
    public func applyFilters(
        scope: VaultScope? = nil,
        typeFilter: CipherType?,
        folderFilter: String?,
        unfiledOnly: Bool = false,
        favoritesOnly: Bool = false,
        codesOnly: Bool = false
    ) {
        isBatchUpdatingFilters = true
        if let scope {
            self.scope = scope
        }
        self.typeFilter = typeFilter
        self.folderFilter = unfiledOnly ? nil : folderFilter
        self.unfiledOnly = folderFilter != nil ? false : unfiledOnly
        self.favoritesOnly = favoritesOnly
        self.codesOnly = codesOnly
        isBatchUpdatingFilters = false
        recomputeDisplayedSummaries()
    }

    /// Returns `true` when an in-memory snapshot for `(accountID, scope)` is already loaded.
    public func hasLoadedSnapshot(accountID: String, scope: VaultScope) -> Bool {
        loadedAccountID == accountID && loadedScope == scope
    }

    /// Restores the locally cached snapshot for `(accountID, scope)` without an XPC roundtrip
    /// (for example when clearing a search query back to empty), falling back to `load(accountID:)`.
    public func restoreCachedSnapshotIfAvailable(accountID: String) async {
        if hasLoadedSnapshot(accountID: accountID, scope: scope) {
            guard isSearchResult else { return }
            requestID &+= 1
            rawSummaries = cachedSnapshotSummaries
            isSearchResult = false
            searchAppliedTypeFilter = nil
            searchAppliedFolderFilter = nil
            errorMessage = nil
            isLoading = false
            recomputeDisplayedSummaries()
        } else {
            await load(accountID: accountID)
        }
    }

    /// Updates active sidebar/filter badge counts from an externally fetched `.active` snapshot
    /// (for example after restoring from Trash or unarchiving from Archive while in a non-active scope).
    public func updateActiveCounts(from activeSummaries: [CipherSummary]) {
        recomputeActiveCounts(from: activeSummaries)
    }

    /// Loads the vault snapshot for `scope` and applies unified `core.searchSummaries(...)`
    /// whenever a non-empty `searchQuery` is active.
    public func load(accountID: String) async {
        requestID &+= 1
        let currentRequestID = requestID
        let requestedScope = scope
        let requestedTypeFilter = typeFilter
        let requestedFolderFilter = folderFilter
        isLoading = true
        errorMessage = nil

        do {
            let snapshot = try await core.vaultSnapshot(accountID: accountID, scope: requestedScope)
            let trimmedQuery = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            let loadedSummaries: [CipherSummary]
            let fromSearch: Bool

            if !trimmedQuery.isEmpty {
                loadedSummaries = try await core.searchSummaries(
                    accountID: accountID,
                    query: trimmedQuery,
                    scope: requestedScope,
                    typeFilter: requestedTypeFilter,
                    folderID: requestedFolderFilter
                )
                fromSearch = true
            } else {
                loadedSummaries = snapshot.summaries
                fromSearch = false
            }

            guard currentRequestID == requestID else { return }

            let sameActiveSnapshot = (requestedScope == .active)
                && (loadedAccountID == accountID)
                && (loadedScope == .active)
                && (cachedSnapshotSummaries == snapshot.summaries)

            if folders != snapshot.folders { folders = snapshot.folders }
            if organizations != snapshot.organizations { organizations = snapshot.organizations }
            if collections != snapshot.collections { collections = snapshot.collections }
            if pendingOutboxCount != snapshot.pendingOutboxCount { pendingOutboxCount = snapshot.pendingOutboxCount }
            if outboxIssuesCount != snapshot.outboxIssuesCount { outboxIssuesCount = snapshot.outboxIssuesCount }
            if archivedCount != snapshot.archivedCount { archivedCount = snapshot.archivedCount }
            if trashedCount != snapshot.trashedCount { trashedCount = snapshot.trashedCount }
            cachedSnapshotSummaries = snapshot.summaries
            loadedAccountID = accountID
            loadedScope = requestedScope
            if requestedScope == .active, !sameActiveSnapshot {
                recomputeActiveCounts(from: snapshot.summaries)
            }
            rawSummaries = loadedSummaries
            isSearchResult = fromSearch
            searchAppliedTypeFilter = fromSearch ? requestedTypeFilter : nil
            searchAppliedFolderFilter = fromSearch ? requestedFolderFilter : nil
            recomputeDisplayedSummaries()
            isLoading = false
        } catch {
            guard currentRequestID == requestID else { return }
            isLoading = false
            errorMessage = error.localizedDescription
        }
    }

    /// Delegates search directly to `core.searchSummaries(...)` with monotonic `requestID` fencing.
    public func search(accountID: String) async {
        requestID &+= 1
        let currentRequestID = requestID
        let requestedTypeFilter = typeFilter
        let requestedFolderFilter = folderFilter
        isLoading = true
        errorMessage = nil

        let trimmedQuery = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            let results = try await core.searchSummaries(
                accountID: accountID,
                query: trimmedQuery,
                scope: scope,
                typeFilter: requestedTypeFilter,
                folderID: requestedFolderFilter
            )
            guard currentRequestID == requestID else { return }

            rawSummaries = results
            isSearchResult = true
            searchAppliedTypeFilter = requestedTypeFilter
            searchAppliedFolderFilter = requestedFolderFilter
            recomputeDisplayedSummaries()
            isLoading = false
        } catch {
            guard currentRequestID == requestID else { return }
            isLoading = false
            errorMessage = error.localizedDescription
        }
    }

    /// Immediately empties all cached summaries and invalidates any in-flight load/search requests.
    /// Must be called on lock, sign-out, and account switches.
    public func clear() {
        requestID &+= 1
        rawSummaries = []
        cachedSnapshotSummaries = []
        loadedAccountID = nil
        loadedScope = nil
        summaries = []
        folders = []
        organizations = []
        collections = []
        pendingOutboxCount = 0
        outboxIssuesCount = 0
        totalActiveCount = 0
        pinnedCount = 0
        codesCount = 0
        unfiledCount = 0
        archivedCount = 0
        trashedCount = 0
        typeCounts = [:]
        pinnedSummaries = []
        recentActiveSummaries = []
        selectedCipherID = nil
        undoBanner = nil
        errorMessage = nil
        isLoading = false
        isSearchResult = false
        searchAppliedTypeFilter = nil
        searchAppliedFolderFilter = nil
    }

    /// Toggles the pinned (`favorite`) flag on `cipherID` via a minimal `CipherPatch` and reloads.
    public func toggleFavorite(accountID: String, cipherID: String) async throws {
        errorMessage = nil
        do {
            let currentFavorite: Bool
            if let summary = rawSummaries.first(where: { $0.id == cipherID })
                ?? cachedSnapshotSummaries.first(where: { $0.id == cipherID }) {
                currentFavorite = summary.favorite
            } else {
                currentFavorite = try await core.cipherDetail(accountID: accountID, cipherID: cipherID).favorite
            }
            _ = try await core.patchCipher(
                accountID: accountID,
                patch: CipherPatch(cipherID: cipherID, favorite: !currentFavorite)
            )
            await load(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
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
            let created = try await core.createFolder(accountID: accountID, name: trimmed)
            await load(accountID: accountID)
            return created
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    @discardableResult
    public func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            let error = VaultCoreError.invalidInput("Folder name is required.")
            errorMessage = error.localizedDescription
            throw error
        }
        errorMessage = nil
        do {
            let renamed = try await core.renameFolder(accountID: accountID, folderID: folderID, name: trimmed)
            await load(accountID: accountID)
            return renamed
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func deleteFolder(accountID: String, folderID: String) async throws {
        errorMessage = nil
        do {
            try await core.deleteFolder(accountID: accountID, folderID: folderID)
            if folderFilter == folderID {
                folderFilter = nil
            }
            await load(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    // MARK: - Item Lifecycle Mutations & Undo

    public func archiveCipher(accountID: String, cipherID: String) async throws {
        let name = cipherName(for: cipherID)
        errorMessage = nil
        do {
            try await core.archiveCipher(accountID: accountID, cipherID: cipherID)
            if selectedCipherID == cipherID && scope == .active {
                selectedCipherID = nil
            }
            undoBanner = UndoBannerState(
                kind: .archived(cipherID: cipherID, cipherName: name),
                message: "Archived \"\(name)\""
            )
            await load(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func unarchiveCipher(accountID: String, cipherID: String) async throws {
        let name = cipherName(for: cipherID)
        errorMessage = nil
        do {
            try await core.unarchiveCipher(accountID: accountID, cipherID: cipherID)
            if selectedCipherID == cipherID && scope == .archived {
                selectedCipherID = nil
            }
            undoBanner = UndoBannerState(
                kind: .unarchived(cipherID: cipherID, cipherName: name),
                message: "Unarchived \"\(name)\""
            )
            await load(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func trashCipher(accountID: String, cipherID: String) async throws {
        let name = cipherName(for: cipherID)
        errorMessage = nil
        do {
            try await core.trashCipher(accountID: accountID, cipherID: cipherID)
            if selectedCipherID == cipherID && scope != .trashed {
                selectedCipherID = nil
            }
            undoBanner = UndoBannerState(
                kind: .trashed(cipherID: cipherID, cipherName: name),
                message: "Moved \"\(name)\" to Trash"
            )
            await load(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func restoreCipher(accountID: String, cipherID: String) async throws {
        let name = cipherName(for: cipherID)
        errorMessage = nil
        do {
            try await core.restoreCipher(accountID: accountID, cipherID: cipherID)
            if selectedCipherID == cipherID && scope == .trashed {
                selectedCipherID = nil
            }
            undoBanner = UndoBannerState(
                kind: .restored(cipherID: cipherID, cipherName: name),
                message: "Restored \"\(name)\""
            )
            await load(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {
        errorMessage = nil
        do {
            try await core.permanentlyDeleteCipher(accountID: accountID, cipherID: cipherID)
            if selectedCipherID == cipherID {
                selectedCipherID = nil
            }
            if undoBanner?.kind.cipherID == cipherID {
                undoBanner = nil
            }
            await load(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    @discardableResult
    public func emptyTrash(accountID: String) async throws -> Int {
        errorMessage = nil
        do {
            let deletedCount = try await core.emptyTrash(accountID: accountID)
            if scope == .trashed {
                selectedCipherID = nil
            }
            undoBanner = nil
            await load(accountID: accountID)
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
            switch banner.kind {
            case .trashed(let cipherID, _):
                try await core.restoreCipher(accountID: accountID, cipherID: cipherID)
            case .restored(let cipherID, _):
                try await core.trashCipher(accountID: accountID, cipherID: cipherID)
            case .archived(let cipherID, _):
                try await core.unarchiveCipher(accountID: accountID, cipherID: cipherID)
            case .unarchived(let cipherID, _):
                try await core.archiveCipher(accountID: accountID, cipherID: cipherID)
            }
            await load(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func dismissUndoBanner() {
        undoBanner = nil
    }

    // MARK: - Private Helpers

    private func cipherName(for cipherID: String) -> String {
        summaries.first(where: { $0.id == cipherID })?.name
            ?? rawSummaries.first(where: { $0.id == cipherID })?.name
            ?? "Item"
    }

    private func recomputeActiveCounts(from activeSummaries: [CipherSummary]) {
        var counts: [CipherType: Int] = [:]
        var pinned: [CipherSummary] = []
        var totpTotal = 0
        var unfiledTotal = 0

        for summary in activeSummaries {
            counts[summary.type, default: 0] += 1
            if summary.favorite {
                pinned.append(summary)
            }
            if summary.hasTOTP {
                totpTotal += 1
            }
            if summary.folderID == nil || summary.folderID?.isEmpty == true {
                unfiledTotal += 1
            }
        }

        pinned.sort { lhs, rhs in
            let cmp = lhs.name.localizedStandardCompare(rhs.name)
            return cmp != .orderedSame ? (cmp == .orderedAscending) : (lhs.id < rhs.id)
        }

        let sortedRecent = activeSummaries.sorted { lhs, rhs in
            if lhs.revisionDate != rhs.revisionDate {
                return lhs.revisionDate > rhs.revisionDate
            }
            return lhs.name.localizedStandardCompare(rhs.name) == .orderedAscending
        }

        if totalActiveCount != activeSummaries.count { totalActiveCount = activeSummaries.count }
        if typeCounts != counts { typeCounts = counts }
        if pinnedCount != pinned.count { pinnedCount = pinned.count }
        if pinnedSummaries != pinned { pinnedSummaries = pinned }
        if codesCount != totpTotal { codesCount = totpTotal }
        if unfiledCount != unfiledTotal { unfiledCount = unfiledTotal }
        if recentActiveSummaries != sortedRecent { recentActiveSummaries = sortedRecent }
    }

    private func recomputeDisplayedSummaries() {
        let applyTypeFilter = !isSearchResult || typeFilter != searchAppliedTypeFilter
        let applyFolderFilter = !isSearchResult || folderFilter != searchAppliedFolderFilter
        var filtered: [CipherSummary] = []
        filtered.reserveCapacity(rawSummaries.count)

        for summary in rawSummaries {
            if applyTypeFilter, let typeFilter, summary.type != typeFilter {
                continue
            }
            if let folderFilter {
                if applyFolderFilter && summary.folderID != folderFilter {
                    continue
                }
            } else if unfiledOnly {
                // `core.searchSummaries(...)` does not take `unfiledOnly`, so always enforce it client-side.
                if let fid = summary.folderID, !fid.isEmpty {
                    continue
                }
            }
            if favoritesOnly && !summary.favorite {
                continue
            }
            if codesOnly && !summary.hasTOTP {
                continue
            }
            filtered.append(summary)
        }

        // Preserve Core's BM25 relevance order when displaying active search results.
        if !isSearchResult {
            switch sortOrder {
            case .name:
                filtered.sort { lhs, rhs in
                    if sortPinnedFirst && lhs.favorite != rhs.favorite {
                        return lhs.favorite && !rhs.favorite
                    }
                    let cmp = lhs.name.localizedStandardCompare(rhs.name)
                    if cmp != .orderedSame {
                        return cmp == .orderedAscending
                    }
                    return lhs.id < rhs.id
                }
            case .modifiedDate:
                filtered.sort { lhs, rhs in
                    if sortPinnedFirst && lhs.favorite != rhs.favorite {
                        return lhs.favorite && !rhs.favorite
                    }
                    if lhs.revisionDate != rhs.revisionDate {
                        return lhs.revisionDate > rhs.revisionDate
                    }
                    return lhs.name.localizedStandardCompare(rhs.name) == .orderedAscending
                }
            case .type:
                filtered.sort { lhs, rhs in
                    if sortPinnedFirst && lhs.favorite != rhs.favorite {
                        return lhs.favorite && !rhs.favorite
                    }
                    if lhs.type.rawValue != rhs.type.rawValue {
                        return lhs.type.rawValue < rhs.type.rawValue
                    }
                    return lhs.name.localizedStandardCompare(rhs.name) == .orderedAscending
                }
            }
        }

        if summaries != filtered {
            summaries = filtered
        }
    }
}
