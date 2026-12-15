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

/// Value-type query describing scope, server/client filter predicates, sort order,
/// and search text for `VaultListViewModel`.
public struct VaultFilterQuery: Equatable, Sendable {
    public var scope: VaultScope
    public var typeFilter: CipherType?
    public var folderFilter: String?
    public var unfiledOnly: Bool
    public var favoritesOnly: Bool
    public var codesOnly: Bool
    public var organizationFilter: String?
    public var collectionFilter: String?
    public var sortOrder: VaultSortOrder
    public var sortPinnedFirst: Bool
    public var searchQuery: String

    public init(
        scope: VaultScope = .active,
        typeFilter: CipherType? = nil,
        folderFilter: String? = nil,
        unfiledOnly: Bool = false,
        favoritesOnly: Bool = false,
        codesOnly: Bool = false,
        organizationFilter: String? = nil,
        collectionFilter: String? = nil,
        sortOrder: VaultSortOrder = .name,
        sortPinnedFirst: Bool = false,
        searchQuery: String = ""
    ) {
        self.scope = scope
        self.typeFilter = typeFilter
        self.folderFilter = folderFilter
        self.unfiledOnly = unfiledOnly
        self.favoritesOnly = favoritesOnly
        self.codesOnly = codesOnly
        self.organizationFilter = organizationFilter
        self.collectionFilter = collectionFilter
        self.sortOrder = sortOrder
        self.sortPinnedFirst = sortPinnedFirst
        self.searchQuery = searchQuery
    }

    /// Returns `true` when `other` is guaranteed to be a subset of items already fetched
    /// under `self` (no server-side scope or filter predicate was widened or switched).
    public func covers(_ other: VaultFilterQuery) -> Bool {
        guard scope == other.scope else { return false }
        if let loadedType = typeFilter, other.typeFilter != loadedType { return false }
        if let loadedFolder = folderFilter, other.folderFilter != loadedFolder { return false }
        if unfiledOnly && !other.unfiledOnly { return false }
        if favoritesOnly && !other.favoritesOnly { return false }
        if codesOnly && !other.codesOnly { return false }
        if let loadedOrg = organizationFilter, other.organizationFilter != loadedOrg { return false }
        if let loadedCol = collectionFilter, other.collectionFilter != loadedCol { return false }
        return true
    }

    /// Returns `true` when scope and all filter predicates match `other` (ignoring sort and search text).
    public func hasSameFilterPredicates(as other: VaultFilterQuery) -> Bool {
        scope == other.scope
            && typeFilter == other.typeFilter
            && folderFilter == other.folderFilter
            && unfiledOnly == other.unfiledOnly
            && favoritesOnly == other.favoritesOnly
            && codesOnly == other.codesOnly
            && organizationFilter == other.organizationFilter
            && collectionFilter == other.collectionFilter
    }

    /// Converts this UI query into a Core `SummaryQueryRequest`.
    public func makeSummaryQueryRequest(
        cursor: SummaryPageCursor?,
        limit: Int
    ) -> SummaryQueryRequest {
        let trimmed = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        let coreSortOrder: SummarySortOrder = switch sortOrder {
        case .name: .name
        case .modifiedDate: .modifiedDate
        case .type: .type
        }
        return SummaryQueryRequest(
            scope: scope,
            typeFilter: typeFilter,
            folderID: folderFilter,
            unfiledOnly: unfiledOnly,
            favoritesOnly: favoritesOnly,
            codesOnly: codesOnly,
            organizationID: organizationFilter,
            collectionID: collectionFilter,
            searchQuery: trimmed.isEmpty ? nil : trimmed,
            sortOrder: coreSortOrder,
            sortPinnedFirst: sortPinnedFirst,
            cursor: cursor,
            limit: limit
        )
    }
}

/// Summary-first vault list ViewModel shared across iOS and macOS.
///
/// Architectural invariant: holds ONLY `[CipherSummary]`, delegating overview projections to
/// `VaultOverviewStore` and single/bulk/folder mutations to `VaultMutationController` — NEVER
/// holding `[PlaintextCipher]`.
@MainActor
@Observable
public final class VaultListViewModel {
    public typealias BulkOperationResult = VaultMutationController.BulkOperationResult

    public let overviewStore: VaultOverviewStore
    public let mutations: VaultMutationController

    public private(set) var summaries: [CipherSummary] = []

    /// Active query parameters (scope, filters, sort order, search text).
    public var query: VaultFilterQuery = VaultFilterQuery()

    public var selectedCipherID: String?
    public var selectedCipherIDs: Set<String> = []
    public var isMultiSelectMode: Bool = false
    public private(set) var isLoading: Bool = false
    public private(set) var isLoadingNextPage: Bool = false
    public private(set) var totalMatchedCount: Int = 0
    public private(set) var hasMorePages: Bool = false
    public var pageSize: Int = SummaryQueryRequest.defaultPageSize
    public var errorMessage: String?

    private static let prefetchThreshold = 20

    @ObservationIgnored private let listService: any VaultItemServicing
    @ObservationIgnored private let dispatcher: VaultEventDispatcher?
    @ObservationIgnored private let ownsOverviewStore: Bool
    @ObservationIgnored private var rawSummaries: [CipherSummary] = []
    @ObservationIgnored private var nextCursor: SummaryPageCursor?
    @ObservationIgnored private var loadedAccountID: String?
    @ObservationIgnored private var loadedScope: VaultScope?
    @ObservationIgnored private var loadedQuery: VaultFilterQuery?
    @ObservationIgnored private var isSearchResult: Bool = false
    @ObservationIgnored private var searchAppliedTypeFilter: CipherType?
    @ObservationIgnored private var searchAppliedFolderFilter: String?
    @ObservationIgnored private var requestID: UInt64 = 0
    @ObservationIgnored private var sessionGeneration: UInt64 = 0
    @ObservationIgnored private var activeFilterReloadTask: Task<Void, Never>?

    public init(
        core: any VaultItemServicing,
        overviewStore: VaultOverviewStore? = nil,
        dispatcher: VaultEventDispatcher? = nil
    ) {
        self.listService = core
        self.dispatcher = dispatcher
        if let overviewStore {
            self.overviewStore = overviewStore
            self.ownsOverviewStore = false
        } else {
            self.overviewStore = VaultOverviewStore(core: core, dispatcher: dispatcher)
            self.ownsOverviewStore = true
        }
        self.mutations = VaultMutationController(core: core, dispatcher: dispatcher)
    }

    isolated deinit {
        activeFilterReloadTask?.cancel()
    }

    // MARK: - Overview Projections (Forwarded to `overviewStore`)

    public var folders: [FolderSummary] { overviewStore.folders }
    public var organizations: [OrganizationSummary] { overviewStore.organizations }
    public var collections: [CollectionSummary] { overviewStore.collections }
    public var totalActiveCount: Int { overviewStore.totalActiveCount }
    public var pinnedCount: Int { overviewStore.pinnedCount }
    public var codesCount: Int { overviewStore.codesCount }
    public var unfiledCount: Int { overviewStore.unfiledCount }
    public var archivedCount: Int { overviewStore.archivedCount }
    public var trashedCount: Int { overviewStore.trashedCount }
    public var typeCounts: [CipherType: Int] { overviewStore.typeCounts }
    public var pinnedSummaries: [CipherSummary] { overviewStore.pinnedSummaries }
    public var recentActiveSummaries: [CipherSummary] { overviewStore.recentActiveSummaries }

    public func count(for type: CipherType) -> Int {
        overviewStore.count(for: type)
    }

    public func collections(for organizationID: String) -> [CollectionSummary] {
        overviewStore.collections(for: organizationID)
    }

    public func writableCollections(for organizationID: String) -> [CollectionSummary] {
        overviewStore.writableCollections(for: organizationID)
    }

    // MARK: - Mutation State (Forwarded to `mutations`)

    public var isPerformingBulkAction: Bool { mutations.isPerformingBulkAction }
    public var undoBanner: UndoBannerState? { mutations.undoBanner }

    // MARK: - Ergonomic Query Accessors (Forwarded to `query`)

    public var scope: VaultScope {
        get { query.scope }
        set {
            guard query.scope != newValue else { return }
            query.scope = newValue
            exitMultiSelectMode()
        }
    }

    public var typeFilter: CipherType? {
        get { query.typeFilter }
        set {
            guard query.typeFilter != newValue else { return }
            query.typeFilter = newValue
            handleFilterMutation()
        }
    }

    public var folderFilter: String? {
        get { query.folderFilter }
        set {
            guard query.folderFilter != newValue else { return }
            query.folderFilter = newValue
            if newValue != nil {
                query.unfiledOnly = false
            }
            handleFilterMutation()
        }
    }

    public var unfiledOnly: Bool {
        get { query.unfiledOnly }
        set {
            guard query.unfiledOnly != newValue else { return }
            query.unfiledOnly = newValue
            if newValue {
                query.folderFilter = nil
            }
            handleFilterMutation()
        }
    }

    public var favoritesOnly: Bool {
        get { query.favoritesOnly }
        set {
            guard query.favoritesOnly != newValue else { return }
            query.favoritesOnly = newValue
            handleFilterMutation()
        }
    }

    public var codesOnly: Bool {
        get { query.codesOnly }
        set {
            guard query.codesOnly != newValue else { return }
            query.codesOnly = newValue
            handleFilterMutation()
        }
    }

    public var organizationFilter: String? {
        get { query.organizationFilter }
        set {
            guard query.organizationFilter != newValue else { return }
            query.organizationFilter = newValue
            handleFilterMutation()
        }
    }

    public var collectionFilter: String? {
        get { query.collectionFilter }
        set {
            guard query.collectionFilter != newValue else { return }
            query.collectionFilter = newValue
            handleFilterMutation()
        }
    }

    public var sortOrder: VaultSortOrder {
        get { query.sortOrder }
        set {
            guard query.sortOrder != newValue else { return }
            query.sortOrder = newValue
            recomputeDisplayedSummaries()
            scheduleReloadQueryIfPaginated()
        }
    }

    /// When enabled (e.g. iPad Vault list per §6.3), pinned items sort above unpinned items.
    public var sortPinnedFirst: Bool {
        get { query.sortPinnedFirst }
        set {
            guard query.sortPinnedFirst != newValue else { return }
            query.sortPinnedFirst = newValue
            recomputeDisplayedSummaries()
            scheduleReloadQueryIfPaginated()
        }
    }

    public var searchQuery: String {
        get { query.searchQuery }
        set { query.searchQuery = newValue }
    }

    // MARK: - Filter & Query Lifecycle

    /// Updates scope and all list filters in one pass so displayed summaries are filtered and sorted once.
    public func applyFilters(
        scope: VaultScope? = nil,
        typeFilter: CipherType?,
        folderFilter: String?,
        unfiledOnly: Bool = false,
        favoritesOnly: Bool = false,
        codesOnly: Bool = false,
        organizationFilter: String? = nil,
        collectionFilter: String? = nil
    ) {
        let previousQuery = query
        var updated = query
        if let scope {
            updated.scope = scope
        }
        updated.typeFilter = typeFilter
        updated.folderFilter = unfiledOnly ? nil : folderFilter
        updated.unfiledOnly = folderFilter != nil ? false : unfiledOnly
        updated.favoritesOnly = favoritesOnly
        updated.codesOnly = codesOnly
        updated.organizationFilter = organizationFilter
        updated.collectionFilter = collectionFilter
        query = updated
        if !updated.hasSameFilterPredicates(as: previousQuery) {
            exitMultiSelectMode()
        }
        recomputeDisplayedSummaries()
        scheduleReloadQueryIfPaginated()
    }

    /// Returns `true` when overview & first page for `(accountID, scope)` are already loaded.
    public func hasLoadedSnapshot(accountID: String, scope: VaultScope) -> Bool {
        loadedAccountID == accountID && loadedScope == scope
    }

    private var needsServerReloadForCurrentFilters: Bool {
        guard let loadedQuery else { return true }
        return hasMorePages || !loadedQuery.covers(query)
    }

    /// Reloads the first non-search page for `(accountID, scope)` (for example when clearing a
    /// search query back to empty or widening a filter) directly from Core.
    public func restoreCachedSnapshotIfAvailable(accountID: String) async {
        if hasLoadedSnapshot(accountID: accountID, scope: query.scope) {
            guard isSearchResult || needsServerReloadForCurrentFilters else { return }
            await reloadQuery(accountID: accountID)
        } else {
            await load(accountID: accountID)
        }
    }

    /// Clears the active search query and reloads the browsable list for `accountID`.
    public func clearSearchAndBrowse(accountID: String) async {
        query.searchQuery = ""
        await reloadQuery(accountID: accountID)
    }

    /// Updates active sidebar/filter badge counts from an externally fetched `.active` overview or list.
    public func updateActiveCounts(from activeSummaries: [CipherSummary]) {
        overviewStore.updateActiveCounts(from: activeSummaries)
    }

    /// Applies a `VaultOverview` returned by Core to sidebar badges and preview strips.
    public func applyOverview(_ overview: VaultOverview) {
        overviewStore.applyOverview(overview)
        reconcileStaleOrganizationFilters(from: overview, recomputeIfChanged: true)
    }

    /// Loads compact `vaultOverview` (coalesced through `overviewStore`) + first bounded page
    /// of `querySummaries` for `accountID`.
    public func load(accountID: String) async {
        activeFilterReloadTask?.cancel()
        activeFilterReloadTask = nil
        if let previousAccountID = loadedAccountID, previousAccountID != accountID {
            resetForAccountSwitch()
        }
        requestID &+= 1
        let currentRequestID = requestID
        let capturedSession = sessionGeneration
        let requestedQuery = query
        let effectiveLimit: Int
        if loadedAccountID == accountID, loadedScope == requestedQuery.scope, summaries.count > pageSize {
            effectiveLimit = min(summaries.count, SummaryQueryRequest.maximumPageSize)
        } else {
            effectiveLimit = pageSize
        }
        let queryRequest = requestedQuery.makeSummaryQueryRequest(cursor: nil, limit: effectiveLimit)
        isLoading = true
        isLoadingNextPage = false
        errorMessage = nil

        do {
            let overview = try await overviewStore.loadOrThrow(
                accountID: accountID,
                force: dispatcher == nil
            )
            guard currentRequestID == requestID, capturedSession == sessionGeneration else { return }
            let page = try await listService.querySummaries(accountID: accountID, request: queryRequest)
            guard currentRequestID == requestID, capturedSession == sessionGeneration else { return }

            reconcileStaleOrganizationFilters(from: overview)
            loadedAccountID = accountID
            loadedScope = requestedQuery.scope
            loadedQuery = requestedQuery
            applySummaryPage(
                page,
                requestedTypeFilter: requestedQuery.typeFilter,
                requestedFolderFilter: requestedQuery.folderFilter
            )
            isLoading = false
        } catch {
            guard currentRequestID == requestID, capturedSession == sessionGeneration else { return }
            isLoading = false
            if error is CancellationError || Task.isCancelled {
                return
            }
            resetListState()
            if ownsOverviewStore || isLockedError(error) {
                overviewStore.clear()
            }
            loadedAccountID = nil
            loadedScope = nil
            errorMessage = error.localizedDescription
        }
    }

    /// Reloads only the current filtered/sorted/searched summary page without re-fetching `vaultOverview`.
    public func reloadQuery(accountID: String) async {
        activeFilterReloadTask?.cancel()
        activeFilterReloadTask = nil
        if let previousAccountID = loadedAccountID, previousAccountID != accountID {
            resetForAccountSwitch()
        }
        requestID &+= 1
        let currentRequestID = requestID
        let capturedSession = sessionGeneration
        let requestedQuery = query
        let queryRequest = requestedQuery.makeSummaryQueryRequest(cursor: nil, limit: pageSize)
        isLoading = true
        isLoadingNextPage = false
        errorMessage = nil

        do {
            let page = try await listService.querySummaries(accountID: accountID, request: queryRequest)
            guard currentRequestID == requestID, capturedSession == sessionGeneration else { return }

            loadedAccountID = accountID
            loadedScope = requestedQuery.scope
            loadedQuery = requestedQuery
            applySummaryPage(
                page,
                requestedTypeFilter: requestedQuery.typeFilter,
                requestedFolderFilter: requestedQuery.folderFilter
            )
            isLoading = false
        } catch {
            guard currentRequestID == requestID, capturedSession == sessionGeneration else { return }
            isLoading = false
            if error is CancellationError || Task.isCancelled {
                return
            }
            resetListState()
            if loadedAccountID != accountID || isLockedError(error) {
                if ownsOverviewStore || isLockedError(error) {
                    overviewStore.clear()
                }
                loadedAccountID = nil
                loadedScope = nil
            }
            errorMessage = error.localizedDescription
        }
    }

    /// Delegates search directly to `core.querySummaries(...)` with monotonic `requestID` fencing.
    public func search(accountID: String) async {
        await reloadQuery(accountID: accountID)
    }

    /// Prefetches the next cursor page when `currentItemID` approaches the end of `summaries`.
    public func loadNextPageIfNeeded(accountID: String, currentItemID: String) async {
        guard let cursor = nextCursor,
              loadedAccountID == accountID,
              !isLoading,
              !isLoadingNextPage,
              let index = summaries.firstIndex(where: { $0.id == currentItemID }),
              index >= max(0, summaries.count - Self.prefetchThreshold) else {
            return
        }

        let capturedRequestID = requestID
        let capturedSession = sessionGeneration
        let queryRequest = query.makeSummaryQueryRequest(cursor: cursor, limit: pageSize)
        isLoadingNextPage = true

        do {
            let page = try await listService.querySummaries(accountID: accountID, request: queryRequest)
            guard capturedRequestID == requestID, capturedSession == sessionGeneration else { return }

            if page.didRestartPagination { rawSummaries.removeAll(keepingCapacity: true) }
            var seen = Set(rawSummaries.map(\.id))
            let newItems = page.items.filter { seen.insert($0.id).inserted }
            rawSummaries.append(contentsOf: newItems)
            nextCursor = page.nextCursor
            hasMorePages = page.nextCursor != nil
            totalMatchedCount = page.totalMatchedCount
            recomputeDisplayedSummaries()
            isLoadingNextPage = false
        } catch {
            guard capturedRequestID == requestID, capturedSession == sessionGeneration else { return }
            isLoadingNextPage = false
            if error is CancellationError || Task.isCancelled {
                return
            }
            if isLockedError(error) {
                resetForAccountSwitch()
                errorMessage = error.localizedDescription
            }
        }
    }

    /// Immediately empties all cached summaries and invalidates any in-flight load/search requests.
    /// Must be called on lock, sign-out, and account switches.
    public func clear() {
        activeFilterReloadTask?.cancel()
        activeFilterReloadTask = nil
        requestID &+= 1
        sessionGeneration &+= 1
        resetListState()
        if ownsOverviewStore {
            overviewStore.clear()
        }
        mutations.clear()
        loadedAccountID = nil
        loadedScope = nil
        selectedCipherID = nil
        isMultiSelectMode = false
        errorMessage = nil
        isLoading = false
        isLoadingNextPage = false
        query.organizationFilter = nil
        query.collectionFilter = nil
    }

    // MARK: - Selection Helpers

    /// Returns `true` when every currently displayed summary is included in `selectedCipherIDs`.
    public var areAllDisplayedSelected: Bool {
        !summaries.isEmpty && summaries.allSatisfy { selectedCipherIDs.contains($0.id) }
    }

    /// Exits multi-select mode and clears bulk selections.
    public func exitMultiSelectMode() {
        isMultiSelectMode = false
        selectedCipherIDs.removeAll()
    }

    /// Selects all currently displayed summaries in multi-select mode.
    public func selectAllDisplayed() {
        selectedCipherIDs = Set(summaries.map(\.id))
    }

    // MARK: - Mutation Delegation

    public func toggleFavorite(accountID: String, cipherID: String) async throws {
        errorMessage = nil
        let knownFavorite = (rawSummaries.first(where: { $0.id == cipherID })
            ?? overviewStore.pinnedSummaries.first(where: { $0.id == cipherID }))?.favorite
        do {
            try await mutations.toggleFavorite(
                accountID: accountID,
                cipherID: cipherID,
                knownFavorite: knownFavorite
            )
            await reloadDirectlyIfUnattached(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    @discardableResult
    public func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        errorMessage = nil
        do {
            let created = try await mutations.createFolder(accountID: accountID, name: name)
            await reloadDirectlyIfUnattached(accountID: accountID)
            return created
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    @discardableResult
    public func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary {
        errorMessage = nil
        do {
            let renamed = try await mutations.renameFolder(
                accountID: accountID,
                folderID: folderID,
                name: name
            )
            await reloadDirectlyIfUnattached(accountID: accountID)
            return renamed
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func deleteFolder(accountID: String, folderID: String) async throws {
        errorMessage = nil
        do {
            try await mutations.deleteFolder(accountID: accountID, folderID: folderID)
            if folderFilter == folderID {
                folderFilter = nil
            }
            await reloadDirectlyIfUnattached(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func archiveCipher(accountID: String, cipherID: String) async throws {
        errorMessage = nil
        do {
            try await mutations.archiveCipher(
                accountID: accountID,
                cipherID: cipherID,
                cipherName: cipherName(for: cipherID)
            )
            selectedCipherIDs.remove(cipherID)
            if selectedCipherID == cipherID && query.scope == .active {
                selectedCipherID = nil
            }
            await reloadDirectlyIfUnattached(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func unarchiveCipher(accountID: String, cipherID: String) async throws {
        errorMessage = nil
        do {
            try await mutations.unarchiveCipher(
                accountID: accountID,
                cipherID: cipherID,
                cipherName: cipherName(for: cipherID)
            )
            selectedCipherIDs.remove(cipherID)
            if selectedCipherID == cipherID && query.scope == .archived {
                selectedCipherID = nil
            }
            await reloadDirectlyIfUnattached(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func trashCipher(accountID: String, cipherID: String) async throws {
        errorMessage = nil
        do {
            try await mutations.trashCipher(
                accountID: accountID,
                cipherID: cipherID,
                cipherName: cipherName(for: cipherID)
            )
            selectedCipherIDs.remove(cipherID)
            if selectedCipherID == cipherID && query.scope != .trashed {
                selectedCipherID = nil
            }
            await reloadDirectlyIfUnattached(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func restoreCipher(accountID: String, cipherID: String) async throws {
        errorMessage = nil
        do {
            try await mutations.restoreCipher(
                accountID: accountID,
                cipherID: cipherID,
                cipherName: cipherName(for: cipherID)
            )
            selectedCipherIDs.remove(cipherID)
            if selectedCipherID == cipherID && query.scope == .trashed {
                selectedCipherID = nil
            }
            await reloadDirectlyIfUnattached(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {
        errorMessage = nil
        do {
            try await mutations.permanentlyDeleteCipher(accountID: accountID, cipherID: cipherID)
            selectedCipherIDs.remove(cipherID)
            if selectedCipherID == cipherID {
                selectedCipherID = nil
            }
            await reloadDirectlyIfUnattached(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    @discardableResult
    public func emptyTrash(accountID: String) async throws -> Int {
        errorMessage = nil
        do {
            let deletedCount = try await mutations.emptyTrash(accountID: accountID)
            if query.scope == .trashed {
                selectedCipherID = nil
                exitMultiSelectMode()
            }
            await reloadDirectlyIfUnattached(accountID: accountID)
            return deletedCount
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func performUndo(accountID: String) async throws {
        errorMessage = nil
        do {
            try await mutations.performUndo(accountID: accountID)
            await reloadDirectlyIfUnattached(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func dismissUndoBanner() {
        mutations.dismissUndoBanner()
    }

    @discardableResult
    public func cloneCipher(
        accountID: String,
        cipherID: String,
        repromptPassword: String? = nil
    ) async throws -> CipherSummary {
        let capturedSession = sessionGeneration
        errorMessage = nil
        do {
            let cloned = try await mutations.cloneCipher(
                accountID: accountID,
                cipherID: cipherID,
                repromptPassword: repromptPassword
            )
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

    @discardableResult
    public func bulkMoveToFolder(
        accountID: String,
        cipherIDs: Set<String>,
        folderID: String?
    ) async -> BulkOperationResult {
        await finalizeBulkOperation(accountID: accountID, cipherIDs: cipherIDs) {
            await mutations.bulkMoveToFolder(
                accountID: accountID,
                cipherIDs: cipherIDs,
                folderID: folderID
            )
        }
    }

    @discardableResult
    public func bulkArchive(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await finalizeBulkOperation(accountID: accountID, cipherIDs: cipherIDs) {
            await mutations.bulkArchive(accountID: accountID, cipherIDs: cipherIDs)
        }
    }

    @discardableResult
    public func bulkUnarchive(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await finalizeBulkOperation(accountID: accountID, cipherIDs: cipherIDs) {
            await mutations.bulkUnarchive(accountID: accountID, cipherIDs: cipherIDs)
        }
    }

    @discardableResult
    public func bulkTrash(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await finalizeBulkOperation(accountID: accountID, cipherIDs: cipherIDs) {
            await mutations.bulkTrash(accountID: accountID, cipherIDs: cipherIDs)
        }
    }

    @discardableResult
    public func bulkRestore(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await finalizeBulkOperation(accountID: accountID, cipherIDs: cipherIDs) {
            await mutations.bulkRestore(accountID: accountID, cipherIDs: cipherIDs)
        }
    }

    @discardableResult
    public func bulkPermanentlyDelete(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await finalizeBulkOperation(accountID: accountID, cipherIDs: cipherIDs) {
            await mutations.bulkPermanentlyDelete(accountID: accountID, cipherIDs: cipherIDs)
        }
    }

    // MARK: - Private Helpers

    private func handleFilterMutation() {
        exitMultiSelectMode()
        recomputeDisplayedSummaries()
        scheduleReloadQueryIfPaginated()
    }

    private func reloadDirectlyIfUnattached(accountID: String) async {
        if dispatcher == nil {
            await load(accountID: accountID)
        }
    }

    private func finalizeBulkOperation(
        accountID: String,
        cipherIDs: Set<String>,
        perform: () async -> BulkOperationResult
    ) async -> BulkOperationResult {
        guard !cipherIDs.isEmpty, !mutations.isPerformingBulkAction else {
            return BulkOperationResult(succeededCount: 0, failedCount: 0)
        }
        let capturedSession = sessionGeneration
        errorMessage = nil
        let result = await perform()
        guard sessionGeneration == capturedSession else {
            return result
        }
        if let selected = selectedCipherID, cipherIDs.contains(selected) {
            selectedCipherID = nil
        }
        selectedCipherIDs.subtract(cipherIDs)
        isMultiSelectMode = false
        await reloadDirectlyIfUnattached(accountID: accountID)
        guard sessionGeneration == capturedSession else {
            return result
        }
        if result.failedCount > 0, let mutationError = mutations.errorMessage {
            errorMessage = mutationError
        }
        return result
    }

    private func scheduleReloadQueryIfPaginated() {
        guard let accountID = loadedAccountID, needsServerReloadForCurrentFilters else { return }
        activeFilterReloadTask?.cancel()
        activeFilterReloadTask = Task { [weak self] in
            guard !Task.isCancelled, let self else { return }
            self.activeFilterReloadTask = nil
            await self.reloadQuery(accountID: accountID)
        }
    }

    private func reconcileStaleOrganizationFilters(
        from overview: VaultOverview,
        recomputeIfChanged: Bool = false
    ) {
        let enabledOrgIDs = Set(overview.organizations.filter(\.enabled).map(\.id))
        var didChange = false
        if let activeOrg = query.organizationFilter, !enabledOrgIDs.contains(activeOrg) {
            query.organizationFilter = nil
            didChange = true
        }
        if let activeCol = query.collectionFilter {
            let stillValid = overview.collections.contains {
                $0.id == activeCol && enabledOrgIDs.contains($0.organizationID)
            }
            if !stillValid {
                query.collectionFilter = nil
                didChange = true
            }
        }
        if didChange && recomputeIfChanged {
            handleFilterMutation()
        }
    }

    private func applySummaryPage(
        _ page: SummaryPageResponse,
        requestedTypeFilter: CipherType?,
        requestedFolderFilter: String?
    ) {
        rawSummaries = page.items
        nextCursor = page.nextCursor
        hasMorePages = page.nextCursor != nil
        totalMatchedCount = page.totalMatchedCount
        isSearchResult = page.isSearchResult
        searchAppliedTypeFilter = page.isSearchResult ? requestedTypeFilter : nil
        searchAppliedFolderFilter = page.isSearchResult ? requestedFolderFilter : nil
        recomputeDisplayedSummaries()
    }

    private func resetListState() {
        rawSummaries = []
        summaries = []
        nextCursor = nil
        hasMorePages = false
        totalMatchedCount = 0
        loadedQuery = nil
        selectedCipherIDs = []
        isSearchResult = false
        searchAppliedTypeFilter = nil
        searchAppliedFolderFilter = nil
    }

    private func resetForAccountSwitch() {
        sessionGeneration &+= 1
        mutations.invalidateSession()
        resetListState()
        if ownsOverviewStore {
            overviewStore.clear()
        }
        loadedAccountID = nil
        loadedScope = nil
        selectedCipherID = nil
        isMultiSelectMode = false
    }

    private func isLockedError(_ error: Error) -> Bool {
        if let coreError = error as? VaultCoreError, case .locked = coreError {
            return true
        }
        return false
    }

    private func cipherName(for cipherID: String) -> String {
        summaries.first(where: { $0.id == cipherID })?.name
            ?? rawSummaries.first(where: { $0.id == cipherID })?.name
            ?? "Item"
    }

    private func recomputeDisplayedSummaries() {
        let applyTypeFilter = !isSearchResult || query.typeFilter != searchAppliedTypeFilter
        let applyFolderFilter = !isSearchResult || query.folderFilter != searchAppliedFolderFilter
        var filtered: [CipherSummary] = []
        filtered.reserveCapacity(rawSummaries.count)

        for summary in rawSummaries {
            if applyTypeFilter, let typeFilter = query.typeFilter, summary.type != typeFilter {
                continue
            }
            if let folderFilter = query.folderFilter {
                if applyFolderFilter && summary.folderID != folderFilter {
                    continue
                }
            } else if query.unfiledOnly {
                if let fid = summary.folderID, !fid.isEmpty {
                    continue
                }
            }
            if query.favoritesOnly && !summary.favorite {
                continue
            }
            if query.codesOnly && !summary.hasTOTP {
                continue
            }
            if let organizationFilter = query.organizationFilter,
               summary.organizationID != organizationFilter {
                continue
            }
            if let collectionFilter = query.collectionFilter,
               !summary.collectionIDs.contains(collectionFilter) {
                continue
            }
            filtered.append(summary)
        }

        if !isSearchResult {
            let sortPinnedFirst = query.sortPinnedFirst
            switch query.sortOrder {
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
        if !selectedCipherIDs.isEmpty {
            let visibleIDs = Set(filtered.map(\.id))
            let pruned = selectedCipherIDs.intersection(visibleIDs)
            if pruned != selectedCipherIDs {
                selectedCipherIDs = pruned
                if !isMultiSelectMode && pruned.count == 1 && selectedCipherID == nil {
                    selectedCipherID = pruned.first
                }
            }
        }
    }
}
