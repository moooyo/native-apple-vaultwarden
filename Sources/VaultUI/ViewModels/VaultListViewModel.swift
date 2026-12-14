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
                scheduleReloadQueryIfPaginated()
            }
        }
    }

    public func count(for type: CipherType) -> Int {
        typeCounts[type] ?? 0
    }

    public var scope: VaultScope = .active {
        didSet {
            if !isBatchUpdatingFilters && oldValue != scope {
                exitMultiSelectMode()
            }
        }
    }
    public var typeFilter: CipherType? {
        didSet {
            if !isBatchUpdatingFilters && oldValue != typeFilter {
                exitMultiSelectMode()
                recomputeDisplayedSummaries()
                scheduleReloadQueryIfPaginated()
            }
        }
    }
    public var folderFilter: String? {
        didSet {
            if !isBatchUpdatingFilters && oldValue != folderFilter {
                if folderFilter != nil {
                    unfiledOnly = false
                }
                exitMultiSelectMode()
                recomputeDisplayedSummaries()
                scheduleReloadQueryIfPaginated()
            }
        }
    }
    public var unfiledOnly: Bool = false {
        didSet {
            if !isBatchUpdatingFilters && oldValue != unfiledOnly {
                if unfiledOnly {
                    folderFilter = nil
                }
                exitMultiSelectMode()
                recomputeDisplayedSummaries()
                scheduleReloadQueryIfPaginated()
            }
        }
    }
    public var favoritesOnly: Bool = false {
        didSet {
            if !isBatchUpdatingFilters && oldValue != favoritesOnly {
                exitMultiSelectMode()
                recomputeDisplayedSummaries()
                scheduleReloadQueryIfPaginated()
            }
        }
    }
    public var codesOnly: Bool = false {
        didSet {
            if !isBatchUpdatingFilters && oldValue != codesOnly {
                exitMultiSelectMode()
                recomputeDisplayedSummaries()
                scheduleReloadQueryIfPaginated()
            }
        }
    }
    public var organizationFilter: String? {
        didSet {
            if !isBatchUpdatingFilters && oldValue != organizationFilter {
                exitMultiSelectMode()
                recomputeDisplayedSummaries()
                scheduleReloadQueryIfPaginated()
            }
        }
    }
    public var collectionFilter: String? {
        didSet {
            if !isBatchUpdatingFilters && oldValue != collectionFilter {
                exitMultiSelectMode()
                recomputeDisplayedSummaries()
                scheduleReloadQueryIfPaginated()
            }
        }
    }

    /// Returns collections belonging to `organizationID`, sorted alphabetically.
    public func collections(for organizationID: String) -> [CollectionSummary] {
        collections
            .filter { $0.organizationID == organizationID }
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    /// Returns writable (`!readOnly`) collections belonging to `organizationID`.
    public func writableCollections(for organizationID: String) -> [CollectionSummary] {
        collections(for: organizationID).filter { !$0.readOnly }
    }
    public var sortOrder: VaultSortOrder = .name {
        didSet {
            if !isBatchUpdatingFilters && oldValue != sortOrder {
                recomputeDisplayedSummaries()
                scheduleReloadQueryIfPaginated()
            }
        }
    }
    public var searchQuery: String = ""
    public var selectedCipherID: String?
    public var selectedCipherIDs: Set<String> = []
    public var isMultiSelectMode: Bool = false
    public private(set) var isPerformingBulkAction: Bool = false
    public private(set) var isLoading: Bool = false
    public private(set) var isLoadingNextPage: Bool = false
    public private(set) var totalMatchedCount: Int = 0
    public private(set) var hasMorePages: Bool = false
    public var pageSize: Int = SummaryQueryRequest.defaultPageSize
    public var errorMessage: String?
    public private(set) var undoBanner: UndoBannerState?
    /// Availability of the local derived search index for foreground degraded browsing.
    public private(set) var searchIndexStatus: SearchIndexStatus = .ready
    /// `true` when a nonblank search query was deferred because the search index is not ready.
    public private(set) var isSearchDeferred: Bool = false
    /// `true` while a user-initiated `retrySearchIndex(accountID:)` request is in flight.
    public private(set) var isRetryingSearchIndex: Bool = false

    /// `true` when browse pages are temporarily shown newest-first while the index is not ready.
    public var isUsingTemporarySortOrder: Bool {
        searchIndexStatus != .ready
    }

    private static let prefetchThreshold = 20

    private struct LoadedFilterSnapshot: Equatable {
        let scope: VaultScope
        let typeFilter: CipherType?
        let folderFilter: String?
        let unfiledOnly: Bool
        let favoritesOnly: Bool
        let codesOnly: Bool
        let organizationFilter: String?
        let collectionFilter: String?

        /// Returns `true` when `current` is guaranteed to be a subset of items already fetched
        /// under `self` (no server-side predicate was widened or switched).
        func covers(_ current: LoadedFilterSnapshot) -> Bool {
            guard scope == current.scope else { return false }
            if let loadedType = typeFilter, current.typeFilter != loadedType { return false }
            if let loadedFolder = folderFilter, current.folderFilter != loadedFolder { return false }
            if unfiledOnly && !current.unfiledOnly { return false }
            if favoritesOnly && !current.favoritesOnly { return false }
            if codesOnly && !current.codesOnly { return false }
            if let loadedOrg = organizationFilter, current.organizationFilter != loadedOrg { return false }
            if let loadedCol = collectionFilter, current.collectionFilter != loadedCol { return false }
            return true
        }
    }

    private let listService: any VaultListServicing
    private let searchRecoveryCore: (any SearchRecoveryServicing)?
    private let searchIndexPollInterval: Duration
    private let maxSearchIndexPollAttempts: Int
    private var rawSummaries: [CipherSummary] = []
    private var nextCursor: SummaryPageCursor?
    private var loadedAccountID: String?
    private var loadedScope: VaultScope?
    private var loadedFilterSnapshot: LoadedFilterSnapshot?
    private var isSearchResult: Bool = false
    private var searchAppliedTypeFilter: CipherType?
    private var searchAppliedFolderFilter: String?
    private var isBatchUpdatingFilters: Bool = false
    private var requestID: UInt64 = 0
    private var sessionGeneration: UInt64 = 0
    private var activeFilterReloadTask: Task<Void, Never>?
    private var searchIndexPollTask: Task<Void, Never>?
    private var searchIndexPollToken: UInt64 = 0
    private var searchIndexPollAccountID: String?
    private var searchIndexPollSessionGeneration: UInt64 = 0

    public init(
        capabilities: VaultListCapabilities,
        searchIndexPollInterval: Duration = .milliseconds(500),
        maxSearchIndexPollAttempts: Int = 240
    ) {
        self.listService = capabilities.list
        self.searchRecoveryCore = capabilities.searchRecovery
        self.searchIndexPollInterval = searchIndexPollInterval
        self.maxSearchIndexPollAttempts = max(0, maxSearchIndexPollAttempts)
    }

    public convenience init(
        service: any VaultListServicing,
        searchRecovery: (any SearchRecoveryServicing)? = nil,
        searchIndexPollInterval: Duration = .milliseconds(500),
        maxSearchIndexPollAttempts: Int = 240
    ) {
        self.init(
            capabilities: VaultListCapabilities(list: service, searchRecovery: searchRecovery),
            searchIndexPollInterval: searchIndexPollInterval,
            maxSearchIndexPollAttempts: maxSearchIndexPollAttempts
        )
    }

    public convenience init(
        core: any VaultItemServicing,
        searchRecovery: (any SearchRecoveryServicing)? = nil,
        searchIndexPollInterval: Duration = .milliseconds(500),
        maxSearchIndexPollAttempts: Int = 240
    ) {
        self.init(
            capabilities: VaultListCapabilities(items: core, searchRecovery: searchRecovery),
            searchIndexPollInterval: searchIndexPollInterval,
            maxSearchIndexPollAttempts: maxSearchIndexPollAttempts
        )
    }

    isolated deinit {
        activeFilterReloadTask?.cancel()
        searchIndexPollTask?.cancel()
    }

    private func summarySortOrder(for order: VaultSortOrder) -> SummarySortOrder {
        switch order {
        case .name: return .name
        case .modifiedDate: return .modifiedDate
        case .type: return .type
        }
    }

    private func makeQueryRequest(
        cursor: SummaryPageCursor?,
        limit: Int
    ) -> SummaryQueryRequest {
        let trimmed = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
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
            sortOrder: summarySortOrder(for: sortOrder),
            sortPinnedFirst: sortPinnedFirst,
            cursor: cursor,
            limit: limit
        )
    }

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
        let previousSnapshot = currentFilterSnapshot
        isBatchUpdatingFilters = true
        if let scope {
            self.scope = scope
        }
        self.typeFilter = typeFilter
        self.folderFilter = unfiledOnly ? nil : folderFilter
        self.unfiledOnly = folderFilter != nil ? false : unfiledOnly
        self.favoritesOnly = favoritesOnly
        self.codesOnly = codesOnly
        self.organizationFilter = organizationFilter
        self.collectionFilter = collectionFilter
        isBatchUpdatingFilters = false
        if currentFilterSnapshot != previousSnapshot {
            exitMultiSelectMode()
        }
        recomputeDisplayedSummaries()
        scheduleReloadQueryIfPaginated()
    }

    /// Returns `true` when overview & first page for `(accountID, scope)` are already loaded.
    public func hasLoadedSnapshot(accountID: String, scope: VaultScope) -> Bool {
        loadedAccountID == accountID && loadedScope == scope
    }

    private var currentFilterSnapshot: LoadedFilterSnapshot {
        LoadedFilterSnapshot(
            scope: scope,
            typeFilter: typeFilter,
            folderFilter: folderFilter,
            unfiledOnly: unfiledOnly,
            favoritesOnly: favoritesOnly,
            codesOnly: codesOnly,
            organizationFilter: organizationFilter,
            collectionFilter: collectionFilter
        )
    }

    private var needsServerReloadForCurrentFilters: Bool {
        guard let loaded = loadedFilterSnapshot else { return true }
        return hasMorePages || isSearchDeferred || !loaded.covers(currentFilterSnapshot)
    }

    /// Reloads the first non-search page for `(accountID, scope)` (for example when clearing a
    /// search query back to empty or widening a SQL-pushed filter) directly from Core.
    public func restoreCachedSnapshotIfAvailable(accountID: String) async {
        if hasLoadedSnapshot(accountID: accountID, scope: scope) {
            guard isSearchResult || isSearchDeferred || needsServerReloadForCurrentFilters else { return }
            await reloadQuery(accountID: accountID)
        } else {
            await load(accountID: accountID)
        }
    }

    /// Clears the active search query and reloads the browsable list for `accountID`.
    public func clearSearchAndBrowse(accountID: String) async {
        searchQuery = ""
        await reloadQuery(accountID: accountID)
    }

    /// Requests a local search index rebuild after `.unavailable` and reloads the active view.
    public func retrySearchIndex(accountID: String) async {
        guard let recovery = searchRecoveryCore, !isRetryingSearchIndex else { return }
        if let previousAccountID = loadedAccountID, previousAccountID != accountID {
            resetForAccountSwitch()
        }
        let capturedSession = sessionGeneration
        isRetryingSearchIndex = true
        errorMessage = nil
        defer {
            if sessionGeneration == capturedSession {
                isRetryingSearchIndex = false
            }
        }

        do {
            try await recovery.retrySearchIndex(accountID: accountID)
            guard sessionGeneration == capturedSession, !Task.isCancelled else { return }
            await load(accountID: accountID)
        } catch {
            guard sessionGeneration == capturedSession else { return }
            if error is CancellationError || Task.isCancelled {
                return
            }
            if isLockedError(error) {
                resetForAccountSwitch()
            }
            errorMessage = error.localizedDescription
        }
    }

    /// Updates active sidebar/filter badge counts from an externally fetched `.active` overview or list.
    public func updateActiveCounts(from activeSummaries: [CipherSummary]) {
        recomputeActiveCounts(from: activeSummaries)
    }

    /// Applies a `VaultOverview` returned by Core to sidebar badges and preview strips.
    public func applyOverview(_ overview: VaultOverview) {
        if folders != overview.folders { folders = overview.folders }
        if organizations != overview.organizations { organizations = overview.organizations }
        if collections != overview.collections { collections = overview.collections }
        // Automatically clear stale organization/collection filters if an org was disabled or removed on sync.
        let enabledOrgIDs = Set(overview.organizations.filter(\.enabled).map(\.id))
        if let activeOrg = organizationFilter, !enabledOrgIDs.contains(activeOrg) {
            organizationFilter = nil
        }
        if let activeCol = collectionFilter {
            let stillValid = overview.collections.contains {
                $0.id == activeCol && enabledOrgIDs.contains($0.organizationID)
            }
            if !stillValid {
                collectionFilter = nil
            }
        }
        if pendingOutboxCount != overview.pendingOutboxCount { pendingOutboxCount = overview.pendingOutboxCount }
        if outboxIssuesCount != overview.outboxIssuesCount { outboxIssuesCount = overview.outboxIssuesCount }
        if totalActiveCount != overview.totalActiveCount { totalActiveCount = overview.totalActiveCount }
        if pinnedCount != overview.pinnedCount { pinnedCount = overview.pinnedCount }
        if codesCount != overview.codesCount { codesCount = overview.codesCount }
        if unfiledCount != overview.unfiledCount { unfiledCount = overview.unfiledCount }
        if archivedCount != overview.archivedCount { archivedCount = overview.archivedCount }
        if trashedCount != overview.trashedCount { trashedCount = overview.trashedCount }
        if typeCounts != overview.typeCounts { typeCounts = overview.typeCounts }
        if pinnedSummaries != overview.pinnedSummaries { pinnedSummaries = overview.pinnedSummaries }
        if recentActiveSummaries != overview.recentActiveSummaries { recentActiveSummaries = overview.recentActiveSummaries }
    }

    /// Loads compact `vaultOverview` + first bounded page of `querySummaries` for `accountID`.
    /// Prefers `SearchRecoveryServicing` interactive methods when `core` conforms.
    public func load(accountID: String) async {
        activeFilterReloadTask?.cancel()
        activeFilterReloadTask = nil
        if let previousAccountID = loadedAccountID, previousAccountID != accountID {
            resetForAccountSwitch()
        }
        requestID &+= 1
        let currentRequestID = requestID
        let capturedSession = sessionGeneration
        let requestedScope = scope
        let requestedTypeFilter = typeFilter
        let requestedFolderFilter = folderFilter
        let requestedFilterSnapshot = currentFilterSnapshot
        let effectiveLimit: Int
        if loadedAccountID == accountID, loadedScope == requestedScope, summaries.count > pageSize {
            effectiveLimit = min(summaries.count, SummaryQueryRequest.maximumPageSize)
        } else {
            effectiveLimit = pageSize
        }
        let queryRequest = makeQueryRequest(cursor: nil, limit: effectiveLimit)
        isLoading = true
        isLoadingNextPage = false
        errorMessage = nil

        do {
            let overview = try await fetchOverview(accountID: accountID)
            guard currentRequestID == requestID, capturedSession == sessionGeneration else { return }
            let interactive = try await fetchSummaryPage(accountID: accountID, request: queryRequest)
            guard currentRequestID == requestID, capturedSession == sessionGeneration else { return }

            applyOverview(overview)
            loadedAccountID = accountID
            loadedScope = requestedScope
            loadedFilterSnapshot = requestedFilterSnapshot
            applySummaryPage(
                interactive.page,
                status: interactive.status,
                hasNonblankQuery: queryRequest.searchQuery != nil,
                requestedTypeFilter: requestedTypeFilter,
                requestedFolderFilter: requestedFolderFilter
            )
            isLoading = false
            reconcileSearchIndexMonitoring(accountID: accountID, status: interactive.status)
        } catch {
            guard currentRequestID == requestID, capturedSession == sessionGeneration else { return }
            isLoading = false
            if error is CancellationError || Task.isCancelled {
                return
            }
            resetListState()
            resetOverviewState()
            loadedAccountID = nil
            loadedScope = nil
            searchIndexStatus = .ready
            stopSearchIndexMonitoring()
            errorMessage = error.localizedDescription
        }
    }

    /// Reloads only the current filtered/sorted/searched summary page without re-fetching `vaultOverview`,
    /// except when the search index transitions from degraded to `.ready`.
    public func reloadQuery(accountID: String) async {
        activeFilterReloadTask?.cancel()
        activeFilterReloadTask = nil
        if let previousAccountID = loadedAccountID, previousAccountID != accountID {
            resetForAccountSwitch()
        }
        requestID &+= 1
        let currentRequestID = requestID
        let capturedSession = sessionGeneration
        let previousStatus = searchIndexStatus
        let requestedScope = scope
        let requestedTypeFilter = typeFilter
        let requestedFolderFilter = folderFilter
        let requestedFilterSnapshot = currentFilterSnapshot
        let queryRequest = makeQueryRequest(cursor: nil, limit: pageSize)
        isLoading = true
        isLoadingNextPage = false
        errorMessage = nil

        do {
            let interactive = try await fetchSummaryPage(accountID: accountID, request: queryRequest)
            guard currentRequestID == requestID, capturedSession == sessionGeneration else { return }

            if previousStatus != .ready && interactive.status == .ready {
                let overview = try await fetchOverview(accountID: accountID)
                guard currentRequestID == requestID, capturedSession == sessionGeneration else { return }
                applyOverview(overview)
            }

            loadedAccountID = accountID
            loadedScope = requestedScope
            loadedFilterSnapshot = requestedFilterSnapshot
            applySummaryPage(
                interactive.page,
                status: interactive.status,
                hasNonblankQuery: queryRequest.searchQuery != nil,
                requestedTypeFilter: requestedTypeFilter,
                requestedFolderFilter: requestedFolderFilter
            )
            isLoading = false
            reconcileSearchIndexMonitoring(accountID: accountID, status: interactive.status)
        } catch {
            guard currentRequestID == requestID, capturedSession == sessionGeneration else { return }
            isLoading = false
            if error is CancellationError || Task.isCancelled {
                return
            }
            resetListState()
            stopSearchIndexMonitoring()
            if loadedAccountID != accountID || isLockedError(error) {
                resetOverviewState()
                loadedAccountID = nil
                loadedScope = nil
                searchIndexStatus = .ready
            }
            errorMessage = error.localizedDescription
        }
    }

    /// Delegates search directly to `core.querySummaries(...)` (or `interactiveSummaries(...)`)
    /// with monotonic `requestID` fencing.
    public func search(accountID: String) async {
        await reloadQuery(accountID: accountID)
    }

    /// Prefetches the next cursor page when `currentItemID` approaches the end of `summaries`.
    public func loadNextPageIfNeeded(accountID: String, currentItemID: String) async {
        guard let cursor = nextCursor,
              loadedAccountID == accountID,
              !isLoading,
              !isLoadingNextPage,
              !isSearchDeferred,
              let index = summaries.firstIndex(where: { $0.id == currentItemID }),
              index >= max(0, summaries.count - Self.prefetchThreshold) else {
            return
        }

        let capturedRequestID = requestID
        let capturedSession = sessionGeneration
        let previousStatus = searchIndexStatus
        let queryRequest = makeQueryRequest(cursor: cursor, limit: pageSize)
        isLoadingNextPage = true

        do {
            let interactive = try await fetchSummaryPage(accountID: accountID, request: queryRequest)
            guard capturedRequestID == requestID, capturedSession == sessionGeneration else { return }

            let page = interactive.page
            let status = interactive.status

            if status != .ready && queryRequest.searchQuery != nil {
                applySummaryPage(
                    page,
                    status: status,
                    hasNonblankQuery: true,
                    requestedTypeFilter: typeFilter,
                    requestedFolderFilter: folderFilter
                )
                isLoadingNextPage = false
                reconcileSearchIndexMonitoring(accountID: accountID, status: status)
                return
            }

            if previousStatus != .ready && status == .ready {
                isLoadingNextPage = false
                stopSearchIndexMonitoring()
                if page.didRestartPagination {
                    let overview = try await fetchOverview(accountID: accountID)
                    guard capturedRequestID == requestID, capturedSession == sessionGeneration else { return }
                    applyOverview(overview)
                    applySummaryPage(
                        page,
                        status: .ready,
                        hasNonblankQuery: queryRequest.searchQuery != nil,
                        requestedTypeFilter: typeFilter,
                        requestedFolderFilter: folderFilter
                    )
                } else {
                    await load(accountID: accountID)
                }
                return
            }

            if searchIndexStatus != status {
                searchIndexStatus = status
            }
            if page.didRestartPagination { rawSummaries.removeAll(keepingCapacity: true) }
            var seen = Set(rawSummaries.map(\.id))
            let newItems = page.items.filter { seen.insert($0.id).inserted }
            rawSummaries.append(contentsOf: newItems)
            nextCursor = page.nextCursor
            hasMorePages = page.nextCursor != nil
            totalMatchedCount = page.totalMatchedCount
            recomputeDisplayedSummaries()
            isLoadingNextPage = false
            reconcileSearchIndexMonitoring(accountID: accountID, status: status)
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

    private func scheduleReloadQueryIfPaginated() {
        guard let accountID = loadedAccountID, needsServerReloadForCurrentFilters else { return }
        activeFilterReloadTask?.cancel()
        activeFilterReloadTask = Task { [weak self] in
            guard !Task.isCancelled, let self else { return }
            // Detach before calling `reloadQuery` so it does not cancel its own running task.
            self.activeFilterReloadTask = nil
            await self.reloadQuery(accountID: accountID)
        }
    }

    /// Immediately empties all cached summaries and invalidates any in-flight load/search requests.
    /// Must be called on lock, sign-out, and account switches.
    public func clear() {
        activeFilterReloadTask?.cancel()
        activeFilterReloadTask = nil
        stopSearchIndexMonitoring()
        requestID &+= 1
        sessionGeneration &+= 1
        resetListState()
        resetOverviewState()
        loadedAccountID = nil
        loadedScope = nil
        selectedCipherID = nil
        isMultiSelectMode = false
        isPerformingBulkAction = false
        undoBanner = nil
        errorMessage = nil
        isLoading = false
        isLoadingNextPage = false
        searchIndexStatus = .ready
        isRetryingSearchIndex = false
        organizationFilter = nil
        collectionFilter = nil
    }

    /// Toggles the pinned (`favorite`) flag on `cipherID` via a minimal `CipherPatch` and reloads.
    public func toggleFavorite(accountID: String, cipherID: String) async throws {
        errorMessage = nil
        do {
            let currentFavorite: Bool
            if let summary = rawSummaries.first(where: { $0.id == cipherID })
                ?? pinnedSummaries.first(where: { $0.id == cipherID }) {
                currentFavorite = summary.favorite
            } else {
                currentFavorite = try await listService.cipherDetail(accountID: accountID, cipherID: cipherID).favorite
            }
            _ = try await listService.patchCipher(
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
            let created = try await listService.createFolder(accountID: accountID, name: trimmed)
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
            let renamed = try await listService.renameFolder(accountID: accountID, folderID: folderID, name: trimmed)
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
            try await listService.deleteFolder(accountID: accountID, folderID: folderID)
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
            try await listService.archiveCipher(accountID: accountID, cipherID: cipherID)
            selectedCipherIDs.remove(cipherID)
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
            try await listService.unarchiveCipher(accountID: accountID, cipherID: cipherID)
            selectedCipherIDs.remove(cipherID)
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
            try await listService.trashCipher(accountID: accountID, cipherID: cipherID)
            selectedCipherIDs.remove(cipherID)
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
            try await listService.restoreCipher(accountID: accountID, cipherID: cipherID)
            selectedCipherIDs.remove(cipherID)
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
            try await listService.permanentlyDeleteCipher(accountID: accountID, cipherID: cipherID)
            selectedCipherIDs.remove(cipherID)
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
            let deletedCount = try await listService.emptyTrash(accountID: accountID)
            if scope == .trashed {
                selectedCipherID = nil
                exitMultiSelectMode()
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
                try await listService.restoreCipher(accountID: accountID, cipherID: cipherID)
            case .restored(let cipherID, _):
                try await listService.trashCipher(accountID: accountID, cipherID: cipherID)
            case .archived(let cipherID, _):
                try await listService.unarchiveCipher(accountID: accountID, cipherID: cipherID)
            case .unarchived(let cipherID, _):
                try await listService.archiveCipher(accountID: accountID, cipherID: cipherID)
            }
            await load(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Summary of a sequential bulk mutation across multiple selected vault items.
    public struct BulkOperationResult: Sendable, Equatable {
        public let succeededCount: Int
        public let failedCount: Int

        public init(succeededCount: Int, failedCount: Int) {
            self.succeededCount = succeededCount
            self.failedCount = failedCount
        }
    }

    /// Creates a personal duplicate of `cipherID` and reloads the vault list.
    /// Fenced by `sessionGeneration` so account switches/locks cannot overwrite the new session.
    @discardableResult
    public func cloneCipher(
        accountID: String,
        cipherID: String,
        repromptPassword: String? = nil
    ) async throws -> CipherSummary {
        let capturedSession = sessionGeneration
        errorMessage = nil
        do {
            let cloned = try await listService.cloneCipher(
                accountID: accountID,
                cipherID: cipherID,
                repromptPassword: repromptPassword
            )
            guard sessionGeneration == capturedSession else {
                throw VaultCoreError.locked
            }
            // If cloning from a scope/filter that cannot contain the new personal unpinned active item
            // (e.g. Archive, Pinned, Organization, or Collection), switch to Active All Items so the
            // newly created clone is visible in `summaries` and all toolbar/menu commands stay enabled.
            if scope != .active || favoritesOnly || organizationFilter != nil || collectionFilter != nil {
                applyFilters(
                    scope: .active,
                    typeFilter: nil,
                    folderFilter: cloned.folderID
                )
            }
            await load(accountID: accountID)
            guard sessionGeneration == capturedSession else {
                throw VaultCoreError.locked
            }
            if summaries.contains(where: { $0.id == cloned.id }) {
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

    /// Moves all `cipherIDs` to `folderID` (`nil` = Unfiled). Items that fail validation,
    /// read-only checks, or reprompt enforcement are counted in `failedCount`.
    @discardableResult
    public func bulkMoveToFolder(
        accountID: String,
        cipherIDs: Set<String>,
        folderID: String?
    ) async -> BulkOperationResult {
        await runBulkOperation(accountID: accountID, cipherIDs: cipherIDs) { id in
            let folderPatch: SecretPatch<String> = if let folderID { .replace(folderID) } else { .clear }
            let patch = CipherPatch(
                cipherID: id,
                folderID: folderPatch
            )
            _ = try await listService.patchCipher(accountID: accountID, patch: patch)
        }
    }

    /// Archives all `cipherIDs`.
    @discardableResult
    public func bulkArchive(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await runBulkOperation(accountID: accountID, cipherIDs: cipherIDs) { id in
            try await listService.archiveCipher(accountID: accountID, cipherID: id)
        }
    }

    /// Unarchives all `cipherIDs`.
    @discardableResult
    public func bulkUnarchive(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await runBulkOperation(accountID: accountID, cipherIDs: cipherIDs) { id in
            try await listService.unarchiveCipher(accountID: accountID, cipherID: id)
        }
    }

    /// Moves all `cipherIDs` to Trash.
    @discardableResult
    public func bulkTrash(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await runBulkOperation(accountID: accountID, cipherIDs: cipherIDs) { id in
            try await listService.trashCipher(accountID: accountID, cipherID: id)
        }
    }

    /// Restores all `cipherIDs` from Trash.
    @discardableResult
    public func bulkRestore(
        accountID: String,
        cipherIDs: Set<String>
    ) async -> BulkOperationResult {
        await runBulkOperation(accountID: accountID, cipherIDs: cipherIDs) { id in
            try await listService.restoreCipher(accountID: accountID, cipherID: id)
        }
    }

    /// Permanently destroys all `cipherIDs`.
    @discardableResult
    public func bulkPermanentlyDelete(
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
        for id in cipherIDs.sorted() {
            guard sessionGeneration == capturedSession else {
                return BulkOperationResult(succeededCount: succeeded, failedCount: failed)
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
        guard sessionGeneration == capturedSession else {
            return BulkOperationResult(succeededCount: succeeded, failedCount: failed)
        }
        if let selected = selectedCipherID, cipherIDs.contains(selected) {
            selectedCipherID = nil
        }
        selectedCipherIDs.subtract(cipherIDs)
        isMultiSelectMode = false
        await load(accountID: accountID)
        guard sessionGeneration == capturedSession else {
            return BulkOperationResult(succeededCount: succeeded, failedCount: failed)
        }
        if let firstError, failed > 0 {
            errorMessage = firstError
        }
        return BulkOperationResult(succeededCount: succeeded, failedCount: failed)
    }

    public func dismissUndoBanner() {
        undoBanner = nil
    }

    // MARK: - Private Helpers

    private func fetchOverview(accountID: String) async throws -> VaultOverview {
        if let recovery = searchRecoveryCore {
            return try await recovery.interactiveVaultOverview(accountID: accountID)
        }
        return try await listService.vaultOverview(accountID: accountID)
    }

    private func fetchSummaryPage(
        accountID: String,
        request: SummaryQueryRequest
    ) async throws -> InteractiveSummaryPage {
        if let recovery = searchRecoveryCore {
            return try await recovery.interactiveSummaries(accountID: accountID, request: request)
        }
        let page = try await listService.querySummaries(accountID: accountID, request: request)
        return InteractiveSummaryPage(page: page, status: .ready)
    }

    private func applySummaryPage(
        _ page: SummaryPageResponse,
        status: SearchIndexStatus,
        hasNonblankQuery: Bool,
        requestedTypeFilter: CipherType?,
        requestedFolderFilter: String?
    ) {
        if searchIndexStatus != status {
            searchIndexStatus = status
        }
        let deferred = (status != .ready) && hasNonblankQuery
        if isSearchDeferred != deferred {
            isSearchDeferred = deferred
        }
        if deferred {
            rawSummaries = []
            nextCursor = nil
            hasMorePages = false
            totalMatchedCount = 0
            isSearchResult = true
            searchAppliedTypeFilter = requestedTypeFilter
            searchAppliedFolderFilter = requestedFolderFilter
        } else {
            rawSummaries = page.items
            nextCursor = page.nextCursor
            hasMorePages = page.nextCursor != nil
            totalMatchedCount = page.totalMatchedCount
            isSearchResult = page.isSearchResult
            searchAppliedTypeFilter = page.isSearchResult ? requestedTypeFilter : nil
            searchAppliedFolderFilter = page.isSearchResult ? requestedFolderFilter : nil
        }
        recomputeDisplayedSummaries()
    }

    private func resetListState() {
        rawSummaries = []
        summaries = []
        nextCursor = nil
        hasMorePages = false
        totalMatchedCount = 0
        loadedFilterSnapshot = nil
        selectedCipherIDs = []
        isSearchResult = false
        isSearchDeferred = false
        searchAppliedTypeFilter = nil
        searchAppliedFolderFilter = nil
    }

    private func resetOverviewState() {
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
    }

    private func resetForAccountSwitch() {
        stopSearchIndexMonitoring()
        sessionGeneration &+= 1
        resetListState()
        resetOverviewState()
        loadedAccountID = nil
        loadedScope = nil
        selectedCipherID = nil
        isMultiSelectMode = false
        searchIndexStatus = .ready
        isRetryingSearchIndex = false
    }

    private func isLockedError(_ error: Error) -> Bool {
        if let coreError = error as? VaultCoreError, case .locked = coreError {
            return true
        }
        return false
    }

    private func reconcileSearchIndexMonitoring(accountID: String, status: SearchIndexStatus) {
        guard searchRecoveryCore != nil else {
            stopSearchIndexMonitoring()
            return
        }
        switch status {
        case .rebuilding:
            if searchIndexPollTask != nil,
               searchIndexPollAccountID == accountID,
               searchIndexPollSessionGeneration == sessionGeneration {
                return
            }
            startSearchIndexMonitoring(accountID: accountID)
        case .ready, .unavailable:
            stopSearchIndexMonitoring()
        }
    }

    private func stopSearchIndexMonitoring() {
        searchIndexPollToken &+= 1
        searchIndexPollTask?.cancel()
        searchIndexPollTask = nil
        searchIndexPollAccountID = nil
    }

    private func startSearchIndexMonitoring(accountID: String) {
        stopSearchIndexMonitoring()
        guard maxSearchIndexPollAttempts > 0, searchRecoveryCore != nil else { return }
        searchIndexPollToken &+= 1
        let token = searchIndexPollToken
        let capturedSession = sessionGeneration
        let interval = searchIndexPollInterval
        let maxAttempts = maxSearchIndexPollAttempts
        searchIndexPollAccountID = accountID
        searchIndexPollSessionGeneration = capturedSession

        searchIndexPollTask = Task { [weak self] in
            defer {
                if let self, self.searchIndexPollToken == token {
                    self.searchIndexPollTask = nil
                    self.searchIndexPollAccountID = nil
                }
            }

            for _ in 0..<maxAttempts {
                do {
                    try await Task.sleep(for: interval)
                } catch {
                    return
                }
                guard !Task.isCancelled,
                      let self,
                      self.searchIndexPollToken == token,
                      self.sessionGeneration == capturedSession,
                      self.loadedAccountID == accountID,
                      let recovery = self.searchRecoveryCore else {
                    return
                }

                let polledStatus: SearchIndexStatus
                do {
                    polledStatus = try await recovery.searchIndexStatus(accountID: accountID)
                } catch {
                    guard !Task.isCancelled,
                          self.searchIndexPollToken == token,
                          self.sessionGeneration == capturedSession else {
                        return
                    }
                    if error is CancellationError {
                        return
                    }
                    if self.isLockedError(error) {
                        self.resetForAccountSwitch()
                    } else if self.loadedAccountID == accountID {
                        self.searchIndexStatus = .unavailable
                    }
                    return
                }

                guard !Task.isCancelled,
                      self.searchIndexPollToken == token,
                      self.sessionGeneration == capturedSession,
                      self.loadedAccountID == accountID else {
                    return
                }

                switch polledStatus {
                case .rebuilding:
                    if self.searchIndexStatus != polledStatus {
                        self.searchIndexStatus = polledStatus
                    }
                case .ready:
                    // Detach polling state without cancelling this task so `load` runs uncancelled.
                    self.searchIndexPollToken &+= 1
                    self.searchIndexPollTask = nil
                    self.searchIndexPollAccountID = nil
                    if self.searchIndexStatus != .ready {
                        self.searchIndexStatus = .ready
                    }
                    await self.load(accountID: accountID)
                    return
                case .unavailable:
                    self.searchIndexStatus = .unavailable
                    return
                }
            }

            // Bounded polling exhausted while still rebuilding: expose retry instead of hanging forever.
            if !Task.isCancelled,
               let self,
               self.searchIndexPollToken == token,
               self.sessionGeneration == capturedSession,
               self.loadedAccountID == accountID,
               case .rebuilding = self.searchIndexStatus {
                self.searchIndexStatus = .unavailable
            }
        }
    }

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
        if isSearchDeferred {
            if !summaries.isEmpty {
                summaries = []
            }
            if !selectedCipherIDs.isEmpty {
                selectedCipherIDs = []
            }
            return
        }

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
            if let organizationFilter, summary.organizationID != organizationFilter {
                continue
            }
            if let collectionFilter, !summary.collectionIDs.contains(collectionFilter) {
                continue
            }
            filtered.append(summary)
        }

        // Preserve Core's BM25 relevance order during search and temporary newest-first
        // fallback order while the derived search index is not ready.
        if !isSearchResult && searchIndexStatus == .ready {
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
        // Always prune `selectedCipherIDs` to displayed IDs so invisible, trashed, or deleted
        // items from another scope/filter can never be mutated by bulk actions.
        if !selectedCipherIDs.isEmpty {
            let visibleIDs = Set(filtered.map(\.id))
            let pruned = selectedCipherIDs.intersection(visibleIDs)
            if pruned != selectedCipherIDs {
                selectedCipherIDs = pruned
                // On macOS native multi-select (`isMultiSelectMode == false`), shrinking selection
                // from >=2 items down to 1 must promote that item into `selectedCipherID` so the
                // detail pane and single-item commands stay in sync with the highlighted row.
                if !isMultiSelectMode && pruned.count == 1 && selectedCipherID == nil {
                    selectedCipherID = pruned.first
                }
            }
        }
    }
}
