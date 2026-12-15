import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

/// Shared `@MainActor @Observable` store owning `VaultOverview` projections
/// (folders, organizations, collections, badge counts, pinned and recent previews).
///
/// Subscribes to `VaultEventDispatcher` and deduplicates in-flight overview loads so
/// `core.vaultOverview(accountID:)` executes once per invalidation across all views,
/// tabs, and host shells.
@MainActor
@Observable
public final class VaultOverviewStore {
    public private(set) var folders: [FolderSummary] = []
    public private(set) var organizations: [OrganizationSummary] = []
    public private(set) var collections: [CollectionSummary] = []

    public private(set) var totalActiveCount: Int = 0
    public private(set) var pinnedCount: Int = 0
    public private(set) var codesCount: Int = 0
    public private(set) var unfiledCount: Int = 0
    public private(set) var archivedCount: Int = 0
    public private(set) var trashedCount: Int = 0
    public private(set) var typeCounts: [CipherType: Int] = [:]
    public private(set) var pinnedSummaries: [CipherSummary] = []
    public private(set) var recentActiveSummaries: [CipherSummary] = []

    public private(set) var loadedAccountID: String?
    public private(set) var isLoading: Bool = false
    public var errorMessage: String?

    @ObservationIgnored private let service: any VaultItemServicing
    @ObservationIgnored private var eventSubscription: VaultEventSubscription?
    @ObservationIgnored private var inFlightAccountID: String?
    @ObservationIgnored private var inFlightTask: Task<VaultOverview, Error>?
    @ObservationIgnored private var requestID: UInt64 = 0
    @ObservationIgnored private var sessionGeneration: UInt64 = 0

    public init(
        core: any VaultItemServicing,
        dispatcher: VaultEventDispatcher? = nil
    ) {
        self.service = core
        if let dispatcher {
            observe(via: dispatcher)
        }
    }

    isolated deinit {
        eventSubscription?.cancel()
        inFlightTask?.cancel()
    }

    // MARK: - Derived Projections

    /// Organizations that are currently enabled for this account.
    public var enabledOrganizations: [OrganizationSummary] {
        organizations.filter(\.enabled)
    }

    /// Active item count for `type`.
    public func count(for type: CipherType) -> Int {
        typeCounts[type] ?? 0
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

    // MARK: - Reactive Observation

    /// Subscribes to `dispatcher` so overview projections refresh once per
    /// `.vaultContentInvalidated` and clear immediately on lock or sign-out.
    public func observe(via dispatcher: VaultEventDispatcher) {
        eventSubscription?.cancel()
        eventSubscription = dispatcher.subscribe { [weak self] event in
            guard let self else { return }
            switch event {
            case .vaultContentInvalidated(let accountID, _):
                if self.loadedAccountID == nil || self.loadedAccountID == accountID {
                    _ = self.startFetchTask(accountID: accountID)
                }
            case .session(.locked(let accountID)),
                 .session(.signedOut(let accountID)):
                if self.loadedAccountID == nil
                    || self.loadedAccountID == accountID
                    || self.inFlightAccountID == accountID {
                    self.clear()
                }
            default:
                break
            }
        }
    }

    /// Detaches any active `VaultEventDispatcher` subscription.
    public func stopObserving() {
        eventSubscription?.cancel()
        eventSubscription = nil
    }

    // MARK: - Loading & Application

    /// Loads `VaultOverview` for `accountID`, coalescing onto any in-flight fetch for the same
    /// account and skipping redundant fetches when already loaded (unless `force` is `true`).
    @discardableResult
    public func load(accountID: String, force: Bool = false) async -> VaultOverview? {
        try? await loadOrThrow(accountID: accountID, force: force)
    }

    /// Throwing variant of `load(accountID:force:)` used by `VaultListViewModel` so initial
    /// load failures surface consistently.
    @discardableResult
    public func loadOrThrow(accountID: String, force: Bool = false) async throws -> VaultOverview {
        if let previous = loadedAccountID, previous != accountID {
            resetForAccountSwitch()
        }
        if !force {
            if let existing = inFlightTask, inFlightAccountID == accountID {
                return try await existing.value
            }
            if loadedAccountID == accountID {
                return currentOverviewSnapshot(accountID: accountID)
            }
        }
        let task = startFetchTask(accountID: accountID)
        return try await task.value
    }

    /// Applies an externally fetched `VaultOverview` directly to all observable projections.
    public func applyOverview(_ overview: VaultOverview) {
        loadedAccountID = overview.accountID
        if folders != overview.folders { folders = overview.folders }
        if organizations != overview.organizations { organizations = overview.organizations }
        if collections != overview.collections { collections = overview.collections }
        if totalActiveCount != overview.totalActiveCount { totalActiveCount = overview.totalActiveCount }
        if pinnedCount != overview.pinnedCount { pinnedCount = overview.pinnedCount }
        if codesCount != overview.codesCount { codesCount = overview.codesCount }
        if unfiledCount != overview.unfiledCount { unfiledCount = overview.unfiledCount }
        if archivedCount != overview.archivedCount { archivedCount = overview.archivedCount }
        if trashedCount != overview.trashedCount { trashedCount = overview.trashedCount }
        if typeCounts != overview.typeCounts { typeCounts = overview.typeCounts }
        if pinnedSummaries != overview.pinnedSummaries { pinnedSummaries = overview.pinnedSummaries }
        if recentActiveSummaries != overview.recentActiveSummaries {
            recentActiveSummaries = overview.recentActiveSummaries
        }
    }

    /// Updates active sidebar/filter badge counts from an externally fetched `.active` summary list.
    public func updateActiveCounts(from activeSummaries: [CipherSummary]) {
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

    /// Immediately clears all cached overview state and cancels any in-flight fetch.
    public func clear() {
        inFlightTask?.cancel()
        inFlightTask = nil
        inFlightAccountID = nil
        requestID &+= 1
        sessionGeneration &+= 1
        resetProjections()
        loadedAccountID = nil
        isLoading = false
        errorMessage = nil
    }

    // MARK: - Private Helpers

    @discardableResult
    private func startFetchTask(accountID: String) -> Task<VaultOverview, Error> {
        inFlightTask?.cancel()
        requestID &+= 1
        let capturedRequestID = requestID
        let capturedSession = sessionGeneration
        isLoading = true
        errorMessage = nil
        inFlightAccountID = accountID

        let service = self.service
        let task = Task<VaultOverview, Error> { @MainActor [weak self] in
            do {
                let overview = try await service.vaultOverview(accountID: accountID)
                guard let self,
                      self.requestID == capturedRequestID,
                      self.sessionGeneration == capturedSession else {
                    throw CancellationError()
                }
                self.applyOverview(overview)
                self.isLoading = false
                self.inFlightTask = nil
                self.inFlightAccountID = nil
                return overview
            } catch {
                if let self,
                   self.requestID == capturedRequestID,
                   self.sessionGeneration == capturedSession {
                    self.isLoading = false
                    self.inFlightTask = nil
                    self.inFlightAccountID = nil
                    if !(error is CancellationError) && !Task.isCancelled {
                        self.resetProjections()
                        self.loadedAccountID = nil
                        self.errorMessage = error.localizedDescription
                    }
                }
                throw error
            }
        }
        inFlightTask = task
        return task
    }

    private func currentOverviewSnapshot(accountID: String) -> VaultOverview {
        VaultOverview(
            accountID: accountID,
            totalActiveCount: totalActiveCount,
            pinnedCount: pinnedCount,
            codesCount: codesCount,
            unfiledCount: unfiledCount,
            archivedCount: archivedCount,
            trashedCount: trashedCount,
            typeCounts: typeCounts,
            folders: folders,
            organizations: organizations,
            collections: collections,
            pinnedSummaries: pinnedSummaries,
            recentActiveSummaries: recentActiveSummaries
        )
    }

    private func resetForAccountSwitch() {
        inFlightTask?.cancel()
        inFlightTask = nil
        inFlightAccountID = nil
        sessionGeneration &+= 1
        resetProjections()
        loadedAccountID = nil
    }

    private func resetProjections() {
        folders = []
        organizations = []
        collections = []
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
}
