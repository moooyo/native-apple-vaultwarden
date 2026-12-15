import Foundation
import VaultCoreAPI
import VaultPrimitives

/// Shared deterministic text-folding helper for in-memory search indexing and sorting.
public enum SearchTextFolding {
    private static let posixLocale = Locale(identifier: "en_US_POSIX")

    /// Folds `value` case- and diacritic-insensitively using a stable locale.
    public static func fold(_ value: String) -> String {
        value.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: posixLocale)
    }
}

/// Pagination cursor bound to a deterministic query/filter/sort fingerprint and index revision.
public struct BoundSummaryPageCursor: Codable, Sendable, Equatable, Hashable {
    public let queryFingerprint: String
    public let indexRevision: Int64
    public let cursor: SummaryPageCursor

    public init(queryFingerprint: String, indexRevision: Int64, cursor: SummaryPageCursor) {
        self.queryFingerprint = queryFingerprint
        self.indexRevision = indexRevision
        self.cursor = cursor
    }
}

/// UI-safe summary and search document retained strictly in memory while the account is unlocked.
///
/// Only strictly allowlisted non-secret fields may populate this struct; passwords, TOTP seeds,
/// CVVs, full card numbers, SSNs, passport/license numbers, private keys, hidden custom fields,
/// password history, and `reprompt != 0` notes/fields MUST NEVER be included.
public struct CipherSearchIndexEntry: Sendable, Equatable {
    public let cipherID: String
    public let accountID: String
    public let contentHash: Data
    public let scope: VaultScope
    public let cipherType: CipherType
    public let folderID: String?
    public let organizationID: String?
    public let favorite: Bool
    public let reprompt: Int
    public let hasTOTP: Bool
    public let hasPasskey: Bool
    public let hasAttachments: Bool
    public let collectionIDs: [String]
    public let domains: [String]
    public let revisionDate: Date
    public let creationDate: Date?
    public let deletedDate: Date?
    public let archivedDate: Date?
    public let name: String
    public let subtitle: String
    public let displaySubtitle: String?
    public let uris: String
    public let folder: String
    public let fields: String
    public let notes: String
    public let nameFolded: String
    public let subtitleFolded: String
    public let domainsFolded: String
    public let urisFolded: String
    public let folderFolded: String
    public let fieldsFolded: String
    public let notesFolded: String

    public init(
        cipherID: String,
        accountID: String = "",
        contentHash: Data,
        scope: VaultScope = .active,
        cipherType: CipherType = .login,
        folderID: String? = nil,
        organizationID: String? = nil,
        favorite: Bool = false,
        reprompt: Int = 0,
        hasTOTP: Bool = false,
        hasPasskey: Bool = false,
        hasAttachments: Bool = false,
        collectionIDs: [String] = [],
        domains: [String] = [],
        revisionDate: Date = Date(timeIntervalSince1970: 0),
        creationDate: Date? = nil,
        deletedDate: Date? = nil,
        archivedDate: Date? = nil,
        name: String,
        subtitle: String = "",
        displaySubtitle: String? = nil,
        uris: String = "",
        folder: String = "",
        fields: String = "",
        notes: String = "",
        nameFolded: String? = nil,
        subtitleFolded: String? = nil,
        domainsFolded: String = ""
    ) {
        self.cipherID = cipherID
        self.accountID = accountID
        self.contentHash = contentHash
        self.scope = scope
        self.cipherType = cipherType
        self.folderID = folderID
        self.organizationID = organizationID
        self.favorite = favorite
        self.reprompt = reprompt
        self.hasTOTP = hasTOTP
        self.hasPasskey = hasPasskey
        self.hasAttachments = hasAttachments
        self.collectionIDs = collectionIDs
        self.domains = domains
        self.revisionDate = revisionDate
        self.creationDate = creationDate
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
        self.name = name
        self.subtitle = subtitle
        self.displaySubtitle = displaySubtitle ?? (subtitle.isEmpty ? nil : subtitle)
        self.uris = uris
        self.folder = folder
        self.fields = fields
        self.notes = notes
        self.nameFolded = nameFolded ?? SearchTextFolding.fold(name)
        self.subtitleFolded = subtitleFolded ?? SearchTextFolding.fold(subtitle)
        self.domainsFolded = domainsFolded
        self.urisFolded = SearchTextFolding.fold(uris)
        self.folderFolded = SearchTextFolding.fold(folder)
        self.fieldsFolded = SearchTextFolding.fold(fields)
        self.notesFolded = SearchTextFolding.fold(notes)
    }

    public func toSummary() -> CipherSummary {
        CipherSummary(
            id: cipherID,
            accountID: accountID,
            type: cipherType,
            name: name,
            subtitle: displaySubtitle,
            folderID: folderID,
            organizationID: organizationID,
            collectionIDs: collectionIDs,
            favorite: favorite,
            reprompt: reprompt,
            hasTOTP: hasTOTP,
            hasPasskey: hasPasskey,
            hasAttachments: hasAttachments,
            domains: domains,
            revisionDate: revisionDate,
            creationDate: creationDate,
            deletedDate: deletedDate,
            archivedDate: archivedDate
        )
    }
}

/// Aggregated counts and top pinned/recent previews computed from `InMemoryVaultIndex`.
public struct SearchIndexOverviewStats: Sendable, Equatable {
    public let totalActiveCount: Int
    public let pinnedCount: Int
    public let codesCount: Int
    public let unfiledCount: Int
    public let archivedCount: Int
    public let trashedCount: Int
    public let typeCounts: [CipherType: Int]
    public let activeCountByFolder: [String: Int]
    public let pinnedSummaries: [CipherSummary]
    public let recentActiveSummaries: [CipherSummary]
}

/// Reference-backed mutable storage for an account's unlocked in-memory summary & search index.
///
/// Designed for exclusive ownership by an `AccountRuntime` actor (or CoW-guarded ownership by
/// `InMemoryVaultIndex`) to eliminate copy-on-write Dictionary doubling on incremental deltas.
/// Maintains O(1) overview counters and two warm pre-sorted views (`(.name, sortPinnedFirst: true)`
/// and `(.modifiedDate, sortPinnedFirst: false)`) updated via O(log N) binary-search insert/remove
/// for small deltas (`<= max(16, count / 8)`).
public final class InMemoryVaultIndexStore: @unchecked Sendable {
    public private(set) var entries: [String: CipherSearchIndexEntry] = [:]
    public private(set) var indexRevision: Int64 = 0
    public let cursorNamespace: String

    // O(1) incrementally maintained overview counters
    private var totalActiveCount: Int = 0
    private var pinnedCount: Int = 0
    private var codesCount: Int = 0
    private var unfiledCount: Int = 0
    private var archivedCount: Int = 0
    private var trashedCount: Int = 0
    private var typeCounts: [CipherType: Int] = [:]
    private var activeCountByFolder: [String: Int] = [:]

    // Warm pre-sorted views
    private var viewNamePinnedFirst: [CipherSearchIndexEntry] = []
    private var viewModifiedDate: [CipherSearchIndexEntry] = []

    public init(cursorNamespace: String = UUID().uuidString) {
        self.cursorNamespace = cursorNamespace
    }

    /// Creates an independent deep copy of this store (preserving `cursorNamespace` and `indexRevision`).
    public func copy() -> InMemoryVaultIndexStore {
        let clone = InMemoryVaultIndexStore(cursorNamespace: cursorNamespace)
        clone.entries = entries
        clone.indexRevision = indexRevision
        clone.totalActiveCount = totalActiveCount
        clone.pinnedCount = pinnedCount
        clone.codesCount = codesCount
        clone.unfiledCount = unfiledCount
        clone.archivedCount = archivedCount
        clone.trashedCount = trashedCount
        clone.typeCounts = typeCounts
        clone.activeCountByFolder = activeCountByFolder
        clone.viewNamePinnedFirst = viewNamePinnedFirst
        clone.viewModifiedDate = viewModifiedDate
        return clone
    }

    public var count: Int { entries.count }

    public func contentHash(for cipherID: String) -> Data? {
        entries[cipherID]?.contentHash
    }

    /// Applies an incremental delta of upserted entries and deleted cipher IDs in place.
    ///
    /// Maintains all overview counters in O(delta) and updates both pre-sorted warm views using
    /// O(log N) binary-search insert/remove when `deltaSize <= max(16, count / 8)`, falling back
    /// to a single O(N log N) rebuild for large bulk deltas.
    public func applyDelta(
        upserted: [CipherSearchIndexEntry],
        deletedIDs: [String] = []
    ) {
        guard !upserted.isEmpty || !deletedIDs.isEmpty else { return }

        // Deduplicate upserts preserving last entry per cipherID so views never hold duplicates.
        let normalizedUpserts: [CipherSearchIndexEntry]
        if upserted.count <= 1 {
            normalizedUpserts = upserted
        } else {
            var order: [String] = []
            order.reserveCapacity(upserted.count)
            var latestByID: [String: CipherSearchIndexEntry] = [:]
            latestByID.reserveCapacity(upserted.count)
            for entry in upserted {
                if latestByID[entry.cipherID] == nil {
                    order.append(entry.cipherID)
                }
                latestByID[entry.cipherID] = entry
            }
            normalizedUpserts = order.compactMap { latestByID[$0] }
        }

        let deltaSize = deletedIDs.count + normalizedUpserts.count
        let incrementalThreshold = max(16, entries.count / 8)
        let useIncrementalViews = !entries.isEmpty && deltaSize <= incrementalThreshold

        if useIncrementalViews {
            for id in deletedIDs {
                guard let old = entries.removeValue(forKey: id) else { continue }
                adjustCounters(for: old, delta: -1)
                Self.removeEntry(old, from: &viewNamePinnedFirst, comesBefore: Self.comesBeforeNamePinnedFirst)
                Self.removeEntry(old, from: &viewModifiedDate, comesBefore: Self.comesBeforeModifiedDate)
            }

            for entry in normalizedUpserts {
                if let old = entries[entry.cipherID] {
                    adjustCounters(for: old, delta: -1)
                    Self.removeEntry(old, from: &viewNamePinnedFirst, comesBefore: Self.comesBeforeNamePinnedFirst)
                    Self.removeEntry(old, from: &viewModifiedDate, comesBefore: Self.comesBeforeModifiedDate)
                }
                entries[entry.cipherID] = entry
                adjustCounters(for: entry, delta: 1)
                Self.insertEntry(entry, into: &viewNamePinnedFirst, comesBefore: Self.comesBeforeNamePinnedFirst)
                Self.insertEntry(entry, into: &viewModifiedDate, comesBefore: Self.comesBeforeModifiedDate)
            }
        } else {
            for id in deletedIDs {
                guard let old = entries.removeValue(forKey: id) else { continue }
                adjustCounters(for: old, delta: -1)
            }
            for entry in normalizedUpserts {
                if let old = entries[entry.cipherID] {
                    adjustCounters(for: old, delta: -1)
                }
                entries[entry.cipherID] = entry
                adjustCounters(for: entry, delta: 1)
            }
            let values = Array(entries.values)
            viewNamePinnedFirst = values.sorted(by: Self.comesBeforeNamePinnedFirst)
            viewModifiedDate = values.sorted(by: Self.comesBeforeModifiedDate)
        }

        indexRevision &+= 1
    }

    public func clear() {
        entries.removeAll(keepingCapacity: false)
        totalActiveCount = 0
        pinnedCount = 0
        codesCount = 0
        unfiledCount = 0
        archivedCount = 0
        trashedCount = 0
        typeCounts.removeAll(keepingCapacity: false)
        activeCountByFolder.removeAll(keepingCapacity: false)
        viewNamePinnedFirst.removeAll(keepingCapacity: false)
        viewModifiedDate.removeAll(keepingCapacity: false)
        indexRevision &+= 1
    }

    /// Returns overview statistics directly from O(1) incremental counters and the leading prefix
    /// of the warm pre-sorted views with zero full-vault sort.
    public func overviewStats(previewLimit: Int = 20) -> SearchIndexOverviewStats {
        let boundedLimit = max(0, previewLimit)

        var pinnedSummaries: [CipherSummary] = []
        if boundedLimit > 0 && pinnedCount > 0 {
            pinnedSummaries.reserveCapacity(min(boundedLimit, pinnedCount))
            for entry in viewNamePinnedFirst {
                // In `viewNamePinnedFirst`, all `favorite == true` entries strictly precede `favorite == false`.
                if !entry.favorite { break }
                if entry.scope == .active || entry.scope == .all {
                    pinnedSummaries.append(entry.toSummary())
                    if pinnedSummaries.count >= boundedLimit { break }
                }
            }
        }

        var recentActiveSummaries: [CipherSummary] = []
        if boundedLimit > 0 && totalActiveCount > 0 {
            recentActiveSummaries.reserveCapacity(min(boundedLimit, totalActiveCount))
            for entry in viewModifiedDate {
                if entry.scope == .active || entry.scope == .all {
                    recentActiveSummaries.append(entry.toSummary())
                    if recentActiveSummaries.count >= boundedLimit { break }
                }
            }
        }

        return SearchIndexOverviewStats(
            totalActiveCount: totalActiveCount,
            pinnedCount: pinnedCount,
            codesCount: codesCount,
            unfiledCount: unfiledCount,
            archivedCount: archivedCount,
            trashedCount: trashedCount,
            typeCounts: typeCounts,
            activeCountByFolder: activeCountByFolder,
            pinnedSummaries: pinnedSummaries,
            recentActiveSummaries: recentActiveSummaries
        )
    }

    public func querySummaries(
        accountID: String,
        request: SummaryQueryRequest
    ) throws -> SummaryPageResponse {
        let trimmedQuery = request.searchQuery?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let isSearch = !trimmedQuery.isEmpty
        let fingerprint = InMemoryVaultIndex.queryFingerprint(
            namespace: cursorNamespace,
            request: request,
            trimmedQuery: trimmedQuery
        )

        var didRestart = false
        var activePosition: SummaryPageCursor?
        if let rawCursor = request.cursor {
            switch rawCursor {
            case let .bound(owner, boundFingerprint, boundRevision, position):
                guard owner == accountID else {
                    throw VaultCoreError.invalidInput("Account changed during pagination.")
                }
                if boundFingerprint == fingerprint && boundRevision == indexRevision {
                    activePosition = position
                } else {
                    didRestart = true
                }
            default:
                // Unbound cursor from legacy/direct test callers.
                activePosition = rawCursor
            }
        }

        let limit = min(max(request.limit, 1), SummaryQueryRequest.maximumPageSize)

        if isSearch {
            let tokens = InMemoryVaultIndex.searchTokens(from: trimmedQuery)
            guard !tokens.isEmpty else {
                return SummaryPageResponse(
                    items: [],
                    nextCursor: nil,
                    totalMatchedCount: 0,
                    isSearchResult: true,
                    didRestartPagination: didRestart
                )
            }

            var scored: [(entry: CipherSearchIndexEntry, score: Int)] = []
            scored.reserveCapacity(min(entries.count, 64))
            for entry in entries.values where matchesFilters(entry, request: request) {
                if let score = InMemoryVaultIndex.relevanceScore(entry: entry, tokens: tokens) {
                    scored.append((entry, score))
                }
            }

            scored.sort { lhs, rhs in
                if request.sortPinnedFirst && lhs.entry.favorite != rhs.entry.favorite {
                    return lhs.entry.favorite && !rhs.entry.favorite
                }
                if lhs.score != rhs.score { return lhs.score > rhs.score }
                if lhs.entry.nameFolded != rhs.entry.nameFolded {
                    return lhs.entry.nameFolded < rhs.entry.nameFolded
                }
                return lhs.entry.cipherID < rhs.entry.cipherID
            }

            let total = scored.count
            let startOffset: Int
            if case let .searchOffset(offset) = activePosition {
                if offset >= 0 && offset <= total {
                    startOffset = offset
                } else {
                    startOffset = 0
                    didRestart = true
                }
            } else {
                if activePosition != nil { didRestart = true }
                startOffset = 0
            }

            let endOffset = min(startOffset + limit, total)
            let pageItems = startOffset < endOffset
                ? scored[startOffset..<endOffset].map { $0.entry.toSummary() }
                : []
            let nextCursor: SummaryPageCursor? = endOffset < total
                ? .bound(
                    accountID: accountID,
                    fingerprint: fingerprint,
                    revision: indexRevision,
                    position: .searchOffset(endOffset)
                )
                : nil

            return SummaryPageResponse(
                items: pageItems,
                nextCursor: nextCursor,
                totalMatchedCount: total,
                isSearchResult: true,
                didRestartPagination: didRestart
            )
        }

        // Browse query (no search terms): reuse warm pre-sorted views when sort order matches.
        let sorted: [CipherSearchIndexEntry]
        if request.sortOrder == .name && request.sortPinnedFirst {
            if Self.hasNoFilters(request) {
                sorted = viewNamePinnedFirst
            } else {
                sorted = viewNamePinnedFirst.filter { matchesFilters($0, request: request) }
            }
        } else if request.sortOrder == .modifiedDate && !request.sortPinnedFirst {
            if Self.hasNoFilters(request) {
                sorted = viewModifiedDate
            } else {
                sorted = viewModifiedDate.filter { matchesFilters($0, request: request) }
            }
        } else {
            let filtered = entries.values.filter { matchesFilters($0, request: request) }
            sorted = filtered.sorted { lhs, rhs in
                Self.browseComesBefore(
                    lhs,
                    rhs,
                    sortOrder: request.sortOrder,
                    sortPinnedFirst: request.sortPinnedFirst
                )
            }
        }
        let total = sorted.count

        // Locate keyset cursor via O(log N) binary search over the monotonic keyset predicate.
        let startIndex: Int
        if case let .keyset(cursorFavorite, cursorName, cursorEpoch, cursorTypeRaw, cursorID) = activePosition {
            var lo = 0
            var hi = total
            while lo < hi {
                let mid = lo + (hi - lo) / 2
                if Self.entryComesAfterKeyset(
                    sorted[mid],
                    cursorFavorite: cursorFavorite,
                    cursorName: cursorName,
                    cursorEpoch: cursorEpoch,
                    cursorTypeRaw: cursorTypeRaw,
                    cursorID: cursorID,
                    sortOrder: request.sortOrder,
                    sortPinnedFirst: request.sortPinnedFirst
                ) {
                    hi = mid
                } else {
                    lo = mid + 1
                }
            }
            startIndex = lo
        } else {
            if activePosition != nil { didRestart = true }
            startIndex = 0
        }

        let endIndex = min(startIndex + limit, total)
        let slice = startIndex < endIndex ? Array(sorted[startIndex..<endIndex]) : []
        let nextCursor: SummaryPageCursor?
        if endIndex < total, let last = slice.last {
            let keyset = SummaryPageCursor.keyset(
                favorite: last.favorite,
                nameFolded: last.nameFolded,
                revisionEpoch: last.revisionDate.timeIntervalSince1970,
                cipherTypeRaw: last.cipherType.rawValue,
                cipherID: last.cipherID
            )
            nextCursor = .bound(
                accountID: accountID,
                fingerprint: fingerprint,
                revision: indexRevision,
                position: keyset
            )
        } else {
            nextCursor = nil
        }

        return SummaryPageResponse(
            items: slice.map { $0.toSummary() },
            nextCursor: nextCursor,
            totalMatchedCount: total,
            isSearchResult: false,
            didRestartPagination: didRestart
        )
    }

    // MARK: - Private Incremental Counter & Sorted View Helpers

    private func adjustCounters(for entry: CipherSearchIndexEntry, delta: Int) {
        switch entry.scope {
        case .trashed:
            trashedCount += delta
        case .archived:
            archivedCount += delta
        case .active, .all:
            totalActiveCount += delta
            let nextTypeCount = (typeCounts[entry.cipherType] ?? 0) + delta
            if nextTypeCount > 0 {
                typeCounts[entry.cipherType] = nextTypeCount
            } else {
                typeCounts.removeValue(forKey: entry.cipherType)
            }
            if entry.favorite {
                pinnedCount += delta
            }
            if entry.hasTOTP {
                codesCount += delta
            }
            if let folderID = entry.folderID, !folderID.isEmpty {
                let nextFolderCount = (activeCountByFolder[folderID] ?? 0) + delta
                if nextFolderCount > 0 {
                    activeCountByFolder[folderID] = nextFolderCount
                } else {
                    activeCountByFolder.removeValue(forKey: folderID)
                }
            } else {
                unfiledCount += delta
            }
        }
    }

    private static func comesBeforeNamePinnedFirst(
        _ lhs: CipherSearchIndexEntry,
        _ rhs: CipherSearchIndexEntry
    ) -> Bool {
        if lhs.favorite != rhs.favorite {
            return lhs.favorite && !rhs.favorite
        }
        if lhs.nameFolded != rhs.nameFolded {
            return lhs.nameFolded < rhs.nameFolded
        }
        return lhs.cipherID < rhs.cipherID
    }

    private static func comesBeforeModifiedDate(
        _ lhs: CipherSearchIndexEntry,
        _ rhs: CipherSearchIndexEntry
    ) -> Bool {
        let lEpoch = lhs.revisionDate.timeIntervalSince1970
        let rEpoch = rhs.revisionDate.timeIntervalSince1970
        if lEpoch != rEpoch { return lEpoch > rEpoch }
        return lhs.cipherID < rhs.cipherID
    }

    private static func lowerBound(
        for target: CipherSearchIndexEntry,
        in array: [CipherSearchIndexEntry],
        comesBefore: (CipherSearchIndexEntry, CipherSearchIndexEntry) -> Bool
    ) -> Int {
        var lo = 0
        var hi = array.count
        while lo < hi {
            let mid = lo + (hi - lo) / 2
            if comesBefore(array[mid], target) {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        return lo
    }

    private static func insertEntry(
        _ entry: CipherSearchIndexEntry,
        into array: inout [CipherSearchIndexEntry],
        comesBefore: (CipherSearchIndexEntry, CipherSearchIndexEntry) -> Bool
    ) {
        let idx = lowerBound(for: entry, in: array, comesBefore: comesBefore)
        array.insert(entry, at: idx)
    }

    private static func removeEntry(
        _ entry: CipherSearchIndexEntry,
        from array: inout [CipherSearchIndexEntry],
        comesBefore: (CipherSearchIndexEntry, CipherSearchIndexEntry) -> Bool
    ) {
        let idx = lowerBound(for: entry, in: array, comesBefore: comesBefore)
        if idx < array.count && array[idx].cipherID == entry.cipherID {
            array.remove(at: idx)
        } else if let fallback = array.firstIndex(where: { $0.cipherID == entry.cipherID }) {
            array.remove(at: fallback)
        }
    }

    private static func hasNoFilters(_ request: SummaryQueryRequest) -> Bool {
        request.scope == .all
            && request.typeFilter == nil
            && request.folderID == nil
            && !request.unfiledOnly
            && !request.favoritesOnly
            && !request.codesOnly
            && request.organizationID == nil
            && request.collectionID == nil
    }

    private func matchesFilters(_ entry: CipherSearchIndexEntry, request: SummaryQueryRequest) -> Bool {
        if request.scope != .all, entry.scope != request.scope {
            return false
        }
        if let typeFilter = request.typeFilter, entry.cipherType != typeFilter {
            return false
        }
        if let folderID = request.folderID {
            guard entry.folderID == folderID else { return false }
        } else if request.unfiledOnly {
            if let folderID = entry.folderID, !folderID.isEmpty {
                return false
            }
        }
        if request.favoritesOnly && !entry.favorite {
            return false
        }
        if request.codesOnly && !entry.hasTOTP {
            return false
        }
        if let orgID = request.organizationID, entry.organizationID != orgID {
            return false
        }
        if let collectionID = request.collectionID, !entry.collectionIDs.contains(collectionID) {
            return false
        }
        return true
    }

    fileprivate static func browseComesBefore(
        _ lhs: CipherSearchIndexEntry,
        _ rhs: CipherSearchIndexEntry,
        sortOrder: SummarySortOrder,
        sortPinnedFirst: Bool
    ) -> Bool {
        if sortPinnedFirst && lhs.favorite != rhs.favorite {
            return lhs.favorite && !rhs.favorite
        }
        switch sortOrder {
        case .name:
            if lhs.nameFolded != rhs.nameFolded { return lhs.nameFolded < rhs.nameFolded }
            return lhs.cipherID < rhs.cipherID
        case .modifiedDate:
            let lEpoch = lhs.revisionDate.timeIntervalSince1970
            let rEpoch = rhs.revisionDate.timeIntervalSince1970
            if lEpoch != rEpoch { return lEpoch > rEpoch }
            return lhs.cipherID < rhs.cipherID
        case .type:
            if lhs.cipherType.rawValue != rhs.cipherType.rawValue {
                return lhs.cipherType.rawValue < rhs.cipherType.rawValue
            }
            if lhs.nameFolded != rhs.nameFolded { return lhs.nameFolded < rhs.nameFolded }
            return lhs.cipherID < rhs.cipherID
        }
    }

    fileprivate static func entryComesAfterKeyset(
        _ entry: CipherSearchIndexEntry,
        cursorFavorite: Bool,
        cursorName: String,
        cursorEpoch: Double,
        cursorTypeRaw: Int,
        cursorID: String,
        sortOrder: SummarySortOrder,
        sortPinnedFirst: Bool
    ) -> Bool {
        if sortPinnedFirst {
            if entry.favorite != cursorFavorite {
                return !entry.favorite && cursorFavorite
            }
        }
        switch sortOrder {
        case .name:
            if entry.nameFolded != cursorName { return entry.nameFolded > cursorName }
            return entry.cipherID > cursorID
        case .modifiedDate:
            let epoch = entry.revisionDate.timeIntervalSince1970
            if epoch != cursorEpoch { return epoch < cursorEpoch }
            return entry.cipherID > cursorID
        case .type:
            if entry.cipherType.rawValue != cursorTypeRaw {
                return entry.cipherType.rawValue > cursorTypeRaw
            }
            if entry.nameFolded != cursorName { return entry.nameFolded > cursorName }
            return entry.cipherID > cursorID
        }
    }
}

/// Per-account unlocked in-memory summary and search index backed by `InMemoryVaultIndexStore`.
///
/// Built lazily from SQLCipher while unlocked, updated incrementally via committed cipher deltas
/// or `contentHash` diffs whenever the account's committed source revision advances, and wiped
/// immediately on lock, sign-out, account removal, or server relocation. No decrypted search data
/// is ever written to a secondary disk database.
public struct InMemoryVaultIndex: Sendable {
    private var store: InMemoryVaultIndexStore

    public init(cursorNamespace: String = UUID().uuidString) {
        self.store = InMemoryVaultIndexStore(cursorNamespace: cursorNamespace)
    }

    init(store: InMemoryVaultIndexStore) {
        self.store = store
    }

    public var entries: [String: CipherSearchIndexEntry] { store.entries }
    public var indexRevision: Int64 { store.indexRevision }
    public var cursorNamespace: String { store.cursorNamespace }
    public var count: Int { store.count }

    public func contentHash(for cipherID: String) -> Data? {
        store.contentHash(for: cipherID)
    }

    func makeIsolatedStore() -> InMemoryVaultIndexStore {
        store.copy()
    }

    private mutating func ensureUniqueStorage() {
        if !isKnownUniquelyReferenced(&store) {
            store = store.copy()
        }
    }

    public mutating func apply(
        upserts: [CipherSearchIndexEntry],
        removingCipherIDs: [String] = []
    ) {
        applyDelta(upserted: upserts, deletedIDs: removingCipherIDs)
    }

    public mutating func applyDelta(
        upserted: [CipherSearchIndexEntry],
        deletedIDs: [String] = []
    ) {
        guard !upserted.isEmpty || !deletedIDs.isEmpty else { return }
        ensureUniqueStorage()
        store.applyDelta(upserted: upserted, deletedIDs: deletedIDs)
    }

    public mutating func clear() {
        ensureUniqueStorage()
        store.clear()
    }

    public func overviewStats(previewLimit: Int = 20) -> SearchIndexOverviewStats {
        store.overviewStats(previewLimit: previewLimit)
    }

    public func querySummaries(
        accountID: String,
        request: SummaryQueryRequest
    ) throws -> SummaryPageResponse {
        try store.querySummaries(accountID: accountID, request: request)
    }

    // MARK: - Search Tokenization, Ranking & Query Fingerprinting

    static func searchTokens(from trimmedQuery: String) -> [String] {
        SearchTextFolding.fold(trimmedQuery)
            .split(whereSeparator: \.isWhitespace)
            .map(String.init)
            .filter { !$0.isEmpty }
    }

    static func relevanceScore(entry: CipherSearchIndexEntry, tokens: [String]) -> Int? {
        var totalScore = 0
        for token in tokens {
            var tokenBest = 0
            if entry.nameFolded == token {
                tokenBest = max(tokenBest, 1000)
            } else if entry.nameFolded.hasPrefix(token) {
                tokenBest = max(tokenBest, 700)
            } else if entry.nameFolded.contains(token) {
                tokenBest = max(tokenBest, 450)
            }
            if entry.domainsFolded.contains(token) {
                tokenBest = max(tokenBest, 400)
            }
            if entry.urisFolded.contains(token) {
                tokenBest = max(tokenBest, 350)
            }
            if entry.subtitleFolded.hasPrefix(token) {
                tokenBest = max(tokenBest, 320)
            } else if entry.subtitleFolded.contains(token) {
                tokenBest = max(tokenBest, 260)
            }
            if entry.folderFolded.contains(token) {
                tokenBest = max(tokenBest, 200)
            }
            if entry.fieldsFolded.contains(token) {
                tokenBest = max(tokenBest, 150)
            }
            if entry.notesFolded.contains(token) {
                tokenBest = max(tokenBest, 80)
            }
            guard tokenBest > 0 else { return nil }
            totalScore += tokenBest
        }
        return totalScore
    }

    static func queryFingerprint(
        namespace: String,
        request: SummaryQueryRequest,
        trimmedQuery: String
    ) -> String {
        [
            namespace,
            request.scope.rawValue,
            request.typeFilter.map { String($0.rawValue) } ?? "",
            request.folderID ?? "",
            request.unfiledOnly ? "1" : "0",
            request.favoritesOnly ? "1" : "0",
            request.codesOnly ? "1" : "0",
            request.organizationID ?? "",
            request.collectionID ?? "",
            SearchTextFolding.fold(trimmedQuery),
            request.sortOrder.rawValue,
            request.sortPinnedFirst ? "1" : "0",
        ].joined(separator: "\u{1F}")
    }
}

extension VaultDatabase {
    static func fetchAllCiphers(
        accountID: String,
        prepare: (String) throws -> SQLiteStatement
    ) throws -> [CipherRow] {
        let stmt = try prepare("\(cipherSelectColumns) WHERE account_id = ?1 ORDER BY id;")
        try stmt.bind(accountID, at: 1)
        return try collectCipherRows(from: stmt)
    }

    nonisolated func allCiphers(accountID: String) async throws -> [CipherRow] {
        try await performRead { prepare in
            try Self.fetchAllCiphers(accountID: accountID, prepare: prepare)
        }
    }

    @_disfavoredOverload
    func allCiphers(accountID: String) throws -> [CipherRow] {
        try Self.fetchAllCiphers(accountID: accountID, prepare: prepare)
    }
}
