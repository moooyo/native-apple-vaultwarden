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
    public let iconDomain: String?
    public let revisionDate: Date
    public let creationDate: Date?
    public let deletedDate: Date?
    public let archivedDate: Date?
    public let hasPendingChanges: Bool
    public let pendingIssue: OutboxIssue?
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
        iconDomain: String? = nil,
        revisionDate: Date = Date(timeIntervalSince1970: 0),
        creationDate: Date? = nil,
        deletedDate: Date? = nil,
        archivedDate: Date? = nil,
        hasPendingChanges: Bool = false,
        pendingIssue: OutboxIssue? = nil,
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
        self.iconDomain = iconDomain
        self.revisionDate = revisionDate
        self.creationDate = creationDate
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
        self.hasPendingChanges = hasPendingChanges
        self.pendingIssue = pendingIssue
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
            iconDomain: iconDomain,
            revisionDate: revisionDate,
            creationDate: creationDate,
            deletedDate: deletedDate,
            archivedDate: archivedDate,
            hasPendingChanges: hasPendingChanges,
            pendingIssue: pendingIssue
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

/// Per-account unlocked in-memory summary and search index.
///
/// Built lazily from SQLCipher while unlocked, updated incrementally via `contentHash` diffs
/// whenever the account's committed source revision advances, and wiped immediately on lock,
/// sign-out, account removal, or server relocation. No decrypted search data is ever written
/// to a secondary disk database.
public struct InMemoryVaultIndex: Sendable {
    public private(set) var entries: [String: CipherSearchIndexEntry] = [:]
    public private(set) var indexRevision: Int64 = 0
    public let cursorNamespace: String

    public init(cursorNamespace: String = UUID().uuidString) {
        self.cursorNamespace = cursorNamespace
    }

    public var count: Int { entries.count }

    public func contentHash(for cipherID: String) -> Data? {
        entries[cipherID]?.contentHash
    }

    public mutating func apply(
        upserts: [CipherSearchIndexEntry],
        removingCipherIDs: [String] = []
    ) {
        guard !upserts.isEmpty || !removingCipherIDs.isEmpty else { return }
        for id in removingCipherIDs {
            entries.removeValue(forKey: id)
        }
        for entry in upserts {
            entries[entry.cipherID] = entry
        }
        indexRevision &+= 1
    }

    public mutating func clear() {
        entries.removeAll(keepingCapacity: false)
        indexRevision &+= 1
    }

    public func overviewStats(previewLimit: Int = 20) -> SearchIndexOverviewStats {
        var totalActive = 0
        var pinnedCount = 0
        var codesCount = 0
        var unfiledCount = 0
        var archivedCount = 0
        var trashedCount = 0
        var typeCounts: [CipherType: Int] = [:]
        var activeCountByFolder: [String: Int] = [:]
        var activeEntries: [CipherSearchIndexEntry] = []
        var pinnedEntries: [CipherSearchIndexEntry] = []

        for entry in entries.values {
            switch entry.scope {
            case .trashed:
                trashedCount += 1
            case .archived:
                archivedCount += 1
            case .active, .all:
                totalActive += 1
                typeCounts[entry.cipherType, default: 0] += 1
                if entry.favorite {
                    pinnedCount += 1
                    pinnedEntries.append(entry)
                }
                if entry.hasTOTP {
                    codesCount += 1
                }
                if let folderID = entry.folderID, !folderID.isEmpty {
                    activeCountByFolder[folderID, default: 0] += 1
                } else {
                    unfiledCount += 1
                }
                activeEntries.append(entry)
            }
        }

        pinnedEntries.sort { lhs, rhs in
            if lhs.nameFolded != rhs.nameFolded { return lhs.nameFolded < rhs.nameFolded }
            return lhs.cipherID < rhs.cipherID
        }
        activeEntries.sort { lhs, rhs in
            let lEpoch = lhs.revisionDate.timeIntervalSince1970
            let rEpoch = rhs.revisionDate.timeIntervalSince1970
            if lEpoch != rEpoch { return lEpoch > rEpoch }
            return lhs.cipherID < rhs.cipherID
        }

        let boundedLimit = max(0, previewLimit)
        return SearchIndexOverviewStats(
            totalActiveCount: totalActive,
            pinnedCount: pinnedCount,
            codesCount: codesCount,
            unfiledCount: unfiledCount,
            archivedCount: archivedCount,
            trashedCount: trashedCount,
            typeCounts: typeCounts,
            activeCountByFolder: activeCountByFolder,
            pinnedSummaries: pinnedEntries.prefix(boundedLimit).map { $0.toSummary() },
            recentActiveSummaries: activeEntries.prefix(boundedLimit).map { $0.toSummary() }
        )
    }

    public func querySummaries(
        accountID: String,
        request: SummaryQueryRequest
    ) throws -> SummaryPageResponse {
        let trimmedQuery = request.searchQuery?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let isSearch = !trimmedQuery.isEmpty
        let fingerprint = Self.queryFingerprint(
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

        let filtered = entries.values.filter { matchesFilters($0, request: request) }

        if isSearch {
            let tokens = Self.searchTokens(from: trimmedQuery)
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
            scored.reserveCapacity(min(filtered.count, 64))
            for entry in filtered {
                if let score = Self.relevanceScore(entry: entry, tokens: tokens) {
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

        // Browse query (no search terms)
        let sorted = filtered.sorted { lhs, rhs in
            Self.browseComesBefore(lhs, rhs, sortOrder: request.sortOrder, sortPinnedFirst: request.sortPinnedFirst)
        }
        let total = sorted.count

        let startIndex: Int
        if case let .keyset(cursorFavorite, cursorName, cursorEpoch, cursorTypeRaw, cursorID) = activePosition {
            startIndex = sorted.firstIndex { entry in
                Self.entryComesAfterKeyset(
                    entry,
                    cursorFavorite: cursorFavorite,
                    cursorName: cursorName,
                    cursorEpoch: cursorEpoch,
                    cursorTypeRaw: cursorTypeRaw,
                    cursorID: cursorID,
                    sortOrder: request.sortOrder,
                    sortPinnedFirst: request.sortPinnedFirst
                )
            } ?? total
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

    // MARK: - Filtering, Ranking & Ordering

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

    private static func browseComesBefore(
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

    private static func entryComesAfterKeyset(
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
    func allCiphers(accountID: String) throws -> [CipherRow] {
        let stmt = try prepare("\(Self.cipherSelectColumns) WHERE account_id = ?1 ORDER BY id;")
        try stmt.bind(accountID, at: 1)
        return try collectCipherRows(from: stmt)
    }

    func overviewPendingCounts(accountID: String) throws -> (pending: Int, issues: Int) {
        let stmt = try prepare("SELECT count(*), count(issue) FROM outbox WHERE account_id = ?;")
        try stmt.bind(accountID, at: 1)
        guard try stmt.step() == .row else { throw VaultStorageError.notFound }
        return (stmt.int(at: 0) ?? 0, stmt.int(at: 1) ?? 0)
    }

    func cipherPendingFlags(accountID: String) throws -> (ids: Set<String>, issues: [String: OutboxIssue]) {
        let stmt = try prepare("""
            SELECT entity_id, issue FROM outbox
            WHERE account_id = ? AND entity_type = 'cipher'
            ORDER BY id;
            """)
        try stmt.bind(accountID, at: 1)
        var pending: Set<String> = []
        var issues: [String: OutboxIssue] = [:]
        while try stmt.step() == .row {
            guard let id = stmt.text(at: 0) else { continue }
            pending.insert(id)
            if let raw = stmt.text(at: 1), let issue = OutboxIssue(rawValue: raw) {
                issues[id] = issue
            }
        }
        return (pending, issues)
    }
}
