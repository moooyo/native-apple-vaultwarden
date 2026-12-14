import Foundation
import SQLCipher
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore
#if os(macOS)
import Darwin
#endif

@Suite("v5 Phase 6: Search CJK Bigram Index, Mixed Queries, Bounded Ranking & R7 20k Benchmark")
struct Phase6SearchR7Tests {
    // MARK: - Independent Reference Oracle (Exact v4 Short-Token & Mixed Semantics)

    private struct OracleResult: Equatable {
        let totalCount: Int
        let orderedIDs: [String]
    }

    private static func referenceShortTokenOracle(
        entries: [CipherSearchIndexEntry],
        request: SummaryQueryRequest
    ) -> OracleResult {
        let trimmedQuery = request.searchQuery?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let rawTokens = trimmedQuery
            .split(whereSeparator: \.isWhitespace)
            .map { String($0).replacingOccurrences(of: "\0", with: "") }
            .filter { !$0.isEmpty }
        let foldedTokens = rawTokens
            .map(SearchTextFolding.fold)
            .filter { !$0.isEmpty }
        let foldedFullQuery = SearchTextFolding.fold(trimmedQuery)

        var scored: [(id: String, nameFolded: String, rank: Int)] = []
        for entry in entries {
            if request.scope != .all && entry.scope != request.scope {
                continue
            }
            if let typeFilter = request.typeFilter, entry.cipherType != typeFilter {
                continue
            }
            if let folderID = request.folderID {
                if entry.folderID != folderID { continue }
            } else if request.unfiledOnly {
                if let fid = entry.folderID, !fid.isEmpty { continue }
            }
            if request.favoritesOnly && !entry.favorite {
                continue
            }
            if request.codesOnly && !entry.hasTOTP {
                continue
            }
            if let organizationID = request.organizationID, entry.organizationID != organizationID {
                continue
            }
            if let collectionID = request.collectionID, !entry.collectionIDs.contains(collectionID) {
                continue
            }

            let matchesAll = foldedTokens.allSatisfy { token in
                entry.nameFolded.contains(token)
                    || entry.subtitleFolded.contains(token)
                    || entry.domainsFolded.contains(token)
                    || entry.urisFolded.contains(token)
                    || entry.folderFolded.contains(token)
                    || entry.fieldsFolded.contains(token)
                    || entry.notesFolded.contains(token)
            }
            guard matchesAll else { continue }

            var rank = 0
            if entry.nameFolded == foldedFullQuery {
                rank += 100
            } else if entry.nameFolded.hasPrefix(foldedFullQuery) {
                rank += 60
            } else if entry.nameFolded.contains(foldedFullQuery) {
                rank += 40
            } else if foldedTokens.allSatisfy({ entry.nameFolded.contains($0) }) {
                rank += 30
            }

            let domainParts = entry.domainsFolded.split(separator: " ").map(String.init)
            if domainParts.contains(where: { $0 == foldedFullQuery }) {
                rank += 35
            } else if domainParts.contains(where: { $0.hasPrefix(foldedFullQuery) }) {
                rank += 25
            } else if entry.domainsFolded.contains(foldedFullQuery) {
                rank += 15
            }

            if entry.subtitleFolded == foldedFullQuery {
                rank += 25
            } else if entry.subtitleFolded.hasPrefix(foldedFullQuery) {
                rank += 18
            } else if entry.subtitleFolded.contains(foldedFullQuery) {
                rank += 12
            }

            if entry.urisFolded.contains(foldedFullQuery) {
                rank += 16
            } else if foldedTokens.allSatisfy({ entry.urisFolded.contains($0) }) {
                rank += 10
            }

            if entry.folderFolded == foldedFullQuery {
                rank += 14
            } else if entry.folderFolded.contains(foldedFullQuery) {
                rank += 8
            }

            if entry.fieldsFolded.contains(foldedFullQuery) {
                rank += 10
            } else if foldedTokens.allSatisfy({ entry.fieldsFolded.contains($0) }) {
                rank += 6
            }

            if entry.notesFolded.contains(foldedFullQuery)
                || foldedTokens.allSatisfy({ entry.notesFolded.contains($0) }) {
                rank += 4
            }

            if entry.favorite {
                rank += 5
            }

            scored.append((entry.cipherID, entry.nameFolded, rank))
        }

        scored.sort { lhs, rhs in
            if lhs.rank != rhs.rank {
                return lhs.rank > rhs.rank
            }
            if lhs.nameFolded != rhs.nameFolded {
                return lhs.nameFolded < rhs.nameFolded
            }
            return lhs.id < rhs.id
        }

        return OracleResult(totalCount: scored.count, orderedIDs: scored.map(\.id))
    }

    /// Deterministic 20,000-entry R7 reference dataset matching `docs/V5_DELIVERY.md` Section 5:
    /// - 20,000 distinct logins, one synthetic username and domain per row, short notes and a folder
    /// - Every tenth name (`i % 10 == 0`) contains `银行卡` (2,000 hits)
    /// - One other record (`i == 13_371`) has `生产线` in its notes (1 hit)
    private static func makeR7Dataset(count: Int = 20_000) -> [CipherSearchIndexEntry] {
        var entries: [CipherSearchIndexEntry] = []
        entries.reserveCapacity(count)

        for i in 0..<count {
            let id = String(format: "r7-%05d", i)
            let isBankCard = (i % 10 == 0)
            let isProductionLine = (i == 13_371)
            let name = isBankCard
                ? String(format: "账户 %05d 银行卡", i)
                : String(format: "Service Account %05d", i)
            let domain = String(format: "service-%05d.internal.example", i)
            let uri = "\(domain)/app"
            let folderID = "folder-\(i % 10)"
            let folderName = "Folder \(i % 10)"
            let notes = isProductionLine
                ? "Operational metadata entry \(i) covering 生产线 maintenance schedule."
                : "Operational metadata entry \(i) for routine service access."

            entries.append(
                CipherSearchIndexEntry(
                    cipherID: id,
                    accountID: "acct-r7",
                    contentHash: Data([
                        UInt8(i & 0xFF),
                        UInt8((i >> 8) & 0xFF),
                        UInt8((i >> 16) & 0xFF),
                    ]),
                    scope: .active,
                    cipherType: .login,
                    folderID: folderID,
                    favorite: (i % 200 == 0),
                    domains: [domain],
                    iconDomain: domain,
                    revisionDate: Date(timeIntervalSince1970: Double(1_700_000_000 + i)),
                    name: name,
                    subtitle: String(format: "user%05d@example.com", i),
                    uris: uri,
                    folder: folderName,
                    fields: "env prod region zone-\(i % 4)",
                    notes: notes,
                    domainsFolded: domain
                )
            )
        }
        return entries
    }

    private static func percentileMs(_ sortedDurationsMs: [Double], percentile: Double) -> Double {
        guard !sortedDurationsMs.isEmpty else { return 0 }
        let rawIndex = Int(ceil(percentile * Double(sortedDurationsMs.count))) - 1
        let clamped = min(max(rawIndex, 0), sortedDurationsMs.count - 1)
        return sortedDurationsMs[clamped]
    }

    private static func durationMs(_ duration: Duration) -> Double {
        let components = duration.components
        return Double(components.seconds) * 1_000.0 + Double(components.attoseconds) / 1e15
    }

    // MARK: - 1. CJK Bigram Index Maintenance & Deterministic Rebuildability

    @Test("CJK bigram candidate index covers all 7 allowlisted fields, maintains zero-orphan deltas on update/delete/clear, and rebuilds cleanly from cipher_summary")
    func cjkBigramMaintenanceAndRebuildability() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let indexURL = VaultSearchIndexDatabase.databaseURL(for: "acct-bigram", in: dir)
        let indexDB = try VaultSearchIndexDatabase(databaseURL: indexURL, key: TestDBFactory.makePassphrase(0xA1))

        #expect(try await indexDB.indexRevision() == 0)

        let entries: [CipherSearchIndexEntry] = [
            CipherSearchIndexEntry(cipherID: "c-name", contentHash: Data([1]), name: "招商银行主卡"),
            CipherSearchIndexEntry(cipherID: "c-sub", contentHash: Data([2]), name: "Sub Item", subtitle: "测试账号"),
            CipherSearchIndexEntry(cipherID: "c-dom", contentHash: Data([3]), name: "Dom Item", domainsFolded: "中国.example"),
            CipherSearchIndexEntry(cipherID: "c-uri", contentHash: Data([4]), name: "URI Item", uris: "example.com/微信/login"),
            CipherSearchIndexEntry(cipherID: "c-folder", contentHash: Data([5]), name: "Folder Item", folder: "财务报销"),
            CipherSearchIndexEntry(cipherID: "c-field", contentHash: Data([6]), name: "Field Item", fields: "部门 研发中心"),
            CipherSearchIndexEntry(cipherID: "c-note", contentHash: Data([7]), name: "Note Item", notes: "包含社保缴费记录"),
            CipherSearchIndexEntry(cipherID: "c-ascii", contentHash: Data([8]), name: "Pure ASCII Service", notes: "no cjk here"),
        ]
        try await indexDB.upsertEntries(entries)
        #expect(try await indexDB.indexRevision() == 1)
        let initialPostingCount = try await indexDB.bigramPostingCount()
        #expect(initialPostingCount > 0)

        let fieldExpectations: [(query: String, expectedID: String)] = [
            ("招商", "c-name"),
            ("测试", "c-sub"),
            ("中国", "c-dom"),
            ("微信", "c-uri"),
            ("财务", "c-folder"),
            ("研发", "c-field"),
            ("社保", "c-note"),
        ]
        for (query, expectedID) in fieldExpectations {
            let (page, metrics) = try await indexDB.querySummariesWithMetrics(
                accountID: "acct-bigram",
                request: SummaryQueryRequest(scope: .active, searchQuery: query, limit: 20)
            )
            #expect(page.items.map(\.id) == [expectedID])
            #expect(page.totalMatchedCount == 1)
            #expect(metrics.strategy == .cjkBigram)
            #expect(metrics.candidatesEvaluated == 1)
        }

        // Non-text update (favorite toggle) preserves exact bigram posting count.
        try await indexDB.upsertEntries([
            CipherSearchIndexEntry(cipherID: "c-name", contentHash: Data([1, 2]), favorite: true, name: "招商银行主卡"),
        ])
        #expect(try await indexDB.bigramPostingCount() == initialPostingCount)

        // Text update replaces old bigrams with new bigrams without leaving stale postings.
        try await indexDB.upsertEntries([
            CipherSearchIndexEntry(cipherID: "c-name", contentHash: Data([1, 3]), name: "工商网银"),
        ])
        let staleSearch = try await indexDB.querySummariesWithMetrics(
            accountID: "acct-bigram",
            request: SummaryQueryRequest(scope: .active, searchQuery: "招商", limit: 20)
        )
        #expect(staleSearch.response.items.isEmpty)
        #expect(staleSearch.metrics.strategy == .emptyEarlyExit)

        let updatedSearch = try await indexDB.searchCipherIDs(
            query: "工商",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(updatedSearch == ["c-name"])

        // Delete removes all bigrams for the deleted row.
        try await indexDB.upsertEntries([], removingCipherIDs: ["c-note"])
        let deletedSearch = try await indexDB.querySummariesWithMetrics(
            accountID: "acct-bigram",
            request: SummaryQueryRequest(scope: .active, searchQuery: "社保", limit: 20)
        )
        #expect(deletedSearch.response.items.isEmpty)
        #expect(deletedSearch.metrics.strategy == .emptyEarlyExit)

        let expectedPostingsBeforeCorruption = try await indexDB.bigramPostingCount()

        // Simulate missing/corrupt secondary indexes (wipe cipher_cjk_bigram and cipher_fts directly),
        // then rebuild deterministically from cipher_summary.
        try await indexDB.inTransaction { isolatedDB in
            try isolatedDB.prepare("DELETE FROM cipher_cjk_bigram;").stepDone()
            try isolatedDB.prepare("DELETE FROM cipher_fts;").stepDone()
        }
        #expect(try await indexDB.bigramPostingCount() == 0)

        let revBeforeRebuild = try await indexDB.indexRevision()
        try await indexDB.rebuildBigramIndex()
        #expect(try await indexDB.bigramPostingCount() == expectedPostingsBeforeCorruption)
        #expect(try await indexDB.indexRevision() == revBeforeRebuild + 1)

        // Rebuild both cipher_fts and cipher_cjk_bigram together and confirm full search parity.
        try await indexDB.rebuildSearchIndexes()
        #expect(try await indexDB.bigramPostingCount() == expectedPostingsBeforeCorruption)
        #expect(try await indexDB.searchCipherIDs(query: "工商", scope: .active, typeFilter: nil, folderID: nil) == ["c-name"])
        #expect(try await indexDB.searchCipherIDs(query: "工商网银", scope: .active, typeFilter: nil, folderID: nil) == ["c-name"])
        #expect(try await indexDB.searchCipherIDs(query: "财务", scope: .active, typeFilter: nil, folderID: nil) == ["c-folder"])
        #expect(try await indexDB.searchCipherIDs(query: "ascii", scope: .active, typeFilter: nil, folderID: nil) == ["c-ascii"])

        // Clear wipes cipher_cjk_bigram, cipher_fts, and cipher_summary atomically.
        try await indexDB.clear()
        #expect(try await indexDB.bigramPostingCount() == 0)
        #expect(try await indexDB.contentHashes().isEmpty)

        try await indexDB.suspendAndClose()
    }

    @Test("openOrRecreate replaces the previous derived schema with the current one")
    func openOrRecreateReplacesPreviousSchema() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let indexURL = VaultSearchIndexDatabase.databaseURL(for: "acct-prior", in: dir)
        let keyBytes = TestDBFactory.makePassphrase(0xA2)

        // Create a valid encrypted DB and downgrade its PRAGMA user_version by one.
        let initial = try VaultSearchIndexDatabase(databaseURL: indexURL, key: keyBytes)
        try await initial.inTransaction { isolatedDB in
            try isolatedDB.prepare("PRAGMA user_version = \(VaultSearchIndexDatabase.schemaVersion - 1);").stepDone()
        }
        try await initial.suspendAndClose()

        // Direct open fails closed on schema mismatch; openOrRecreate unlinks and recreates the cache.
        #expect(throws: VaultStorageError.self) {
            _ = try VaultSearchIndexDatabase(databaseURL: indexURL, key: keyBytes)
        }

        let keyBuffer = ErasableBuffer(copying: keyBytes)
        defer { keyBuffer.erase() }
        let recreated = try VaultSearchIndexDatabase.openOrRecreate(databaseURL: indexURL, key: keyBuffer)
        try await recreated.upsertEntries([
            CipherSearchIndexEntry(cipherID: "c-current", contentHash: Data([1]), name: "银行账户"),
        ])
        #expect(try await recreated.searchCipherIDs(query: "银行", scope: .active, typeFilter: nil, folderID: nil) == ["c-current"])
        try await recreated.suspendAndClose()
    }

    #if os(macOS)
    @Test("Process exit during search finalization cannot commit a partial coverage stamp")
    func interruptedMaterialization() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let url = VaultSearchIndexDatabase.databaseURL(for: "interrupted", in: dir)
        _ = try await #require(processExitsWith: .exitCode(76)) { [url = url as URL] in
            let index = try VaultSearchIndexDatabase(databaseURL: url, key: TestDBFactory.makePassphrase(0xA2))
            try await index.upsertEntries([CipherSearchIndexEntry(cipherID: "first", contentHash: Data([1]), name: "Alpha")])
            try await index.finishBackfill(
                sourceRevision: 1,
                materializationID: 101,
                expectedCount: 1,
                expectedMembershipDigest: SearchMembershipDigest.digest(for: ["first"])
            )
            try await index.upsertEntries([CipherSearchIndexEntry(cipherID: "second", contentHash: Data([2]), name: "Beta")])
            let digestTwo = SearchMembershipDigest.digest(for: ["first", "second"])
            try await index.inTransaction { db -> Void in
                try db.finishBackfill(
                    sourceRevision: 2,
                    materializationID: 102,
                    expectedCount: 2,
                    expectedMembershipDigest: digestTwo
                )
                Darwin._exit(76)
            }
        }
        let digestBoth = SearchMembershipDigest.digest(for: ["first", "second"])
        let digestWrongSameCount = SearchMembershipDigest.digest(for: ["first", "other"])
        let digestThree = SearchMembershipDigest.digest(for: ["first", "second", "third"])
        let reopened = try VaultSearchIndexDatabase(databaseURL: url, key: TestDBFactory.makePassphrase(0xA2))
        let unstamped = try await reopened.inTransaction { db in
            let stmt = try db.prepare("SELECT source_revision FROM search_index_meta WHERE id = 1;")
            guard try stmt.step() == .row else { throw VaultStorageError.notFound }
            return stmt.isNull(at: 0)
        }
        #expect(unstamped)
        #expect(try await reopened.contentHashes().count == 2)
        // Wrong count must be rejected.
        await #expect(throws: VaultStorageError.self) {
            try await reopened.finishBackfill(
                sourceRevision: 3,
                materializationID: 103,
                expectedCount: 3,
                expectedMembershipDigest: digestThree
            )
        }
        // Equal count with wrong membership must also be rejected.
        await #expect(throws: VaultStorageError.self) {
            try await reopened.finishBackfill(
                sourceRevision: 2,
                materializationID: 104,
                expectedCount: 2,
                expectedMembershipDigest: digestWrongSameCount
            )
        }
        let stamp = try await reopened.finishBackfill(
            sourceRevision: 2,
            materializationID: 105,
            expectedCount: 2,
            expectedMembershipDigest: digestBoth
        )
        #expect(stamp.materializationID == 105 && stamp.sourceRevision == 2)
        try await reopened.suspendAndClose()
    }
    #endif

    // MARK: - 2. Exact Rank Oracle Parity, Mixed Queries & Filters

    @Test("Short-token and mixed queries match the independent reference oracle across all rank tiers, filters, metacharacters, and pagination")
    func shortTokenAndMixedQueryOracleParity() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let indexURL = VaultSearchIndexDatabase.databaseURL(for: "acct-oracle", in: dir)
        let indexDB = try VaultSearchIndexDatabase(databaseURL: indexURL, key: TestDBFactory.makePassphrase(0xA3))

        var entries: [CipherSearchIndexEntry] = [
            CipherSearchIndexEntry(
                cipherID: "e-exact-name",
                contentHash: Data([1]),
                folderID: "f-fin",
                organizationID: "org-1",
                favorite: false,
                hasTOTP: true,
                collectionIDs: ["col-a"],
                name: "银行",
                subtitle: "alice",
                uris: "bank.example/home",
                folder: "金融",
                domainsFolded: "bank.example"
            ),
            CipherSearchIndexEntry(
                cipherID: "e-prefix-fav",
                contentHash: Data([2]),
                folderID: "f-fin",
                organizationID: "org-1",
                favorite: true,
                collectionIDs: ["col-a", "col-b"],
                name: "银行主账号",
                subtitle: "银行客服",
                uris: "mybank.example/银行/login",
                folder: "个人",
                fields: "标签 银行 VIP",
                notes: "common operational note",
                domainsFolded: "mybank.example"
            ),
            CipherSearchIndexEntry(
                cipherID: "e-contains-name",
                contentHash: Data([3]),
                folderID: "f-work",
                favorite: false,
                name: "我的银行卡",
                subtitle: "bob@example.com",
                uris: "cmbchina.com/personal",
                folder: "工作",
                fields: "银1 代码",
                notes: "common operational note",
                domainsFolded: "cmbchina.com"
            ),
            CipherSearchIndexEntry(
                cipherID: "e-domain-only",
                contentHash: Data([4]),
                cipherType: .card,
                name: "招行信用卡",
                subtitle: "Visa •••• 8888",
                domainsFolded: "cmbchina.com alpha.org"
            ),
            CipherSearchIndexEntry(
                cipherID: "e-multi-split",
                contentHash: Data([5]),
                folderID: "f-fin",
                name: "个人专享银行服务",
                subtitle: "carol",
                uris: "service.example/prod",
                folder: "银行",
                fields: "env production",
                notes: "包含 银行 与 个人 明细",
                domainsFolded: "service.example"
            ),
            CipherSearchIndexEntry(
                cipherID: "e-domain-prefix",
                contentHash: Data([6]),
                name: "Alpha Cloud",
                subtitle: "al",
                uris: "alpha.example/console",
                folder: "Cloud",
                notes: "common operational note",
                domainsFolded: "other.net alpha.example"
            ),
            CipherSearchIndexEntry(
                cipherID: "e-diacritic",
                contentHash: Data([7]),
                name: "Café 银行",
                subtitle: "barista",
                uris: "cafe.example",
                notes: "common operational note",
                domainsFolded: "cafe.example"
            ),
            CipherSearchIndexEntry(
                cipherID: "e-archived",
                contentHash: Data([8]),
                scope: .archived,
                name: "银行历史",
                notes: "common operational note"
            ),
        ]

        // Add 200 filler items containing "common operational" so selectivity switching is exercised.
        for i in 0..<200 {
            entries.append(
                CipherSearchIndexEntry(
                    cipherID: String(format: "filler-%03d", i),
                    contentHash: Data([UInt8(i & 0xFF), 0xEE]),
                    name: String(format: "Filler Service %03d", i),
                    subtitle: "filler\(i)@example.com",
                    uris: "filler-\(i).example/app",
                    folder: "Filler",
                    notes: "common operational note \(i)",
                    domainsFolded: "filler-\(i).example"
                )
            )
        }

        try await indexDB.upsertEntries(entries)

        let queries: [(query: String, request: SummaryQueryRequest)] = [
            ("银行", SummaryQueryRequest(scope: .active, searchQuery: "银行", limit: 50)),
            ("银行 个人", SummaryQueryRequest(scope: .active, searchQuery: "银行 个人", limit: 50)),
            ("银行   个人", SummaryQueryRequest(scope: .active, searchQuery: "银行   个人", limit: 50)),
            ("银行 operational", SummaryQueryRequest(scope: .active, searchQuery: "银行 operational", limit: 50)),
            ("招行 cmbchina", SummaryQueryRequest(scope: .active, searchQuery: "招行 cmbchina", limit: 50)),
            ("银行 cafe", SummaryQueryRequest(scope: .active, searchQuery: "银行 cafe", limit: 50)),
            ("银行卡 个人", SummaryQueryRequest(scope: .active, searchQuery: "银行卡 个人", limit: 50)),
            ("银1", SummaryQueryRequest(scope: .active, searchQuery: "银1", limit: 50)),
            ("银1 cmbchina", SummaryQueryRequest(scope: .active, searchQuery: "银1 cmbchina", limit: 50)),
            ("al", SummaryQueryRequest(scope: .active, searchQuery: "al", limit: 50)),
            ("银", SummaryQueryRequest(scope: .active, searchQuery: "银", limit: 50)),
            ("银行 (filtered)", SummaryQueryRequest(
                scope: .active,
                folderID: "f-fin",
                organizationID: "org-1",
                collectionID: "col-a",
                searchQuery: "银行",
                limit: 50
            )),
            ("银行 (archived)", SummaryQueryRequest(scope: .archived, searchQuery: "银行", limit: 50)),
            ("银行 (all scopes)", SummaryQueryRequest(scope: .all, searchQuery: "银行", limit: 50)),
            ("missing bigram", SummaryQueryRequest(scope: .active, searchQuery: "不存在 operational", limit: 50)),
            ("metachar mixed", SummaryQueryRequest(scope: .active, searchQuery: "a\"b*c:d OR 银行", limit: 50)),
        ]

        for (label, req) in queries {
            let expected = Self.referenceShortTokenOracle(entries: entries, request: req)
            let actual = try await indexDB.querySummaries(accountID: "acct-oracle", request: req)
            #expect(actual.totalMatchedCount == expected.totalCount, "Mismatch totalMatchedCount for \(label)")
            #expect(actual.items.map(\.id) == Array(expected.orderedIDs.prefix(req.limit)), "Mismatch ordered IDs for \(label)")
        }

        // Verify domain-only entry is also found by pure FTS5 trigram query ("cmbchina").
        let pureTrigramDomain = try await indexDB.searchCipherIDs(
            query: "cmbchina",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(Set(pureTrigramDomain) == Set(["e-contains-name", "e-domain-only"]))

        // Verify multi-page pagination over "银行" matches the oracle without duplicates or gaps.
        let fullOracle = Self.referenceShortTokenOracle(
            entries: entries,
            request: SummaryQueryRequest(scope: .active, searchQuery: "银行", limit: 50)
        )
        var pagedIDs: [String] = []
        var cursor: SummaryPageCursor?
        repeat {
            let page = try await indexDB.querySummaries(
                accountID: "acct-oracle",
                request: SummaryQueryRequest(scope: .active, searchQuery: "银行", cursor: cursor, limit: 2)
            )
            #expect(page.totalMatchedCount == fullOracle.totalCount)
            pagedIDs.append(contentsOf: page.items.map(\.id))
            cursor = page.nextCursor
        } while cursor != nil
        #expect(pagedIDs == fullOracle.orderedIDs)

        try await indexDB.suspendAndClose()
    }

    // MARK: - 3. Pagination Binding & Query Cancellation

    @Test("queryBoundSummaries binds pagination to query, filters, sort order, and indexRevision and restarts on incompatible changes")
    func paginationBindingAndRevisionRestart() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let indexURL = VaultSearchIndexDatabase.databaseURL(for: "acct-bind", in: dir)
        let indexDB = try VaultSearchIndexDatabase(databaseURL: indexURL, key: TestDBFactory.makePassphrase(0xA4))

        let entries = (0..<12).map { i in
            CipherSearchIndexEntry(
                cipherID: String(format: "b-%02d", i),
                contentHash: Data([UInt8(i)]),
                name: String(format: "银行账户 %02d", i)
            )
        }
        try await indexDB.upsertEntries(entries)

        let req = SummaryQueryRequest(scope: .active, searchQuery: "银行", limit: 5)
        let p1 = try await indexDB.queryBoundSummaries(accountID: "acct-bind", request: req, boundCursor: nil)
        #expect(p1.didRestartPagination == false)
        #expect(p1.page.items.map(\.id) == ["b-00", "b-01", "b-02", "b-03", "b-04"])
        let cursor1 = try #require(p1.nextBoundCursor)

        // Compatible continuation -> advances to page 2 without restart.
        let p2 = try await indexDB.queryBoundSummaries(accountID: "acct-bind", request: req, boundCursor: cursor1)
        #expect(p2.didRestartPagination == false)
        #expect(p2.page.items.map(\.id) == ["b-05", "b-06", "b-07", "b-08", "b-09"])

        // Incompatible query change -> restarts from page 1.
        let changedQueryReq = SummaryQueryRequest(scope: .active, searchQuery: "账户", limit: 5)
        let restartedQuery = try await indexDB.queryBoundSummaries(
            accountID: "acct-bind",
            request: changedQueryReq,
            boundCursor: cursor1
        )
        #expect(restartedQuery.didRestartPagination == true)
        #expect(restartedQuery.page.items.map(\.id) == ["b-00", "b-01", "b-02", "b-03", "b-04"])

        // Incompatible sort order change -> restarts from page 1.
        let changedSortReq = SummaryQueryRequest(
            scope: .active,
            searchQuery: "银行",
            sortOrder: .modifiedDate,
            limit: 5
        )
        let restartedSort = try await indexDB.queryBoundSummaries(
            accountID: "acct-bind",
            request: changedSortReq,
            boundCursor: cursor1
        )
        #expect(restartedSort.didRestartPagination == true)
        #expect(restartedSort.page.items.map(\.id) == ["b-00", "b-01", "b-02", "b-03", "b-04"])

        // Index mutation advances indexRevision -> stale cursor restarts cleanly from page 1.
        try await indexDB.upsertEntries([
            CipherSearchIndexEntry(cipherID: "b-12", contentHash: Data([12]), name: "银行账户 12"),
        ])
        let restartedRevision = try await indexDB.queryBoundSummaries(
            accountID: "acct-bind",
            request: req,
            boundCursor: cursor1
        )
        #expect(restartedRevision.didRestartPagination == true)
        #expect(restartedRevision.indexRevision > p1.indexRevision)
        #expect(restartedRevision.page.totalMatchedCount == 13)
        #expect(restartedRevision.page.items.map(\.id) == ["b-00", "b-01", "b-02", "b-03", "b-04"])

        try await indexDB.suspendAndClose()
    }

    @Test("Cancelled search queries exit with CancellationError and leave pooled WAL readers healthy")
    func cancelledQueryLeavesReadPoolHealthy() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let indexURL = VaultSearchIndexDatabase.databaseURL(for: "acct-cancel", in: dir)
        let indexDB = try VaultSearchIndexDatabase(databaseURL: indexURL, key: TestDBFactory.makePassphrase(0xA5))

        try await indexDB.upsertEntries([
            CipherSearchIndexEntry(cipherID: "c-1", contentHash: Data([1]), name: "银行主卡"),
        ])

        let cancelledTask = Task { () throws -> SummaryPageResponse in
            withUnsafeCurrentTask { $0?.cancel() }
            return try await indexDB.querySummaries(
                accountID: "acct-cancel",
                request: SummaryQueryRequest(scope: .active, searchQuery: "银行", limit: 20)
            )
        }
        await #expect(throws: CancellationError.self) {
            _ = try await cancelledTask.value
        }

        // Subsequent query succeeds cleanly on the same WAL read pool.
        let healthy = try await indexDB.querySummaries(
            accountID: "acct-cancel",
            request: SummaryQueryRequest(scope: .active, searchQuery: "银行", limit: 20)
        )
        #expect(healthy.items.map(\.id) == ["c-1"])

        try await indexDB.suspendAndClose()
    }

    // MARK: - 4. Regression Coverage for 2,200-Item FTS5 Benchmark Path

    @Test("Repeated 2,200-item FTS5 upsert + warm/multi-token search + concurrent WAL reads never trigger SQLite API misuse")
    func repeated2200FTS5BenchmarkPathRegression() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let indexURL = VaultSearchIndexDatabase.databaseURL(for: "acct-2200-reg", in: dir)
        let indexDB = try VaultSearchIndexDatabase(databaseURL: indexURL, key: TestDBFactory.makePassphrase(0xA6))

        let count = 2_200
        var entries: [CipherSearchIndexEntry] = []
        entries.reserveCapacity(count)
        for i in 0..<count {
            let id = String(format: "bench-%04d", i)
            let isTarget = (i == 1_337)
            entries.append(
                CipherSearchIndexEntry(
                    cipherID: id,
                    contentHash: Data([UInt8(i & 0xFF), UInt8((i >> 8) & 0xFF)]),
                    name: isTarget ? "Needle GitHub Production" : "Service Account \(i)",
                    subtitle: "user\(i)@example.com",
                    uris: isTarget ? "github.com/needle/prod" : "service-\(i).internal.example/app",
                    folder: "Folder \(i % 10)",
                    fields: "env production region us-west-\(i % 4)",
                    notes: "Operational metadata entry number \(i).",
                    domainsFolded: isTarget ? "github.com" : "service-\(i).internal.example"
                )
            )
        }

        // Exercise both fresh insert and full conflict-update RETURNING rowid paths.
        try await indexDB.upsertEntries(entries)
        try await indexDB.upsertEntries(Array(entries.prefix(50)))

        // Run repeated sequential + concurrent FTS5 searches reusing cached statements across WAL pool.
        for _ in 0..<5 {
            let warm = try await indexDB.searchCipherIDs(query: "service", scope: .active, typeFilter: nil, folderID: nil)
            #expect(warm.count == 200)
            let hits = try await indexDB.searchCipherIDs(query: "hub needle", scope: .active, typeFilter: nil, folderID: nil)
            #expect(hits == ["bench-1337"])
        }

        try await withThrowingTaskGroup(of: [String].self) { group in
            for _ in 0..<12 {
                group.addTask {
                    try await indexDB.searchCipherIDs(
                        query: "hub needle",
                        scope: .active,
                        typeFilter: nil,
                        folderID: nil
                    )
                }
            }
            for try await ids in group {
                #expect(ids == ["bench-1337"])
            }
        }

        try await indexDB.suspendAndClose()
    }

    // MARK: - 5. Permanent 20,000-Entry R7 Reference Workload & macOS Measurement

    @Test("R7 20k permanent regression & benchmark: exact oracle IDs, bounded page materialization (<= 50), and 100-sample warm latency report")
    func r7TwentyThousandEntriesBenchmarkAndOracle() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let indexURL = VaultSearchIndexDatabase.databaseURL(for: "acct-r7", in: dir)
        let indexDB = try VaultSearchIndexDatabase(databaseURL: indexURL, key: TestDBFactory.makePassphrase(0xA7))

        let entries = Self.makeR7Dataset(count: 20_000)
        let clock = ContinuousClock()

        let insertStart = clock.now
        try await indexDB.upsertEntries(entries)
        let insertMs = Self.durationMs(insertStart.duration(to: clock.now))

        let rebuildStart = clock.now
        try await indexDB.rebuildBigramIndex()
        let rebuildBigramMs = Self.durationMs(rebuildStart.duration(to: clock.now))

        let postingCount = try await indexDB.bigramPostingCount()
        let dbFileSizeBytes = (try? FileManager.default.attributesOfItem(atPath: indexURL.path)[.size] as? Int64) ?? 0

        struct WorkloadCase {
            let label: String
            let query: String
            let expectedHits: Int
            let expectedStrategy: SearchCandidateStrategy
            let verifyShortTokenOracle: Bool
        }

        let cases: [WorkloadCase] = [
            // Core R7 reference queries (docs/V5_DELIVERY.md Section 5)
            WorkloadCase(label: "R7 short-rare (生产)", query: "生产", expectedHits: 1, expectedStrategy: .cjkBigram, verifyShortTokenOracle: true),
            WorkloadCase(label: "R7 long-rare (生产线)", query: "生产线", expectedHits: 1, expectedStrategy: .fts5Trigram, verifyShortTokenOracle: false),
            WorkloadCase(label: "R7 short-common (银行)", query: "银行", expectedHits: 2_000, expectedStrategy: .cjkBigram, verifyShortTokenOracle: true),
            WorkloadCase(label: "R7 long-common (银行卡)", query: "银行卡", expectedHits: 2_000, expectedStrategy: .fts5Trigram, verifyShortTokenOracle: false),
            // Mixed, single-character, common ASCII, and missing distributions
            WorkloadCase(label: "Mixed rare-bigram + common-FTS (生产 operational)", query: "生产 operational", expectedHits: 1, expectedStrategy: .mixedBigramDriving, verifyShortTokenOracle: true),
            WorkloadCase(label: "Mixed common-bigram + rare-FTS (银行 service-00010)", query: "银行 service-00010", expectedHits: 1, expectedStrategy: .mixedFTSDriving, verifyShortTokenOracle: true),
            WorkloadCase(label: "Mixed common-bigram + common-FTS (银行 operational)", query: "银行 operational", expectedHits: 2_000, expectedStrategy: .mixedBigramDriving, verifyShortTokenOracle: true),
            WorkloadCase(label: "Single-char CJK rare (产)", query: "产", expectedHits: 1, expectedStrategy: .cjkBigram, verifyShortTokenOracle: true),
            WorkloadCase(label: "Single-char CJK common (银)", query: "银", expectedHits: 2_000, expectedStrategy: .cjkBigram, verifyShortTokenOracle: true),
            WorkloadCase(label: "Common 2-char ASCII (se)", query: "se", expectedHits: 20_000, expectedStrategy: .boundedScan, verifyShortTokenOracle: true),
            WorkloadCase(label: "Missing CJK bigram (缺失)", query: "缺失", expectedHits: 0, expectedStrategy: .emptyEarlyExit, verifyShortTokenOracle: true),
            WorkloadCase(label: "Missing long token (nonexistentterm)", query: "nonexistentterm", expectedHits: 0, expectedStrategy: .fts5Trigram, verifyShortTokenOracle: false),
        ]

        #if DEBUG
        let buildMode = "DEBUG"
        let warmSamples = 15
        #else
        let buildMode = "RELEASE"
        let warmSamples = 100
        #endif
        let warmupRuns = 5
        let pageLimit = 50

        var reportLines: [String] = [
            "=== R7 20,000-Entry Search Benchmark [\(buildMode), warmSamples=\(warmSamples), limit=\(pageLimit)] ===",
            String(format: "Index insert 20k: %.2f ms | rebuildBigramIndex: %.2f ms | bigramPostings: %d | dbBytes: %lld",
                   insertMs, rebuildBigramMs, postingCount, dbFileSizeBytes),
        ]

        for workload in cases {
            let req = SummaryQueryRequest(scope: .active, searchQuery: workload.query, limit: pageLimit)

            // Cold sample + correctness & bounded-materialization oracle verification.
            let coldStart = clock.now
            let (coldPage, metrics) = try await indexDB.querySummariesWithMetrics(accountID: "acct-r7", request: req)
            let coldMs = Self.durationMs(coldStart.duration(to: clock.now))

            #expect(coldPage.totalMatchedCount == workload.expectedHits, "Unexpected hit count for \(workload.label)")
            #expect(coldPage.items.count == min(workload.expectedHits, pageLimit))
            #expect(metrics.strategy == workload.expectedStrategy, "Unexpected strategy for \(workload.label): \(metrics.strategy)")
            #expect(metrics.summariesMaterialized <= pageLimit, "Full-hit-set summary materialization detected for \(workload.label)")
            #expect(metrics.peakRetainedCandidates <= pageLimit, "Unbounded candidate retention detected for \(workload.label)")

            if workload.verifyShortTokenOracle {
                let oracle = Self.referenceShortTokenOracle(entries: entries, request: req)
                #expect(coldPage.totalMatchedCount == oracle.totalCount)
                #expect(coldPage.items.map(\.id) == Array(oracle.orderedIDs.prefix(pageLimit)), "Oracle ID mismatch for \(workload.label)")
            } else if workload.expectedHits == 1 {
                #expect(coldPage.items.map(\.id) == ["r7-13371"])
            } else if workload.query == "银行卡" {
                #expect(coldPage.items.count == pageLimit)
                // Every returned item must be a valid 10th-row bank card item, and favorites rank first.
                #expect(coldPage.items.allSatisfy { $0.name.contains("银行卡") })
                #expect(coldPage.items.prefix(50).allSatisfy { $0.favorite })
            }

            // Warm-up passes before timing.
            for _ in 0..<warmupRuns {
                _ = try await indexDB.querySummaries(accountID: "acct-r7", request: req)
            }

            var samplesMs: [Double] = []
            samplesMs.reserveCapacity(warmSamples)
            for _ in 0..<warmSamples {
                let t0 = clock.now
                let page = try await indexDB.querySummaries(accountID: "acct-r7", request: req)
                let dt = Self.durationMs(t0.duration(to: clock.now))
                #expect(page.totalMatchedCount == workload.expectedHits)
                #expect(page.items.count == min(workload.expectedHits, pageLimit))
                samplesMs.append(dt)
            }
            samplesMs.sort()

            let p50 = Self.percentileMs(samplesMs, percentile: 0.50)
            let p95 = Self.percentileMs(samplesMs, percentile: 0.95)
            let maxMs = samplesMs.last ?? 0

            reportLines.append(
                "  \(workload.label) | hits=\(workload.expectedHits) | strategy=\(metrics.strategy.rawValue) | eval=\(metrics.candidatesEvaluated) | mat=\(metrics.summariesMaterialized) | cold=\(String(format: "%.2f", coldMs))ms | p50=\(String(format: "%.2f", p50))ms | p95=\(String(format: "%.2f", p95))ms | max=\(String(format: "%.2f", maxMs))ms"
            )
        }

        // Verify page-2 continuation on 银行 (2,000 hits) stays strictly bounded and matches oracle.
        let bankPage1 = try await indexDB.querySummaries(
            accountID: "acct-r7",
            request: SummaryQueryRequest(scope: .active, searchQuery: "银行", limit: pageLimit)
        )
        let bankPage2Cursor = try #require(bankPage1.nextCursor)
        let (bankPage2, bankPage2Metrics) = try await indexDB.querySummariesWithMetrics(
            accountID: "acct-r7",
            request: SummaryQueryRequest(scope: .active, searchQuery: "银行", cursor: bankPage2Cursor, limit: pageLimit)
        )
        let bankOracle = Self.referenceShortTokenOracle(
            entries: entries,
            request: SummaryQueryRequest(scope: .active, searchQuery: "银行", limit: pageLimit)
        )
        #expect(bankPage2.items.map(\.id) == Array(bankOracle.orderedIDs[pageLimit..<(pageLimit * 2)]))
        #expect(bankPage2Metrics.summariesMaterialized == pageLimit)
        #expect(bankPage2Metrics.peakRetainedCandidates == pageLimit * 2)

        print(reportLines.joined(separator: "\n"))
        try await indexDB.suspendAndClose()
    }

    @Test("Opt-in encrypted index scale tiers", .enabled(if: ProcessInfo.processInfo.environment["OPENVAULT_SCALE"] == "1"))
    func v5IndexScaleTiers() async throws {
        for count in [100, 1_000, 10_000, 20_000, 100_000] {
            let dir = try TestDBFactory.makeTempDirectory()
            defer { TestDBFactory.removeTempDirectory(dir) }
            let url = VaultSearchIndexDatabase.databaseURL(for: "acct-r7", in: dir)
            let db = try VaultSearchIndexDatabase(databaseURL: url, key: TestDBFactory.makePassphrase(0xA7))
            let entries = Self.makeR7Dataset(count: count)
            let clock = ContinuousClock()
            let start = clock.now
            try await db.upsertEntries(entries)
            let insert = Self.durationMs(start.duration(to: clock.now))
            let rebuildStart = clock.now
            try await db.rebuildSearchIndexes()
            let rebuild = Self.durationMs(rebuildStart.duration(to: clock.now))
            let query = SummaryQueryRequest(searchQuery: "\u{94F6}\u{884C}", limit: 50)
            var samples: [Double] = []
            for i in 0..<105 {
                let begin = clock.now
                let (page, metrics) = try await db.querySummariesWithMetrics(accountID: "acct-r7", request: query)
                let elapsed = Self.durationMs(begin.duration(to: clock.now))
                if i >= 5 { samples.append(elapsed) }
                #expect(page.totalMatchedCount == count / 10)
                #expect(metrics.summariesMaterialized <= 50)
                #expect(metrics.peakRetainedCandidates <= 50)
            }
            try await db.suspendAndClose()
            let size = try FileManager.default.attributesOfItem(atPath: url.path)[.size] as? NSNumber
            print(String(format: "Scale rows=%d insertMs=%.2f rebuildMs=%.2f p95Ms=%.2f bytes=%lld",
                         count, insert, rebuild, Self.percentileMs(samples.sorted(), percentile: 0.95), size?.int64Value ?? -1))
        }
    }
}
