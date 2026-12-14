import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("InMemoryVaultIndex: search, filtering, pagination, and lifecycle")
struct InMemoryVaultIndexTests {
    @Test("Supports 1-2 char ASCII and CJK tokens, diacritic folding, and deterministic relevance ranking")
    func shortTokensAndRelevanceRanking() throws {
        var index = InMemoryVaultIndex()
        index.apply(upserts: [
            CipherSearchIndexEntry(
                cipherID: "id-notes",
                accountID: "acct-1",
                contentHash: Data([1]),
                name: "Archive Entry",
                notes: "Contains se token and 银行 notes"
            ),
            CipherSearchIndexEntry(
                cipherID: "id-domain",
                accountID: "acct-1",
                contentHash: Data([2]),
                name: "Work Portal",
                domainsFolded: "se.example.com"
            ),
            CipherSearchIndexEntry(
                cipherID: "id-prefix",
                accountID: "acct-1",
                contentHash: Data([3]),
                name: "Server Production",
                subtitle: "ops@example.com"
            ),
            CipherSearchIndexEntry(
                cipherID: "id-exact",
                accountID: "acct-1",
                contentHash: Data([4]),
                name: "SE",
                subtitle: "root"
            ),
            CipherSearchIndexEntry(
                cipherID: "id-diacritic",
                accountID: "acct-1",
                contentHash: Data([5]),
                name: "Café Résumé",
                folder: "银行金融"
            ),
        ])

        let sePage = try index.querySummaries(
            accountID: "acct-1",
            request: SummaryQueryRequest(scope: .active, searchQuery: "se", limit: 10)
        )
        #expect(sePage.isSearchResult == true)
        #expect(sePage.items.map(\.id) == ["id-exact", "id-prefix", "id-domain", "id-notes"])

        let cjkOne = try index.querySummaries(
            accountID: "acct-1",
            request: SummaryQueryRequest(scope: .active, searchQuery: "银", limit: 10)
        )
        #expect(cjkOne.items.map(\.id) == ["id-diacritic", "id-notes"])

        let folded = try index.querySummaries(
            accountID: "acct-1",
            request: SummaryQueryRequest(scope: .active, searchQuery: "cafe resume", limit: 10)
        )
        #expect(folded.items.map(\.id) == ["id-diacritic"])
    }

    @Test("Filters by scope, type, folder, unfiled, favorites, TOTP, organization, and collection; paginates deterministically")
    func filtersSortingAndPagination() throws {
        var index = InMemoryVaultIndex()
        let baseDate = Date(timeIntervalSince1970: 1_700_000_000)
        index.apply(upserts: [
            CipherSearchIndexEntry(
                cipherID: "c1", accountID: "a1", contentHash: Data([1]),
                scope: .active, cipherType: .login, folderID: "f1",
                organizationID: "org1", favorite: true, hasTOTP: true,
                collectionIDs: ["col1"], revisionDate: baseDate.addingTimeInterval(10),
                name: "Alpha"
            ),
            CipherSearchIndexEntry(
                cipherID: "c2", accountID: "a1", contentHash: Data([2]),
                scope: .active, cipherType: .login, folderID: nil,
                favorite: false, hasTOTP: false,
                revisionDate: baseDate.addingTimeInterval(30),
                name: "Beta"
            ),
            CipherSearchIndexEntry(
                cipherID: "c3", accountID: "a1", contentHash: Data([3]),
                scope: .active, cipherType: .secureNote, folderID: "f1",
                favorite: false, hasTOTP: false,
                revisionDate: baseDate.addingTimeInterval(20),
                name: "Gamma"
            ),
            CipherSearchIndexEntry(
                cipherID: "c4", accountID: "a1", contentHash: Data([4]),
                scope: .archived, cipherType: .card,
                revisionDate: baseDate.addingTimeInterval(40),
                name: "Archived Card"
            ),
            CipherSearchIndexEntry(
                cipherID: "c5", accountID: "a1", contentHash: Data([5]),
                scope: .trashed, cipherType: .login,
                revisionDate: baseDate.addingTimeInterval(50),
                name: "Trashed Login"
            ),
        ])

        let stats = index.overviewStats(previewLimit: 10)
        #expect(stats.totalActiveCount == 3)
        #expect(stats.pinnedCount == 1)
        #expect(stats.codesCount == 1)
        #expect(stats.unfiledCount == 1)
        #expect(stats.archivedCount == 1)
        #expect(stats.trashedCount == 1)
        #expect(stats.activeCountByFolder["f1"] == 2)
        #expect(stats.recentActiveSummaries.map(\.id) == ["c2", "c3", "c1"])

        // Keyset browse pagination across active items by name
        let p1 = try index.querySummaries(
            accountID: "a1",
            request: SummaryQueryRequest(scope: .active, sortOrder: .name, limit: 2)
        )
        #expect(p1.items.map(\.id) == ["c1", "c2"])
        #expect(p1.totalMatchedCount == 3)
        #expect(p1.nextCursor != nil)

        let p2 = try index.querySummaries(
            accountID: "a1",
            request: SummaryQueryRequest(scope: .active, sortOrder: .name, cursor: p1.nextCursor, limit: 2)
        )
        #expect(p2.items.map(\.id) == ["c3"])
        #expect(p2.nextCursor == nil)
        #expect(p2.didRestartPagination == false)

        // Mutating the index invalidates bound cursors and restarts safely from page 0.
        index.apply(upserts: [
            CipherSearchIndexEntry(
                cipherID: "c6", accountID: "a1", contentHash: Data([6]),
                scope: .active, cipherType: .login, name: "Delta"
            ),
        ])
        let restarted = try index.querySummaries(
            accountID: "a1",
            request: SummaryQueryRequest(scope: .active, sortOrder: .name, cursor: p1.nextCursor, limit: 2)
        )
        #expect(restarted.didRestartPagination == true)
        #expect(restarted.items.map(\.id) == ["c1", "c2"])

        // Collection + org + TOTP filter
        let colPage = try index.querySummaries(
            accountID: "a1",
            request: SummaryQueryRequest(scope: .active, codesOnly: true, organizationID: "org1", collectionID: "col1")
        )
        #expect(colPage.items.map(\.id) == ["c1"])

        // Scope .all covers active, archived, and trashed
        let allPage = try index.querySummaries(
            accountID: "a1",
            request: SummaryQueryRequest(scope: .all, limit: 20)
        )
        #expect(allPage.totalMatchedCount == 6)

        // Wrong account cursor throws invalidInput
        #expect(throws: VaultCoreError.self) {
            _ = try index.querySummaries(
                accountID: "other-account",
                request: SummaryQueryRequest(scope: .active, cursor: p1.nextCursor)
            )
        }
    }

    @Test("Bulk offline import does not trigger repeated full index rebuilds and lock wipes in-memory state")
    func bulkImportSingleSyncAndLockWipe() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }

        let user = try h.server.addAccount(email: "inmem@example.test", password: "test-only-password")
        guard case .authenticated(let account) = try await h.container.signIn(LoginRequest(
            serverURL: h.server.baseURLString,
            email: user.email,
            password: user.password
        )) else {
            throw VaultCoreError.notAuthenticated
        }

        // Create 10 items locally; patchSummaryCache only invalidates revision without eager full rebuilds.
        for i in 0..<10 {
            _ = try await h.container.createCipher(
                accountID: account.id,
                draft: CipherCreateInput(
                    type: .login,
                    name: "Imported Login \(i)",
                    login: PlaintextLogin(username: "u\(i)@example.test", password: "secret-\(i)")
                )
            )
        }

        // First query triggers exactly one initial build.
        let hits = try await h.container.querySummaries(
            accountID: account.id,
            request: SummaryQueryRequest(scope: .active, searchQuery: "Imported Login", limit: 20)
        )
        #expect(hits.totalMatchedCount == 10)
        #expect(await h.container.searchIndexFullSyncCount(accountID: account.id) == 1)
        #expect(await h.container.hasLoadedInMemoryIndex(accountID: account.id) == true)

        // Secret passwords must NEVER match in-memory search.
        let secretHits = try await h.container.querySummaries(
            accountID: account.id,
            request: SummaryQueryRequest(scope: .active, searchQuery: "secret-3", limit: 20)
        )
        #expect(secretHits.items.isEmpty)

        // Lock immediately wipes the in-memory index.
        await h.container.lock(accountID: account.id)
        #expect(await h.container.hasLoadedInMemoryIndex(accountID: account.id) == false)
    }
}
