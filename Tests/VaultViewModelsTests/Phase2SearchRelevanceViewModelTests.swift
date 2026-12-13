import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
import VaultUI

@Suite("Phase 2 Track 2B: VaultListViewModel BM25 Relevance & Search Filters")
@MainActor
struct Phase2SearchRelevanceViewModelTests {
    @Test("Preserves Core BM25 relevance order when isSearchResult is true and restores sortOrder on clear")
    func preservesBM25RelevanceOrderDuringSearch() async {
        let mock = MockVaultCoreService()
        let titleMatchZebra = MockFixtures.summary(
            id: "c-zebra-title",
            type: .login,
            name: "Zebra Hyperion Portal",
            revisionDate: Date(timeIntervalSince1970: 100)
        )
        let notesMatchAlpha = MockFixtures.summary(
            id: "c-alpha-notes",
            type: .secureNote,
            name: "Alpha Notes Mention",
            revisionDate: Date(timeIntervalSince1970: 500)
        )

        await mock.setSnapshot(
            VaultSnapshot(
                accountID: "acct-1",
                summaries: [titleMatchZebra, notesMatchAlpha],
                folders: [],
                organizations: [],
                collections: [],
                pendingOutboxCount: 0,
                outboxIssuesCount: 0
            ),
            for: .active
        )
        // Core returns BM25 relevance order: Zebra (name match) BEFORE Alpha (notes match).
        await mock.setSearchResults([titleMatchZebra, notesMatchAlpha])

        let vm = VaultListViewModel(core: mock)
        vm.sortOrder = .name
        await vm.load(accountID: "acct-1")
        // Non-search browsing sorts alphabetically by name.
        #expect(vm.summaries.map(\.id) == ["c-alpha-notes", "c-zebra-title"])

        // Search preserves Core's exact BM25 relevance order regardless of sortOrder.
        vm.searchQuery = "hyperion"
        await vm.search(accountID: "acct-1")
        #expect(vm.summaries.map(\.id) == ["c-zebra-title", "c-alpha-notes"])

        vm.sortOrder = .modifiedDate
        #expect(vm.summaries.map(\.id) == ["c-zebra-title", "c-alpha-notes"])

        // Clearing search restores snapshot ordering under sortOrder.
        vm.searchQuery = ""
        vm.sortOrder = .name
        await vm.restoreCachedSnapshotIfAvailable(accountID: "acct-1")
        #expect(vm.summaries.map(\.id) == ["c-alpha-notes", "c-zebra-title"])
    }

    @Test("Enforces unfiledOnly and post-search typeFilter/folderFilter mutations while preserving BM25 order")
    func enforcesUnfiledOnlyAndFilterMutationsDuringSearch() async {
        let mock = MockVaultCoreService()
        let filedLogin = MockFixtures.summary(
            id: "c-filed-login",
            type: .login,
            name: "Zebra Filed Login",
            folderID: "f-work"
        )
        let unfiledLogin = MockFixtures.summary(
            id: "c-unfiled-login",
            type: .login,
            name: "Middle Unfiled Login",
            folderID: nil
        )
        let unfiledCard = MockFixtures.summary(
            id: "c-unfiled-card",
            type: .card,
            name: "Alpha Unfiled Card",
            folderID: ""
        )

        // Core's searchSummaries does not filter unfiledOnly, so it returns all three in BM25 order.
        await mock.setSearchResults([filedLogin, unfiledLogin, unfiledCard])

        let vm = VaultListViewModel(core: mock)
        vm.unfiledOnly = true
        vm.searchQuery = "unfiled"
        await vm.search(accountID: "acct-1")

        // Searching inside Unfiled must NEVER return filed items from other folders, while keeping BM25 order.
        #expect(vm.summaries.map(\.id) == ["c-unfiled-login", "c-unfiled-card"])

        // Mutating typeFilter after search narrows results client-side while preserving BM25 order.
        vm.typeFilter = .card
        #expect(vm.summaries.map(\.id) == ["c-unfiled-card"])

        // Switching from unfiledOnly to a specific folderFilter after search applies folderFilter cleanly.
        vm.typeFilter = nil
        vm.folderFilter = "f-work"
        #expect(vm.summaries.map(\.id) == ["c-filed-login"])
    }

    @Test("VaultListViewModel streams multi-page cursor results via loadNextPageIfNeeded without duplicates")
    func multiPageCursorPaginationInViewModel() async {
        let mock = MockVaultCoreService()
        let items = (0..<8).map { i in
            MockFixtures.summary(
                id: String(format: "c-%02d", i),
                type: .login,
                name: String(format: "Entry %02d", i)
            )
        }
        await mock.setSnapshot(
            VaultSnapshot(
                accountID: "acct-1",
                summaries: items,
                folders: [],
                organizations: [],
                collections: [],
                pendingOutboxCount: 0,
                outboxIssuesCount: 0
            ),
            for: .active
        )

        let vm = VaultListViewModel(core: mock)
        vm.pageSize = 3
        await vm.load(accountID: "acct-1")

        #expect(vm.totalMatchedCount == 8)
        #expect(vm.totalActiveCount == 8)
        #expect(vm.hasMorePages == true)
        #expect(vm.summaries.map(\.id) == ["c-00", "c-01", "c-02"])

        // Prefetch page 2 when approaching the tail of page 1.
        await vm.loadNextPageIfNeeded(accountID: "acct-1", currentItemID: "c-02")
        #expect(vm.summaries.map(\.id) == ["c-00", "c-01", "c-02", "c-03", "c-04", "c-05"])
        #expect(vm.hasMorePages == true)

        // Prefetch page 3 completes the list cleanly.
        await vm.loadNextPageIfNeeded(accountID: "acct-1", currentItemID: "c-05")
        #expect(vm.summaries.map(\.id) == items.map(\.id))
        #expect(vm.hasMorePages == false)
    }
}
