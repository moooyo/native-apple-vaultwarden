import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
import VaultUI

@Suite("VaultListViewModel Tests")
@MainActor
struct VaultListViewModelTests {
    @Test("Summary-first loading, filtering, sorting, and clear() on lock")
    func summaryFirstLoadFilterSortAndClear() async {
        let mock = MockVaultCoreService()
        let s1 = MockFixtures.summary(
            id: "c1",
            type: .login,
            name: "Zebra Login",
            folderID: "f1",
            favorite: true,
            revisionDate: Date(timeIntervalSince1970: 100)
        )
        let s2 = MockFixtures.summary(
            id: "c2",
            type: .card,
            name: "Alpha Card",
            folderID: "f2",
            favorite: false,
            revisionDate: Date(timeIntervalSince1970: 300)
        )
        let s3 = MockFixtures.summary(
            id: "c3",
            type: .secureNote,
            name: "Beta Note",
            folderID: "f1",
            favorite: true,
            revisionDate: Date(timeIntervalSince1970: 200)
        )

        let snapshot = VaultSnapshot(
            accountID: "acct-1",
            summaries: [s1, s2, s3],
            folders: [
                FolderSummary(id: "f1", accountID: "acct-1", name: "Work", itemCount: 2),
                FolderSummary(id: "f2", accountID: "acct-1", name: "Finance", itemCount: 1),
            ],
            organizations: [OrganizationSummary(id: "org-1", accountID: "acct-1", name: "Acme")],
            collections: [CollectionSummary(id: "col-1", accountID: "acct-1", organizationID: "org-1", name: "Eng")]
        )
        await mock.setSnapshot(snapshot, for: .active)

        let vm = VaultListViewModel(core: mock)
        await vm.load(accountID: "acct-1")

        #expect(vm.folders.count == 2)
        #expect(vm.organizations.count == 1)
        #expect(vm.collections.count == 1)
        #expect(vm.totalActiveCount == 3)
        #expect(vm.pinnedCount == 2)
        #expect(vm.count(for: .login) == 1)
        #expect(vm.count(for: .card) == 1)
        #expect(vm.count(for: .secureNote) == 1)
        #expect(vm.unfiledCount == 0)
        // Default sort: .name ascending
        #expect(vm.summaries.map(\.id) == ["c2", "c3", "c1"])

        // Sort by modifiedDate descending
        vm.sortOrder = .modifiedDate
        #expect(vm.summaries.map(\.id) == ["c2", "c3", "c1"])

        // Sort by type ascending (login=1, secureNote=2, card=3)
        vm.sortOrder = .type
        #expect(vm.summaries.map(\.id) == ["c1", "c3", "c2"])

        // Filter by favoritesOnly
        vm.favoritesOnly = true
        #expect(vm.summaries.map(\.id) == ["c1", "c3"])

        // Filter by folderFilter
        vm.favoritesOnly = false
        vm.folderFilter = "f1"
        #expect(vm.summaries.map(\.id) == ["c1", "c3"])

        // Filter by typeFilter
        vm.typeFilter = .login
        #expect(vm.summaries.map(\.id) == ["c1"])

        // Clear immediately empties all cached state
        vm.selectedCipherID = "c1"
        vm.clear()
        #expect(vm.summaries.isEmpty)
        #expect(vm.folders.isEmpty)
        #expect(vm.organizations.isEmpty)
        #expect(vm.collections.isEmpty)
        #expect(vm.selectedCipherID == nil)
    }

    @Test("Monotonic requestID fencing discards stale async search responses")
    func staleSearchResponseDiscarded() async {
        let mock = MockVaultCoreService()
        let firstGate = AsyncGate()

        let staleSummary = MockFixtures.summary(id: "stale", name: "Stale Result")
        let freshSummary = MockFixtures.summary(id: "fresh", name: "Fresh Result")

        await mock.setSearchHandler { _, query, _, _, _ in
            if query == "slow" {
                await firstGate.enterAndWaitForRelease()
                return [staleSummary]
            }
            return [freshSummary]
        }

        let vm = VaultListViewModel(core: mock)
        vm.searchQuery = "slow"
        let slowTask = Task { await vm.search(accountID: "acct-1") }
        await firstGate.waitUntilStarted()

        // Newer search runs and completes first.
        vm.searchQuery = "fast"
        await vm.search(accountID: "acct-1")
        #expect(vm.summaries.map(\.id) == ["fresh"])

        // Release stale search — it MUST be discarded.
        await firstGate.release()
        await slowTask.value
        #expect(vm.summaries.map(\.id) == ["fresh"])
    }

    @Test("Delegates search to core.searchSummaries and supports trash/archive undo banner")
    func unifiedSearchAndUndoBanner() async throws {
        let mock = MockVaultCoreService()
        let item = MockFixtures.summary(id: "c-github", name: "GitHub")
        await mock.setSnapshot(
            VaultSnapshot(
                accountID: "acct-1",
                summaries: [item],
                folders: [],
                organizations: [],
                collections: []
            ),
            for: .active
        )
        await mock.setSearchResults([item])

        let vm = VaultListViewModel(core: mock)
        vm.scope = .active
        vm.typeFilter = .login
        vm.folderFilter = "f-dev"
        vm.searchQuery = "github"
        await vm.search(accountID: "acct-1")

        let calls = await mock.searchCalls
        #expect(calls.count == 1)
        #expect(calls[0].query == "github")
        #expect(calls[0].scope == .active)
        #expect(calls[0].typeFilter == .login)
        #expect(calls[0].folderID == "f-dev")
        #expect(vm.summaries.map(\.id) == ["c-github"])

        // Trash sets undo banner, performUndo calls restoreCipher
        vm.searchQuery = ""
        vm.typeFilter = nil
        vm.folderFilter = nil
        try await vm.trashCipher(accountID: "acct-1", cipherID: "c-github")
        #expect(await mock.trashedCipherIDs == ["c-github"])
        #expect(vm.undoBanner?.kind == .trashed(cipherID: "c-github", cipherName: "GitHub"))

        try await vm.performUndo(accountID: "acct-1")
        #expect(await mock.restoredCipherIDs == ["c-github"])
        #expect(vm.undoBanner == nil)

        // Archive sets undo banner, performUndo calls unarchiveCipher
        try await vm.archiveCipher(accountID: "acct-1", cipherID: "c-github")
        #expect(await mock.archivedCipherIDs == ["c-github"])
        #expect(vm.undoBanner?.kind == .archived(cipherID: "c-github", cipherName: "GitHub"))

        try await vm.performUndo(accountID: "acct-1")
        #expect(await mock.unarchivedCipherIDs == ["c-github"])
        #expect(vm.undoBanner == nil)
    }

    @Test("Folder CRUD updates list and clears deleted folderFilter")
    func folderMutations() async throws {
        let mock = MockVaultCoreService()
        let vm = VaultListViewModel(core: mock)

        let created = try await vm.createFolder(accountID: "acct-1", name: "Engineering")
        #expect(vm.folders.contains(where: { $0.id == created.id && $0.name == "Engineering" }))

        let renamed = try await vm.renameFolder(accountID: "acct-1", folderID: created.id, name: "Platform")
        #expect(renamed.name == "Platform")
        #expect(vm.folders.contains(where: { $0.id == created.id && $0.name == "Platform" }))

        vm.folderFilter = created.id
        try await vm.deleteFolder(accountID: "acct-1", folderID: created.id)
        #expect(vm.folderFilter == nil)
        #expect(vm.folders.isEmpty)
    }

    @Test("clear() invalidates an in-flight load so locked state is never repopulated")
    func clearFencesInFlightLoad() async {
        let mock = MockVaultCoreService()
        let gate = AsyncGate()
        let summary = MockFixtures.summary(id: "late-item", name: "Late Item")

        await mock.setSnapshotHandler { accountID, _ in
            await gate.enterAndWaitForRelease()
            return VaultSnapshot(
                accountID: accountID,
                summaries: [summary],
                folders: [],
                organizations: [],
                collections: []
            )
        }

        let vm = VaultListViewModel(core: mock)
        let loadTask = Task { await vm.load(accountID: "acct-1") }
        await gate.waitUntilStarted()

        vm.clear()
        await gate.release()
        await loadTask.value

        #expect(vm.summaries.isEmpty)
        #expect(vm.isLoading == false)
    }

    @Test("applyFilters batches updates and restoreCachedSnapshotIfAvailable avoids core roundtrips")
    func applyFiltersAndRestoreCachedSnapshotWithoutCoreCalls() async {
        let mock = MockVaultCoreService()
        let login = MockFixtures.summary(id: "c1", type: .login, name: "GitHub", folderID: "f1", favorite: true)
        let card = MockFixtures.summary(id: "c2", type: .card, name: "Visa", folderID: nil, favorite: false)

        actor CallCounter {
            var snapshots = 0
            func incrementSnapshots() { snapshots += 1 }
        }
        let counter = CallCounter()
        await mock.setSnapshotHandler { accountID, _ in
            await counter.incrementSnapshots()
            return VaultSnapshot(
                accountID: accountID,
                summaries: [login, card],
                folders: [FolderSummary(id: "f1", accountID: accountID, name: "Work", itemCount: 1)],
                organizations: [],
                collections: []
            )
        }
        await mock.setSearchResults([login])

        let vm = VaultListViewModel(core: mock)
        await vm.load(accountID: "acct-1")
        #expect(await counter.snapshots == 1)
        #expect(vm.hasLoadedSnapshot(accountID: "acct-1", scope: .active))
        #expect(!vm.hasLoadedSnapshot(accountID: "acct-1", scope: .trashed))

        // Batch filter switch to unfiled items works in-memory.
        vm.applyFilters(scope: .active, typeFilter: nil, folderFilter: nil, unfiledOnly: true)
        #expect(vm.summaries.map(\.id) == ["c2"])

        // Perform a search, then clear and restore cached snapshot without hitting core again.
        vm.applyFilters(scope: .active, typeFilter: nil, folderFilter: nil)
        vm.searchQuery = "github"
        await vm.search(accountID: "acct-1")
        #expect(vm.summaries.map(\.id) == ["c1"])
        #expect(await mock.searchCalls.count == 1)

        vm.searchQuery = ""
        await vm.restoreCachedSnapshotIfAvailable(accountID: "acct-1")
        #expect(vm.summaries.map(\.id) == ["c1", "c2"])
        #expect(await counter.snapshots == 1)
        #expect(await mock.searchCalls.count == 1)
    }
}

@Suite("ItemDetailViewModel Tests")
@MainActor
struct ItemDetailViewModelTests {
    @Test("JIT detail load, revealSecret, toggleReveal, hideAllSecrets, and TOTP refresh")
    func jitDetailRevealAndHideSecrets() async throws {
        let mock = MockVaultCoreService()
        let cipher1 = PlaintextCipher(
            id: "c1",
            type: .login,
            name: "GitHub",
            login: PlaintextLogin(username: "octocat", password: "masked-or-present", totp: "JBSWY3DPEHPK3PXP")
        )
        let cipher2 = PlaintextCipher(
            id: "c2",
            type: .secureNote,
            name: "Recovery Codes",
            notes: "secret-note",
            secureNote: PlaintextSecureNote()
        )
        await mock.setCipherDetail(cipher1, id: "c1")
        await mock.setCipherDetail(cipher2, id: "c2")
        await mock.setSecret("jit-password-value", cipherID: "c1", field: .password)
        await mock.setTOTP(TOTPCodeSnapshot(cipherID: "c1", code: "123456", secondsRemaining: 19, period: 30))

        let vm = ItemDetailViewModel(core: mock)
        let loaded = await vm.load(accountID: "acct-1", cipherID: "c1", at: Date(timeIntervalSince1970: 1000))
        #expect(loaded?.name == "GitHub")
        #expect(vm.currentTOTP?.code == "123456")
        #expect(vm.revealedFields.isEmpty)

        // JIT reveal fetches secret and tracks revealed state
        let secret = try await vm.revealSecret(.password)
        #expect(secret == "jit-password-value")
        #expect(vm.isRevealed(.password))
        #expect(vm.revealedValues[.password] == "jit-password-value")

        // Toggle reveal off hides and purges value
        vm.toggleReveal(.password)
        #expect(!vm.isRevealed(.password))
        #expect(vm.revealedValues[.password] == nil)

        // Reveal again then hideAllSecrets (e.g. backgrounding)
        _ = try await vm.revealSecret(.password)
        vm.toggleReveal(.notes)
        #expect(vm.revealedFields.count == 2)
        vm.hideAllSecrets()
        #expect(vm.revealedFields.isEmpty)
        #expect(vm.revealedValues.isEmpty)

        // Refresh TOTP at a new date
        await mock.setTOTP(TOTPCodeSnapshot(cipherID: "c1", code: "654321", secondsRemaining: 30, period: 30))
        await vm.refreshTOTP(at: Date(timeIntervalSince1970: 1030))
        #expect(vm.currentTOTP?.code == "654321")

        // Switching items hides all secrets automatically
        _ = try await vm.revealSecret(.password)
        #expect(vm.isRevealed(.password))
        let second = await vm.load(accountID: "acct-1", cipherID: "c2")
        #expect(second?.id == "c2")
        #expect(vm.revealedFields.isEmpty)
        #expect(vm.revealedValues.isEmpty)
        #expect(vm.currentTOTP == nil)
    }

    @Test("Same-account switch keeps previous cipher non-nil during load while hiding secrets and deduping TOTP refreshes")
    func itemSwitchPreservesPlaceholderAndDedupesTOTP() async throws {
        let mock = MockVaultCoreService()
        let gate = AsyncGate()

        let cipher1 = PlaintextCipher(
            id: "c1",
            type: .login,
            name: "GitHub",
            login: PlaintextLogin(username: "octocat", password: "pw1", totp: "JBSWY3DPEHPK3PXP")
        )
        let cipher2 = PlaintextCipher(
            id: "c2",
            type: .login,
            name: "GitLab",
            login: PlaintextLogin(username: "tanuki", password: "pw2", totp: "JBSWY3DPEHPK3PXP")
        )

        actor TOTPCounter {
            var calls = 0
            func inc() { calls += 1 }
        }
        let totpCounter = TOTPCounter()

        await mock.setDetailHandler { _, cipherID in
            if cipherID == "c1" { return CipherDetailView(redacting: cipher1, id: "c1") }
            if cipherID == "c2" {
                await gate.enterAndWaitForRelease()
                return CipherDetailView(redacting: cipher2, id: "c2")
            }
            throw VaultCoreError.invalidInput("Cipher not found.")
        }
        await mock.setSecret("revealed-pw1", cipherID: "c1", field: .password)
        await mock.setTOTPCodeHandler { _, cipherID, date in
            await totpCounter.inc()
            let step = Int(date.timeIntervalSince1970) / 30
            return TOTPCodeSnapshot(cipherID: cipherID, code: String(format: "%06d", step), secondsRemaining: 30, period: 30)
        }

        let vm = ItemDetailViewModel(core: mock)
        let t0 = Date(timeIntervalSince1970: 600) // step 20
        _ = await vm.load(accountID: "acct-1", cipherID: "c1", at: t0)
        #expect(vm.cipher?.id == "c1")
        #expect(await totpCounter.calls == 1)

        // Same-window refreshTOTPIfNeeded does not call core again.
        await vm.refreshTOTPIfNeeded(at: Date(timeIntervalSince1970: 615))
        #expect(await totpCounter.calls == 1)

        // Crossing into step 21 refreshes TOTP once.
        await vm.refreshTOTPIfNeeded(at: Date(timeIntervalSince1970: 630))
        #expect(await totpCounter.calls == 2)
        #expect(vm.currentTOTP?.code == "000021")

        // Reveal secret, then begin switching to c2: secrets clear immediately while c1 stays visible until c2 arrives.
        _ = try await vm.revealSecret(.password)
        #expect(vm.isRevealed(.password))

        let switchTask = Task {
            await vm.load(accountID: "acct-1", cipherID: "c2", at: Date(timeIntervalSince1970: 635))
        }
        await gate.waitUntilStarted()

        #expect(vm.revealedFields.isEmpty)
        #expect(vm.revealedValues.isEmpty)
        #expect(vm.cipher?.id == "c1")
        #expect(vm.isLoading == true)

        await gate.release()
        _ = await switchTask.value
        #expect(vm.cipher?.id == "c2")
        #expect(vm.currentTOTP?.cipherID == "c2")
        #expect(vm.isLoading == false)

        // Switching to a missing item clears stale cipher so error UI renders cleanly.
        _ = await vm.load(accountID: "acct-1", cipherID: "missing")
        #expect(vm.cipher == nil)
        #expect(vm.currentTOTP == nil)
        #expect(vm.errorMessage != nil)
    }
}

@Suite("ItemEditViewModel Tests")
@MainActor
struct ItemEditViewModelTests {
    @Test("Organization and collection creation validation, filtering, and collection reassignment")
    func organizationAndCollectionWorkflow() async throws {
        let mock = MockVaultCoreService()

        // 1. New organization item requires at least one collection.
        let createVM = ItemEditViewModel(core: mock, type: .login)
        createVM.name = "Shared AWS Prod"
        createVM.organizationID = "org-1"
        #expect(createVM.validationError == .missingOrganizationCollection)
        #expect(!createVM.isValid)

        createVM.selectedCollectionIDs = ["col-b", "col-a"]
        #expect(createVM.isValid)
        let createInput = try createVM.buildCreateInput()
        #expect(createInput.organizationID == "org-1")
        #expect(createInput.collectionIDs == ["col-a", "col-b"])

        // Switching organization clears previous collection selections.
        createVM.organizationID = "org-2"
        #expect(createVM.selectedCollectionIDs.isEmpty)

        // 2. Editing an organization item and changing collections invokes `updateCipherCollections`.
        let orgDraft = CipherEditDraft(
            cipherID: "c-org-1",
            type: .login,
            name: "Shared DB",
            organizationID: "org-1",
            collectionIDs: ["col-a"],
            reprompt: 1
        )
        let editVM = ItemEditViewModel(
            core: mock,
            existing: orgDraft,
            repromptPassword: "MasterPassword!2026"
        )
        #expect(editVM.organizationID == "org-1")
        #expect(editVM.selectedCollectionIDs == ["col-a"])
        editVM.selectedCollectionIDs = ["col-a", "col-c"]
        _ = try await editVM.save(accountID: "acct-1")
        let recorded = await mock.updatedCipherCollections
        #expect(recorded.count == 1)
        #expect(recorded[0].cipherID == "c-org-1")
        #expect(recorded[0].collectionIDs == ["col-a", "col-c"])
        #expect(recorded[0].repromptPassword == "MasterPassword!2026")

        // Editing an existing org item with empty collectionIDs remains valid if collections are untouched.
        let unassignedOrgDraft = CipherEditDraft(
            cipherID: "c-org-unassigned",
            type: .login,
            name: "Unassigned Org Item",
            organizationID: "org-1",
            collectionIDs: []
        )
        let unassignedEditVM = ItemEditViewModel(core: mock, existing: unassignedOrgDraft)
        unassignedEditVM.name = "Renamed Unassigned Org Item"
        #expect(unassignedEditVM.isValid)

        // Applying a scanned TOTP payload to a non-login item is rejected.
        let cardVM = ItemEditViewModel(core: mock, type: .card)
        #expect(throws: VaultCoreError.self) {
            try cardVM.applyScannedTOTP("otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP")
        }

        // 3. VaultListViewModel filters summaries by organizationFilter and collectionFilter.
        let sPersonal = CipherSummary(
            id: "s-1", accountID: "acct-1", type: .login, name: "Personal",
            subtitle: nil, folderID: nil, organizationID: nil, collectionIDs: [],
            favorite: false, hasTOTP: false, revisionDate: Date()
        )
        let sOrgA = CipherSummary(
            id: "s-2", accountID: "acct-1", type: .login, name: "Org A Col 1",
            subtitle: nil, folderID: nil, organizationID: "org-1", collectionIDs: ["col-1"],
            favorite: false, hasTOTP: false, revisionDate: Date()
        )
        let sOrgB = CipherSummary(
            id: "s-3", accountID: "acct-1", type: .login, name: "Org A Col 2",
            subtitle: nil, folderID: nil, organizationID: "org-1", collectionIDs: ["col-2"],
            favorite: false, hasTOTP: false, revisionDate: Date()
        )
        let orgs = [OrganizationSummary(id: "org-1", accountID: "acct-1", name: "Acme", enabled: true)]
        let cols = [
            CollectionSummary(id: "col-1", accountID: "acct-1", organizationID: "org-1", name: "Eng", readOnly: false),
            CollectionSummary(id: "col-2", accountID: "acct-1", organizationID: "org-1", name: "Readonly", readOnly: true),
        ]
        await mock.setSnapshot(
            VaultSnapshot(
                accountID: "acct-1",
                summaries: [sPersonal, sOrgA, sOrgB],
                folders: [],
                organizations: orgs,
                collections: cols
            )
        )
        let listVM = VaultListViewModel(core: mock)
        await listVM.load(accountID: "acct-1")
        #expect(listVM.writableCollections(for: "org-1").map(\.id) == ["col-1"])

        listVM.applyFilters(typeFilter: nil, folderFilter: nil, organizationFilter: "org-1")
        #expect(Set(listVM.summaries.map(\.id)) == ["s-2", "s-3"])

        listVM.applyFilters(typeFilter: nil, folderFilter: nil, collectionFilter: "col-2")
        #expect(listVM.summaries.map(\.id) == ["s-3"])

        // Regression test: loading while filtered by a collection and then widening back to All Items
        // must reload from Core and restore all 3 summaries instead of getting stuck with only s-3.
        await listVM.load(accountID: "acct-1")
        #expect(listVM.summaries.map(\.id) == ["s-3"])
        listVM.applyFilters(typeFilter: nil, folderFilter: nil, organizationFilter: nil, collectionFilter: nil)
        await listVM.restoreCachedSnapshotIfAvailable(accountID: "acct-1")
        #expect(Set(listVM.summaries.map(\.id)) == ["s-1", "s-2", "s-3"])

        listVM.clear()
        #expect(listVM.organizationFilter == nil)
        #expect(listVM.collectionFilter == nil)
    }

    @Test("VaultListViewModel bulk multi-select actions, ItemDetailViewModel passkey/clone, and SettingsViewModel credential changes")
    func personalPowerFeaturesViewModels() async throws {
        let mock = MockVaultCoreService()
        let s1 = CipherSummary(
            id: "b-1", accountID: "acct-1", type: .login, name: "Alpha",
            subtitle: "a@example.com", folderID: nil, favorite: false, hasTOTP: false, revisionDate: Date()
        )
        let s2 = CipherSummary(
            id: "b-2", accountID: "acct-1", type: .login, name: "Beta",
            subtitle: "b@example.com", folderID: nil, favorite: false, hasTOTP: false, revisionDate: Date()
        )
        await mock.setSnapshot(
            VaultSnapshot(
                accountID: "acct-1",
                summaries: [s1, s2],
                folders: [FolderSummary(id: "f-work", accountID: "acct-1", name: "Work", itemCount: 0)],
                organizations: [],
                collections: []
            )
        )

        // Bulk actions on VaultListViewModel
        let listVM = VaultListViewModel(core: mock)
        await listVM.load(accountID: "acct-1")
        listVM.isMultiSelectMode = true
        listVM.selectAllDisplayed()
        #expect(listVM.selectedCipherIDs == ["b-1", "b-2"])
        #expect(listVM.areAllDisplayedSelected)

        // Regression test: switching filters/scope MUST immediately exit multi-select and clear selectedCipherIDs.
        listVM.applyFilters(scope: .trashed, typeFilter: nil, folderFilter: nil)
        #expect(!listVM.isMultiSelectMode)
        #expect(listVM.selectedCipherIDs.isEmpty)
        listVM.applyFilters(scope: .active, typeFilter: nil, folderFilter: nil)
        await listVM.load(accountID: "acct-1")
        listVM.isMultiSelectMode = true
        listVM.selectAllDisplayed()

        let moveRes = await listVM.bulkMoveToFolder(accountID: "acct-1", cipherIDs: ["b-1", "b-2"], folderID: "f-work")
        #expect(moveRes == VaultListViewModel.BulkOperationResult(succeededCount: 2, failedCount: 0))
        #expect(!listVM.isMultiSelectMode)
        #expect(listVM.selectedCipherIDs.isEmpty)

        let archiveRes = await listVM.bulkArchive(accountID: "acct-1", cipherIDs: ["b-1", "b-2"])
        #expect(archiveRes.succeededCount == 2)
        let trashRes = await listVM.bulkTrash(accountID: "acct-1", cipherIDs: ["b-1", "b-2"])
        #expect(trashRes.succeededCount == 2)

        let cloned = try await listVM.cloneCipher(accountID: "acct-1", cipherID: "b-1")
        #expect(cloned.id == "b-1-clone")

        // ItemDetailViewModel passkey delete
        let detailVM = ItemDetailViewModel(core: mock)
        await mock.setCipher(PlaintextCipher(
            id: "b-1",
            type: .login,
            name: "Alpha",
            login: PlaintextLogin(
                username: "a@example.com",
                password: "Secret",
                passkeys: [PlaintextPasskey(credentialID: "pk-99", rpID: "alpha.test")]
            )
        ))
        _ = await detailVM.load(accountID: "acct-1", cipherID: "b-1")

        let afterPKDelete = try await detailVM.deletePasskey(credentialID: "pk-99")
        #expect(afterPKDelete.login?.passkeys.isEmpty == true)
    }

    @Test("applyScannedTOTP populates loginTOTP, auto-fills empty name/username, preserves existing values, and enforces policy")
    func applyScannedTOTPBehavior() throws {
        let mock = MockVaultCoreService()
        let fresh = ItemEditViewModel(core: mock, type: .login)
        let uri = "otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"

        let config = try fresh.applyScannedTOTP(uri)
        #expect(fresh.loginTOTP == uri)
        #expect(fresh.name == "GitHub")
        #expect(fresh.loginUsername == "alice@example.com")
        #expect(config.digits == 6)

        // Existing name and username MUST NOT be overwritten when scanning a replacement TOTP QR.
        let existing = ItemEditViewModel(core: mock, type: .login)
        existing.name = "My Custom Name"
        existing.loginUsername = "custom-user"
        _ = try existing.applyScannedTOTP(uri)
        #expect(existing.loginTOTP == uri)
        #expect(existing.name == "My Custom Name")
        #expect(existing.loginUsername == "custom-user")

        // Non-OTP QR payloads MUST be rejected without mutating state.
        #expect(throws: TOTPQRCodeError.unsupportedQRPayload) {
            _ = try existing.applyScannedTOTP("https://phishing.example")
        }
        #expect(existing.loginTOTP == uri)

        // Organization-redacted TOTP MUST refuse scanned replacement.
        let restrictedDraft = CipherEditDraft(
            cipherID: "c-org",
            type: .login,
            name: "Org Item",
            viewPassword: false,
            login: LoginEditDraft(totp: .redacted)
        )
        let restrictedVM = ItemEditViewModel(core: mock, existing: restrictedDraft)
        #expect(throws: VaultCoreError.self) {
            _ = try restrictedVM.applyScannedTOTP(uri)
        }
    }

    @Test("Validates non-empty name and login TOTP seed uniformly")
    func loginValidation() async throws {
        let mock = MockVaultCoreService()
        let vm = ItemEditViewModel(core: mock, type: .login)

        // Empty name fails validation
        vm.name = "   "
        #expect(vm.validationError == .emptyName)
        #expect(!vm.isValid)

        // Invalid TOTP seed fails validation
        vm.name = "Example Login"
        vm.loginTOTP = "NOT-VALID-BASE32!!!"
        if case .invalidTOTPSeed = vm.validationError {
            // Expected
        } else {
            Issue.record("Expected .invalidTOTPSeed, got \(String(describing: vm.validationError))")
        }

        // Valid Base32 TOTP seed passes validation and creates cipher
        vm.loginTOTP = "JBSWY3DPEHPK3PXP"
        vm.loginUsername = "user@example.com"
        vm.loginPassword = "pw"
        vm.addURI(uri: "https://example.com", match: .host)
        vm.addCustomField(type: .hidden)
        vm.fields[0].name = "PIN"
        vm.fields[0].value = "9999"
        #expect(vm.isValid)

        let summary = try await vm.save(accountID: "acct-1")
        #expect(summary.name == "Example Login")
        #expect(summary.hasTOTP == true)
        let created = await mock.createdCiphers
        #expect(created.count == 1)
        #expect(created[0].login?.uris.first?.uri == "https://example.com")
        #expect(created[0].fields.first?.name == "PIN")
    }

    @Test("Unchanged legacy TOTP is allowed when editing other fields, but modifying to invalid is rejected")
    func unchangedLegacyTOTPAllowed() async throws {
        let mock = MockVaultCoreService()
        let existing = PlaintextCipher(
            id: "legacy-1",
            type: .login,
            name: "Legacy Login",
            login: PlaintextLogin(
                username: "alice",
                password: "pw",
                totp: "LEGACY-UNPARSEABLE-SEED!!!",
                passkeys: [PlaintextPasskey(credentialID: "cred-1", rpID: "example.com")]
            )
        )
        await mock.setCipherDetail(existing, id: "legacy-1")
        let vm = ItemEditViewModel(core: mock, existing: CipherEditDraft(redacting: existing, id: "legacy-1"))

        // Editing name without touching TOTP succeeds and preserves passkeys
        vm.name = "Legacy Login Renamed"
        #expect(vm.isValid)
        let summary = try await vm.save(accountID: "acct-1")
        #expect(summary.name == "Legacy Login Renamed")

        let updated = await mock.updatedCiphers
        #expect(updated.count == 1)
        #expect(updated[0].login?.passkeys.count == 1)
        #expect(updated[0].login?.passkeys.first?.credentialID == "cred-1")

        // Changing TOTP to another invalid seed is rejected
        vm.loginTOTP = "DIFFERENT-INVALID!!!"
        if case .invalidTOTPSeed = vm.validationError {
            // Expected
        } else {
            Issue.record("Expected .invalidTOTPSeed when modifying TOTP to an invalid value")
        }
    }

    @Test("SSH key validation requires privateKey, publicKey, and keyFingerprint")
    func sshKeyValidation() async throws {
        let mock = MockVaultCoreService()
        let vm = ItemEditViewModel(core: mock, type: .sshKey)
        vm.name = "Prod Deploy Key"

        vm.sshPrivateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"
        vm.sshPublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI..."
        // Missing fingerprint
        #expect(vm.validationError == .incompleteSSHKey)

        await #expect(throws: ItemEditViewModel.ValidationError.incompleteSSHKey) {
            try await vm.save(accountID: "acct-1")
        }

        // Adding fingerprint completes SSH key
        vm.sshKeyFingerprint = "SHA256:abcdef123456"
        #expect(vm.isValid)

        let saved = try await vm.save(accountID: "acct-1")
        #expect(saved.type == .sshKey)
        #expect(saved.name == "Prod Deploy Key")
    }

    @Test("Editing a redacted organization SSH key (viewPassword == false) validates cleanly and emits privateKey == .unchanged")
    func redactedOrganizationSSHKeyEditPreservesPrivateKey() async throws {
        let mock = MockVaultCoreService()
        let originalPrivateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret-org-key\n-----END OPENSSH PRIVATE KEY-----"
        let publicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOrgKeyTest"
        let fingerprint = "SHA256:orgKeyFingerprint123"

        let orgSSHCipher = PlaintextCipher(
            id: "ssh-org-1",
            type: .sshKey,
            name: "Org Bastion Key",
            organizationID: "org-1",
            collectionIDs: ["col-1"],
            viewPassword: false,
            sshKey: PlaintextSshKey(
                privateKey: originalPrivateKey,
                publicKey: publicKey,
                keyFingerprint: fingerprint
            )
        )
        await mock.setCipherDetail(orgSSHCipher, id: "ssh-org-1")

        let draft = CipherEditDraft(redacting: orgSSHCipher, id: "ssh-org-1")
        #expect(draft.sshKey?.privateKey == .redacted)

        let vm = ItemEditViewModel(core: mock, existing: draft)
        #expect(vm.canViewPassword == false)
        #expect(vm.isSSHPrivateKeyRedacted == true)
        #expect(vm.sshPrivateKey.isEmpty)

        // Renaming without supplying a private key must pass validation.
        vm.name = "Org Bastion Key (Renamed)"
        #expect(throws: Never.self) {
            try vm.validate()
        }
        #expect(vm.isValid)

        let patch = try vm.buildPatch()
        let sshPatch = try #require(patch.sshKey)
        #expect(sshPatch.privateKey == .unchanged)
        #expect(sshPatch.publicKey == .replace(publicKey))
        #expect(sshPatch.keyFingerprint == .replace(fingerprint))

        // Saving through core preserves the original private key.
        let saved = try await vm.save(accountID: "acct-1")
        #expect(saved.name == "Org Bastion Key (Renamed)")
        let updated = try #require(await mock.updatedCiphers.last)
        #expect(updated.sshKey?.privateKey == originalPrivateKey)

        // Clearing publicKey or fingerprint must still fail validation with .incompleteSSHKey.
        vm.sshKeyFingerprint = ""
        #expect(vm.validationError == .incompleteSSHKey)
    }

    @Test("hideSecret and hideAllSecrets invalidate in-flight async revealSecret calls")
    func revealSecretInvalidatedByHideBeforeCompletion() async throws {
        let mock = MockVaultCoreService()
        let cipher = PlaintextCipher(
            type: .login,
            name: "Hover Race Login",
            login: PlaintextLogin(username: "alice", password: "top-secret-password")
        )
        await mock.setCipherDetail(cipher, id: "race-1")
        await mock.setRevealSecretDelay(.milliseconds(120))

        let vm = ItemDetailViewModel(core: mock)
        await vm.load(accountID: "acct-1", cipherID: "race-1")

        // Case 1: hideSecret(.password) called while revealSecret(.password) is in flight.
        let inFlight1 = Task { @MainActor in
            try? await vm.revealSecret(.password)
        }
        try await Task.sleep(for: .milliseconds(25))
        vm.hideSecret(.password)
        _ = await inFlight1.value
        #expect(!vm.isRevealed(.password))
        #expect(vm.revealedValues[.password] == nil)

        // Case 2: hideAllSecrets() called while revealSecret(.password) is in flight.
        let inFlight2 = Task { @MainActor in
            try? await vm.revealSecret(.password)
        }
        try await Task.sleep(for: .milliseconds(25))
        vm.hideAllSecrets()
        _ = await inFlight2.value
        #expect(!vm.isRevealed(.password))
        #expect(vm.revealedValues[.password] == nil)
    }

    @Test("ItemDetailViewModel uploads, downloads, and deletes attachments with reprompt forwarding")
    func itemDetailAttachmentLifecycleAndReprompt() async throws {
        let mock = MockVaultCoreService()
        let cipher = PlaintextCipher(
            type: .secureNote,
            name: "Reprompt Attachment Note",
            reprompt: 1
        )
        await mock.setCipherDetail(cipher, id: "att-item-1")
        await mock.setExpectedRepromptPassword("MasterPass!42")

        let tempFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("vm-att-\(UUID().uuidString.lowercased()).txt")
        let content = Data("view-model-attachment-body".utf8)
        try content.write(to: tempFile)
        defer { try? FileManager.default.removeItem(at: tempFile) }

        let vm = ItemDetailViewModel(core: mock)
        await vm.load(accountID: "acct-1", cipherID: "att-item-1")
        #expect(vm.requiresReprompt == true)

        // Wrong reprompt password fails and clears busy state.
        await #expect(throws: VaultCoreError.invalidCredentials) {
            _ = try await vm.uploadAttachment(fileURL: tempFile, fileName: "notes.txt", repromptPassword: "wrong")
        }
        #expect(vm.isUploadingAttachment == false)

        // Correct reprompt password uploads and updates vm.cipher.
        let afterUpload = try await vm.uploadAttachment(
            fileURL: tempFile,
            fileName: "notes.txt",
            repromptPassword: "MasterPass!42"
        )
        #expect(vm.isUploadingAttachment == false)
        #expect(vm.cipher?.attachments.count == 1)
        let attID = try #require(afterUpload.attachments.first?.id)

        // Download with correct reprompt password returns exact bytes.
        let downloaded = try await vm.downloadAttachment(id: attID, repromptPassword: "MasterPass!42")
        #expect(vm.activeAttachmentID == nil)
        #expect(downloaded.fileName == "notes.txt")
        #expect(downloaded.data == content)

        // Delete with correct reprompt password removes attachment from vm.cipher.
        _ = try await vm.deleteAttachment(id: attID, repromptPassword: "MasterPass!42")
        #expect(vm.activeAttachmentID == nil)
        #expect(vm.cipher?.attachments.isEmpty == true)
    }

    @Test("ItemEditViewModel re-submits modified patch after failed collection update while skipping identical retry")
    func itemEditResubmitsModifiedPatchAfterFailedCollectionUpdate() async throws {
        let mock = MockVaultCoreService()
        let existingCipher = PlaintextCipher(
            id: "org-item-1",
            type: .login,
            name: "Initial Name",
            organizationID: "org-1",
            collectionIDs: ["col-1"],
            login: PlaintextLogin(username: "alice", password: "pw1")
        )
        await mock.setCipherDetail(existingCipher, id: "org-item-1")

        final class CollectionFailureBox: @unchecked Sendable {
            var remainingFailures = 2
        }
        let failureBox = CollectionFailureBox()
        await mock.setUpdateCipherCollectionsHandler { accountID, cipherID, collectionIDs, _ in
            if failureBox.remainingFailures > 0 {
                failureBox.remainingFailures -= 1
                throw VaultCoreError.storage("Simulated collection update failure")
            }
            return CipherSummary(
                id: cipherID,
                accountID: accountID,
                type: .login,
                name: "Modified Again",
                organizationID: "org-1",
                collectionIDs: collectionIDs,
                revisionDate: Date()
            )
        }

        var draft = CipherEditDraft(redacting: existingCipher, id: "org-item-1")
        draft.baseVersion = Data([0x01, 0x02, 0x03, 0x04])
        let vm = ItemEditViewModel(core: mock, existing: draft)

        // 1. Edit name and collection -> patchCipher succeeds, updateCipherCollections fails.
        vm.name = "First Edit"
        vm.selectedCollectionIDs = ["col-2"]
        await #expect(throws: Error.self) {
            _ = try await vm.save(accountID: "acct-1")
        }
        #expect(await mock.patchedCiphers.count == 1)
        #expect(await mock.patchedCiphers.last?.name == "First Edit")

        // 2. Retry WITHOUT modifying fields -> skips redundant patchCipher, retries collection update (still fails).
        await #expect(throws: Error.self) {
            _ = try await vm.save(accountID: "acct-1")
        }
        #expect(await mock.patchedCiphers.count == 1)

        // 3. Modify name again and save -> MUST call patchCipher with new name and then update collections.
        vm.name = "Modified Again"
        let saved = try await vm.save(accountID: "acct-1")
        #expect(await mock.patchedCiphers.count == 2)
        #expect(await mock.patchedCiphers.last?.name == "Modified Again")
        #expect(saved.collectionIDs == ["col-2"])
    }

    @Test("Identity edit draft and patch use PlaintextIdentity directly with nil-unchanged and some-replace semantics")
    func identityEditDraftAndPatchSemantics() throws {
        let mock = MockVaultCoreService()
        let existing = PlaintextCipher(
            id: "id-1",
            type: .identity,
            name: "Personal Profile",
            viewPassword: false,
            identity: PlaintextIdentity(
                firstName: "Ada",
                lastName: "Lovelace",
                email: "ada@example.org",
                ssn: "123-45-6789"
            )
        )

        let draft = CipherEditDraft(redacting: existing, id: "id-1")
        #expect(draft.identity == existing.identity)

        // Nil identity in CipherPatch leaves existing identity untouched.
        let unchanged = try existing.applying(CipherPatch(cipherID: "id-1", name: "Renamed Profile"))
        #expect(unchanged.name == "Renamed Profile")
        #expect(unchanged.identity == existing.identity)

        // Editing via ItemEditViewModel replaces identity with trimmed PlaintextIdentity.
        let vm = ItemEditViewModel(core: mock, existing: draft)
        #expect(vm.identityFirstName == "Ada")
        #expect(vm.identitySSN == "123-45-6789")
        vm.identityFirstName = "  Grace  "
        vm.identityLastName = "Hopper"
        vm.identitySSN = "   "

        let patch = try vm.buildPatch()
        #expect(patch.identity == PlaintextIdentity(
            firstName: "Grace",
            lastName: "Hopper",
            email: "ada@example.org",
            ssn: nil
        ))

        let applied = try existing.applying(patch)
        #expect(applied.identity == patch.identity)
    }
}
