import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

@Suite("Phase 2 UI Decomposition & PreferencesStore Tests")
@MainActor
struct Phase2DecompositionViewModelTests {
    private func waitUntil(
        timeout: Duration = .seconds(2),
        condition: @MainActor () -> Bool
    ) async -> Bool {
        let start = ContinuousClock().now
        while !condition() {
            if start.duration(to: ContinuousClock().now) >= timeout {
                return false
            }
            await Task.yield()
            try? await Task.sleep(for: .milliseconds(5))
        }
        return true
    }

    // MARK: - 1. InMemoryPreferencesStore

    @Test("InMemoryPreferencesStore round-trips all primitive types and isolates Settings/Login VMs")
    func inMemoryPreferencesStoreRoundTripAndIsolation() async {
        let store = InMemoryPreferencesStore()
        #expect(store.bool(forKey: "missing.bool") == false)
        #expect(store.integer(forKey: "missing.int") == 0)
        #expect(store.string(forKey: "missing.str") == nil)
        #expect(store.stringArray(forKey: "missing.arr") == nil)
        #expect(store.object(forKey: "missing.obj") == nil)

        store.set(true, forKey: "flag")
        store.set(42, forKey: "count")
        store.set("https://vault.example.com", forKey: "url")
        store.set(["https://a.example", "https://b.example"], forKey: "servers")

        #expect(store.bool(forKey: "flag") == true)
        #expect(store.integer(forKey: "count") == 42)
        #expect(store.string(forKey: "url") == "https://vault.example.com")
        #expect(store.stringArray(forKey: "servers") == ["https://a.example", "https://b.example"])
        #expect(store.object(forKey: "count") != nil)

        store.set(nil, forKey: "url")
        #expect(store.string(forKey: "url") == nil)

        store.removeObject(forKey: "flag")
        #expect(store.object(forKey: "flag") == nil)
        #expect(store.bool(forKey: "flag") == false)

        // SettingsViewModel + LoginViewModel round-trip through InMemoryPreferencesStore without UserDefaults.
        let mock = MockVaultCoreService()
        let settings = SettingsViewModel(core: mock, preferences: store)
        settings.clipboardLifetime = .fiveMinutes
        settings.showUsernamesInList = false
        settings.language = .simplifiedChinese
        settings.customIdentityURL = "https://id.homelab.test"
        settings.customAPIURL = "https://api.homelab.test"

        let reloadedSettings = SettingsViewModel(core: mock, preferences: store)
        #expect(reloadedSettings.clipboardLifetime == .fiveMinutes)
        #expect(reloadedSettings.showUsernamesInList == false)
        #expect(reloadedSettings.language == .simplifiedChinese)
        #expect(reloadedSettings.customIdentityURL == "https://id.homelab.test")
        #expect(reloadedSettings.customAPIURL == "https://api.homelab.test")

        let loginVM = LoginViewModel(core: mock, preferences: store, initialServerURL: "https://vault.homelab.test")
        #expect(loginVM.homelab.resolvedIdentityURL(fallbackPreferences: store) == "https://id.homelab.test")
        #expect(loginVM.homelab.resolvedAPIURL(fallbackPreferences: store) == "https://api.homelab.test")
    }

    // MARK: - 2. VaultOverviewStore Single-Fetch Sharing & Event Refresh

    @Test("VaultOverviewStore shares a single vaultOverview fetch across multiple lists and refreshes once per invalidation")
    func vaultOverviewStoreSingleFetchAndReactiveLifecycle() async {
        let mock = MockVaultCoreService()
        let orgEnabled = OrganizationSummary(id: "org-1", accountID: "acct-1", name: "Acme", enabled: true)
        let orgDisabled = OrganizationSummary(id: "org-2", accountID: "acct-1", name: "Disabled Corp", enabled: false)
        let colWritable = CollectionSummary(id: "col-w", accountID: "acct-1", organizationID: "org-1", name: "Engineering", readOnly: false)
        let colReadOnly = CollectionSummary(id: "col-r", accountID: "acct-1", organizationID: "org-1", name: "Audit", readOnly: true)
        let folder = FolderSummary(id: "f-1", accountID: "acct-1", name: "Work", itemCount: 1)
        let login = MockFixtures.summary(
            id: "c-1",
            type: .login,
            name: "GitHub",
            folderID: "f-1",
            favorite: true,
            hasTOTP: true,
            revisionDate: Date(timeIntervalSince1970: 200)
        )
        let archived = MockFixtures.summary(
            id: "c-arch",
            type: .secureNote,
            name: "Old Note",
            revisionDate: Date(timeIntervalSince1970: 150)
        )
        let trashed = MockFixtures.summary(
            id: "c-trash",
            type: .card,
            name: "Old Card",
            revisionDate: Date(timeIntervalSince1970: 100)
        )

        await mock.setSnapshot(
            VaultSnapshot(
                accountID: "acct-1",
                summaries: [login],
                folders: [folder],
                organizations: [orgEnabled, orgDisabled],
                collections: [colWritable, colReadOnly],
                archivedCount: 1,
                trashedCount: 1
            ),
            for: .active
        )
        await mock.setSnapshot(
            VaultSnapshot(
                accountID: "acct-1",
                summaries: [archived],
                folders: [],
                organizations: [],
                collections: []
            ),
            for: .archived
        )
        await mock.setSnapshot(
            VaultSnapshot(
                accountID: "acct-1",
                summaries: [trashed],
                folders: [],
                organizations: [],
                collections: []
            ),
            for: .trashed
        )

        let dispatcher = VaultEventDispatcher(core: mock)
        await dispatcher.start()
        defer { dispatcher.stop() }

        let overviewStore = VaultOverviewStore(core: mock, dispatcher: dispatcher)
        let mainList = VaultListViewModel(core: mock, overviewStore: overviewStore, dispatcher: dispatcher)
        let searchList = VaultListViewModel(core: mock, overviewStore: overviewStore, dispatcher: dispatcher)

        async let load1: Void = mainList.load(accountID: "acct-1")
        async let load2: Void = searchList.load(accountID: "acct-1")
        _ = await (load1, load2)

        #expect(await mock.vaultOverviewCallCount == 1)
        #expect(overviewStore.totalActiveCount == 1)
        #expect(overviewStore.archivedCount == 1)
        #expect(overviewStore.trashedCount == 1)
        #expect(overviewStore.count(for: .login) == 1)
        #expect(overviewStore.count(for: .card) == 0)
        #expect(overviewStore.enabledOrganizations.map(\.id) == ["org-1"])
        #expect(overviewStore.collections(for: "org-1").map(\.id) == ["col-r", "col-w"])
        #expect(overviewStore.writableCollections(for: "org-1").map(\.id) == ["col-w"])
        #expect(mainList.archivedCount == 1)
        #expect(searchList.trashedCount == 1)

        // Mutate underlying mock snapshot and emit .vaultChanged -> triggers exactly 1 overview refresh.
        let note = MockFixtures.summary(id: "c-2", type: .secureNote, name: "New Note")
        await mock.setSnapshot(
            VaultSnapshot(
                accountID: "acct-1",
                summaries: [login, note],
                folders: [folder],
                organizations: [orgEnabled, orgDisabled],
                collections: [colWritable, colReadOnly],
                archivedCount: 2,
                trashedCount: 3
            ),
            for: .active
        )
        await mock.emit(.vaultChanged(accountID: "acct-1"))

        let refreshed = await waitUntil {
            overviewStore.totalActiveCount == 2 && overviewStore.trashedCount == 3
        }
        #expect(refreshed)
        #expect(await mock.vaultOverviewCallCount == 2)
        #expect(overviewStore.archivedCount == 2)
        #expect(overviewStore.count(for: .secureNote) == 1)

        // Locking the account immediately wipes cached overview projections.
        await mock.emit(.locked(accountID: "acct-1"))
        let cleared = await waitUntil {
            overviewStore.totalActiveCount == 0 && overviewStore.folders.isEmpty && overviewStore.archivedCount == 0
        }
        #expect(cleared)
    }

    // MARK: - 3. VaultFilterQuery.covers

    @Test("VaultFilterQuery.covers distinguishes narrowing from widening or switching predicates")
    func vaultFilterQueryCovers() {
        let unfiltered = VaultFilterQuery(scope: .active)
        let narrowedLogin = VaultFilterQuery(
            scope: .active,
            typeFilter: .login,
            folderFilter: "f-1",
            favoritesOnly: true,
            codesOnly: true,
            organizationFilter: "org-1",
            collectionFilter: "col-1"
        )
        #expect(unfiltered.covers(narrowedLogin) == true)
        #expect(narrowedLogin.covers(narrowedLogin) == true)

        // Different scope is never covered.
        #expect(unfiltered.covers(VaultFilterQuery(scope: .trashed)) == false)

        // Widening or switching any loaded predicate returns false.
        #expect(VaultFilterQuery(typeFilter: .login).covers(VaultFilterQuery(typeFilter: nil)) == false)
        #expect(VaultFilterQuery(typeFilter: .login).covers(VaultFilterQuery(typeFilter: .card)) == false)
        #expect(VaultFilterQuery(folderFilter: "f-1").covers(VaultFilterQuery(folderFilter: "f-2")) == false)
        #expect(VaultFilterQuery(unfiledOnly: true).covers(VaultFilterQuery(unfiledOnly: false)) == false)
        #expect(VaultFilterQuery(favoritesOnly: true).covers(VaultFilterQuery(favoritesOnly: false)) == false)
        #expect(VaultFilterQuery(codesOnly: true).covers(VaultFilterQuery(codesOnly: false)) == false)
        #expect(VaultFilterQuery(organizationFilter: "org-1").covers(VaultFilterQuery(organizationFilter: nil)) == false)
        #expect(VaultFilterQuery(collectionFilter: "col-1").covers(VaultFilterQuery(collectionFilter: "col-2")) == false)

        // Sort order and search text do not invalidate predicate equality.
        var sortedQuery = narrowedLogin
        sortedQuery.sortOrder = .modifiedDate
        sortedQuery.sortPinnedFirst = true
        #expect(narrowedLogin.hasSameFilterPredicates(as: sortedQuery) == true)
    }

    // MARK: - 4. VaultMutationController Batch Coalescing & Undo

    private final class EmittingArchiveItemService: VaultItemServicing, @unchecked Sendable {
        let base: MockVaultCoreService

        init(base: MockVaultCoreService) {
            self.base = base
        }

        func vaultOverview(accountID: String) async throws -> VaultOverview {
            try await base.vaultOverview(accountID: accountID)
        }
        func querySummaries(accountID: String, request: SummaryQueryRequest) async throws -> SummaryPageResponse {
            try await base.querySummaries(accountID: accountID, request: request)
        }
        func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView {
            try await base.cipherDetail(accountID: accountID, cipherID: cipherID)
        }
        func cipherEditDraft(accountID: String, cipherID: String, repromptPassword: String?) async throws -> CipherEditDraft {
            try await base.cipherEditDraft(accountID: accountID, cipherID: cipherID, repromptPassword: repromptPassword)
        }
        func revealSecret(accountID: String, cipherID: String, field: SecretFieldKind, repromptPassword: String?) async throws -> String {
            try await base.revealSecret(accountID: accountID, cipherID: cipherID, field: field, repromptPassword: repromptPassword)
        }
        func createCipher(accountID: String, draft: CipherCreateInput) async throws -> CipherSummary {
            try await base.createCipher(accountID: accountID, draft: draft)
        }
        func patchCipher(accountID: String, patch: CipherPatch) async throws -> CipherSummary {
            try await base.patchCipher(accountID: accountID, patch: patch)
        }
        func updateCipherCollections(accountID: String, cipherID: String, collectionIDs: [String], repromptPassword: String?) async throws -> CipherSummary {
            try await base.updateCipherCollections(accountID: accountID, cipherID: cipherID, collectionIDs: collectionIDs, repromptPassword: repromptPassword)
        }
        func cloneCipher(accountID: String, cipherID: String, repromptPassword: String?) async throws -> CipherSummary {
            try await base.cloneCipher(accountID: accountID, cipherID: cipherID, repromptPassword: repromptPassword)
        }
        func deletePasskey(accountID: String, cipherID: String, credentialID: String, repromptPassword: String?) async throws -> CipherDetailView {
            try await base.deletePasskey(accountID: accountID, cipherID: cipherID, credentialID: credentialID, repromptPassword: repromptPassword)
        }
        func archiveCipher(accountID: String, cipherID: String) async throws {
            try await base.archiveCipher(accountID: accountID, cipherID: cipherID)
            await base.emit(.vaultChanged(accountID: accountID))
            await Task.yield()
        }
        func unarchiveCipher(accountID: String, cipherID: String) async throws {
            try await base.unarchiveCipher(accountID: accountID, cipherID: cipherID)
        }
        func trashCipher(accountID: String, cipherID: String) async throws {
            try await base.trashCipher(accountID: accountID, cipherID: cipherID)
        }
        func restoreCipher(accountID: String, cipherID: String) async throws {
            try await base.restoreCipher(accountID: accountID, cipherID: cipherID)
        }
        func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {
            try await base.permanentlyDeleteCipher(accountID: accountID, cipherID: cipherID)
        }
        func emptyTrash(accountID: String) async throws -> Int {
            try await base.emptyTrash(accountID: accountID)
        }
        func createFolder(accountID: String, name: String) async throws -> FolderSummary {
            try await base.createFolder(accountID: accountID, name: name)
        }
        func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary {
            try await base.renameFolder(accountID: accountID, folderID: folderID, name: name)
        }
        func deleteFolder(accountID: String, folderID: String) async throws {
            try await base.deleteFolder(accountID: accountID, folderID: folderID)
        }
        func totpCode(accountID: String, cipherID: String, at date: Date) async throws -> TOTPCodeSnapshot {
            try await base.totpCode(accountID: accountID, cipherID: cipherID, at: date)
        }
        func activeTOTPCodes(accountID: String, at date: Date) async throws -> [TOTPCodeSnapshot] {
            try await base.activeTOTPCodes(accountID: accountID, at: date)
        }
        func recordUse(accountID: String, cipherID: String, context: String) async throws {
            try await base.recordUse(accountID: accountID, cipherID: cipherID, context: context)
        }
        func uploadAttachment(accountID: String, cipherID: String, fileURL: URL, fileName: String?, repromptPassword: String?) async throws -> CipherDetailView {
            try await base.uploadAttachment(accountID: accountID, cipherID: cipherID, fileURL: fileURL, fileName: fileName, repromptPassword: repromptPassword)
        }
        func downloadAttachment(accountID: String, cipherID: String, attachmentID: String, repromptPassword: String?) async throws -> DownloadedAttachment {
            try await base.downloadAttachment(accountID: accountID, cipherID: cipherID, attachmentID: attachmentID, repromptPassword: repromptPassword)
        }
        func deleteAttachment(accountID: String, cipherID: String, attachmentID: String, repromptPassword: String?) async throws -> CipherDetailView {
            try await base.deleteAttachment(accountID: accountID, cipherID: cipherID, attachmentID: attachmentID, repromptPassword: repromptPassword)
        }
    }

    @Test("VaultMutationController coalesces N bulk mutations into 1 invalidation and manages undo banner")
    func vaultMutationControllerBatchCoalescingAndUndo() async throws {
        let mock = MockVaultCoreService()
        let items = (1...4).map { idx in
            MockFixtures.summary(id: "c-\(idx)", type: .login, name: "Item \(idx)")
        }
        await mock.setSnapshot(
            VaultSnapshot(
                accountID: "acct-1",
                summaries: items,
                folders: [],
                organizations: [],
                collections: []
            ),
            for: .active
        )

        let dispatcher = VaultEventDispatcher(core: mock)
        await dispatcher.start()
        defer { dispatcher.stop() }

        var invalidationCount = 0
        let sub = dispatcher.subscribe(accountID: "acct-1") { event in
            if case .vaultContentInvalidated = event {
                invalidationCount += 1
            }
        }
        defer { sub.cancel() }

        let emittingService = EmittingArchiveItemService(base: mock)
        let controller = VaultMutationController(core: emittingService, dispatcher: dispatcher)
        let bulkResult = await controller.bulkArchive(
            accountID: "acct-1",
            cipherIDs: Set(items.map(\.id))
        )
        #expect(bulkResult == VaultMutationController.BulkOperationResult(succeededCount: 4, failedCount: 0))

        let receivedOne = await waitUntil { invalidationCount >= 1 }
        #expect(receivedOne)
        try? await Task.sleep(for: .milliseconds(30))
        #expect(invalidationCount == 1)

        // Single-item trash sets undo banner and performUndo restores it.
        try await controller.trashCipher(accountID: "acct-1", cipherID: "c-1", cipherName: "Item 1")
        #expect(controller.undoBanner?.kind == .trashed(cipherID: "c-1", cipherName: "Item 1"))

        try await controller.performUndo(accountID: "acct-1")
        #expect(controller.undoBanner == nil)
        #expect(await mock.restoredCipherIDs == ["c-1"])

        controller.dismissUndoBanner()
        #expect(controller.undoBanner == nil)
    }

    // MARK: - 5. AccountSecurityViewModel KDF Bounds Validation

    @Test("AccountSecurityViewModel enforces PBKDF2, Argon2id ranges, and maximum Argon2 work ceiling")
    func accountSecurityKDFBoundsValidation() async {
        // Valid PBKDF2 boundaries
        #expect(throws: Never.self) {
            try AccountSecurityViewModel.validateKDF(.pbkdf2(iterations: 600_000))
            try AccountSecurityViewModel.validateKDF(.pbkdf2(iterations: 2_000_000))
        }
        // Invalid PBKDF2 boundaries
        #expect(throws: AccountSecurityViewModel.KDFValidationError.pbkdf2IterationsOutOfRange(AccountSecurityViewModel.pbkdf2Range)) {
            try AccountSecurityViewModel.validateKDF(.pbkdf2(iterations: 599_999))
        }
        #expect(throws: AccountSecurityViewModel.KDFValidationError.pbkdf2IterationsOutOfRange(AccountSecurityViewModel.pbkdf2Range)) {
            try AccountSecurityViewModel.validateKDF(.pbkdf2(iterations: 2_000_001))
        }

        // Valid Argon2id parameters
        #expect(throws: Never.self) {
            try AccountSecurityViewModel.validateKDF(.argon2id(iterations: 3, memoryMiB: 64, parallelism: 4))
            try AccountSecurityViewModel.validateKDF(.argon2id(iterations: 8, memoryMiB: 512, parallelism: 4))
        }
        #expect(AccountSecurityViewModel.exceedsArgon2WorkFactor(iterations: 8, memoryMiB: 512) == false)
        #expect(AccountSecurityViewModel.exceedsArgon2WorkFactor(iterations: 9, memoryMiB: 512) == true)

        // Invalid Argon2id bounds and work ceiling
        #expect(throws: AccountSecurityViewModel.KDFValidationError.argon2IterationsOutOfRange(AccountSecurityViewModel.argon2IterationsRange)) {
            try AccountSecurityViewModel.validateKDF(.argon2id(iterations: 0, memoryMiB: 64, parallelism: 4))
        }
        #expect(throws: AccountSecurityViewModel.KDFValidationError.argon2MemoryOutOfRange(AccountSecurityViewModel.argon2MemoryRange)) {
            try AccountSecurityViewModel.validateKDF(.argon2id(iterations: 3, memoryMiB: 1024, parallelism: 4))
        }
        #expect(throws: AccountSecurityViewModel.KDFValidationError.argon2ParallelismOutOfRange(AccountSecurityViewModel.argon2ParallelismRange)) {
            try AccountSecurityViewModel.validateKDF(.argon2id(iterations: 3, memoryMiB: 64, parallelism: 32))
        }
        #expect(throws: AccountSecurityViewModel.KDFValidationError.exceedsArgon2WorkFactor(maximumMiBPasses: AccountSecurityViewModel.maximumArgon2WorkMiBPasses)) {
            try AccountSecurityViewModel.validateKDF(.argon2id(iterations: 9, memoryMiB: 512, parallelism: 4))
        }

        // changeKDF rejects out-of-range parameters without invoking Core.
        let mock = MockVaultCoreService()
        let securityVM = AccountSecurityViewModel(core: mock)
        do {
            _ = try await securityVM.changeKDF(
                accountID: "acct-1",
                masterPassword: "MasterPassword!1",
                newParameters: .argon2id(iterations: 9, memoryMiB: 512, parallelism: 4)
            )
            Issue.record("Expected changeKDF to reject excessive Argon2id work factor")
        } catch {
            #expect(securityVM.credentialChangeErrorMessage != nil)
        }
        #expect(await mock.changedKDFs.isEmpty)
    }

    // MARK: - 6. DeviceApprovalViewModel Event Subscription

    @Test("DeviceApprovalViewModel refreshes on .deviceApprovalRequested and clears on .locked")
    func deviceApprovalViewModelEventSubscription() async throws {
        let mock = MockVaultCoreService()
        let approval = PendingDeviceApproval(
            id: "req-42",
            fingerprintPhrase: "alpha-bravo-charlie-delta-echo",
            requestDeviceType: "iOS",
            requestIPAddress: "10.0.0.5",
            origin: "https://vault.example.com",
            creationDate: Date()
        )
        await mock.setPendingDeviceApprovals([approval])

        let dispatcher = VaultEventDispatcher(core: mock)
        await dispatcher.start()
        defer { dispatcher.stop() }

        let vm = DeviceApprovalViewModel(core: mock, dispatcher: dispatcher)
        #expect(vm.pendingDeviceApprovals.isEmpty)

        await mock.emit(.deviceApprovalRequested(accountID: "acct-1", requestID: "req-42"))
        let loaded = await waitUntil { vm.pendingDeviceApprovals.count == 1 }
        #expect(loaded)
        #expect(vm.pendingDeviceApprovals.first?.id == "req-42")

        try await vm.respondToDeviceApproval(
            accountID: "acct-1",
            requestID: "req-42",
            approve: true,
            expectedFingerprintPhrase: approval.fingerprintPhrase
        )
        #expect(vm.pendingDeviceApprovals.isEmpty)

        // Reload and verify lock immediately clears approvals.
        await mock.setPendingDeviceApprovals([approval])
        await vm.loadPendingDeviceApprovals(accountID: "acct-1")
        #expect(vm.pendingDeviceApprovals.count == 1)

        await mock.emit(.locked(accountID: "acct-1"))
        let cleared = await waitUntil { vm.pendingDeviceApprovals.isEmpty }
        #expect(cleared)
    }

    // MARK: - 7. HomelabNetworkViewModel Pre-Login & Post-Login

    @Test("HomelabNetworkViewModel parses pins/headers/endpoints and supports pre-login and post-login flows")
    func homelabNetworkViewModelPreAndPostLogin() async throws {
        #expect(
            HomelabNetworkViewModel.parseSPKIPins("  pinA , pinB \n pinC \n\n") == ["pinA", "pinB", "pinC"]
        )
        #expect(
            HomelabNetworkViewModel.parseCustomHeaders(
                "CF-Access-Client-Id: id-1\nX-Custom: a:b:c\nMalformedLine\n:missingKey"
            ) == ["CF-Access-Client-Id": "id-1", "X-Custom": "a:b:c"]
        )
        #expect(HomelabNetworkViewModel.isValidCustomEndpointURL("") == true)
        #expect(HomelabNetworkViewModel.isValidCustomEndpointURL("https://api.homelab.test/v1") == true)
        #expect(HomelabNetworkViewModel.isValidCustomEndpointURL("http://insecure.homelab.test") == false)
        #expect(HomelabNetworkViewModel.isValidCustomEndpointURL("https://user:pass@api.homelab.test") == false)
        #expect(HomelabNetworkViewModel.isValidCustomEndpointURL("https://api.homelab.test?q=1") == false)

        // Pre-login staged flow
        let preLogin = HomelabNetworkViewModel(core: nil)
        let caData = Data([0x30, 0x82, 0x01])
        let p12Data = Data([0x30, 0x82, 0x02])
        preLogin.applyHomelabNetworkConfiguration(
            identityURL: " https://id.homelab.test ",
            apiURL: " https://api.homelab.test ",
            patch: HomelabNetworkConfigPatch(
                pinnedSPKISHA256: ["pin-1"],
                customRootCADER: [caData],
                customHeaders: ["CF-Access-Client-Id": "secret-val"],
                clientCertificatePKCS12: .some(p12Data),
                clientCertificatePassword: .some("p12-pass")
            )
        )
        #expect(preLogin.hasCustomNetworkConfiguration == true)
        #expect(preLogin.stagedNetworkConfig.customHeaderNames == ["CF-Access-Client-Id"])
        #expect(preLogin.stagedNetworkConfig.hasClientCertificate == true)
        #expect(preLogin.customHeadersText.isEmpty)

        let patch = preLogin.effectiveHomelabConfigPatch()
        #expect(patch?.pinnedSPKISHA256 == ["pin-1"])
        #expect(patch?.customHeaders == ["CF-Access-Client-Id": "secret-val"])
        #expect(patch?.clientCertificatePKCS12 == .some(p12Data))
        #expect(patch?.clientCertificatePassword == .some("p12-pass"))

        preLogin.clearHomelabNetworkConfiguration()
        #expect(preLogin.hasCustomNetworkConfiguration == false)
        #expect(preLogin.effectiveHomelabConfigPatch() == nil)

        // Post-login account flow
        let mock = MockVaultCoreService()
        let postLogin = HomelabNetworkViewModel(core: mock)
        let updated = try await postLogin.updateHomelabConfig(
            accountID: "acct-1",
            patch: HomelabNetworkConfigPatch(
                pinnedSPKISHA256: ["pin-live"],
                customHeaders: ["X-Edge-Auth": "edge-secret"]
            )
        )
        #expect(updated.pinnedSPKISHA256 == ["pin-live"])
        #expect(updated.customHeaderNames == ["X-Edge-Auth"])
        #expect(postLogin.homelabConfig == updated)

        postLogin.resetLoadedConfig()
        #expect(postLogin.homelabConfig.hasCustomConfiguration == false)

        await postLogin.loadHomelabConfig(accountID: "acct-1")
        #expect(postLogin.homelabConfig.pinnedSPKISHA256 == ["pin-live"])
    }

    // MARK: - 8. DeviceLoginController

    @Test("DeviceLoginController validates input, polls through 2FA, submits 2FA, and cancels cleanly")
    func deviceLoginControllerLifecycle() async {
        let mock = MockVaultCoreService()
        let controller = DeviceLoginController(core: mock)

        // Validation errors
        let missingServer = await controller.startDeviceLogin(
            serverURL: " ",
            identityURL: nil,
            apiURL: nil,
            email: "alice@example.com",
            homelabConfig: nil
        )
        #expect(missingServer == nil)
        #expect(controller.errorMessage != nil)

        let badEmail = await controller.startDeviceLogin(
            serverURL: "https://vault.example.com",
            identityURL: nil,
            apiURL: nil,
            email: "not-an-email",
            homelabConfig: nil
        )
        #expect(badEmail == nil)
        #expect(controller.errorMessage != nil)

        // Start -> pending -> twoFactorRequired -> submitTwoFactor authenticated
        let acct = MockFixtures.account(id: "acct-dev", email: "alice@example.com", isUnlocked: true)
        await mock.setPendingDeviceLogin(
            PendingDeviceLoginRequest(
                requestID: "req-dev-1",
                email: "alice@example.com",
                fingerprintPhrase: "one-two-three-four-five"
            ),
            pollOutcomes: [
                .pending,
                .twoFactorRequired(providers: [.authenticator], details: [:]),
                .authenticated(acct),
            ]
        )

        let started = await controller.startDeviceLogin(
            serverURL: "https://vault.example.com",
            identityURL: nil,
            apiURL: nil,
            email: "alice@example.com",
            homelabConfig: nil
        )
        #expect(started?.requestID == "req-dev-1")
        #expect(controller.pendingDeviceLogin?.requestID == "req-dev-1")

        let firstPoll = await controller.pollPendingDeviceLogin(rememberTwoFactor: false)
        #expect(firstPoll == .pending)
        #expect(controller.pendingDeviceLogin?.requestID == "req-dev-1")

        let secondPoll = await controller.pollPendingDeviceLogin(rememberTwoFactor: false)
        #expect(secondPoll == .twoFactorRequired(providers: [.authenticator], details: [:]))
        #expect(controller.pendingDeviceLogin?.requestID == "req-dev-1")

        let twoFactorOutcome = await controller.submitTwoFactor(
            provider: .authenticator,
            token: "123456",
            rememberTwoFactor: true
        )
        #expect(twoFactorOutcome == .authenticated(acct))
        #expect(controller.pendingDeviceLogin == nil)

        // Explicit cancellation forwards requestID to Core.
        await mock.setPendingDeviceLogin(
            PendingDeviceLoginRequest(
                requestID: "req-dev-2",
                email: "alice@example.com",
                fingerprintPhrase: "six-seven-eight-nine-ten"
            ),
            pollOutcomes: [.pending]
        )
        _ = await controller.startDeviceLogin(
            serverURL: "https://vault.example.com",
            identityURL: nil,
            apiURL: nil,
            email: "alice@example.com",
            homelabConfig: nil
        )
        await controller.cancelDeviceLogin()
        #expect(controller.pendingDeviceLogin == nil)
        #expect(await mock.cancelledDeviceLoginIDs == ["req-dev-2"])
    }

    // MARK: - 9. ItemEditViewModel Password Generation, Strength & TOTP Seed Seam

    @Test("ItemEditViewModel generates deterministic login passwords, reports strength, and validates TOTP via TOTPQRCodeDecoder")
    func itemEditPasswordGenerationStrengthAndTOTPValidation() throws {
        let mock = MockVaultCoreService()
        let vm = ItemEditViewModel(
            core: mock,
            type: .login,
            passwordGenerator: { "X9!kP2@mQ7#zL4$vR8%n" }
        )

        #expect(vm.loginPassword.isEmpty)
        #expect(vm.loginPasswordStrength == .veryWeak)

        let generated = vm.generateLoginPassword()
        #expect(generated == "X9!kP2@mQ7#zL4$vR8%n")
        #expect(vm.loginPassword == "X9!kP2@mQ7#zL4$vR8%n")
        #expect(vm.loginPasswordStrength == .veryStrong)

        vm.loginPassword = "abc"
        #expect(vm.loginPasswordStrength == .veryWeak)

        // Single TOTP validation seam: raw Base32 and otpauth:// succeed; invalid seed fails.
        #expect(throws: Never.self) {
            _ = try TOTPQRCodeDecoder.validateSeed("JBSWY3DPEHPK3PXP")
            _ = try TOTPQRCodeDecoder.validateSeed("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP")
        }

        vm.name = "Example"
        vm.loginTOTP = "JBSWY3DPEHPK3PXP"
        #expect(vm.isValid == true)

        vm.loginTOTP = "!!!not-valid-base32!!!"
        #expect(vm.isValid == false)
        if case .invalidTOTPSeed = vm.validationError {
            // Expected
        } else {
            Issue.record("Expected invalidTOTPSeed validation error, got \(String(describing: vm.validationError))")
        }
    }

    // MARK: - 10. Sibling-Account Invalidation Isolation & Homelab Load Fencing

    @Test("VaultOverviewStore ignores sibling-account invalidations and locks while loading Account B")
    func vaultOverviewStoreIgnoresSiblingAccountDuringSwitch() async throws {
        let mock = MockVaultCoreService()
        let itemA = MockFixtures.summary(id: "a-1", accountID: "acct-A", type: .login, name: "Account A Item")
        let itemB1 = MockFixtures.summary(id: "b-1", accountID: "acct-B", type: .login, name: "Account B Item 1")
        let itemB2 = MockFixtures.summary(id: "b-2", accountID: "acct-B", type: .secureNote, name: "Account B Item 2")

        await mock.setSnapshotHandler { accountID, _ in
            if accountID == "acct-B" {
                try await Task.sleep(for: .milliseconds(80))
                return VaultSnapshot(
                    accountID: "acct-B",
                    summaries: [itemB1, itemB2],
                    folders: [],
                    organizations: [],
                    collections: []
                )
            }
            return VaultSnapshot(
                accountID: "acct-A",
                summaries: [itemA],
                folders: [],
                organizations: [],
                collections: []
            )
        }

        let dispatcher = VaultEventDispatcher(core: mock)
        await dispatcher.start()
        defer { dispatcher.stop() }

        let overviewStore = VaultOverviewStore(core: mock, dispatcher: dispatcher)
        _ = await overviewStore.load(accountID: "acct-A")
        #expect(overviewStore.loadedAccountID == "acct-A")
        #expect(overviewStore.totalActiveCount == 1)

        // Switch to Account B: during B's in-flight load, loadedAccountID is nil and inFlightAccountID is "acct-B".
        let loadBTask = Task { @MainActor in
            await overviewStore.load(accountID: "acct-B")
        }
        try await Task.sleep(for: .milliseconds(20))

        // Emit sibling Account A invalidation AND lock events while B is loading -> must NOT hijack or clear B.
        dispatcher.publish(.vaultContentInvalidated(accountID: "acct-A", syncOutcome: nil))
        dispatcher.publish(.session(.locked(accountID: "acct-A")))

        let overviewB = await loadBTask.value
        #expect(overviewB?.accountID == "acct-B")
        #expect(overviewStore.loadedAccountID == "acct-B")
        #expect(overviewStore.totalActiveCount == 2)
    }

    @Test("HomelabNetworkViewModel fences stale loadHomelabConfig responses and resets on clearTransientSessionState")
    func homelabLoadFencingAndTransientReset() async throws {
        let mock = MockVaultCoreService()
        await mock.setHomelabNetworkConfigHandler { accountID in
            if accountID == "acct-slow" {
                try await Task.sleep(for: .milliseconds(90))
                return HomelabNetworkConfig(pinnedSPKISHA256: ["pin-slow"])
            }
            return HomelabNetworkConfig(pinnedSPKISHA256: ["pin-fast"])
        }

        let settings = SettingsViewModel(core: mock, preferences: InMemoryPreferencesStore())
        let slowTask = Task { @MainActor in
            await settings.loadHomelabConfig(accountID: "acct-slow")
        }
        try await Task.sleep(for: .milliseconds(20))
        await settings.loadHomelabConfig(accountID: "acct-fast")
        #expect(settings.homelabConfig.pinnedSPKISHA256 == ["pin-fast"])

        // When the older slow load finishes, it must NOT overwrite acct-fast's config.
        await slowTask.value
        #expect(settings.homelabConfig.pinnedSPKISHA256 == ["pin-fast"])

        // Clearing transient session state must reset loaded homelab config too.
        settings.clearTransientSessionState()
        #expect(settings.homelabConfig == HomelabNetworkConfig())
    }
}
