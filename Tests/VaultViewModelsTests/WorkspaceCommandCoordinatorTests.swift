import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

@MainActor
@Suite("WorkspaceCommandCoordinator & VaultFeedbackFormatter Tests")
struct WorkspaceCommandCoordinatorTests {
    @MainActor
    private final class SpyPlatformBridge: PlatformBridge {
        let supportsSSHAgent = false
        let supportsSystemAutoFill = true
        var copiedSecrets: [(value: String, lifetime: TimeInterval?)] = []
        var clearClipboardCount = 0

        func copySecret(_ value: String, lifetime: TimeInterval?) {
            copiedSecrets.append((value, lifetime))
        }
        func copyPlaintext(_ value: String) {}
        func clearClipboardIfOwned() {
            clearClipboardCount += 1
        }
        func pickImportFile() async throws -> (data: Data, fileName: String)? { nil }
        func saveExportFile(_ data: Data, suggestedName: String) async throws -> Bool { false }
        func pickSendFileURL() async throws -> URL? { nil }
    }

    private static func makeHarness() async throws -> (
        mock: MockVaultCoreService,
        bridge: SpyPlatformBridge,
        session: AppSessionViewModel,
        settings: SettingsViewModel,
        sync: SyncStatusViewModel,
        list: VaultListViewModel,
        toast: VaultToastCoordinator,
        coordinator: WorkspaceCommandCoordinator
    ) {
        let mock = MockVaultCoreService()
        let account = AccountInfo(
            id: "acct-1",
            email: "alice@example.test",
            serverURL: "https://vault.example.test",
            kdfType: .argon2id,
            kdfIterations: 3,
            isActive: true,
            isUnlocked: true,
            biometricEnabled: false,
            isKdfBelowRecommendation: false,
            lastSyncedAt: nil
        )
        await mock.setAccounts([account], activeID: account.id)

        let dispatcher = VaultEventDispatcher(core: mock)
        let session = AppSessionViewModel(core: mock, dispatcher: dispatcher)
        let settings = SettingsViewModel(core: mock, preferences: InMemoryPreferencesStore(), dispatcher: dispatcher)
        let overview = VaultOverviewStore(core: mock, dispatcher: dispatcher)
        let list = VaultListViewModel(core: mock, overviewStore: overview, dispatcher: dispatcher)
        let sync = SyncStatusViewModel(core: mock, dispatcher: dispatcher)
        let toast = VaultToastCoordinator()
        let bridge = SpyPlatformBridge()
        await session.start()

        let coordinator = WorkspaceCommandCoordinator(
            core: mock,
            sessionModel: session,
            settingsModel: settings,
            syncModel: sync,
            vaultListModel: list,
            toastCoordinator: toast,
            platformBridge: bridge
        )
        return (mock, bridge, session, settings, sync, list, toast, coordinator)
    }

    @Test("lockVault clears owned clipboard, runs platform hook, and locks all accounts")
    func lockVaultUnifiedSemantics() async throws {
        let h = try await Self.makeHarness()
        defer { h.session.stop() }

        var hookRan = false
        await h.coordinator.lockVault {
            hookRan = true
        }

        #expect(h.bridge.clearClipboardCount == 1)
        #expect(hookRan == true)
        if case .locked = h.session.phase {
            // Expected
        } else {
            Issue.record("Expected lockVault to transition session to .locked")
        }
    }

    @Test("syncVault drains AutoFill handoffs before syncing and shows standardized toast")
    func syncVaultDrainsHandoffsAndShowsToast() async throws {
        let h = try await Self.makeHarness()
        defer { h.session.stop() }
        await h.mock.setDrainedPasskeyCount(3)

        await h.coordinator.syncVault(accountID: "acct-1")
        #expect(h.sync.lastDrainedPasskeyCount == 3)
        #expect(h.sync.lastOutcome != nil)
        #expect(h.toast.activeToast?.message == "Synced")
    }

    @Test("Reprompt flow handles copySecret, revealSecret, editCipher, and cloneCipher uniformly")
    func repromptFlowCoversActions() async throws {
        let h = try await Self.makeHarness()
        defer { h.session.stop() }

        let cipher = PlaintextCipher(
            id: "c-1",
            type: .login,
            name: "Protected Bank",
            reprompt: 1,
            login: PlaintextLogin(username: "alice", password: "SuperSecretPassword!"),
            revisionDate: Date()
        )
        await h.mock.setCipherDetail(cipher, id: "c-1")
        await h.mock.setSecret("SuperSecretPassword!", cipherID: "c-1", field: .password)

        let summary = CipherSummary(
            id: "c-1",
            accountID: "acct-1",
            type: .login,
            name: "Protected Bank",
            subtitle: "alice",
            reprompt: 1,
            revisionDate: Date()
        )

        // 1. Copy secret triggers pendingRepromptAction when reprompt != 0.
        h.coordinator.requestCopySecret(
            accountID: "acct-1",
            cipherID: "c-1",
            reprompt: 1,
            field: .password,
            context: "test.copy",
            toastMessage: "Copied password"
        )
        let copyAction = try #require(h.coordinator.pendingRepromptAction)
        try await h.coordinator.performPendingRepromptAction(copyAction, password: "master-password")
        #expect(h.coordinator.pendingRepromptAction == nil)
        #expect(h.bridge.copiedSecrets.last?.value == "SuperSecretPassword!")
        #expect(h.toast.activeToast?.message == "Copied password")

        // 2. Reveal secret triggers callback without touching clipboard.
        var revealedValue: String?
        h.coordinator.onSecretRevealed = { _, _, value in
            revealedValue = value
        }
        let revealAction = WorkspaceRepromptAction.revealSecret(
            accountID: "acct-1",
            cipherID: "c-1",
            field: .password
        )
        h.coordinator.pendingRepromptAction = revealAction
        try await h.coordinator.performPendingRepromptAction(revealAction, password: "master-password")
        #expect(revealedValue == "SuperSecretPassword!")
        #expect(h.coordinator.pendingRepromptAction == nil)

        // 3. Edit cipher passes loaded CipherEditDraft & reprompt password to callback.
        var loadedDraftID: String?
        var loadedRepromptPassword: String?
        h.coordinator.onEditDraftLoaded = { draft, pw in
            loadedDraftID = draft.cipherID
            loadedRepromptPassword = pw
        }
        h.coordinator.requestEditCipher(accountID: "acct-1", summary: summary)
        let editAction = try #require(h.coordinator.pendingRepromptAction)
        try await h.coordinator.performPendingRepromptAction(editAction, password: "master-password")
        #expect(loadedDraftID == "c-1")
        #expect(loadedRepromptPassword == "master-password")
        #expect(h.coordinator.pendingRepromptAction == nil)

        // 4. Clone cipher invokes onCipherCloned and shows Cloned toast.
        var clonedName: String?
        h.coordinator.onCipherCloned = { cloned in
            clonedName = cloned.name
        }
        h.coordinator.requestCloneCipher(accountID: "acct-1", summary: summary)
        let cloneAction = try #require(h.coordinator.pendingRepromptAction)
        try await h.coordinator.performPendingRepromptAction(cloneAction, password: "master-password")
        #expect(clonedName != nil)
        #expect(h.coordinator.pendingRepromptAction == nil)
    }

    @Test("NewItemDefaults.resolve picks writable collection, org, folder, or type cleanly")
    func newItemDefaultsResolution() {
        let readOnlyCol = CollectionSummary(id: "col-ro", accountID: "acct-1", organizationID: "org-1", name: "RO", readOnly: true)
        let writableCol = CollectionSummary(id: "col-rw", accountID: "acct-1", organizationID: "org-1", name: "RW", readOnly: false)
        let cols = [readOnlyCol, writableCol]

        // Writable collection selected -> assigns org + collection.
        let fromWritableCol = NewItemDefaults.resolve(collectionFilter: "col-rw", collections: cols)
        #expect(fromWritableCol == NewItemDefaults(type: .login, folderID: nil, organizationID: "org-1", collectionIDs: ["col-rw"]))

        // Read-only collection selected -> falls back to personal login.
        let fromReadOnlyCol = NewItemDefaults.resolve(collectionFilter: "col-ro", collections: cols)
        #expect(fromReadOnlyCol == NewItemDefaults(type: .login))

        // Organization selected -> picks first writable collection in org.
        let fromOrg = NewItemDefaults.resolve(organizationFilter: "org-1", collections: cols)
        #expect(fromOrg == NewItemDefaults(type: .login, folderID: nil, organizationID: "org-1", collectionIDs: ["col-rw"]))

        // Folder selected -> assigns folderID.
        let fromFolder = NewItemDefaults.resolve(folderFilter: "folder-9", collections: cols, preferredType: .secureNote)
        #expect(fromFolder == NewItemDefaults(type: .secureNote, folderID: "folder-9"))

        // Type selected -> assigns type.
        let fromType = NewItemDefaults.resolve(typeFilter: .sshKey, collections: cols)
        #expect(fromType == NewItemDefaults(type: .sshKey))
    }

    @Test("VaultFeedbackFormatter formats undo banners, bulk toasts, restore toasts, and hidden subtitles consistently")
    func feedbackFormatterOutputs() {
        let locale = Locale(identifier: "en")
        #expect(VaultFeedbackFormatter.undoBannerMessage(.archived(cipherID: "1", cipherName: "AWS"), locale: locale) == "Archived \"AWS\"")
        #expect(VaultFeedbackFormatter.undoBannerMessage(.trashed(cipherID: "1", cipherName: "AWS"), locale: locale) == "Moved \"AWS\" to Trash")

        let partialResult = VaultListViewModel.BulkOperationResult(succeededCount: 2, failedCount: 1)
        #expect(VaultFeedbackFormatter.bulkToast(action: .moved, result: partialResult, locale: locale) == "Moved 2 items (1 skipped)")
        #expect(VaultFeedbackFormatter.bulkToast(action: .trashed, result: VaultListViewModel.BulkOperationResult(succeededCount: 1, failedCount: 0), locale: locale) == "Moved 1 items to Trash")

        let folder = FolderSummary(id: "f-1", accountID: "acct-1", name: "Work", itemCount: 2)
        let trashedInFolder = CipherSummary(
            id: "c-1",
            accountID: "acct-1",
            type: .login,
            name: "GitHub",
            folderID: "f-1",
            revisionDate: Date(timeIntervalSince1970: 1_735_000_000),
            deletedDate: Date(timeIntervalSince1970: 1_735_000_000)
        )
        #expect(VaultFeedbackFormatter.restoreToast(for: trashedInFolder, folders: [folder], locale: locale) == "Restored to \"Work\"")
        let subtitle = VaultFeedbackFormatter.hiddenSubtitle(for: trashedInFolder, folderNamesByID: ["f-1": "Work"], locale: locale)
        #expect(subtitle?.contains("Was in Work") == true)
    }

    @Test("WorkspaceCommandCoordinator discards copy and edit completions when contentGeneration rotates mid-await")
    func discardsCopyAndEditCompletionsWhenContentGenerationRotatesMidAwait() async throws {
        let h = try await Self.makeHarness()
        defer { h.session.stop() }

        let cipher = PlaintextCipher(
            id: "c-secret",
            type: .login,
            name: "Protected Bank",
            reprompt: 1,
            login: PlaintextLogin(username: "alice", password: "super-secret-password")
        )
        await h.mock.setCipherDetail(cipher, id: "c-secret")
        await h.mock.setSecret("super-secret-password", cipherID: "c-secret", field: .password)
        await h.mock.setRevealSecretDelay(.milliseconds(80))
        await h.mock.setCipherEditDraftDelay(.milliseconds(80))

        var loadedDrafts: [(CipherEditDraft, String?)] = []
        var revealedSecrets: [String] = []
        h.coordinator.onEditDraftLoaded = { draft, repromptPassword in
            loadedDrafts.append((draft, repromptPassword))
        }
        h.coordinator.onSecretRevealed = { _, _, value in
            revealedSecrets.append(value)
        }

        // 1. Non-reprompt copySecret rotates contentGeneration (lockAll) mid-await -> must NOT copy to clipboard.
        h.coordinator.requestCopySecret(
            accountID: "acct-1",
            cipherID: "c-secret",
            reprompt: 0,
            field: .password,
            context: "test.copy",
            toastMessage: "Copied"
        )
        try await Task.sleep(for: .milliseconds(20))
        await h.session.lockAll()
        try await Task.sleep(for: .milliseconds(100))
        #expect(h.bridge.copiedSecrets.isEmpty)

        // Unlock again to test reprompt edit & reveal fencing.
        let unlockedAccount = AccountInfo(
            id: "acct-1",
            email: "alice@example.test",
            serverURL: "https://vault.example.test",
            kdfType: .argon2id,
            kdfIterations: 3,
            isActive: true,
            isUnlocked: true,
            biometricEnabled: false,
            isKdfBelowRecommendation: false,
            lastSyncedAt: nil
        )
        await h.mock.setAccounts([unlockedAccount], activeID: "acct-1")
        await h.session.refreshAccounts()
        #expect(h.session.phase.isUnlocked == true)

        // 2. Reprompt editCipher locks mid-await -> must NOT deliver draft or master password to onEditDraftLoaded.
        let editTask = Task { @MainActor in
            try? await h.coordinator.performPendingRepromptAction(
                .editCipher(accountID: "acct-1", cipherID: "c-secret"),
                password: "master-password"
            )
        }
        try await Task.sleep(for: .milliseconds(20))
        await h.session.lockAll()
        await editTask.value
        #expect(loadedDrafts.isEmpty)

        // 3. Re-unlock, start reprompt revealSecret, then lock mid-await -> must NOT invoke onSecretRevealed.
        await h.mock.setAccounts([unlockedAccount], activeID: "acct-1")
        await h.session.refreshAccounts()
        let revealTask = Task { @MainActor in
            try? await h.coordinator.performPendingRepromptAction(
                .revealSecret(accountID: "acct-1", cipherID: "c-secret", field: .password),
                password: "master-password"
            )
        }
        try await Task.sleep(for: .milliseconds(20))
        await h.session.lockAll()
        await revealTask.value
        #expect(revealedSecrets.isEmpty)
    }
}
