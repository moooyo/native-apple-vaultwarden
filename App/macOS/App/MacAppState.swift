import AppKit
import Observation
import SwiftUI
import VaultCoreAPI
import VaultUI
import VaultPrimitives

// MARK: - Sidebar Navigation Model

enum MacSidebarDestination: Hashable {
    case allItems
    case favorites
    case codes
    case type(CipherType)
    case folder(String)
    case unfiled
    case organization(String)
    case collection(String)
    case send
    case generator
    case sync
    case archive
    case trash

    var isWorkspaceOnly: Bool {
        switch self {
        case .codes, .send, .generator, .sync:
            return true
        case .allItems, .favorites, .type, .folder, .unfiled, .organization, .collection, .archive, .trash:
            return false
        }
    }

    var title: LocalizedStringKey {
        switch self {
        case .allItems:
            return "All Items"
        case .favorites:
            return "Pinned"
        case .codes:
            return "Codes"
        case .type(let cipherType):
            return cipherType.macDisplayTitle
        case .folder:
            return "Folder"
        case .unfiled:
            return "Unfiled"
        case .organization:
            return "Organization"
        case .collection:
            return "Collection"
        case .send:
            return "Send"
        case .generator:
            return "Generator"
        case .sync:
            return "Sync Status"
        case .archive:
            return "Archive"
        case .trash:
            return "Trash"
        }
    }
}

extension CipherType {
    var macDisplayTitle: LocalizedStringKey { pluralLocalizationKey }
    var macSystemImage: String { symbolName }
}

extension VaultSortOrder {
    var macDisplayTitle: LocalizedStringKey {
        switch self {
        case .name:
            return "Name"
        case .modifiedDate:
            return "Modified Date"
        case .type:
            return "Type"
        }
    }
}

// MARK: - Transfer Sheet Mode

enum MacTransferSheetMode: String, Identifiable {
    case importVault
    case exportVault

    var id: String { rawValue }
}

// MARK: - Shared App Composition Root

@MainActor
@Observable
final class MacAppState {
    let compositionRoot: MacCompositionRoot
    let core: any VaultCoreServicing
    let eventDispatcher: VaultEventDispatcher
    let clipboard: MacClipboard
    let platformBridge: MacPlatformBridge
    let sshApprovalPresenter: MacSSHApprovalPresenter

    let sessionModel: AppSessionViewModel
    let loginModel: LoginViewModel
    let overviewStore: VaultOverviewStore
    let vaultListModel: VaultListViewModel
    let itemDetailModel: ItemDetailViewModel
    let codesModel: CodesViewModel
    let generatorModel: GeneratorViewModel
    let sendModel: SendWorkspaceViewModel
    let transferModel: TransferViewModel
    let syncModel: SyncStatusViewModel
    let settingsModel: SettingsViewModel
    let hostCoordinator: HostSessionCoordinator
    let timeoutCoordinator: SessionTimeoutCoordinator
    let activityAdapter: MacSystemActivityAdapter
    let commandCoordinator: WorkspaceCommandCoordinator
    let globalHotKeyManager = MacGlobalHotKeyManager()
    let inboxWatcher: MacInboxDirectoryWatcher
    let toastCoordinator = VaultToastCoordinator()

    @ObservationIgnored private var cachedUnlockModel: UnlockViewModel?
    @ObservationIgnored private var hasStarted: Bool = false
    @ObservationIgnored private var lastActiveAccountID: String?
    @ObservationIgnored private var phaseTransitionTask: Task<Void, Never>?
    @ObservationIgnored private var vaultChangeTask: Task<Void, Never>?
    @ObservationIgnored private var eventSubscriptions: [VaultEventSubscription] = []

    // Shared UI command & sheet state driven from menu bar shortcuts and main workspace.
    var sidebarSelection: MacSidebarDestination? = .allItems
    var isSearchPresented: Bool = false
    var activeEditModel: ItemEditViewModel?
    var transferSheetMode: MacTransferSheetMode?
    var isPresentingAddAccountSheet: Bool = false
    var archivedCount: Int { overviewStore.archivedCount }
    var trashedCount: Int { overviewStore.trashedCount }
    var pendingAutoFillSaveCount: Int { hostCoordinator.pendingAutoFillSaveCount }
    var pendingAutoFillPromptMessage: String? {
        hostCoordinator.pendingAutoFillPromptMessage(locale: localeOverride)
    }
    var editCommandTrigger: Int = 0
    var infoCommandTrigger: Int = 0
    var createSendTrigger: Int = 0

    @ObservationIgnored private var activeObserver: (any NSObjectProtocol)?

    init(
        compositionRoot: MacCompositionRoot,
        sshPresenter: MacSSHApprovalPresenter
    ) {
        let clipboard = MacClipboard()
        let core: any VaultCoreServicing = compositionRoot.container
        let eventDispatcher = VaultEventDispatcher(core: core)
        sshPresenter.onUnlockWithMasterPassword = { accountID, password in
            _ = try await core.unlockWithMasterPassword(accountID: accountID, password: password)
        }
        sshPresenter.onUnlockWithBiometrics = { accountID, reason in
            _ = try await core.unlockWithBiometrics(accountID: accountID, reason: reason)
        }
        let bridge = MacPlatformBridge(clipboard: clipboard)

        let sessionModel = AppSessionViewModel(core: core, dispatcher: eventDispatcher)
        let settingsModel = SettingsViewModel(core: core, dispatcher: eventDispatcher)

        self.compositionRoot = compositionRoot
        self.core = core
        self.eventDispatcher = eventDispatcher
        self.clipboard = clipboard
        self.platformBridge = bridge
        self.sshApprovalPresenter = sshPresenter
        self.inboxWatcher = MacInboxDirectoryWatcher(inboxDirectoryURL: compositionRoot.inboxDirectoryURL)

        self.sessionModel = sessionModel
        self.loginModel = LoginViewModel(core: core)
        let overviewStore = VaultOverviewStore(core: core, dispatcher: eventDispatcher)
        self.overviewStore = overviewStore
        let vaultListModel = VaultListViewModel(
            core: core,
            overviewStore: overviewStore,
            dispatcher: eventDispatcher
        )
        self.vaultListModel = vaultListModel
        self.itemDetailModel = ItemDetailViewModel(core: core)
        self.codesModel = CodesViewModel(core: core)
        self.generatorModel = GeneratorViewModel(core: core)
        self.sendModel = SendWorkspaceViewModel(core: core)
        let syncModel = SyncStatusViewModel(core: core, dispatcher: eventDispatcher)
        self.transferModel = TransferViewModel(core: core)
        self.syncModel = syncModel
        self.settingsModel = settingsModel
        self.hostCoordinator = HostSessionCoordinator(
            sessionModel: sessionModel,
            settingsModel: settingsModel,
            syncModel: syncModel
        )

        let timeoutCoordinator = SessionTimeoutCoordinator(
            sessionModel: sessionModel,
            settingsModel: settingsModel,
            dispatcher: eventDispatcher,
            mode: .polling(
                interval: .seconds(5),
                systemIdleSeconds: { MacSystemActivityAdapter.systemIdleSeconds() }
            ),
            onBeforeTimeoutAction: {
                clipboard.clearIfOwned()
                NSApp.keyWindow?.makeFirstResponder(nil)
            }
        )
        self.timeoutCoordinator = timeoutCoordinator
        self.activityAdapter = MacSystemActivityAdapter(coordinator: timeoutCoordinator)

        let commandCoordinator = WorkspaceCommandCoordinator(
            core: core,
            sessionModel: sessionModel,
            settingsModel: settingsModel,
            syncModel: syncModel,
            vaultListModel: vaultListModel,
            toastCoordinator: toastCoordinator,
            platformBridge: bridge
        )
        self.commandCoordinator = commandCoordinator

        commandCoordinator.localeProvider = { [weak self] in self?.localeOverride }
        commandCoordinator.onEditDraftLoaded = { [weak self] draft, repromptPassword in
            self?.beginEditing(cipher: draft, repromptPassword: repromptPassword)
        }
        commandCoordinator.onCipherCloned = { [weak self] _ in
            guard let self else { return }
            switch self.sidebarSelection {
            case .archive, .favorites, .organization, .collection:
                self.sidebarSelection = .allItems
            default:
                break
            }
        }
        commandCoordinator.onFolderDeleted = { [weak self] folderID in
            if self?.sidebarSelection == .folder(folderID) {
                self?.sidebarSelection = .allItems
            }
        }
        commandCoordinator.onCipherPermanentlyDeleted = { [weak self] deletedIDs in
            guard let self else { return }
            if let activeID = self.itemDetailModel.cipherID, deletedIDs.contains(activeID) {
                self.itemDetailModel.clear()
            }
        }
        commandCoordinator.onTrashEmptied = { [weak self] in
            self?.itemDetailModel.clear()
        }

        sshPresenter.localeProvider = { [weak self] in self?.localeOverride }
        bridge.localeProvider = { [weak self] in self?.localeOverride }
        bridge.contentGenerationProvider = { [weak self] in
            self?.sessionModel.contentGeneration ?? UUID()
        }
        self.eventSubscriptions = [
            eventDispatcher.subscribe { [weak self] event in
                guard let self else { return }
                switch event {
                case .contentGenerationRotated:
                    self.handleContentGenerationChanged()

                case .phaseChanged(let oldPhase, let newPhase):
                    // Skip metadata-only refreshes (e.g. `lastSyncedAt` updates) for the same unlocked account.
                    if case (.unlocked(let oldAccount), .unlocked(let newAccount)) = (oldPhase, newPhase),
                       oldAccount.id == newAccount.id {
                        return
                    }
                    self.phaseTransitionTask?.cancel()
                    self.phaseTransitionTask = Task { @MainActor [weak self] in
                        await self?.handlePhaseChanged()
                    }

                case .vaultContentInvalidated(let accountID, _):
                    guard case .unlocked(let account) = self.sessionModel.phase,
                          account.id == accountID else {
                        return
                    }
                    self.vaultChangeTask?.cancel()
                    self.vaultChangeTask = Task { @MainActor [weak self] in
                        guard let self else { return }
                        await self.vaultListModel.load(accountID: account.id)
                        self.reconcileSidebarSelectionAfterVaultReload()
                    }

                case .session, .sendsInvalidated, .autoLockPolicyChanged:
                    break
                }
            }
        ]
        self.activeObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.drainAutoFillHandoffsOnForeground()
            }
        }
    }

    isolated deinit {
        for subscription in eventSubscriptions {
            subscription.cancel()
        }
        phaseTransitionTask?.cancel()
        vaultChangeTask?.cancel()
        if let activeObserver {
            NotificationCenter.default.removeObserver(activeObserver)
        }
    }

    private func reconcileSidebarSelectionAfterVaultReload() {
        let enabledOrgIDs = Set(vaultListModel.organizations.filter(\.enabled).map(\.id))
        switch sidebarSelection {
        case .organization(let orgID) where !enabledOrgIDs.contains(orgID):
            sidebarSelection = .allItems
        case .collection(let colID):
            let stillValid = vaultListModel.collections.contains {
                $0.id == colID && enabledOrgIDs.contains($0.organizationID)
            }
            if !stillValid {
                sidebarSelection = .allItems
            }
        case .folder(let folderID) where !vaultListModel.folders.contains(where: { $0.id == folderID }):
            sidebarSelection = .allItems
        default:
            break
        }
    }

    private func drainAutoFillHandoffsOnForeground() async {
        switch sessionModel.phase {
        case .unlocked(let account):
            await drainAutoFillHandoffsIfUnlocked(
                accountID: account.id,
                queueSyncAfterImport: true,
                showToast: true
            )
        case .locked(let account):
            _ = await syncModel.refreshPendingAutoFillHandoffs(
                accountID: account.id,
                isAccountLocked: true
            )
        case .signedOut, .loading:
            break
        }
    }

    private func drainAutoFillHandoffsIfUnlocked(
        accountID: String,
        queueSyncAfterImport: Bool,
        showToast: Bool
    ) async {
        let (drained, _) = await hostCoordinator.drainAutoFillHandoffsIfUnlocked(
            accountID: accountID,
            queueSyncAfterImport: queueSyncAfterImport
        )
        guard drained > 0,
              case .unlocked(let current) = sessionModel.phase,
              current.id == accountID else {
            return
        }

        await applySidebarSelection(
            sidebarSelection ?? .allItems,
            accountID: accountID,
            forceReload: true
        )

        guard showToast else { return }
        switch syncModel.lastHandoffOutcome {
        case .importedAndSynced(let count):
            showResultToast(localized("Uploaded \(count) AutoFill item(s) to Vaultwarden."))
        case .stagedRemaining(let imported, let pending, _):
            showResultToast(localized("Uploaded \(imported) AutoFill item(s). \(pending) staged item(s) waiting for network."))
        case .needsAttention:
            showResultToast(localized("AutoFill handoff needs attention."))
        case .waitingForUnlock, .none:
            showResultToast(localized("Uploaded \(drained) AutoFill item(s) to Vaultwarden."))
        }
    }

    var localeOverride: Locale? {
        settingsModel.language.localeOverride
    }

    func localized(_ key: String.LocalizationValue) -> String {
        if let localeOverride {
            var resource = LocalizedStringResource(key, bundle: .main)
            resource.locale = localeOverride
            return String(localized: resource)
        }
        return String(localized: key, bundle: .main)
    }

    func undoBannerMessage(_ kind: UndoActionKind) -> String {
        VaultFeedbackFormatter.undoBannerMessage(kind, locale: localeOverride)
    }

    func startIfNeeded(appDelegate: OpenVaultAppDelegate) async {
        appDelegate.clipboard = clipboard
        appDelegate.activityAdapter = activityAdapter
        appDelegate.globalHotKeyManager = globalHotKeyManager
        appDelegate.compositionRoot = compositionRoot

        guard !hasStarted else { return }
        hasStarted = true

        activityAdapter.start()
        await sessionModel.start()
        await settingsModel.loadStatus(for: sessionModel.activeAccount)
    }

    func unlockViewModel(for account: AccountInfo) -> UnlockViewModel {
        if let existing = cachedUnlockModel {
            if existing.didUnlock
                || existing.account.id != account.id
                || existing.account.biometricEnabled != account.biometricEnabled {
                existing.reset(for: account)
            } else {
                existing.account = account
            }
            return existing
        }
        let created = UnlockViewModel(core: core, account: account)
        cachedUnlockModel = created
        return created
    }

    /// Tears down transient decrypted state immediately whenever `contentGeneration` rotates
    /// on lock, sign-out, or account switch.
    func handleContentGenerationChanged() {
        NSApp.keyWindow?.makeFirstResponder(nil)
        clipboard.clearIfOwned()
        platformBridge.cancelActiveFilePanel()
        sshApprovalPresenter.cancelAll()
        globalHotKeyManager.unregister()
        inboxWatcher.stop()

        cachedUnlockModel = nil
        hostCoordinator.cancelAutoSync()
        vaultChangeTask?.cancel()
        vaultChangeTask = nil
        activeEditModel?.clear()
        activeEditModel = nil
        transferSheetMode = nil
        isPresentingAddAccountSheet = false
        isSearchPresented = false
        commandCoordinator.clearTransientState()
        toastCoordinator.dismiss()

        vaultListModel.searchQuery = ""
        vaultListModel.clear()
        overviewStore.clear()
        itemDetailModel.stopObserving()
        itemDetailModel.clear()
        codesModel.stopObserving()
        codesModel.clear()
        generatorModel.clear()
        sendModel.stopObserving()
        sendModel.clear()
        transferModel.clear()
        syncModel.clear()
        settingsModel.clearTransientSessionState()
    }

    func handlePhaseChanged() async {
        switch sessionModel.phase {
        case .unlocked(let account):
            if lastActiveAccountID != nil && lastActiveAccountID != account.id {
                sidebarSelection = .allItems
            }
            lastActiveAccountID = account.id
            itemDetailModel.observe(accountID: account.id, via: eventDispatcher)
            syncModel.observe(accountID: account.id, via: eventDispatcher)
            globalHotKeyManager.registerLockVaultHotKey { [weak self] in
                guard let self, self.sessionModel.phase.isUnlocked else { return }
                self.lockVault()
            }
            await settingsModel.loadStatus(for: account)
            // Drain staged AutoFill saves directly to Vaultwarden before loading the list and
            // kicking off initial auto-sync so newly imported saves appear immediately.
            let initialDrained = (try? await syncModel.drainPasskeyHandoffs(
                accountID: account.id,
                queueSyncAfterImport: false
            )) ?? 0
            guard case .unlocked(let current) = sessionModel.phase,
                  current.id == account.id else {
                return
            }
            await applySidebarSelection(
                sidebarSelection ?? .allItems,
                accountID: account.id,
                forceReload: initialDrained > 0
            )
            await overviewStore.load(accountID: account.id)
            await syncModel.loadStatus(accountID: account.id)
            guard case .unlocked(let stillCurrent) = sessionModel.phase,
                  stillCurrent.id == account.id else {
                return
            }
            inboxWatcher.watch(accountID: account.id) { [weak self] _ in
                await self?.drainAutoFillHandoffsOnForeground()
            }
            scheduleAutoSyncIfNeeded(for: account)

        case .locked(let account):
            inboxWatcher.stop()
            if lastActiveAccountID != nil && lastActiveAccountID != account.id {
                sidebarSelection = .allItems
            }
            lastActiveAccountID = account.id
            globalHotKeyManager.unregister()
            hostCoordinator.cancelAutoSync()
            _ = unlockViewModel(for: account)
            await settingsModel.loadStatus(for: account)
            _ = await hostCoordinator.refreshPendingAutoFillStatus(
                for: account.id,
                isAccountLocked: true
            )

        case .signedOut, .loading:
            inboxWatcher.stop()
            if case .signedOut = sessionModel.phase {
                lastActiveAccountID = nil
                sidebarSelection = .allItems
            }
            globalHotKeyManager.unregister()
            hostCoordinator.cancelAutoSync()
            cachedUnlockModel = nil
            await settingsModel.loadStatus(for: nil)
        }
    }

    private func scheduleAutoSyncIfNeeded(for account: AccountInfo) {
        let accountID = account.id
        hostCoordinator.scheduleAutoSyncIfNeeded(
            for: account,
            generation: sessionModel.contentGeneration,
            drainBeforeSync: false,
            drainAfterSync: false
        ) { [weak self] outcome in
            guard let self,
                  outcome != nil,
                  case .unlocked(let current) = self.sessionModel.phase,
                  current.id == accountID else {
                return
            }
            await self.drainAutoFillHandoffsIfUnlocked(
                accountID: accountID,
                queueSyncAfterImport: true,
                showToast: false
            )
        }
    }

    func applySidebarSelection(
        _ destination: MacSidebarDestination,
        accountID: String,
        forceReload: Bool = false
    ) async {
        func syncList(
            scope: VaultScope,
            typeFilter: CipherType? = nil,
            folderFilter: String? = nil,
            unfiledOnly: Bool = false,
            favoritesOnly: Bool = false,
            organizationFilter: String? = nil,
            collectionFilter: String? = nil
        ) async {
            vaultListModel.applyFilters(
                scope: scope,
                typeFilter: typeFilter,
                folderFilter: folderFilter,
                unfiledOnly: unfiledOnly,
                favoritesOnly: favoritesOnly,
                organizationFilter: organizationFilter,
                collectionFilter: collectionFilter
            )
            let hasSearchQuery = !vaultListModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            if forceReload || !vaultListModel.hasLoadedSnapshot(accountID: accountID, scope: scope) {
                await vaultListModel.load(accountID: accountID)
            } else if hasSearchQuery {
                await vaultListModel.search(accountID: accountID)
            } else {
                await vaultListModel.restoreCachedSnapshotIfAvailable(accountID: accountID)
            }
        }

        switch destination {
        case .allItems:
            await syncList(scope: .active)

        case .favorites:
            await syncList(scope: .active, favoritesOnly: true)

        case .type(let cipherType):
            await syncList(scope: .active, typeFilter: cipherType)

        case .folder(let folderID):
            await syncList(scope: .active, folderFilter: folderID)

        case .unfiled:
            await syncList(scope: .active, unfiledOnly: true)

        case .organization(let organizationID):
            await syncList(scope: .active, organizationFilter: organizationID)
            reconcileSidebarSelectionAfterVaultReload()

        case .collection(let collectionID):
            await syncList(scope: .active, collectionFilter: collectionID)
            reconcileSidebarSelectionAfterVaultReload()

        case .archive:
            await syncList(scope: .archived)

        case .trash:
            await syncList(scope: .trashed)

        case .codes:
            vaultListModel.selectedCipherID = nil
            vaultListModel.exitMultiSelectMode()
            if forceReload || !vaultListModel.hasLoadedSnapshot(accountID: accountID, scope: .active) {
                await vaultListModel.load(accountID: accountID)
            }
            await codesModel.load(accountID: accountID)

        case .send:
            vaultListModel.selectedCipherID = nil
            vaultListModel.exitMultiSelectMode()
            await sendModel.load(accountID: accountID)

        case .generator:
            vaultListModel.selectedCipherID = nil
            vaultListModel.exitMultiSelectMode()
            await generatorModel.loadHistory(accountID: accountID)

        case .sync:
            vaultListModel.selectedCipherID = nil
            vaultListModel.exitMultiSelectMode()
            await syncModel.loadStatus(accountID: accountID)
        }
    }

    // MARK: - Command Actions (§7.13)

    func beginCreatingNewItem() {
        guard case .unlocked = sessionModel.phase else { return }
        let defaults: NewItemDefaults
        switch sidebarSelection {
        case .type(let type):
            defaults = NewItemDefaults.resolve(typeFilter: type, collections: vaultListModel.collections)
        case .folder(let folderID):
            defaults = NewItemDefaults.resolve(folderFilter: folderID, collections: vaultListModel.collections)
        case .organization(let orgID):
            defaults = NewItemDefaults.resolve(organizationFilter: orgID, collections: vaultListModel.collections)
        case .collection(let collectionID):
            defaults = NewItemDefaults.resolve(collectionFilter: collectionID, collections: vaultListModel.collections)
        default:
            defaults = NewItemDefaults()
        }

        activeEditModel?.clear()
        activeEditModel = ItemEditViewModel(
            core: core,
            type: defaults.type,
            folderID: defaults.folderID,
            organizationID: defaults.organizationID,
            collectionIDs: defaults.collectionIDs
        )
    }

    func beginEditing(cipher: CipherEditDraft, repromptPassword: String? = nil) {
        activeEditModel?.clear()
        activeEditModel = ItemEditViewModel(
            core: core,
            existing: cipher,
            repromptPassword: repromptPassword
        )
    }

    /// Loads and opens the edit sheet directly for `summary` (avoiding races with async detail
    /// selection loads when invoked from a list row context menu).
    func beginEditingCipher(accountID: String, summary: CipherSummary) {
        let canEdit = !(itemDetailModel.cipher?.id == summary.id && itemDetailModel.cipher?.edit == false)
        guard !summary.isTrashed, canEdit else { return }
        vaultListModel.selectedCipherID = summary.id
        vaultListModel.selectedCipherIDs = [summary.id]
        commandCoordinator.requestEditCipher(accountID: accountID, summary: summary, canEdit: canEdit)
    }

    func beginCloningCipher(accountID: String, summary: CipherSummary) {
        let canViewPassword = !(itemDetailModel.cipher?.id == summary.id && itemDetailModel.cipher?.viewPassword == false)
        commandCoordinator.requestCloneCipher(accountID: accountID, summary: summary, canViewPassword: canViewPassword)
    }

    func dismissEditSheet() {
        activeEditModel?.clear()
        activeEditModel = nil
    }

    func navigateToCipher(id cipherID: String) {
        guard case .unlocked(let account) = sessionModel.phase else { return }
        vaultListModel.searchQuery = ""
        isSearchPresented = false
        vaultListModel.exitMultiSelectMode()
        sidebarSelection = .allItems
        vaultListModel.applyFilters(scope: .active, typeFilter: nil, folderFilter: nil)
        vaultListModel.selectedCipherID = cipherID
        vaultListModel.selectedCipherIDs = [cipherID]
        Task {
            if !vaultListModel.hasLoadedSnapshot(accountID: account.id, scope: .active) {
                await vaultListModel.load(accountID: account.id)
            } else {
                await vaultListModel.restoreCachedSnapshotIfAvailable(accountID: account.id)
            }
            vaultListModel.selectedCipherID = cipherID
            vaultListModel.selectedCipherIDs = [cipherID]
        }
    }

    func focusSearch() {
        guard case .unlocked = sessionModel.phase else { return }
        if sidebarSelection?.isWorkspaceOnly == true {
            sidebarSelection = .allItems
            Task { @MainActor [weak self] in
                await Task.yield()
                self?.isSearchPresented = true
            }
        } else {
            isSearchPresented = true
        }
    }

    func deleteFolder(accountID: String, folderID: String) async {
        do {
            try await vaultListModel.deleteFolder(accountID: accountID, folderID: folderID)
            if sidebarSelection == .folder(folderID) {
                sidebarSelection = .allItems
            }
        } catch {
            showResultToast(error.localizedDescription)
        }
    }

    /// Generates and copies a password without mutating the Generator screen's active mode.
    @discardableResult
    func generateAndCopyPassword(accountID: String, showToast: Bool = true) -> Bool {
        let generated = generatorModel.generatePasswordWithoutMutatingMode()
        guard !generated.isEmpty else { return false }
        platformBridge.copySecret(
            generated,
            lifetime: settingsModel.clipboardLifetime.timeInterval
        )
        if showToast {
            showResultToast(localized("Copied generated password"))
        }
        Task {
            await generatorModel.recordSecret(generated, accountID: accountID)
        }
        return true
    }

    var selectedSummary: CipherSummary? {
        guard let selectedID = vaultListModel.selectedCipherID else { return nil }
        return vaultListModel.summaries.first(where: { $0.id == selectedID })
    }

    func toggleSelectedFavorite() {
        guard case .unlocked(let account) = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        Task {
            do {
                try await vaultListModel.toggleFavorite(accountID: account.id, cipherID: cipherID)
            } catch {
                showResultToast(error.localizedDescription)
            }
        }
    }

    func lockVault() {
        Task {
            await commandCoordinator.lockVault {
                NSApp.keyWindow?.makeFirstResponder(nil)
            }
        }
    }

    func triggerSync() {
        guard case .unlocked(let account) = sessionModel.phase else { return }
        Task {
            await commandCoordinator.syncVault(accountID: account.id, forceFullSync: false)
        }
    }

    func copySelectedUsername() {
        guard case .unlocked(let account) = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        Task {
            await commandCoordinator.copyUsername(
                accountID: account.id,
                cipherID: cipherID,
                context: "command.username"
            )
        }
    }

    func copySelectedPassword() {
        guard case .unlocked(let account) = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        copySecretWithRepromptSupport(
            accountID: account.id,
            cipherID: cipherID,
            reprompt: selectedSummary?.reprompt ?? 0,
            field: .password,
            context: "command.password",
            toastMessage: localized("Copied password")
        )
    }

    func copySecretWithRepromptSupport(
        accountID: String,
        cipherID: String,
        reprompt: Int,
        field: SecretFieldKind,
        context: String,
        toastMessage: String
    ) {
        commandCoordinator.requestCopySecret(
            accountID: accountID,
            cipherID: cipherID,
            reprompt: reprompt,
            field: field,
            context: context,
            toastMessage: toastMessage
        )
    }

    func copySelectedTOTP() {
        guard case .unlocked(let account) = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        Task {
            await commandCoordinator.copyTOTP(
                accountID: account.id,
                cipherID: cipherID,
                context: "command.totp"
            )
        }
    }

    func trashSelectedItem() {
        guard case .unlocked(let account) = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        Task {
            do {
                try await vaultListModel.trashCipher(accountID: account.id, cipherID: cipherID)
                itemDetailModel.clear()
            } catch {
                showResultToast(error.localizedDescription)
            }
        }
    }

    func archiveSelectedItem() {
        guard case .unlocked(let account) = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        let selectedSummary = vaultListModel.summaries.first { $0.id == cipherID }
        Task {
            do {
                if selectedSummary?.isArchived == true {
                    try await vaultListModel.unarchiveCipher(accountID: account.id, cipherID: cipherID)
                } else {
                    try await vaultListModel.archiveCipher(accountID: account.id, cipherID: cipherID)
                }
                itemDetailModel.clear()
            } catch {
                showResultToast(error.localizedDescription)
            }
        }
    }

    func showResultToast(_ message: String) {
        commandCoordinator.showToast(message)
    }
}
