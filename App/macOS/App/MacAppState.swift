import AppKit
import Observation
import SwiftUI
import VaultCore
import VaultPrimitives
import VaultUI

// MARK: - Sidebar Navigation Model

enum MacSidebarDestination: Hashable {
    case allItems
    case favorites
    case codes
    case type(CipherType)
    case folder(String)
    case unfiled
    case send
    case generator
    case sync
    case archive
    case trash

    var isWorkspaceOnly: Bool {
        switch self {
        case .codes, .send, .generator, .sync: true
        default: false
        }
    }

    var title: LocalizedStringKey {
        switch self {
        case .allItems: "All Items"
        case .favorites: "Pinned"
        case .codes: "Codes"
        case .type(let cipherType): cipherType.pluralLocalizationKey
        case .folder: "Folder"
        case .unfiled: "Unfiled"
        case .send: "Send"
        case .generator: "Generator"
        case .sync: "Sync Status"
        case .archive: "Archive"
        case .trash: "Trash"
        }
    }
}

extension VaultSortOrder {
    var macDisplayTitle: LocalizedStringKey {
        switch self {
        case .nameAscending: "Name (A–Z)"
        case .nameDescending: "Name (Z–A)"
        case .recentlyUsed: "Recently Used"
        case .recentlyModified: "Modified Date"
        case .recentlyCreated: "Created Date"
        }
    }
}

// MARK: - Shared App Composition Root

@MainActor
@Observable
final class MacAppState {
    let compositionRoot: MacCompositionRoot
    let session: VaultSession
    let store: VaultStore
    let clipboard: MacClipboard
    let platformBridge: MacPlatformBridge

    let loginModel: LoginViewModel
    let vaultListModel: VaultListViewModel
    let itemDetailModel: ItemDetailViewModel
    let codesModel: CodesViewModel
    let generatorModel: GeneratorViewModel
    let sendModel: SendWorkspaceViewModel
    let settingsModel: SettingsViewModel
    let timeoutCoordinator: SessionTimeoutCoordinator
    let activityAdapter: MacSystemActivityAdapter
    let commandCoordinator: WorkspaceCommandCoordinator
    let globalHotKeyManager = MacGlobalHotKeyManager()
    let inboxWatcher = MacInboxDirectoryWatcher()
    let toastCoordinator = VaultToastCoordinator()

    @ObservationIgnored private var cachedUnlockModel: UnlockViewModel?
    @ObservationIgnored private var hasStarted = false
    @ObservationIgnored private var lastActiveAccountID: String?
    @ObservationIgnored private var activeObserver: (any NSObjectProtocol)?

    var sidebarSelection: MacSidebarDestination? = .allItems
    var isSearchPresented = false
    var activeEditModel: ItemEditViewModel?
    var isPresentingAddAccountSheet = false
    var editCommandTrigger = 0
    var infoCommandTrigger = 0
    var createSendTrigger = 0

    var archivedCount: Int { store.archivedCount }
    var trashedCount: Int { store.trashedCount }
    var pendingAutoFillSaveCount: Int { store.pendingAutoFillSaveCount }
    var localeOverride: Locale? { settingsModel.language.localeOverride }
    var clipboardLifetime: TimeInterval? { settingsModel.clipboardLifetime.timeInterval }

    var pendingAutoFillPromptMessage: String? {
        let count = store.pendingAutoFillSaveCount
        guard count > 0 else { return nil }
        return localized("Unlock to upload \(count) staged AutoFill item(s) to Vaultwarden.")
    }

    var selectedSummary: CipherSummary? {
        guard let selectedID = vaultListModel.selectedCipherID else { return nil }
        return vaultListModel.items.first { $0.id == selectedID }
    }

    init(compositionRoot: MacCompositionRoot) {
        let clipboard = MacClipboard()
        let session = compositionRoot.session
        let store = VaultStore(session: session)
        let bridge = MacPlatformBridge(clipboard: clipboard)
        let settingsModel = SettingsViewModel(store: store)
        let vaultListModel = VaultListViewModel(store: store)
        let commandCoordinator = WorkspaceCommandCoordinator(store: store)

        self.compositionRoot = compositionRoot
        self.session = session
        self.store = store
        self.clipboard = clipboard
        self.platformBridge = bridge
        self.loginModel = LoginViewModel(session: session)
        self.vaultListModel = vaultListModel
        self.itemDetailModel = ItemDetailViewModel(store: store)
        self.codesModel = CodesViewModel(store: store)
        self.generatorModel = GeneratorViewModel(session: session)
        self.sendModel = SendWorkspaceViewModel(session: session)
        self.settingsModel = settingsModel
        self.timeoutCoordinator = SessionTimeoutCoordinator(
            store: store,
            settingsModel: settingsModel,
            systemIdleSeconds: { MacSystemActivityAdapter.systemIdleSeconds() }
        )
        self.activityAdapter = MacSystemActivityAdapter(coordinator: self.timeoutCoordinator)
        self.commandCoordinator = commandCoordinator

        commandCoordinator.onCopySecret = { [weak self] secret, toast in
            guard let self else { return }
            self.platformBridge.copySecret(secret, lifetime: self.clipboardLifetime)
            self.showResultToast(toast)
        }
        commandCoordinator.onOpenEditDraft = { [weak self] draft, repromptPassword in
            self?.beginEditing(cipher: draft, repromptPassword: repromptPassword)
        }
        commandCoordinator.onItemCloned = { [weak self] cloned in
            self?.selectClonedItem(cloned.id)
        }
        commandCoordinator.onItemsMutated = { [weak self] in
            guard let self else { return }
            self.reconcileSidebarSelectionAfterVaultReload()
            if let activeID = self.itemDetailModel.cipherID, self.store.summary(for: activeID) == nil {
                self.itemDetailModel.clear()
            }
        }

        bridge.localeProvider = { [weak self] in self?.localeOverride }
        bridge.contentGenerationProvider = { [weak self] in self?.store.contentGeneration ?? UUID() }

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
        if let activeObserver { NotificationCenter.default.removeObserver(activeObserver) }
    }

    func localized(_ key: String.LocalizationValue) -> String {
        if let localeOverride {
            var resource = LocalizedStringResource(key, bundle: .main)
            resource.locale = localeOverride
            return String(localized: resource)
        }
        return String(localized: key, bundle: .main)
    }

    func startIfNeeded(appDelegate: OpenVaultAppDelegate) async {
        appDelegate.clipboard = clipboard
        appDelegate.activityAdapter = activityAdapter
        appDelegate.globalHotKeyManager = globalHotKeyManager
        appDelegate.compositionRoot = compositionRoot

        guard !hasStarted else { return }
        hasStarted = true

        activityAdapter.start()
        await store.bootstrap()
        if let active = store.activeAccount {
            await settingsModel.loadStatus(for: active)
        } else {
            await settingsModel.loadFromCore()
        }
        await handlePhaseChanged()
    }

    func unlockViewModel(for account: AccountInfo) -> UnlockViewModel {
        if let existing = cachedUnlockModel {
            if existing.didUnlock || existing.account.id != account.id || existing.account.biometricEnabled != account.biometricEnabled {
                existing.reset(for: account)
            } else {
                existing.account = account
            }
            return existing
        }
        let created = UnlockViewModel(session: session, account: account)
        cachedUnlockModel = created
        return created
    }

    func reconcileSidebarSelectionAfterVaultReload() {
        if case .folder(let folderID) = sidebarSelection,
           !vaultListModel.folders.contains(where: { $0.id == folderID }) {
            sidebarSelection = .allItems
        }
    }

    /// Tears down transient decrypted state immediately whenever `contentGeneration` rotates
    /// on lock, sign-out, or account switch.
    func handleContentGenerationChanged() {
        NSApp.keyWindow?.makeFirstResponder(nil)
        clipboard.clearIfOwned()
        platformBridge.cancelActiveFilePanel()
        globalHotKeyManager.unregister()
        inboxWatcher.stop()

        cachedUnlockModel = nil
        activeEditModel?.clear()
        activeEditModel = nil
        isPresentingAddAccountSheet = false
        isSearchPresented = false
        commandCoordinator.clear()
        toastCoordinator.dismiss()

        vaultListModel.searchQuery = ""
        vaultListModel.clear()
        itemDetailModel.clear()
        codesModel.clear()
        generatorModel.clear()
        sendModel.clear()
        store.clearSyncFeedback()
        settingsModel.clearTransientSessionState()
    }

    func handlePhaseChanged() async {
        switch store.phase {
        case .unlocked(let account):
            if lastActiveAccountID != nil && lastActiveAccountID != account.id {
                sidebarSelection = .allItems
            }
            lastActiveAccountID = account.id
            OpenVaultIntentsBridge.shared.registerOpenItemHandler { [weak self] cipherID in
                guard let self else { return }
                self.sidebarSelection = .allItems
                self.vaultListModel.selectedCipherID = cipherID
            }
            globalHotKeyManager.registerLockVaultHotKey { [weak self] in
                guard let self, self.store.phase.isUnlocked else { return }
                self.lockVault()
            }
            await settingsModel.loadStatus(for: account)
            _ = await store.drainAutoFillHandoffs()
            guard case .unlocked(let current) = store.phase, current.id == account.id else { return }
            await applySidebarSelection(sidebarSelection ?? .allItems, accountID: account.id)
            inboxWatcher.watch(accountID: account.id) { [weak self] _ in
                await self?.drainAutoFillHandoffsOnForeground()
            }
            if account.lastSyncedAt == nil {
                _ = await store.syncIfNeeded(forceFullSync: false)
            }

        case .locked(let account):
            inboxWatcher.stop()
            if lastActiveAccountID != nil && lastActiveAccountID != account.id {
                sidebarSelection = .allItems
            }
            lastActiveAccountID = account.id
            globalHotKeyManager.unregister()
            _ = unlockViewModel(for: account)
            await settingsModel.loadStatus(for: account)

        case .signedOut, .loading:
            inboxWatcher.stop()
            if case .signedOut = store.phase {
                lastActiveAccountID = nil
                sidebarSelection = .allItems
            }
            globalHotKeyManager.unregister()
            cachedUnlockModel = nil
            await settingsModel.loadFromCore()
        }
    }

    private func drainAutoFillHandoffsOnForeground() async {
        guard case .unlocked = store.phase else { return }
        let drained = await store.drainAutoFillHandoffs()
        guard drained > 0 else { return }
        showResultToast(localized("Uploaded \(drained) AutoFill item(s) to Vaultwarden."))
    }

    func applySidebarSelection(_ destination: MacSidebarDestination, accountID: String) async {
        _ = accountID
        vaultListModel.typeFilter = nil
        vaultListModel.folderFilter = nil
        vaultListModel.unfiledOnly = false
        vaultListModel.onlyFavorites = false
        vaultListModel.onlyWithTOTP = false
        vaultListModel.onlyWithPasskeys = false

        switch destination {
        case .allItems:
            vaultListModel.scope = .active
        case .favorites:
            vaultListModel.scope = .active
            vaultListModel.onlyFavorites = true
        case .type(let cipherType):
            vaultListModel.scope = .active
            vaultListModel.typeFilter = cipherType
        case .folder(let folderID):
            vaultListModel.scope = .active
            vaultListModel.folderFilter = folderID
        case .unfiled:
            vaultListModel.scope = .active
            vaultListModel.unfiledOnly = true
        case .archive:
            vaultListModel.scope = .archived
        case .trash:
            vaultListModel.scope = .trashed
        case .codes:
            clearSelectionForWorkspace(); await codesModel.load()
        case .send:
            clearSelectionForWorkspace(); await sendModel.load()
        case .generator:
            clearSelectionForWorkspace(); await generatorModel.loadHistory()
        case .sync:
            clearSelectionForWorkspace(); await store.refreshAll()
        }
    }

    private func clearSelectionForWorkspace() {
        vaultListModel.selectedCipherID = nil
        vaultListModel.exitMultiSelectMode()
    }

    // MARK: - Command & Mutation Actions

    func runAction(_ operation: @escaping () async throws -> Void) {
        Task {
            do {
                try await operation()
            } catch {
                showResultToast(VaultCoreError.map(error).localizedDescription)
            }
        }
    }

    func selectClonedItem(_ cipherID: String) {
        if sidebarSelection == .archive || sidebarSelection == .favorites {
            sidebarSelection = .allItems
        }
        vaultListModel.selectedCipherID = cipherID
        vaultListModel.selectedCipherIDs = [cipherID]
    }

    func clearDetailIfAffected(_ ids: Set<String>) {
        if let activeID = itemDetailModel.cipherID, ids.contains(activeID) {
            itemDetailModel.clear()
        }
    }

    func beginCreatingNewItem() {
        guard store.phase.isUnlocked else { return }
        var type: CipherType = .login
        var folderID: String?
        var favorite = false
        switch sidebarSelection {
        case .type(let selectedType): type = selectedType
        case .folder(let selectedFolderID): folderID = selectedFolderID
        case .favorites: favorite = true
        default: break
        }
        activeEditModel?.clear()
        activeEditModel = ItemEditViewModel(session: session, type: type, folderID: folderID, favorite: favorite)
    }

    func beginEditing(cipher: PlaintextCipher, repromptPassword: String? = nil) {
        activeEditModel?.clear()
        activeEditModel = ItemEditViewModel(session: session, existing: cipher, repromptPassword: repromptPassword)
    }

    func beginEditingCipher(summary: CipherSummary) {
        guard !summary.isTrashed else { return }
        vaultListModel.selectedCipherID = summary.id
        vaultListModel.selectedCipherIDs = [summary.id]
        if summary.reprompt != 0 {
            commandCoordinator.pendingRepromptAction = .editCipher(cipherID: summary.id)
            return
        }
        runAction {
            let detail = try await self.session.cipherDetail(id: summary.id)
            self.beginEditing(cipher: detail)
        }
    }

    func beginCloningCipher(summary: CipherSummary) {
        if summary.reprompt != 0 {
            commandCoordinator.pendingRepromptAction = .cloneCipher(cipherID: summary.id)
            return
        }
        runAction {
            let cloned = try await self.session.cloneCipher(id: summary.id)
            await self.store.refreshVaultProjections()
            self.selectClonedItem(cloned.id)
            self.showResultToast(self.localized("Cloned item"))
        }
    }

    func dismissEditSheet() {
        activeEditModel?.clear()
        activeEditModel = nil
    }

    func navigateToCipher(id cipherID: String) {
        guard store.phase.isUnlocked else { return }
        vaultListModel.searchQuery = ""
        isSearchPresented = false
        vaultListModel.exitMultiSelectMode()
        sidebarSelection = .allItems
        vaultListModel.resetFilters(keepingScope: false)
        vaultListModel.selectedCipherID = cipherID
        vaultListModel.selectedCipherIDs = [cipherID]
    }

    func focusSearch() {
        guard store.phase.isUnlocked else { return }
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

    func deleteFolder(folderID: String) async {
        do {
            try await vaultListModel.deleteFolder(id: folderID)
            if sidebarSelection == .folder(folderID) {
                sidebarSelection = .allItems
            }
        } catch {
            showResultToast(VaultCoreError.map(error).localizedDescription)
        }
    }

    @discardableResult
    func generateAndCopyPassword(accountID: String, showToast: Bool = true) -> Bool {
        _ = accountID
        let generated = generatorModel.generatePasswordWithoutMutatingMode()
        guard !generated.isEmpty else { return false }
        platformBridge.copySecret(generated, lifetime: clipboardLifetime)
        if showToast { showResultToast(localized("Copied generated password")) }
        Task { await generatorModel.recordSecret(generated) }
        return true
    }

    func toggleFavorite(cipherID: String) {
        runAction { _ = try await self.vaultListModel.toggleFavorite(cipherID: cipherID) }
    }

    func toggleSelectedFavorite() {
        guard store.phase.isUnlocked, let id = vaultListModel.selectedCipherID else { return }
        toggleFavorite(cipherID: id)
    }

    func trashCipher(id: String) {
        runAction {
            try await self.vaultListModel.softDeleteCipher(cipherID: id)
            self.clearDetailIfAffected([id])
        }
    }

    func trashSelectedItem() {
        guard store.phase.isUnlocked, let id = vaultListModel.selectedCipherID else { return }
        trashCipher(id: id)
    }

    func toggleArchiveCipher(id: String, isArchived: Bool) {
        runAction {
            if isArchived {
                _ = try await self.vaultListModel.unarchiveCipher(cipherID: id)
            } else {
                _ = try await self.vaultListModel.archiveCipher(cipherID: id)
            }
            self.clearDetailIfAffected([id])
        }
    }

    func archiveSelectedItem() {
        guard store.phase.isUnlocked, let id = vaultListModel.selectedCipherID else { return }
        toggleArchiveCipher(id: id, isArchived: selectedSummary?.isArchived == true)
    }

    func restoreCipher(id: String, summary: CipherSummary?) {
        runAction {
            _ = try await self.vaultListModel.restoreCipher(cipherID: id)
            self.clearDetailIfAffected([id])
            self.showResultToast(
                VaultFeedbackFormatter.restoreToast(
                    for: summary,
                    folders: self.vaultListModel.folders,
                    locale: self.localeOverride
                )
            )
        }
    }

    func runBulkAction(_ action: VaultBulkFeedbackAction, ids: Set<String>, folderID: String? = nil) {
        Task {
            let result: VaultListViewModel.BulkOperationResult
            switch action {
            case .restored:
                result = await vaultListModel.bulkRestore(cipherIDs: ids)
                clearDetailIfAffected(ids)
            case .moved:
                result = await vaultListModel.bulkMoveToFolder(cipherIDs: ids, folderID: folderID)
            case .unarchived:
                result = await vaultListModel.bulkUnarchive(cipherIDs: ids)
                clearDetailIfAffected(ids)
            case .archived:
                result = await vaultListModel.bulkArchive(cipherIDs: ids)
                clearDetailIfAffected(ids)
            case .trashed:
                result = await vaultListModel.bulkSoftDelete(cipherIDs: ids)
                clearDetailIfAffected(ids)
            default:
                return
            }
            showResultToast(VaultFeedbackFormatter.bulkToast(action: action, result: result, locale: localeOverride))
        }
    }

    func lockVault() {
        NSApp.keyWindow?.makeFirstResponder(nil)
        clipboard.clearIfOwned()
        Task { await store.lock() }
    }

    func triggerSync() {
        guard store.phase.isUnlocked else { return }
        runAction {
            _ = try await self.store.sync(forceFullSync: false)
            self.showResultToast(self.localized("Vault synced"))
        }
    }

    func copyUsername(_ username: String, cipherID: String, showToast: Bool = true) {
        platformBridge.copySecret(username, lifetime: clipboardLifetime)
        if showToast { showResultToast(localized("Copied username")) }
        Task { await session.recordItemUse(id: cipherID) }
    }

    func copySelectedUsername() {
        guard store.phase.isUnlocked,
              let summary = selectedSummary,
              let username = summary.subtitle, !username.isEmpty else { return }
        copyUsername(username, cipherID: summary.id)
    }

    func copySelectedPassword() {
        guard store.phase.isUnlocked, let cipherID = vaultListModel.selectedCipherID else { return }
        copySecretWithRepromptSupport(
            cipherID: cipherID,
            reprompt: selectedSummary?.reprompt ?? 0,
            field: .password,
            toastMessage: localized("Copied password")
        )
    }

    func copySecretWithRepromptSupport(
        cipherID: String,
        reprompt: Int,
        field: SecretFieldKind,
        toastMessage: String
    ) {
        if reprompt != 0 {
            commandCoordinator.pendingRepromptAction = .copySecret(
                cipherID: cipherID,
                field: field,
                toastMessage: toastMessage
            )
            return
        }
        runAction {
            let detail = try await self.session.cipherDetail(id: cipherID)
            if let secret = field.extract(from: detail), !secret.isEmpty {
                self.platformBridge.copySecret(secret, lifetime: self.clipboardLifetime)
                await self.session.recordItemUse(id: cipherID)
                self.showResultToast(toastMessage)
            }
        }
    }

    func copyTOTP(cipherID: String, showToast: Bool = true) {
        Task {
            if let snapshot = try? await session.totpCode(cipherID: cipherID, at: Date()) {
                platformBridge.copySecret(snapshot.code, lifetime: clipboardLifetime)
                await session.recordItemUse(id: cipherID)
                if showToast { showResultToast(localized("Copied verification code")) }
            }
        }
    }

    func copySelectedTOTP() {
        guard store.phase.isUnlocked, let cipherID = vaultListModel.selectedCipherID else { return }
        copyTOTP(cipherID: cipherID)
    }

    func showResultToast(_ message: String) {
        toastCoordinator.show(message: message)
    }
}
