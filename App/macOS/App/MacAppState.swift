import AppKit
import Observation
import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - Sidebar Navigation Model

enum MacSidebarDestination: Hashable {
    case allItems
    case favorites
    case codes
    case type(CipherType)
    case folder(String)
    case unfiled
    case generator
    case sync
    case archive
    case trash

    var isWorkspaceOnly: Bool {
        switch self {
        case .codes, .generator, .sync: true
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
        case .generator: "Generator"
        case .sync: "Sync Status"
        case .archive: "Archive"
        case .trash: "Trash"
        }
    }
}

// MARK: - Store-First macOS App State

@MainActor
@Observable
final class MacAppState {
    let compositionRoot: MacCompositionRoot
    let engine: VaultEngine
    let store: VaultStore
    let clipboard: MacClipboard
    let platformBridge: MacPlatformBridge

    let loginModel: LoginViewModel
    let itemDetailModel: ItemDetailViewModel
    let generatorModel: GeneratorViewModel
    let timeoutCoordinator: SessionTimeoutCoordinator
    let activityAdapter: MacSystemActivityAdapter
    let globalHotKeyManager = MacGlobalHotKeyManager()

    @ObservationIgnored private var hasStarted = false
    @ObservationIgnored private var activeObserver: (any NSObjectProtocol)?

    var sidebarSelection: MacSidebarDestination? = .allItems
    var isSearchPresented = false
    var activeEditModel: ItemEditViewModel?
    var editCommandTrigger = 0
    var infoCommandTrigger = 0

    var toastCoordinator: VaultToastCoordinator { store.toastCoordinator }
    var localeOverride: Locale? { store.optionalLocaleOverride }
    var clipboardLifetime: TimeInterval? { store.clipboardLifetime }

    var pendingHeadlessPromptMessage: String? {
        let count = store.syncStatus.pendingHeadlessEvents
        guard count > 0 else { return nil }
        return localized("Unlock to upload \(count) staged Safari AutoFill update(s) to Vaultwarden.")
    }

    var selectedItem: VaultItemIndex? {
        guard let selectedID = store.selectedCipherID else { return nil }
        return store.item(for: selectedID)
    }

    init(compositionRoot: MacCompositionRoot) {
        let clipboard = MacClipboard()
        let engine = compositionRoot.engine
        let store = VaultStore(engine: engine)
        let bridge = MacPlatformBridge(clipboard: clipboard)

        self.compositionRoot = compositionRoot
        self.engine = engine
        self.store = store
        self.clipboard = clipboard
        self.platformBridge = bridge
        self.loginModel = LoginViewModel(store: store)
        self.itemDetailModel = ItemDetailViewModel(store: store)
        self.generatorModel = GeneratorViewModel(engine: engine)
        self.timeoutCoordinator = SessionTimeoutCoordinator(
            store: store,
            systemIdleSeconds: { MacSystemActivityAdapter.systemIdleSeconds() }
        )
        self.activityAdapter = MacSystemActivityAdapter(coordinator: self.timeoutCoordinator)

        bridge.localeProvider = { [weak self] in self?.localeOverride }
        bridge.contentGenerationProvider = { [weak self] in self?.store.contentGeneration ?? 0 }

        self.activeObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.drainHeadlessEventsOnForeground()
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
        await handlePhaseChanged()
    }

    func reconcileSidebarSelectionAfterVaultReload() {
        if case .folder(let folderID) = sidebarSelection,
           !store.folders.contains(where: { $0.id == folderID }) {
            sidebarSelection = .allItems
        }
        if let activeID = itemDetailModel.cipherID, store.item(for: activeID) == nil {
            itemDetailModel.clear()
        }
    }

    func syncGlobalHotKeyRegistration() {
        if store.isUnlocked && store.policy.globalLockHotKeyEnabled {
            if !globalHotKeyManager.isRegistered {
                globalHotKeyManager.registerLockVaultHotKey { [weak self] in
                    guard let self, self.store.isUnlocked else { return }
                    self.lockVault()
                }
            }
        } else {
            globalHotKeyManager.unregister()
        }
    }

    func handleContentGenerationChanged() {
        NSApp.keyWindow?.makeFirstResponder(nil)
        clipboard.clearIfOwned()
        platformBridge.cancelActiveFilePanel()
        globalHotKeyManager.unregister()

        activeEditModel?.clear()
        activeEditModel = nil
        isSearchPresented = false
        itemDetailModel.clear()
        generatorModel.clear()
    }

    func handlePhaseChanged() async {
        syncGlobalHotKeyRegistration()
        switch store.phase {
        case .unlocked(let account):
            let drained = await store.drainHeadlessEvents()
            if drained > 0 {
                toastCoordinator.show(message: localized("Uploaded \(drained) AutoFill update(s) to Vaultwarden."))
            }
            guard store.isUnlocked else { return }
            await applySidebarSelection(sidebarSelection ?? .allItems)
            if account.lastSyncDate == nil {
                _ = await store.sync(forceFullSync: false)
            }

        case .locked:
            globalHotKeyManager.unregister()

        case .signedOut:
            sidebarSelection = .allItems
            globalHotKeyManager.unregister()
        }
    }

    private func drainHeadlessEventsOnForeground() async {
        guard store.isUnlocked else {
            await store.refreshSyncStatus()
            return
        }
        let drained = await store.drainHeadlessEvents()
        if drained > 0 {
            toastCoordinator.show(message: localized("Uploaded \(drained) AutoFill update(s) to Vaultwarden."))
        }
    }

    func applySidebarSelection(_ destination: MacSidebarDestination) async {
        store.typeFilter = nil
        store.folderFilter = .all
        store.favoritesOnly = false

        switch destination {
        case .allItems:
            store.scope = .active
        case .favorites:
            store.scope = .active
            store.favoritesOnly = true
        case .type(let cipherType):
            store.scope = .active
            store.typeFilter = cipherType
        case .folder(let folderID):
            store.scope = .active
            store.folderFilter = .folder(folderID)
        case .unfiled:
            store.scope = .active
            store.folderFilter = .unfiled
        case .archive:
            store.scope = .archived
        case .trash:
            store.scope = .trashed
        case .codes:
            store.clearSelection()
        case .generator:
            store.clearSelection()
            await generatorModel.loadHistory()
        case .sync:
            store.clearSelection()
            await store.refreshSyncStatus()
        }
    }

    // MARK: - Workspace Actions

    func lockVault() {
        Task { await store.lock() }
    }

    func triggerSync() {
        Task { _ = await store.sync(forceFullSync: true) }
    }

    func beginCreatingNewItem() {
        guard store.isUnlocked else { return }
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
        activeEditModel = ItemEditViewModel(store: store, type: type, folderID: folderID, favorite: favorite)
    }

    func beginEditing(cipher: PlaintextCipher, repromptPassword: String? = nil) {
        activeEditModel?.clear()
        activeEditModel = ItemEditViewModel(store: store, existing: cipher, repromptPassword: repromptPassword)
    }

    func beginEditingItem(_ item: VaultItemIndex) {
        guard !item.isTrashed else { return }
        store.selectedCipherID = item.id
        store.runWithRepromptIfNeeded(
            reprompt: item.reprompt,
            reason: localized("Confirm your master password to edit this protected item.")
        ) { [weak self] password in
            guard let self else { return }
            let detail = try await self.engine.cipherDetail(id: item.id, repromptPassword: password)
            self.beginEditing(cipher: detail, repromptPassword: password)
        }
    }

    func beginCloningItem(_ item: VaultItemIndex) {
        store.clone(item: item) { [weak self] clonedID in
            self?.selectClonedItem(clonedID)
        }
    }

    func selectClonedItem(_ cipherID: String) {
        if sidebarSelection == .archive || sidebarSelection == .favorites {
            sidebarSelection = .allItems
        }
        store.selectedCipherID = cipherID
    }

    func dismissEditSheet() {
        activeEditModel?.clear()
        activeEditModel = nil
    }

    func navigateToCipher(id cipherID: String) {
        guard store.isUnlocked else { return }
        isSearchPresented = false
        sidebarSelection = .allItems
        store.resetFilters()
        store.selectedCipherID = cipherID
    }

    func focusSearch() {
        guard store.isUnlocked else { return }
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

    // MARK: - Copy Helpers (Unified Store + Reprompt)

    func copyUsername(_ username: String, cipherID: String, showToast: Bool = true) {
        if showToast {
            store.copyPlaintext(
                username,
                label: localized("Username"),
                cipherID: cipherID,
                isSensitive: false,
                platform: platformBridge
            )
        } else {
            platformBridge.copyPlaintext(username)
            Task { await engine.recordItemUse(cipherID: cipherID) }
        }
    }

    func copySelectedUsername() {
        guard let item = selectedItem, item.type == .login, let username = item.subtitle, !username.isEmpty else { return }
        copyUsername(username, cipherID: item.id)
    }

    func copyPassword(for item: VaultItemIndex) {
        store.copyPassword(for: item, platform: platformBridge)
    }

    func copySelectedPassword() {
        guard let item = selectedItem, item.type == .login else { return }
        copyPassword(for: item)
    }

    func copyTOTP(for item: VaultItemIndex) {
        store.copyTOTP(for: item, platform: platformBridge)
    }

    func copySelectedTOTP() {
        guard let item = selectedItem, item.hasValidTOTP else { return }
        copyTOTP(for: item)
    }

    @discardableResult
    func generateAndCopyPassword(showToast: Bool) -> Bool {
        guard store.isUnlocked,
              let generated = try? PasswordGenerator.generate(options: PasswordOptions(length: 20)) else {
            return false
        }
        if showToast {
            store.copyPlaintext(generated, label: localized("Password"), isSensitive: true, platform: platformBridge)
        } else {
            platformBridge.copySecret(generated, lifetime: clipboardLifetime)
        }
        Task { _ = try? await engine.recordGeneratedPassword(generated) }
        return true
    }

    // MARK: - Single Mutations

    func toggleSelectedFavorite() {
        guard let item = selectedItem, !item.isTrashed else { return }
        Task { await store.toggleFavorite(id: item.id) }
    }

    func archiveSelectedItem() {
        guard let item = selectedItem, !item.isTrashed else { return }
        Task {
            if item.isArchived {
                await store.unarchive(id: item.id)
            } else {
                await store.archive(id: item.id)
            }
        }
    }

    func trashSelectedItem() {
        guard let item = selectedItem, !item.isTrashed else { return }
        store.softDelete(item: item)
    }
}
