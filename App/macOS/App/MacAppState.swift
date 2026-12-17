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
    let generatorModel: GeneratorViewModel
    let timeoutCoordinator: SessionTimeoutCoordinator
    let activityAdapter: MacSystemActivityAdapter
    let globalHotKeyManager = MacGlobalHotKeyManager()

    @ObservationIgnored private var hasStarted = false

    var sidebarSelection: MacSidebarDestination? = .allItems
    var isSearchPresented = false
    var activeEditModel: ItemEditViewModel?
    var detailReloadToken = 0
    var editCommandTrigger = 0
    var infoCommandTrigger = 0

    var toastCoordinator: VaultToastCoordinator { store.toastCoordinator }
    var clipboardLifetime: TimeInterval? { store.clipboardLifetime }

    var selectedItem: VaultItemIndex? {
        guard let selectedID = store.selectedCipherID else { return nil }
        return store.item(for: selectedID)
    }

    init(compositionRoot: MacCompositionRoot) {
        let engine = compositionRoot.engine
        let store = VaultStore(engine: engine)

        self.compositionRoot = compositionRoot
        self.engine = engine
        self.store = store
        self.generatorModel = GeneratorViewModel(engine: engine)
        self.timeoutCoordinator = SessionTimeoutCoordinator(
            store: store,
            systemIdleSeconds: { MacSystemActivityAdapter.systemIdleSeconds() }
        )
        self.activityAdapter = MacSystemActivityAdapter(coordinator: self.timeoutCoordinator)
    }

    func startIfNeeded(appDelegate: OpenVaultAppDelegate) async {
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
    }

    func syncGlobalHotKeyRegistration() {
        if store.isUnlocked && store.policy.globalLockHotKeyEnabled {
            if !globalHotKeyManager.isRegistered {
                globalHotKeyManager.registerLockVaultHotKey { [weak self] in
                    guard let self, self.store.isUnlocked else { return }
                    Task { await self.store.lock() }
                }
            }
        } else {
            globalHotKeyManager.unregister()
        }
    }

    func handleContentGenerationChanged() {
        NSApp.keyWindow?.makeFirstResponder(nil)
        VaultClipboard.shared.clearIfOwned()
        globalHotKeyManager.unregister()

        activeEditModel?.clear()
        activeEditModel = nil
        isSearchPresented = false
        generatorModel.clear()
    }

    func handlePhaseChanged() async {
        syncGlobalHotKeyRegistration()
        switch store.phase {
        case .unlocked(let account):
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
            reason: String(localized: "Confirm your master password to edit this protected item.", bundle: .main)
        ) { [weak self] password in
            guard let self else { return }
            let detail = try await self.engine.cipherDetail(id: item.id, repromptPassword: password)
            self.beginEditing(cipher: detail, repromptPassword: password)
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

    @discardableResult
    func generateAndCopyPassword(showToast: Bool) -> Bool {
        guard store.isUnlocked,
              let generated = try? PasswordGenerator.generate(options: PasswordOptions(length: 20)) else {
            return false
        }
        if showToast {
            store.copyPlaintext(generated, label: String(localized: "Password", bundle: .main), isSensitive: true)
        } else {
            VaultClipboard.shared.copySecret(generated, lifetime: clipboardLifetime)
        }
        Task { _ = try? await engine.recordGeneratedPassword(generated) }
        return true
    }
}
