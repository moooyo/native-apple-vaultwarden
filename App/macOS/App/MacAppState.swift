import AppKit
import Observation
import OSLog
import SwiftUI
import VaultBase
import VaultCore
import VaultSSHAgent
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
    case send
    case archive
    case trash

    var isWorkspaceOnly: Bool {
        switch self {
        case .codes, .generator, .send: true
        default: false
        }
    }

    func localizedTitle(locale: Locale) -> String {
        switch self {
        case .allItems: String(localized: "All Items", bundle: .vaultUI, locale: locale)
        case .favorites: String(localized: "Pinned", bundle: .vaultUI, locale: locale)
        case .codes: String(localized: "Codes", bundle: .vaultUI, locale: locale)
        case .type(.login): String(localized: "Logins", bundle: .vaultUI, locale: locale)
        case .type(.secureNote): String(localized: "Secure Notes", bundle: .vaultUI, locale: locale)
        case .type(.card): String(localized: "Cards", bundle: .vaultUI, locale: locale)
        case .type(.identity): String(localized: "Identities", bundle: .vaultUI, locale: locale)
        case .type(.sshKey): String(localized: "SSH Keys", bundle: .vaultUI, locale: locale)
        case .folder: String(localized: "Folder", bundle: .vaultUI, locale: locale)
        case .unfiled: String(localized: "No Folder", bundle: .vaultUI, locale: locale)
        case .generator: String(localized: "Generator", bundle: .vaultUI, locale: locale)
        case .send: String(localized: "Send", bundle: .vaultUI, locale: locale)
        case .archive: String(localized: "Archive", bundle: .vaultUI, locale: locale)
        case .trash: String(localized: "Trash", bundle: .vaultUI, locale: locale)
        }
    }

    var title: LocalizedStringKey {
        switch self {
        case .allItems: "All Items"
        case .favorites: "Pinned"
        case .codes: "Codes"
        case .type(let cipherType): cipherType.pluralLocalizationKey
        case .folder: "Folder"
        case .unfiled: "No Folder"
        case .generator: "Generator"
        case .send: "Send"
        case .archive: "Archive"
        case .trash: "Trash"
        }
    }

    var searchPromptKey: LocalizedStringKey {
        switch self {
        case .allItems: "Search All Items"
        case .favorites: "Search Pinned"
        case .type(.login): "Search Logins"
        case .type(.card): "Search Cards"
        case .type(.identity): "Search Identities"
        case .type(.secureNote): "Search Secure Notes"
        case .type(.sshKey): "Search SSH Keys"
        case .folder: "Search Folder"
        case .unfiled: "Search No Folder"
        case .archive: "Search Archive"
        case .trash: "Search Trash"
        case .codes, .generator, .send: "Search"
        }
    }

    func vaultQuery(searchQuery: String, sortOrder: VaultSortOrder) -> VaultQuery {
        switch self {
        case .allItems:
            VaultQuery(scope: .active, searchQuery: searchQuery, sortOrder: sortOrder)
        case .favorites:
            VaultQuery(scope: .active, favoritesOnly: true, searchQuery: searchQuery, sortOrder: sortOrder)
        case .type(let cipherType):
            VaultQuery(scope: .active, type: cipherType, searchQuery: searchQuery, sortOrder: sortOrder)
        case .folder(let folderID):
            VaultQuery(scope: .active, folder: .folder(folderID), searchQuery: searchQuery, sortOrder: sortOrder)
        case .unfiled:
            VaultQuery(scope: .active, folder: .unfiled, searchQuery: searchQuery, sortOrder: sortOrder)
        case .archive:
            VaultQuery(scope: .archived, searchQuery: searchQuery, sortOrder: sortOrder)
        case .trash:
            VaultQuery(scope: .trashed, searchQuery: searchQuery, sortOrder: sortOrder)
        case .codes, .generator, .send:
            VaultQuery(scope: .active, searchQuery: searchQuery, sortOrder: sortOrder)
        }
    }
}

// MARK: - Unified macOS Composition Root & App State

@MainActor
@Observable
final class MacAppState {
    private static let logger = Logger(subsystem: "dev.moooyo.openvault.macos", category: "MacAppState")
    private static let deviceIdentifierKey = "dev.moooyo.openvault.macos.device-identifier"

    private(set) var database: VaultDatabase?
    private(set) var engine: VaultEngine?
    private(set) var store: VaultStore?
    private(set) var timeoutCoordinator: SessionTimeoutCoordinator?
    private(set) var activityAdapter: MacSystemActivityAdapter?
    let globalHotKeyManager = MacGlobalHotKeyManager()
    let activeWebsiteDetector = MacActiveWebsiteDetector()

    private(set) var bootstrapError: String?
    @ObservationIgnored private var isBootstrapping = false
    @ObservationIgnored private var isObservingStore = false
    @ObservationIgnored private var lastObservedGeneration: UInt64 = 0
    @ObservationIgnored private var lastObservedPhase: VaultStore.Phase = .signedOut
    @ObservationIgnored private var lastObservedHotKeyEnabled: Bool = false
    @ObservationIgnored private var lastObservedDetectWebsiteEnabled: Bool = true
    @ObservationIgnored private var initialSyncTask: Task<Void, Never>?
    @ObservationIgnored private var deferredEditTask: Task<Void, Never>?
    @ObservationIgnored private var preserveSelectionOnNextSidebarChange = false
    @ObservationIgnored private var isSendScreenMounted = false
    @ObservationIgnored private var pendingNewSendOnAppear = false
    @ObservationIgnored private var windowFocusObservers: [NSObjectProtocol] = []
    @ObservationIgnored private weak var observedKeyWindow: NSWindow?
    @ObservationIgnored private var keyWindowFirstResponderObservation: NSKeyValueObservation?
    @ObservationIgnored private var pendingFirstResponderRefresh = false
    @ObservationIgnored weak var mainWindow: NSWindow? {
        didSet { refreshWindowFocusState() }
    }

    private(set) var isMainWindowKey = false
    private(set) var isFirstResponderTextInput = false
    private(set) var hasAttachedWindowSheet = false

    var sidebarSelection: MacSidebarDestination? = .allItems
    var searchQuery: String = ""
    var isSearchPresented = false
    var editSheetToken: EditSheetToken?
    var isImportSheetPresented = false
    var isExportSheetPresented = false
    var infoCommandTrigger = 0
    var editCommandTrigger = 0
    var newSendCommandTrigger = 0
    var pendingAutoOpenEditCipherID: String?
    var pendingAutoOpenInfoCipherID: String?

    isolated deinit {
        stopObservingWindowFocus()
    }

    var hasModalSheetOpen: Bool {
        editSheetToken != nil
            || isImportSheetPresented
            || isExportSheetPresented
            || store?.pendingReprompt != nil
            || store?.activeDialog != nil
            || hasAttachedWindowSheet
            || !(mainWindow?.sheets.isEmpty ?? true)
    }

    var canRunMainWorkspaceItemCommand: Bool {
        guard store?.isUnlocked == true,
              isMainWindowKey,
              !hasModalSheetOpen,
              sidebarSelection?.isWorkspaceOnly != true else {
            return false
        }
        let liveKeyWindow = NSApp.keyWindow
        if let mainWindow, liveKeyWindow !== mainWindow {
            return false
        }
        if liveKeyWindow == nil {
            return false
        }
        if liveKeyWindow?.firstResponder is NSTextView || isFirstResponderTextInput {
            return false
        }
        return true
    }

    var currentQuery: VaultQuery {
        let dest = sidebarSelection ?? .allItems
        return dest.vaultQuery(searchQuery: searchQuery, sortOrder: store?.sortOrder ?? .nameAscending)
    }

    var selectedItem: VaultItemIndex? {
        guard let store, let selectedID = store.selectedCipherID else { return nil }
        return store.item(for: selectedID)
    }

    // MARK: - Bootstrap & Termination

    func bootstrapIfNeeded(appDelegate: OpenVaultAppDelegate) async {
        guard store == nil, !isBootstrapping else { return }
        isBootstrapping = true
        defer { isBootstrapping = false }

        do {
            let sshSocketPath = OpenVaultConstants.defaultSSHAgentSocketPath()
            let device = DeviceMetadata(
                type: DeviceMetadata.DeviceType.macOSDesktop,
                identifier: OpenVaultConstants.persistentDeviceIdentifier(key: Self.deviceIdentifierKey),
                name: Host.current().localizedName ?? "OpenVault macOS"
            )
            let result = try HostContainerBootstrap.bootstrap(
                device: device,
                appGroupID: OpenVaultConstants.configuredAppGroupID,
                failWhenConfiguredAppGroupUnavailable: true
            )
            let sshServer = SSHAgentServer(
                configuration: SSHAgentConfiguration(socketPath: sshSocketPath),
                database: result.database,
                engine: result.engine
            )
            await result.engine.setSSHAgentManager(sshServer)
            await result.engine.setAutoFillClipboardClearHandler { changeCount, lifetime in
                Task { @MainActor in
                    VaultClipboard.shared.trackExternalSecret(changeCount: changeCount, lifetime: lifetime)
                }
            }
            await result.engine.setAutoFillRecentDomainHandler { [weak self] domain in
                Task { @MainActor [weak self] in
                    self?.activeWebsiteDetector.recordAutoFillDomain(domain)
                }
            }

            let store = VaultStore(engine: result.engine)
            await sshServer.setApprovalHandler { [weak store] request in
                guard let store else { return SSHApprovalDecision(approved: false) }
                return await MacSSHApprovalCoordinator.shared.requestApproval(request, store: store)
            }
            await result.engine.restoreSSHAgentIfPersisted()

            let timeout = SessionTimeoutCoordinator(
                store: store,
                systemIdleSeconds: { MacSystemActivityAdapter.systemIdleSeconds() }
            )
            let activity = MacSystemActivityAdapter(coordinator: timeout)

            // Resolve persisted account, policy, and biometric availability before exposing
            // `store` to SwiftUI so the root router mounts directly in its real phase without
            // flashing `.signedOut` (LoginScreen) or bouncing the window size on launch.
            await store.bootstrap()
            if !store.isUnlocked {
                await result.engine.clearAutoFillHostSession()
            }

            self.database = result.database
            self.engine = result.engine
            self.store = store
            self.timeoutCoordinator = timeout
            self.activityAdapter = activity
            self.bootstrapError = nil

            appDelegate.activityAdapter = activity
            appDelegate.globalHotKeyManager = globalHotKeyManager
            appDelegate.onShutdownForTermination = { [weak self] in
                await self?.shutdownForTermination()
            }

            activity.start()
            activeWebsiteDetector.start()
            startObservingWindowFocus()
            startObservingStoreLifecycle()
            handlePhaseChanged()
            Self.logger.notice("OpenVault macOS composition root initialized.")
        } catch {
            Self.logger.error("OpenVault macOS bootstrap failed: \(error.localizedDescription, privacy: .public)")
            self.bootstrapError = error.localizedDescription
        }
    }

    func shutdownForTermination() async {
        isObservingStore = false
        stopObservingWindowFocus()
        activeWebsiteDetector.stop()
        initialSyncTask?.cancel()
        initialSyncTask = nil
        deferredEditTask?.cancel()
        deferredEditTask = nil
        MacSSHApprovalCoordinator.shared.cancelActivePrompt()
        VaultClipboard.shared.clearIfOwned()
        await engine?.lock()
        await engine?.stopAutoFillSessionBridgeForTeardown()
        await database?.closeConnection()
        await engine?.stopSSHAgentForTeardown()
    }

    private func startObservingWindowFocus() {
        guard windowFocusObservers.isEmpty else {
            refreshWindowFocusState()
            return
        }
        let center = NotificationCenter.default
        let names: [Notification.Name] = [
            NSWindow.didBecomeKeyNotification,
            NSWindow.didResignKeyNotification,
            NSWindow.willBeginSheetNotification,
            NSWindow.didEndSheetNotification,
            NSApplication.didBecomeActiveNotification,
            NSApplication.didResignActiveNotification,
        ]
        windowFocusObservers = names.map { name in
            center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.refreshWindowFocusState()
                }
            }
        }
        refreshWindowFocusState()
    }

    private func stopObservingWindowFocus() {
        for observer in windowFocusObservers {
            NotificationCenter.default.removeObserver(observer)
        }
        windowFocusObservers.removeAll()
        keyWindowFirstResponderObservation?.invalidate()
        keyWindowFirstResponderObservation = nil
        observedKeyWindow = nil
        pendingFirstResponderRefresh = false
    }

    func refreshWindowFocusState() {
        let keyWindow = NSApp.keyWindow
        observeFirstResponder(for: keyWindow)
        let mainIsKey: Bool
        if let keyWindow {
            if let mainWindow {
                mainIsKey = (keyWindow === mainWindow)
            } else {
                mainIsKey = keyWindow.identifier?.rawValue == "main"
                    || (!(keyWindow is NSPanel) && !keyWindow.isSheet)
            }
        } else {
            mainIsKey = false
        }
        if isMainWindowKey != mainIsKey {
            isMainWindowKey = mainIsKey
        }
        let attachedSheet = !(mainWindow?.sheets.isEmpty ?? true)
        if hasAttachedWindowSheet != attachedSheet {
            hasAttachedWindowSheet = attachedSheet
        }
        scheduleFirstResponderRefresh()
    }

    private func observeFirstResponder(for keyWindow: NSWindow?) {
        guard observedKeyWindow !== keyWindow else { return }
        keyWindowFirstResponderObservation?.invalidate()
        keyWindowFirstResponderObservation = nil
        observedKeyWindow = keyWindow
        guard let keyWindow else { return }
        keyWindowFirstResponderObservation = keyWindow.observe(\.firstResponder, options: [.new]) { [weak self] _, _ in
            Task { @MainActor [weak self] in
                self?.scheduleFirstResponderRefresh()
            }
        }
    }

    private func scheduleFirstResponderRefresh() {
        guard !pendingFirstResponderRefresh else { return }
        pendingFirstResponderRefresh = true
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.pendingFirstResponderRefresh = false
            let editing = NSApp.keyWindow?.firstResponder is NSTextView
            if self.isFirstResponderTextInput != editing {
                self.isFirstResponderTextInput = editing
            }
        }
    }

    /// Observes `VaultStore` session/policy transitions directly on `MacAppState` so clipboard clearing,
    /// global hotkey registration, and phase reconciliation continue working even when the main window is closed.
    private func startObservingStoreLifecycle() {
        guard !isObservingStore, let store else { return }
        isObservingStore = true
        lastObservedGeneration = store.contentGeneration
        lastObservedPhase = store.phase
        lastObservedHotKeyEnabled = store.policy.globalLockHotKeyEnabled
        lastObservedDetectWebsiteEnabled = store.policy.detectActiveWebsiteInMenuBar
        trackNextStoreLifecycleChange()
    }

    private func trackNextStoreLifecycleChange() {
        guard isObservingStore, let store else { return }
        withObservationTracking {
            _ = store.contentGeneration
            _ = store.phase
            _ = store.policy.globalLockHotKeyEnabled
            _ = store.policy.detectActiveWebsiteInMenuBar
        } onChange: { [weak self] in
            Task { @MainActor [weak self] in
                self?.processObservedStoreLifecycleChange()
            }
        }
    }

    private func processObservedStoreLifecycleChange() {
        guard isObservingStore, let store else { return }
        var currentGeneration = lastObservedGeneration
        var currentPhase = lastObservedPhase
        var currentHotKeyEnabled = lastObservedHotKeyEnabled
        var currentDetectWebsiteEnabled = lastObservedDetectWebsiteEnabled

        // Re-arm observation synchronously while reading the current snapshot so lock, sign-out,
        // or clipboard-clear transitions can never be dropped while async work is in flight.
        withObservationTracking {
            currentGeneration = store.contentGeneration
            currentPhase = store.phase
            currentHotKeyEnabled = store.policy.globalLockHotKeyEnabled
            currentDetectWebsiteEnabled = store.policy.detectActiveWebsiteInMenuBar
        } onChange: { [weak self] in
            Task { @MainActor [weak self] in
                self?.processObservedStoreLifecycleChange()
            }
        }

        if currentGeneration != lastObservedGeneration {
            lastObservedGeneration = currentGeneration
            handleContentGenerationChanged()
        }
        if currentHotKeyEnabled != lastObservedHotKeyEnabled {
            lastObservedHotKeyEnabled = currentHotKeyEnabled
            syncGlobalHotKeyRegistration()
        }
        if currentDetectWebsiteEnabled != lastObservedDetectWebsiteEnabled {
            lastObservedDetectWebsiteEnabled = currentDetectWebsiteEnabled
            if currentDetectWebsiteEnabled {
                activeWebsiteDetector.resetDismissedPermissionPrompts()
            } else {
                activeWebsiteDetector.clearRecentAutoFillHint()
            }
        }
        if currentPhase != lastObservedPhase {
            let sameUnlockedAccount: Bool = {
                if case (.unlocked(let oldAcc), .unlocked(let newAcc)) = (lastObservedPhase, currentPhase) {
                    return oldAcc.id == newAcc.id
                }
                return false
            }()
            lastObservedPhase = currentPhase
            if !sameUnlockedAccount {
                handlePhaseChanged()
            }
        }
    }

    // MARK: - State Reconciliation & Lifecycle

    func reconcileSidebarSelectionAfterVaultReload() {
        guard let store else { return }
        switch sidebarSelection {
        case .folder(let folderID):
            if !store.folders.contains(where: { $0.id == folderID }) {
                sidebarSelection = .allItems
            }
        case .unfiled:
            if store.unfiledCount == 0 {
                sidebarSelection = .allItems
            }
        default:
            break
        }
    }

    func syncGlobalHotKeyRegistration() {
        guard let store else { return }
        if store.isUnlocked && store.policy.globalLockHotKeyEnabled {
            if !globalHotKeyManager.isRegistered {
                let registered = globalHotKeyManager.registerLockVaultHotKey(
                    handler: { [weak self] in
                        guard let self, let store = self.store, store.isUnlocked else { return }
                        Task { await store.lock() }
                    },
                    onRegistrationChanged: { [weak self] isRegistered in
                        guard let self, let store = self.store else { return }
                        store.globalLockHotKeyConflict = store.isUnlocked
                            && store.policy.globalLockHotKeyEnabled
                            && !isRegistered
                    }
                )
                if !registered {
                    Self.logger.warning("Failed to register global lock vault hotkey (⇧⌘L); another app may already hold it.")
                }
            }
        } else {
            globalHotKeyManager.unregister()
        }
        store.globalLockHotKeyConflict = store.isUnlocked
            && store.policy.globalLockHotKeyEnabled
            && !globalHotKeyManager.isRegistered
    }

    func handleContentGenerationChanged() {
        if store?.isUnlocked != true {
            NSApp.keyWindow?.makeFirstResponder(nil)
            activeWebsiteDetector.clearRecentAutoFillHint()
        }
        VaultClipboard.shared.clearIfOwned()
        syncGlobalHotKeyRegistration()

        deferredEditTask?.cancel()
        deferredEditTask = nil
        editSheetToken?.viewModel.clear()
        editSheetToken = nil
        isImportSheetPresented = false
        isExportSheetPresented = false
        searchQuery = ""
        isSearchPresented = false
        pendingAutoOpenEditCipherID = nil
        pendingAutoOpenInfoCipherID = nil
        pendingNewSendOnAppear = false
        preserveSelectionOnNextSidebarChange = false
    }

    func handlePhaseChanged() {
        guard let store else { return }
        syncGlobalHotKeyRegistration()
        switch store.phase {
        case .unlocked(let account):
            if account.lastSyncDate == nil {
                initialSyncTask?.cancel()
                initialSyncTask = Task { @MainActor [weak store] in
                    guard let store, store.isUnlocked else { return }
                    _ = await store.sync(forceFullSync: false, isUserInitiated: false)
                }
            }
        case .locked:
            initialSyncTask?.cancel()
            initialSyncTask = nil
            activeWebsiteDetector.clearRecentAutoFillHint()
            globalHotKeyManager.unregister()
            store.globalLockHotKeyConflict = false
        case .signedOut:
            initialSyncTask?.cancel()
            initialSyncTask = nil
            activeWebsiteDetector.clearRecentAutoFillHint()
            sidebarSelection = .allItems
            searchQuery = ""
            globalHotKeyManager.unregister()
            store.globalLockHotKeyConflict = false
        }
    }

    // MARK: - Workspace Actions

    private func presentEditToken(_ makeToken: @escaping @MainActor (VaultStore) -> EditSheetToken) {
        guard let store, store.isUnlocked else { return }
        deferredEditTask?.cancel()
        deferredEditTask = nil
        editSheetToken?.viewModel.clear()
        editSheetToken = nil

        if store.pendingReprompt != nil {
            let startContentGeneration = store.contentGeneration
            // Defer modal presentation until `RepromptPasswordSheet` clears and finishes its
            // dismissal transition so `ItemEditSheet` is never dropped.
            deferredEditTask = Task { @MainActor [weak self, weak store] in
                while let store, store.pendingReprompt != nil, !Task.isCancelled {
                    try? await Task.sleep(for: .milliseconds(25))
                }
                guard !Task.isCancelled else { return }
                try? await Task.sleep(for: .milliseconds(150))
                guard let self,
                      let store,
                      !Task.isCancelled,
                      store.isUnlocked,
                      store.contentGeneration == startContentGeneration,
                      store.pendingReprompt == nil else { return }
                self.editSheetToken = makeToken(store)
                self.deferredEditTask = nil
            }
            return
        }

        editSheetToken = makeToken(store)
    }

    func beginCreatingNewItem() {
        var type: CipherType = .login
        var folderID: String?
        var favorite = false
        switch sidebarSelection {
        case .type(let selectedType): type = selectedType
        case .folder(let selectedFolderID): folderID = selectedFolderID
        case .favorites: favorite = true
        default: break
        }
        presentEditToken { store in
            EditSheetToken(viewModel: ItemEditViewModel(store: store, type: type, folderID: folderID, favorite: favorite))
        }
    }

    func beginEditing(cipher: PlaintextCipher, repromptPassword: String? = nil) {
        presentEditToken { store in
            EditSheetToken(viewModel: ItemEditViewModel(store: store, existing: cipher, repromptPassword: repromptPassword))
        }
    }

    func beginEditingItem(_ item: VaultItemIndex) {
        guard let store, item.isActive else { return }
        let alreadyPending = pendingAutoOpenEditCipherID == item.id
        pendingAutoOpenEditCipherID = item.id
        store.selectedCipherID = item.id
        if alreadyPending {
            editCommandTrigger &+= 1
        }
    }

    func beginShowingItemInfo(_ item: VaultItemIndex) {
        guard let store, item.isActive else { return }
        if store.selectedCipherID == item.id {
            pendingAutoOpenInfoCipherID = nil
            infoCommandTrigger &+= 1
        } else {
            pendingAutoOpenInfoCipherID = item.id
            store.selectedCipherID = item.id
        }
    }

    func clearPendingDetailCommands() {
        pendingAutoOpenEditCipherID = nil
        pendingAutoOpenInfoCipherID = nil
    }

    func beginCreatingNewSend() {
        guard store?.isUnlocked == true else { return }
        if isSendScreenMounted && sidebarSelection == .send {
            newSendCommandTrigger &+= 1
        } else {
            pendingNewSendOnAppear = true
            sidebarSelection = .send
        }
    }

    func setSendScreenMounted(_ mounted: Bool) {
        isSendScreenMounted = mounted
        if mounted, pendingNewSendOnAppear {
            pendingNewSendOnAppear = false
            Task { @MainActor [weak self] in
                guard let self, self.isSendScreenMounted, self.sidebarSelection == .send, self.store?.isUnlocked == true else {
                    return
                }
                self.newSendCommandTrigger &+= 1
            }
        }
    }

    func switchSidebarPreservingSelection(to destination: MacSidebarDestination) {
        if sidebarSelection != destination {
            preserveSelectionOnNextSidebarChange = true
            sidebarSelection = destination
        }
    }

    func consumePreserveSelectionOnSidebarChange() -> Bool {
        guard preserveSelectionOnNextSidebarChange else { return false }
        preserveSelectionOnNextSidebarChange = false
        return true
    }

    func selectClonedItem(_ cipherID: String) {
        if sidebarSelection == .archive || sidebarSelection == .favorites {
            switchSidebarPreservingSelection(to: .allItems)
        }
        store?.selectedCipherID = cipherID
    }

    func navigateToCipher(id cipherID: String) {
        guard let store, store.isUnlocked else { return }
        isSearchPresented = false
        searchQuery = ""
        switchSidebarPreservingSelection(to: .allItems)
        store.selectedCipherID = cipherID
    }

    func focusSearch() {
        guard store?.isUnlocked == true else { return }
        if sidebarSelection?.isWorkspaceOnly == true {
            sidebarSelection = .allItems
            isSearchPresented = true
        } else {
            presentVaultToolbarSearch()
        }
    }

    func focusSearchInCurrentView() {
        guard store?.isUnlocked == true else { return }
        switch sidebarSelection {
        case .codes, .send:
            let targetWindow = mainWindow ?? NSApp.keyWindow
            if let searchItem = targetWindow?.toolbar?.items.compactMap({ $0 as? NSSearchToolbarItem }).first {
                searchItem.beginSearchInteraction()
            }
        case .generator:
            break
        default:
            presentVaultToolbarSearch()
        }
    }

    func selectFirstDisplayedItem() {
        guard let store, store.isUnlocked, sidebarSelection?.isWorkspaceOnly != true else { return }
        let displayed = store.items(matching: currentQuery)
        if let first = displayed.first {
            store.selectedCipherID = first.id
        }
    }

    private func presentVaultToolbarSearch() {
        if isSearchPresented {
            isSearchPresented = false
            Task { @MainActor [weak self] in
                guard let self, self.store?.isUnlocked == true else { return }
                self.isSearchPresented = true
            }
        } else {
            isSearchPresented = true
        }
    }

    @discardableResult
    func generateAndCopyPassword(showToast: Bool) -> Bool {
        guard let store, let engine, store.isUnlocked,
              let generated = try? PasswordGenerator.generate(options: PasswordOptions(length: 20)) else {
            return false
        }
        store.copyPlaintext(
            generated,
            label: String(localized: "Password", bundle: .vaultUI),
            isSensitive: true,
            showToast: showToast
        )
        Task { _ = try? await engine.recordGeneratedPassword(generated, mode: "password") }
        return true
    }
}
