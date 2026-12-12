import AppKit
import AuthenticationServices
import Observation
import SwiftUI
import VaultCoreAPI
import VaultDesignSystem
import VaultGenerators
import VaultProtocol
import VaultSharedUI
import VaultTransfer
import VaultViewModels

// MARK: - App Delegate

@MainActor
final class OpenVaultAppDelegate: NSObject, NSApplicationDelegate {
    weak var clipboard: MacClipboard?
    weak var timeoutMonitor: MacSessionTimeoutMonitor?
    weak var globalHotKeyManager: MacGlobalHotKeyManager?

    func applicationWillTerminate(_ notification: Notification) {
        clipboard?.clearIfOwned()
        timeoutMonitor?.stop()
        globalHotKeyManager?.unregister()
    }
}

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
    case audit
    case sync
    case archive
    case trash

    var isWorkspaceOnly: Bool {
        switch self {
        case .codes, .send, .generator, .audit, .sync:
            return true
        case .allItems, .favorites, .type, .folder, .unfiled, .archive, .trash:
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
        case .send:
            return "Send"
        case .generator:
            return "Generator"
        case .audit:
            return "Audit"
        case .sync:
            return "Sync"
        case .archive:
            return "Archive"
        case .trash:
            return "Trash"
        }
    }
}

private extension CipherType {
    var macDisplayTitle: LocalizedStringKey {
        switch self {
        case .login:
            return "Logins"
        case .secureNote:
            return "Secure Notes"
        case .card:
            return "Cards"
        case .identity:
            return "Identities"
        case .sshKey:
            return "SSH Keys"
        }
    }

    var macSystemImage: String {
        switch self {
        case .login:
            return "key.fill"
        case .secureNote:
            return "note.text"
        case .card:
            return "creditcard.fill"
        case .identity:
            return "person.text.rectangle.fill"
        case .sshKey:
            return "terminal.fill"
        }
    }
}

private extension VaultSortOrder {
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
    let core: XPCVaultCoreClient
    let clipboard: MacClipboard
    let platformBridge: MacPlatformBridge
    let sshApprovalPresenter: MacSSHApprovalPresenter

    let sessionModel: AppSessionViewModel
    let loginModel: LoginViewModel
    let vaultListModel: VaultListViewModel
    let itemDetailModel: ItemDetailViewModel
    let codesModel: CodesViewModel
    let generatorModel: GeneratorViewModel
    let sendModel: SendWorkspaceViewModel
    let transferModel: TransferViewModel
    let auditModel: AuditViewModel
    let syncModel: SyncStatusViewModel
    let settingsModel: SettingsViewModel
    let timeoutMonitor: MacSessionTimeoutMonitor
    let globalHotKeyManager = MacGlobalHotKeyManager()

    private var cachedUnlockModel: UnlockViewModel?
    private var hasStarted: Bool = false
    private var autoSyncTask: Task<Void, Never>?
    private var lastAutoSyncedGeneration: UUID?

    // Shared UI command & sheet state driven from menu bar shortcuts and main workspace.
    var sidebarSelection: MacSidebarDestination? = .allItems
    var isSearchPresented: Bool = false
    var activeEditModel: ItemEditViewModel?
    var transferSheetMode: MacTransferSheetMode?
    var isPresentingNewFolderAlert: Bool = false
    var newFolderName: String = ""
    var renamingFolder: FolderSummary?
    var renameFolderName: String = ""
    var deletingFolder: FolderSummary?
    var archivedCount: Int { vaultListModel.archivedCount }
    var trashedCount: Int { vaultListModel.trashedCount }
    var resultToastMessage: String?
    var editCommandTrigger: Int = 0
    var infoCommandTrigger: Int = 0
    var createSendTrigger: Int = 0
    var recentActiveSummaries: [CipherSummary] = []

    private var resultToastTask: Task<Void, Never>?
    private var activeObserver: (any NSObjectProtocol)?

    init() {
        let clipboard = MacClipboard()
        let sshPresenter = MacSSHApprovalPresenter()
        let core = XPCVaultCoreClient { request in
            await sshPresenter.present(request)
        }
        sshPresenter.onUnlockWithMasterPassword = { accountID, password in
            _ = try await core.unlockWithMasterPassword(accountID: accountID, password: password)
        }
        sshPresenter.onUnlockWithBiometrics = { accountID, reason, externalizedContext in
            _ = try await core.unlockWithBiometrics(
                accountID: accountID,
                reason: reason,
                externalizedContext: externalizedContext
            )
        }
        let bridge = MacPlatformBridge(clipboard: clipboard)

        let sessionModel = AppSessionViewModel(core: core)
        let settingsModel = SettingsViewModel(core: core)

        self.core = core
        self.clipboard = clipboard
        self.platformBridge = bridge
        self.sshApprovalPresenter = sshPresenter

        self.sessionModel = sessionModel
        self.loginModel = LoginViewModel(core: core)
        self.vaultListModel = VaultListViewModel(core: core)
        self.itemDetailModel = ItemDetailViewModel(core: core)
        self.codesModel = CodesViewModel(core: core)
        self.generatorModel = GeneratorViewModel(core: core)
        self.sendModel = SendWorkspaceViewModel(core: core)
        self.transferModel = TransferViewModel(core: core)
        self.auditModel = AuditViewModel(core: core)
        self.syncModel = SyncStatusViewModel(core: core)
        self.settingsModel = settingsModel

        self.timeoutMonitor = MacSessionTimeoutMonitor(
            sessionModel: sessionModel,
            settingsModel: settingsModel,
            onBeforeTimeoutAction: {
                clipboard.clearIfOwned()
                NSApp.keyWindow?.makeFirstResponder(nil)
            }
        )
        sshPresenter.localeProvider = { [weak self] in self?.localeOverride }
        sessionModel.onContentGenerationRotated = { [weak self] in
            self?.handleContentGenerationChanged()
        }
        settingsModel.onAutoLockPolicyChanged = { [weak self] _ in
            self?.timeoutMonitor.notePolicyChanged()
        }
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

    private func drainAutoFillHandoffsOnForeground() async {
        guard case .unlocked(let account) = sessionModel.phase else { return }
        let drained = (try? await core.drainPasskeyHandoffs(accountID: account.id)) ?? 0
        if drained > 0 {
            await applySidebarSelection(
                sidebarSelection ?? .allItems,
                accountID: account.id,
                forceReload: true
            )
            await refreshRecentActiveSummaries(accountID: account.id)
        }
    }

    var localeOverride: Locale? {
        switch settingsModel.language {
        case .system:
            return nil
        case .english:
            return Locale(identifier: "en")
        case .simplifiedChinese:
            return Locale(identifier: "zh-Hans")
        }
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
        switch kind {
        case .archived(_, let name):
            return localized("Archived \"\(name)\"")
        case .unarchived(_, let name):
            return localized("Unarchived \"\(name)\"")
        case .trashed(_, let name):
            return localized("Moved \"\(name)\" to Trash")
        case .restored(_, let name):
            return localized("Restored \"\(name)\"")
        }
    }

    func startIfNeeded(appDelegate: OpenVaultAppDelegate) async {
        appDelegate.clipboard = clipboard
        appDelegate.timeoutMonitor = timeoutMonitor
        appDelegate.globalHotKeyManager = globalHotKeyManager

        guard !hasStarted else { return }
        hasStarted = true

        timeoutMonitor.start()
        globalHotKeyManager.registerLockVaultHotKey { [weak self] in
            guard let self, self.sessionModel.phase.isUnlocked else { return }
            self.lockVault()
        }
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

        cachedUnlockModel = nil
        autoSyncTask?.cancel()
        autoSyncTask = nil
        lastAutoSyncedGeneration = nil
        activeEditModel = nil
        transferSheetMode = nil
        isPresentingNewFolderAlert = false
        renamingFolder = nil
        deletingFolder = nil
        isSearchPresented = false
        resultToastTask?.cancel()
        resultToastMessage = nil
        recentActiveSummaries = []

        vaultListModel.clear()
        itemDetailModel.clear()
        codesModel.clear()
        generatorModel.clear()
        sendModel.clear()
        transferModel.clear()
        auditModel.clear()
        syncModel.clear()
    }

    func handlePhaseChanged() async {
        switch sessionModel.phase {
        case .unlocked(let account):
            timeoutMonitor.noteUnlocked(accountID: account.id)
            await settingsModel.loadStatus(for: account)
            await applySidebarSelection(sidebarSelection ?? .allItems, accountID: account.id)
            await refreshRecentActiveSummaries(accountID: account.id)
            await syncModel.loadOutbox(accountID: account.id)
            _ = try? await core.drainPasskeyHandoffs(accountID: account.id)
            scheduleAutoSyncIfNeeded(for: account)

        case .locked(let account):
            autoSyncTask?.cancel()
            autoSyncTask = nil
            lastAutoSyncedGeneration = nil
            _ = unlockViewModel(for: account)
            await settingsModel.loadStatus(for: account)

        case .signedOut, .loading:
            autoSyncTask?.cancel()
            autoSyncTask = nil
            lastAutoSyncedGeneration = nil
            cachedUnlockModel = nil
            await settingsModel.loadStatus(for: nil)
        }
    }

    private func scheduleAutoSyncIfNeeded(for account: AccountInfo) {
        let generation = sessionModel.contentGeneration
        guard lastAutoSyncedGeneration != generation else { return }
        lastAutoSyncedGeneration = generation
        autoSyncTask?.cancel()

        let forceFullSync = (account.lastSyncedAt == nil)
        let accountID = account.id
        autoSyncTask = Task { [weak self] in
            guard let self else { return }
            let outcome = await self.syncModel.syncIfNeeded(
                accountID: accountID,
                forceFullSync: forceFullSync
            )
            guard !Task.isCancelled,
                  outcome != nil,
                  case .unlocked(let current) = self.sessionModel.phase,
                  current.id == accountID else {
                return
            }
            await self.applySidebarSelection(
                self.sidebarSelection ?? .allItems,
                accountID: accountID,
                forceReload: true
            )
            await self.refreshRecentActiveSummaries(accountID: accountID)
            _ = try? await self.core.drainPasskeyHandoffs(accountID: accountID)
        }
    }

    func refreshHiddenCounts(accountID: String) async {
        // Hidden-scope counts are delivered with every VaultSnapshot; only fetch if no snapshot is loaded yet.
        if !vaultListModel.hasLoadedSnapshot(accountID: accountID, scope: vaultListModel.scope) {
            await vaultListModel.load(accountID: accountID)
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
            favoritesOnly: Bool = false
        ) async {
            vaultListModel.applyFilters(
                scope: scope,
                typeFilter: typeFilter,
                folderFilter: folderFilter,
                unfiledOnly: unfiledOnly,
                favoritesOnly: favoritesOnly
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

        case .archive:
            await syncList(scope: .archived)

        case .trash:
            await syncList(scope: .trashed)

        case .codes:
            vaultListModel.selectedCipherID = nil
            if forceReload || !vaultListModel.hasLoadedSnapshot(accountID: accountID, scope: .active) {
                await vaultListModel.load(accountID: accountID)
            }
            await codesModel.load(accountID: accountID)

        case .send:
            vaultListModel.selectedCipherID = nil
            await sendModel.load(accountID: accountID)

        case .generator:
            vaultListModel.selectedCipherID = nil
            await generatorModel.loadHistory(accountID: accountID)

        case .audit:
            vaultListModel.selectedCipherID = nil

        case .sync:
            vaultListModel.selectedCipherID = nil
            await syncModel.loadOutbox(accountID: accountID)
        }
    }

    // MARK: - Command Actions (§7.13)

    func beginCreatingNewItem() {
        guard case .unlocked = sessionModel.phase else { return }
        let defaultType: CipherType
        let defaultFolderID: String?

        switch sidebarSelection {
        case .type(let type):
            defaultType = type
            defaultFolderID = nil
        case .folder(let folderID):
            defaultType = .login
            defaultFolderID = folderID
        default:
            defaultType = .login
            defaultFolderID = nil
        }

        activeEditModel = ItemEditViewModel(
            core: core,
            type: defaultType,
            folderID: defaultFolderID
        )
    }

    func beginEditing(cipher: PlaintextCipher) {
        activeEditModel = ItemEditViewModel(core: core, existing: cipher)
    }

    func focusSearch() {
        guard case .unlocked = sessionModel.phase else { return }
        if sidebarSelection?.isWorkspaceOnly == true {
            sidebarSelection = .allItems
        }
        isSearchPresented = true
    }

    func lockVault() {
        Task {
            clipboard.clearIfOwned()
            NSApp.keyWindow?.makeFirstResponder(nil)
            await sessionModel.lockAll()
        }
    }

    func triggerSync() {
        guard case .unlocked(let account) = sessionModel.phase else { return }
        Task {
            do {
                _ = try await syncModel.sync(accountID: account.id, forceFullSync: false)
                await vaultListModel.load(accountID: account.id)
                await refreshRecentActiveSummaries(accountID: account.id)
                if sidebarSelection == .codes {
                    await codesModel.load(accountID: account.id)
                }
                showResultToast(localized("Synced"))
            } catch {
                showResultToast(error.localizedDescription)
            }
        }
    }

    func copySelectedUsername() {
        guard case .unlocked(let account) = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        Task {
            if let detail = try? await core.cipherDetail(accountID: account.id, cipherID: cipherID),
               let username = detail.login?.username, !username.isEmpty {
                platformBridge.copyPlaintext(username)
                try? await core.recordUse(accountID: account.id, cipherID: cipherID, context: "command.username")
                showResultToast(localized("Copied username"))
            }
        }
    }

    func copySelectedPassword() {
        guard case .unlocked(let account) = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        Task {
            if let password = try? await core.revealSecret(
                accountID: account.id,
                cipherID: cipherID,
                field: .password
            ) {
                platformBridge.copySecret(password, lifetime: settingsModel.clipboardLifetime.timeInterval)
                try? await core.recordUse(accountID: account.id, cipherID: cipherID, context: "command.password")
                showResultToast(localized("Copied password"))
            }
        }
    }

    func copySelectedTOTP() {
        guard case .unlocked(let account) = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        Task {
            if let snapshot = try? await core.totpCode(accountID: account.id, cipherID: cipherID, at: Date()) {
                platformBridge.copySecret(snapshot.code, lifetime: settingsModel.clipboardLifetime.timeInterval)
                try? await core.recordUse(accountID: account.id, cipherID: cipherID, context: "command.totp")
                showResultToast(localized("Copied verification code"))
            }
        }
    }

    func trashSelectedItem() {
        guard case .unlocked(let account) = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        Task {
            do {
                try await vaultListModel.trashCipher(accountID: account.id, cipherID: cipherID)
                await refreshRecentActiveSummaries(accountID: account.id)
                itemDetailModel.clear()
            } catch {
                showResultToast(error.localizedDescription)
            }
        }
    }

    func refreshRecentActiveSummaries(accountID: String) async {
        if vaultListModel.hasLoadedSnapshot(accountID: accountID, scope: .active) {
            recentActiveSummaries = vaultListModel.recentActiveSummaries
            return
        }
        if let active = try? await core.vaultSnapshot(accountID: accountID, scope: .active) {
            recentActiveSummaries = active.summaries
                .sorted { lhs, rhs in
                    if lhs.revisionDate != rhs.revisionDate {
                        return lhs.revisionDate > rhs.revisionDate
                    }
                    return lhs.name.localizedStandardCompare(rhs.name) == .orderedAscending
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
                await refreshRecentActiveSummaries(accountID: account.id)
                itemDetailModel.clear()
            } catch {
                showResultToast(error.localizedDescription)
            }
        }
    }

    func showResultToast(_ message: String) {
        resultToastTask?.cancel()
        vaultListModel.dismissUndoBanner()
        resultToastMessage = message
        resultToastTask = Task {
            try? await Task.sleep(for: VaultMotion.resultToastDuration)
            guard !Task.isCancelled else { return }
            if resultToastMessage == message {
                resultToastMessage = nil
            }
        }
    }
}

// MARK: - App Entry Point

@main
struct OpenVaultMacApp: App {
    @NSApplicationDelegateAdaptor(OpenVaultAppDelegate.self) private var appDelegate
    @State private var appState = MacAppState()

    var body: some Scene {
        WindowGroup("OpenVault", id: "main") {
            MacRootSceneView(appState: appState)
                .environment(\.platformBridge, appState.platformBridge)
                .modifier(OptionalLocaleModifier(locale: appState.localeOverride))
                .task {
                    await appState.startIfNeeded(appDelegate: appDelegate)
                }
        }
        .defaultSize(width: 1280, height: 800)
        .commands {
            OpenVaultCommands(appState: appState)
        }

        Settings {
            MacSettingsSceneView(appState: appState)
                .environment(\.platformBridge, appState.platformBridge)
                .modifier(OptionalLocaleModifier(locale: appState.localeOverride))
        }

        MenuBarExtra(
            "OpenVault",
            image: "OpenVaultMenuBar",
            isInserted: Binding(
                get: { appState.settingsModel.showInMenuBar },
                set: { appState.settingsModel.showInMenuBar = $0 }
            )
        ) {
            MacMenuBarPopoverView(appState: appState)
                .environment(\.platformBridge, appState.platformBridge)
                .modifier(OptionalLocaleModifier(locale: appState.localeOverride))
        }
        .menuBarExtraStyle(.window)
    }
}

// MARK: - Optional Locale Modifier

private struct OptionalLocaleModifier: ViewModifier {
    let locale: Locale?

    func body(content: Content) -> some View {
        if let locale {
            content.environment(\.locale, locale)
        } else {
            content
        }
    }
}

// MARK: - Complete Menu Commands (§7.13)

private struct OpenVaultCommands: Commands {
    let appState: MacAppState

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("New Item") {
                appState.beginCreatingNewItem()
            }
            .keyboardShortcut("n", modifiers: .command)
            .disabled(!appState.sessionModel.phase.isUnlocked)

            Button("New Folder") {
                appState.newFolderName = ""
                appState.isPresentingNewFolderAlert = true
            }
            .keyboardShortcut("n", modifiers: [.shift, .command])
            .disabled(!appState.sessionModel.phase.isUnlocked)

            Button("New Send") {
                appState.sidebarSelection = .send
                appState.createSendTrigger &+= 1
            }
            .disabled(!appState.sessionModel.phase.isUnlocked)

            Divider()

            Button("Import…") {
                appState.transferSheetMode = .importVault
            }
            .disabled(!appState.sessionModel.phase.isUnlocked)

            Button("Export…") {
                appState.transferSheetMode = .exportVault
            }
            .disabled(!appState.sessionModel.phase.isUnlocked)
        }

        CommandMenu("Vault") {
            Button("Sync Vault") {
                appState.triggerSync()
            }
            .keyboardShortcut("r", modifiers: .command)
            .disabled(!appState.sessionModel.phase.isUnlocked)

            Button("Search Vault") {
                appState.focusSearch()
            }
            .keyboardShortcut("k", modifiers: .command)
            .disabled(!appState.sessionModel.phase.isUnlocked)

            Button("Vault Audit") {
                appState.sidebarSelection = .audit
            }
            .disabled(!appState.sessionModel.phase.isUnlocked)

            Divider()

            let isTrashSelection = appState.sidebarSelection == .trash

            Button("Edit") {
                appState.editCommandTrigger &+= 1
            }
            .keyboardShortcut("e", modifiers: .command)
            .disabled(!appState.sessionModel.phase.isUnlocked || appState.vaultListModel.selectedCipherID == nil || isTrashSelection)

            Button("Item Info") {
                appState.infoCommandTrigger &+= 1
            }
            .keyboardShortcut("i", modifiers: .command)
            .disabled(!appState.sessionModel.phase.isUnlocked || appState.vaultListModel.selectedCipherID == nil)

            Divider()

            Button("Copy Username") {
                appState.copySelectedUsername()
            }
            .keyboardShortcut("u", modifiers: [.shift, .command])
            .disabled(!appState.sessionModel.phase.isUnlocked || appState.vaultListModel.selectedCipherID == nil)

            Button("Copy Password") {
                appState.copySelectedPassword()
            }
            .keyboardShortcut("c", modifiers: [.shift, .command])
            .disabled(!appState.sessionModel.phase.isUnlocked || appState.vaultListModel.selectedCipherID == nil)

            Button("Copy Verification Code") {
                appState.copySelectedTOTP()
            }
            .keyboardShortcut("c", modifiers: [.option, .command])
            .disabled(!appState.sessionModel.phase.isUnlocked || appState.vaultListModel.selectedCipherID == nil)

            Button("Generate & Copy Password") {
                guard case .unlocked(let account) = appState.sessionModel.phase else { return }
                appState.generatorModel.mode = .password
                let generated = appState.generatorModel.generate()
                guard !generated.isEmpty else { return }
                appState.platformBridge.copySecret(
                    generated,
                    lifetime: appState.settingsModel.clipboardLifetime.timeInterval
                )
                appState.showResultToast(appState.localized("Copied generated password"))
                Task {
                    await appState.generatorModel.recordSecret(generated, accountID: account.id)
                }
            }
            .keyboardShortcut("g", modifiers: [.option, .command])
            .disabled(!appState.sessionModel.phase.isUnlocked)

            Divider()

            Button("Archive") {
                appState.archiveSelectedItem()
            }
            .disabled(!appState.sessionModel.phase.isUnlocked || appState.vaultListModel.selectedCipherID == nil || isTrashSelection)

            Button("Move to Trash", role: .destructive) {
                appState.trashSelectedItem()
            }
            .disabled(!appState.sessionModel.phase.isUnlocked || appState.vaultListModel.selectedCipherID == nil || isTrashSelection)

            Divider()

            Button("Lock Vault") {
                appState.lockVault()
            }
            .keyboardShortcut("l", modifiers: .command)
            .disabled(!appState.sessionModel.phase.isUnlocked)
        }
    }
}

// MARK: - Root Scene Switching (Interruptible Frosted Transition §3.5)

private struct MacRootSceneView: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.controlActiveState) private var controlActiveState
    @Bindable var appState: MacAppState

    @State private var displayedPhase: SessionPhase?
    @State private var unlockDelayTask: Task<Void, Never>?
    @State private var isFrostingForLock: Bool = false
    @State private var workspaceRenderID: Int = 0
    @State private var animateWorkspaceEntrance: Bool = true

    private var activePhase: SessionPhase {
        displayedPhase ?? appState.sessionModel.phase
    }

    private var windowChromeMode: MacRootWindowChromeMode {
        switch activePhase {
        case .loading:
            return .loading
        case .signedOut:
            return .compactLogin
        case .locked, .unlocked:
            return .mainWorkspace
        }
    }

    var body: some View {
        ZStack {
            switch activePhase {
            case .loading:
                VStack(spacing: VaultTokens.Spacing.md) {
                    OpenVaultAppIconTile(size: 64)
                    ProgressView("Loading OpenVault…")
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .transition(.opacity)

            case .signedOut:
                LoginScreen(
                    viewModel: appState.loginModel,
                    onAuthenticated: {
                        Task {
                            await appState.sessionModel.refreshAccounts()
                        }
                    }
                )
                .frame(width: 560, height: 500)
                .transition(.opacity)

            case .locked(let account):
                // Full-bleed frosted skeleton stays stationary while only the foreground lock controls
                // scale down (0.96) and fade on unlock (§3.5). Under Reduce Transparency, render an
                // opaque window backdrop instead of a translucent blur scrim.
                ZStack {
                    if reduceTransparency {
                        Color(nsColor: .windowBackgroundColor)
                            .ignoresSafeArea()
                    } else {
                        VaultSkeletonBackdrop()
                            .blur(radius: 12)
                            .scaleEffect(reduceMotion ? 1.0 : 1.015)

                        Color(nsColor: .windowBackgroundColor)
                            .opacity(0.46)
                            .ignoresSafeArea()
                    }
                }
                .zIndex(1)
                .transition(.opacity)

                UnlockScreen(
                    viewModel: appState.unlockViewModel(for: account),
                    showsFrostedBackdrop: false,
                    onSignOut: {
                        Task {
                            await appState.sessionModel.signOut(accountID: account.id)
                        }
                    }
                )
                .frame(minWidth: 720, minHeight: 540)
                .zIndex(2)
                .transition(VaultMotion.macLockOverlayTransition(reduceMotion: reduceMotion))

            case .unlocked(let account):
                ZStack {
                    MacMainWorkspaceView(
                        appState: appState,
                        account: account,
                        isFrostingForLock: isFrostingForLock,
                        animateEntrance: animateWorkspaceEntrance
                    )
                    .id(workspaceRenderID)
                    .accessibilityHidden(isFrostingForLock)

                    if isFrostingForLock {
                        // Swap to pure-shape frosted skeleton within 0.16s so cleared empty lists
                        // are never visible during the lock transition (§3.5).
                        ZStack {
                            if reduceTransparency {
                                Color(nsColor: .windowBackgroundColor)
                                    .ignoresSafeArea()
                            } else {
                                VaultSkeletonBackdrop()
                                    .blur(radius: 12)
                                Color(nsColor: .windowBackgroundColor)
                                    .opacity(0.46)
                                    .ignoresSafeArea()
                            }
                        }
                        .transition(.opacity)
                    }
                }
                .zIndex(1)
                .transition(.opacity)
            }
        }
        .background(
            MacRootWindowChromeController(mode: windowChromeMode)
                .allowsHitTesting(false)
        )
        .onAppear {
            if displayedPhase == nil {
                displayedPhase = appState.sessionModel.phase
            }
        }
        .onChange(of: appState.sessionModel.phase) { oldPhase, newPhase in
            unlockDelayTask?.cancel()
            let animateTransition = (controlActiveState == .key)
            switch (oldPhase, newPhase) {
            case (.locked, .unlocked):
                isFrostingForLock = false
                workspaceRenderID &+= 1
                animateWorkspaceEntrance = animateTransition && !reduceMotion
                if reduceMotion || !animateTransition {
                    displayedPhase = newPhase
                } else {
                    // Hold 0.14s so the lock badge shackle swings open before frosted content reveals (§3.5).
                    unlockDelayTask = Task { @MainActor in
                        try? await Task.sleep(for: VaultMotion.unlockExitDelay)
                        guard !Task.isCancelled else { return }
                        withAnimation(VaultMotion.macFrost(isLocked: false, reduceMotion: reduceMotion)) {
                            displayedPhase = newPhase
                        }
                    }
                }
            case (.unlocked, .locked):
                // If ⌘L arrived mid-unlock-beat while lock screen is still displayed, stay locked immediately (§3.5).
                if case .locked = displayedPhase {
                    isFrostingForLock = false
                    displayedPhase = newPhase
                } else if reduceMotion || !animateTransition {
                    // Background auto-lock swaps directly without animation (§3.5).
                    isFrostingForLock = false
                    displayedPhase = newPhase
                } else {
                    // Foreground lock: frost workspace blur 0 -> 12 and swap to skeleton within 0.16s before fading in UnlockScreen (§3.5).
                    withAnimation(VaultMotion.macFrost(isLocked: true, reduceMotion: reduceMotion)) {
                        isFrostingForLock = true
                    }
                    unlockDelayTask = Task { @MainActor in
                        try? await Task.sleep(for: .milliseconds(160))
                        guard !Task.isCancelled else { return }
                        withAnimation(VaultMotion.macFrost(isLocked: true, reduceMotion: reduceMotion)) {
                            displayedPhase = newPhase
                        }
                        isFrostingForLock = false
                    }
                }
            default:
                isFrostingForLock = false
                if newPhase.isUnlocked {
                    workspaceRenderID &+= 1
                    animateWorkspaceEntrance = animateTransition && !reduceMotion
                }
                if animateTransition {
                    withAnimation(VaultMotion.macFrost(isLocked: !newPhase.isUnlocked, reduceMotion: reduceMotion)) {
                        displayedPhase = newPhase
                    }
                } else {
                    displayedPhase = newPhase
                }
            }
            Task {
                await appState.handlePhaseChanged()
            }
        }
        .onChange(of: appState.sessionModel.vaultChangeRevision) { _, _ in
            guard case .unlocked(let account) = appState.sessionModel.phase else { return }
            Task {
                await appState.vaultListModel.load(accountID: account.id)
                await appState.refreshRecentActiveSummaries(accountID: account.id)
                if appState.sidebarSelection == .codes {
                    await appState.codesModel.load(accountID: account.id)
                }
                await appState.syncModel.loadOutbox(accountID: account.id)
            }
        }
    }
}

// MARK: - 3-Column Native macOS Workspace (§7.4)

private struct MacMainWorkspaceView: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.layoutDirection) private var layoutDirection
    @Bindable var appState: MacAppState
    let account: AccountInfo
    var isFrostingForLock: Bool = false
    var animateEntrance: Bool = true

    @State private var columnVisibility: NavigationSplitViewVisibility = .all
    @State private var hasEntered: Bool = false
    @State private var isConfirmingEmptyTrash: Bool = false
    @State private var pendingPermanentDeleteID: String?

    var body: some View {
        let isWorkspaceOnly = appState.sidebarSelection?.isWorkspaceOnly == true
        let isBlurred = (!hasEntered || isFrostingForLock) && !reduceMotion && !reduceTransparency
        let showFrostScrim = !hasEntered || isFrostingForLock
        let sidebarEntryOffset: CGFloat = layoutDirection == .rightToLeft ? 18 : -18
        @Bindable var vaultListModel = appState.vaultListModel

        Group {
            if isWorkspaceOnly {
                NavigationSplitView(columnVisibility: $columnVisibility) {
                    MacSidebarColumnView(appState: appState, account: account)
                        .navigationSplitViewColumnWidth(min: 232, ideal: 260, max: 310)
                        .offset(x: (hasEntered || reduceMotion) ? 0 : sidebarEntryOffset)
                        .opacity(hasEntered ? 1 : 0)
                        .animation(
                            VaultMotion.smooth(reduceMotion: reduceMotion, duration: VaultMotion.macColumnEnterDuration),
                            value: hasEntered
                        )
                } detail: {
                    MacVaultDetailColumnView(
                        appState: appState,
                        account: account,
                        pendingPermanentDeleteID: $pendingPermanentDeleteID
                    )
                        .navigationSplitViewColumnWidth(min: 540, ideal: 960)
                        .offset(y: (hasEntered || reduceMotion) ? 0 : 10)
                        .opacity(hasEntered ? 1 : 0)
                        .animation(
                            VaultMotion.smooth(reduceMotion: reduceMotion, duration: VaultMotion.macColumnEnterDuration)
                                .delay(reduceMotion ? 0 : VaultMotion.macColumnStaggerStep),
                            value: hasEntered
                        )
                }
            } else {
                NavigationSplitView(columnVisibility: $columnVisibility) {
                    MacSidebarColumnView(appState: appState, account: account)
                        .navigationSplitViewColumnWidth(min: 232, ideal: 260, max: 310)
                        .offset(x: (hasEntered || reduceMotion) ? 0 : sidebarEntryOffset)
                        .opacity(hasEntered ? 1 : 0)
                        .animation(
                            VaultMotion.smooth(reduceMotion: reduceMotion, duration: VaultMotion.macColumnEnterDuration),
                            value: hasEntered
                        )
                } content: {
                    MacVaultListColumnView(
                        appState: appState,
                        account: account,
                        isConfirmingEmptyTrash: $isConfirmingEmptyTrash,
                        pendingPermanentDeleteID: $pendingPermanentDeleteID
                    )
                        .navigationSplitViewColumnWidth(min: 270, ideal: 300, max: 420)
                        .offset(y: (hasEntered || reduceMotion) ? 0 : 10)
                        .opacity(hasEntered ? 1 : 0)
                        .animation(
                            VaultMotion.smooth(reduceMotion: reduceMotion, duration: VaultMotion.macColumnEnterDuration)
                                .delay(reduceMotion ? 0 : VaultMotion.macColumnStaggerStep),
                            value: hasEntered
                        )
                } detail: {
                    MacVaultDetailColumnView(
                        appState: appState,
                        account: account,
                        pendingPermanentDeleteID: $pendingPermanentDeleteID
                    )
                        .navigationSplitViewColumnWidth(min: 420, ideal: 620)
                        .searchable(
                            text: $vaultListModel.searchQuery,
                            isPresented: $appState.isSearchPresented,
                            placement: .toolbar,
                            prompt: Text("Search")
                        )
                        .offset(y: (hasEntered || reduceMotion) ? 0 : 10)
                        .opacity(hasEntered ? 1 : 0)
                        .animation(
                            VaultMotion.smooth(reduceMotion: reduceMotion, duration: VaultMotion.macColumnEnterDuration)
                                .delay(reduceMotion ? 0 : VaultMotion.macColumnStaggerStep * 2),
                            value: hasEntered
                        )
                }
            }
        }
        .modifier(ConditionalBlurModifier(radius: isBlurred ? 12 : 0))
        .overlay {
            if showFrostScrim {
                Color(nsColor: .windowBackgroundColor)
                    .opacity(reduceTransparency ? 1.0 : 0.46)
                    .ignoresSafeArea()
                    .allowsHitTesting(false)
            }
        }
        .animation(VaultMotion.macFrost(isLocked: false, reduceMotion: reduceMotion), value: hasEntered)
        .animation(VaultMotion.macFrost(isLocked: true, reduceMotion: reduceMotion), value: isFrostingForLock)
        .onAppear {
            if !animateEntrance {
                var tx = Transaction()
                tx.disablesAnimations = true
                withTransaction(tx) {
                    hasEntered = true
                }
            } else {
                hasEntered = true
            }
        }
        .overlay(alignment: .bottom) {
            MacWorkspaceToastOverlay(appState: appState, account: account)
        }
        // New Item Sheet: Fixed height 614pt per §7.5 & §9.6 #6
        .sheet(item: Binding(
            get: { appState.activeEditModel.map(EditSheetToken.init) },
            set: { token in
                if token == nil {
                    appState.activeEditModel = nil
                }
            }
        )) { token in
            ItemEditSheet(
                viewModel: token.viewModel,
                accountID: account.id,
                folders: appState.vaultListModel.folders,
                onSaved: { savedSummary in
                    appState.activeEditModel = nil
                    appState.vaultListModel.selectedCipherID = savedSummary.id
                    if appState.sidebarSelection?.isWorkspaceOnly == true {
                        appState.sidebarSelection = .allItems
                    }
                    Task {
                        await appState.vaultListModel.load(accountID: account.id)
                        await appState.refreshRecentActiveSummaries(accountID: account.id)
                        await appState.itemDetailModel.load(
                            accountID: account.id,
                            cipherID: savedSummary.id
                        )
                    }
                },
                onCancel: {
                    appState.activeEditModel = nil
                }
            )
            .frame(width: 560, height: 614)
        }
        // Dedicated Import / Export modal sheet (§7.10)
        .sheet(item: $appState.transferSheetMode) { mode in
            NavigationStack {
                TransferScreen(
                    viewModel: appState.transferModel,
                    accountID: account.id,
                    folders: appState.vaultListModel.folders,
                    lockedMode: mode == .importVault ? .importVault : .exportVault,
                    accountEmail: account.email,
                    itemCount: appState.vaultListModel.totalActiveCount
                )
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Close") {
                            appState.transferSheetMode = nil
                        }
                        .keyboardShortcut(.cancelAction)
                    }
                }
            }
            .frame(width: 560, height: mode == .importVault ? 300 : 440)
        }
        .alert("New Folder", isPresented: $appState.isPresentingNewFolderAlert) {
            TextField("Folder name", text: $appState.newFolderName)
            Button("Save") {
                let name = appState.newFolderName
                appState.newFolderName = ""
                Task {
                    _ = try? await appState.vaultListModel.createFolder(
                        accountID: account.id,
                        name: name
                    )
                }
            }
            .disabled(appState.newFolderName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            Button("Cancel", role: .cancel) {
                appState.newFolderName = ""
            }
        }
        .alert(
            "Rename Folder",
            isPresented: Binding(
                get: { appState.renamingFolder != nil },
                set: { presented in
                    if !presented {
                        appState.renamingFolder = nil
                        appState.renameFolderName = ""
                    }
                }
            )
        ) {
            TextField("Folder name", text: $appState.renameFolderName)
            Button("Save") {
                guard let folder = appState.renamingFolder else { return }
                let updatedName = appState.renameFolderName
                appState.renamingFolder = nil
                appState.renameFolderName = ""
                Task {
                    _ = try? await appState.vaultListModel.renameFolder(
                        accountID: account.id,
                        folderID: folder.id,
                        name: updatedName
                    )
                }
            }
            .disabled(appState.renameFolderName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            Button("Cancel", role: .cancel) {
                appState.renamingFolder = nil
                appState.renameFolderName = ""
            }
        }
        .alert(
            appState.deletingFolder.map { Text("Delete \"\($0.name)\"?") } ?? Text("Delete Folder?"),
            isPresented: Binding(
                get: { appState.deletingFolder != nil },
                set: { if !$0 { appState.deletingFolder = nil } }
            )
        ) {
            Button("Cancel", role: .cancel) {
                appState.deletingFolder = nil
            }
            Button("Delete Folder", role: .destructive) {
                guard let folder = appState.deletingFolder else { return }
                appState.deletingFolder = nil
                Task {
                    try? await appState.vaultListModel.deleteFolder(accountID: account.id, folderID: folder.id)
                    if appState.sidebarSelection == .folder(folder.id) {
                        appState.sidebarSelection = .allItems
                    }
                }
            }
        } message: {
            if let folder = appState.deletingFolder {
                Text("The \(folder.itemCount) item(s) in this folder will not be deleted and will move to Unfiled.")
            }
        }
        .alert("Empty Trash?", isPresented: $isConfirmingEmptyTrash) {
            Button("Cancel", role: .cancel) {}
            Button("Empty Trash", role: .destructive) {
                Task {
                    do {
                        _ = try await appState.vaultListModel.emptyTrash(accountID: account.id)
                        await appState.refreshRecentActiveSummaries(accountID: account.id)
                        appState.showResultToast(appState.localized("Trash emptied"))
                    } catch {
                        appState.showResultToast(error.localizedDescription)
                    }
                }
            }
        } message: {
            Text("All trashed items will be permanently destroyed and cannot be recovered.")
        }
        .alert(
            "Delete Permanently?",
            isPresented: Binding(
                get: { pendingPermanentDeleteID != nil },
                set: { if !$0 { pendingPermanentDeleteID = nil } }
            )
        ) {
            Button("Cancel", role: .cancel) {
                pendingPermanentDeleteID = nil
            }
            Button("Delete Permanently", role: .destructive) {
                guard let targetID = pendingPermanentDeleteID else { return }
                pendingPermanentDeleteID = nil
                Task {
                    do {
                        try await appState.vaultListModel.permanentlyDeleteCipher(accountID: account.id, cipherID: targetID)
                        await appState.refreshRecentActiveSummaries(accountID: account.id)
                        if appState.itemDetailModel.cipherID == targetID {
                            appState.itemDetailModel.clear()
                        }
                        appState.showResultToast(appState.localized("Deleted permanently"))
                    } catch {
                        appState.showResultToast(error.localizedDescription)
                    }
                }
            }
        } message: {
            Text("This item will be permanently destroyed and cannot be recovered.")
        }
        .onChange(of: appState.sidebarSelection) { _, newValue in
            guard let destination = newValue else { return }
            Task {
                await appState.applySidebarSelection(destination, accountID: account.id)
            }
        }
        .task(id: "\(account.id)::\(appState.vaultListModel.searchQuery)") {
            let trimmed = appState.vaultListModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty {
                await appState.vaultListModel.restoreCachedSnapshotIfAvailable(accountID: account.id)
                return
            }
            try? await Task.sleep(for: .milliseconds(120))
            guard !Task.isCancelled else { return }
            await appState.vaultListModel.search(accountID: account.id)
        }
        .task(id: account.id) {
            await appState.applySidebarSelection(appState.sidebarSelection ?? .allItems, accountID: account.id)
        }
    }
}

/// Applies `.blur(radius:)` only when non-zero so resting views avoid an offscreen compositing pass.
private struct ConditionalBlurModifier: ViewModifier {
    let radius: CGFloat

    func body(content: Content) -> some View {
        if radius > 0 {
            content.blur(radius: radius)
        } else {
            content
        }
    }
}

/// Isolated toast / undo banner overlay so transient feedback never re-evaluates workspace columns.
private struct MacWorkspaceToastOverlay: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let appState: MacAppState
    let account: AccountInfo

    var body: some View {
        Group {
            if let resultToast = appState.resultToastMessage {
                VaultToastBanner(message: resultToast) {
                    appState.resultToastMessage = nil
                }
                .id(resultToast)
                .padding(.bottom, 24)
                .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
            } else if let banner = appState.vaultListModel.undoBanner {
                VaultToastBanner(
                    message: appState.undoBannerMessage(banner.kind),
                    undoTitle: appState.localized("Undo"),
                    onUndo: {
                        Task {
                            try? await appState.vaultListModel.performUndo(accountID: account.id)
                            await appState.refreshRecentActiveSummaries(accountID: account.id)
                        }
                    },
                    onDismiss: {
                        appState.vaultListModel.dismissUndoBanner()
                    }
                )
                .id(banner.id)
                .padding(.bottom, 24)
                .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
                .task(id: banner.id) {
                    let duration: Duration = VaultAccessibility.isVoiceOverRunning
                        ? .seconds(12)
                        : VaultMotion.undoToastDuration
                    try? await Task.sleep(for: duration)
                    guard !Task.isCancelled else { return }
                    if appState.vaultListModel.undoBanner?.id == banner.id {
                        appState.vaultListModel.dismissUndoBanner()
                    }
                }
            }
        }
        .onChange(of: appState.vaultListModel.undoBanner?.id) { _, newBannerID in
            if newBannerID != nil {
                appState.resultToastMessage = nil
            }
        }
        .animation(VaultMotion.feedback(reduceMotion: reduceMotion), value: appState.vaultListModel.undoBanner?.id)
        .animation(VaultMotion.feedback(reduceMotion: reduceMotion), value: appState.resultToastMessage)
    }
}

// MARK: Sidebar Column (§1.1 #10, §7)

private struct MacSidebarColumnView: View {
    @Environment(\.openSettings) private var openSettings
    @Bindable var appState: MacAppState
    let account: AccountInfo

    var body: some View {
        VStack(spacing: 0) {
            List(selection: $appState.sidebarSelection) {
                Section {
                    Label("All Items", systemImage: "tray.full.fill")
                        .badge(appState.vaultListModel.totalActiveCount)
                        .tag(MacSidebarDestination.allItems)

                    Label {
                        Text("Pinned")
                    } icon: {
                        Image(systemName: "star.fill")
                            .foregroundStyle(VaultTokens.Colors.pinned)
                    }
                    .badge(appState.vaultListModel.pinnedCount)
                    .tag(MacSidebarDestination.favorites)

                    Label("Codes", systemImage: "clock.badge.checkmark.fill")
                        .badge(appState.vaultListModel.codesCount)
                        .tag(MacSidebarDestination.codes)
                }

                Section("Types") {
                    ForEach([CipherType.login, .card, .identity, .secureNote, .sshKey], id: \.self) { cipherType in
                        Label(cipherType.macDisplayTitle, systemImage: cipherType.macSystemImage)
                            .badge(appState.vaultListModel.count(for: cipherType))
                            .tag(MacSidebarDestination.type(cipherType))
                    }
                }

                Section {
                    ForEach(appState.vaultListModel.folders) { folder in
                        Label(folder.name, systemImage: "folder.fill")
                            .badge(folder.itemCount)
                            .tag(MacSidebarDestination.folder(folder.id))
                            .contextMenu {
                                Button("Rename Folder…") {
                                    appState.renamingFolder = folder
                                    appState.renameFolderName = folder.name
                                }
                                Button("Delete Folder", role: .destructive) {
                                    if folder.itemCount == 0 {
                                        Task {
                                            try? await appState.vaultListModel.deleteFolder(
                                                accountID: account.id,
                                                folderID: folder.id
                                            )
                                            if appState.sidebarSelection == .folder(folder.id) {
                                                appState.sidebarSelection = .allItems
                                            }
                                        }
                                    } else {
                                        appState.deletingFolder = folder
                                    }
                                }
                            }
                    }
                    if appState.vaultListModel.unfiledCount > 0 {
                        Label("Unfiled", systemImage: "tray")
                            .badge(appState.vaultListModel.unfiledCount)
                            .tag(MacSidebarDestination.unfiled)
                    }
                } header: {
                    HStack {
                        Text("Folders")
                        Spacer()
                        Button {
                            appState.newFolderName = ""
                            appState.isPresentingNewFolderAlert = true
                        } label: {
                            Image(systemName: "plus")
                                .font(.caption)
                        }
                        .buttonStyle(.plain)
                        .help("New Folder")
                        .accessibilityLabel("New Folder")
                    }
                }

                Section("Tools") {
                    Label("Send", systemImage: "paperplane.fill")
                        .tag(MacSidebarDestination.send)

                    Label("Generator", systemImage: "wand.and.stars")
                        .tag(MacSidebarDestination.generator)
                }

                Section("Hidden Items") {
                    Label("Archive", systemImage: "archivebox.fill")
                        .badge(appState.archivedCount)
                        .tag(MacSidebarDestination.archive)

                    Label("Trash", systemImage: "trash.fill")
                        .badge(appState.trashedCount)
                        .tag(MacSidebarDestination.trash)
                }
            }
            .listStyle(.sidebar)

            Divider()

            sidebarAccountFooter
        }
    }

    /// Sidebar bottom account row & upward Account Menu (§0, §1.1 #2, §7)
    private var sidebarAccountFooter: some View {
        HStack(spacing: 6) {
            Menu {
                Section {
                    Text(account.email)
                    Text(account.serverURL)
                }

                Divider()

                Button("Settings…") {
                    openSettings()
                }
                .keyboardShortcut(",", modifiers: .command)

                Button("Import…") {
                    appState.transferSheetMode = .importVault
                }

                Button("Export…") {
                    appState.transferSheetMode = .exportVault
                }

                Divider()

                Button("Lock Vault") {
                    appState.lockVault()
                }
                .keyboardShortcut("l", modifiers: .command)
            } label: {
                HStack(spacing: 8) {
                    AccountInitialsAvatar(email: account.email, size: 26)
                    Text(account.email)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 4)
                .frame(height: 34)
                .contentShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
            }
            .menuStyle(.button)
            .menuIndicator(.hidden)
            .buttonStyle(.plain)

            Button {
                appState.lockVault()
            } label: {
                Image(systemName: "lock.fill")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .frame(width: 26, height: 26)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("Lock Vault (⌘L)")
            .accessibilityLabel("Lock Vault")
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 8)
    }
}

// MARK: List Column (§7.4 — no Sync button in toolbar)

private struct MacVaultListColumnView: View {
    let appState: MacAppState
    let account: AccountInfo
    @Binding var isConfirmingEmptyTrash: Bool
    @Binding var pendingPermanentDeleteID: String?

    var body: some View {
        @Bindable var vaultListModel = appState.vaultListModel
        let folderNamesByID: [String: String] = appState.sidebarSelection == .trash
            ? Dictionary(uniqueKeysWithValues: vaultListModel.folders.map { ($0.id, $0.name) })
            : [:]

        return List(selection: Binding(
            get: { vaultListModel.selectedCipherID },
            set: { newID in
                vaultListModel.selectedCipherID = newID
                if newID != nil, appState.sidebarSelection?.isWorkspaceOnly == true {
                    appState.sidebarSelection = .allItems
                }
            }
        )) {
            ForEach(vaultListModel.summaries) { summary in
                VaultItemRow(
                    summary: summary,
                    showUsername: appState.settingsModel.showUsernamesInList,
                    showWebsiteIcons: appState.settingsModel.showWebsiteIcons,
                    subtitleOverride: trashSubtitle(for: summary, folderNamesByID: folderNamesByID)
                )
                    .tag(summary.id)
                    .contextMenu {
                        rowContextMenu(for: summary)
                    }
            }
        }
        .listStyle(.inset)
        .overlay {
            if (vaultListModel.isLoading || appState.syncModel.isSyncing) && vaultListModel.summaries.isEmpty {
                ProgressView(appState.syncModel.isSyncing ? "Syncing vault…" : "Loading items…")
            } else if vaultListModel.summaries.isEmpty {
                ContentUnavailableView(
                    vaultListModel.searchQuery.isEmpty ? LocalizedStringKey("No Items") : LocalizedStringKey("No Matching Items"),
                    systemImage: vaultListModel.searchQuery.isEmpty ? "tray" : "magnifyingglass",
                    description: Text(
                        vaultListModel.searchQuery.isEmpty
                            ? LocalizedStringKey("Create a new item or sync your vault to see items here.")
                            : LocalizedStringKey("Try a different search term or clear your filter.")
                    )
                )
            }
        }
        .navigationTitle(listColumnTitle)
        .toolbar {
            if appState.sidebarSelection == .trash {
                ToolbarItemGroup(placement: .primaryAction) {
                    Text("\(vaultListModel.summaries.count) items")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 4)

                    Button(role: .destructive) {
                        isConfirmingEmptyTrash = true
                    } label: {
                        Text("Empty Trash…")
                    }
                    .disabled(vaultListModel.summaries.isEmpty)
                    .help("Empty Trash")
                }
            } else {
                ToolbarItemGroup(placement: .primaryAction) {
                    Menu {
                        Picker("Sort By", selection: $vaultListModel.sortOrder) {
                            ForEach(VaultSortOrder.allCases, id: \.self) { order in
                                Text(order.macDisplayTitle).tag(order)
                            }
                        }
                    } label: {
                        Label("Sort", systemImage: "arrow.up.arrow.down")
                    }
                    .help("Sort Items")

                    Button {
                        appState.beginCreatingNewItem()
                    } label: {
                        Label("New Item", systemImage: "plus")
                    }
                    .help("New Item (⌘N)")
                }
            }
        }
    }

    private func trashSubtitle(for summary: CipherSummary, folderNamesByID: [String: String]) -> String? {
        guard summary.isTrashed else { return nil }
        let effectiveDate = summary.deletedDate ?? summary.revisionDate
        let activeLocale = appState.localeOverride ?? .current
        let dateText = effectiveDate.formatted(.dateTime.month(.abbreviated).day().locale(activeLocale))
        if let folderID = summary.folderID,
           let folderName = folderNamesByID[folderID] {
            return appState.localized("Deleted \(dateText) · Was in \(folderName)")
        }
        return appState.localized("Deleted \(dateText)")
    }

    private var listColumnTitle: Text {
        switch appState.sidebarSelection {
        case .folder(let folderID):
            if let folderName = appState.vaultListModel.folders.first(where: { $0.id == folderID })?.name {
                return Text(folderName)
            }
            return Text("Folder")
        case .some(let destination):
            return destination.isWorkspaceOnly ? Text("Vault") : Text(destination.title)
        case .none:
            return Text("All Items")
        }
    }

    @ViewBuilder
    private func rowContextMenu(for summary: CipherSummary) -> some View {
        if summary.isTrashed {
            Button("Restore") {
                Task {
                    do {
                        try await appState.vaultListModel.restoreCipher(
                            accountID: account.id,
                            cipherID: summary.id
                        )
                        await appState.refreshRecentActiveSummaries(accountID: account.id)
                        if appState.itemDetailModel.cipherID == summary.id {
                            appState.itemDetailModel.clear()
                        }
                        appState.showResultToast(macRestoreToastMessage(appState: appState, for: summary))
                    } catch {
                        appState.showResultToast(error.localizedDescription)
                    }
                }
            }
            Button("Delete Permanently…", role: .destructive) {
                pendingPermanentDeleteID = summary.id
            }
        } else {
            if summary.type == .login {
                Button("Copy Password") {
                    Task {
                        if let secret = try? await appState.core.revealSecret(
                            accountID: account.id,
                            cipherID: summary.id,
                            field: .password
                        ) {
                            appState.platformBridge.copySecret(
                                secret,
                                lifetime: appState.settingsModel.clipboardLifetime.timeInterval
                            )
                            appState.showResultToast(appState.localized("Copied password"))
                        }
                    }
                }
            }

            Button("Move to Trash", role: .destructive) {
                Task {
                    do {
                        try await appState.vaultListModel.trashCipher(
                            accountID: account.id,
                            cipherID: summary.id
                        )
                        await appState.refreshRecentActiveSummaries(accountID: account.id)
                        if appState.itemDetailModel.cipherID == summary.id {
                            appState.itemDetailModel.clear()
                        }
                    } catch {
                        appState.showResultToast(error.localizedDescription)
                    }
                }
            }

            if summary.isArchived {
                Button("Unarchive") {
                    Task {
                        do {
                            try await appState.vaultListModel.unarchiveCipher(
                                accountID: account.id,
                                cipherID: summary.id
                            )
                            await appState.refreshRecentActiveSummaries(accountID: account.id)
                            if appState.itemDetailModel.cipherID == summary.id {
                                appState.itemDetailModel.clear()
                            }
                        } catch {
                            appState.showResultToast(error.localizedDescription)
                        }
                    }
                }
            } else {
                Button("Archive") {
                    Task {
                        do {
                            try await appState.vaultListModel.archiveCipher(
                                accountID: account.id,
                                cipherID: summary.id
                            )
                            await appState.refreshRecentActiveSummaries(accountID: account.id)
                            if appState.itemDetailModel.cipherID == summary.id {
                                appState.itemDetailModel.clear()
                            }
                        } catch {
                            appState.showResultToast(error.localizedDescription)
                        }
                    }
                }
            }
        }
    }
}

// MARK: Detail Column

private struct MacVaultDetailColumnView: View {
    let appState: MacAppState
    let account: AccountInfo
    @Binding var pendingPermanentDeleteID: String?

    var body: some View {
        let clipboardLifetime = appState.settingsModel.clipboardLifetime.timeInterval

        switch appState.sidebarSelection {
        case .codes:
            CodesScreen(
                viewModel: appState.codesModel,
                accountID: account.id,
                clipboardLifetime: clipboardLifetime,
                onAddCodeLogin: {
                    appState.beginCreatingNewItem()
                }
            )

        case .send:
            SendWorkspaceScreen(
                viewModel: appState.sendModel,
                accountID: account.id,
                serverBaseURL: account.serverURL,
                clipboardLifetime: clipboardLifetime,
                createTrigger: appState.createSendTrigger
            )

        case .generator:
            GeneratorScreen(
                viewModel: appState.generatorModel,
                accountID: account.id,
                clipboardLifetime: clipboardLifetime
            )

        case .audit:
            AuditScreen(
                viewModel: appState.auditModel,
                accountID: account.id
            )

        case .sync:
            SyncStatusScreen(
                viewModel: appState.syncModel,
                accountID: account.id
            )

        default:
            if let selectedID = appState.vaultListModel.selectedCipherID {
                let selectedSummary = appState.vaultListModel.summaries.first { $0.id == selectedID }
                let sidebarToken = String(describing: appState.sidebarSelection)
                ItemDetailScreen(
                    viewModel: appState.itemDetailModel,
                    accountID: account.id,
                    cipherID: selectedID,
                    clipboardLifetime: clipboardLifetime,
                    folders: appState.vaultListModel.folders,
                    editCommandTrigger: appState.editCommandTrigger,
                    infoCommandTrigger: appState.infoCommandTrigger,
                    contextResetToken: sidebarToken,
                    onEdit: { cipher in
                        appState.beginEditing(cipher: cipher)
                    },
                    onTrash: {
                        guard selectedSummary?.isTrashed != true else { return }
                        Task {
                            do {
                                try await appState.vaultListModel.trashCipher(
                                    accountID: account.id,
                                    cipherID: selectedID
                                )
                                await appState.refreshRecentActiveSummaries(accountID: account.id)
                                if appState.itemDetailModel.cipherID == selectedID {
                                    appState.itemDetailModel.clear()
                                }
                            } catch {
                                appState.showResultToast(error.localizedDescription)
                            }
                        }
                    },
                    onArchive: {
                        Task {
                            do {
                                if selectedSummary?.isArchived == true {
                                    try await appState.vaultListModel.unarchiveCipher(
                                        accountID: account.id,
                                        cipherID: selectedID
                                    )
                                } else {
                                    try await appState.vaultListModel.archiveCipher(
                                        accountID: account.id,
                                        cipherID: selectedID
                                    )
                                }
                                await appState.refreshRecentActiveSummaries(accountID: account.id)
                                if appState.itemDetailModel.cipherID == selectedID {
                                    appState.itemDetailModel.clear()
                                }
                            } catch {
                                appState.showResultToast(error.localizedDescription)
                            }
                        }
                    },
                    onToggleFavorite: {
                        Task {
                            do {
                                try await appState.vaultListModel.toggleFavorite(
                                    accountID: account.id,
                                    cipherID: selectedID
                                )
                                await appState.refreshRecentActiveSummaries(accountID: account.id)
                            } catch {
                                appState.showResultToast(error.localizedDescription)
                            }
                        }
                    },
                    onSaveInPlace: { updatedCipher in
                        _ = try await appState.core.updateCipher(
                            accountID: account.id,
                            cipher: updatedCipher
                        )
                        await appState.vaultListModel.load(accountID: account.id)
                        await appState.refreshRecentActiveSummaries(accountID: account.id)
                    },
                    onRestore: {
                        Task {
                            do {
                                try await appState.vaultListModel.restoreCipher(
                                    accountID: account.id,
                                    cipherID: selectedID
                                )
                                await appState.refreshRecentActiveSummaries(accountID: account.id)
                                if appState.itemDetailModel.cipherID == selectedID {
                                    appState.itemDetailModel.clear()
                                }
                                appState.showResultToast(macRestoreToastMessage(appState: appState, for: selectedSummary))
                            } catch {
                                appState.showResultToast(error.localizedDescription)
                            }
                        }
                    },
                    onDeletePermanently: {
                        pendingPermanentDeleteID = selectedID
                    }
                )
            } else {
                ContentUnavailableView(
                    "Select an Item",
                    systemImage: "key.viewfinder",
                    description: Text("Choose an item from the list to inspect details or copy credentials.")
                )
            }
        }
    }
}

@MainActor
private func macRestoreToastMessage(appState: MacAppState, for summary: CipherSummary?) -> String {
    if let folderID = summary?.folderID,
       let folderName = appState.vaultListModel.folders.first(where: { $0.id == folderID })?.name {
        return appState.localized("Restored to \"\(folderName)\"")
    }
    if let name = summary?.name, !name.isEmpty {
        return appState.localized("Restored \"\(name)\"")
    }
    return appState.localized("Restored item")
}

private struct EditSheetToken: Identifiable {
    let id = UUID()
    let viewModel: ItemEditViewModel
}

// MARK: - Tabbed macOS Settings Window (⌘, — 6 Panes §7.11)

private struct MacSettingsSceneView: View {
    @Bindable var appState: MacAppState
    @State private var showSignOutConfirmation = false
    @State private var copiedSocketPath = false
    @State private var isAutoFillEnabledInSystem: Bool?
    @State private var isRefreshingAutoFillIndex = false

    var body: some View {
        Group {
            if let account = appState.sessionModel.activeAccount {
                TabView {
                    generalPane
                        .tabItem {
                            Label("General", systemImage: "gearshape")
                        }

                    accountPane(account: account)
                        .tabItem {
                            Label("Account", systemImage: "person.crop.circle")
                        }

                    securityPane(account: account)
                        .tabItem {
                            Label("Security", systemImage: "lock.shield")
                        }

                    syncPane(account: account)
                        .tabItem {
                            Label("Sync", systemImage: "arrow.triangle.2.circlepath")
                        }

                    sshPane
                        .tabItem {
                            Label("SSH", systemImage: "terminal")
                        }

                    autoFillPane
                        .tabItem {
                            Label("AutoFill", systemImage: "key.fill")
                        }
                }
                .frame(width: 720, height: 430)
                .task(id: account.id) {
                    await appState.settingsModel.loadStatus(for: account)
                    await appState.syncModel.loadOutbox(accountID: account.id)
                }
                .alert("Sign Out of OpenVault?", isPresented: $showSignOutConfirmation) {
                    Button("Cancel", role: .cancel) {}
                    Button("Sign Out", role: .destructive) {
                        Task {
                            await appState.sessionModel.signOut(accountID: account.id)
                        }
                    }
                } message: {
                    Text("Signing out removes the locally cached vault and encryption keys for \(account.email) from this Mac.")
                }
            } else {
                signedOutSettingsPane
                    .frame(width: 560, height: 320)
            }
        }
        .background(
            MacSettingsWindowConfigurator()
                .allowsHitTesting(false)
        )
    }

    private var signedOutSettingsPane: some View {
        @Bindable var settings = appState.settingsModel
        return Form {
            customServerEndpointsSection

            Section("General") {
                Picker("Language", selection: $settings.language) {
                    Text("System").tag(AppLanguage.system)
                    Text("English").tag(AppLanguage.english)
                    Text("简体中文").tag(AppLanguage.simplifiedChinese)
                }
            }
        }
        .formStyle(.grouped)
    }

    private var customServerEndpointsSection: some View {
        @Bindable var settings = appState.settingsModel
        return Section {
            TextField(
                "Identity URL",
                text: $settings.customIdentityURL,
                prompt: Text("Identity URL (Optional)")
            )
            .textContentType(.URL)
            .autocorrectionDisabled()

            TextField(
                "API URL",
                text: $settings.customAPIURL,
                prompt: Text("API URL (Optional)")
            )
            .textContentType(.URL)
            .autocorrectionDisabled()
        } header: {
            Text("Custom Server Endpoints")
        } footer: {
            Text("Optional overrides for split-host Bitwarden or self-hosted deployments. Leave blank to derive endpoints from the server URL.")
        }
    }

    private var generalPane: some View {
        @Bindable var settings = appState.settingsModel
        return Form {
            Section {
                Toggle("Show OpenVault in Menu Bar", isOn: $settings.showInMenuBar)

                Picker("Clear Clipboard", selection: $settings.clipboardLifetime) {
                    ForEach(ClipboardLifetime.allCases, id: \.self) { lifetime in
                        Text(clipboardLabel(lifetime)).tag(lifetime)
                    }
                }

                Toggle("Show Website Icons", isOn: $settings.showWebsiteIcons)
                Toggle("Show Usernames in List", isOn: $settings.showUsernamesInList)

                Picker("Language", selection: $settings.language) {
                    Text("System").tag(AppLanguage.system)
                    Text("English").tag(AppLanguage.english)
                    Text("简体中文").tag(AppLanguage.simplifiedChinese)
                }
            }
        }
        .formStyle(.grouped)
    }

    private func accountPane(account: AccountInfo) -> some View {
        Form {
            Section {
                HStack(spacing: 12) {
                    AccountInitialsAvatar(email: account.email, size: 40)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(account.email)
                            .font(.system(size: 13, weight: .semibold))
                        Text(account.serverURL)
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .padding(.vertical, 4)

                LabeledContent("Key Derivation") {
                    Text(account.kdfType == .argon2id ? "Argon2id" : "PBKDF2-SHA256 (\(account.kdfIterations))")
                        .foregroundStyle(.secondary)
                }
            }

            customServerEndpointsSection

            Section {
                HStack {
                    Spacer()
                    Button("Sign Out…", role: .destructive) {
                        showSignOutConfirmation = true
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    private func securityPane(account: AccountInfo) -> some View {
        @Bindable var settings = appState.settingsModel
        let presets: [AutoLockPolicy] = [
            .immediately, .minutes(1), .minutes(5), .minutes(15), .minutes(60), .onSleep, .never
        ]

        return Form {
            Section {
                Toggle(
                    "Unlock with Touch ID",
                    isOn: Binding(
                        get: { settings.biometricEnabled },
                        set: { enabled in
                            Task {
                                if (try? await settings.setBiometricEnabled(enabled, accountID: account.id)) != nil {
                                    await appState.sessionModel.refreshAccounts()
                                }
                            }
                        }
                    )
                )
                .disabled(settings.isUpdatingBiometrics)

                Picker("Auto-Lock", selection: $settings.autoLockPolicy) {
                    ForEach(presets, id: \.self) { policy in
                        Text(autoLockLabel(policy)).tag(policy)
                    }
                }

                Toggle("Lock Immediately on Sleep or Screen Lock", isOn: $settings.lockOnSleepOrScreenLock)
            }
        }
        .formStyle(.grouped)
    }

    private func syncPane(account: AccountInfo) -> some View {
        Form {
            Section {
                HStack(spacing: 8) {
                    Circle()
                        .fill(VaultTokens.Colors.strong)
                        .frame(width: 7, height: 7)
                    if let syncedAt = appState.syncModel.lastSyncedAt ?? account.lastSyncedAt {
                        Text("Synced \(syncedAt, style: .relative)")
                    } else {
                        Text("Synced")
                    }
                    Spacer()
                    Button {
                        appState.triggerSync()
                    } label: {
                        if appState.syncModel.isSyncing {
                            ProgressView().controlSize(.small)
                        } else {
                            Text("Sync Now")
                        }
                    }
                    .disabled(appState.syncModel.isSyncing)
                    .accessibilityLabel("Sync Now")
                }

                if appState.syncModel.hasOutboxIssues {
                    LabeledContent("Pending Conflicts") {
                        Text("\(appState.syncModel.conflictedOutbox.count)")
                            .foregroundStyle(VaultTokens.Colors.weak)
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    private var sshPane: some View {
        @Bindable var settings = appState.settingsModel
        let status = settings.sshAgentStatus
        return Form {
            Section {
                Toggle(
                    "Enable SSH Agent",
                    isOn: Binding(
                        get: { status?.isEnabled ?? false },
                        set: { enabled in
                            Task {
                                _ = try? await settings.setSSHAgentEnabled(enabled)
                            }
                        }
                    )
                )
                .disabled(settings.isUpdatingSSHAgent)

                Picker("Before using key", selection: $settings.sshApprovalPolicy) {
                    Text("Ask every time").tag(SSHApprovalPolicy.askEveryTime)
                    Text("Cache for 15 minutes").tag(SSHApprovalPolicy.cache15Minutes)
                    Text("Until vault locks").tag(SSHApprovalPolicy.untilVaultLocks)
                }

                if let status {
                    Toggle(
                        "Use Bitwarden Compatible Socket Path",
                        isOn: Binding(
                            get: { status.useBitwardenCompatPath },
                            set: { compat in
                                Task {
                                    _ = try? await settings.setSSHAgentEnabled(
                                        status.isEnabled,
                                        useBitwardenCompatPath: compat
                                    )
                                }
                            }
                        )
                    )
                    .disabled(settings.isUpdatingSSHAgent)

                    if !status.socketPath.isEmpty {
                        HStack {
                            Text("export SSH_AUTH_SOCK=\(status.socketPath)")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                                .environment(\.layoutDirection, .leftToRight)
                            Spacer()
                            InlineCopyBadge(isPresented: $copiedSocketPath)
                            Button {
                                appState.platformBridge.copyPlaintext("export SSH_AUTH_SOCK=\"\(status.socketPath)\"")
                                copiedSocketPath = true
                            } label: {
                                Image(systemName: "doc.on.doc")
                            }
                            .buttonStyle(.borderless)
                            .help("Copy export command")
                            .accessibilityLabel("Copy export command")
                        }
                    }
                }
            } footer: {
                if let status {
                    Text("\(status.indexedKeyCount) SSH key(s) loaded.")
                }
            }
        }
        .formStyle(.grouped)
    }

    private var autoFillPane: some View {
        @Bindable var settings = appState.settingsModel

        return Form {
            Section {
                LabeledContent("Passwords & Passkeys AutoFill") {
                    if !appState.platformBridge.supportsSystemAutoFill {
                        Text("Local Build")
                            .foregroundStyle(.secondary)
                    } else if isAutoFillEnabledInSystem == true {
                        Text("Enabled")
                            .foregroundStyle(VaultTokens.Colors.strong)
                    } else if isAutoFillEnabledInSystem == false {
                        Text("Disabled in System Settings")
                            .foregroundStyle(.secondary)
                    } else {
                        Text("Checking…")
                            .foregroundStyle(.secondary)
                    }
                }

                HStack(spacing: 10) {
                    Button("Open System Settings…") {
                        if let url = URL(string: "x-apple.systempreferences:com.apple.Passwords-Settings.extension"),
                           NSWorkspace.shared.open(url) {
                            return
                        }
                        if let fallback = URL(string: "x-apple.systempreferences:") {
                            NSWorkspace.shared.open(fallback)
                        }
                    }

                    if appState.platformBridge.supportsSystemAutoFill,
                       case .unlocked(let account) = appState.sessionModel.phase {
                        Button {
                            Task {
                                isRefreshingAutoFillIndex = true
                                defer { isRefreshingAutoFillIndex = false }
                                _ = try? await appState.syncModel.sync(accountID: account.id, forceFullSync: true)
                                await refreshAutoFillStoreState(autoRepublishIfNewlyEnabled: false)
                            }
                        } label: {
                            if isRefreshingAutoFillIndex {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Text("Refresh AutoFill Index")
                            }
                        }
                        .disabled(isRefreshingAutoFillIndex || appState.syncModel.isSyncing)
                    }
                }
            } footer: {
                Text("Choose OpenVault in System Settings › General › AutoFill & Passwords.")
            }

            if appState.platformBridge.supportsSystemAutoFill {
                Section {
                    Toggle(
                        "Independent Biometric AutoFill",
                        isOn: Binding(
                            get: { appState.settingsModel.autoFillIndependentBiometric },
                            set: { enabled in
                                let accountID: String?
                                if case .unlocked(let account) = appState.sessionModel.phase {
                                    accountID = account.id
                                } else {
                                    accountID = appState.sessionModel.activeAccount?.id
                                }
                                Task {
                                    _ = try? await appState.settingsModel.setAutoFillIndependentBiometric(
                                        enabled,
                                        accountID: accountID
                                    )
                                }
                            }
                        )
                    )
                    .disabled(
                        appState.settingsModel.isUpdatingAutoFillAccessMode
                            || (!appState.settingsModel.biometricEnabled
                                && !appState.settingsModel.autoFillIndependentBiometric)
                    )

                    Toggle(
                        "Automatic Passkey Upgrade",
                        isOn: $settings.autoFillConditionalPasskeyUpgrade
                    )
                } header: {
                    Text("AutoFill Behavior")
                } footer: {
                    Text(
                        "Independent Biometric AutoFill lets Safari and apps unlock credentials with Touch ID even when OpenVault is locked or closed. Automatic Passkey Upgrade lets supported websites silently add a passkey right after you fill a password."
                    )
                }
            }
        }
        .formStyle(.grouped)
        .task {
            await refreshAutoFillStoreState(autoRepublishIfNewlyEnabled: false)
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            Task {
                await refreshAutoFillStoreState(autoRepublishIfNewlyEnabled: true)
            }
        }
    }

    private func refreshAutoFillStoreState(autoRepublishIfNewlyEnabled: Bool) async {
        guard appState.platformBridge.supportsSystemAutoFill else {
            isAutoFillEnabledInSystem = false
            return
        }
        let previouslyEnabled = isAutoFillEnabledInSystem
        let state = await ASCredentialIdentityStore.shared.state()
        isAutoFillEnabledInSystem = state.isEnabled
        if autoRepublishIfNewlyEnabled,
           previouslyEnabled == false,
           state.isEnabled,
           case .unlocked(let account) = appState.sessionModel.phase {
            _ = try? await appState.syncModel.sync(accountID: account.id, forceFullSync: true)
        }
    }

    private func clipboardLabel(_ lifetime: ClipboardLifetime) -> LocalizedStringKey {
        switch lifetime {
        case .tenSeconds: "10 seconds"
        case .twentySeconds: "20 seconds"
        case .thirtySeconds: "30 seconds"
        case .oneMinute: "1 minute"
        case .twoMinutes: "2 minutes"
        case .fiveMinutes: "5 minutes"
        case .never: "Never"
        }
    }

    private func autoLockLabel(_ policy: AutoLockPolicy) -> LocalizedStringKey {
        switch policy {
        case .immediately: "Immediately"
        case .minutes(1): "1 minute"
        case .minutes(60): "1 hour"
        case .minutes(let m): "\(m) minutes"
        case .onSystemIdle(let m): "Idle (\(m) min)"
        case .onSleep: "On System Sleep"
        case .onScreenLock: "On Screen Lock"
        case .onRestart: "On App Restart"
        case .never: "Never"
        }
    }
}

// MARK: - Menu Bar Extra Popover (380x560 — §7.12, §9.6 #7)

private struct MacMenuBarPopoverView: View {
    @Environment(\.openWindow) private var openWindow
    let appState: MacAppState

    private struct CachedMenuBarTOTP {
        let period: Int
        let step: Int
        let code: String
    }

    @State private var quickQuery: String = ""
    @State private var quickResults: [CipherSummary] = []
    @State private var selectedRowID: String?
    @State private var copiedKey: String?
    @State private var copiedResetTask: Task<Void, Never>?
    @State private var liveTOTPCodes: [String: CachedMenuBarTOTP] = [:]

    private var statusPillTitle: LocalizedStringKey {
        switch appState.sessionModel.phase {
        case .unlocked:
            return "Unlocked"
        case .locked:
            return "Locked"
        case .signedOut, .loading:
            return "Signed Out"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Header: brand icon + OpenVault + status pill (§7.12)
            HStack(spacing: 8) {
                OpenVaultAppIconTile(size: 24)
                Text("OpenVault")
                    .font(.system(size: 13, weight: .bold))
                Spacer()
                HStack(spacing: 5) {
                    Circle()
                        .fill(appState.sessionModel.phase.isUnlocked ? VaultTokens.Colors.strong : Color.secondary)
                        .frame(width: 6, height: 6)
                    Text(statusPillTitle)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 14)
            .padding(.bottom, 10)

            switch appState.sessionModel.phase {
            case .unlocked(let account):
                unlockedMenuContent(account: account)

            case .locked(let account):
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                    Text(account.email)
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)

                    if account.biometricEnabled {
                        ProminentActionButton(
                            title: appState.localized("Unlock with Touch ID"),
                            systemImage: "touchid",
                            fullWidth: true
                        ) {
                            Task {
                                let reason = appState.localized("Unlock OpenVault for \(account.email)")
                                if let context = try? await appState.platformBridge.evaluateBiometricsForUnlock(reason: reason) {
                                    _ = await appState.unlockViewModel(for: account)
                                        .unlockWithBiometrics(reason: reason, externalizedContext: context)
                                }
                            }
                        }
                    }

                    Button("Open OpenVault") {
                        openMainWindow()
                    }
                    .frame(maxWidth: .infinity)
                }
                .padding(.horizontal, 14)
                .padding(.bottom, 14)

            case .signedOut, .loading:
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                    Text("Sign in to access your vault from the menu bar.")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                    Button("Open OpenVault") {
                        openMainWindow()
                    }
                    .buttonStyle(.borderedProminent)
                    .frame(maxWidth: .infinity)
                }
                .padding(.horizontal, 14)
                .padding(.bottom, 14)
            }
        }
        .frame(width: 380)
        .onChange(of: appState.sessionModel.contentGeneration) { _, _ in
            quickQuery = ""
            quickResults = []
            selectedRowID = nil
            copiedKey = nil
            liveTOTPCodes = [:]
        }
    }

    @ViewBuilder
    private func unlockedMenuContent(account: AccountInfo) -> some View {
        // Capsule search bar (no stacked glass on menu bar popover per §1.1 #2)
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            TextField("Search vault", text: $quickQuery)
                .textFieldStyle(.plain)
                .font(.system(size: 13))
        }
        .padding(.horizontal, 12)
        .frame(height: 32)
        .background(VaultTokens.Colors.subtleFill, in: Capsule())
        .padding(.horizontal, 10)
        .task(id: quickQuery) {
            let trimmed = quickQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty {
                quickResults = []
                return
            }
            try? await Task.sleep(for: .milliseconds(120))
            guard !Task.isCancelled else { return }
            await refreshQuickResults(accountID: account.id)
        }

        Text(quickQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? LocalizedStringKey("Recent") : LocalizedStringKey("Results"))
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 16)
            .padding(.top, 12)
            .padding(.bottom, 6)
            .accessibilityAddTraits(.isHeader)

        ScrollView {
            LazyVStack(alignment: .leading, spacing: 2) {
                let items = displayedQuickItems
                if items.isEmpty {
                    Text(quickQuery.isEmpty ? LocalizedStringKey("No recent items") : LocalizedStringKey("No matching items"))
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .center)
                        .padding(.vertical, 24)
                } else {
                    ForEach(items) { summary in
                        quickItemRow(summary: summary, accountID: account.id)
                    }
                }
            }
            .padding(.horizontal, 8)
        }
        .frame(height: 338)

        Divider()
            .padding(.top, 6)

        // Footer actions (§7.12)
        VStack(spacing: 1) {
            menuFooterButton(
                title: copiedKey == "gen" ? "Copied New Password" : "Generate & Copy Password",
                systemImage: "wand.and.stars",
                shortcutHint: "⌥⌘G"
            ) {
                generateAndCopyPassword(accountID: account.id)
            }
            .keyboardShortcut("g", modifiers: [.option, .command])

            menuFooterButton(
                title: "Open OpenVault",
                systemImage: "macwindow",
                shortcutHint: nil
            ) {
                openMainWindow()
            }

            menuFooterButton(
                title: "Lock Vault",
                systemImage: "lock.fill",
                shortcutHint: "⇧⌘L"
            ) {
                appState.lockVault()
            }
            .keyboardShortcut("l", modifiers: [.shift, .command])
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
    }

    private func menuFooterButton(
        title: LocalizedStringKey,
        systemImage: String,
        shortcutHint: String?,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Image(systemName: systemImage)
                    .font(.system(size: 12))
                    .foregroundStyle(Color.accentColor)
                    .frame(width: 16)
                Text(title)
                    .font(.system(size: 13))
                    .foregroundStyle(.primary)
                Spacer()
                if let shortcutHint {
                    Text(shortcutHint)
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .environment(\.layoutDirection, .leftToRight)
                        .accessibilityHidden(true)
                }
            }
            .padding(.horizontal, 8)
            .frame(height: 30)
            .contentShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    private var displayedQuickItems: [CipherSummary] {
        let trimmed = quickQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            return Array(quickResults.prefix(8))
        }
        let source = appState.recentActiveSummaries.isEmpty
            ? appState.vaultListModel.summaries
            : appState.recentActiveSummaries
        return Array(source.prefix(7))
    }

    private func quickItemRow(summary: CipherSummary, accountID: String) -> some View {
        let isActive = (selectedRowID ?? displayedQuickItems.first?.id) == summary.id

        return HStack(spacing: 8) {
            Button {
                selectedRowID = summary.id
            } label: {
                HStack(spacing: 10) {
                    ItemTileBadge(
                        symbolName: summary.type.symbolName,
                        monogram: summary.name,
                        accentColor: summary.type.accentColor,
                        size: 28
                    )
                    VStack(alignment: .leading, spacing: 1) {
                        Text(summary.name)
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                        if summary.type == .secureNote {
                            Text("Secure Note")
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        } else if let subtitle = summary.subtitle, !subtitle.isEmpty {
                            Text(subtitle)
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                    Spacer(minLength: 4)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(isActive ? .isSelected : [])
            .accessibilityAction(named: Text("Copy Username")) {
                guard let username = summary.subtitle, !username.isEmpty, summary.type == .login else { return }
                appState.platformBridge.copyPlaintext(username)
                flashCopied("\(summary.id)-u")
                VaultAccessibility.announce(appState.localized("Copied username"))
            }
            .accessibilityAction(named: Text("Copy Password")) {
                guard summary.type == .login else { return }
                copySecretField(accountID: accountID, cipherID: summary.id, field: .password, key: "\(summary.id)-p")
                VaultAccessibility.announce(appState.localized("Copied password"))
            }
            .accessibilityAction(named: Text("Copy Verification Code")) {
                guard summary.hasTOTP else { return }
                copyTOTP(accountID: accountID, cipherID: summary.id, key: "\(summary.id)-c")
                VaultAccessibility.announce(appState.localized("Copied verification code"))
            }

            if isActive {
                if let username = summary.subtitle, !username.isEmpty, summary.type == .login {
                    let isCopied = copiedKey == "\(summary.id)-u"
                    Button {
                        appState.platformBridge.copyPlaintext(username)
                        flashCopied("\(summary.id)-u")
                        VaultAccessibility.announce(appState.localized("Copied username"))
                        Task {
                            try? await appState.core.recordUse(
                                accountID: accountID,
                                cipherID: summary.id,
                                context: "menubar.username"
                            )
                        }
                    } label: {
                        Image(systemName: isCopied ? "checkmark" : "person")
                            .font(.system(size: 12, weight: .medium))
                            .frame(width: 30, height: 30)
                            .background(VaultTokens.Colors.cardBackground, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    }
                    .buttonStyle(.plain)
                    .help("Copy Username")
                    .accessibilityLabel("Copy Username")
                }

                if summary.type == .login {
                    let isCopied = copiedKey == "\(summary.id)-p"
                    Button {
                        copySecretField(accountID: accountID, cipherID: summary.id, field: .password, key: "\(summary.id)-p")
                        VaultAccessibility.announce(appState.localized("Copied password"))
                    } label: {
                        Image(systemName: isCopied ? "checkmark" : "key.fill")
                            .font(.system(size: 12, weight: .medium))
                            .frame(width: 30, height: 30)
                            .background(VaultTokens.Colors.cardBackground, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    }
                    .buttonStyle(.plain)
                    .help("Copy Password")
                    .accessibilityLabel("Copy Password")
                }

                if summary.hasTOTP {
                    // Fixed 68pt width prevents adjacent buttons from shifting when label switches to "Copied" (§9.6 #7)
                    let isCopied = copiedKey == "\(summary.id)-c"
                    let cachedTOTP = liveTOTPCodes[summary.id]
                    let effectivePeriod = max(1, cachedTOTP?.period ?? 30)
                    let currentStep = Int(Date().timeIntervalSince1970) / effectivePeriod
                    let formattedLiveCode = (cachedTOTP?.step == currentStep ? cachedTOTP?.code : nil)
                        .map(formatSixDigitCode)
                    Button {
                        copyTOTP(accountID: accountID, cipherID: summary.id, key: "\(summary.id)-c")
                        VaultAccessibility.announce(appState.localized("Copied verification code"))
                    } label: {
                        Group {
                            if isCopied {
                                Text("Copied")
                            } else if let formattedLiveCode {
                                Text(formattedLiveCode)
                                    .environment(\.layoutDirection, .leftToRight)
                                    .privacySensitive()
                            } else {
                                Text("Code")
                            }
                        }
                        .font(.system(size: 12, weight: .semibold, design: isCopied ? .default : .monospaced))
                        .monospacedDigit()
                        .frame(width: 68, height: 30)
                        .background(VaultTokens.Colors.cardBackground, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    }
                    .buttonStyle(.plain)
                    .help("Copy Verification Code")
                    .accessibilityLabel("Copy Verification Code")
                    .accessibilityValue(formattedLiveCode.map(Text.init) ?? Text("Code"))
                    .task(id: "\(summary.id)-\(effectivePeriod)-\(currentStep)") {
                        if let cached = liveTOTPCodes[summary.id],
                           cached.step == Int(Date().timeIntervalSince1970) / max(1, cached.period) {
                            return
                        }
                        try? await Task.sleep(for: .milliseconds(150))
                        guard !Task.isCancelled else { return }
                        await loadLiveTOTP(accountID: accountID, cipherID: summary.id)
                    }
                }
            }
        }
        .padding(.horizontal, 8)
        .frame(height: 46)
        .background(
            isActive ? VaultTokens.Colors.subtleFill.opacity(0.8) : Color.clear,
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .onHover { hovering in
            if hovering {
                selectedRowID = summary.id
            }
        }
    }

    private func refreshQuickResults(accountID: String) async {
        let trimmed = quickQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            quickResults = []
            return
        }
        if let results = try? await appState.core.searchSummaries(
            accountID: accountID,
            query: trimmed,
            scope: .active,
            typeFilter: nil,
            folderID: nil
        ) {
            quickResults = results
        }
    }

    private func copySecretField(
        accountID: String,
        cipherID: String,
        field: SecretFieldKind,
        key: String
    ) {
        let lifetime = appState.settingsModel.clipboardLifetime.timeInterval
        Task {
            if let value = try? await appState.core.revealSecret(
                accountID: accountID,
                cipherID: cipherID,
                field: field
            ) {
                appState.platformBridge.copySecret(value, lifetime: lifetime)
                try? await appState.core.recordUse(
                    accountID: accountID,
                    cipherID: cipherID,
                    context: "menubar"
                )
                flashCopied(key)
            }
        }
    }

    private func loadLiveTOTP(accountID: String, cipherID: String) async {
        let now = Date()
        if let snapshot = try? await appState.core.totpCode(
            accountID: accountID,
            cipherID: cipherID,
            at: now
        ) {
            let period = max(1, snapshot.period)
            let resolvedStep = Int(now.timeIntervalSince1970) / period
            liveTOTPCodes[cipherID] = CachedMenuBarTOTP(period: period, step: resolvedStep, code: snapshot.code)
        }
    }

    private func formatSixDigitCode(_ raw: String) -> String {
        guard raw.count == 6 else { return raw }
        let idx = raw.index(raw.startIndex, offsetBy: 3)
        return "\(raw[..<idx]) \(raw[idx...])"
    }

    private func copyTOTP(accountID: String, cipherID: String, key: String) {
        let lifetime = appState.settingsModel.clipboardLifetime.timeInterval
        Task {
            if let snapshot = try? await appState.core.totpCode(
                accountID: accountID,
                cipherID: cipherID,
                at: Date()
            ) {
                appState.platformBridge.copySecret(snapshot.code, lifetime: lifetime)
                try? await appState.core.recordUse(
                    accountID: accountID,
                    cipherID: cipherID,
                    context: "menubar.totp"
                )
                flashCopied(key)
            }
        }
    }

    private func generateAndCopyPassword(accountID: String) {
        let lifetime = appState.settingsModel.clipboardLifetime.timeInterval
        appState.generatorModel.mode = .password
        let generated = appState.generatorModel.generate()
        guard !generated.isEmpty else { return }

        appState.platformBridge.copySecret(generated, lifetime: lifetime)
        flashCopied("gen")
        Task {
            await appState.generatorModel.recordSecret(generated, accountID: accountID)
        }
    }

    private func flashCopied(_ key: String) {
        copiedResetTask?.cancel()
        copiedKey = key
        copiedResetTask = Task {
            try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
            guard !Task.isCancelled else { return }
            if copiedKey == key {
                copiedKey = nil
            }
        }
    }

    private func openMainWindow() {
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "main")
    }
}

// MARK: - Window Chrome Controllers (§7.1 Compact Login 560×500 & §7.11 Settings)

private enum MacRootWindowChromeMode: Equatable {
    case loading
    case compactLogin
    case mainWorkspace
}

private struct MacRootWindowChromeController: NSViewRepresentable {
    let mode: MacRootWindowChromeMode

    func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    func makeNSView(context: Context) -> WindowAttachObserverView {
        let view = WindowAttachObserverView()
        let coordinator = context.coordinator
        view.onWindowAttached = { [weak coordinator] window in
            coordinator?.apply(mode: coordinator?.pendingMode ?? .loading, to: window, allowAnimation: false)
        }
        coordinator.pendingMode = mode
        return view
    }

    func updateNSView(_ nsView: WindowAttachObserverView, context: Context) {
        context.coordinator.pendingMode = mode
        if let window = nsView.window {
            context.coordinator.apply(mode: mode, to: window, allowAnimation: true)
        }
    }

    @MainActor
    final class Coordinator {
        private static let loginContentSize = NSSize(width: 560, height: 500)
        private static let defaultWorkspaceContentSize = NSSize(width: 1280, height: 800)
        private static let minWorkspaceSize = NSSize(width: 720, height: 540)

        var pendingMode: MacRootWindowChromeMode = .loading
        private var appliedMode: MacRootWindowChromeMode?
        private var savedWorkspaceFrame: NSRect?

        func apply(mode: MacRootWindowChromeMode, to window: NSWindow, allowAnimation: Bool) {
            guard mode != .loading else { return }
            guard appliedMode != mode else { return }

            let previousMode = appliedMode
            let shouldAnimate = allowAnimation && previousMode != nil

            if previousMode == .mainWorkspace && mode == .compactLogin {
                savedWorkspaceFrame = window.frame
            }

            appliedMode = mode

            switch mode {
            case .loading:
                break

            case .compactLogin:
                window.title = "OpenVault"
                window.titleVisibility = .hidden
                window.titlebarAppearsTransparent = true
                window.styleMask.insert(.fullSizeContentView)
                window.styleMask.remove(.resizable)
                window.isMovableByWindowBackground = true
                window.standardWindowButton(.zoomButton)?.isEnabled = false

                let targetRect = window.frameRect(
                    forContentRect: NSRect(origin: .zero, size: Self.loginContentSize)
                )
                let positioned = Self.centeredFrame(
                    size: targetRect.size,
                    around: previousMode != nil ? window.frame : nil,
                    on: window.screen ?? NSScreen.main
                )
                window.minSize = targetRect.size
                window.maxSize = targetRect.size
                window.setFrame(positioned, display: true, animate: shouldAnimate)

            case .mainWorkspace:
                window.title = "OpenVault"
                window.titleVisibility = .visible
                window.titlebarAppearsTransparent = false
                window.styleMask.insert(.resizable)
                window.isMovableByWindowBackground = false
                window.standardWindowButton(.zoomButton)?.isEnabled = true
                window.minSize = Self.minWorkspaceSize
                window.maxSize = NSSize(
                    width: CGFloat.greatestFiniteMagnitude,
                    height: CGFloat.greatestFiniteMagnitude
                )

                // Only resize when transitioning out of compact login (or when currently smaller than min workspace).
                if previousMode == .compactLogin
                    || window.frame.width < Self.minWorkspaceSize.width
                    || window.frame.height < Self.minWorkspaceSize.height {
                    let targetFrame: NSRect
                    if let saved = savedWorkspaceFrame {
                        targetFrame = Self.clampedFrame(saved, to: window.screen ?? NSScreen.main)
                    } else {
                        let contentRect = window.frameRect(
                            forContentRect: NSRect(origin: .zero, size: Self.defaultWorkspaceContentSize)
                        )
                        targetFrame = Self.centeredFrame(
                            size: contentRect.size,
                            around: previousMode != nil ? window.frame : nil,
                            on: window.screen ?? NSScreen.main
                        )
                    }
                    window.setFrame(targetFrame, display: true, animate: shouldAnimate)
                }
            }
        }

        private static func centeredFrame(
            size: NSSize,
            around referenceFrame: NSRect?,
            on screen: NSScreen?
        ) -> NSRect {
            let visible = screen?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
            let clampedSize = NSSize(
                width: min(size.width, visible.width),
                height: min(size.height, visible.height)
            )
            let centerX = referenceFrame?.midX ?? visible.midX
            let centerY = referenceFrame?.midY ?? visible.midY
            let raw = NSRect(
                x: round(centerX - clampedSize.width / 2),
                y: round(centerY - clampedSize.height / 2),
                width: clampedSize.width,
                height: clampedSize.height
            )
            return clampedFrame(raw, to: screen)
        }

        private static func clampedFrame(_ frame: NSRect, to screen: NSScreen?) -> NSRect {
            guard let visible = screen?.visibleFrame else { return frame }
            var adjusted = frame
            adjusted.size.width = min(adjusted.size.width, visible.width)
            adjusted.size.height = min(adjusted.size.height, visible.height)
            adjusted.origin.x = min(max(adjusted.origin.x, visible.minX), visible.maxX - adjusted.size.width)
            adjusted.origin.y = min(max(adjusted.origin.y, visible.minY), visible.maxY - adjusted.size.height)
            return adjusted
        }
    }
}

/// Disables minimize and zoom buttons on the macOS Settings window per §1.1 #13 & §7.11.
private struct MacSettingsWindowConfigurator: NSViewRepresentable {
    func makeNSView(context: Context) -> WindowAttachObserverView {
        let view = WindowAttachObserverView()
        view.onWindowAttached = { window in
            Self.configure(window)
        }
        return view
    }

    func updateNSView(_ nsView: WindowAttachObserverView, context: Context) {
        if let window = nsView.window {
            Self.configure(window)
        }
    }

    @MainActor
    private static func configure(_ window: NSWindow) {
        window.styleMask.remove(.resizable)
        window.standardWindowButton(.miniaturizeButton)?.isEnabled = false
        window.standardWindowButton(.zoomButton)?.isEnabled = false
    }
}

private final class WindowAttachObserverView: NSView {
    var onWindowAttached: (@MainActor (NSWindow) -> Void)?

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        guard let window else { return }
        onWindowAttached?(window)
    }
}
