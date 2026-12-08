import AppKit
import Observation
import SwiftUI
import VaultCoreAPI
import VaultDesignSystem
import VaultGenerators
import VaultProtocol
import VaultSharedUI
import VaultViewModels

// MARK: - App Delegate

@MainActor
final class OpenVaultAppDelegate: NSObject, NSApplicationDelegate {
    weak var clipboard: MacClipboard?
    weak var timeoutMonitor: MacSessionTimeoutMonitor?

    func applicationWillTerminate(_ notification: Notification) {
        clipboard?.clearIfOwned()
        timeoutMonitor?.stop()
    }
}

// MARK: - Sidebar Navigation Model

enum MacSidebarDestination: Hashable {
    case allItems
    case favorites
    case codes
    case type(CipherType)
    case folder(String)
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
        case .allItems, .favorites, .type, .folder, .archive, .trash:
            return false
        }
    }

    var title: String {
        switch self {
        case .allItems:
            return "All Items"
        case .favorites:
            return "Favorites"
        case .codes:
            return "Codes"
        case .type(let cipherType):
            return cipherType.macDisplayTitle
        case .folder:
            return "Folder"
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
    var macDisplayTitle: String {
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
    var macDisplayTitle: String {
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

    private var cachedUnlockModel: UnlockViewModel?
    private var hasStarted: Bool = false

    // Shared UI command & sheet state driven from menu bar shortcuts and main workspace.
    var sidebarSelection: MacSidebarDestination? = .allItems
    var isSearchPresented: Bool = false
    var activeEditModel: ItemEditViewModel?
    var isPresentingAddAccountSheet: Bool = false
    var isPresentingNewFolderAlert: Bool = false
    var newFolderName: String = ""
    var renamingFolder: FolderSummary?
    var renameFolderName: String = ""

    init() {
        let clipboard = MacClipboard()
        let sshPresenter = MacSSHApprovalPresenter()
        let core = XPCVaultCoreClient { request in
            await sshPresenter.present(request)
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
    }

    var preferredColorScheme: ColorScheme? {
        switch settingsModel.appearance {
        case .system:
            return nil
        case .light:
            return .light
        case .dark:
            return .dark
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

    func startIfNeeded(appDelegate: OpenVaultAppDelegate) async {
        appDelegate.clipboard = clipboard
        appDelegate.timeoutMonitor = timeoutMonitor

        guard !hasStarted else { return }
        hasStarted = true

        timeoutMonitor.start()
        await sessionModel.start()
        await settingsModel.loadStatus(for: sessionModel.activeAccount)
    }

    func unlockViewModel(for account: AccountInfo) -> UnlockViewModel {
        if let existing = cachedUnlockModel {
            if existing.account.id != account.id || existing.account.biometricEnabled != account.biometricEnabled {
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

        activeEditModel = nil
        isPresentingNewFolderAlert = false
        renamingFolder = nil
        isSearchPresented = false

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
            await syncModel.loadOutbox(accountID: account.id)

        case .locked(let account):
            _ = unlockViewModel(for: account)
            await settingsModel.loadStatus(for: account)

        case .signedOut, .loading:
            cachedUnlockModel = nil
            await settingsModel.loadStatus(for: nil)
        }
    }

    func applySidebarSelection(_ destination: MacSidebarDestination, accountID: String) async {
        switch destination {
        case .allItems:
            vaultListModel.scope = .active
            vaultListModel.favoritesOnly = false
            vaultListModel.typeFilter = nil
            vaultListModel.folderFilter = nil
            await vaultListModel.load(accountID: accountID)

        case .favorites:
            vaultListModel.scope = .active
            vaultListModel.favoritesOnly = true
            vaultListModel.typeFilter = nil
            vaultListModel.folderFilter = nil
            await vaultListModel.load(accountID: accountID)

        case .type(let cipherType):
            vaultListModel.scope = .active
            vaultListModel.favoritesOnly = false
            vaultListModel.typeFilter = cipherType
            vaultListModel.folderFilter = nil
            await vaultListModel.load(accountID: accountID)

        case .folder(let folderID):
            vaultListModel.scope = .active
            vaultListModel.favoritesOnly = false
            vaultListModel.typeFilter = nil
            vaultListModel.folderFilter = folderID
            await vaultListModel.load(accountID: accountID)

        case .archive:
            vaultListModel.scope = .archived
            vaultListModel.favoritesOnly = false
            vaultListModel.typeFilter = nil
            vaultListModel.folderFilter = nil
            await vaultListModel.load(accountID: accountID)

        case .trash:
            vaultListModel.scope = .trashed
            vaultListModel.favoritesOnly = false
            vaultListModel.typeFilter = nil
            vaultListModel.folderFilter = nil
            await vaultListModel.load(accountID: accountID)

        case .codes:
            vaultListModel.selectedCipherID = nil
            if vaultListModel.summaries.isEmpty {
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

    // MARK: - Command Actions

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
            _ = try? await syncModel.sync(accountID: account.id, forceFullSync: false)
            await vaultListModel.load(accountID: account.id)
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
                .preferredColorScheme(appState.preferredColorScheme)
                .modifier(OptionalLocaleModifier(locale: appState.localeOverride))
                .task {
                    await appState.startIfNeeded(appDelegate: appDelegate)
                }
        }
        .defaultSize(width: 1120, height: 740)
        .commands {
            OpenVaultCommands(appState: appState)
        }

        Settings {
            MacSettingsSceneView(appState: appState)
                .environment(\.platformBridge, appState.platformBridge)
                .preferredColorScheme(appState.preferredColorScheme)
                .modifier(OptionalLocaleModifier(locale: appState.localeOverride))
        }

        MenuBarExtra("OpenVault", image: "OpenVaultMenuBar") {
            MacMenuBarPopoverView(appState: appState)
                .environment(\.platformBridge, appState.platformBridge)
                .preferredColorScheme(appState.preferredColorScheme)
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

// MARK: - Menu Commands

private struct OpenVaultCommands: Commands {
    let appState: MacAppState

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("New Item") {
                appState.beginCreatingNewItem()
            }
            .keyboardShortcut("n", modifiers: .command)
            .disabled(!appState.sessionModel.phase.isUnlocked)
        }

        CommandMenu("Vault") {
            Button("Search Vault") {
                appState.focusSearch()
            }
            .keyboardShortcut("k", modifiers: .command)
            .disabled(!appState.sessionModel.phase.isUnlocked)

            Button("Sync Vault") {
                appState.triggerSync()
            }
            .keyboardShortcut("r", modifiers: .command)
            .disabled(!appState.sessionModel.phase.isUnlocked)

            Divider()

            Button("Lock Vault") {
                appState.lockVault()
            }
            .keyboardShortcut("l", modifiers: [.shift, .command])
            .disabled(!appState.sessionModel.phase.isUnlocked)
        }
    }
}

// MARK: - Root Scene Switching

private struct MacRootSceneView: View {
    @Bindable var appState: MacAppState

    var body: some View {
        Group {
            switch appState.sessionModel.phase {
            case .loading:
                VStack(spacing: VaultTokens.Spacing.md) {
                    OpenVaultMark(size: 56)
                    ProgressView("Loading OpenVault…")
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)

            case .signedOut:
                LoginScreen(
                    viewModel: appState.loginModel,
                    onAuthenticated: {
                        Task {
                            await appState.sessionModel.refreshAccounts()
                        }
                    }
                )
                .frame(minWidth: 480, minHeight: 520)

            case .locked(let account):
                UnlockScreen(
                    viewModel: appState.unlockViewModel(for: account),
                    onSignOut: {
                        Task {
                            await appState.sessionModel.signOut(accountID: account.id)
                        }
                    }
                )
                .frame(minWidth: 460, minHeight: 460)

            case .unlocked(let account):
                MacMainWorkspaceView(appState: appState, account: account)
            }
        }
        .id(appState.sessionModel.contentGeneration)
        .onChange(of: appState.sessionModel.contentGeneration) { _, _ in
            appState.handleContentGenerationChanged()
        }
        .onChange(of: appState.sessionModel.phase) { _, _ in
            Task {
                await appState.handlePhaseChanged()
            }
        }
        .onChange(of: appState.settingsModel.autoLockPolicy) { _, _ in
            appState.timeoutMonitor.notePolicyChanged()
        }
        .onChange(of: appState.sessionModel.vaultChangeRevision) { _, _ in
            guard case .unlocked(let account) = appState.sessionModel.phase else { return }
            Task {
                await appState.vaultListModel.load(accountID: account.id)
                await appState.syncModel.loadOutbox(accountID: account.id)
            }
        }
        .sheet(isPresented: $appState.isPresentingAddAccountSheet) {
            LoginScreen(
                viewModel: LoginViewModel(core: appState.core),
                onAuthenticated: {
                    appState.isPresentingAddAccountSheet = false
                    Task {
                        await appState.sessionModel.refreshAccounts()
                    }
                }
            )
            .frame(minWidth: 460, minHeight: 500)
        }
    }
}

// MARK: - 3-Column Native macOS Workspace

private struct MacMainWorkspaceView: View {
    @Bindable var appState: MacAppState
    let account: AccountInfo

    @State private var columnVisibility: NavigationSplitViewVisibility = .all

    var body: some View {
        NavigationSplitView(columnVisibility: $columnVisibility) {
            sidebarColumn
                .navigationSplitViewColumnWidth(min: 200, ideal: 225, max: 280)
        } content: {
            listColumn
                .navigationSplitViewColumnWidth(min: 260, ideal: 310, max: 420)
        } detail: {
            detailColumn
                .navigationSplitViewColumnWidth(min: 380, ideal: 560)
        }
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
            .frame(minWidth: 520, minHeight: 560)
        }
        .alert("New Folder", isPresented: $appState.isPresentingNewFolderAlert) {
            TextField("Folder name", text: $appState.newFolderName)
            Button("Create") {
                let name = appState.newFolderName
                appState.newFolderName = ""
                Task {
                    _ = try? await appState.vaultListModel.createFolder(
                        accountID: account.id,
                        name: name
                    )
                }
            }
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
            Button("Cancel", role: .cancel) {
                appState.renamingFolder = nil
                appState.renameFolderName = ""
            }
        }
        .onChange(of: appState.sidebarSelection) { _, newValue in
            guard let destination = newValue else { return }
            Task {
                await appState.applySidebarSelection(destination, accountID: account.id)
            }
        }
        .onChange(of: appState.vaultListModel.searchQuery) { _, _ in
            Task {
                await appState.vaultListModel.search(accountID: account.id)
            }
        }
        .task(id: account.id) {
            await appState.applySidebarSelection(appState.sidebarSelection ?? .allItems, accountID: account.id)
        }
    }

    // MARK: Sidebar Column

    private var sidebarColumn: some View {
        List(selection: $appState.sidebarSelection) {
            Section("Vault") {
                Label("All Items", systemImage: "tray.full.fill")
                    .tag(MacSidebarDestination.allItems)

                Label("Favorites", systemImage: "star.fill")
                    .tag(MacSidebarDestination.favorites)

                Label("Codes", systemImage: "clock.badge.checkmark.fill")
                    .tag(MacSidebarDestination.codes)
            }

            Section("Types") {
                ForEach(CipherType.allCases, id: \.self) { cipherType in
                    Label(cipherType.macDisplayTitle, systemImage: cipherType.macSystemImage)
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
                                Task {
                                    try? await appState.vaultListModel.deleteFolder(
                                        accountID: account.id,
                                        folderID: folder.id
                                    )
                                    if appState.sidebarSelection == .folder(folder.id) {
                                        appState.sidebarSelection = .allItems
                                    }
                                }
                            }
                        }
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
                }
            }

            Section("Tools") {
                Label("Send", systemImage: "paperplane.fill")
                    .tag(MacSidebarDestination.send)

                Label("Generator", systemImage: "wand.and.stars")
                    .tag(MacSidebarDestination.generator)

                Label("Audit", systemImage: "shield.lefthalf.filled")
                    .tag(MacSidebarDestination.audit)

                Label("Sync", systemImage: "arrow.triangle.2.circlepath")
                    .badge(appState.vaultListModel.outboxIssuesCount)
                    .tag(MacSidebarDestination.sync)
            }

            Section("Status") {
                Label("Archive", systemImage: "archivebox.fill")
                    .tag(MacSidebarDestination.archive)

                Label("Trash", systemImage: "trash.fill")
                    .tag(MacSidebarDestination.trash)
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom) {
            sidebarAccountFooter
        }
    }

    private var sidebarAccountFooter: some View {
        HStack(spacing: VaultTokens.Spacing.sm) {
            Menu {
                ForEach(appState.sessionModel.accounts) { candidate in
                    Button {
                        guard candidate.id != account.id else { return }
                        Task {
                            await appState.sessionModel.switchAccount(candidate.id)
                        }
                    } label: {
                        if candidate.id == account.id {
                            Label(candidate.email, systemImage: "checkmark")
                        } else {
                            Text(candidate.email)
                        }
                    }
                }

                Divider()

                Button("Add Account…") {
                    appState.isPresentingAddAccountSheet = true
                }

                Button("Lock Vault") {
                    appState.lockVault()
                }

                Button("Sign Out", role: .destructive) {
                    Task {
                        await appState.sessionModel.signOut(accountID: account.id)
                    }
                }
            } label: {
                HStack(spacing: VaultTokens.Spacing.xs) {
                    Image(systemName: "person.crop.circle.fill")
                        .foregroundStyle(.secondary)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(account.email)
                            .font(.caption.weight(.medium))
                            .lineLimit(1)
                        Text(account.serverURL)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .menuStyle(.borderlessButton)

            Button {
                appState.lockVault()
            } label: {
                Image(systemName: "lock.fill")
            }
            .buttonStyle(.borderless)
            .help("Lock Vault (⇧⌘L)")
        }
        .padding(.horizontal, VaultTokens.Spacing.md)
        .padding(.vertical, VaultTokens.Spacing.sm)
        .background(.bar)
    }

    // MARK: List Column

    private var listColumn: some View {
        @Bindable var vaultListModel = appState.vaultListModel

        return VStack(spacing: 0) {
            if let banner = vaultListModel.undoBanner {
                HStack(spacing: VaultTokens.Spacing.sm) {
                    Text(banner.message)
                        .font(VaultTokens.Typography.caption)
                        .lineLimit(1)
                    Spacer()
                    Button("Undo") {
                        Task {
                            try? await vaultListModel.performUndo(accountID: account.id)
                        }
                    }
                    .buttonStyle(.borderless)
                    .font(.caption.weight(.semibold))
                    Button {
                        vaultListModel.dismissUndoBanner()
                    } label: {
                        Image(systemName: "xmark")
                            .font(.caption2)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, VaultTokens.Spacing.md)
                .padding(.vertical, VaultTokens.Spacing.sm)
                .background(.thinMaterial)
                Divider()
            }

            List(selection: Binding(
                get: { vaultListModel.selectedCipherID },
                set: { newID in
                    vaultListModel.selectedCipherID = newID
                    if newID != nil, appState.sidebarSelection?.isWorkspaceOnly == true {
                        appState.sidebarSelection = .allItems
                    }
                }
            )) {
                ForEach(vaultListModel.summaries) { summary in
                    VaultItemRow(summary: summary)
                        .tag(summary.id)
                        .contextMenu {
                            rowContextMenu(for: summary)
                        }
                }
            }
            .listStyle(.inset)
            .overlay {
                if vaultListModel.isLoading && vaultListModel.summaries.isEmpty {
                    ProgressView("Loading items…")
                } else if vaultListModel.summaries.isEmpty {
                    ContentUnavailableView(
                        vaultListModel.searchQuery.isEmpty ? "No Items" : "No Matching Items",
                        systemImage: vaultListModel.searchQuery.isEmpty ? "tray" : "magnifyingglass",
                        description: Text(
                            vaultListModel.searchQuery.isEmpty
                                ? "Create a new item or sync your vault to see items here."
                                : "Try a different search term or clear your filter."
                        )
                    )
                }
            }
        }
        .navigationTitle(listColumnTitle)
        .searchable(
            text: $vaultListModel.searchQuery,
            isPresented: $appState.isSearchPresented,
            placement: .toolbar,
            prompt: "Search Vault"
        )
        .toolbar {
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

                if appState.sidebarSelection == .trash {
                    Button(role: .destructive) {
                        Task {
                            _ = try? await vaultListModel.emptyTrash(accountID: account.id)
                        }
                    } label: {
                        Label("Empty Trash", systemImage: "trash.slash")
                    }
                    .disabled(vaultListModel.summaries.isEmpty)
                    .help("Empty Trash")
                }

                Button {
                    appState.triggerSync()
                } label: {
                    Label("Sync", systemImage: "arrow.triangle.2.circlepath")
                }
                .disabled(appState.syncModel.isSyncing)
                .help("Sync Vault (⌘R)")

                Button {
                    appState.beginCreatingNewItem()
                } label: {
                    Label("New Item", systemImage: "plus")
                }
                .help("New Item (⌘N)")
            }
        }
    }

    private var listColumnTitle: String {
        switch appState.sidebarSelection {
        case .folder(let folderID):
            return appState.vaultListModel.folders.first(where: { $0.id == folderID })?.name ?? "Folder"
        case .some(let destination):
            return destination.isWorkspaceOnly ? "Vault" : destination.title
        case .none:
            return "All Items"
        }
    }

    @ViewBuilder
    private func rowContextMenu(for summary: CipherSummary) -> some View {
        if summary.isTrashed {
            Button("Restore") {
                Task {
                    try? await appState.vaultListModel.restoreCipher(
                        accountID: account.id,
                        cipherID: summary.id
                    )
                }
            }
            Button("Delete Permanently", role: .destructive) {
                Task {
                    try? await appState.vaultListModel.permanentlyDeleteCipher(
                        accountID: account.id,
                        cipherID: summary.id
                    )
                }
            }
        } else {
            if summary.isArchived {
                Button("Unarchive") {
                    Task {
                        try? await appState.vaultListModel.unarchiveCipher(
                            accountID: account.id,
                            cipherID: summary.id
                        )
                    }
                }
            } else {
                Button("Archive") {
                    Task {
                        try? await appState.vaultListModel.archiveCipher(
                            accountID: account.id,
                            cipherID: summary.id
                        )
                    }
                }
            }

            Button("Move to Trash", role: .destructive) {
                Task {
                    try? await appState.vaultListModel.trashCipher(
                        accountID: account.id,
                        cipherID: summary.id
                    )
                }
            }
        }
    }

    // MARK: Detail Column

    @ViewBuilder
    private var detailColumn: some View {
        let clipboardLifetime = appState.settingsModel.clipboardLifetime.timeInterval

        switch appState.sidebarSelection {
        case .codes:
            CodesScreen(
                viewModel: appState.codesModel,
                accountID: account.id,
                clipboardLifetime: clipboardLifetime
            )

        case .send:
            SendWorkspaceScreen(
                viewModel: appState.sendModel,
                accountID: account.id,
                serverBaseURL: account.serverURL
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
                ItemDetailScreen(
                    viewModel: appState.itemDetailModel,
                    accountID: account.id,
                    cipherID: selectedID,
                    clipboardLifetime: clipboardLifetime,
                    onEdit: { cipher in
                        appState.beginEditing(cipher: cipher)
                    },
                    onTrash: {
                        Task {
                            if selectedSummary?.isTrashed == true {
                                try? await appState.vaultListModel.restoreCipher(
                                    accountID: account.id,
                                    cipherID: selectedID
                                )
                            } else {
                                try? await appState.vaultListModel.trashCipher(
                                    accountID: account.id,
                                    cipherID: selectedID
                                )
                            }
                            appState.itemDetailModel.clear()
                        }
                    },
                    onArchive: {
                        Task {
                            if selectedSummary?.isArchived == true {
                                try? await appState.vaultListModel.unarchiveCipher(
                                    accountID: account.id,
                                    cipherID: selectedID
                                )
                            } else {
                                try? await appState.vaultListModel.archiveCipher(
                                    accountID: account.id,
                                    cipherID: selectedID
                                )
                            }
                            appState.itemDetailModel.clear()
                        }
                    }
                )
                .id(selectedID)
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

private struct EditSheetToken: Identifiable {
    let id = UUID()
    let viewModel: ItemEditViewModel
}

// MARK: - Settings Scene (Command-,)

private struct MacSettingsSceneView: View {
    let appState: MacAppState

    var body: some View {
        Group {
            if let account = appState.sessionModel.activeAccount {
                SettingsScreen(
                    settingsModel: appState.settingsModel,
                    syncModel: appState.syncModel,
                    auditModel: appState.auditModel,
                    transferModel: appState.transferModel,
                    sessionModel: appState.sessionModel,
                    account: account,
                    folders: appState.vaultListModel.folders
                )
            } else {
                ContentUnavailableView(
                    "No Account Signed In",
                    systemImage: "gearshape",
                    description: Text("Sign in to your OpenVault account to configure security, sync, and vault settings.")
                )
            }
        }
        .frame(minWidth: 580, minHeight: 440)
    }
}

// MARK: - Menu Bar Extra Popover

private struct MacMenuBarPopoverView: View {
    @Environment(\.openWindow) private var openWindow
    let appState: MacAppState

    @State private var quickQuery: String = ""
    @State private var quickResults: [CipherSummary] = []
    @State private var statusFeedback: String?

    var body: some View {
        VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
            switch appState.sessionModel.phase {
            case .unlocked(let account):
                unlockedMenuContent(account: account)

            case .locked(let account):
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                    Label("Vault Locked", systemImage: "lock.fill")
                        .font(VaultTokens.Typography.headline)
                    Text(account.email)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)

                    if account.biometricEnabled {
                        ProminentActionButton(
                            title: "Unlock with Touch ID",
                            systemImage: "touchid",
                            fullWidth: true
                        ) {
                            Task {
                                let reason = "Unlock OpenVault for \(account.email)"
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

            case .signedOut, .loading:
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                    Label("OpenVault", systemImage: "key.fill")
                        .font(VaultTokens.Typography.headline)
                    Text("Sign in to access your vault from the menu bar.")
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                    Button("Open OpenVault") {
                        openMainWindow()
                    }
                    .frame(maxWidth: .infinity)
                }
            }
        }
        .padding(VaultTokens.Spacing.md)
        .frame(width: 320)
        .onChange(of: appState.sessionModel.contentGeneration) { _, _ in
            quickQuery = ""
            quickResults = []
            statusFeedback = nil
        }
    }

    @ViewBuilder
    private func unlockedMenuContent(account: AccountInfo) -> some View {
        HStack(spacing: VaultTokens.Spacing.xs) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(.secondary)
            TextField("Quick Search…", text: $quickQuery)
                .textFieldStyle(.plain)
        }
        .padding(.horizontal, VaultTokens.Spacing.sm)
        .padding(.vertical, VaultTokens.Spacing.xs)
        .background(VaultTokens.Colors.subtleFill, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .task(id: quickQuery) {
            await refreshQuickResults(accountID: account.id)
        }

        if let statusFeedback {
            Text(statusFeedback)
                .font(VaultTokens.Typography.caption)
                .foregroundStyle(.secondary)
                .transition(.opacity)
        }

        ScrollView {
            LazyVStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                let items = displayedQuickItems
                if items.isEmpty {
                    Text(quickQuery.isEmpty ? "No recent items" : "No matches")
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .center)
                        .padding(.vertical, VaultTokens.Spacing.md)
                } else {
                    ForEach(items) { summary in
                        quickItemRow(summary: summary, accountID: account.id)
                    }
                }
            }
        }
        .frame(maxHeight: 220)

        Divider()

        HStack(spacing: VaultTokens.Spacing.sm) {
            Button {
                generateAndCopyPassword(accountID: account.id)
            } label: {
                Label("Generate", systemImage: "wand.and.stars")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)

            Spacer()

            Button {
                appState.lockVault()
            } label: {
                Label("Lock", systemImage: "lock.fill")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)

            Button {
                openMainWindow()
            } label: {
                Label("Open", systemImage: "macwindow")
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
        }
    }

    private var displayedQuickItems: [CipherSummary] {
        let trimmed = quickQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            return Array(quickResults.prefix(8))
        }
        return Array(appState.vaultListModel.summaries.prefix(6))
    }

    private func quickItemRow(summary: CipherSummary, accountID: String) -> some View {
        HStack(spacing: VaultTokens.Spacing.sm) {
            VStack(alignment: .leading, spacing: 1) {
                Text(summary.name)
                    .font(VaultTokens.Typography.subheadline.weight(.medium))
                    .lineLimit(1)
                if let subtitle = summary.subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }

            Spacer(minLength: VaultTokens.Spacing.xs)

            if let username = summary.subtitle, !username.isEmpty, summary.type == .login {
                Button {
                    appState.platformBridge.copyPlaintext(username)
                    showFeedback("Copied username")
                } label: {
                    Image(systemName: "person")
                }
                .buttonStyle(.borderless)
                .help("Copy Username")
            }

            if summary.type == .login {
                Button {
                    copySecretField(accountID: accountID, cipherID: summary.id, field: .password, label: "password")
                } label: {
                    Image(systemName: "key.fill")
                }
                .buttonStyle(.borderless)
                .help("Copy Password")
            }

            if summary.hasTOTP {
                Button {
                    copyTOTP(accountID: accountID, cipherID: summary.id)
                } label: {
                    Image(systemName: "clock")
                }
                .buttonStyle(.borderless)
                .help("Copy Verification Code")
            }
        }
        .padding(.horizontal, VaultTokens.Spacing.xs)
        .padding(.vertical, 4)
        .contentShape(Rectangle())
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
        label: String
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
                showFeedback("Copied \(label)")
            }
        }
    }

    private func copyTOTP(accountID: String, cipherID: String) {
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
                showFeedback("Copied verification code")
            }
        }
    }

    private func generateAndCopyPassword(accountID: String) {
        let lifetime = appState.settingsModel.clipboardLifetime.timeInterval
        appState.generatorModel.mode = .password
        let generated = appState.generatorModel.generate()
        guard !generated.isEmpty else { return }

        appState.platformBridge.copySecret(generated, lifetime: lifetime)
        showFeedback("Generated & copied password")
        Task {
            await appState.generatorModel.recordSecret(generated, accountID: accountID)
        }
    }

    private func showFeedback(_ message: String) {
        statusFeedback = message
        Task {
            try? await Task.sleep(for: .seconds(1.8))
            if statusFeedback == message {
                statusFeedback = nil
            }
        }
    }

    private func openMainWindow() {
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "main")
    }
}
