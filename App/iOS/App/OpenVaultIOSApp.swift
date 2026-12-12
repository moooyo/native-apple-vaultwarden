import SwiftUI
import VaultCore
import VaultDesignSystem
import VaultProtocol
import VaultSharedUI
import VaultViewModels

// MARK: - App Entry Point

@main
struct OpenVaultIOSApp: App {
    @State private var root = IOSCompositionRoot()

    var body: some Scene {
        WindowGroup("OpenVault", id: "main") {
            IOSRootView(root: root)
                .modifier(OptionalLocaleModifier(locale: resolvedLocale))
        }
        .commands {
            OpenVaultIOSCommands()
        }
    }

    private var resolvedLocale: Locale? {
        switch root.settingsModel?.language ?? .system {
        case .system:
            return nil
        case .english:
            return Locale(identifier: "en")
        case .simplifiedChinese:
            return Locale(identifier: "zh-Hans")
        }
    }
}

private enum IOSLocalized {
    static func text(_ value: String.LocalizationValue, locale: Locale) -> String {
        var resource = LocalizedStringResource(value, bundle: .main)
        resource.locale = locale
        return String(localized: resource)
    }

    static func undoBannerMessage(_ kind: UndoActionKind, locale: Locale) -> String {
        switch kind {
        case .archived(_, let name):
            return text("Archived \"\(name)\"", locale: locale)
        case .unarchived(_, let name):
            return text("Unarchived \"\(name)\"", locale: locale)
        case .trashed(_, let name):
            return text("Moved \"\(name)\" to Trash", locale: locale)
        case .restored(_, let name):
            return text("Restored \"\(name)\"", locale: locale)
        }
    }
}

// MARK: - iPadOS External Keyboard Shortcuts & Menu Bar Commands

@MainActor
private struct IOSWorkspaceCommandActions {
    let hasSelectedItem: Bool
    let canCopyUsername: Bool
    let canCopyPassword: Bool
    let canCopyTOTP: Bool
    let newItem: () -> Void
    let newFolder: () -> Void
    let newSend: () -> Void
    let openSettings: () -> Void
    let syncVault: () -> Void
    let focusSearch: () -> Void
    let selectTab: (IOSDestination) -> Void
    let editSelectedItem: () -> Void
    let copyUsername: () -> Void
    let copyPassword: () -> Void
    let copyVerificationCode: () -> Void
    let lockVault: () -> Void
}

@MainActor
private struct IOSAuthSettingsCommandAction {
    let openSettings: () -> Void
}

private extension FocusedValues {
    @Entry var iosWorkspaceCommands: IOSWorkspaceCommandActions?
    @Entry var iosAuthSettingsCommand: IOSAuthSettingsCommandAction?
}

private struct OpenVaultIOSCommands: Commands {
    @FocusedValue(\.iosWorkspaceCommands) private var workspaceCommands
    @FocusedValue(\.iosAuthSettingsCommand) private var authSettingsCommand
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("New Item") {
                workspaceCommands?.newItem()
            }
            .keyboardShortcut("n", modifiers: .command)
            .disabled(workspaceCommands == nil)

            Button("New Folder") {
                workspaceCommands?.newFolder()
            }
            .keyboardShortcut("n", modifiers: [.shift, .command])
            .disabled(workspaceCommands == nil)

            Button("New Send") {
                workspaceCommands?.newSend()
            }
            .keyboardShortcut("n", modifiers: [.option, .command])
            .disabled(workspaceCommands == nil)

            Divider()

            Button("New Window") {
                openWindow(id: "main")
            }
            .keyboardShortcut("n", modifiers: [.control, .command])
        }

        CommandGroup(replacing: .appSettings) {
            Button("Settings") {
                if let workspaceCommands {
                    workspaceCommands.openSettings()
                } else {
                    authSettingsCommand?.openSettings()
                }
            }
            .keyboardShortcut(",", modifiers: .command)
            .disabled(workspaceCommands == nil && authSettingsCommand == nil)
        }

        CommandMenu("Vault") {
            Button("Sync Vault") {
                workspaceCommands?.syncVault()
            }
            .keyboardShortcut("r", modifiers: .command)
            .disabled(workspaceCommands == nil)

            Button("Search Vault") {
                workspaceCommands?.focusSearch()
            }
            .keyboardShortcut("k", modifiers: .command)
            .disabled(workspaceCommands == nil)

            Divider()

            Button("Edit") {
                workspaceCommands?.editSelectedItem()
            }
            .keyboardShortcut("e", modifiers: .command)
            .disabled(!(workspaceCommands?.hasSelectedItem ?? false))

            Divider()

            Button("Copy Username") {
                workspaceCommands?.copyUsername()
            }
            .keyboardShortcut("u", modifiers: [.shift, .command])
            .disabled(!(workspaceCommands?.canCopyUsername ?? false))

            Button("Copy Password") {
                workspaceCommands?.copyPassword()
            }
            .keyboardShortcut("c", modifiers: [.shift, .command])
            .disabled(!(workspaceCommands?.canCopyPassword ?? false))

            Button("Copy Verification Code") {
                workspaceCommands?.copyVerificationCode()
            }
            .keyboardShortcut("c", modifiers: [.option, .command])
            .disabled(!(workspaceCommands?.canCopyTOTP ?? false))

            Divider()

            Button("Lock Vault") {
                workspaceCommands?.lockVault()
            }
            .keyboardShortcut("l", modifiers: .command)
            .disabled(workspaceCommands == nil)
        }

        CommandGroup(after: .toolbar) {
            Button("Vault") {
                workspaceCommands?.selectTab(.vault)
            }
            .keyboardShortcut("1", modifiers: .command)
            .disabled(workspaceCommands == nil)

            Button("Codes") {
                workspaceCommands?.selectTab(.codes)
            }
            .keyboardShortcut("2", modifiers: .command)
            .disabled(workspaceCommands == nil)

            Button("Send") {
                workspaceCommands?.selectTab(.send)
            }
            .keyboardShortcut("3", modifiers: .command)
            .disabled(workspaceCommands == nil)

            Button("Generator") {
                workspaceCommands?.selectTab(.generator)
            }
            .keyboardShortcut("4", modifiers: .command)
            .disabled(workspaceCommands == nil)

            Button("Search") {
                workspaceCommands?.focusSearch()
            }
            .keyboardShortcut("5", modifiers: .command)
            .disabled(workspaceCommands == nil)
        }
    }
}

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

// MARK: - Root Scene Lifecycle & Privacy Shield

private struct IOSRootView: View {
    let root: IOSCompositionRoot

    @Environment(\.scenePhase) private var scenePhase
    @State private var sceneID = UUID()
    @State private var platformBridge: IOSPlatformBridge

    init(root: IOSCompositionRoot) {
        self.root = root
        self._platformBridge = State(initialValue: root.makeScenePlatformBridge())
    }

    private var showPrivacyShield: Bool {
        scenePhase != .active || !root.foregroundReady
    }

    var body: some View {
        ZStack {
            content
                .allowsHitTesting(!showPrivacyShield)
                .accessibilityHidden(showPrivacyShield)

            IOSPrivacyShield(isVisible: showPrivacyShield)
        }
        .background(
            IOSWindowPrivacyShieldOverlay(isVisible: showPrivacyShield)
                .allowsHitTesting(false)
        )
        .environment(\.platformBridge, platformBridge)
        .onChange(of: scenePhase, initial: true) { _, newPhase in
            root.updateScenePhase(newPhase, for: sceneID)
        }
        .onDisappear {
            platformBridge.cancelPendingDocumentOperations()
            root.removeScene(sceneID)
        }
    }

    @ViewBuilder
    private var content: some View {
        if let error = root.bootstrapError {
            IOSBootstrapErrorView(message: error) {
                Task {
                    await root.retryBootstrap()
                }
            }
        } else if let container = root.container,
                  let sessionModel = root.sessionModel,
                  let settingsModel = root.settingsModel,
                  let generatorModel = root.generatorModel,
                  let transferModel = root.transferModel,
                  let auditModel = root.auditModel,
                  let syncModel = root.syncModel {
            IOSSessionRouterView(
                root: root,
                core: container,
                scenePlatformBridge: platformBridge,
                sessionModel: sessionModel,
                settingsModel: settingsModel,
                generatorModel: generatorModel,
                transferModel: transferModel,
                auditModel: auditModel,
                syncModel: syncModel
            )
        } else {
            IOSLaunchLoadingView()
        }
    }
}

private struct IOSLaunchLoadingView: View {
    var body: some View {
        VStack(spacing: VaultTokens.Spacing.lg) {
            OpenVaultAppIconTile(size: 72)
            ProgressView()
                .controlSize(.regular)
                .accessibilityLabel("Loading OpenVault")
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
    }
}

private struct IOSBootstrapErrorView: View {
    let message: String
    let onRetry: () -> Void

    var body: some View {
        VStack(spacing: VaultTokens.Spacing.lg) {
            OpenVaultAppIconTile(size: 64)

            Text("Unable to Open Vault")
                .font(VaultTokens.Typography.title)
                .accessibilityAddTraits(.isHeader)

            Text(message)
                .font(VaultTokens.Typography.body)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 360)

            ProminentActionButton("Retry", systemImage: "arrow.clockwise", fullWidth: false) {
                onRetry()
            }
        }
        .padding(VaultTokens.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
    }
}

// MARK: - Reactive Session Router (Interruptible Zoom-Blur Unlock Exit §3.4)

private struct IOSSessionRouterView: View {
    let root: IOSCompositionRoot
    let core: any VaultCoreServicing
    let scenePlatformBridge: IOSPlatformBridge
    let sessionModel: AppSessionViewModel
    let settingsModel: SettingsViewModel
    let generatorModel: GeneratorViewModel
    let transferModel: TransferViewModel
    let auditModel: AuditViewModel
    let syncModel: SyncStatusViewModel

    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var displayedPhase: SessionPhase?
    @State private var unlockDelayTask: Task<Void, Never>?
    @State private var isShowingSignedOutSettings: Bool = false

    private var activePhase: SessionPhase {
        displayedPhase ?? sessionModel.phase
    }

    var body: some View {
        ZStack {
            switch activePhase {
            case .loading:
                IOSLaunchLoadingView()
                    .transition(.opacity)

            case .signedOut:
                IOSCenteredAuthContainer(maxWidth: horizontalSizeClass == .regular ? 420 : .infinity) {
                    IOSLoginHostView(core: core) {
                        root.recordUserActivity()
                    }
                }
                .focusedSceneValue(
                    \.iosAuthSettingsCommand,
                    IOSAuthSettingsCommandAction {
                        isShowingSignedOutSettings = true
                    }
                )
                .sheet(isPresented: $isShowingSignedOutSettings) {
                    IOSSignedOutSettingsSheet(settingsModel: settingsModel) {
                        isShowingSignedOutSettings = false
                    }
                }
                .transition(.opacity)

            case .locked(let account):
                IOSUnlockHostView(
                    core: core,
                    account: account,
                    isBiometricAutoTriggerPaused: !root.foregroundReady
                ) {
                    Task {
                        await sessionModel.signOut(accountID: account.id)
                    }
                }
                .id(account.id)
                .zIndex(2)
                .transition(VaultMotion.unlockExitTransition(reduceMotion: reduceMotion))

            case .unlocked(let account):
                IOSUnlockedWorkspace(
                    root: root,
                    core: core,
                    account: account,
                    sessionModel: sessionModel,
                    settingsModel: settingsModel,
                    generatorModel: generatorModel,
                    transferModel: transferModel,
                    auditModel: auditModel,
                    syncModel: syncModel
                )
                .id(sessionModel.contentGeneration)
                .zIndex(1)
                .transition(.opacity)
            }
        }
        .animation(VaultMotion.unlockExit(reduceMotion: reduceMotion), value: activePhase)
        .onAppear {
            if displayedPhase == nil {
                displayedPhase = sessionModel.phase
            }
            if case .unlocked(let account) = sessionModel.phase {
                root.autoSyncIfNeeded(for: account, generation: sessionModel.contentGeneration)
            }
        }
        .onChange(of: sessionModel.phase) { oldPhase, newPhase in
            unlockDelayTask?.cancel()
            switch (oldPhase, newPhase) {
            case (.locked, .unlocked):
                // Hold the lock screen for the 0.14s lock-open beat before starting the interruptible zoom-blur exit (§0, §3.4).
                if reduceMotion {
                    displayedPhase = newPhase
                } else {
                    unlockDelayTask = Task { @MainActor in
                        try? await Task.sleep(for: VaultMotion.unlockExitDelay)
                        guard !Task.isCancelled else { return }
                        displayedPhase = newPhase
                    }
                }
            default:
                displayedPhase = newPhase
            }

            switch newPhase {
            case .unlocked(let account):
                root.recordUserActivity()
                root.autoSyncIfNeeded(for: account, generation: sessionModel.contentGeneration)
                Task {
                    await settingsModel.loadStatus(for: account)
                    await root.drainPasskeyHandoffsIfUnlocked(accountID: account.id)
                }
            case .locked, .signedOut:
                scenePlatformBridge.cancelPendingDocumentOperations()
                root.clearUnlockedViewModels()
            case .loading:
                break
            }
        }
    }
}

private struct IOSCenteredAuthContainer<Content: View>: View {
    let maxWidth: CGFloat
    let content: Content

    init(maxWidth: CGFloat, @ViewBuilder content: () -> Content) {
        self.maxWidth = maxWidth
        self.content = content()
    }

    var body: some View {
        ZStack {
            VaultTokens.Colors.groupedBackground
                .ignoresSafeArea()
            content
                .frame(maxWidth: maxWidth)
        }
    }
}

private struct IOSLoginHostView: View {
    @State private var viewModel: LoginViewModel
    let onAuthenticated: () -> Void

    init(core: any VaultCoreServicing, onAuthenticated: @escaping () -> Void) {
        _viewModel = State(initialValue: LoginViewModel(core: core))
        self.onAuthenticated = onAuthenticated
    }

    var body: some View {
        LoginScreen(viewModel: viewModel, onAuthenticated: onAuthenticated)
    }
}

private struct IOSSignedOutSettingsSheet: View {
    @Bindable var settingsModel: SettingsViewModel
    let onDismiss: () -> Void

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField(
                        "Identity URL",
                        text: $settingsModel.customIdentityURL,
                        prompt: Text("Identity URL (Optional)")
                    )
                    .textContentType(.URL)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)

                    TextField(
                        "API URL",
                        text: $settingsModel.customAPIURL,
                        prompt: Text("API URL (Optional)")
                    )
                    .textContentType(.URL)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                } header: {
                    Text("Custom Server Endpoints")
                } footer: {
                    Text("Optional overrides for split-host Bitwarden or self-hosted deployments. Leave blank to derive endpoints from the server URL.")
                }
            }
            .formStyle(.grouped)
            .navigationTitle("Settings")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done", action: onDismiss)
                }
            }
        }
        .presentationSizing(.form)
    }
}

private struct IOSUnlockHostView: View {
    @State private var viewModel: UnlockViewModel
    let isBiometricAutoTriggerPaused: Bool
    let onSignOut: () -> Void

    init(
        core: any VaultCoreServicing,
        account: AccountInfo,
        isBiometricAutoTriggerPaused: Bool = false,
        onSignOut: @escaping () -> Void
    ) {
        _viewModel = State(initialValue: UnlockViewModel(core: core, account: account))
        self.isBiometricAutoTriggerPaused = isBiometricAutoTriggerPaused
        self.onSignOut = onSignOut
    }

    var body: some View {
        UnlockScreen(
            viewModel: viewModel,
            isBiometricAutoTriggerPaused: isBiometricAutoTriggerPaused,
            onSignOut: onSignOut
        )
    }
}

// MARK: - Unlocked Workspace (4 Primary Tabs + Native Bottom Search + iPad Adaptable Sidebar §6, §8)

private enum IOSDestination: Hashable {
    case vault
    case codes
    case send
    case generator
    case search
    case type(CipherType)
    case folder(String)
    case archived
    case trashed
}

private struct IOSUnlockedWorkspace: View {
    let root: IOSCompositionRoot
    let core: any VaultCoreServicing
    let account: AccountInfo
    let sessionModel: AppSessionViewModel
    let settingsModel: SettingsViewModel
    let generatorModel: GeneratorViewModel
    let transferModel: TransferViewModel
    let auditModel: AuditViewModel
    let syncModel: SyncStatusViewModel

    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.locale) private var locale
    // Per-window navigation, filter, search, and selection models so side-by-side
    // iPad windows stay completely independent while sharing session & VaultCore.
    @State private var vaultListModel: VaultListViewModel
    @State private var searchListModel: VaultListViewModel
    @State private var codesModel: CodesViewModel
    @State private var sendModel: SendWorkspaceViewModel
    @State private var selectedTab: IOSDestination = .vault
    @State private var preserveFiltersOnNextVaultSwitch: Bool = false
    @State private var pendingCompactHiddenRoute: VaultScope?
    @State private var isShowingSettings: Bool = false
    @State private var codesEditPresentation: IOSEditPresentation?
    @State private var isCreatingSidebarFolder: Bool = false
    @State private var sidebarNewFolderName: String = ""
    @State private var sidebarArchivedCount: Int = 0
    @State private var sidebarTrashedCount: Int = 0
    @State private var sendCreateTrigger: Int = 0
    @State private var editCommandTrigger: Int = 0
    @State private var isSearchPresented: Bool = false
    @State private var commandToastMessage: String?
    @State private var commandToastTask: Task<Void, Never>?
    @State private var commandCopyHapticTrigger: Int = 0

    init(
        root: IOSCompositionRoot,
        core: any VaultCoreServicing,
        account: AccountInfo,
        sessionModel: AppSessionViewModel,
        settingsModel: SettingsViewModel,
        generatorModel: GeneratorViewModel,
        transferModel: TransferViewModel,
        auditModel: AuditViewModel,
        syncModel: SyncStatusViewModel
    ) {
        self.root = root
        self.core = core
        self.account = account
        self.sessionModel = sessionModel
        self.settingsModel = settingsModel
        self.generatorModel = generatorModel
        self.transferModel = transferModel
        self.auditModel = auditModel
        self.syncModel = syncModel
        self._vaultListModel = State(initialValue: VaultListViewModel(core: core))
        self._searchListModel = State(initialValue: VaultListViewModel(core: core))
        self._codesModel = State(initialValue: CodesViewModel(core: core))
        self._sendModel = State(initialValue: SendWorkspaceViewModel(core: core))
    }

    var body: some View {
        TabView(selection: $selectedTab) {
            Tab("Vault", systemImage: "lock.fill", value: IOSDestination.vault) {
                IOSVaultTab(
                    core: core,
                    account: account,
                    sessionModel: sessionModel,
                    settingsModel: settingsModel,
                    vaultListModel: vaultListModel,
                    syncModel: syncModel,
                    pendingCompactHiddenRoute: $pendingCompactHiddenRoute,
                    editCommandTrigger: editCommandTrigger,
                    onOpenSettings: { isShowingSettings = true },
                    onActivity: { root.recordUserActivity() }
                )
            }

            Tab("Codes", systemImage: "number.square.fill", value: IOSDestination.codes) {
                NavigationStack {
                    CodesScreen(
                        viewModel: codesModel,
                        accountID: account.id,
                        clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                        onAddCodeLogin: {
                            codesEditPresentation = .create(type: .login, folderID: nil)
                        }
                    )
                    .task(id: "\(account.id)|\(sessionModel.vaultChangeRevision)") {
                        await codesModel.load(accountID: account.id, at: Date())
                    }
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) {
                            IOSSettingsGearButton {
                                isShowingSettings = true
                            }
                        }
                    }
                }
            }

            Tab("Send", systemImage: "paperplane.fill", value: IOSDestination.send) {
                NavigationStack {
                    SendWorkspaceScreen(
                        viewModel: sendModel,
                        accountID: account.id,
                        serverBaseURL: account.serverURL,
                        clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                        createTrigger: sendCreateTrigger
                    )
                    .task(id: "\(account.id)|\(sessionModel.vaultChangeRevision)") {
                        await sendModel.load(accountID: account.id)
                    }
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) {
                            IOSSettingsGearButton {
                                isShowingSettings = true
                            }
                        }
                    }
                }
            }

            Tab("Generator", systemImage: "key.fill", value: IOSDestination.generator) {
                NavigationStack {
                    GeneratorScreen(
                        viewModel: generatorModel,
                        accountID: account.id,
                        clipboardLifetime: settingsModel.clipboardLifetime.timeInterval
                    )
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) {
                            IOSSettingsGearButton {
                                isShowingSettings = true
                            }
                        }
                    }
                }
            }

            Tab(value: IOSDestination.search, role: .search) {
                IOSSearchTab(
                    core: core,
                    account: account,
                    sessionModel: sessionModel,
                    settingsModel: settingsModel,
                    searchModel: searchListModel,
                    vaultListModel: vaultListModel,
                    isSearchPresented: $isSearchPresented,
                    onOpenSettings: { isShowingSettings = true },
                    onActivity: { root.recordUserActivity() }
                )
            }

            TabSection("Types") {
                ForEach([CipherType.login, .card, .identity, .secureNote, .sshKey], id: \.self) { cipherType in
                    Tab(Self.typeTitle(for: cipherType), systemImage: Self.typeSymbol(for: cipherType), value: IOSDestination.type(cipherType)) {
                        IOSVaultTab(
                            core: core,
                            account: account,
                            sessionModel: sessionModel,
                            settingsModel: settingsModel,
                            vaultListModel: vaultListModel,
                            syncModel: syncModel,
                            forcedTitleKey: Self.typeTitle(for: cipherType),
                            editCommandTrigger: editCommandTrigger,
                            onOpenSettings: { isShowingSettings = true },
                            onActivity: { root.recordUserActivity() }
                        )
                    }
                    .badge(vaultListModel.count(for: cipherType))
                    .tabPlacement(.sidebarOnly)
                }
            }
            .defaultVisibility(.hidden, for: .tabBar)

            TabSection("Folders") {
                ForEach(vaultListModel.folders) { folder in
                    Tab(folder.name, systemImage: "folder.fill", value: IOSDestination.folder(folder.id)) {
                        IOSVaultTab(
                            core: core,
                            account: account,
                            sessionModel: sessionModel,
                            settingsModel: settingsModel,
                            vaultListModel: vaultListModel,
                            syncModel: syncModel,
                            forcedVerbatimTitle: folder.name,
                            editCommandTrigger: editCommandTrigger,
                            onOpenSettings: { isShowingSettings = true },
                            onActivity: { root.recordUserActivity() }
                        )
                    }
                    .badge(folder.itemCount)
                    .tabPlacement(.sidebarOnly)
                }
            }
            .sectionActions {
                Button("New Folder", systemImage: "plus") {
                    sidebarNewFolderName = ""
                    isCreatingSidebarFolder = true
                }
            }
            .defaultVisibility(.hidden, for: .tabBar)

            TabSection("Hidden Items") {
                Tab("Archived", systemImage: "archivebox.fill", value: IOSDestination.archived) {
                    NavigationStack {
                        IOSHiddenItemsView(
                            core: core,
                            accountID: account.id,
                            scope: .archived,
                            includeArchivedSection: false,
                            clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                            folders: vaultListModel.folders,
                            showUsername: settingsModel.showUsernamesInList,
                            showWebsiteIcons: settingsModel.showWebsiteIcons,
                            onMutated: {
                                Task {
                                    await vaultListModel.load(accountID: account.id)
                                    await refreshSidebarHiddenCounts()
                                }
                            }
                        )
                        .toolbar {
                            ToolbarItem(placement: .topBarTrailing) {
                                IOSSettingsGearButton {
                                    isShowingSettings = true
                                }
                            }
                        }
                    }
                }
                .badge(sidebarArchivedCount)
                .tabPlacement(.sidebarOnly)

                Tab("Trash", systemImage: "trash.fill", value: IOSDestination.trashed) {
                    NavigationStack {
                        IOSHiddenItemsView(
                            core: core,
                            accountID: account.id,
                            scope: .trashed,
                            includeArchivedSection: false,
                            clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                            folders: vaultListModel.folders,
                            showUsername: settingsModel.showUsernamesInList,
                            showWebsiteIcons: settingsModel.showWebsiteIcons,
                            onMutated: {
                                Task {
                                    await vaultListModel.load(accountID: account.id)
                                    await refreshSidebarHiddenCounts()
                                }
                            }
                        )
                        .toolbar {
                            ToolbarItem(placement: .topBarTrailing) {
                                IOSSettingsGearButton {
                                    isShowingSettings = true
                                }
                            }
                        }
                    }
                }
                .badge(sidebarTrashedCount)
                .tabPlacement(.sidebarOnly)
            }
            .defaultVisibility(.hidden, for: .tabBar)
        }
        .tabViewStyle(.sidebarAdaptable)
        .defaultAdaptableTabBarPlacement(.tabBar)
        .tabBarMinimizeBehavior(.onScrollDown)
        .task(id: "\(account.id)|\(sessionModel.vaultChangeRevision)") {
            await refreshSidebarHiddenCounts(forceFetch: true)
        }
        .onChange(of: selectedTab) { _, destination in
            root.recordUserActivity()
            applySidebarDestination(destination)
        }
        .onChange(of: horizontalSizeClass) { oldSize, newSize in
            // When resizing an iPad window into compact Split View, sidebar-only destinations
            // disappear from the tab bar; migrate smoothly into the Vault tab so the user is
            // never stranded on a hidden tab without filter chips or back navigation.
            guard oldSize == .regular, newSize == .compact else { return }
            switch selectedTab {
            case .type, .folder:
                preserveFiltersOnNextVaultSwitch = true
                selectedTab = .vault
            case .archived:
                pendingCompactHiddenRoute = .archived
                selectedTab = .vault
            case .trashed:
                pendingCompactHiddenRoute = .trashed
                selectedTab = .vault
            case .vault, .codes, .send, .generator, .search:
                break
            }
        }
        .sheet(item: $codesEditPresentation) { presentation in
            IOSItemEditHost(
                core: core,
                accountID: account.id,
                folders: vaultListModel.folders,
                presentation: presentation,
                onSaved: { saved in
                    codesEditPresentation = nil
                    vaultListModel.selectedCipherID = saved.id
                    Task {
                        await vaultListModel.load(accountID: account.id)
                        await codesModel.load(accountID: account.id, at: Date())
                    }
                },
                onCancel: {
                    codesEditPresentation = nil
                }
            )
            .presentationSizing(.form)
        }
        .alert("New Folder", isPresented: $isCreatingSidebarFolder) {
            TextField("Folder name", text: $sidebarNewFolderName)
                .onSubmit {
                    let name = sidebarNewFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !name.isEmpty else { return }
                    sidebarNewFolderName = ""
                    isCreatingSidebarFolder = false
                    Task {
                        _ = try? await vaultListModel.createFolder(accountID: account.id, name: name)
                    }
                }
            Button("Save") {
                let name = sidebarNewFolderName
                sidebarNewFolderName = ""
                Task {
                    _ = try? await vaultListModel.createFolder(accountID: account.id, name: name)
                }
            }
            .disabled(sidebarNewFolderName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            Button("Cancel", role: .cancel) {
                sidebarNewFolderName = ""
            }
        }
        .sheet(isPresented: $isShowingSettings) {
            NavigationStack {
                SettingsScreen(
                    settingsModel: settingsModel,
                    syncModel: syncModel,
                    auditModel: auditModel,
                    transferModel: transferModel,
                    sessionModel: sessionModel,
                    account: account,
                    folders: vaultListModel.folders,
                    itemCount: vaultListModel.totalActiveCount,
                    onCreateFolder: { name in
                        _ = try? await vaultListModel.createFolder(accountID: account.id, name: name)
                    },
                    onRenameFolder: { id, name in
                        _ = try? await vaultListModel.renameFolder(accountID: account.id, folderID: id, name: name)
                    },
                    onDeleteFolder: { id in
                        try? await vaultListModel.deleteFolder(accountID: account.id, folderID: id)
                    }
                )
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") {
                            isShowingSettings = false
                        }
                        .accessibilityIdentifier("settings-done-button")
                    }
                }
            }
            .presentationSizing(.page)
        }
        .focusedSceneValue(\.iosWorkspaceCommands, workspaceCommandActions)
        .vaultHaptic(.lightImpact, trigger: commandCopyHapticTrigger)
        .overlay(alignment: .bottom) {
            if let commandToastMessage {
                VaultToastBanner(message: commandToastMessage) {
                    commandToastTask?.cancel()
                    self.commandToastMessage = nil
                }
                .id(commandToastMessage)
                .padding(.horizontal, VaultTokens.Spacing.lg)
                .padding(.bottom, VaultTokens.Spacing.md)
                .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
            }
        }
        .animation(VaultMotion.feedback(reduceMotion: reduceMotion), value: commandToastMessage)
    }

    private var selectedVaultSummary: CipherSummary? {
        guard let selectedID = vaultListModel.selectedCipherID else { return nil }
        return vaultListModel.summaries.first(where: { $0.id == selectedID })
    }

    private var workspaceCommandActions: IOSWorkspaceCommandActions {
        let selected = selectedVaultSummary
        return IOSWorkspaceCommandActions(
            hasSelectedItem: selected != nil,
            canCopyUsername: selected?.type == .login && !(selected?.subtitle?.isEmpty ?? true),
            canCopyPassword: selected?.type == .login,
            canCopyTOTP: selected?.hasTOTP == true,
            newItem: {
                root.recordUserActivity()
                codesEditPresentation = .create(type: .login, folderID: vaultListModel.folderFilter)
            },
            newFolder: {
                root.recordUserActivity()
                sidebarNewFolderName = ""
                isCreatingSidebarFolder = true
            },
            newSend: {
                root.recordUserActivity()
                selectedTab = .send
                sendCreateTrigger &+= 1
            },
            openSettings: {
                root.recordUserActivity()
                isShowingSettings = true
            },
            syncVault: {
                root.recordUserActivity()
                Task {
                    _ = try? await syncModel.sync(accountID: account.id)
                    await vaultListModel.load(accountID: account.id)
                    await refreshSidebarHiddenCounts()
                }
            },
            focusSearch: {
                root.recordUserActivity()
                selectedTab = .search
                isSearchPresented = true
            },
            selectTab: { destination in
                root.recordUserActivity()
                selectedTab = destination
            },
            editSelectedItem: {
                root.recordUserActivity()
                guard selected != nil else { return }
                editCommandTrigger &+= 1
            },
            copyUsername: {
                root.recordUserActivity()
                guard let selected else { return }
                Task {
                    if let detail = try? await core.cipherDetail(accountID: account.id, cipherID: selected.id),
                       let username = detail.login?.username,
                       !username.isEmpty {
                        platformBridge.copyPlaintext(username)
                        try? await core.recordUse(accountID: account.id, cipherID: selected.id, context: "keyboard.copy_username")
                        commandCopyHapticTrigger &+= 1
                        showCommandToast(IOSLocalized.text("Copied username", locale: locale))
                    }
                }
            },
            copyPassword: {
                root.recordUserActivity()
                guard let selected, selected.type == .login else { return }
                Task {
                    if let secret = try? await core.revealSecret(
                        accountID: account.id,
                        cipherID: selected.id,
                        field: .password
                    ) {
                        platformBridge.copySecret(secret, lifetime: settingsModel.clipboardLifetime.timeInterval)
                        try? await core.recordUse(accountID: account.id, cipherID: selected.id, context: "keyboard.copy_password")
                        commandCopyHapticTrigger &+= 1
                        showCommandToast(IOSLocalized.text("Copied password", locale: locale))
                    }
                }
            },
            copyVerificationCode: {
                root.recordUserActivity()
                guard let selected, selected.hasTOTP else { return }
                Task {
                    if let snapshot = try? await core.totpCode(accountID: account.id, cipherID: selected.id, at: Date()) {
                        platformBridge.copySecret(snapshot.code, lifetime: settingsModel.clipboardLifetime.timeInterval)
                        try? await core.recordUse(accountID: account.id, cipherID: selected.id, context: "keyboard.copy_totp")
                        commandCopyHapticTrigger &+= 1
                        showCommandToast(IOSLocalized.text("Copied verification code", locale: locale))
                    }
                }
            },
            lockVault: {
                Task {
                    await sessionModel.lock()
                }
            }
        )
    }

    private func showCommandToast(_ message: String) {
        commandToastTask?.cancel()
        commandToastMessage = message
        commandToastTask = Task {
            try? await Task.sleep(for: VaultMotion.resultToastDuration)
            guard !Task.isCancelled else { return }
            commandToastMessage = nil
        }
    }

    private func applySidebarDestination(_ destination: IOSDestination) {
        switch destination {
        case .vault:
            if preserveFiltersOnNextVaultSwitch {
                preserveFiltersOnNextVaultSwitch = false
                return
            }
            vaultListModel.applyFilters(
                scope: .active,
                typeFilter: nil,
                folderFilter: nil
            )
        case .type(let cipherType):
            vaultListModel.applyFilters(
                scope: .active,
                typeFilter: cipherType,
                folderFilter: nil
            )
            if let selected = vaultListModel.selectedCipherID,
               !vaultListModel.summaries.contains(where: { $0.id == selected }) {
                vaultListModel.selectedCipherID = vaultListModel.summaries.first?.id
            }
        case .folder(let folderID):
            vaultListModel.applyFilters(
                scope: .active,
                typeFilter: nil,
                folderFilter: folderID
            )
            if let selected = vaultListModel.selectedCipherID,
               !vaultListModel.summaries.contains(where: { $0.id == selected }) {
                vaultListModel.selectedCipherID = vaultListModel.summaries.first?.id
            }
        case .codes, .send, .generator, .search, .archived, .trashed:
            break
        }
    }

    private func refreshSidebarHiddenCounts(forceFetch: Bool = false) async {
        if !forceFetch && vaultListModel.hasLoadedSnapshot(accountID: account.id, scope: vaultListModel.scope) {
            sidebarArchivedCount = vaultListModel.archivedCount
            sidebarTrashedCount = vaultListModel.trashedCount
            return
        }
        if let snapshot = try? await core.vaultSnapshot(accountID: account.id, scope: .active) {
            sidebarArchivedCount = snapshot.archivedCount
            sidebarTrashedCount = snapshot.trashedCount
        }
    }

    private static func typeTitle(for type: CipherType) -> LocalizedStringKey {
        switch type {
        case .login: "Logins"
        case .card: "Cards"
        case .identity: "Identities"
        case .secureNote: "Secure Notes"
        case .sshKey: "SSH Keys"
        }
    }

    private static func typeSymbol(for type: CipherType) -> String {
        switch type {
        case .login: "key.fill"
        case .card: "creditcard.fill"
        case .identity: "person.text.rectangle.fill"
        case .secureNote: "note.text"
        case .sshKey: "terminal.fill"
        }
    }
}

/// Dedicated Settings gear button with explicit `"Settings"` accessibility label.
private struct IOSSettingsGearButton: View {
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: "gearshape")
        }
        .accessibilityLabel("Settings")
        .accessibilityIdentifier("settings-gear-button")
    }
}

// MARK: - Vault Tab

private enum IOSVaultRoute: Hashable {
    case item(String)
    case pinnedItem(String)
    case folder(String)
    case hidden(VaultScope)
    case combinedHidden
}

private enum IOSEditPresentation: Identifiable {
    case create(type: CipherType, folderID: String?)
    case edit(PlaintextCipher)

    var id: String {
        switch self {
        case .create(let type, let folderID):
            return "create-\(type.rawValue)-\(folderID ?? "none")"
        case .edit(let cipher):
            return "edit-\(cipher.id ?? UUID().uuidString)"
        }
    }
}

private struct IOSVaultTab: View {
    let core: any VaultCoreServicing
    let account: AccountInfo
    let sessionModel: AppSessionViewModel
    let settingsModel: SettingsViewModel
    @Bindable var vaultListModel: VaultListViewModel
    let syncModel: SyncStatusViewModel
    var forcedTitleKey: LocalizedStringKey? = nil
    var forcedVerbatimTitle: String? = nil
    var pendingCompactHiddenRoute: Binding<VaultScope?> = .constant(nil)
    var editCommandTrigger: Int = 0
    let onOpenSettings: () -> Void
    let onActivity: () -> Void

    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.locale) private var locale

    @Namespace private var pinnedZoomNamespace
    @State private var availableWidth: CGFloat = 0
    @State private var navigationPath: [IOSVaultRoute] = []
    @State private var hasExplicitSelection: Bool = false
    @State private var editPresentation: IOSEditPresentation?
    @State private var archivedCount: Int = 0
    @State private var trashedCount: Int = 0
    @State private var isCreatingFolder: Bool = false
    @State private var newFolderName: String = ""
    @State private var renamingFolder: FolderSummary?
    @State private var renameFolderName: String = ""
    @State private var deletingFolder: FolderSummary?
    @State private var resultToastMessage: String?
    @State private var resultToastTask: Task<Void, Never>?
    @State private var copyHapticTrigger: Int = 0
    @State private var trashHapticTrigger: Int = 0
    @State private var chipHapticTrigger: Int = 0
    @State private var detailReloadToken: Int = 0

    private var reloadKey: String {
        "\(account.id)|\(sessionModel.vaultChangeRevision)"
    }

    private var usesPadSplitLayout: Bool {
        let minSplitWidth: CGFloat = dynamicTypeSize.isAccessibilitySize ? 960 : 680
        let meetsWidth = availableWidth == 0
            ? !dynamicTypeSize.isAccessibilitySize
            : availableWidth >= minSplitWidth
        return horizontalSizeClass == .regular && meetsWidth
    }

    private var showPinnedOverview: Bool {
        !usesPadSplitLayout
            && vaultListModel.typeFilter == nil
            && !vaultListModel.favoritesOnly
            && !vaultListModel.codesOnly
            && vaultListModel.folderFilter == nil
            && !vaultListModel.unfiledOnly
            && !vaultListModel.pinnedSummaries.isEmpty
    }

    var body: some View {
        Group {
            if usesPadSplitLayout {
                NavigationSplitView {
                    vaultListContent(isSplitView: true)
                        .navigationSplitViewColumnWidth(
                            min: dynamicTypeSize.isAccessibilitySize ? 340 : 270,
                            ideal: dynamicTypeSize.isAccessibilitySize ? 380 : 310,
                            max: dynamicTypeSize.isAccessibilitySize ? 440 : 360
                        )
                        .navigationDestination(for: IOSVaultRoute.self) { route in
                            routeDestination(route, popOnMutate: false)
                        }
                } detail: {
                    if let selectedID = vaultListModel.selectedCipherID {
                        IOSItemDetailHost(
                            core: core,
                            accountID: account.id,
                            cipherID: selectedID,
                            clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                            folders: vaultListModel.folders,
                            reloadToken: detailReloadToken,
                            editCommandTrigger: editCommandTrigger,
                            onEdit: { cipher in
                                editPresentation = .edit(cipher)
                            },
                            onTrash: {
                                trashHapticTrigger &+= 1
                                Task {
                                    try? await vaultListModel.trashCipher(accountID: account.id, cipherID: selectedID)
                                    await refreshHiddenCounts()
                                }
                            },
                            onArchive: {
                                trashHapticTrigger &+= 1
                                Task {
                                    try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: selectedID)
                                    await refreshHiddenCounts()
                                }
                            },
                            onToggleFavorite: {
                                Task {
                                    try? await vaultListModel.toggleFavorite(accountID: account.id, cipherID: selectedID)
                                }
                            },
                            onSaveInPlace: { updated in
                                _ = try await core.updateCipher(accountID: account.id, cipher: updated)
                                await reloadVaultAndCounts()
                            }
                        )
                    } else {
                        ContentUnavailableView(
                            "Select an Item",
                            systemImage: "lock.fill",
                            description: Text("Choose an item from your vault to view its details.")
                        )
                    }
                }
            } else {
                NavigationStack(path: $navigationPath) {
                    vaultListContent(isSplitView: false)
                        .navigationDestination(for: IOSVaultRoute.self) { route in
                            routeDestination(route, popOnMutate: true)
                        }
                }
            }
        }
        .onGeometryChange(for: CGFloat.self) { proxy in
            proxy.size.width
        } action: { newWidth in
            availableWidth = newWidth
        }
        .vaultHaptic(.lightImpact, trigger: copyHapticTrigger)
        .vaultHaptic(.mediumImpact, trigger: trashHapticTrigger)
        .vaultHaptic(.selection, trigger: chipHapticTrigger)
        .task(id: reloadKey) {
            vaultListModel.sortPinnedFirst = usesPadSplitLayout
            await reloadVaultAndCounts()
        }
        .onChange(of: usesPadSplitLayout) { wasSplit, isSplit in
            vaultListModel.sortPinnedFirst = isSplit

            if !wasSplit, isSplit {
                // Promote active compact navigation target into the split-view selection/filter.
                if let topRoute = navigationPath.last {
                    switch topRoute {
                    case .item(let id), .pinnedItem(let id):
                        vaultListModel.selectedCipherID = id
                        hasExplicitSelection = true
                    case .folder(let folderID):
                        vaultListModel.folderFilter = folderID
                    case .hidden, .combinedHidden:
                        break
                    }
                    navigationPath.removeAll()
                }
            } else if wasSplit, !isSplit {
                // Preserve an explicitly opened item when collapsing from Split View into compact width.
                if let pendingScope = pendingCompactHiddenRoute.wrappedValue {
                    navigationPath = [.hidden(pendingScope)]
                    pendingCompactHiddenRoute.wrappedValue = nil
                } else if hasExplicitSelection,
                          let selectedID = vaultListModel.selectedCipherID,
                          navigationPath.isEmpty {
                    navigationPath = [.item(selectedID)]
                }
            }
        }
        .onChange(of: pendingCompactHiddenRoute.wrappedValue) { _, newScope in
            guard let scope = newScope, !usesPadSplitLayout else { return }
            navigationPath = [.hidden(scope)]
            pendingCompactHiddenRoute.wrappedValue = nil
        }
        .onChange(of: navigationPath) { _, newPath in
            if case .item(let id) = newPath.last {
                vaultListModel.selectedCipherID = id
                hasExplicitSelection = true
            } else if case .pinnedItem(let id) = newPath.last {
                vaultListModel.selectedCipherID = id
                hasExplicitSelection = true
            }
        }
        .overlay(alignment: .bottom) {
            if let resultToastMessage {
                VaultToastBanner(message: resultToastMessage) {
                    dismissResultToast()
                }
                .id(resultToastMessage)
                .padding(.horizontal, VaultTokens.Spacing.lg)
                .padding(.bottom, VaultTokens.Spacing.md)
                .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
            } else if let banner = vaultListModel.undoBanner {
                VaultToastBanner(
                    message: IOSLocalized.undoBannerMessage(banner.kind, locale: locale),
                    undoTitle: "Undo",
                    onUndo: {
                        Task {
                            try? await vaultListModel.performUndo(accountID: account.id)
                            await refreshHiddenCounts()
                        }
                    },
                    onDismiss: {
                        vaultListModel.dismissUndoBanner()
                    }
                )
                .id(banner.id)
                .padding(.horizontal, VaultTokens.Spacing.lg)
                .padding(.bottom, VaultTokens.Spacing.md)
                .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
                .task(id: banner.id) {
                    let duration: Duration = VaultAccessibility.isVoiceOverRunning
                        ? .seconds(12)
                        : VaultMotion.undoToastDuration
                    try? await Task.sleep(for: duration)
                    guard !Task.isCancelled else { return }
                    if vaultListModel.undoBanner?.id == banner.id {
                        vaultListModel.dismissUndoBanner()
                    }
                }
            }
        }
        .animation(VaultMotion.feedback(reduceMotion: reduceMotion), value: vaultListModel.undoBanner?.id)
        .animation(VaultMotion.feedback(reduceMotion: reduceMotion), value: resultToastMessage)
        .onChange(of: vaultListModel.undoBanner?.id) { _, newBannerID in
            if newBannerID != nil {
                dismissResultToast()
            }
        }
        .sheet(item: $editPresentation) { presentation in
            IOSItemEditHost(
                core: core,
                accountID: account.id,
                folders: vaultListModel.folders,
                presentation: presentation,
                onSaved: { saved in
                    editPresentation = nil
                    vaultListModel.selectedCipherID = saved.id
                    detailReloadToken &+= 1
                    Task {
                        await reloadVaultAndCounts()
                    }
                },
                onCancel: {
                    editPresentation = nil
                }
            )
            .presentationSizing(.form)
        }
        .alert("New Folder", isPresented: $isCreatingFolder) {
            TextField("Folder name", text: $newFolderName)
                .onSubmit {
                    let name = newFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !name.isEmpty else { return }
                    newFolderName = ""
                    isCreatingFolder = false
                    Task {
                        _ = try? await vaultListModel.createFolder(accountID: account.id, name: name)
                    }
                }
            Button("Save") {
                let name = newFolderName
                newFolderName = ""
                Task {
                    _ = try? await vaultListModel.createFolder(accountID: account.id, name: name)
                }
            }
            .disabled(newFolderName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            Button("Cancel", role: .cancel) {
                newFolderName = ""
            }
        }
        .alert(
            "Rename Folder",
            isPresented: Binding(
                get: { renamingFolder != nil },
                set: { if !$0 { renamingFolder = nil } }
            )
        ) {
            TextField("Folder name", text: $renameFolderName)
                .onSubmit {
                    guard let folder = renamingFolder else { return }
                    let updatedName = renameFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !updatedName.isEmpty else { return }
                    renamingFolder = nil
                    renameFolderName = ""
                    Task {
                        _ = try? await vaultListModel.renameFolder(
                            accountID: account.id,
                            folderID: folder.id,
                            name: updatedName
                        )
                    }
                }
            Button("Save") {
                guard let folder = renamingFolder else { return }
                let updatedName = renameFolderName
                renamingFolder = nil
                renameFolderName = ""
                Task {
                    _ = try? await vaultListModel.renameFolder(
                        accountID: account.id,
                        folderID: folder.id,
                        name: updatedName
                    )
                }
            }
            .disabled(renameFolderName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            Button("Cancel", role: .cancel) {
                renamingFolder = nil
                renameFolderName = ""
            }
        }
        .alert(
            deletingFolder.map { Text("Delete \"\($0.name)\"?") } ?? Text("Delete Folder?"),
            isPresented: Binding(
                get: { deletingFolder != nil },
                set: { if !$0 { deletingFolder = nil } }
            )
        ) {
            Button("Delete Folder", role: .destructive) {
                guard let folder = deletingFolder else { return }
                deletingFolder = nil
                navigationPath.removeAll { route in
                    if case .folder(let id) = route { return id == folder.id }
                    return false
                }
                Task {
                    try? await vaultListModel.deleteFolder(accountID: account.id, folderID: folder.id)
                }
            }
            Button("Cancel", role: .cancel) {
                deletingFolder = nil
            }
        } message: {
            if let folder = deletingFolder {
                Text("The \(folder.itemCount) item(s) in this folder will not be deleted and will move to Unfiled.")
            }
        }
    }

    @ViewBuilder
    private func routeDestination(_ route: IOSVaultRoute, popOnMutate: Bool) -> some View {
        switch route {
        case .item(let cipherID):
            itemDetailDestination(cipherID: cipherID, popOnMutate: popOnMutate)

        case .pinnedItem(let cipherID):
            itemDetailDestination(cipherID: cipherID, popOnMutate: popOnMutate)
                .navigationTransition(.zoom(sourceID: cipherID, in: pinnedZoomNamespace))

        case .folder(let folderID):
            IOSFolderDetailView(
                core: core,
                account: account,
                folderID: folderID,
                revisionToken: "\(sessionModel.vaultChangeRevision)::\(detailReloadToken)",
                settingsModel: settingsModel,
                vaultListModel: vaultListModel,
                onCopyPassword: { summary in
                    copyPasswordFromList(summary: summary)
                },
                onNewItemInFolder: {
                    editPresentation = .create(type: .login, folderID: folderID)
                },
                onRenameFolder: { folder in
                    renamingFolder = folder
                    renameFolderName = folder.name
                },
                onDeleteFolder: { folder in
                    handleDeleteFolder(folder)
                    if folder.itemCount == 0 && !navigationPath.isEmpty {
                        navigationPath.removeLast()
                    }
                },
                onMutated: {
                    Task {
                        await reloadVaultAndCounts()
                    }
                }
            )

        case .hidden(let scope):
            IOSHiddenItemsView(
                core: core,
                accountID: account.id,
                scope: scope,
                includeArchivedSection: false,
                clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                folders: vaultListModel.folders,
                showUsername: settingsModel.showUsernamesInList,
                showWebsiteIcons: settingsModel.showWebsiteIcons,
                onMutated: {
                    Task {
                        await reloadVaultAndCounts()
                    }
                }
            )

        case .combinedHidden:
            IOSHiddenItemsView(
                core: core,
                accountID: account.id,
                scope: .trashed,
                includeArchivedSection: true,
                clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                folders: vaultListModel.folders,
                showUsername: settingsModel.showUsernamesInList,
                showWebsiteIcons: settingsModel.showWebsiteIcons,
                onMutated: {
                    Task {
                        await reloadVaultAndCounts()
                    }
                }
            )
        }
    }

    private func itemDetailDestination(cipherID: String, popOnMutate: Bool) -> some View {
        IOSItemDetailHost(
            core: core,
            accountID: account.id,
            cipherID: cipherID,
            clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
            folders: vaultListModel.folders,
            reloadToken: detailReloadToken,
            editCommandTrigger: editCommandTrigger,
            onEdit: { cipher in
                editPresentation = .edit(cipher)
            },
            onTrash: {
                trashHapticTrigger &+= 1
                if popOnMutate && !navigationPath.isEmpty {
                    navigationPath.removeLast()
                }
                Task {
                    try? await vaultListModel.trashCipher(accountID: account.id, cipherID: cipherID)
                    await refreshHiddenCounts()
                }
            },
            onArchive: {
                trashHapticTrigger &+= 1
                if popOnMutate && !navigationPath.isEmpty {
                    navigationPath.removeLast()
                }
                Task {
                    try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: cipherID)
                    await refreshHiddenCounts()
                }
            },
            onToggleFavorite: {
                Task {
                    try? await vaultListModel.toggleFavorite(accountID: account.id, cipherID: cipherID)
                }
            },
            onSaveInPlace: { updated in
                _ = try await core.updateCipher(accountID: account.id, cipher: updated)
                detailReloadToken &+= 1
                await reloadVaultAndCounts()
            }
        )
    }

    @ViewBuilder
    private func vaultListContent(isSplitView: Bool) -> some View {
        let isScopedSidebarView = (forcedTitleKey != nil || forcedVerbatimTitle != nil)
        List {
            if !isScopedSidebarView {
                Section {
                    IOSTypeFilterStrip(
                        vaultListModel: vaultListModel,
                        onChipChanged: {
                            chipHapticTrigger &+= 1
                            onActivity()
                        }
                    )
                    .listRowInsets(EdgeInsets(top: 6, leading: 0, bottom: 6, trailing: 0))
                    .listRowBackground(Color.clear)
                }
            }

            if let error = vaultListModel.errorMessage {
                Section {
                    Label(error, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                        .font(VaultTokens.Typography.footnote)
                }
            }

            // 4-column Pinned overview grid with matched zoom transition (§3.7, §5.3)
            if showPinnedOverview {
                Section("Pinned") {
                    LazyVGrid(
                        columns: Array(repeating: GridItem(.flexible(), spacing: 8), count: 4),
                        spacing: 12
                    ) {
                        ForEach(vaultListModel.pinnedSummaries.prefix(4)) { pinned in
                            NavigationLink(value: IOSVaultRoute.pinnedItem(pinned.id)) {
                                VStack(spacing: 7) {
                                    ItemTileBadge(
                                        symbolName: pinned.type.symbolName,
                                        monogram: pinned.name,
                                        accentColor: pinned.type.accentColor,
                                        size: 52
                                    )
                                    Text(pinned.name)
                                        .font(VaultTokens.Typography.footnote.weight(.medium))
                                        .foregroundStyle(.primary)
                                        .lineLimit(1)
                                }
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 4)
                            }
                            .buttonStyle(VaultPressButtonStyle(pressedScale: 0.95))
                            .matchedTransitionSource(id: pinned.id, in: pinnedZoomNamespace)
                        }
                    }
                    .padding(.vertical, 6)
                }
            }

            if !isScopedSidebarView && (!isSplitView || !vaultListModel.folders.isEmpty || vaultListModel.folderFilter != nil || vaultListModel.unfiledOnly) {
                Section {
                    if isSplitView && (vaultListModel.folderFilter != nil || vaultListModel.unfiledOnly) {
                        Button {
                            vaultListModel.folderFilter = nil
                            vaultListModel.unfiledOnly = false
                            onActivity()
                        } label: {
                            Label("All Folders", systemImage: "folder")
                        }
                    }

                    if vaultListModel.folders.isEmpty && !isSplitView {
                        Text("No folders yet")
                            .font(VaultTokens.Typography.subheadline)
                            .foregroundStyle(.secondary)
                    }

                    ForEach(vaultListModel.folders) { folder in
                        Group {
                            if isSplitView {
                                Button {
                                    vaultListModel.folderFilter = (vaultListModel.folderFilter == folder.id) ? nil : folder.id
                                    onActivity()
                                } label: {
                                    HStack {
                                        Label(
                                            folder.name,
                                            systemImage: vaultListModel.folderFilter == folder.id ? "folder.fill" : "folder"
                                        )
                                        Spacer()
                                        Text("\(folder.itemCount)")
                                            .font(VaultTokens.Typography.footnote)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                .tint(.primary)
                                .accessibilityAddTraits(vaultListModel.folderFilter == folder.id ? .isSelected : [])
                            } else {
                                NavigationLink(value: IOSVaultRoute.folder(folder.id)) {
                                    HStack {
                                        Label(folder.name, systemImage: "folder")
                                        Spacer()
                                        Text("\(folder.itemCount)")
                                            .font(VaultTokens.Typography.footnote)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }
                        .contextMenu {
                            Button {
                                editPresentation = .create(type: .login, folderID: folder.id)
                            } label: {
                                Label("New Item in Folder", systemImage: "plus")
                            }
                            Button {
                                renamingFolder = folder
                                renameFolderName = folder.name
                            } label: {
                                Label("Rename Folder", systemImage: "pencil")
                            }
                            Button(role: .destructive) {
                                handleDeleteFolder(folder)
                            } label: {
                                Label("Delete Folder", systemImage: "trash")
                            }
                        }
                    }

                    if vaultListModel.unfiledCount > 0 {
                        Button {
                            vaultListModel.unfiledOnly.toggle()
                            onActivity()
                        } label: {
                            HStack {
                                Label(
                                    "Unfiled",
                                    systemImage: vaultListModel.unfiledOnly ? "tray.fill" : "tray"
                                )
                                .foregroundStyle(vaultListModel.unfiledOnly ? Color.accentColor : .primary)
                                Spacer()
                                if vaultListModel.unfiledOnly {
                                    Image(systemName: "checkmark")
                                        .font(.footnote.weight(.semibold))
                                        .foregroundStyle(Color.accentColor)
                                        .accessibilityHidden(true)
                                }
                                Text("\(vaultListModel.unfiledCount)")
                                    .font(VaultTokens.Typography.footnote)
                                    .foregroundStyle(vaultListModel.unfiledOnly ? Color.accentColor : .secondary)
                            }
                        }
                        .tint(.primary)
                        .accessibilityAddTraits(vaultListModel.unfiledOnly ? .isSelected : [])
                    }
                } header: {
                    HStack {
                        Text("Folders")
                        Spacer()
                        Button {
                            newFolderName = ""
                            isCreatingFolder = true
                        } label: {
                            Image(systemName: "plus")
                        }
                        .accessibilityLabel("New Folder")
                    }
                }
            }

            Section {
                if (vaultListModel.isLoading || syncModel.isSyncing) && vaultListModel.summaries.isEmpty {
                    ProgressView()
                        .frame(maxWidth: .infinity, alignment: .center)
                } else if vaultListModel.summaries.isEmpty {
                    ContentUnavailableView(
                        "No Vault Items",
                        systemImage: "lock.fill",
                        description: Text("Create a new item or clear active filters to view your vault.")
                    )
                    .listRowBackground(Color.clear)
                } else {
                    ForEach(vaultListModel.summaries) { summary in
                        vaultItemRowLink(summary: summary, isSplitView: isSplitView)
                            .accessibilityIdentifier("vault-item-\(summary.id)")
                            // Leading swipe: Copy Password (§1.1 #14)
                            .swipeActions(edge: .leading, allowsFullSwipe: true) {
                                if summary.type == .login {
                                    Button {
                                        copyPasswordFromList(summary: summary)
                                    } label: {
                                        Label("Copy Password", systemImage: "key.fill")
                                    }
                                    .tint(.blue)
                                }
                            }
                            // Trailing swipe: Trash + Archive
                            .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                                Button(role: .destructive) {
                                    trashHapticTrigger &+= 1
                                    Task {
                                        try? await vaultListModel.trashCipher(accountID: account.id, cipherID: summary.id)
                                        await refreshHiddenCounts()
                                    }
                                } label: {
                                    Label("Trash", systemImage: "trash")
                                }

                                Button {
                                    trashHapticTrigger &+= 1
                                    Task {
                                        try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: summary.id)
                                        await refreshHiddenCounts()
                                    }
                                } label: {
                                    Label("Archive", systemImage: "archivebox")
                                }
                                .tint(.orange)
                            }
                            // Context menu matches swipe order: Copy Password first, Trash second (§1.1 #14)
                            .contextMenu {
                                if summary.type == .login {
                                    Button {
                                        copyPasswordFromList(summary: summary)
                                    } label: {
                                        Label("Copy Password", systemImage: "key.fill")
                                    }
                                }
                                Button(role: .destructive) {
                                    trashHapticTrigger &+= 1
                                    Task {
                                        try? await vaultListModel.trashCipher(accountID: account.id, cipherID: summary.id)
                                        await refreshHiddenCounts()
                                    }
                                } label: {
                                    Label("Move to Trash", systemImage: "trash")
                                }
                                Button {
                                    trashHapticTrigger &+= 1
                                    Task {
                                        try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: summary.id)
                                        await refreshHiddenCounts()
                                    }
                                } label: {
                                    Label("Archive", systemImage: "archivebox")
                                }
                            }
                    }
                }
            } header: {
                itemsSectionHeaderView
            }

            if !isScopedSidebarView {
                Section("Hidden Items") {
                    NavigationLink(value: isSplitView ? IOSVaultRoute.hidden(.archived) : IOSVaultRoute.combinedHidden) {
                        HStack {
                            Label("Archived", systemImage: "archivebox")
                            Spacer()
                            Text("\(archivedCount)")
                                .font(VaultTokens.Typography.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }

                    NavigationLink(value: isSplitView ? IOSVaultRoute.hidden(.trashed) : IOSVaultRoute.combinedHidden) {
                        HStack {
                            Label("Trash", systemImage: "trash")
                            Spacer()
                            Text("\(trashedCount)")
                                .font(VaultTokens.Typography.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .accessibilityIdentifier("hidden-trash-row")
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(resolvedNavigationTitle)
        .refreshable {
            onActivity()
            _ = try? await syncModel.sync(accountID: account.id)
            await reloadVaultAndCounts()
        }
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Menu {
                    Picker("Sort By", selection: $vaultListModel.sortOrder) {
                        Text("Name").tag(VaultSortOrder.name)
                        Text("Modified Date").tag(VaultSortOrder.modifiedDate)
                        Text("Type").tag(VaultSortOrder.type)
                    }

                    Divider()

                    Button {
                        newFolderName = ""
                        isCreatingFolder = true
                    } label: {
                        Label("New Folder", systemImage: "folder.badge.plus")
                    }

                    Button {
                        Task {
                            _ = try? await syncModel.sync(accountID: account.id)
                            await reloadVaultAndCounts()
                        }
                    } label: {
                        Label("Sync Vault", systemImage: "arrow.triangle.2.circlepath")
                    }
                } label: {
                    Image(systemName: "ellipsis")
                }
                .accessibilityLabel("Vault Options")
            }

            ToolbarItemGroup(placement: .topBarTrailing) {
                Menu {
                    Button {
                        editPresentation = .create(type: .login, folderID: vaultListModel.folderFilter)
                    } label: {
                        Label("Login", systemImage: "key.fill")
                    }
                    Button {
                        editPresentation = .create(type: .card, folderID: vaultListModel.folderFilter)
                    } label: {
                        Label("Card", systemImage: "creditcard.fill")
                    }
                    Button {
                        editPresentation = .create(type: .identity, folderID: vaultListModel.folderFilter)
                    } label: {
                        Label("Identity", systemImage: "person.text.rectangle.fill")
                    }
                    Button {
                        editPresentation = .create(type: .secureNote, folderID: vaultListModel.folderFilter)
                    } label: {
                        Label("Secure Note", systemImage: "note.text")
                    }
                    Button {
                        editPresentation = .create(type: .sshKey, folderID: vaultListModel.folderFilter)
                    } label: {
                        Label("SSH Key", systemImage: "terminal.fill")
                    }
                } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel("New Item")
                .accessibilityIdentifier("new-item-menu-button")

                IOSSettingsGearButton(action: onOpenSettings)
            }
        }
    }

    @ViewBuilder
    private func vaultItemRowLink(summary: CipherSummary, isSplitView: Bool) -> some View {
        if isSplitView {
            Button {
                vaultListModel.selectedCipherID = summary.id
                hasExplicitSelection = true
                onActivity()
            } label: {
                VaultItemRow(
                    summary: summary,
                    showUsername: settingsModel.showUsernamesInList,
                    showWebsiteIcons: settingsModel.showWebsiteIcons
                )
            }
            .tint(.primary)
            .accessibilityAddTraits(vaultListModel.selectedCipherID == summary.id ? .isSelected : [])
            .listRowBackground(
                vaultListModel.selectedCipherID == summary.id
                    ? Color.accentColor.opacity(0.14)
                    : nil
            )
        } else {
            NavigationLink(value: IOSVaultRoute.item(summary.id)) {
                VaultItemRow(
                    summary: summary,
                    showUsername: settingsModel.showUsernamesInList,
                    showWebsiteIcons: settingsModel.showWebsiteIcons
                )
            }
        }
    }

    private var resolvedNavigationTitle: Text {
        if let forcedVerbatimTitle {
            return Text(verbatim: forcedVerbatimTitle)
        }
        if let forcedTitleKey {
            return Text(forcedTitleKey)
        }
        return Text("Vault")
    }

    @ViewBuilder
    private var itemsSectionHeaderView: some View {
        if vaultListModel.unfiledOnly {
            Text("Unfiled")
        } else if let folderID = vaultListModel.folderFilter,
                  let folder = vaultListModel.folders.first(where: { $0.id == folderID }) {
            Text(verbatim: folder.name)
        } else if vaultListModel.favoritesOnly {
            Text("Pinned")
        } else if vaultListModel.codesOnly {
            Text("Codes")
        } else if let typeFilter = vaultListModel.typeFilter {
            Text(Self.label(for: typeFilter))
        } else {
            Text("All Items")
        }
    }

    private func handleDeleteFolder(_ folder: FolderSummary) {
        if folder.itemCount == 0 {
            // Empty folders delete immediately without confirmation (§5.7, §9.2)
            Task {
                do {
                    try await vaultListModel.deleteFolder(accountID: account.id, folderID: folder.id)
                    showResultToast(IOSLocalized.text("Deleted folder \"\(folder.name)\"", locale: locale))
                } catch {
                    showResultToast(error.localizedDescription)
                }
            }
        } else {
            deletingFolder = folder
        }
    }

    private func copyPasswordFromList(summary: CipherSummary) {
        Task {
            if let secret = try? await core.revealSecret(
                accountID: account.id,
                cipherID: summary.id,
                field: .password
            ) {
                platformBridge.copySecret(secret, lifetime: settingsModel.clipboardLifetime.timeInterval)
                try? await core.recordUse(accountID: account.id, cipherID: summary.id, context: "list.swipe")
                copyHapticTrigger &+= 1
                showResultToast(IOSLocalized.text("Copied password", locale: locale))
            }
        }
    }

    private func showResultToast(_ message: String) {
        resultToastTask?.cancel()
        vaultListModel.dismissUndoBanner()
        resultToastMessage = message
        resultToastTask = Task {
            try? await Task.sleep(for: VaultMotion.resultToastDuration)
            guard !Task.isCancelled else { return }
            resultToastMessage = nil
        }
    }

    private func dismissResultToast() {
        resultToastTask?.cancel()
        resultToastMessage = nil
    }

    private func reloadVaultAndCounts() async {
        await vaultListModel.load(accountID: account.id)
        await refreshHiddenCounts()
    }

    private func refreshHiddenCounts() async {
        if vaultListModel.hasLoadedSnapshot(accountID: account.id, scope: vaultListModel.scope) {
            archivedCount = vaultListModel.archivedCount
            trashedCount = vaultListModel.trashedCount
            return
        }
        if let snapshot = try? await core.vaultSnapshot(accountID: account.id, scope: .active) {
            archivedCount = snapshot.archivedCount
            trashedCount = snapshot.trashedCount
        }
    }

    private static func label(for type: CipherType) -> LocalizedStringKey {
        switch type {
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
}

// MARK: - Search Tab (Native Bottom Search)

private struct IOSSearchTab: View {
    let core: any VaultCoreServicing
    let account: AccountInfo
    let sessionModel: AppSessionViewModel
    let settingsModel: SettingsViewModel
    @Bindable var searchModel: VaultListViewModel
    let vaultListModel: VaultListViewModel
    @Binding var isSearchPresented: Bool
    let onOpenSettings: () -> Void
    let onActivity: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.locale) private var locale
    @State private var searchPath: [String] = []
    @State private var editPresentation: IOSEditPresentation?
    @State private var chipHapticTrigger: Int = 0
    @State private var copyHapticTrigger: Int = 0
    @State private var trashHapticTrigger: Int = 0
    @State private var detailReloadToken: Int = 0
    @State private var lastLoadedSearchRevision: UInt64?
    @State private var resultToastMessage: String?
    @State private var resultToastTask: Task<Void, Never>?

    private var searchKey: String {
        let typePart = searchModel.typeFilter.map { String($0.rawValue) } ?? "all"
        return "\(account.id)|\(searchModel.searchQuery)|\(typePart)|\(searchModel.favoritesOnly)|\(searchModel.codesOnly)|\(sessionModel.vaultChangeRevision)"
    }

    var body: some View {
        NavigationStack(path: $searchPath) {
            searchListContent
            .listStyle(.insetGrouped)
            .navigationTitle("Search")
            .searchable(text: $searchModel.searchQuery, isPresented: $isSearchPresented, prompt: Text("Search vault"))
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    IOSSettingsGearButton(action: onOpenSettings)
                }
            }
            .vaultHaptic(.selection, trigger: chipHapticTrigger)
            .vaultHaptic(.lightImpact, trigger: copyHapticTrigger)
            .vaultHaptic(.mediumImpact, trigger: trashHapticTrigger)
            .overlay(alignment: .bottom) {
                if let banner = vaultListModel.undoBanner {
                    VaultToastBanner(
                        message: IOSLocalized.undoBannerMessage(banner.kind, locale: locale),
                        undoTitle: "Undo",
                        onUndo: {
                            Task {
                                try? await vaultListModel.performUndo(accountID: account.id)
                                await searchModel.search(accountID: account.id)
                            }
                        },
                        onDismiss: {
                            vaultListModel.dismissUndoBanner()
                        }
                    )
                    .id(banner.id)
                    .padding(.horizontal, VaultTokens.Spacing.lg)
                    .padding(.bottom, VaultTokens.Spacing.md)
                    .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
                    .task(id: banner.id) {
                        let duration: Duration = VaultAccessibility.isVoiceOverRunning
                            ? .seconds(12)
                            : VaultMotion.undoToastDuration
                        try? await Task.sleep(for: duration)
                        guard !Task.isCancelled else { return }
                        if vaultListModel.undoBanner?.id == banner.id {
                            vaultListModel.dismissUndoBanner()
                        }
                    }
                } else if let toast = resultToastMessage {
                    VaultToastBanner(
                        message: toast,
                        onDismiss: {
                            resultToastMessage = nil
                        }
                    )
                        .padding(.horizontal, VaultTokens.Spacing.lg)
                        .padding(.bottom, VaultTokens.Spacing.md)
                        .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
                }
            }
            .animation(VaultMotion.feedback(reduceMotion: reduceMotion), value: resultToastMessage)
            .animation(VaultMotion.feedback(reduceMotion: reduceMotion), value: vaultListModel.undoBanner?.id)
            .navigationDestination(for: String.self) { cipherID in
                IOSItemDetailHost(
                    core: core,
                    accountID: account.id,
                    cipherID: cipherID,
                    clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                    folders: vaultListModel.folders,
                    reloadToken: detailReloadToken,
                    onEdit: { cipher in
                        editPresentation = .edit(cipher)
                    },
                    onTrash: {
                        trashHapticTrigger &+= 1
                        if !searchPath.isEmpty {
                            searchPath.removeLast()
                        }
                        Task {
                            try? await vaultListModel.trashCipher(accountID: account.id, cipherID: cipherID)
                            await searchModel.search(accountID: account.id)
                        }
                    },
                    onArchive: {
                        trashHapticTrigger &+= 1
                        if !searchPath.isEmpty {
                            searchPath.removeLast()
                        }
                        Task {
                            try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: cipherID)
                            await searchModel.search(accountID: account.id)
                        }
                    },
                    onToggleFavorite: {
                        Task {
                            try? await vaultListModel.toggleFavorite(accountID: account.id, cipherID: cipherID)
                            await searchModel.search(accountID: account.id)
                        }
                    },
                    onSaveInPlace: { updated in
                        _ = try await core.updateCipher(accountID: account.id, cipher: updated)
                        await searchModel.search(accountID: account.id)
                        await vaultListModel.load(accountID: account.id)
                    }
                )
            }
            .task(id: account.id) {
                lastLoadedSearchRevision = sessionModel.vaultChangeRevision
                await searchModel.load(accountID: account.id)
            }
            .task(id: searchKey) {
                onActivity()
                let trimmed = searchModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty && searchModel.typeFilter == nil && !searchModel.favoritesOnly && !searchModel.codesOnly {
                    if lastLoadedSearchRevision != sessionModel.vaultChangeRevision {
                        lastLoadedSearchRevision = sessionModel.vaultChangeRevision
                        await searchModel.load(accountID: account.id)
                    } else {
                        await searchModel.restoreCachedSnapshotIfAvailable(accountID: account.id)
                    }
                    return
                }
                if !trimmed.isEmpty {
                    try? await Task.sleep(for: .milliseconds(120))
                    guard !Task.isCancelled else { return }
                }
                await searchModel.search(accountID: account.id)
            }
            .sheet(item: $editPresentation) { presentation in
                IOSItemEditHost(
                    core: core,
                    accountID: account.id,
                    folders: vaultListModel.folders,
                    presentation: presentation,
                    onSaved: { _ in
                        editPresentation = nil
                        detailReloadToken &+= 1
                        Task {
                            await searchModel.search(accountID: account.id)
                            await vaultListModel.load(accountID: account.id)
                        }
                    },
                    onCancel: {
                        editPresentation = nil
                    }
                )
            }
        }
    }

    private var searchListContent: some View {
        let trimmedQuery = searchModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)

        return List {
            // Hide type filter chips once search text is active (§5.5)
            if trimmedQuery.isEmpty {
                Section {
                    IOSTypeFilterStrip(
                        vaultListModel: searchModel,
                        onChipChanged: {
                            chipHapticTrigger &+= 1
                            onActivity()
                        }
                    )
                    .listRowInsets(EdgeInsets(top: 6, leading: 0, bottom: 6, trailing: 0))
                    .listRowBackground(Color.clear)
                }
            }

            if trimmedQuery.isEmpty && searchModel.typeFilter == nil && !searchModel.favoritesOnly && !searchModel.codesOnly {
                ContentUnavailableView(
                    "Search Vault",
                    systemImage: "magnifyingglass",
                    description: Text("Search by item name, username, or website.")
                )
                .listRowBackground(Color.clear)
            } else if searchModel.isLoading && searchModel.summaries.isEmpty {
                ProgressView()
                    .frame(maxWidth: .infinity, alignment: .center)
            } else if searchModel.summaries.isEmpty {
                ContentUnavailableView.search(text: searchModel.searchQuery)
                    .listRowBackground(Color.clear)
            } else {
                let count = searchModel.summaries.count
                Section(count == 1 ? "1 Result" : "\(count) Results") {
                    ForEach(searchModel.summaries) { summary in
                        NavigationLink(value: summary.id) {
                            VaultItemRow(
                                summary: summary,
                                showUsername: settingsModel.showUsernamesInList,
                                showWebsiteIcons: settingsModel.showWebsiteIcons
                            )
                        }
                        .swipeActions(edge: .leading, allowsFullSwipe: true) {
                            if summary.type == .login {
                                Button {
                                    copyPasswordFromSearch(summary)
                                } label: {
                                    Label("Copy Password", systemImage: "key.fill")
                                }
                                .tint(.blue)
                            }
                        }
                        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                            Button(role: .destructive) {
                                trashHapticTrigger &+= 1
                                Task {
                                    try? await vaultListModel.trashCipher(accountID: account.id, cipherID: summary.id)
                                    await searchModel.search(accountID: account.id)
                                }
                            } label: {
                                Label("Trash", systemImage: "trash")
                            }

                            Button {
                                trashHapticTrigger &+= 1
                                Task {
                                    try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: summary.id)
                                    await searchModel.search(accountID: account.id)
                                }
                            } label: {
                                Label("Archive", systemImage: "archivebox")
                            }
                            .tint(.orange)
                        }
                        .contextMenu {
                            if summary.type == .login {
                                Button {
                                    copyPasswordFromSearch(summary)
                                } label: {
                                    Label("Copy Password", systemImage: "key.fill")
                                }
                            }
                            Button(role: .destructive) {
                                trashHapticTrigger &+= 1
                                Task {
                                    try? await vaultListModel.trashCipher(accountID: account.id, cipherID: summary.id)
                                    await searchModel.search(accountID: account.id)
                                }
                            } label: {
                                Label("Move to Trash", systemImage: "trash")
                            }
                            Button {
                                trashHapticTrigger &+= 1
                                Task {
                                    try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: summary.id)
                                    await searchModel.search(accountID: account.id)
                                }
                            } label: {
                                Label("Archive", systemImage: "archivebox")
                            }
                        }
                    }
                }
            }
        }
    }

    private func copyPasswordFromSearch(_ summary: CipherSummary) {
        Task {
            if let secret = try? await core.revealSecret(
                accountID: account.id,
                cipherID: summary.id,
                field: .password
            ) {
                platformBridge.copySecret(secret, lifetime: settingsModel.clipboardLifetime.timeInterval)
                try? await core.recordUse(accountID: account.id, cipherID: summary.id, context: "search.swipe")
                copyHapticTrigger &+= 1
                showSearchToast(IOSLocalized.text("Copied password", locale: locale))
            }
        }
    }

    private func showSearchToast(_ message: String) {
        resultToastTask?.cancel()
        withAnimation(VaultMotion.feedback(reduceMotion: reduceMotion)) {
            resultToastMessage = message
        }
        resultToastTask = Task {
            try? await Task.sleep(for: VaultMotion.resultToastDuration)
            guard !Task.isCancelled else { return }
            withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.25)) {
                resultToastMessage = nil
            }
        }
    }
}

// MARK: - Folder Detail (iPhone §5.6)

private struct IOSFolderDetailView: View {
    let core: any VaultCoreServicing
    let account: AccountInfo
    let folderID: String
    let revisionToken: String
    let settingsModel: SettingsViewModel
    let vaultListModel: VaultListViewModel
    let onCopyPassword: (CipherSummary) -> Void
    let onNewItemInFolder: () -> Void
    let onRenameFolder: (FolderSummary) -> Void
    let onDeleteFolder: (FolderSummary) -> Void
    let onMutated: () -> Void

    @State private var folderItems: [CipherSummary] = []
    @State private var isLoading = false
    @State private var trashHapticTrigger = 0

    private var folder: FolderSummary? {
        vaultListModel.folders.first { $0.id == folderID }
    }

    var body: some View {
        List {
            if isLoading && folderItems.isEmpty {
                ProgressView()
                    .frame(maxWidth: .infinity, alignment: .center)
            } else if folderItems.isEmpty {
                ContentUnavailableView(
                    "Empty Folder",
                    systemImage: "folder",
                    description: Text("Add an item to this folder using the + button.")
                )
                .listRowBackground(Color.clear)
            } else {
                ForEach(folderItems) { summary in
                    NavigationLink(value: IOSVaultRoute.item(summary.id)) {
                        VaultItemRow(
                            summary: summary,
                            showUsername: settingsModel.showUsernamesInList,
                            showWebsiteIcons: settingsModel.showWebsiteIcons
                        )
                    }
                    .swipeActions(edge: .leading, allowsFullSwipe: true) {
                        if summary.type == .login {
                            Button {
                                onCopyPassword(summary)
                            } label: {
                                Label("Copy Password", systemImage: "key.fill")
                            }
                            .tint(.blue)
                        }
                    }
                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                        Button(role: .destructive) {
                            trashHapticTrigger &+= 1
                            Task {
                                try? await vaultListModel.trashCipher(accountID: account.id, cipherID: summary.id)
                                await loadFolderItems()
                                onMutated()
                            }
                        } label: {
                            Label("Trash", systemImage: "trash")
                        }

                        Button {
                            trashHapticTrigger &+= 1
                            Task {
                                try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: summary.id)
                                await loadFolderItems()
                                onMutated()
                            }
                        } label: {
                            Label("Archive", systemImage: "archivebox")
                        }
                        .tint(.orange)
                    }
                    .contextMenu {
                        if summary.type == .login {
                            Button {
                                onCopyPassword(summary)
                            } label: {
                                Label("Copy Password", systemImage: "key.fill")
                            }
                        }
                        Button(role: .destructive) {
                            trashHapticTrigger &+= 1
                            Task {
                                try? await vaultListModel.trashCipher(accountID: account.id, cipherID: summary.id)
                                await loadFolderItems()
                                onMutated()
                            }
                        } label: {
                            Label("Move to Trash", systemImage: "trash")
                        }
                        Button {
                            trashHapticTrigger &+= 1
                            Task {
                                try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: summary.id)
                                await loadFolderItems()
                                onMutated()
                            }
                        } label: {
                            Label("Archive", systemImage: "archivebox")
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(folder.map { Text(verbatim: $0.name) } ?? Text("Folder"))
        .navigationBarTitleDisplayMode(.large)
        .vaultHaptic(.mediumImpact, trigger: trashHapticTrigger)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                if let folder {
                    Menu {
                        Button {
                            onRenameFolder(folder)
                        } label: {
                            Label("Rename Folder", systemImage: "pencil")
                        }
                        Button(role: .destructive) {
                            onDeleteFolder(folder)
                        } label: {
                            Label("Delete Folder", systemImage: "trash")
                        }
                    } label: {
                        Image(systemName: "ellipsis")
                    }
                    .accessibilityLabel("Folder Actions")
                }

                Button {
                    onNewItemInFolder()
                } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel("New Item")
            }
        }
        .task(id: "\(account.id)::\(folderID)::\(revisionToken)::\(vaultListModel.summaries.count)") {
            await loadFolderItems()
        }
    }

    private func loadFolderItems() async {
        if vaultListModel.hasLoadedSnapshot(accountID: account.id, scope: .active) {
            folderItems = vaultListModel.recentActiveSummaries
                .filter { $0.folderID == folderID }
                .sorted { lhs, rhs in
                    let cmp = lhs.name.localizedStandardCompare(rhs.name)
                    if cmp != .orderedSame {
                        return cmp == .orderedAscending
                    }
                    return lhs.id < rhs.id
                }
            return
        }
        isLoading = true
        defer { isLoading = false }
        if let snapshot = try? await core.vaultSnapshot(accountID: account.id, scope: .active) {
            folderItems = snapshot.summaries
                .filter { $0.folderID == folderID }
                .sorted { lhs, rhs in
                    let cmp = lhs.name.localizedStandardCompare(rhs.name)
                    if cmp != .orderedSame {
                        return cmp == .orderedAscending
                    }
                    return lhs.id < rhs.id
                }
        }
    }
}

// MARK: - Hidden Items (Archived & Trash — Combined on iPhone §5.15, Scoped on iPad Sidebar)

private struct IOSHiddenItemsView: View {
    let core: any VaultCoreServicing
    let accountID: String
    let scope: VaultScope
    let includeArchivedSection: Bool
    let clipboardLifetime: TimeInterval?
    let folders: [FolderSummary]
    let showUsername: Bool
    let showWebsiteIcons: Bool
    let onMutated: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.locale) private var locale
    @State private var viewModel: VaultListViewModel
    @State private var archivedViewModel: VaultListViewModel
    @State private var pendingDeleteCipher: CipherSummary?
    @State private var isConfirmingEmptyTrash: Bool = false
    @State private var editPresentation: IOSEditPresentation?
    @State private var warningHapticTrigger: Int = 0
    @State private var trashHapticTrigger: Int = 0
    @State private var detailDismissSignal: Int = 0
    @State private var toastMessage: String?
    @State private var toastTask: Task<Void, Never>?

    init(
        core: any VaultCoreServicing,
        accountID: String,
        scope: VaultScope,
        includeArchivedSection: Bool = false,
        clipboardLifetime: TimeInterval?,
        folders: [FolderSummary],
        showUsername: Bool,
        showWebsiteIcons: Bool = true,
        onMutated: @escaping () -> Void
    ) {
        self.core = core
        self.accountID = accountID
        self.scope = scope
        self.includeArchivedSection = includeArchivedSection
        self.clipboardLifetime = clipboardLifetime
        self.folders = folders
        self.showUsername = showUsername
        self.showWebsiteIcons = showWebsiteIcons
        self.onMutated = onMutated
        let model = VaultListViewModel(core: core)
        model.scope = scope
        _viewModel = State(initialValue: model)

        let archModel = VaultListViewModel(core: core)
        archModel.scope = .archived
        _archivedViewModel = State(initialValue: archModel)
    }

    var body: some View {
        List {
            if let error = viewModel.errorMessage ?? archivedViewModel.errorMessage {
                Section {
                    ErrorBannerView(message: error)
                }
            }

            if includeArchivedSection {
                Section("Trash") {
                    if viewModel.isLoading && viewModel.summaries.isEmpty {
                        ProgressView()
                            .frame(maxWidth: .infinity, alignment: .center)
                    } else if viewModel.summaries.isEmpty {
                        Text("Trash is empty")
                            .font(VaultTokens.Typography.subheadline)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(viewModel.summaries) { summary in
                            hiddenRow(summary: summary, isTrashed: true, model: viewModel)
                        }
                    }
                }

                Section("Archived") {
                    if archivedViewModel.isLoading && archivedViewModel.summaries.isEmpty {
                        ProgressView()
                            .frame(maxWidth: .infinity, alignment: .center)
                    } else if archivedViewModel.summaries.isEmpty {
                        Text("No archived items")
                            .font(VaultTokens.Typography.subheadline)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(archivedViewModel.summaries) { summary in
                            hiddenRow(summary: summary, isTrashed: false, model: archivedViewModel)
                        }
                    }
                }
            } else if viewModel.isLoading && viewModel.summaries.isEmpty {
                ProgressView()
                    .frame(maxWidth: .infinity, alignment: .center)
            } else if viewModel.summaries.isEmpty {
                ContentUnavailableView(
                    scope == .trashed ? "Trash Is Empty" : "No Archived Items",
                    systemImage: scope == .trashed ? "trash" : "archivebox",
                    description: Text(
                        scope == .trashed
                            ? "Deleted items appear here before permanent removal."
                            : "Archived items are hidden from your main vault list and search."
                    )
                )
                .listRowBackground(Color.clear)
            } else {
                ForEach(viewModel.summaries) { summary in
                    hiddenRow(summary: summary, isTrashed: scope == .trashed, model: viewModel)
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(includeArchivedSection ? "Trash & Archive" : (scope == .trashed ? "Trash" : "Archived"))
        .vaultHaptic(.warning, trigger: warningHapticTrigger)
        .vaultHaptic(.mediumImpact, trigger: trashHapticTrigger)
        .overlay(alignment: .bottom) {
            if let toastMessage {
                VaultToastBanner(message: toastMessage) {
                    toastTask?.cancel()
                    self.toastMessage = nil
                }
                .id(toastMessage)
                .padding(.horizontal, VaultTokens.Spacing.lg)
                .padding(.bottom, VaultTokens.Spacing.md)
                .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
            }
        }
        .animation(VaultMotion.feedback(reduceMotion: reduceMotion), value: toastMessage)
        .navigationDestination(for: String.self) { cipherID in
            let isTrashedItem = viewModel.summaries.contains(where: { $0.id == cipherID && $0.isTrashed })
            let archiveTargetModel = includeArchivedSection ? archivedViewModel : viewModel
            let targetName = archiveTargetModel.summaries.first(where: { $0.id == cipherID })?.name
            IOSDismissibleDetailWrapper(dismissTrigger: detailDismissSignal) { dismiss in
                IOSItemDetailHost(
                    core: core,
                    accountID: accountID,
                    cipherID: cipherID,
                    clipboardLifetime: clipboardLifetime,
                    folders: folders,
                    onEdit: { cipher in
                        editPresentation = .edit(cipher)
                    },
                    onTrash: {
                        trashHapticTrigger &+= 1
                        dismiss()
                        Task {
                            do {
                                try await archiveTargetModel.trashCipher(accountID: accountID, cipherID: cipherID)
                                if let targetName {
                                    showToast(IOSLocalized.text("Moved \"\(targetName)\" to Trash", locale: locale))
                                }
                                await reloadHiddenLists()
                                onMutated()
                            } catch {
                                showToast(error.localizedDescription)
                            }
                        }
                    },
                    onArchive: {
                        trashHapticTrigger &+= 1
                        dismiss()
                        Task {
                            if !isTrashedItem {
                                do {
                                    try await archiveTargetModel.unarchiveCipher(accountID: accountID, cipherID: cipherID)
                                    if let targetName {
                                        showToast(IOSLocalized.text("Unarchived \"\(targetName)\"", locale: locale))
                                    }
                                    await reloadHiddenLists()
                                    onMutated()
                                } catch {
                                    showToast(error.localizedDescription)
                                }
                            }
                        }
                    },
                    onToggleFavorite: nil,
                    onSaveInPlace: isTrashedItem ? nil : { updated in
                        _ = try await core.updateCipher(accountID: accountID, cipher: updated)
                        await reloadHiddenLists()
                        onMutated()
                    },
                    onRestore: isTrashedItem ? {
                        dismiss()
                        Task {
                            let restored = viewModel.summaries.first(where: { $0.id == cipherID })
                            do {
                                try await viewModel.restoreCipher(accountID: accountID, cipherID: cipherID)
                                showToast(restoreMessage(for: restored))
                                await reloadHiddenLists()
                                onMutated()
                            } catch {
                                showToast(error.localizedDescription)
                            }
                        }
                    } : nil,
                    onDeletePermanently: isTrashedItem ? {
                        if let target = viewModel.summaries.first(where: { $0.id == cipherID }) {
                            warningHapticTrigger &+= 1
                            pendingDeleteCipher = target
                        }
                    } : nil
                )
            }
        }
        .toolbar {
            if (scope == .trashed || includeArchivedSection) && !viewModel.summaries.isEmpty {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Empty", role: .destructive) {
                        warningHapticTrigger &+= 1
                        isConfirmingEmptyTrash = true
                    }
                }
            }
        }
        .task(id: accountID) {
            await reloadHiddenLists()
        }
        .alert(
            "Delete Item Permanently?",
            isPresented: Binding(
                get: { pendingDeleteCipher != nil },
                set: { if !$0 { pendingDeleteCipher = nil } }
            )
        ) {
            Button("Delete Permanently", role: .destructive) {
                guard let target = pendingDeleteCipher else { return }
                pendingDeleteCipher = nil
                detailDismissSignal &+= 1
                Task {
                    do {
                        try await viewModel.permanentlyDeleteCipher(accountID: accountID, cipherID: target.id)
                        showToast(IOSLocalized.text("Deleted permanently", locale: locale))
                        await reloadHiddenLists()
                        onMutated()
                    } catch {
                        showToast(error.localizedDescription)
                    }
                }
            }
            Button("Cancel", role: .cancel) {
                pendingDeleteCipher = nil
            }
        } message: {
            Text("This item will be permanently destroyed and cannot be recovered.")
        }
        .alert("Empty Trash?", isPresented: $isConfirmingEmptyTrash) {
            Button("Empty Trash", role: .destructive) {
                Task {
                    do {
                        _ = try await viewModel.emptyTrash(accountID: accountID)
                        showToast(IOSLocalized.text("Trash emptied", locale: locale))
                        await reloadHiddenLists()
                        onMutated()
                    } catch {
                        showToast(error.localizedDescription)
                    }
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("All trashed items will be permanently destroyed and cannot be recovered.")
        }
        .sheet(item: $editPresentation) { presentation in
            IOSItemEditHost(
                core: core,
                accountID: accountID,
                folders: folders,
                presentation: presentation,
                onSaved: { _ in
                    editPresentation = nil
                    Task {
                        await reloadHiddenLists()
                        onMutated()
                    }
                },
                onCancel: {
                    editPresentation = nil
                }
            )
        }
    }

    @ViewBuilder
    private func hiddenRow(
        summary: CipherSummary,
        isTrashed: Bool,
        model: VaultListViewModel
    ) -> some View {
        NavigationLink(value: summary.id) {
            VaultItemRow(
                summary: summary,
                showUsername: showUsername,
                showWebsiteIcons: showWebsiteIcons,
                subtitleOverride: isTrashed ? trashedSubtitle(for: summary) : nil
            )
        }
        .swipeActions(edge: .leading, allowsFullSwipe: true) {
            Button {
                Task {
                    do {
                        if isTrashed {
                            try await model.restoreCipher(accountID: accountID, cipherID: summary.id)
                            showToast(restoreMessage(for: summary))
                        } else {
                            try await model.unarchiveCipher(accountID: accountID, cipherID: summary.id)
                            showToast(IOSLocalized.text("Unarchived \"\(summary.name)\"", locale: locale))
                        }
                        await reloadHiddenLists()
                        onMutated()
                    } catch {
                        showToast(error.localizedDescription)
                    }
                }
            } label: {
                Label(
                    isTrashed ? "Restore" : "Unarchive",
                    systemImage: "arrow.uturn.backward"
                )
            }
            .tint(.blue)
        }
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            if isTrashed {
                Button(role: .destructive) {
                    warningHapticTrigger &+= 1
                    pendingDeleteCipher = summary
                } label: {
                    Label("Delete", systemImage: "trash.slash")
                }
            } else {
                Button(role: .destructive) {
                    trashHapticTrigger &+= 1
                    Task {
                        do {
                            try await model.trashCipher(accountID: accountID, cipherID: summary.id)
                            showToast(IOSLocalized.text("Moved \"\(summary.name)\" to Trash", locale: locale))
                            await reloadHiddenLists()
                            onMutated()
                        } catch {
                            showToast(error.localizedDescription)
                        }
                    }
                } label: {
                    Label("Trash", systemImage: "trash")
                }
            }
        }
        .contextMenu {
            Button {
                Task {
                    do {
                        if isTrashed {
                            try await model.restoreCipher(accountID: accountID, cipherID: summary.id)
                            showToast(restoreMessage(for: summary))
                        } else {
                            try await model.unarchiveCipher(accountID: accountID, cipherID: summary.id)
                            showToast(IOSLocalized.text("Unarchived \"\(summary.name)\"", locale: locale))
                        }
                        await reloadHiddenLists()
                        onMutated()
                    } catch {
                        showToast(error.localizedDescription)
                    }
                }
            } label: {
                Label(
                    isTrashed ? "Restore" : "Unarchive",
                    systemImage: "arrow.uturn.backward"
                )
            }

            if isTrashed {
                Button(role: .destructive) {
                    warningHapticTrigger &+= 1
                    pendingDeleteCipher = summary
                } label: {
                    Label("Delete Permanently", systemImage: "trash.slash")
                }
            } else {
                Button(role: .destructive) {
                    trashHapticTrigger &+= 1
                    Task {
                        do {
                            try await model.trashCipher(accountID: accountID, cipherID: summary.id)
                            showToast(IOSLocalized.text("Moved \"\(summary.name)\" to Trash", locale: locale))
                            await reloadHiddenLists()
                            onMutated()
                        } catch {
                            showToast(error.localizedDescription)
                        }
                    }
                } label: {
                    Label("Move to Trash", systemImage: "trash")
                }
            }
        }
    }

    private func trashedSubtitle(for summary: CipherSummary) -> String {
        let effectiveDate = summary.deletedDate ?? summary.revisionDate
        let dateText = effectiveDate.formatted(.dateTime.month(.abbreviated).day().locale(locale))
        if let folderID = summary.folderID,
           let folderName = folders.first(where: { $0.id == folderID })?.name {
            return IOSLocalized.text("Deleted \(dateText) · Was in \(folderName)", locale: locale)
        }
        return IOSLocalized.text("Deleted \(dateText)", locale: locale)
    }

    private func restoreMessage(for summary: CipherSummary?) -> String {
        if let folderID = summary?.folderID,
           let folderName = folders.first(where: { $0.id == folderID })?.name {
            return IOSLocalized.text("Restored to \"\(folderName)\"", locale: locale)
        }
        if let name = summary?.name, !name.isEmpty {
            return IOSLocalized.text("Restored \"\(name)\"", locale: locale)
        }
        return IOSLocalized.text("Restored item", locale: locale)
    }

    private func reloadHiddenLists() async {
        await viewModel.load(accountID: accountID)
        if includeArchivedSection {
            await archivedViewModel.load(accountID: accountID)
        }
    }

    private func showToast(_ message: String) {
        toastTask?.cancel()
        toastMessage = message
        toastTask = Task {
            try? await Task.sleep(for: VaultMotion.resultToastDuration)
            guard !Task.isCancelled else { return }
            toastMessage = nil
        }
    }
}

// MARK: - Detail & Editor Host Wrappers

private struct IOSDismissibleDetailWrapper<Content: View>: View {
    @Environment(\.dismiss) private var dismiss
    let dismissTrigger: Int
    @ViewBuilder let content: (@escaping () -> Void) -> Content

    var body: some View {
        content {
            dismiss()
        }
        .onChange(of: dismissTrigger) { _, newValue in
            if newValue > 0 {
                dismiss()
            }
        }
    }
}

private struct IOSItemDetailHost: View {
    @State private var viewModel: ItemDetailViewModel
    let accountID: String
    let cipherID: String
    let clipboardLifetime: TimeInterval?
    let folders: [FolderSummary]
    let reloadToken: Int
    let editCommandTrigger: Int
    let onEdit: (PlaintextCipher) -> Void
    let onTrash: () -> Void
    let onArchive: () -> Void
    let onToggleFavorite: (() -> Void)?
    let onSaveInPlace: ((PlaintextCipher) async throws -> Void)?
    let onRestore: (() -> Void)?
    let onDeletePermanently: (() -> Void)?

    @Environment(\.scenePhase) private var scenePhase

    init(
        core: any VaultCoreServicing,
        accountID: String,
        cipherID: String,
        clipboardLifetime: TimeInterval?,
        folders: [FolderSummary],
        reloadToken: Int = 0,
        editCommandTrigger: Int = 0,
        onEdit: @escaping (PlaintextCipher) -> Void,
        onTrash: @escaping () -> Void,
        onArchive: @escaping () -> Void,
        onToggleFavorite: (() -> Void)?,
        onSaveInPlace: ((PlaintextCipher) async throws -> Void)? = nil,
        onRestore: (() -> Void)? = nil,
        onDeletePermanently: (() -> Void)? = nil
    ) {
        _viewModel = State(initialValue: ItemDetailViewModel(core: core))
        self.accountID = accountID
        self.cipherID = cipherID
        self.clipboardLifetime = clipboardLifetime
        self.folders = folders
        self.reloadToken = reloadToken
        self.editCommandTrigger = editCommandTrigger
        self.onEdit = onEdit
        self.onTrash = onTrash
        self.onArchive = onArchive
        self.onToggleFavorite = onToggleFavorite
        self.onSaveInPlace = onSaveInPlace
        self.onRestore = onRestore
        self.onDeletePermanently = onDeletePermanently
    }

    var body: some View {
        ItemDetailScreen(
            viewModel: viewModel,
            accountID: accountID,
            cipherID: cipherID,
            clipboardLifetime: clipboardLifetime,
            folders: folders,
            reloadToken: reloadToken,
            editCommandTrigger: editCommandTrigger,
            onEdit: onEdit,
            onTrash: onTrash,
            onArchive: onArchive,
            onToggleFavorite: onToggleFavorite,
            onSaveInPlace: onSaveInPlace,
            onRestore: onRestore,
            onDeletePermanently: onDeletePermanently
        )
        .onChange(of: scenePhase) { _, newPhase in
            if newPhase != .active {
                viewModel.hideAllSecrets()
            }
        }
    }
}

private struct IOSItemEditHost: View {
    @State private var viewModel: ItemEditViewModel
    let accountID: String
    let folders: [FolderSummary]
    let onSaved: (CipherSummary) -> Void
    let onCancel: () -> Void

    init(
        core: any VaultCoreServicing,
        accountID: String,
        folders: [FolderSummary],
        presentation: IOSEditPresentation,
        onSaved: @escaping (CipherSummary) -> Void,
        onCancel: @escaping () -> Void
    ) {
        switch presentation {
        case .create(let type, let folderID):
            _viewModel = State(initialValue: ItemEditViewModel(core: core, type: type, folderID: folderID))
        case .edit(let cipher):
            _viewModel = State(initialValue: ItemEditViewModel(core: core, existing: cipher))
        }
        self.accountID = accountID
        self.folders = folders
        self.onSaved = onSaved
        self.onCancel = onCancel
    }

    var body: some View {
        ItemEditSheet(
            viewModel: viewModel,
            accountID: accountID,
            folders: folders,
            onSaved: onSaved,
            onCancel: onCancel
        )
    }
}

// MARK: - Supporting Controls

private struct IOSTypeFilterStrip: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    let vaultListModel: VaultListViewModel
    let onChipChanged: () -> Void

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: VaultTokens.Spacing.sm) {
                chip(
                    title: "All",
                    count: vaultListModel.totalActiveCount,
                    systemImage: "square.grid.2x2.fill",
                    isSelected: vaultListModel.typeFilter == nil && !vaultListModel.favoritesOnly && !vaultListModel.codesOnly
                ) {
                    vaultListModel.typeFilter = nil
                    vaultListModel.favoritesOnly = false
                    vaultListModel.codesOnly = false
                    onChipChanged()
                }

                chip(
                    title: "Pinned",
                    count: vaultListModel.pinnedCount,
                    systemImage: "star.fill",
                    isSelected: vaultListModel.favoritesOnly
                ) {
                    let next = !vaultListModel.favoritesOnly
                    vaultListModel.typeFilter = nil
                    vaultListModel.codesOnly = false
                    vaultListModel.favoritesOnly = next
                    onChipChanged()
                }

                chip(
                    title: "Logins",
                    count: vaultListModel.count(for: .login),
                    systemImage: "key.fill",
                    isSelected: vaultListModel.typeFilter == .login
                ) {
                    toggle(.login)
                }

                chip(
                    title: "Codes",
                    count: vaultListModel.codesCount,
                    systemImage: "timer",
                    isSelected: vaultListModel.codesOnly
                ) {
                    let next = !vaultListModel.codesOnly
                    vaultListModel.typeFilter = nil
                    vaultListModel.favoritesOnly = false
                    vaultListModel.codesOnly = next
                    onChipChanged()
                }

                chip(
                    title: "Cards",
                    count: vaultListModel.count(for: .card),
                    systemImage: "creditcard.fill",
                    isSelected: vaultListModel.typeFilter == .card
                ) {
                    toggle(.card)
                }

                chip(
                    title: "Identities",
                    count: vaultListModel.count(for: .identity),
                    systemImage: "person.text.rectangle.fill",
                    isSelected: vaultListModel.typeFilter == .identity
                ) {
                    toggle(.identity)
                }

                chip(
                    title: "Notes",
                    count: vaultListModel.count(for: .secureNote),
                    systemImage: "note.text",
                    isSelected: vaultListModel.typeFilter == .secureNote
                ) {
                    toggle(.secureNote)
                }

                chip(
                    title: "SSH",
                    count: vaultListModel.count(for: .sshKey),
                    systemImage: "terminal.fill",
                    isSelected: vaultListModel.typeFilter == .sshKey
                ) {
                    toggle(.sshKey)
                }
            }
            .padding(.horizontal, VaultTokens.Spacing.lg)
        }
    }

    private func toggle(_ type: CipherType) {
        let next: CipherType? = (vaultListModel.typeFilter == type) ? nil : type
        vaultListModel.favoritesOnly = false
        vaultListModel.codesOnly = false
        vaultListModel.typeFilter = next
        onChipChanged()
    }

    private func chip(
        title: LocalizedStringKey,
        count: Int,
        systemImage: String,
        isSelected: Bool,
        action: @escaping () -> Void
    ) -> some View {
        let selectedFg = VaultTokens.Colors.onAccentForeground(
            colorScheme: colorScheme,
            contrast: contrast
        )

        return Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: systemImage)
                    .font(.caption.weight(.semibold))
                    .accessibilityHidden(true)
                // Constant semibold weight avoids width shifts on selection (§9.6 #8)
                Text(title)
                    .font(VaultTokens.Typography.footnote.weight(.semibold))
                if count > 0 {
                    Text("\(count)")
                        .font(VaultTokens.Typography.caption.weight(.semibold))
                        .monospacedDigit()
                        .opacity(isSelected ? 0.85 : 0.65)
                }
            }
            .padding(.horizontal, VaultTokens.Spacing.md)
            .padding(.vertical, VaultTokens.Spacing.sm)
            .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 8)
            .background(
                isSelected ? Color.accentColor : VaultTokens.Colors.cardBackground,
                in: Capsule()
            )
            .foregroundStyle(isSelected ? selectedFg : Color.primary)
        }
        .buttonStyle(VaultPressButtonStyle(pressedScale: 0.93))
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }
}
