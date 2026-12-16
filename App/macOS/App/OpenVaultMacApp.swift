import AppKit
import SwiftUI
import VaultCore
import VaultPrimitives
import VaultUI

// MARK: - App Delegate

@MainActor
final class OpenVaultAppDelegate: NSObject, NSApplicationDelegate {
    weak var clipboard: MacClipboard?
    weak var activityAdapter: MacSystemActivityAdapter?
    weak var globalHotKeyManager: MacGlobalHotKeyManager?
    var compositionRoot: MacCompositionRoot?
    private var isTerminatingAsync = false
    private var hasCompletedTerminationShutdown = false

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        _ = sender
        // Stay resident in the menu bar so the in-process SSH agent and menu bar quick access continue working.
        return false
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard !hasCompletedTerminationShutdown, let compositionRoot else {
            return .terminateNow
        }
        guard !isTerminatingAsync else {
            return .terminateLater
        }
        isTerminatingAsync = true
        Task { @MainActor [weak self] in
            await withTaskGroup(of: Void.self) { group in
                group.addTask {
                    await compositionRoot.shutdownForTermination()
                }
                group.addTask {
                    try? await Task.sleep(for: .milliseconds(1500))
                }
                _ = await group.next()
                group.cancelAll()
            }
            self?.hasCompletedTerminationShutdown = true
            sender.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }

    func applicationWillTerminate(_ notification: Notification) {
        clipboard?.clearIfOwned()
        activityAdapter?.stop()
        globalHotKeyManager?.unregister()
    }
}

// MARK: - In-Process Bootstrap Coordinator

@MainActor
@Observable
final class MacBootstrapController {
    var appState: MacAppState?
    var bootstrapError: String?
    @ObservationIgnored private var isBootstrapping = false

    func bootstrapIfNeeded(appDelegate: OpenVaultAppDelegate) async {
        guard appState == nil, !isBootstrapping else { return }
        isBootstrapping = true
        defer { isBootstrapping = false }

        do {
            let root = try await MacCompositionRoot.bootstrap(sshPrompter: MacInProcessSSHPrompter())
            let state = MacAppState(compositionRoot: root)
            self.appState = state
            self.bootstrapError = nil
            await state.startIfNeeded(appDelegate: appDelegate)
        } catch {
            self.bootstrapError = error.localizedDescription
        }
    }
}

// MARK: - App Entry Point

@main
struct OpenVaultMacApp: App {
    @NSApplicationDelegateAdaptor(OpenVaultAppDelegate.self) private var appDelegate
    @State private var bootstrap = MacBootstrapController()

    private var menuBarBinding: Binding<Bool> {
        Binding(
            get: { bootstrap.appState?.settingsModel.showInMenuBar ?? true },
            set: { bootstrap.appState?.settingsModel.showInMenuBar = $0 }
        )
    }

    var body: some Scene {
        Window("OpenVault", id: "main") {
            Group {
                if let appState = bootstrap.appState {
                    MacRootSceneView(appState: appState)
                        .environment(\.platformBridge, appState.platformBridge)
                        .optionalLocale(appState.localeOverride)
                        .preferredColorScheme(appState.settingsModel.appearance.preferredColorScheme)
                } else if let error = bootstrap.bootstrapError {
                    VStack(spacing: VaultTokens.Spacing.lg) {
                        OpenVaultAppIconTile(size: 64)
                        VStack(spacing: VaultTokens.Spacing.sm) {
                            Text("Unable to Open Vault Storage").font(.title2.weight(.semibold))
                            Text(error)
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)
                                .frame(maxWidth: 420)
                        }
                        Button("Retry") {
                            Task { await bootstrap.bootstrapIfNeeded(appDelegate: appDelegate) }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                    }
                    .padding(VaultTokens.Spacing.xl)
                    .frame(minWidth: 560, minHeight: 420)
                } else {
                    VStack(spacing: VaultTokens.Spacing.md) {
                        OpenVaultAppIconTile(size: 64)
                        ProgressView("Loading OpenVault…")
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .task { await bootstrap.bootstrapIfNeeded(appDelegate: appDelegate) }
        }
        .defaultSize(width: 1280, height: 800)
        .commands {
            if let appState = bootstrap.appState {
                OpenVaultCommands(appState: appState)
            }
        }

        Settings {
            if let appState = bootstrap.appState {
                MacSettingsHostView(appState: appState)
                    .environment(\.platformBridge, appState.platformBridge)
                    .optionalLocale(appState.localeOverride)
                    .preferredColorScheme(appState.settingsModel.appearance.preferredColorScheme)
            }
        }

        MenuBarExtra("OpenVault", image: "OpenVaultMenuBar", isInserted: menuBarBinding) {
            if let appState = bootstrap.appState {
                MacMenuBarPopoverView(appState: appState)
                    .environment(\.platformBridge, appState.platformBridge)
                    .optionalLocale(appState.localeOverride)
                    .preferredColorScheme(appState.settingsModel.appearance.preferredColorScheme)
            } else {
                ProgressView("Starting OpenVault…")
                    .padding(VaultTokens.Spacing.lg)
                    .task { await bootstrap.bootstrapIfNeeded(appDelegate: appDelegate) }
            }
        }
        .menuBarExtraStyle(.window)
    }
}

// MARK: - Menu Commands

private struct OpenVaultCommands: Commands {
    @Environment(\.openWindow) private var openWindow
    let appState: MacAppState

    private func revealMainWindow() {
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "main")
    }

    var body: some Commands {
        let isUnlocked = appState.store.phase.isUnlocked

        CommandGroup(replacing: .newItem) {
            Button("New Item") {
                revealMainWindow()
                appState.beginCreatingNewItem()
            }
            .keyboardShortcut("n", modifiers: .command)
            .disabled(!isUnlocked)

            Button("New Folder") {
                revealMainWindow()
                appState.commandCoordinator.beginCreateFolder()
            }
            .keyboardShortcut("n", modifiers: [.shift, .command])
            .disabled(!isUnlocked)

            Button("New Send") {
                revealMainWindow()
                appState.sidebarSelection = .send
                appState.createSendTrigger &+= 1
            }
            .disabled(!isUnlocked)
        }

        CommandMenu("Vault") {
            Button("Sync Vault") { appState.triggerSync() }
                .keyboardShortcut("r", modifiers: .command)
                .disabled(!isUnlocked)

            Button("Search Vault") {
                revealMainWindow()
                appState.focusSearch()
            }
            .keyboardShortcut("k", modifiers: .command)
            .disabled(!isUnlocked)

            Button("Sync Status") {
                revealMainWindow()
                appState.sidebarSelection = .sync
            }
            .disabled(!isUnlocked)

            Divider()

            let selected = appState.selectedSummary
            let isTrashSelection = appState.sidebarSelection == .trash || selected?.isTrashed == true
            let hasActiveSelection = isUnlocked && selected != nil && !isTrashSelection

            Button("Edit") {
                revealMainWindow()
                appState.editCommandTrigger &+= 1
            }
            .keyboardShortcut("e", modifiers: .command)
            .disabled(!hasActiveSelection)

            Button(selected?.favorite == true ? "Unpin" : "Pin") { appState.toggleSelectedFavorite() }
                .disabled(!hasActiveSelection)

            Button("Item Info") {
                revealMainWindow()
                appState.infoCommandTrigger &+= 1
            }
            .keyboardShortcut("i", modifiers: .command)
            .disabled(!isUnlocked || appState.vaultListModel.selectedCipherID == nil)

            Divider()

            Button("Copy Username") { appState.copySelectedUsername() }
                .keyboardShortcut("u", modifiers: [.shift, .command])
                .disabled(!hasActiveSelection || selected?.type != .login || (selected?.subtitle?.isEmpty ?? true))

            Button("Copy Password") { appState.copySelectedPassword() }
                .keyboardShortcut("c", modifiers: [.shift, .command])
                .disabled(!hasActiveSelection || selected?.type != .login)

            Button("Copy Verification Code") { appState.copySelectedTOTP() }
                .keyboardShortcut("c", modifiers: [.option, .command])
                .disabled(!hasActiveSelection || selected?.hasTOTP != true)

            Button("Generate & Copy Password") {
                guard case .unlocked(let account) = appState.store.phase else { return }
                appState.generateAndCopyPassword(accountID: account.id, showToast: true)
            }
            .keyboardShortcut("g", modifiers: [.option, .command])
            .disabled(!isUnlocked)

            Divider()

            Button(selected?.isArchived == true ? "Unarchive" : "Archive") { appState.archiveSelectedItem() }
                .disabled(!hasActiveSelection)

            Button("Move to Trash", role: .destructive) { appState.trashSelectedItem() }
                .disabled(!hasActiveSelection)

            Divider()

            Button("Lock Vault") { appState.lockVault() }
                .keyboardShortcut("l", modifiers: .command)
                .disabled(!isUnlocked)
        }
    }
}

// MARK: - Root Scene Switching

private struct MacRootSceneView: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Bindable var appState: MacAppState

    private var windowMode: MacWindowChromeMode {
        switch appState.store.phase {
        case .loading: .loading
        case .signedOut: .compactLogin
        case .locked, .unlocked: .workspace
        }
    }

    var body: some View {
        ZStack {
            switch appState.store.phase {
            case .loading:
                VStack(spacing: VaultTokens.Spacing.md) {
                    OpenVaultAppIconTile(size: 64)
                    ProgressView("Loading OpenVault…")
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)

            case .signedOut:
                LoginScreen(
                    viewModel: appState.loginModel,
                    onAuthenticated: { Task { await appState.store.refreshAll() } }
                )
                .frame(width: 560, height: 500)

            case .locked(let account):
                VaultSkeletonBackdrop()
                    .zIndex(1)

                UnlockScreen(
                    viewModel: appState.unlockViewModel(for: account),
                    showsFrostedBackdrop: false,
                    onSignOut: { Task { await appState.store.signOut(accountID: account.id) } }
                )
                .safeAreaInset(edge: .bottom) {
                    if let message = appState.pendingAutoFillPromptMessage {
                        Label(message, systemImage: "tray.and.arrow.down")
                            .font(.callout)
                            .multilineTextAlignment(.center)
                            .padding()
                    }
                }
                .frame(minWidth: 720, minHeight: 540)
                .zIndex(2)
                .transition(VaultMotion.macLockOverlayTransition(reduceMotion: reduceMotion))

            case .unlocked(let account):
                MacMainWorkspaceView(appState: appState, account: account)
                    .zIndex(1)
            }
        }
        .animation(VaultMotion.macFrost(isLocked: !appState.store.phase.isUnlocked, reduceMotion: reduceMotion), value: appState.store.phase.isUnlocked)
        .background(MacWindowChromeConfigurator(mode: windowMode).allowsHitTesting(false))
        .onChange(of: appState.store.contentGeneration) { _, _ in
            appState.handleContentGenerationChanged()
        }
        .onChange(of: appState.store.phase) { oldPhase, newPhase in
            if case (.unlocked(let oldAccount), .unlocked(let newAccount)) = (oldPhase, newPhase),
               oldAccount.id == newAccount.id {
                return
            }
            Task { await appState.handlePhaseChanged() }
        }
    }
}

// MARK: - Settings Host

private struct MacSettingsHostView: View {
    @Bindable var appState: MacAppState
    @State private var addAccountLoginModel: LoginViewModel?

    var body: some View {
        Group {
            if let account = appState.store.activeAccount {
                SettingsScreen(
                    settingsModel: appState.settingsModel,
                    syncModel: appState.syncModel,
                    store: appState.store,
                    account: account,
                    folders: appState.vaultListModel.folders,
                    itemCount: appState.vaultListModel.activeCount,
                    onCreateFolder: { name in _ = try? await appState.vaultListModel.createFolder(name: name) },
                    onRenameFolder: { id, name in _ = try? await appState.vaultListModel.renameFolder(id: id, name: name) },
                    onDeleteFolder: { id in await appState.deleteFolder(folderID: id) },
                    onAddAccount: {
                        addAccountLoginModel = LoginViewModel(session: appState.session)
                        appState.isPresentingAddAccountSheet = true
                    },
                    onLockVault: { appState.lockVault() }
                )
                .frame(width: 620, height: 520)
                .sheet(
                    isPresented: $appState.isPresentingAddAccountSheet,
                    onDismiss: {
                        addAccountLoginModel?.reset()
                        addAccountLoginModel = nil
                    }
                ) {
                    if let loginModel = addAccountLoginModel {
                        VStack(spacing: 0) {
                            HStack {
                                Spacer()
                                Button("Cancel") { appState.isPresentingAddAccountSheet = false }
                                    .keyboardShortcut(.cancelAction)
                            }
                            .padding(.top, 12)
                            .padding(.horizontal, 16)

                            LoginScreen(
                                viewModel: loginModel,
                                onAuthenticated: {
                                    appState.isPresentingAddAccountSheet = false
                                    Task { await appState.store.refreshAll() }
                                }
                            )
                        }
                        .frame(width: 560, height: 540)
                        .macScreenCaptureProtected()
                    }
                }
            } else {
                signedOutSettingsForm
                    .frame(width: 560, height: 320)
            }
        }
        .background(MacWindowChromeConfigurator(mode: .settings).allowsHitTesting(false))
    }

    private var signedOutSettingsForm: some View {
        @Bindable var settings = appState.settingsModel
        return Form {
            Section {
                TextField("Identity URL", text: $settings.customIdentityURL, prompt: Text("Identity URL (Optional)"))
                    .textContentType(.URL)
                    .autocorrectionDisabled()
                TextField("API URL", text: $settings.customAPIURL, prompt: Text("API URL (Optional)"))
                    .textContentType(.URL)
                    .autocorrectionDisabled()
            } header: {
                Text("Custom Server Endpoints")
            } footer: {
                Text("Optional overrides for split-host Bitwarden or self-hosted deployments. Leave blank to derive endpoints from the server URL.")
            }

            Section("Display") {
                Picker("Language", selection: $settings.language) {
                    Text("System").tag(AppLanguage.system)
                    Text("English").tag(AppLanguage.english)
                    Text("简体中文").tag(AppLanguage.simplifiedChinese)
                }
            }
        }
        .formStyle(.grouped)
    }
}

// MARK: - Window Chrome Configurator

private enum MacWindowChromeMode: Equatable {
    case loading
    case compactLogin
    case workspace
    case settings
}

private struct MacWindowChromeConfigurator: NSViewRepresentable {
    let mode: MacWindowChromeMode

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> WindowObserverNSView {
        let view = WindowObserverNSView()
        let coordinator = context.coordinator
        coordinator.pendingMode = mode
        view.onWindowAttached = { [weak coordinator] window in
            coordinator?.apply(mode: coordinator?.pendingMode ?? .loading, to: window)
        }
        return view
    }

    func updateNSView(_ nsView: WindowObserverNSView, context: Context) {
        context.coordinator.pendingMode = mode
        if let window = nsView.window {
            context.coordinator.apply(mode: mode, to: window)
        }
    }

    @MainActor
    final class Coordinator {
        var pendingMode: MacWindowChromeMode = .loading
        private var appliedMode: MacWindowChromeMode?
        private weak var configuredWindow: NSWindow?

        func apply(mode: MacWindowChromeMode, to window: NSWindow) {
            window.sharingType = .none
            guard mode != .loading, appliedMode != mode || configuredWindow !== window else { return }
            let previous = configuredWindow === window ? appliedMode : nil
            appliedMode = mode
            configuredWindow = window

            switch mode {
            case .loading:
                break
            case .settings:
                window.styleMask.remove(.resizable)
                window.standardWindowButton(.miniaturizeButton)?.isEnabled = false
                window.standardWindowButton(.zoomButton)?.isEnabled = false
            case .compactLogin:
                window.title = "OpenVault"
                window.titleVisibility = .hidden
                window.titlebarAppearsTransparent = true
                window.styleMask.insert(.fullSizeContentView)
                window.styleMask.remove(.resizable)
                window.isMovableByWindowBackground = true
                window.standardWindowButton(.zoomButton)?.isEnabled = false
                let size = window.frameRect(forContentRect: NSRect(x: 0, y: 0, width: 560, height: 500)).size
                window.minSize = size
                window.maxSize = size
                window.setContentSize(NSSize(width: 560, height: 500))
                if previous == nil { window.center() }
            case .workspace:
                window.title = "OpenVault"
                window.titleVisibility = .visible
                window.titlebarAppearsTransparent = false
                window.styleMask.insert(.resizable)
                window.isMovableByWindowBackground = false
                window.standardWindowButton(.zoomButton)?.isEnabled = true
                window.minSize = NSSize(width: 720, height: 540)
                window.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
                if previous == .compactLogin || window.frame.width < 720 || window.frame.height < 540 {
                    window.setContentSize(NSSize(width: 1280, height: 800))
                    window.center()
                }
            }
        }
    }
}

private final class WindowObserverNSView: NSView {
    var onWindowAttached: (@MainActor (NSWindow) -> Void)?
    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        if let window { onWindowAttached?(window) }
    }
}
