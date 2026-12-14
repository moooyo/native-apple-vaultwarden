import AppKit
import SwiftUI
import VaultCoreAPI
import VaultUI
import VaultPrimitives

// MARK: - App Delegate

@MainActor
final class OpenVaultAppDelegate: NSObject, NSApplicationDelegate {
    weak var clipboard: MacClipboard?
    weak var timeoutMonitor: MacSessionTimeoutMonitor?
    weak var globalHotKeyManager: MacGlobalHotKeyManager?
    var compositionRoot: MacCompositionRoot?

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        _ = sender
        // Stay resident in the menu bar so the in-process SSH agent and quick menu bar
        // access continue operating after the main window is closed.
        return false
    }

    func applicationWillTerminate(_ notification: Notification) {
        clipboard?.clearIfOwned()
        timeoutMonitor?.stop()
        globalHotKeyManager?.unregister()

        guard let compositionRoot else { return }
        let semaphore = DispatchSemaphore(value: 0)
        Task.detached(priority: .userInitiated) {
            await compositionRoot.shutdownForTermination()
            semaphore.signal()
        }
        _ = semaphore.wait(timeout: .now() + .milliseconds(800))
    }
}

// MARK: - In-Process Bootstrap Coordinator

@MainActor
@Observable
final class MacBootstrapController {
    var appState: MacAppState?
    var bootstrapError: String?
    private var isBootstrapping: Bool = false

    func bootstrapIfNeeded(appDelegate: OpenVaultAppDelegate) async {
        guard appState == nil, !isBootstrapping else { return }
        isBootstrapping = true
        defer { isBootstrapping = false }

        do {
            let sshPresenter = MacSSHApprovalPresenter.shared
            let sshPrompter = MacInProcessSSHPrompter(presenter: sshPresenter)
            let root = try await MacCompositionRoot.bootstrap(sshPrompter: sshPrompter)
            let state = MacAppState(compositionRoot: root, sshPresenter: sshPresenter)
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
                        .environment(\.websiteIconCache, appState.websiteIconCache)
                        .modifier(OptionalLocaleModifier(locale: appState.localeOverride))
                } else if let error = bootstrap.bootstrapError {
                    MacBootstrapErrorView(message: error) {
                        Task {
                            await bootstrap.bootstrapIfNeeded(appDelegate: appDelegate)
                        }
                    }
                    .frame(minWidth: 560, minHeight: 420)
                } else {
                    VStack(spacing: VaultTokens.Spacing.md) {
                        OpenVaultAppIconTile(size: 64)
                        ProgressView("Loading OpenVault…")
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .task {
                await bootstrap.bootstrapIfNeeded(appDelegate: appDelegate)
            }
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
                    .environment(\.websiteIconCache, appState.websiteIconCache)
                    .modifier(OptionalLocaleModifier(locale: appState.localeOverride))
            }
        }

        MenuBarExtra(
            "OpenVault",
            image: "OpenVaultMenuBar",
            isInserted: menuBarBinding
        ) {
            if let appState = bootstrap.appState {
                MacMenuBarPopoverView(appState: appState)
                    .environment(\.platformBridge, appState.platformBridge)
                    .environment(\.websiteIconCache, appState.websiteIconCache)
                    .modifier(OptionalLocaleModifier(locale: appState.localeOverride))
            } else {
                VStack(spacing: VaultTokens.Spacing.sm) {
                    ProgressView("Starting OpenVault…")
                }
                .padding(VaultTokens.Spacing.lg)
                .task {
                    await bootstrap.bootstrapIfNeeded(appDelegate: appDelegate)
                }
            }
        }
        .menuBarExtraStyle(.window)
    }
}

// MARK: - Optional Locale Modifier

private struct OptionalLocaleModifier: ViewModifier {
    @Environment(\.locale) private var systemLocale
    let locale: Locale?

    func body(content: Content) -> some View {
        content.environment(\.locale, locale ?? systemLocale)
    }
}

// MARK: - Complete Menu Commands (§7.13)

private struct OpenVaultCommands: Commands {
    @Environment(\.openWindow) private var openWindow
    let appState: MacAppState

    private func revealMainWindow() {
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "main")
    }

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("New Item") {
                revealMainWindow()
                appState.beginCreatingNewItem()
            }
            .keyboardShortcut("n", modifiers: .command)
            .disabled(!appState.sessionModel.phase.isUnlocked)

            Button("New Folder") {
                revealMainWindow()
                appState.newFolderName = ""
                appState.isPresentingNewFolderAlert = true
            }
            .keyboardShortcut("n", modifiers: [.shift, .command])
            .disabled(!appState.sessionModel.phase.isUnlocked)

            Button("New Send") {
                revealMainWindow()
                appState.sidebarSelection = .send
                appState.createSendTrigger &+= 1
            }
            .disabled(!appState.sessionModel.phase.isUnlocked)

            Divider()

            Button("Import…") {
                revealMainWindow()
                appState.transferSheetMode = .importVault
            }
            .disabled(!appState.sessionModel.phase.isUnlocked)

            Button("Export…") {
                revealMainWindow()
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
                revealMainWindow()
                appState.focusSearch()
            }
            .keyboardShortcut("k", modifiers: .command)
            .disabled(!appState.sessionModel.phase.isUnlocked)

            Button("Vault Audit") {
                revealMainWindow()
                appState.sidebarSelection = .audit
            }
            .disabled(!appState.sessionModel.phase.isUnlocked)

            Button("Sync Status") {
                revealMainWindow()
                appState.sidebarSelection = .sync
            }
            .disabled(!appState.sessionModel.phase.isUnlocked)

            Divider()

            let selected = appState.selectedSummary
            let isTrashSelection = appState.sidebarSelection == .trash || selected?.isTrashed == true
            let hasActiveSelection = appState.sessionModel.phase.isUnlocked && selected != nil && !isTrashSelection
            let isSelectedReadOnly = selected != nil
                && appState.itemDetailModel.cipher?.id == selected?.id
                && appState.itemDetailModel.cipher?.edit == false

            Button("Edit") {
                revealMainWindow()
                appState.editCommandTrigger &+= 1
            }
            .keyboardShortcut("e", modifiers: .command)
            .disabled(!hasActiveSelection || isSelectedReadOnly)

            Button(selected?.favorite == true ? "Unpin" : "Pin") {
                appState.toggleSelectedFavorite()
            }
            .disabled(!hasActiveSelection)

            Button("Item Info") {
                revealMainWindow()
                appState.infoCommandTrigger &+= 1
            }
            .keyboardShortcut("i", modifiers: .command)
            .disabled(!appState.sessionModel.phase.isUnlocked || appState.vaultListModel.selectedCipherID == nil)

            Divider()

            Button("Copy Username") {
                appState.copySelectedUsername()
            }
            .keyboardShortcut("u", modifiers: [.shift, .command])
            .disabled(!hasActiveSelection || selected?.type != .login || (selected?.subtitle?.isEmpty ?? true))

            Button("Copy Password") {
                appState.copySelectedPassword()
            }
            .keyboardShortcut("c", modifiers: [.shift, .command])
            .disabled(!hasActiveSelection || selected?.type != .login)

            Button("Copy Verification Code") {
                appState.copySelectedTOTP()
            }
            .keyboardShortcut("c", modifiers: [.option, .command])
            .disabled(!hasActiveSelection || selected?.hasTOTP != true)

            Button("Generate & Copy Password") {
                guard case .unlocked(let account) = appState.sessionModel.phase else { return }
                appState.generateAndCopyPassword(accountID: account.id, showToast: true)
            }
            .keyboardShortcut("g", modifiers: [.option, .command])
            .disabled(!appState.sessionModel.phase.isUnlocked)

            Divider()

            Button(selected?.isArchived == true ? "Unarchive" : "Archive") {
                appState.archiveSelectedItem()
            }
            .disabled(!hasActiveSelection)

            Button("Move to Trash", role: .destructive) {
                appState.trashSelectedItem()
            }
            .disabled(!hasActiveSelection)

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
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast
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
                let useOpaqueBackdrop = !GlassResolution.resolve(
                    reduceTransparency: reduceTransparency,
                    colorSchemeContrast: colorSchemeContrast
                ).isTranslucent
                ZStack {
                    if useOpaqueBackdrop {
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
                        let useOpaqueLockFrost = !GlassResolution.resolve(
                            reduceTransparency: reduceTransparency,
                            colorSchemeContrast: colorSchemeContrast
                        ).isTranslucent
                        ZStack {
                            if useOpaqueLockFrost {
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
            // Metadata-only refresh (e.g. `lastSyncedAt` updated on sync) for the same unlocked
            // account must not tear down the workspace or re-run `handlePhaseChanged()`.
            if case (.unlocked(let oldAccount), .unlocked(let newAccount)) = (oldPhase, newPhase),
               oldAccount.id == newAccount.id {
                if displayedPhase == nil || displayedPhase?.isUnlocked == true {
                    displayedPhase = newPhase
                }
                return
            }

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
                            displayedPhase = appState.sessionModel.phase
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
        }
    }
}

// MARK: - In-Process Bootstrap Error View

private struct MacBootstrapErrorView: View {
    let message: String
    let onRetry: () -> Void

    var body: some View {
        VStack(spacing: VaultTokens.Spacing.lg) {
            OpenVaultAppIconTile(size: 64)

            VStack(spacing: VaultTokens.Spacing.sm) {
                Text("Unable to Open Vault Storage")
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(.primary)

                Text(message)
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 420)
            }

            Button("Retry") {
                onRetry()
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
        }
        .padding(VaultTokens.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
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
            window.sharingType = .none
            coordinator?.apply(mode: coordinator?.pendingMode ?? .loading, to: window, allowAnimation: false)
        }
        coordinator.pendingMode = mode
        return view
    }

    func updateNSView(_ nsView: WindowAttachObserverView, context: Context) {
        context.coordinator.pendingMode = mode
        if let window = nsView.window {
            window.sharingType = .none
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
        private weak var configuredWindow: NSWindow?
        private var savedWorkspaceFrame: NSRect?

        func apply(mode: MacRootWindowChromeMode, to window: NSWindow, allowAnimation: Bool) {
            guard mode != .loading else { return }
            guard appliedMode != mode || configuredWindow !== window else { return }

            let previousMode = configuredWindow === window ? appliedMode : nil
            let shouldAnimate = allowAnimation && previousMode != nil

            if previousMode == .mainWorkspace && mode == .compactLogin {
                savedWorkspaceFrame = window.frame
            }

            appliedMode = mode
            configuredWindow = window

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

/// Hosts the canonical shared `SettingsScreen` inside the macOS `Settings` scene,
/// with a minimal signed-out fallback and an Add Account sheet for multi-account sign-in.
private struct MacSettingsHostView: View {
    @Environment(\.openWindow) private var openWindow
    @Bindable var appState: MacAppState
    @State private var addAccountLoginModel: LoginViewModel?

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
                    folders: appState.vaultListModel.folders,
                    itemCount: appState.vaultListModel.totalActiveCount,
                    onCreateFolder: { name in
                        _ = try? await appState.vaultListModel.createFolder(accountID: account.id, name: name)
                    },
                    onRenameFolder: { id, name in
                        _ = try? await appState.vaultListModel.renameFolder(
                            accountID: account.id,
                            folderID: id,
                            name: name
                        )
                    },
                    onDeleteFolder: { id in
                        await appState.deleteFolder(accountID: account.id, folderID: id)
                    },
                    onSelectAuditCipher: { cipherID in
                        appState.navigateToCipher(id: cipherID)
                        NSApp.activate(ignoringOtherApps: true)
                        openWindow(id: "main")
                    },
                    onAddAccount: {
                        addAccountLoginModel = LoginViewModel(core: appState.core)
                        appState.isPresentingAddAccountSheet = true
                    },
                    onLockVault: {
                        appState.lockVault()
                    }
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
                                Button("Cancel") {
                                    appState.isPresentingAddAccountSheet = false
                                }
                                .keyboardShortcut(.cancelAction)
                            }
                            .padding(.top, 12)
                            .padding(.horizontal, 16)

                            LoginScreen(
                                viewModel: loginModel,
                                onAuthenticated: {
                                    appState.isPresentingAddAccountSheet = false
                                    Task {
                                        await appState.sessionModel.refreshAccounts()
                                    }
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
        .background(
            MacSettingsWindowConfigurator()
                .allowsHitTesting(false)
        )
    }

    private var signedOutSettingsForm: some View {
        @Bindable var settings = appState.settingsModel
        return Form {
            Section {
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

/// Disables minimize and zoom buttons on the macOS Settings window per §1.1 #13 & §7.11.
struct MacSettingsWindowConfigurator: NSViewRepresentable {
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
        window.sharingType = .none
        window.styleMask.remove(.resizable)
        window.standardWindowButton(.miniaturizeButton)?.isEnabled = false
        window.standardWindowButton(.zoomButton)?.isEnabled = false
    }
}

final class WindowAttachObserverView: NSView {
    var onWindowAttached: (@MainActor (NSWindow) -> Void)?

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        guard let window else { return }
        onWindowAttached?(window)
    }
}
