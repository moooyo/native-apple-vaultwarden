import SwiftUI
import UIKit
import UIKit.UIGestureRecognizerSubclass
import VaultCoreAPI
import VaultUI
import VaultPrimitives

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

enum IOSLocalized {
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
struct IOSWorkspaceCommandActions {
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

extension FocusedValues {
    @Entry var iosWorkspaceCommands: IOSWorkspaceCommandActions?
}

private extension FocusedValues {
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

            Button("Find") {
                workspaceCommands?.focusSearch()
            }
            .keyboardShortcut("f", modifiers: .command)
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
    @Environment(\.locale) private var systemLocale
    let locale: Locale?

    func body(content: Content) -> some View {
        content.environment(\.locale, locale ?? systemLocale)
    }
}

// MARK: - Root Scene Lifecycle & Privacy Shield

private struct IOSRootView: View {
    let root: IOSCompositionRoot

    @Environment(\.scenePhase) private var scenePhase
    @State private var sceneID = UUID()
    @State private var platformBridge: IOSPlatformBridge
    @State private var screenCaptureMonitor = IOSScreenCaptureMonitor()

    init(root: IOSCompositionRoot) {
        self.root = root
        self._platformBridge = State(initialValue: root.makeScenePlatformBridge())
    }

    private var showPrivacyShield: Bool {
        scenePhase != .active || !root.foregroundReady || screenCaptureMonitor.isScreenCaptured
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
        .background(
            IOSWindowActivityObserver {
                root.recordUserActivity()
            }
            .allowsHitTesting(false)
        )
        .environment(\.platformBridge, platformBridge)
        .onAppear {
            screenCaptureMonitor.refresh()
        }
        .onChange(of: scenePhase, initial: true) { _, newPhase in
            if newPhase == .active {
                screenCaptureMonitor.refresh()
            }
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
        } else if let coreService = root.coreService,
                  let sessionModel = root.sessionModel,
                  let settingsModel = root.settingsModel,
                  let generatorModel = root.generatorModel,
                  let transferModel = root.transferModel,
                  let auditModel = root.auditModel,
                  let syncModel = root.syncModel {
            IOSSessionRouterView(
                root: root,
                core: coreService,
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
    @State private var websiteIconCache: WebsiteIconCache

    init(
        root: IOSCompositionRoot,
        core: any VaultCoreServicing,
        scenePlatformBridge: IOSPlatformBridge,
        sessionModel: AppSessionViewModel,
        settingsModel: SettingsViewModel,
        generatorModel: GeneratorViewModel,
        transferModel: TransferViewModel,
        auditModel: AuditViewModel,
        syncModel: SyncStatusViewModel
    ) {
        self.root = root
        self.core = core
        self.scenePlatformBridge = scenePlatformBridge
        self.sessionModel = sessionModel
        self.settingsModel = settingsModel
        self.generatorModel = generatorModel
        self.transferModel = transferModel
        self.auditModel = auditModel
        self.syncModel = syncModel
        let cache = WebsiteIconCache(core: core, isEnabled: settingsModel.showWebsiteIcons)
        if case .unlocked(let account) = sessionModel.phase {
            cache.configure(accountID: account.id, enabled: settingsModel.showWebsiteIcons)
        }
        self._websiteIconCache = State(initialValue: cache)
    }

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
                .safeAreaInset(edge: .bottom) {
                    if let message = root.pendingAutoFillPromptMessage {
                        Label(message, systemImage: "tray.and.arrow.down")
                            .font(.callout)
                            .multilineTextAlignment(.center)
                            .padding()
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
                websiteIconCache.configure(
                    accountID: account.id,
                    enabled: settingsModel.showWebsiteIcons
                )
                root.recordUserActivity(force: true)
                root.autoSyncIfNeeded(for: account, generation: sessionModel.contentGeneration)
                Task {
                    await settingsModel.loadStatus(for: account)
                    await root.drainPasskeyHandoffsIfUnlocked(accountID: account.id)
                }
            case .locked, .signedOut:
                websiteIconCache.configure(accountID: nil, enabled: settingsModel.showWebsiteIcons)
                scenePlatformBridge.cancelPendingDocumentOperations()
                root.clearUnlockedViewModels()
            case .loading:
                break
            }
        }
        .environment(\.websiteIconCache, websiteIconCache)
        .onAppear {
            let unlockedID: String? = if case .unlocked(let acct) = sessionModel.phase { acct.id } else { nil }
            websiteIconCache.configure(
                accountID: unlockedID,
                enabled: settingsModel.showWebsiteIcons
            )
        }
        .onChange(of: settingsModel.showWebsiteIcons) { _, enabled in
            let unlockedID: String? = if case .unlocked(let acct) = sessionModel.phase { acct.id } else { nil }
            websiteIconCache.configure(accountID: unlockedID, enabled: enabled)
        }
        .onChange(of: sessionModel.contentGeneration) { _, _ in
            scenePlatformBridge.cancelPendingDocumentOperations()
            websiteIconCache.clear()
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

// MARK: - Non-Interfering Window Touch & Key Activity Monitor

/// Installs a non-interfering `UITapGestureRecognizer` subclass on the hosting `UIWindow` so
/// taps, scrolls, drag starts, and external keyboard presses anywhere in the window (including
/// inside presented `.sheet` editors like `ItemEditSheet`) reset the foreground auto-lock timer.
private struct IOSWindowActivityObserver: UIViewRepresentable {
    let onActivity: @MainActor () -> Void

    @MainActor
    final class Coordinator: NSObject, UIGestureRecognizerDelegate {
        var onActivity: @MainActor () -> Void
        weak var attachedWindow: UIWindow?
        var recognizer: ActivityTapGestureRecognizer?

        init(onActivity: @escaping @MainActor () -> Void) {
            self.onActivity = onActivity
        }

        func attach(to window: UIWindow?) {
            guard attachedWindow !== window else {
                recognizer?.onActivity = onActivity
                return
            }
            detach()
            guard let window else { return }

            let tap = ActivityTapGestureRecognizer(target: self, action: #selector(handleTap))
            tap.cancelsTouchesInView = false
            tap.delaysTouchesBegan = false
            tap.delaysTouchesEnded = false
            tap.requiresExclusiveTouchType = false
            tap.delegate = self
            tap.onActivity = onActivity
            window.addGestureRecognizer(tap)

            attachedWindow = window
            recognizer = tap
        }

        @MainActor
        func detach() {
            if let recognizer, let attachedWindow {
                attachedWindow.removeGestureRecognizer(recognizer)
            }
            recognizer?.onActivity = nil
            recognizer = nil
            attachedWindow = nil
        }

        @objc private func handleTap() {
            onActivity()
        }

        func gestureRecognizer(
            _ gestureRecognizer: UIGestureRecognizer,
            shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer
        ) -> Bool {
            true
        }

        func gestureRecognizer(
            _ gestureRecognizer: UIGestureRecognizer,
            shouldReceive touch: UITouch
        ) -> Bool {
            true
        }
    }

    final class ActivityTapGestureRecognizer: UITapGestureRecognizer {
        var onActivity: (@MainActor () -> Void)?

        override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent) {
            onActivity?()
            super.touchesBegan(touches, with: event)
        }

        override func pressesBegan(_ presses: Set<UIPress>, with event: UIPressesEvent) {
            onActivity?()
            super.pressesBegan(presses, with: event)
        }
    }

    final class WindowAnchorView: UIView {
        var onWindowChanged: ((UIWindow?) -> Void)?

        override func didMoveToWindow() {
            super.didMoveToWindow()
            onWindowChanged?(window)
        }
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(onActivity: onActivity)
    }

    func makeUIView(context: Context) -> WindowAnchorView {
        let view = WindowAnchorView()
        view.backgroundColor = .clear
        view.isUserInteractionEnabled = false
        view.onWindowChanged = { [weak coordinator = context.coordinator] window in
            coordinator?.attach(to: window)
        }
        return view
    }

    func updateUIView(_ uiView: WindowAnchorView, context: Context) {
        context.coordinator.onActivity = onActivity
        uiView.onWindowChanged = { [weak coordinator = context.coordinator] window in
            coordinator?.attach(to: window)
        }
        context.coordinator.attach(to: uiView.window)
    }

    static func dismantleUIView(_ uiView: WindowAnchorView, coordinator: Coordinator) {
        uiView.onWindowChanged = nil
        coordinator.detach()
    }
}
