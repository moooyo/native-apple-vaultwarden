import SwiftUI
import UIKit
import UIKit.UIGestureRecognizerSubclass
import VaultCore
import VaultPrimitives
import VaultUI

// MARK: - App Entry Point

@main
struct OpenVaultIOSApp: App {
    @State private var root = IOSCompositionRoot()

    var body: some Scene {
        WindowGroup("OpenVault", id: "main") {
            IOSRootView(root: root)
                .optionalLocale(root.settingsModel?.language.localeOverride)
                .preferredColorScheme(root.settingsModel?.appearance.preferredColorScheme)
        }
        .commands {
            OpenVaultIOSCommands()
        }
    }
}

enum IOSLocalized {
    static func text(_ value: String.LocalizationValue, locale: Locale) -> String {
        VaultFeedbackFormatter.localized(value, locale: locale)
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
    @FocusedValue(\.iosWorkspaceCommands) private var commands
    @FocusedValue(\.iosAuthSettingsCommand) private var authSettings
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("New Item") { commands?.newItem() }
                .keyboardShortcut("n", modifiers: .command)
                .disabled(commands == nil)
            Button("New Folder") { commands?.newFolder() }
                .keyboardShortcut("n", modifiers: [.shift, .command])
                .disabled(commands == nil)
            Button("New Send") { commands?.newSend() }
                .keyboardShortcut("n", modifiers: [.option, .command])
                .disabled(commands == nil)
            Divider()
            Button("New Window") { openWindow(id: "main") }
                .keyboardShortcut("n", modifiers: [.control, .command])
        }

        CommandGroup(replacing: .appSettings) {
            Button("Settings") {
                if let commands { commands.openSettings() } else { authSettings?.openSettings() }
            }
            .keyboardShortcut(",", modifiers: .command)
            .disabled(commands == nil && authSettings == nil)
        }

        CommandMenu("Vault") {
            Button("Sync Vault") { commands?.syncVault() }
                .keyboardShortcut("r", modifiers: .command)
                .disabled(commands == nil)
            Button("Search Vault") { commands?.focusSearch() }
                .keyboardShortcut("k", modifiers: .command)
                .disabled(commands == nil)
            Button("Find") { commands?.focusSearch() }
                .keyboardShortcut("f", modifiers: .command)
                .disabled(commands == nil)
            Divider()
            Button("Edit") { commands?.editSelectedItem() }
                .keyboardShortcut("e", modifiers: .command)
                .disabled(!(commands?.hasSelectedItem ?? false))
            Divider()
            Button("Copy Username") { commands?.copyUsername() }
                .keyboardShortcut("u", modifiers: [.shift, .command])
                .disabled(!(commands?.canCopyUsername ?? false))
            Button("Copy Password") { commands?.copyPassword() }
                .keyboardShortcut("c", modifiers: [.shift, .command])
                .disabled(!(commands?.canCopyPassword ?? false))
            Button("Copy Verification Code") { commands?.copyVerificationCode() }
                .keyboardShortcut("c", modifiers: [.option, .command])
                .disabled(!(commands?.canCopyTOTP ?? false))
            Divider()
            Button("Lock Vault") { commands?.lockVault() }
                .keyboardShortcut("l", modifiers: .command)
                .disabled(commands == nil)
        }

        CommandGroup(after: .toolbar) {
            Button("Vault") { commands?.selectTab(.vault) }.keyboardShortcut("1", modifiers: .command).disabled(commands == nil)
            Button("Codes") { commands?.selectTab(.codes) }.keyboardShortcut("2", modifiers: .command).disabled(commands == nil)
            Button("Send") { commands?.selectTab(.send) }.keyboardShortcut("3", modifiers: .command).disabled(commands == nil)
            Button("Generator") { commands?.selectTab(.generator) }.keyboardShortcut("4", modifiers: .command).disabled(commands == nil)
            Button("Search") { commands?.focusSearch() }.keyboardShortcut("5", modifiers: .command).disabled(commands == nil)
        }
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
        .background(IOSWindowPrivacyShieldOverlay(isVisible: showPrivacyShield).allowsHitTesting(false))
        .background(IOSWindowActivityObserver { root.recordUserActivity() }.allowsHitTesting(false))
        .environment(\.platformBridge, platformBridge)
        .onAppear { screenCaptureMonitor.refresh() }
        .onChange(of: scenePhase, initial: true) { _, newPhase in
            if newPhase == .active { screenCaptureMonitor.refresh() }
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
            VStack(spacing: VaultTokens.Spacing.lg) {
                OpenVaultAppIconTile(size: 64)
                Text("Unable to Open Vault")
                    .font(VaultTokens.Typography.title)
                    .accessibilityAddTraits(.isHeader)
                Text(error)
                    .font(VaultTokens.Typography.body)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 360)
                ProminentActionButton("Retry", systemImage: "arrow.clockwise", fullWidth: false) {
                    Task { await root.retryBootstrap() }
                }
            }
            .padding(VaultTokens.Spacing.xl)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        } else if let session = root.session,
                  let store = root.store,
                  let settingsModel = root.settingsModel,
                  let generatorModel = root.generatorModel,
                  let syncModel = root.syncModel {
            IOSSessionRouterView(
                root: root,
                session: session,
                store: store,
                scenePlatformBridge: platformBridge,
                settingsModel: settingsModel,
                generatorModel: generatorModel,
                syncModel: syncModel
            )
        } else {
            loadingView
        }
    }

    private var loadingView: some View {
        VStack(spacing: VaultTokens.Spacing.lg) {
            OpenVaultAppIconTile(size: 72)
            ProgressView().accessibilityLabel("Loading OpenVault")
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
    }
}

// MARK: - Reactive Session Router

private struct IOSSessionRouterView: View {
    let root: IOSCompositionRoot
    let session: VaultSession
    let store: VaultStore
    let scenePlatformBridge: IOSPlatformBridge
    let settingsModel: SettingsViewModel
    let generatorModel: GeneratorViewModel
    let syncModel: SyncStatusViewModel

    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var isShowingSignedOutSettings = false

    var body: some View {
        ZStack {
            switch store.phase {
            case .loading:
                VStack(spacing: VaultTokens.Spacing.lg) {
                    OpenVaultAppIconTile(size: 72)
                    ProgressView().accessibilityLabel("Loading OpenVault")
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())

            case .signedOut:
                ZStack {
                    VaultTokens.Colors.groupedBackground.ignoresSafeArea()
                    IOSLoginHostView(session: session) {
                        root.recordUserActivity()
                        Task { await store.refreshAll() }
                    }
                    .frame(maxWidth: horizontalSizeClass == .regular ? 420 : .infinity)
                }
                .focusedSceneValue(\.iosAuthSettingsCommand, IOSAuthSettingsCommandAction {
                    isShowingSignedOutSettings = true
                })
                .sheet(isPresented: $isShowingSignedOutSettings) {
                    signedOutSettingsSheet
                }

            case .locked(let account):
                IOSUnlockHostView(
                    session: session,
                    account: account,
                    isBiometricAutoTriggerPaused: !root.foregroundReady,
                    onSignOut: { Task { await store.signOut(accountID: account.id) } }
                )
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
                    session: session,
                    store: store,
                    platformBridge: scenePlatformBridge,
                    account: account,
                    settingsModel: settingsModel,
                    generatorModel: generatorModel,
                    syncModel: syncModel
                )
                .id(store.contentGeneration)
                .zIndex(1)
            }
        }
        .animation(VaultMotion.unlockExit(reduceMotion: reduceMotion), value: store.phase.isUnlocked)
        .onChange(of: store.phase) { oldPhase, newPhase in
            if case (.unlocked(let oldAccount), .unlocked(let newAccount)) = (oldPhase, newPhase),
               oldAccount.id == newAccount.id {
                return
            }
            switch newPhase {
            case .locked, .signedOut:
                scenePlatformBridge.cancelPendingDocumentOperations()
            case .unlocked(let unlockedAccount):
                root.recordUserActivity(force: true)
                Task {
                    await settingsModel.loadStatus(for: unlockedAccount)
                    _ = await syncModel.drainAutoFillHandoffs()
                    if unlockedAccount.lastSyncedAt == nil {
                        _ = await syncModel.syncIfNeeded(forceFullSync: false)
                    }
                }
            case .loading:
                break
            }
        }
        .onChange(of: store.contentGeneration) { _, _ in
            root.clearUnlockedViewModels()
            scenePlatformBridge.cancelPendingDocumentOperations()
        }
    }

    private var signedOutSettingsSheet: some View {
        @Bindable var settings = settingsModel
        return NavigationStack {
            Form {
                Section {
                    TextField("Identity URL", text: $settings.customIdentityURL, prompt: Text("Identity URL (Optional)"))
                        .textContentType(.URL)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                    TextField("API URL", text: $settings.customAPIURL, prompt: Text("API URL (Optional)"))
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
                    Button("Done") { isShowingSignedOutSettings = false }
                }
            }
        }
        .presentationSizing(.form)
    }
}

private struct IOSLoginHostView: View {
    @State private var viewModel: LoginViewModel
    let onAuthenticated: () -> Void

    init(session: VaultSession, onAuthenticated: @escaping () -> Void) {
        _viewModel = State(initialValue: LoginViewModel(session: session))
        self.onAuthenticated = onAuthenticated
    }

    var body: some View {
        LoginScreen(viewModel: viewModel, onAuthenticated: onAuthenticated)
    }
}

private struct IOSUnlockHostView: View {
    @State private var viewModel: UnlockViewModel
    let isBiometricAutoTriggerPaused: Bool
    let onSignOut: () -> Void

    init(
        session: VaultSession,
        account: AccountInfo,
        isBiometricAutoTriggerPaused: Bool = false,
        onSignOut: @escaping () -> Void
    ) {
        _viewModel = State(initialValue: UnlockViewModel(session: session, account: account))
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
/// touches and external keyboard presses anywhere in the window reset the foreground auto-lock timer.
private struct IOSWindowActivityObserver: UIViewRepresentable {
    let onActivity: @MainActor () -> Void

    @MainActor
    final class Coordinator: NSObject, UIGestureRecognizerDelegate {
        var onActivity: @MainActor () -> Void
        weak var attachedWindow: UIWindow?
        var recognizer: ActivityTapGestureRecognizer?

        init(onActivity: @escaping @MainActor () -> Void) { self.onActivity = onActivity }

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

        func detach() {
            if let recognizer, let attachedWindow { attachedWindow.removeGestureRecognizer(recognizer) }
            recognizer?.onActivity = nil
            recognizer = nil
            attachedWindow = nil
        }

        @objc private func handleTap() { onActivity() }

        func gestureRecognizer(_ g: UIGestureRecognizer, shouldRecognizeSimultaneouslyWith other: UIGestureRecognizer) -> Bool { true }
        func gestureRecognizer(_ g: UIGestureRecognizer, shouldReceive touch: UITouch) -> Bool { true }
    }

    final class ActivityTapGestureRecognizer: UITapGestureRecognizer {
        var onActivity: (@MainActor () -> Void)?
        override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent) {
            onActivity?(); super.touchesBegan(touches, with: event)
        }
        override func pressesBegan(_ presses: Set<UIPress>, with event: UIPressesEvent) {
            onActivity?(); super.pressesBegan(presses, with: event)
        }
    }

    final class WindowAnchorView: UIView {
        var onWindowChanged: ((UIWindow?) -> Void)?
        override func didMoveToWindow() { super.didMoveToWindow(); onWindowChanged?(window) }
    }

    func makeCoordinator() -> Coordinator { Coordinator(onActivity: onActivity) }

    func makeUIView(context: Context) -> WindowAnchorView {
        let view = WindowAnchorView()
        view.backgroundColor = .clear
        view.isUserInteractionEnabled = false
        view.onWindowChanged = { [weak coordinator = context.coordinator] in coordinator?.attach(to: $0) }
        return view
    }

    func updateUIView(_ uiView: WindowAnchorView, context: Context) {
        context.coordinator.onActivity = onActivity
        uiView.onWindowChanged = { [weak coordinator = context.coordinator] in coordinator?.attach(to: $0) }
        context.coordinator.attach(to: uiView.window)
    }

    static func dismantleUIView(_ uiView: WindowAnchorView, coordinator: Coordinator) {
        uiView.onWindowChanged = nil
        coordinator.detach()
    }
}
