import SwiftUI
import UIKit
import UIKit.UIGestureRecognizerSubclass
import VaultBase
import VaultCore
import VaultUI

// MARK: - App Entry Point

@main
struct OpenVaultIOSApp: App {
    @State private var root = IOSCompositionRoot()

    var body: some Scene {
        WindowGroup("OpenVault", id: "main") {
            IOSRootView(root: root)
                .optionalLocale(root.store?.optionalLocaleOverride)
                .preferredColorScheme(root.store?.colorSchemeOverride)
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
            Button("Generator") { commands?.selectTab(.generator) }.keyboardShortcut("3", modifiers: .command).disabled(commands == nil)
            Button("Search") { commands?.focusSearch() }.keyboardShortcut("4", modifiers: .command).disabled(commands == nil)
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
        content
            .allowsHitTesting(!showPrivacyShield)
            .accessibilityHidden(showPrivacyShield)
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
        } else if let engine = root.engine,
                  let store = root.store,
                  let generatorModel = root.generatorModel,
                  let loginModel = root.loginModel {
            IOSSessionRouterView(
                root: root,
                engine: engine,
                store: store,
                scenePlatformBridge: platformBridge,
                generatorModel: generatorModel,
                loginModel: loginModel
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
    let engine: VaultEngine
    let store: VaultStore
    let scenePlatformBridge: IOSPlatformBridge
    let generatorModel: GeneratorViewModel
    let loginModel: LoginViewModel

    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var isShowingSignedOutSettings = false

    var body: some View {
        ZStack {
            switch store.phase {
            case .signedOut:
                ZStack {
                    VaultTokens.Colors.groupedBackground.ignoresSafeArea()
                    LoginScreen(viewModel: loginModel) {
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
                UnlockScreen(
                    store: store,
                    account: account,
                    isBiometricAutoTriggerPaused: !root.foregroundReady,
                    onSignOut: { Task { await store.signOut() } }
                )
                .safeAreaInset(edge: .bottom) {
                    if let message = root.pendingHeadlessPromptMessage {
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
                    engine: engine,
                    store: store,
                    platformBridge: scenePlatformBridge,
                    account: account,
                    generatorModel: generatorModel
                )
                .id(store.contentGeneration)
                .zIndex(1)
            }
        }
        .animation(VaultMotion.unlockExit(reduceMotion: reduceMotion), value: store.isUnlocked)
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
                    _ = await store.drainHeadlessEvents()
                    if unlockedAccount.lastSyncDate == nil {
                        _ = await store.sync(forceFullSync: false)
                    }
                }
            }
        }
        .onChange(of: store.contentGeneration) { _, _ in
            root.clearUnlockedViewModels()
            scenePlatformBridge.cancelPendingDocumentOperations()
        }
    }

    private var signedOutSettingsSheet: some View {
        @Bindable var login = loginModel
        return NavigationStack {
            Form {
                CustomServerEndpointsSection(
                    identityURL: $login.customIdentityURL,
                    apiURL: $login.customAPIURL
                )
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

// MARK: - Non-Interfering Window Touch & Key Activity Monitor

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
        let view = WindowAnchorView(frame: .zero)
        view.isUserInteractionEnabled = false
        view.backgroundColor = .clear
        let coordinator = context.coordinator
        view.onWindowChanged = { [weak coordinator] window in
            MainActor.assumeIsolated { coordinator?.attach(to: window) }
        }
        return view
    }

    func updateUIView(_ uiView: WindowAnchorView, context: Context) {
        context.coordinator.onActivity = onActivity
        context.coordinator.attach(to: uiView.window)
    }

    static func dismantleUIView(_ uiView: WindowAnchorView, coordinator: Coordinator) {
        coordinator.detach()
    }
}
