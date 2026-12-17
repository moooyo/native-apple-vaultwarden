import AppKit
import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - App Delegate

@MainActor
final class OpenVaultAppDelegate: NSObject, NSApplicationDelegate {
    weak var activityAdapter: MacSystemActivityAdapter?
    weak var globalHotKeyManager: MacGlobalHotKeyManager?
    var compositionRoot: MacCompositionRoot?
    private var isTerminatingAsync = false
    private var hasCompletedTerminationShutdown = false

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        _ = sender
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
        VaultClipboard.shared.clearIfOwned()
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
            let root = try await MacCompositionRoot.bootstrap()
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
            get: { bootstrap.appState?.store.policy.showInMenuBar ?? true },
            set: { newValue in
                guard let store = bootstrap.appState?.store else { return }
                Task { await store.updatePolicy { $0.showInMenuBar = newValue } }
            }
        )
    }

    var body: some Scene {
        Window("OpenVault", id: "main") {
            Group {
                if let appState = bootstrap.appState {
                    MacRootSceneView(appState: appState)
                        .preferredColorScheme(appState.store.colorSchemeOverride)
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
                    .preferredColorScheme(appState.store.colorSchemeOverride)
            } else {
                ProgressView("Loading Settings…")
                    .frame(width: 480, height: 320)
                    .task { await bootstrap.bootstrapIfNeeded(appDelegate: appDelegate) }
            }
        }

        MenuBarExtra("OpenVault", image: "OpenVaultMenuBar", isInserted: menuBarBinding) {
            if let appState = bootstrap.appState {
                MacMenuBarPopoverView(appState: appState)
                    .preferredColorScheme(appState.store.colorSchemeOverride)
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
        let store = appState.store
        let isUnlocked = store.isUnlocked

        CommandGroup(replacing: .newItem) {
            Button("New Item") {
                revealMainWindow()
                appState.beginCreatingNewItem()
            }
            .keyboardShortcut("n", modifiers: .command)
            .disabled(!isUnlocked)

            Button("New Folder") {
                revealMainWindow()
                store.beginCreateFolder()
            }
            .keyboardShortcut("n", modifiers: [.shift, .command])
            .disabled(!isUnlocked)
        }

        CommandMenu("Vault") {
            Button("Sync Vault") { Task { _ = await store.sync(forceFullSync: true) } }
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

            let selected = appState.selectedItem
            let isTrashSelection = appState.sidebarSelection == .trash || selected?.isTrashed == true
            let hasActiveSelection = isUnlocked && selected != nil && !isTrashSelection

            Button("Edit") {
                revealMainWindow()
                appState.editCommandTrigger &+= 1
            }
            .keyboardShortcut("e", modifiers: .command)
            .disabled(!hasActiveSelection)

            Button(selected?.favorite == true ? "Unpin" : "Pin") {
                if let item = selected, !item.isTrashed {
                    Task { await store.toggleFavorite(id: item.id) }
                }
            }
            .disabled(!hasActiveSelection)

            Button("Item Info") {
                revealMainWindow()
                appState.infoCommandTrigger &+= 1
            }
            .keyboardShortcut("i", modifiers: .command)
            .disabled(!isUnlocked || store.selectedCipherID == nil)

            Divider()

            Button("Copy Username") {
                if let item = selected, item.type == .login, let username = item.subtitle, !username.isEmpty {
                    store.copyPlaintext(
                        username,
                        label: String(localized: "Username", bundle: .main),
                        cipherID: item.id,
                        isSensitive: false
                    )
                }
            }
            .keyboardShortcut("u", modifiers: [.shift, .command])
            .disabled(!hasActiveSelection || selected?.type != .login || (selected?.subtitle?.isEmpty ?? true))

            Button("Copy Password") {
                if let item = selected, item.type == .login {
                    store.copyPassword(for: item)
                }
            }
            .keyboardShortcut("c", modifiers: [.shift, .command])
            .disabled(!hasActiveSelection || selected?.type != .login)

            Button("Copy Verification Code") {
                if let item = selected, item.hasValidTOTP {
                    store.copyTOTP(for: item)
                }
            }
            .keyboardShortcut("c", modifiers: [.option, .command])
            .disabled(!hasActiveSelection || selected?.hasValidTOTP != true)

            Button("Generate & Copy Password") {
                _ = appState.generateAndCopyPassword(showToast: true)
            }
            .keyboardShortcut("g", modifiers: [.option, .command])
            .disabled(!isUnlocked)

            Divider()

            Button(selected?.isArchived == true ? "Unarchive" : "Archive") {
                if let item = selected, !item.isTrashed {
                    Task {
                        if item.isArchived { await store.unarchive(id: item.id) }
                        else { await store.archive(id: item.id) }
                    }
                }
            }
            .disabled(!hasActiveSelection)

            Button("Move to Trash", role: .destructive) {
                if let item = selected, !item.isTrashed {
                    store.softDelete(item: item)
                }
            }
            .disabled(!hasActiveSelection)

            Divider()

            Button("Lock Vault") { Task { await store.lock() } }
                .keyboardShortcut("l", modifiers: .command)
                .disabled(!isUnlocked)
        }
    }
}

// MARK: - Root Scene Switching

private struct MacRootSceneView: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Bindable var appState: MacAppState

    var body: some View {
        VaultSessionRouterView(
            store: appState.store,
            onAuthenticated: { Task { await appState.store.refreshAll() } },
            onSignOut: { Task { await appState.store.signOut() } }
        ) { account in
            MacMainWorkspaceView(appState: appState, account: account)
        }
        .frame(minWidth: 560, minHeight: 500)
        .animation(
            VaultMotion.smooth(reduceMotion: reduceMotion),
            value: appState.store.isUnlocked
        )
        .macScreenCaptureProtected()
        .onChange(of: appState.store.contentGeneration) { _, _ in
            appState.handleContentGenerationChanged()
        }
        .onChange(of: appState.store.policy.globalLockHotKeyEnabled) { _, _ in
            appState.syncGlobalHotKeyRegistration()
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

    var body: some View {
        NavigationStack {
            if appState.store.activeAccount != nil {
                SettingsScreen(store: appState.store)
                    .workspaceAlertsAndReprompt(store: appState.store)
                    .frame(width: 620, height: 540)
            } else {
                ContentUnavailableView(
                    "Sign In to Manage Settings",
                    systemImage: "gearshape",
                    description: Text("Sign in to your Vaultwarden account to configure security, AutoFill, and SSH agent settings.")
                )
                .frame(width: 480, height: 280)
            }
        }
        .macScreenCaptureProtected()
    }
}
