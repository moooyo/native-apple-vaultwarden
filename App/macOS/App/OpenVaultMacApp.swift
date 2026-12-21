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
    var onShutdownForTermination: (@MainActor () async -> Void)?
    private var isTerminatingAsync = false
    private var hasCompletedTerminationShutdown = false

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        _ = sender
        return false
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard !hasCompletedTerminationShutdown, let onShutdown = onShutdownForTermination else {
            return .terminateNow
        }
        guard !isTerminatingAsync else {
            return .terminateLater
        }
        isTerminatingAsync = true
        Task { @MainActor [weak self] in
            await withTaskGroup(of: Void.self) { group in
                group.addTask { await onShutdown() }
                group.addTask { try? await Task.sleep(for: .milliseconds(1500)) }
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

// MARK: - App Entry Point

@main
struct OpenVaultMacApp: App {
    @NSApplicationDelegateAdaptor(OpenVaultAppDelegate.self) private var appDelegate
    @State private var appState = MacAppState()

    init() {
        ProcessHardening.disableCoreDumps()
    }

    private var menuBarBinding: Binding<Bool> {
        Binding(
            get: { appState.store?.policy.showInMenuBar ?? true },
            set: { newValue in
                guard let store = appState.store else { return }
                Task { await store.updatePolicy { $0.showInMenuBar = newValue } }
            }
        )
    }

    var body: some Scene {
        Window("OpenVault", id: "main") {
            Group {
                if let store = appState.store {
                    MacRootSceneView(appState: appState, store: store)
                } else if let error = appState.bootstrapError {
                    VStack(spacing: VaultTokens.Spacing.lg) {
                        OpenVaultAppIconTile(size: 64)
                        VStack(spacing: VaultTokens.Spacing.sm) {
                            Text("Unable to Open Vault Storage", bundle: .vaultUI).font(VaultTokens.Typography.title)
                            Text(error)
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)
                                .frame(maxWidth: 420)
                        }
                        Button {
                            Task { await appState.bootstrapIfNeeded(appDelegate: appDelegate) }
                        } label: {
                            Text("Retry", bundle: .vaultUI)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                    }
                    .padding(VaultTokens.Spacing.xl)
                    .frame(minWidth: 560, minHeight: 500)
                } else {
                    VStack(spacing: VaultTokens.Spacing.md) {
                        OpenVaultAppIconTile(size: 64)
                        ProgressView { Text("Loading OpenVault…", bundle: .vaultUI) }
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .task { await appState.bootstrapIfNeeded(appDelegate: appDelegate) }
        }
        .defaultSize(width: 1280, height: 800)
        .commands {
            if let store = appState.store {
                OpenVaultCommands(appState: appState, store: store)
            }
        }

        Settings {
            if let store = appState.store {
                MacSettingsHostView(store: store)
            } else {
                ProgressView { Text("Loading Settings…", bundle: .vaultUI) }
                    .frame(width: 520, height: 340)
                    .task { await appState.bootstrapIfNeeded(appDelegate: appDelegate) }
            }
        }

        MenuBarExtra("OpenVault", image: "OpenVaultMenuBar", isInserted: menuBarBinding) {
            if let store = appState.store {
                MacMenuBarPopoverView(appState: appState, store: store)
            } else {
                ProgressView { Text("Starting OpenVault…", bundle: .vaultUI) }
                    .padding(VaultTokens.Spacing.lg)
                    .task { await appState.bootstrapIfNeeded(appDelegate: appDelegate) }
            }
        }
        .menuBarExtraStyle(.window)
    }
}

// MARK: - Menu Commands (`HANDOFF.md §9`)

private struct OpenVaultCommands: Commands {
    @Environment(\.openWindow) private var openWindow
    let appState: MacAppState
    let store: VaultStore

    private func revealMainWindow() {
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "main")
    }

    var body: some Commands {
        let isUnlocked = store.isUnlocked

        CommandGroup(replacing: .newItem) {
            Button {
                revealMainWindow()
                appState.beginCreatingNewItem()
            } label: { Text("New Item", bundle: .vaultUI) }
            .keyboardShortcut("n", modifiers: .command)
            .disabled(!isUnlocked)

            Button {
                revealMainWindow()
                store.beginCreateFolder()
            } label: { Text("New Folder", bundle: .vaultUI) }
            .keyboardShortcut("n", modifiers: [.shift, .command])
            .disabled(!isUnlocked)

            Button {
                revealMainWindow()
                appState.sidebarSelection = .send
            } label: { Text("New Send", bundle: .vaultUI) }
            .disabled(!isUnlocked)

            Divider()

            Button {
                revealMainWindow()
                appState.isImportSheetPresented = true
            } label: { Text("Import…", bundle: .vaultUI) }
            .disabled(!isUnlocked)

            Button {
                revealMainWindow()
                appState.isExportSheetPresented = true
            } label: { Text("Export…", bundle: .vaultUI) }
            .disabled(!isUnlocked)
        }

        CommandMenu(Text("Vault", bundle: .vaultUI)) {
            Button { Task { _ = await store.sync(forceFullSync: true) } } label: { Text("Sync Vault", bundle: .vaultUI) }
                .keyboardShortcut("r", modifiers: .command)
                .disabled(!isUnlocked)

            Button {
                revealMainWindow()
                appState.focusSearch()
            } label: { Text("Search Vault", bundle: .vaultUI) }
            .keyboardShortcut("k", modifiers: .command)
            .disabled(!isUnlocked)

            Divider()

            let selected = appState.selectedItem
            let isTrashSelection = appState.sidebarSelection == .trash || selected?.isTrashed == true
            let hasActiveSelection = isUnlocked && selected != nil && !isTrashSelection

            Button {
                if let item = selected {
                    revealMainWindow()
                    appState.beginEditingItem(item)
                }
            } label: { Text("Edit", bundle: .vaultUI) }
            .keyboardShortcut("e", modifiers: .command)
            .disabled(!hasActiveSelection)

            Button {
                if let item = selected, !item.isTrashed {
                    Task { await store.toggleFavorite(id: item.id) }
                }
            } label: { Text(selected?.favorite == true ? "Unpin" : "Pin", bundle: .vaultUI) }
            .disabled(!hasActiveSelection)

            Button {
                revealMainWindow()
                appState.infoCommandTrigger &+= 1
            } label: { Text("Item Info", bundle: .vaultUI) }
            .keyboardShortcut("i", modifiers: .command)
            .disabled(!isUnlocked || store.selectedCipherID == nil)

            Divider()

            Button {
                if let item = selected, item.type == .login, let username = item.subtitle, !username.isEmpty {
                    store.copyPlaintext(
                        username,
                        label: String(localized: "Username", bundle: .vaultUI),
                        cipherID: item.id,
                        isSensitive: false
                    )
                }
            } label: { Text("Copy Username", bundle: .vaultUI) }
            .keyboardShortcut("u", modifiers: [.shift, .command])
            .disabled(!hasActiveSelection || selected?.type != .login || (selected?.subtitle?.isEmpty ?? true))

            Button {
                if let item = selected, item.type == .login {
                    store.copyPassword(for: item)
                }
            } label: { Text("Copy Password", bundle: .vaultUI) }
            .keyboardShortcut("c", modifiers: [.shift, .command])
            .disabled(!hasActiveSelection || selected?.type != .login)

            Button {
                if let item = selected, item.hasValidTOTP {
                    store.copyTOTP(for: item)
                }
            } label: { Text("Copy Verification Code", bundle: .vaultUI) }
            .keyboardShortcut("c", modifiers: [.option, .command])
            .disabled(!hasActiveSelection || selected?.hasValidTOTP != true)

            Button {
                _ = appState.generateAndCopyPassword(showToast: true)
            } label: { Text("Generate & Copy Password", bundle: .vaultUI) }
            .keyboardShortcut("g", modifiers: [.option, .command])
            .disabled(!isUnlocked)

            Divider()

            Button {
                if let item = selected, !item.isTrashed {
                    Task {
                        if item.isArchived { await store.unarchive(id: item.id) }
                        else { await store.archive(id: item.id) }
                    }
                }
            } label: { Text(selected?.isArchived == true ? "Unarchive" : "Archive", bundle: .vaultUI) }
            .disabled(!hasActiveSelection)

            Button(role: .destructive) {
                if let item = selected, !item.isTrashed {
                    store.softDelete(item: item)
                }
            } label: { Text("Move to Trash", bundle: .vaultUI) }
            .keyboardShortcut(.delete, modifiers: .command)
            .disabled(!hasActiveSelection)

            Divider()

            Button { Task { await store.lock() } } label: { Text("Lock Vault", bundle: .vaultUI) }
                .keyboardShortcut("l", modifiers: .command)
                .disabled(!isUnlocked)
        }
    }
}

// MARK: - Root Scene Switching

private struct MacRootSceneView: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scenePhase
    @Bindable var appState: MacAppState
    let store: VaultStore

    var body: some View {
        VaultSessionRouterView(
            store: store,
            onSignOut: { Task { await store.signOut() } }
        ) { account in
            MacMainWorkspaceView(appState: appState, store: store, account: account)
        }
        .frame(minWidth: 560, minHeight: 500)
        .background(MacWindowModeConfigurator(isCompactLogin: store.phase == .signedOut))
        .animation(
            VaultMotion.smooth(reduceMotion: reduceMotion),
            value: store.isUnlocked
        )
        .onChange(of: scenePhase) { _, phase in
            if phase == .active, store.isUnlocked {
                Task { _ = await store.engine.reloadFromDatabaseIfStale() }
            }
        }
        .onChange(of: store.contentGeneration) { _, _ in
            appState.handleContentGenerationChanged()
        }
        .onChange(of: store.policy.globalLockHotKeyEnabled) { _, _ in
            appState.syncGlobalHotKeyRegistration()
        }
        .onChange(of: store.phase) { oldPhase, newPhase in
            if case (.unlocked(let oldAccount), .unlocked(let newAccount)) = (oldPhase, newPhase),
               oldAccount.id == newAccount.id {
                return
            }
            Task { await appState.handlePhaseChanged() }
        }
    }
}

// MARK: - Native Settings Host (`Mac-Settings.dc.html`)

private struct MacSettingsHostView: View {
    @Environment(\.controlActiveState) private var controlActiveState
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openWindow) private var openWindow
    let store: VaultStore
    @State private var hostWindow: NSWindow?

    private func closeSettingsWindow() {
        dismiss()
        hostWindow?.close()
    }

    var body: some View {
        Group {
            if store.activeAccount != nil {
                SettingsScreen(
                    store: store,
                    onLock: { Task { await store.lock() } },
                    onSignOut: {
                        Task {
                            await store.signOut()
                            closeSettingsWindow()
                            openWindow(id: "main")
                        }
                    }
                )
                .workspaceAlertsAndReprompt(store: store, isActive: controlActiveState == .key)
            } else {
                ContentUnavailableView {
                    Label { Text("Sign In to Manage Settings", bundle: .vaultUI) } icon: { Image(systemName: "gearshape") }
                } description: {
                    Text("Sign in to your Vaultwarden account to configure security, AutoFill, and SSH agent settings.", bundle: .vaultUI)
                }
                .frame(width: 480, height: 280)
            }
        }
        .background(MacWindowAccessor { window in
            if hostWindow !== window {
                hostWindow = window
            }
        })
        .onChange(of: store.phase) { oldPhase, newPhase in
            if oldPhase != .signedOut && newPhase == .signedOut {
                closeSettingsWindow()
            }
        }
    }
}

private struct MacWindowAccessor: NSViewRepresentable {
    let onWindowChange: @MainActor (NSWindow?) -> Void

    func makeNSView(context: Context) -> NSView { NSView() }

    func updateNSView(_ nsView: NSView, context: Context) {
        DispatchQueue.main.async {
            onWindowChange(nsView.window)
        }
    }
}

/// Switches the main macOS window cleanly between the fixed `560×500` Login window (`Mac-Login.dc.html`,
/// non-resizable with disabled zoom button) and the resizable `1280×800` main Vault workspace.
private struct MacWindowModeConfigurator: NSViewRepresentable {
    let isCompactLogin: Bool

    final class Coordinator {
        var lastCompactState: Bool?
        var savedWorkspaceFrame: NSRect?
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> NSView { NSView() }

    func updateNSView(_ nsView: NSView, context: Context) {
        DispatchQueue.main.async {
            guard let window = nsView.window else { return }
            guard context.coordinator.lastCompactState != isCompactLogin else { return }
            let previous = context.coordinator.lastCompactState
            context.coordinator.lastCompactState = isCompactLogin

            if isCompactLogin {
                if previous == false, window.frame.width >= 760 {
                    context.coordinator.savedWorkspaceFrame = window.frame
                }
                window.styleMask.remove(.resizable)
                window.standardWindowButton(.zoomButton)?.isEnabled = false
                window.titleVisibility = .hidden
                window.titlebarAppearsTransparent = true
                let size = NSSize(width: 560, height: 500)
                window.contentMinSize = size
                window.contentMaxSize = size
                window.setContentSize(size)
                window.center()
            } else {
                window.styleMask.insert(.resizable)
                window.standardWindowButton(.zoomButton)?.isEnabled = true
                window.titleVisibility = .visible
                window.titlebarAppearsTransparent = false
                window.contentMinSize = NSSize(width: 820, height: 540)
                window.contentMaxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
                if let saved = context.coordinator.savedWorkspaceFrame {
                    window.setFrame(saved, display: true, animate: true)
                } else if window.frame.width < 820 || window.frame.height < 540 {
                    window.setContentSize(NSSize(width: 1280, height: 800))
                    window.center()
                }
            }
        }
    }
}
