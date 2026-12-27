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
            var didReply = false
            let replyOnce: @MainActor () -> Void = { [weak self] in
                guard !didReply else { return }
                didReply = true
                self?.hasCompletedTerminationShutdown = true
                sender.reply(toApplicationShouldTerminate: true)
            }
            let timeoutTask = Task { @MainActor in
                try? await Task.sleep(for: .milliseconds(1500))
                replyOnce()
            }
            await onShutdown()
            timeoutTask.cancel()
            replyOnce()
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
                guard let store = appState.store, store.isUnlocked else { return }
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
                    MacBootstrapErrorView(error: error, compact: false) {
                        Task { await appState.bootstrapIfNeeded(appDelegate: appDelegate) }
                    }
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
            } else if let error = appState.bootstrapError {
                MacBootstrapErrorView(error: error, compact: false) {
                    Task { await appState.bootstrapIfNeeded(appDelegate: appDelegate) }
                }
                .frame(width: 520, height: 340)
            } else {
                ProgressView { Text("Loading Settings…", bundle: .vaultUI) }
                    .frame(width: 520, height: 340)
                    .task { await appState.bootstrapIfNeeded(appDelegate: appDelegate) }
            }
        }

        MenuBarExtra(isInserted: menuBarBinding) {
            if let store = appState.store {
                MacMenuBarPopoverView(appState: appState, store: store)
            } else if let error = appState.bootstrapError {
                MacBootstrapErrorView(error: error, compact: true) {
                    Task { await appState.bootstrapIfNeeded(appDelegate: appDelegate) }
                }
                .frame(width: 300)
            } else {
                ProgressView { Text("Starting OpenVault…", bundle: .vaultUI) }
                    .padding(VaultTokens.Spacing.lg)
                    .task { await appState.bootstrapIfNeeded(appDelegate: appDelegate) }
            }
        } label: {
            if appState.store?.isUnlocked == true {
                Label {
                    Text("OpenVault", bundle: .vaultUI)
                } icon: {
                    Image("OpenVaultMenuBar")
                }
            } else {
                Label {
                    Text("OpenVault", bundle: .vaultUI)
                } icon: {
                    Image(systemName: "lock.shield")
                }
            }
        }
        .menuBarExtraStyle(.window)
    }
}

private struct MacBootstrapErrorView: View {
    let error: String
    let compact: Bool
    let onRetry: () -> Void

    var body: some View {
        VStack(spacing: compact ? VaultTokens.Spacing.md : VaultTokens.Spacing.lg) {
            OpenVaultAppIconTile(size: compact ? 44 : 64)
            VStack(spacing: VaultTokens.Spacing.sm) {
                Text("Unable to Open Vault Storage", bundle: .vaultUI)
                    .font(compact ? VaultTokens.Typography.headline : VaultTokens.Typography.title)
                    .multilineTextAlignment(.center)
                Text(error)
                    .font(compact ? VaultTokens.Typography.caption : VaultTokens.Typography.body)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: compact ? 260 : 420)
            }
            Button(action: onRetry) {
                Text("Retry", bundle: .vaultUI)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(compact ? .regular : .large)
        }
        .padding(compact ? VaultTokens.Spacing.lg : VaultTokens.Spacing.xl)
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

        CommandMenu(Text("Vault", bundle: .vaultUI)) {
            Button {
                revealMainWindow()
                appState.beginCreatingNewItem()
            } label: { Text("New Item", bundle: .vaultUI) }
            .keyboardShortcut("n", modifiers: .command)
            .disabled(!isUnlocked)

            Button {
                revealMainWindow()
                Task { @MainActor in
                    await Task.yield()
                    store.beginCreateFolder()
                }
            } label: { Text("New Folder", bundle: .vaultUI) }
            .keyboardShortcut("n", modifiers: [.shift, .command])
            .disabled(!isUnlocked)

            Button {
                revealMainWindow()
                appState.beginCreatingNewSend()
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

            Divider()

            Button { Task { _ = await store.sync(forceFullSync: true) } } label: { Text("Sync Vault", bundle: .vaultUI) }
                .keyboardShortcut("r", modifiers: .command)
                .disabled(!isUnlocked || store.isSyncing)

            Button {
                appState.focusSearchInCurrentView()
            } label: { Text("Search", bundle: .vaultUI) }
            .keyboardShortcut("f", modifiers: .command)
            .disabled(
                !isUnlocked
                    || !appState.isMainWindowKey
                    || appState.hasModalSheetOpen
                    || appState.sidebarSelection == .generator
            )

            Button {
                revealMainWindow()
                appState.focusSearch()
            } label: { Text("Search Vault", bundle: .vaultUI) }
            .keyboardShortcut("k", modifiers: .command)
            .disabled(!isUnlocked)

            Divider()

            let isMainWorkspaceActive = isUnlocked
                && appState.isMainWindowKey
                && !appState.hasModalSheetOpen
                && appState.sidebarSelection?.isWorkspaceOnly != true
            let canRunItemShortcut = appState.canRunMainWorkspaceItemCommand
            let selected = appState.selectedItem
            let hasNonTrashedSelection = isMainWorkspaceActive && selected != nil && selected?.isTrashed != true
            let hasNonTrashedShortcutSelection = canRunItemShortcut && selected != nil && selected?.isTrashed != true
            let isActiveShortcutSelection = canRunItemShortcut && selected?.isActive == true
            let selectedItems = store.selectedCipherIDs.compactMap { store.item(for: $0) }
            let canMoveSelectionToTrash = canRunItemShortcut
                && !selectedItems.isEmpty
                && selectedItems.allSatisfy { !$0.isTrashed }
                && !store.isMutating

            Button {
                guard appState.canRunMainWorkspaceItemCommand, let item = selected, item.isActive else { return }
                appState.beginEditingItem(item)
            } label: { Text("Edit", bundle: .vaultUI) }
            .keyboardShortcut("e", modifiers: .command)
            .disabled(!isActiveShortcutSelection)

            Button {
                guard isMainWorkspaceActive, let item = selected, !item.isTrashed else { return }
                Task { await store.toggleFavorite(id: item.id) }
            } label: { Text(selected?.favorite == true ? "Unpin" : "Pin", bundle: .vaultUI) }
            .disabled(!hasNonTrashedSelection)

            Button {
                guard appState.canRunMainWorkspaceItemCommand, let item = selected, item.isActive else { return }
                appState.beginShowingItemInfo(item)
            } label: { Text("Item Info", bundle: .vaultUI) }
            .keyboardShortcut("i", modifiers: .command)
            .disabled(!isActiveShortcutSelection)

            Divider()

            Button {
                guard appState.canRunMainWorkspaceItemCommand,
                      let item = selected,
                      item.type == .login,
                      let username = item.subtitle,
                      !username.isEmpty else { return }
                store.copyPlaintext(
                    username,
                    label: String(localized: "Username", bundle: .vaultUI),
                    cipherID: item.id,
                    isSensitive: false
                )
            } label: { Text("Copy Username", bundle: .vaultUI) }
            .keyboardShortcut("u", modifiers: [.shift, .command])
            .disabled(!hasNonTrashedShortcutSelection || selected?.type != .login || (selected?.subtitle?.isEmpty ?? true))

            Button {
                guard appState.canRunMainWorkspaceItemCommand, let item = selected, item.hasPassword else { return }
                store.copyPassword(for: item)
            } label: { Text("Copy Password", bundle: .vaultUI) }
            .keyboardShortcut("c", modifiers: [.shift, .command])
            .disabled(!hasNonTrashedShortcutSelection || selected?.hasPassword != true)

            Button {
                guard appState.canRunMainWorkspaceItemCommand, let item = selected, item.hasValidTOTP else { return }
                store.copyTOTP(for: item)
            } label: { Text("Copy Verification Code", bundle: .vaultUI) }
            .keyboardShortcut("c", modifiers: [.option, .command])
            .disabled(!hasNonTrashedShortcutSelection || selected?.hasValidTOTP != true)

            Button {
                _ = appState.generateAndCopyPassword(showToast: true)
            } label: { Text("Generate & Copy Password", bundle: .vaultUI) }
            .keyboardShortcut("g", modifiers: [.option, .command])
            .disabled(!isUnlocked)

            Divider()

            Button {
                guard isMainWorkspaceActive, let item = selected, !item.isTrashed else { return }
                Task {
                    if item.isArchived { await store.unarchive(id: item.id) }
                    else { await store.archive(id: item.id) }
                }
            } label: { Text(selected?.isArchived == true ? "Unarchive" : "Archive", bundle: .vaultUI) }
            .disabled(!hasNonTrashedSelection)

            Button(role: .destructive) {
                if NSApp.keyWindow?.firstResponder is NSTextView {
                    NSApp.sendAction(#selector(NSResponder.deleteToBeginningOfLine(_:)), to: nil, from: nil)
                    return
                }
                guard appState.canRunMainWorkspaceItemCommand else { return }
                if selectedItems.count > 1 {
                    let ids = Set(selectedItems.map(\.id))
                    Task { await store.bulkTrash(ids: ids) }
                } else if let item = selectedItems.first, !item.isTrashed {
                    store.softDelete(item: item)
                }
            } label: { Text("Move to Trash", bundle: .vaultUI) }
            .keyboardShortcut(.delete, modifiers: .command)
            .disabled(!canMoveSelectionToTrash)

            Divider()

            Button { Task { await store.lock() } } label: { Text("Lock Vault", bundle: .vaultUI) }
                .keyboardShortcut("l", modifiers: .command)
                .disabled(!isUnlocked)
        }
    }
}

// MARK: - Root Scene Switching

private struct MacRootSceneView: View {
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
        .background(MacWindowAccessor { window in
            if appState.mainWindow !== window {
                appState.mainWindow = window
            }
        })
        .onChange(of: scenePhase) { _, phase in
            if phase == .active, store.isUnlocked {
                Task { _ = await store.engine.reloadFromDatabaseIfStale() }
            }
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
        dismissAttachedSheets()
        dismiss()
        hostWindow?.close()
    }

    private func dismissAttachedSheets() {
        guard let window = hostWindow else { return }
        for sheet in window.sheets {
            window.endSheet(sheet)
        }
    }

    private func openMainWindow() {
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "main")
    }

    var body: some View {
        Group {
            if store.isUnlocked {
                SettingsScreen(
                    store: store,
                    onLock: { Task { await store.lock() } },
                    onSignOut: {
                        Task {
                            await store.signOut()
                            closeSettingsWindow()
                            openMainWindow()
                        }
                    }
                )
                .workspaceAlertsAndReprompt(
                    store: store,
                    isActive: controlActiveState == .key && store.activeDialog == nil
                )
            } else if store.activeAccount != nil {
                ContentUnavailableView {
                    Label { Text("Unlock OpenVault to Manage Settings", bundle: .vaultUI) } icon: { Image(systemName: "lock.fill") }
                } description: {
                    Text("Unlock your vault in the main OpenVault window to view or change security, AutoFill, and SSH agent settings.", bundle: .vaultUI)
                } actions: {
                    Button { openMainWindow() } label: {
                        Text("Open OpenVault", bundle: .vaultUI)
                    }
                    .buttonStyle(.borderedProminent)
                }
                .frame(width: 480, height: 280)
            } else {
                ContentUnavailableView {
                    Label { Text("Sign In to Manage Settings", bundle: .vaultUI) } icon: { Image(systemName: "gearshape") }
                } description: {
                    Text("Sign in to your Vaultwarden account to configure security, AutoFill, and SSH agent settings.", bundle: .vaultUI)
                } actions: {
                    Button { openMainWindow() } label: {
                        Text("Open OpenVault", bundle: .vaultUI)
                    }
                    .buttonStyle(.borderedProminent)
                }
                .frame(width: 480, height: 280)
            }
        }
        .background(MacWindowAccessor { window in
            window?.sharingType = .none
            if hostWindow !== window {
                hostWindow = window
            }
        })
        .onChange(of: store.phase) { oldPhase, newPhase in
            if case .unlocked = oldPhase, !store.isUnlocked {
                dismissAttachedSheets()
            }
            if oldPhase != .signedOut && newPhase == .signedOut {
                closeSettingsWindow()
            }
        }
    }
}

struct MacWindowAccessor: NSViewRepresentable {
    let onWindowChange: @MainActor (NSWindow?) -> Void

    @MainActor
    final class Coordinator {
        weak var lastWindow: NSWindow?
        var hasReportedWindow = false
        var onWindowChange: @MainActor (NSWindow?) -> Void

        init(onWindowChange: @escaping @MainActor (NSWindow?) -> Void) {
            self.onWindowChange = onWindowChange
        }

        func reportIfChanged(_ window: NSWindow?) {
            if hasReportedWindow && lastWindow === window { return }
            hasReportedWindow = true
            lastWindow = window
            onWindowChange(window)
        }
    }

    final class ProbeView: NSView {
        var onMoveToWindow: ((NSWindow?) -> Void)?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            onMoveToWindow?(window)
        }
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(onWindowChange: onWindowChange)
    }

    func makeNSView(context: Context) -> ProbeView {
        let view = ProbeView()
        let coordinator = context.coordinator
        view.onMoveToWindow = { [weak coordinator] window in
            DispatchQueue.main.async {
                coordinator?.reportIfChanged(window)
            }
        }
        return view
    }

    func updateNSView(_ nsView: ProbeView, context: Context) {
        let coordinator = context.coordinator
        coordinator.onWindowChange = onWindowChange
        if !coordinator.hasReportedWindow || coordinator.lastWindow !== nsView.window {
            let window = nsView.window
            DispatchQueue.main.async { [weak coordinator] in
                coordinator?.reportIfChanged(window)
            }
        }
    }
}

/// Switches the main macOS window cleanly between the fixed `560×500` Login window (`Mac-Login.dc.html`,
/// non-resizable with disabled zoom button) and the resizable `1280×800` main Vault workspace,
/// while excluding the window from screen sharing and screen recording.
private struct MacWindowModeConfigurator: NSViewRepresentable {
    let isCompactLogin: Bool

    final class ProbeView: NSView {
        var onMoveToWindow: ((NSWindow?) -> Void)?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            onMoveToWindow?(window)
        }
    }

    @MainActor
    final class Coordinator {
        var lastCompactState: Bool?
        var savedWorkspaceFrame: NSRect?

        func apply(to window: NSWindow?, isCompactLogin: Bool) {
            guard let window else { return }
            if window.sharingType != .none {
                window.sharingType = .none
            }
            guard lastCompactState != isCompactLogin else { return }
            let previous = lastCompactState
            lastCompactState = isCompactLogin

            if isCompactLogin {
                if previous == false, window.frame.width >= 760 {
                    savedWorkspaceFrame = window.frame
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
                if let saved = savedWorkspaceFrame {
                    window.setFrame(saved, display: true, animate: true)
                } else if window.frame.width < 820 || window.frame.height < 540 {
                    window.setContentSize(NSSize(width: 1280, height: 800))
                    window.center()
                }
            }
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> ProbeView {
        let view = ProbeView()
        let coordinator = context.coordinator
        let compact = isCompactLogin
        view.onMoveToWindow = { [weak coordinator] window in
            DispatchQueue.main.async {
                coordinator?.apply(to: window, isCompactLogin: compact)
            }
        }
        return view
    }

    func updateNSView(_ nsView: ProbeView, context: Context) {
        let coordinator = context.coordinator
        let compact = isCompactLogin
        nsView.onMoveToWindow = { [weak coordinator] window in
            DispatchQueue.main.async {
                coordinator?.apply(to: window, isCompactLogin: compact)
            }
        }
        DispatchQueue.main.async {
            coordinator.apply(to: nsView.window, isCompactLogin: compact)
        }
    }
}
