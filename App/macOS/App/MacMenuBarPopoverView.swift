import AppKit
import SwiftUI
import VaultCore
import VaultUI

// MARK: - Menu Bar Extra Popover

struct MacMenuBarPopoverView: View {
    @Environment(\.controlActiveState) private var controlActiveState
    @Environment(\.openWindow) private var openWindow
    let appState: MacAppState
    let store: VaultStore

    @State private var siteContext: MacMenuBarSiteContext?
    @State private var browserPermissionPrompt: MacMenuBarSiteContext.PermissionPrompt?
    @State private var isPopoverVisible = false
    @State private var isAuthorizingBrowser = false
    @State private var siteResolveTask: Task<Void, Never>?

    var body: some View {
        MacMenuBarPopoverContent(
            store: store,
            siteContext: siteContext,
            browserPermissionPrompt: browserPermissionPrompt,
            onAuthorizeBrowser: authorizeBrowser,
            onDismissBrowserPrompt: dismissBrowserPrompt,
            onNavigateToCipher: { id in appState.navigateToCipher(id: id) },
            onGenerateAndCopyPassword: { appState.generateAndCopyPassword(showToast: false) },
            onOpenMainWindow: openMainWindow
        )
        .background(MacWindowAccessor { window in
            if let window, window.sharingType != .none {
                window.sharingType = .none
            }
        })
        .onAppear {
            isPopoverVisible = true
            refreshOnShow()
        }
        .onDisappear {
            isPopoverVisible = false
            isAuthorizingBrowser = false
            siteResolveTask?.cancel()
            siteResolveTask = nil
            siteContext = nil
            browserPermissionPrompt = nil
        }
        .onChange(of: controlActiveState) { _, newState in
            if newState == .key, isPopoverVisible, !isAuthorizingBrowser {
                refreshOnShow()
            }
        }
        .onChange(of: store.isUnlocked) { _, unlocked in
            if unlocked, isPopoverVisible {
                refreshSiteContext()
            } else {
                siteResolveTask?.cancel()
                siteResolveTask = nil
                siteContext = nil
                browserPermissionPrompt = nil
            }
        }
        .onChange(of: store.policy.detectActiveWebsiteInMenuBar) { _, enabled in
            if enabled, isPopoverVisible, store.isUnlocked {
                refreshSiteContext()
            } else {
                siteResolveTask?.cancel()
                siteResolveTask = nil
                siteContext = nil
                browserPermissionPrompt = nil
            }
        }
    }

    private func refreshOnShow() {
        guard store.isUnlocked else { return }
        Task { _ = await store.engine.reloadFromDatabaseIfStale() }
        refreshSiteContext()
    }

    private func refreshSiteContext() {
        siteResolveTask?.cancel()
        guard store.isUnlocked, store.policy.detectActiveWebsiteInMenuBar else {
            siteContext = nil
            browserPermissionPrompt = nil
            return
        }
        siteResolveTask = Task {
            let resolved = await appState.activeWebsiteDetector.resolve(
                enabled: store.policy.detectActiveWebsiteInMenuBar
            )
            guard !Task.isCancelled, isPopoverVisible, store.isUnlocked else { return }
            siteContext = resolved.siteContext
            browserPermissionPrompt = resolved.permissionPrompt
        }
    }

    private func authorizeBrowser(_ bundleID: String) {
        siteResolveTask?.cancel()
        guard store.isUnlocked, store.policy.detectActiveWebsiteInMenuBar else { return }
        isAuthorizingBrowser = true
        siteResolveTask = Task {
            defer { isAuthorizingBrowser = false }
            let resolved = await appState.activeWebsiteDetector.requestAuthorizationAndResolve(
                bundleID: bundleID,
                enabled: store.policy.detectActiveWebsiteInMenuBar
            )
            guard !Task.isCancelled, isPopoverVisible, store.isUnlocked else { return }
            siteContext = resolved.siteContext
            browserPermissionPrompt = resolved.permissionPrompt
        }
    }

    private func dismissBrowserPrompt(_ bundleID: String) {
        appState.activeWebsiteDetector.dismissPermissionPrompt(for: bundleID)
        if browserPermissionPrompt?.browserBundleID == bundleID {
            browserPermissionPrompt = nil
        }
    }

    private func openMainWindow() {
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "main")
    }
}
