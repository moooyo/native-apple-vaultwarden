import AppKit
import SwiftUI
import VaultCore
import VaultUI

// MARK: - Menu Bar Extra Popover (`Mac-MenuBar.dc.html` + `CHANGES-2026-12-18.md §5`)

struct MacMenuBarPopoverView: View {
    @Environment(\.openWindow) private var openWindow
    let appState: MacAppState
    let store: VaultStore

    var body: some View {
        MacMenuBarPopoverContent(
            store: store,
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
            guard store.isUnlocked else { return }
            Task { _ = await store.engine.reloadFromDatabaseIfStale() }
        }
    }

    private func openMainWindow() {
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "main")
    }
}
