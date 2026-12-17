import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - 3-Column Native macOS Workspace

struct MacMainWorkspaceView: View {
    @Environment(\.controlActiveState) private var controlActiveState
    @Bindable var appState: MacAppState
    let store: VaultStore
    let account: AccountInfo
    @State private var columnVisibility: NavigationSplitViewVisibility = .all

    var body: some View {
        Group {
            if appState.sidebarSelection?.isWorkspaceOnly == true {
                NavigationSplitView(columnVisibility: $columnVisibility) {
                    MacSidebarColumnView(appState: appState, store: store)
                        .navigationSplitViewColumnWidth(min: 232, ideal: 260, max: 310)
                } detail: {
                    MacVaultDetailColumnView(appState: appState, store: store, account: account)
                        .navigationSplitViewColumnWidth(min: 540, ideal: 960)
                }
            } else {
                NavigationSplitView(columnVisibility: $columnVisibility) {
                    MacSidebarColumnView(appState: appState, store: store)
                        .navigationSplitViewColumnWidth(min: 232, ideal: 260, max: 310)
                } content: {
                    MacVaultListColumnView(appState: appState, store: store, account: account)
                        .navigationSplitViewColumnWidth(min: 270, ideal: 300, max: 420)
                } detail: {
                    MacVaultDetailColumnView(appState: appState, store: store, account: account)
                        .navigationSplitViewColumnWidth(min: 420, ideal: 620)
                        .searchable(
                            text: $appState.searchQuery,
                            isPresented: $appState.isSearchPresented,
                            placement: .toolbar,
                            prompt: Text("Search", bundle: .vaultUI)
                        )
                }
            }
        }
        .vaultToastHost(coordinator: store.toastCoordinator)
        .workspaceAlertsAndReprompt(store: store, isActive: controlActiveState == .key)
        .vaultItemEditSheet(token: $appState.editSheetToken, store: store) { _ in
            if appState.sidebarSelection?.isWorkspaceOnly == true {
                appState.sidebarSelection = .allItems
            }
        }
        .onChange(of: appState.sidebarSelection) { _, newValue in
            if newValue?.isWorkspaceOnly == true {
                store.clearSelection()
            }
        }
        .onChange(of: store.vaultRevision) { _, _ in
            appState.reconcileSidebarSelectionAfterVaultReload()
        }
    }
}

// MARK: - Sidebar Column

private struct MacSidebarColumnView: View {
    @Bindable var appState: MacAppState
    let store: VaultStore

    var body: some View {
        List(selection: $appState.sidebarSelection) {
            Section {
                Label { Text("All Items", bundle: .vaultUI) } icon: { Image(systemName: "tray.full.fill") }
                    .badge(store.activeCount())
                    .tag(MacSidebarDestination.allItems)

                Label {
                    Text("Pinned", bundle: .vaultUI)
                } icon: {
                    Image(systemName: "star.fill").foregroundStyle(VaultTokens.Colors.pinned)
                }
                .badge(store.activeCount(favoritesOnly: true))
                .tag(MacSidebarDestination.favorites)

                Label { Text("Codes", bundle: .vaultUI) } icon: { Image(systemName: "clock.badge.checkmark.fill") }
                    .badge(store.totpItemCount)
                    .tag(MacSidebarDestination.codes)
            }

            Section {
                ForEach(CipherType.allCases, id: \.self) { cipherType in
                    Label { cipherType.pluralLabelText } icon: { Image(systemName: cipherType.symbolName) }
                        .badge(store.activeCount(for: cipherType))
                        .tag(MacSidebarDestination.type(cipherType))
                }
            } header: {
                Text("Types", bundle: .vaultUI)
            }

            Section {
                ForEach(store.folders) { folder in
                    Label(folder.name, systemImage: "folder.fill")
                        .badge(folder.itemCount)
                        .tag(MacSidebarDestination.folder(folder.id))
                        .contextMenu {
                            Button { store.beginRenameFolder(folder) } label: { Text("Rename Folder…", bundle: .vaultUI) }
                            Button(role: .destructive) { store.beginDeleteFolder(folder) } label: { Text("Delete Folder", bundle: .vaultUI) }
                        }
                }
                if store.unfiledCount > 0 {
                    Label { Text("Unfiled", bundle: .vaultUI) } icon: { Image(systemName: "tray") }
                        .badge(store.unfiledCount)
                        .tag(MacSidebarDestination.unfiled)
                }
            } header: {
                HStack {
                    Text("Folders", bundle: .vaultUI)
                    Spacer()
                    Button { store.beginCreateFolder() } label: {
                        Image(systemName: "plus").font(.caption)
                    }
                    .buttonStyle(.plain)
                    .help(Text("New Folder", bundle: .vaultUI))
                    .accessibilityLabel(Text("New Folder", bundle: .vaultUI))
                }
            }

            Section {
                Label { Text("Generator", bundle: .vaultUI) } icon: { Image(systemName: "wand.and.stars") }
                    .tag(MacSidebarDestination.generator)

                let hasSyncError = store.syncStatus.lastError != nil
                Label {
                    Text("Sync Status", bundle: .vaultUI)
                } icon: {
                    Image(systemName: hasSyncError ? "exclamationmark.triangle.fill" : "arrow.triangle.2.circlepath")
                        .foregroundStyle(hasSyncError ? VaultTokens.Colors.weak : Color.secondary)
                }
                .tag(MacSidebarDestination.sync)
            } header: {
                Text("Tools", bundle: .vaultUI)
            }

            Section {
                Label { Text("Archive", bundle: .vaultUI) } icon: { Image(systemName: "archivebox.fill") }
                    .badge(store.archivedCount)
                    .tag(MacSidebarDestination.archive)

                Label { Text("Trash", bundle: .vaultUI) } icon: { Image(systemName: "trash.fill") }
                    .badge(store.trashedCount)
                    .tag(MacSidebarDestination.trash)
            } header: {
                Text("Hidden Items", bundle: .vaultUI)
            }
        }
        .listStyle(.sidebar)
    }
}
