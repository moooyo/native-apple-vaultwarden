import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - 3-Column Native macOS Workspace

struct MacMainWorkspaceView: View {
    @Bindable var appState: MacAppState
    let account: AccountInfo
    @State private var columnVisibility: NavigationSplitViewVisibility = .all

    var body: some View {
        @Bindable var store = appState.store

        Group {
            if appState.sidebarSelection?.isWorkspaceOnly == true {
                NavigationSplitView(columnVisibility: $columnVisibility) {
                    MacSidebarColumnView(appState: appState)
                        .navigationSplitViewColumnWidth(min: 232, ideal: 260, max: 310)
                } detail: {
                    MacVaultDetailColumnView(appState: appState, account: account)
                        .navigationSplitViewColumnWidth(min: 540, ideal: 960)
                }
            } else {
                NavigationSplitView(columnVisibility: $columnVisibility) {
                    MacSidebarColumnView(appState: appState)
                        .navigationSplitViewColumnWidth(min: 232, ideal: 260, max: 310)
                } content: {
                    MacVaultListColumnView(appState: appState, account: account)
                        .navigationSplitViewColumnWidth(min: 270, ideal: 300, max: 420)
                } detail: {
                    MacVaultDetailColumnView(appState: appState, account: account)
                        .navigationSplitViewColumnWidth(min: 420, ideal: 620)
                        .searchable(
                            text: $store.searchQuery,
                            isPresented: $appState.isSearchPresented,
                            placement: .toolbar,
                            prompt: Text("Search")
                        )
                }
            }
        }
        .environment(\.vaultToastCoordinator, appState.toastCoordinator)
        .vaultToastHost(coordinator: appState.toastCoordinator)
        .workspaceAlertsAndReprompt(store: appState.store)
        .sheet(item: Binding(
            get: { appState.activeEditModel.map(EditSheetToken.init) },
            set: { if $0 == nil { appState.dismissEditSheet() } }
        )) { token in
            ItemEditSheet(
                viewModel: token.viewModel,
                folders: appState.store.folders,
                onSaved: { savedCipher in
                    appState.dismissEditSheet()
                    if let savedID = savedCipher.id {
                        appState.store.selectedCipherID = savedID
                        if appState.sidebarSelection?.isWorkspaceOnly == true {
                            appState.sidebarSelection = .allItems
                        }
                        Task {
                            await appState.store.refreshProjections()
                            await appState.itemDetailModel.load(cipherID: savedID)
                        }
                    }
                },
                onCancel: { appState.dismissEditSheet() }
            )
            .onDisappear { token.viewModel.clear() }
            .frame(width: 560, height: 614)
        }
        .onChange(of: appState.sidebarSelection) { _, newValue in
            guard let destination = newValue else { return }
            Task { await appState.applySidebarSelection(destination) }
        }
        .onChange(of: appState.store.vaultRevision) { _, _ in
            appState.reconcileSidebarSelectionAfterVaultReload()
        }
    }
}

// MARK: - Sidebar Column

private struct MacSidebarColumnView: View {
    @Bindable var appState: MacAppState

    var body: some View {
        let store = appState.store
        List(selection: $appState.sidebarSelection) {
            Section {
                Label("All Items", systemImage: "tray.full.fill")
                    .badge(store.activeCount())
                    .tag(MacSidebarDestination.allItems)

                Label {
                    Text("Pinned")
                } icon: {
                    Image(systemName: "star.fill").foregroundStyle(VaultTokens.Colors.pinned)
                }
                .badge(store.activeCount(favoritesOnly: true))
                .tag(MacSidebarDestination.favorites)

                Label("Codes", systemImage: "clock.badge.checkmark.fill")
                    .badge(store.totpItemCount)
                    .tag(MacSidebarDestination.codes)
            }

            Section("Types") {
                ForEach([CipherType.login, .card, .identity, .secureNote, .sshKey], id: \.self) { cipherType in
                    Label(cipherType.pluralLocalizationKey, systemImage: cipherType.symbolName)
                        .badge(store.activeCount(for: cipherType))
                        .tag(MacSidebarDestination.type(cipherType))
                }
            }

            Section {
                ForEach(store.folders) { folder in
                    Label(folder.name, systemImage: "folder.fill")
                        .badge(folder.itemCount)
                        .tag(MacSidebarDestination.folder(folder.id))
                        .contextMenu {
                            Button("Rename Folder…") { store.beginRenameFolder(folder) }
                            Button("Delete Folder", role: .destructive) { store.beginDeleteFolder(folder) }
                        }
                }
                if store.unfiledCount > 0 {
                    Label("Unfiled", systemImage: "tray")
                        .badge(store.unfiledCount)
                        .tag(MacSidebarDestination.unfiled)
                }
            } header: {
                HStack {
                    Text("Folders")
                    Spacer()
                    Button { store.beginCreateFolder() } label: {
                        Image(systemName: "plus").font(.caption)
                    }
                    .buttonStyle(.plain)
                    .help("New Folder")
                    .accessibilityLabel("New Folder")
                }
            }

            Section("Tools") {
                Label("Generator", systemImage: "wand.and.stars")
                    .tag(MacSidebarDestination.generator)

                let syncStatus = store.syncStatus
                let needsAttention = syncStatus.lastError != nil || syncStatus.pendingHeadlessEvents > 0
                Label {
                    Text("Sync Status")
                } icon: {
                    Image(systemName: needsAttention ? "exclamationmark.triangle.fill" : "arrow.triangle.2.circlepath")
                        .foregroundStyle(
                            syncStatus.lastError != nil
                                ? VaultTokens.Colors.weak
                                : (needsAttention ? VaultTokens.Colors.expiring : Color.secondary)
                        )
                }
                .badge(syncStatus.pendingHeadlessEvents)
                .tag(MacSidebarDestination.sync)
            }

            Section("Hidden Items") {
                Label("Archive", systemImage: "archivebox.fill")
                    .badge(store.archivedCount)
                    .tag(MacSidebarDestination.archive)

                Label("Trash", systemImage: "trash.fill")
                    .badge(store.trashedCount)
                    .tag(MacSidebarDestination.trash)
            }
        }
        .listStyle(.sidebar)
    }
}
