import SwiftUI
import VaultCore
import VaultPrimitives
import VaultUI

// MARK: - 3-Column Native macOS Workspace

struct MacMainWorkspaceView: View {
    @Bindable var appState: MacAppState
    let account: AccountInfo
    @State private var columnVisibility: NavigationSplitViewVisibility = .all

    var body: some View {
        @Bindable var vaultListModel = appState.vaultListModel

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
                            text: $vaultListModel.searchQuery,
                            isPresented: $appState.isSearchPresented,
                            placement: .toolbar,
                            prompt: Text("Search")
                        )
                }
            }
        }
        .environment(\.vaultToastCoordinator, appState.toastCoordinator)
        .vaultToastHost(coordinator: appState.toastCoordinator)
        .vaultUndoBannerToast(
            vaultListModel: appState.vaultListModel,
            toastCoordinator: appState.toastCoordinator,
            accountID: account.id
        )
        .workspaceAlertsAndReprompt(
            coordinator: appState.commandCoordinator,
            accountID: account.id
        )
        .sheet(item: Binding(
            get: { appState.activeEditModel.map(EditSheetToken.init) },
            set: { if $0 == nil { appState.dismissEditSheet() } }
        )) { token in
            ItemEditSheet(
                viewModel: token.viewModel,
                accountID: account.id,
                folders: appState.vaultListModel.folders,
                onSaved: { savedSummary in
                    appState.dismissEditSheet()
                    appState.vaultListModel.selectedCipherID = savedSummary.id
                    appState.vaultListModel.selectedCipherIDs = [savedSummary.id]
                    if appState.sidebarSelection?.isWorkspaceOnly == true {
                        appState.sidebarSelection = .allItems
                    }
                    Task {
                        await appState.store.refreshVaultProjections()
                        await appState.itemDetailModel.load(cipherID: savedSummary.id)
                    }
                },
                onCancel: { appState.dismissEditSheet() }
            )
            .onDisappear { token.viewModel.clear() }
            .frame(width: 560, height: 614)
        }
        .onChange(of: appState.sidebarSelection) { _, newValue in
            guard let destination = newValue else { return }
            Task { await appState.applySidebarSelection(destination, accountID: account.id) }
        }
        .onChange(of: appState.store.vaultRevision) { _, _ in
            appState.reconcileSidebarSelectionAfterVaultReload()
        }
        .task(id: account.id) {
            await appState.applySidebarSelection(appState.sidebarSelection ?? .allItems, accountID: account.id)
        }
    }
}

// MARK: - Sidebar Column

private struct MacSidebarColumnView: View {
    @Bindable var appState: MacAppState

    var body: some View {
        List(selection: $appState.sidebarSelection) {
            Section {
                Label("All Items", systemImage: "tray.full.fill")
                    .badge(appState.vaultListModel.activeCount)
                    .tag(MacSidebarDestination.allItems)

                Label {
                    Text("Pinned")
                } icon: {
                    Image(systemName: "star.fill").foregroundStyle(VaultTokens.Colors.pinned)
                }
                .badge(appState.vaultListModel.favoritesCount)
                .tag(MacSidebarDestination.favorites)

                Label("Codes", systemImage: "clock.badge.checkmark.fill")
                    .badge(appState.vaultListModel.totpCount)
                    .tag(MacSidebarDestination.codes)
            }

            Section("Types") {
                ForEach([CipherType.login, .card, .identity, .secureNote, .sshKey], id: \.self) { cipherType in
                    Label(cipherType.pluralLocalizationKey, systemImage: cipherType.symbolName)
                        .badge(appState.vaultListModel.count(for: cipherType))
                        .tag(MacSidebarDestination.type(cipherType))
                }
            }

            Section {
                ForEach(appState.vaultListModel.folders) { folder in
                    Label(folder.name, systemImage: "folder.fill")
                        .badge(folder.itemCount)
                        .tag(MacSidebarDestination.folder(folder.id))
                        .contextMenu {
                            Button("Rename Folder…") { appState.commandCoordinator.beginRenameFolder(folder) }
                            Button("Delete Folder", role: .destructive) { appState.commandCoordinator.beginDeleteFolder(folder) }
                        }
                }
                if appState.vaultListModel.unfiledCount > 0 {
                    Label("Unfiled", systemImage: "tray")
                        .badge(appState.vaultListModel.unfiledCount)
                        .tag(MacSidebarDestination.unfiled)
                }
            } header: {
                HStack {
                    Text("Folders")
                    Spacer()
                    Button { appState.commandCoordinator.beginCreateFolder() } label: {
                        Image(systemName: "plus").font(.caption)
                    }
                    .buttonStyle(.plain)
                    .help("New Folder")
                    .accessibilityLabel("New Folder")
                }
            }

            Section("Tools") {
                Label("Send", systemImage: "paperplane.fill")
                    .tag(MacSidebarDestination.send)

                Label("Generator", systemImage: "wand.and.stars")
                    .tag(MacSidebarDestination.generator)

                let syncReport = appState.store.syncStatus
                let badgeTotal = syncReport.pendingHandoffs.totalPendingCount + appState.store.pendingOutboxCount
                Label {
                    Text("Sync Status")
                } icon: {
                    Image(systemName: (syncReport.needsAttention || appState.store.pendingOutboxCount > 0) ? "exclamationmark.triangle.fill" : "arrow.triangle.2.circlepath")
                        .foregroundStyle(
                            syncReport.lastError != nil
                                ? VaultTokens.Colors.weak
                                : ((syncReport.needsAttention || appState.store.pendingOutboxCount > 0) ? VaultTokens.Colors.expiring : Color.secondary)
                        )
                }
                .badge(badgeTotal)
                .tag(MacSidebarDestination.sync)
            }

            Section("Hidden Items") {
                Label("Archive", systemImage: "archivebox.fill")
                    .badge(appState.archivedCount)
                    .tag(MacSidebarDestination.archive)

                Label("Trash", systemImage: "trash.fill")
                    .badge(appState.trashedCount)
                    .tag(MacSidebarDestination.trash)
            }
        }
        .listStyle(.sidebar)
    }
}
