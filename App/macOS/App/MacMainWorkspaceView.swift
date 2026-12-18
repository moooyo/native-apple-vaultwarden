import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - 3-Column Native macOS Workspace (`Mac-Vault.dc.html`)

struct MacMainWorkspaceView: View {
    @Environment(\.controlActiveState) private var controlActiveState
    @Bindable var appState: MacAppState
    let store: VaultStore
    let account: AccountInfo
    @State private var columnVisibility: NavigationSplitViewVisibility = .all

    private var searchPrompt: Text {
        let dest = appState.sidebarSelection ?? .allItems
        return Text(dest.searchPromptKey, bundle: .vaultUI)
    }

    var body: some View {
        Group {
            if appState.sidebarSelection?.isWorkspaceOnly == true {
                NavigationSplitView(columnVisibility: $columnVisibility) {
                    MacSidebarColumnView(appState: appState, store: store, account: account)
                        .navigationSplitViewColumnWidth(min: 224, ideal: 248, max: 300)
                } detail: {
                    MacVaultDetailColumnView(appState: appState, store: store, account: account)
                        .navigationSplitViewColumnWidth(min: 540, ideal: 960)
                }
            } else {
                NavigationSplitView(columnVisibility: $columnVisibility) {
                    MacSidebarColumnView(appState: appState, store: store, account: account)
                        .navigationSplitViewColumnWidth(min: 224, ideal: 248, max: 300)
                } content: {
                    MacVaultListColumnView(appState: appState, store: store, account: account)
                        .navigationSplitViewColumnWidth(min: 270, ideal: 300, max: 420)
                } detail: {
                    MacVaultDetailColumnView(appState: appState, store: store, account: account)
                        .navigationSplitViewColumnWidth(min: 420, ideal: 620)
                }
                .searchable(
                    text: $appState.searchQuery,
                    isPresented: $appState.isSearchPresented,
                    placement: .toolbar,
                    prompt: searchPrompt
                )
            }
        }
        .vaultToastHost(coordinator: store.toastCoordinator)
        .workspaceAlertsAndReprompt(store: store, isActive: controlActiveState == .key)
        .vaultItemEditSheet(token: $appState.editSheetToken, store: store) { _ in
            if appState.sidebarSelection?.isWorkspaceOnly == true {
                appState.sidebarSelection = .allItems
            }
        }
        .sheet(isPresented: $appState.isImportSheetPresented) {
            MacImportSheet(store: store, onDismiss: { appState.isImportSheetPresented = false })
        }
        .sheet(isPresented: $appState.isExportSheetPresented) {
            MacExportSheet(store: store, onDismiss: { appState.isExportSheetPresented = false })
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

// MARK: - Sidebar Column with Persistent Bottom Account Row (`Mac-Vault.dc.html` & `HANDOFF.md §9`)

private struct MacSidebarColumnView: View {
    @Environment(\.openSettings) private var openSettings
    @Bindable var appState: MacAppState
    let store: VaultStore
    let account: AccountInfo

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
                    Label { Text("No Folder", bundle: .vaultUI) } icon: { Image(systemName: "tray") }
                        .badge(store.unfiledCount)
                        .tag(MacSidebarDestination.unfiled)
                }
            } header: {
                Text("Folders", bundle: .vaultUI)
            }
            .sectionActions {
                Button { store.beginCreateFolder() } label: {
                    Label { Text("New Folder", bundle: .vaultUI) } icon: { Image(systemName: "plus") }
                }
                .help(Text("New Folder", bundle: .vaultUI))
            }

            Section {
                Label { Text("Send", bundle: .vaultUI) } icon: { Image(systemName: "paperplane.fill") }
                    .badge(store.sends.count)
                    .tag(MacSidebarDestination.send)

                Label { Text("Generator", bundle: .vaultUI) } icon: { Image(systemName: "sparkles") }
                    .tag(MacSidebarDestination.generator)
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
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(spacing: 0) {
                Divider()
                HStack(spacing: 8) {
                    Menu {
                        Section {
                            Text(account.email)
                            if let host = URL(string: account.serverURL)?.host {
                                Text(host)
                            }
                        }
                        Divider()
                        Button { openSettings() } label: {
                            Label { Text("Settings…", bundle: .vaultUI) } icon: { Image(systemName: "gearshape") }
                        }
                        Divider()
                        Button { appState.isImportSheetPresented = true } label: {
                            Label { Text("Import…", bundle: .vaultUI) } icon: { Image(systemName: "square.and.arrow.down") }
                        }
                        Button { appState.isExportSheetPresented = true } label: {
                            Label { Text("Export…", bundle: .vaultUI) } icon: { Image(systemName: "square.and.arrow.up") }
                        }
                        Divider()
                        Button { Task { _ = await store.sync(forceFullSync: true) } } label: {
                            Label { Text("Sync Now", bundle: .vaultUI) } icon: { Image(systemName: "arrow.triangle.2.circlepath") }
                        }
                        Divider()
                        Button { Task { await store.lock() } } label: {
                            Label { Text("Lock Vault", bundle: .vaultUI) } icon: { Image(systemName: "lock.fill") }
                        }
                    } label: {
                        HStack(spacing: 8) {
                            AccountInitialsAvatar(email: account.email, name: account.name, size: 26)
                            Text(account.email)
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                            Spacer(minLength: 0)
                        }
                        .contentShape(Rectangle())
                    }
                    .menuStyle(.borderlessButton)
                    .menuIndicator(.hidden)

                    Button { Task { await store.lock() } } label: {
                        Image(systemName: "lock.fill")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                            .frame(width: 24, height: 24)
                    }
                    .buttonStyle(.borderless)
                    .help(Text("Lock Vault (⌘L)", bundle: .vaultUI))
                    .accessibilityLabel(Text("Lock Vault", bundle: .vaultUI))
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 10)
            }
        }
    }
}
