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
    @State private var isSidebarCollapsed = false

    private var twoColumnVisibility: Binding<NavigationSplitViewVisibility> {
        Binding(
            get: { isSidebarCollapsed ? .detailOnly : .all },
            set: { isSidebarCollapsed = ($0 == .detailOnly) }
        )
    }

    private var threeColumnVisibility: Binding<NavigationSplitViewVisibility> {
        Binding(
            get: { isSidebarCollapsed ? .doubleColumn : .all },
            set: { isSidebarCollapsed = ($0 == .doubleColumn || $0 == .detailOnly) }
        )
    }

    private var searchPrompt: Text {
        let dest = appState.sidebarSelection ?? .allItems
        return Text(dest.searchPromptKey, bundle: .vaultUI)
    }

    var body: some View {
        Group {
            if appState.sidebarSelection?.isWorkspaceOnly == true {
                NavigationSplitView(columnVisibility: twoColumnVisibility) {
                    MacSidebarColumnView(appState: appState, store: store, account: account)
                        .navigationSplitViewColumnWidth(min: 224, ideal: 248, max: 300)
                } detail: {
                    MacVaultDetailColumnView(appState: appState, store: store, account: account)
                        .navigationSplitViewColumnWidth(min: 540, ideal: 960)
                }
            } else {
                NavigationSplitView(columnVisibility: threeColumnVisibility) {
                    MacSidebarColumnView(appState: appState, store: store, account: account)
                        .navigationSplitViewColumnWidth(min: 224, ideal: 248, max: 300)
                } content: {
                    MacVaultListColumnView(
                        appState: appState,
                        store: store,
                        account: account,
                        isSidebarCollapsed: isSidebarCollapsed
                    )
                    .navigationSplitViewColumnWidth(min: 270, ideal: 300, max: 420)
                } detail: {
                    MacVaultDetailColumnView(
                        appState: appState,
                        store: store,
                        account: account,
                        toolbarSearch: MacToolbarSearchConfig(
                            text: $appState.searchQuery,
                            isPresented: $appState.isSearchPresented,
                            prompt: searchPrompt
                        )
                    )
                    .navigationSplitViewColumnWidth(min: 420, ideal: 620)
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
    @State private var isAccountMenuOpen = false
    @State private var showSignOutAlert = false
    @State private var isHoveringAccount = false
    @State private var isHoveringLock = false

    var body: some View {
        VStack(spacing: 0) {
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

            Divider()

            // Dedicated non-overlapping bottom account footer (`Mac-Vault.dc.html:188-204`)
            HStack(spacing: 4) {
                Button {
                    isAccountMenuOpen.toggle()
                } label: {
                    HStack(spacing: 9) {
                        AccountInitialsAvatar(email: account.email, name: account.name, size: 26)
                        Text(account.email)
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                        Spacer(minLength: 0)
                    }
                    .padding(.leading, 4)
                    .padding(.trailing, 6)
                    .frame(height: 34)
                    .background(
                        (isHoveringAccount || isAccountMenuOpen) ? Color.primary.opacity(0.08) : Color.clear,
                        in: RoundedRectangle(cornerRadius: 9, style: .continuous)
                    )
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .onHover { isHoveringAccount = $0 }
                .popover(isPresented: $isAccountMenuOpen, arrowEdge: .top) {
                    accountPopoverContent
                }

                Button { Task { await store.lock() } } label: {
                    Image(systemName: "lock.fill")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.secondary)
                        .frame(width: 28, height: 28)
                        .background(
                            isHoveringLock ? Color.primary.opacity(0.08) : Color.clear,
                            in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                        )
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .onHover { isHoveringLock = $0 }
                .help(Text("Lock Vault (⌘L)", bundle: .vaultUI))
                .accessibilityLabel(Text("Lock Vault", bundle: .vaultUI))
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
        }
        .alert(Text("Sign Out?", bundle: .vaultUI), isPresented: $showSignOutAlert) {
            Button(role: .cancel) {} label: { Text("Cancel", bundle: .vaultUI) }
            Button(role: .destructive) {
                Task { await store.signOut() }
            } label: {
                Text("Sign Out", bundle: .vaultUI)
            }
        } message: {
            Text("The cached vault on this Mac will be removed. Any unsynced changes will be lost.", bundle: .vaultUI)
        }
    }

    private var accountPopoverContent: some View {
        VStack(alignment: .leading, spacing: 2) {
            VStack(alignment: .leading, spacing: 2) {
                Text(account.email)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                if let host = URL(string: account.serverURL)?.host {
                    Text(host)
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)

            Divider().padding(.vertical, 3)

            accountMenuButton(title: "Settings…", systemImage: "gearshape", shortcut: "⌘,") {
                isAccountMenuOpen = false
                openSettings()
            }
            accountMenuButton(title: "Import…", systemImage: "square.and.arrow.down") {
                isAccountMenuOpen = false
                appState.isImportSheetPresented = true
            }
            accountMenuButton(title: "Export…", systemImage: "square.and.arrow.up") {
                isAccountMenuOpen = false
                appState.isExportSheetPresented = true
            }
            accountMenuButton(title: "Sync Now", systemImage: "arrow.triangle.2.circlepath") {
                isAccountMenuOpen = false
                Task { _ = await store.sync(forceFullSync: true) }
            }

            Divider().padding(.vertical, 3)

            accountMenuButton(title: "Lock Vault", systemImage: "lock.fill", shortcut: "⌘L") {
                isAccountMenuOpen = false
                Task { await store.lock() }
            }
            accountMenuButton(
                title: "Sign Out…",
                systemImage: "rectangle.portrait.and.arrow.right",
                isDestructive: true
            ) {
                isAccountMenuOpen = false
                showSignOutAlert = true
            }
        }
        .padding(6)
        .frame(width: 224)
    }

    private func accountMenuButton(
        title: LocalizedStringKey,
        systemImage: String,
        shortcut: String? = nil,
        isDestructive: Bool = false,
        action: @escaping () -> Void
    ) -> some View {
        SidebarAccountMenuRow(
            title: title,
            systemImage: systemImage,
            shortcut: shortcut,
            isDestructive: isDestructive,
            action: action
        )
    }
}

private struct SidebarAccountMenuRow: View {
    let title: LocalizedStringKey
    let systemImage: String
    let shortcut: String?
    let isDestructive: Bool
    let action: () -> Void

    @State private var isHovering = false

    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Image(systemName: systemImage)
                    .font(.system(size: 12))
                    .foregroundStyle(isHovering ? Color.white : (isDestructive ? Color.red : Color.secondary))
                    .frame(width: 16)
                Text(title, bundle: .vaultUI)
                    .font(.system(size: 13))
                    .foregroundStyle(isHovering ? Color.white : (isDestructive ? Color.red : Color.primary))
                Spacer()
                if let shortcut {
                    Text(shortcut)
                        .font(.system(size: 11))
                        .foregroundStyle(isHovering ? Color.white.opacity(0.85) : Color.secondary)
                }
            }
            .padding(.horizontal, 8)
            .frame(height: 28)
            .background(
                isHovering ? (isDestructive ? Color.red : Color.accentColor) : Color.clear,
                in: RoundedRectangle(cornerRadius: 6, style: .continuous)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { isHovering = $0 }
    }
}
