import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - List Column (`Mac-Vault.dc.html`, `Mac-Trash.dc.html`)

struct MacVaultListColumnView: View {
    let appState: MacAppState
    @Bindable var store: VaultStore
    let account: AccountInfo
    var isSidebarCollapsed: Bool = false

    var body: some View {
        let displayed = store.items(matching: appState.currentQuery)
        let showHiddenSubtitles = appState.sidebarSelection == .trash || appState.sidebarSelection == .archive

        VStack(spacing: 0) {
            if isSidebarCollapsed && appState.sidebarSelection != .archive {
                HStack(spacing: 8) {
                    Spacer(minLength: 0)
                    if appState.sidebarSelection == .trash {
                        Button(role: .destructive) {
                            store.activeDialog = .emptyTrash(count: store.trashedCount)
                        } label: {
                            Text("Empty Trash…", bundle: .vaultUI)
                                .font(.system(size: 12, weight: .medium))
                        }
                        .buttonStyle(.bordered)
                        .buttonBorderShape(.capsule)
                        .controlSize(.small)
                        .disabled(displayed.isEmpty)
                    } else {
                        Menu {
                            Picker(selection: $store.sortOrder) {
                                ForEach(VaultSortOrder.allCases) { order in
                                    Text(order.titleKey, bundle: .vaultUI).tag(order)
                                }
                            } label: {
                                Text("Sort By", bundle: .vaultUI)
                            }
                        } label: {
                            Image(systemName: "arrow.up.arrow.down")
                                .font(.system(size: 12, weight: .medium))
                                .frame(width: 26, height: 24)
                        }
                        .menuStyle(.borderlessButton)
                        .menuIndicator(.hidden)
                        .help(Text("Sort Items", bundle: .vaultUI))

                        Button { appState.beginCreatingNewItem() } label: {
                            Image(systemName: "plus")
                                .font(.system(size: 13, weight: .medium))
                                .frame(width: 26, height: 24)
                        }
                        .buttonStyle(.borderless)
                        .help(Text("New Item (⌘N)", bundle: .vaultUI))
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                Divider()
            }

            List(selection: $store.selectedCipherIDs) {
                ForEach(displayed) { item in
                    listRowView(item: item, showHiddenSubtitles: showHiddenSubtitles)
                        .listRowSeparator(.hidden)
                }
            }
            .contextMenu(forSelectionType: String.self) { ids in
                if ids.count > 1 {
                    bulkContextMenu(ids: ids)
                } else if let singleID = ids.first, let item = store.item(for: singleID) {
                    rowContextMenu(for: item)
                }
            }
            .listStyle(.inset)
            .overlay { listEmptyOverlay(displayedCount: displayed.count) }
        }
        .navigationTitle(listColumnTitle)
        .toolbar {
            if !isSidebarCollapsed {
                if appState.sidebarSelection == .trash {
                    ToolbarItem(placement: .primaryAction) {
                        Button(role: .destructive) {
                            store.activeDialog = .emptyTrash(count: store.trashedCount)
                        } label: {
                            Text("Empty Trash…", bundle: .vaultUI)
                        }
                        .disabled(displayed.isEmpty)
                        .help(Text("Empty Trash", bundle: .vaultUI))
                    }
                } else if appState.sidebarSelection != .archive {
                    ToolbarItemGroup(placement: .primaryAction) {
                        Menu {
                            Picker(selection: $store.sortOrder) {
                                ForEach(VaultSortOrder.allCases) { order in
                                    Text(order.titleKey, bundle: .vaultUI).tag(order)
                                }
                            } label: {
                                Text("Sort By", bundle: .vaultUI)
                            }
                        } label: {
                            Label { Text("Sort", bundle: .vaultUI) } icon: { Image(systemName: "arrow.up.arrow.down") }
                        }
                        .menuIndicator(.hidden)
                        .help(Text("Sort Items", bundle: .vaultUI))

                        Button { appState.beginCreatingNewItem() } label: {
                            Label { Text("New Item", bundle: .vaultUI) } icon: { Image(systemName: "plus") }
                        }
                        .help(Text("New Item (⌘N)", bundle: .vaultUI))
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func listRowView(
        item: VaultItemIndex,
        showHiddenSubtitles: Bool
    ) -> some View {
        let subtitle = showHiddenSubtitles ? item.hiddenSubtitle(folderNamesByID: store.folderNamesByID) : nil
        VaultItemRow(
            summary: item,
            showUsername: store.policy.showUsernamesInList,
            showWebsiteIcons: store.policy.showWebsiteIcons,
            subtitleOverride: subtitle
        )
        .equatable()
        .tag(item.id)
    }

    @ViewBuilder
    private func listEmptyOverlay(displayedCount: Int) -> some View {
        if store.isSyncing && displayedCount == 0 {
            ProgressView { Text("Syncing vault…", bundle: .vaultUI) }
        } else if displayedCount == 0 {
            let empty = emptyStateContent(isSearching: !appState.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            ContentUnavailableView {
                Label { Text(empty.title, bundle: .vaultUI) } icon: { Image(systemName: empty.symbol) }
            } description: {
                Text(empty.description, bundle: .vaultUI)
            }
        }
    }

    private func emptyStateContent(isSearching: Bool) -> (title: LocalizedStringKey, symbol: String, description: LocalizedStringKey) {
        if isSearching {
            return ("No Matching Items", "magnifyingglass", "Try a different search term or clear your filter.")
        }
        switch appState.sidebarSelection {
        case .trash: return ("Trash is Empty", "trash", "Deleted items are placed here first.")
        case .archive: return ("No Archived Items", "archivebox", "Archived items do not appear in your vault list or AutoFill.")
        case .favorites: return ("No Pinned Items", "star", "Pin frequently used items to access them quickly here.")
        case .folder: return ("Folder Is Empty", "folder", "Create a new item in this folder or move existing items here.")
        default: return ("No Items", "tray", "Create a new item or import from another password manager.")
        }
    }

    private var listColumnTitle: Text {
        switch appState.sidebarSelection {
        case .folder(let folderID):
            if let name = store.folderNamesByID[folderID] { Text(verbatim: name) }
            else { Text("Folder", bundle: .vaultUI) }
        case .some(let destination):
            destination.isWorkspaceOnly ? Text("Vault", bundle: .vaultUI) : Text(destination.title, bundle: .vaultUI)
        case .none:
            Text("All Items", bundle: .vaultUI)
        }
    }

    @ViewBuilder
    private func bulkContextMenu(ids: Set<String>) -> some View {
        let count = ids.count
        let busy = store.isMutating
        if appState.sidebarSelection == .trash {
            Button { Task { await store.bulkRestore(ids: ids) } } label: { Text("Restore \(count) Items", bundle: .vaultUI) }
                .disabled(busy)
            Button(role: .destructive) {
                let items = ids.compactMap { store.item(for: $0) }
                if !items.isEmpty { store.activeDialog = .bulkPermanentDelete(items) }
            } label: { Text("Delete \(count) Items Permanently…", bundle: .vaultUI) }
            .disabled(busy)
        } else {
            Menu {
                Button { Task { await store.bulkMove(ids: ids, toFolderID: nil) } } label: { Text("No Folder", bundle: .vaultUI) }
                    .disabled(busy)
                if !store.folders.isEmpty {
                    Divider()
                    ForEach(store.folders) { folder in
                        Button(folder.name) { Task { await store.bulkMove(ids: ids, toFolderID: folder.id) } }
                            .disabled(busy)
                    }
                }
            } label: { Text("Move \(count) Items to Folder", bundle: .vaultUI) }
            .disabled(busy)

            if appState.sidebarSelection == .archive {
                Button { Task { await store.bulkArchive(ids: ids, archived: false) } } label: { Text("Unarchive \(count) Items", bundle: .vaultUI) }
                    .disabled(busy)
            } else {
                Button { Task { await store.bulkArchive(ids: ids, archived: true) } } label: { Text("Archive \(count) Items", bundle: .vaultUI) }
                    .disabled(busy)
            }

            Divider()

            Button(role: .destructive) { Task { await store.bulkTrash(ids: ids) } } label: { Text("Move \(count) Items to Trash", bundle: .vaultUI) }
                .disabled(busy)
        }
    }

    @ViewBuilder
    private func rowContextMenu(for item: VaultItemIndex) -> some View {
        if item.isTrashed {
            Button { Task { await store.restore(id: item.id) } } label: { Text("Restore", bundle: .vaultUI) }
            Button(role: .destructive) {
                store.activeDialog = .permanentDelete(item)
            } label: { Text("Delete Permanently…", bundle: .vaultUI) }
        } else {
            if item.type == .login, let username = item.subtitle, !username.isEmpty {
                Button {
                    store.copyPlaintext(
                        username,
                        label: String(localized: "Username", bundle: .vaultUI),
                        cipherID: item.id,
                        isSensitive: false
                    )
                } label: { Text("Copy Username", bundle: .vaultUI) }
            }
            if item.type == .login {
                Button { store.copyPassword(for: item) } label: { Text("Copy Password", bundle: .vaultUI) }
            }
            if item.hasValidTOTP {
                Button { store.copyTOTP(for: item) } label: { Text("Copy Verification Code", bundle: .vaultUI) }
            }

            Divider()

            if !item.isArchived {
                Button { appState.beginEditingItem(item) } label: { Text("Edit…", bundle: .vaultUI) }
            }
            Button { Task { await store.toggleFavorite(id: item.id) } } label: { Text(item.favorite ? "Unpin" : "Pin", bundle: .vaultUI) }
            Button {
                store.clone(item: item) { clonedID in appState.selectClonedItem(clonedID) }
            } label: { Text("Clone Item", bundle: .vaultUI) }

            Divider()

            Button(role: .destructive) { store.softDelete(item: item) } label: { Text("Move to Trash", bundle: .vaultUI) }
            Button {
                Task {
                    if item.isArchived { await store.unarchive(id: item.id) }
                    else { await store.archive(id: item.id) }
                }
            } label: { Text(item.isArchived ? "Unarchive" : "Archive", bundle: .vaultUI) }
        }
    }
}

// MARK: - Detail Column

struct MacVaultDetailColumnView: View {
    let appState: MacAppState
    let store: VaultStore
    let account: AccountInfo
    var toolbarSearch: MacToolbarSearchConfig? = nil

    var body: some View {
        switch appState.sidebarSelection {
        case .codes:
            CodesScreen(
                store: store,
                onAddCodeLogin: { appState.beginCreatingNewItem() },
                onOpenLoginItem: { cipherID in appState.navigateToCipher(id: cipherID) },
                onEditLoginItem: { cipher, pw in appState.beginEditing(cipher: cipher, repromptPassword: pw) }
            )
        case .generator:
            GeneratorScreen(store: store)
        case .send:
            SendScreen(store: store)
        default:
            if store.selectedCipherIDs.count > 1 {
                MacBulkSelectionDetailView(appState: appState, store: store, selectedIDs: store.selectedCipherIDs)
                    .toolbar {
                        ToolbarSpacer(.flexible, placement: .primaryAction)
                        if let search = toolbarSearch {
                            ToolbarItem(placement: .primaryAction) {
                                MacToolbarSearchField(text: search.text, isPresented: search.isPresented, prompt: search.prompt)
                            }
                        }
                    }
            } else if let selectedID = store.selectedCipherID {
                ItemDetailScreen(
                    store: store,
                    cipherID: selectedID,
                    infoCommandTrigger: appState.infoCommandTrigger,
                    editCommandTrigger: appState.editCommandTrigger,
                    macToolbarSearch: toolbarSearch,
                    onEdit: { cipher, repromptPassword in
                        appState.beginEditing(cipher: cipher, repromptPassword: repromptPassword)
                    },
                    onCloned: { clonedID in
                        appState.selectClonedItem(clonedID)
                    }
                )
            } else {
                ContentUnavailableView {
                    Label { Text("No Item Selected", bundle: .vaultUI) } icon: { Image(systemName: "lock.shield") }
                }
                .toolbar {
                    ToolbarSpacer(.flexible, placement: .primaryAction)
                    if let search = toolbarSearch {
                        ToolbarItem(placement: .primaryAction) {
                            MacToolbarSearchField(text: search.text, isPresented: search.isPresented, prompt: search.prompt)
                        }
                    }
                }
            }
        }
    }
}

private struct MacBulkSelectionDetailView: View {
    let appState: MacAppState
    let store: VaultStore
    let selectedIDs: Set<String>

    private var isTrashScope: Bool { appState.sidebarSelection == .trash }
    private var isArchiveScope: Bool { appState.sidebarSelection == .archive }

    var body: some View {
        VStack(spacing: VaultTokens.Spacing.lg) {
            Image(systemName: "checklist")
                .font(.largeTitle)
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)

            VStack(spacing: VaultTokens.Spacing.xs) {
                Text("\(selectedIDs.count) Items Selected", bundle: .vaultUI).font(VaultTokens.Typography.title)
                Text("Apply a bulk action to all selected vault items.", bundle: .vaultUI)
                    .font(VaultTokens.Typography.subheadline)
                    .foregroundStyle(.secondary)
            }

            if store.isMutating {
                ProgressView { Text("Applying bulk action…", bundle: .vaultUI) }
            } else {
                VStack(spacing: VaultTokens.Spacing.sm) {
                    if isTrashScope {
                        Button { Task { await store.bulkRestore(ids: selectedIDs) } } label: {
                            Label { Text("Restore Selected Items", bundle: .vaultUI) } icon: { Image(systemName: "arrow.uturn.backward") }
                                .frame(maxWidth: 260)
                        }
                        .buttonStyle(.borderedProminent)

                        Button(role: .destructive) {
                            let items = selectedIDs.compactMap { store.item(for: $0) }
                            if !items.isEmpty { store.activeDialog = .bulkPermanentDelete(items) }
                        } label: {
                            Label { Text("Delete Permanently…", bundle: .vaultUI) } icon: { Image(systemName: "trash.slash") }
                                .frame(maxWidth: 260)
                        }
                        .buttonStyle(.bordered)
                    } else {
                        Menu {
                            Button { Task { await store.bulkMove(ids: selectedIDs, toFolderID: nil) } } label: { Text("No Folder", bundle: .vaultUI) }
                            if !store.folders.isEmpty {
                                Divider()
                                ForEach(store.folders) { folder in
                                    Button(folder.name) { Task { await store.bulkMove(ids: selectedIDs, toFolderID: folder.id) } }
                                }
                            }
                        } label: {
                            Label { Text("Move to Folder…", bundle: .vaultUI) } icon: { Image(systemName: "folder") }
                                .frame(maxWidth: 260)
                        }
                        .buttonStyle(.borderedProminent)

                        Button {
                            Task { await store.bulkArchive(ids: selectedIDs, archived: !isArchiveScope) }
                        } label: {
                            Label { Text(isArchiveScope ? "Unarchive Selected" : "Archive Selected", bundle: .vaultUI) } icon: { Image(systemName: "archivebox") }
                                .frame(maxWidth: 260)
                        }
                        .buttonStyle(.bordered)

                        Button(role: .destructive) {
                            Task { await store.bulkTrash(ids: selectedIDs) }
                        } label: {
                            Label { Text("Move to Trash", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                                .frame(maxWidth: 260)
                        }
                        .buttonStyle(.bordered)
                    }

                    Button { store.clearSelection() } label: { Text("Clear Selection", bundle: .vaultUI) }
                        .buttonStyle(.borderless)
                        .padding(.top, VaultTokens.Spacing.xs)
                }
            }
        }
        .padding(VaultTokens.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
