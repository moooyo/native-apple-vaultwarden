import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - List Column

struct MacVaultListColumnView: View {
    let appState: MacAppState
    @Bindable var store: VaultStore
    let account: AccountInfo

    var body: some View {
        let displayed = store.items(matching: appState.currentQuery)
        let showHiddenSubtitles = appState.sidebarSelection == .trash || appState.sidebarSelection == .archive

        List(selection: $store.selectedCipherIDs) {
            ForEach(displayed) { item in
                listRowView(item: item, showHiddenSubtitles: showHiddenSubtitles)
            }
        }
        .listStyle(.inset)
        .overlay { listEmptyOverlay(displayedCount: displayed.count) }
        .navigationTitle(listColumnTitle)
        .toolbar {
            if appState.sidebarSelection == .trash {
                ToolbarItemGroup(placement: .primaryAction) {
                    Text("\(displayed.count) items", bundle: .vaultUI)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 4)

                    Button(role: .destructive) {
                        store.activeDialog = .emptyTrash(count: store.trashedCount)
                    } label: {
                        Text("Empty Trash…", bundle: .vaultUI)
                            .foregroundStyle(displayed.isEmpty ? Color.secondary : VaultTokens.Colors.weak)
                    }
                    .tint(VaultTokens.Colors.weak)
                    .disabled(displayed.isEmpty)
                    .help(Text("Empty Trash", bundle: .vaultUI))
                }
            } else {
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
                    .help(Text("Sort Items", bundle: .vaultUI))

                    Button { appState.beginCreatingNewItem() } label: {
                        Label { Text("New Item", bundle: .vaultUI) } icon: { Image(systemName: "plus") }
                    }
                    .help(Text("New Item (⌘N)", bundle: .vaultUI))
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
            subtitleOverride: subtitle
        )
        .tag(item.id)
        .contextMenu {
            if store.selectedCipherIDs.count > 1,
               store.selectedCipherIDs.contains(item.id) {
                bulkContextMenu(ids: store.selectedCipherIDs)
            } else {
                rowContextMenu(for: item)
            }
        }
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
        case .trash: return ("Trash Is Empty", "trash", "Deleted items appear here before permanent removal.")
        case .archive: return ("No Archived Items", "archivebox", "Archived items are hidden from your main vault list and search.")
        case .favorites: return ("No Pinned Items", "star", "Pin frequently used items to access them quickly here.")
        case .folder: return ("Folder Is Empty", "folder", "Create a new item in this folder or move existing items here.")
        default: return ("No Items", "tray", "Create a new item or sync your vault to see items here.")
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
                Button { Task { await store.bulkMove(ids: ids, toFolderID: nil) } } label: { Text("Unfiled", bundle: .vaultUI) }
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

            Button { appState.beginEditingItem(item) } label: { Text("Edit…", bundle: .vaultUI) }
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

    var body: some View {
        switch appState.sidebarSelection {
        case .codes:
            CodesScreen(
                store: store,
                onAddCodeLogin: { appState.beginCreatingNewItem() }
            )
        case .generator:
            GeneratorScreen(store: store)
        case .sync:
            SyncStatusScreen(store: store)
        default:
            if store.selectedCipherIDs.count > 1 {
                MacBulkSelectionDetailView(appState: appState, store: store, selectedIDs: store.selectedCipherIDs)
            } else if let selectedID = store.selectedCipherID {
                ItemDetailScreen(
                    store: store,
                    cipherID: selectedID,
                    infoCommandTrigger: appState.infoCommandTrigger,
                    onEdit: { cipher, repromptPassword in
                        appState.beginEditing(cipher: cipher, repromptPassword: repromptPassword)
                    },
                    onCloned: { clonedID in
                        appState.selectClonedItem(clonedID)
                    }
                )
            } else {
                ContentUnavailableView {
                    Label { Text("Select an Item", bundle: .vaultUI) } icon: { Image(systemName: "key.viewfinder") }
                } description: {
                    Text("Choose an item from the list to inspect details or copy credentials.", bundle: .vaultUI)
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
                .font(.system(size: 40))
                .foregroundStyle(Color.accentColor)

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
                            Button { Task { await store.bulkMove(ids: selectedIDs, toFolderID: nil) } } label: { Text("Unfiled", bundle: .vaultUI) }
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
                        .buttonStyle(.plain)
                        .foregroundStyle(.secondary)
                        .padding(.top, VaultTokens.Spacing.xs)
                }
            }
        }
        .padding(VaultTokens.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
