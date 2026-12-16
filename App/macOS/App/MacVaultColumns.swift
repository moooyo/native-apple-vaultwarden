import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - List Column

struct MacVaultListColumnView: View {
    let appState: MacAppState
    let account: AccountInfo

    var body: some View {
        @Bindable var store = appState.store
        let displayed = store.filteredItems()
        let folderNamesByID: [String: String] = (appState.sidebarSelection == .trash || appState.sidebarSelection == .archive)
            ? Dictionary(uniqueKeysWithValues: store.folders.map { ($0.id, $0.name) })
            : [:]

        return List(selection: $store.selectedCipherIDs) {
            ForEach(displayed) { item in
                listRowView(item: item, store: store, folderNamesByID: folderNamesByID)
            }
        }
        .listStyle(.inset)
        .overlay { listEmptyOverlay(store: store, displayedCount: displayed.count) }
        .navigationTitle(listColumnTitle)
        .toolbar {
            if appState.sidebarSelection == .trash {
                ToolbarItemGroup(placement: .primaryAction) {
                    Text("\(displayed.count) items")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 4)

                    Button(role: .destructive) {
                        store.activeDialog = .emptyTrash(count: store.trashedCount)
                    } label: {
                        Text("Empty Trash…")
                            .foregroundStyle(displayed.isEmpty ? Color.secondary : VaultTokens.Colors.weak)
                    }
                    .tint(VaultTokens.Colors.weak)
                    .disabled(displayed.isEmpty)
                    .help("Empty Trash")
                }
            } else {
                ToolbarItemGroup(placement: .primaryAction) {
                    Menu {
                        Picker("Sort By", selection: $store.sortOrder) {
                            ForEach(VaultSortOrder.allCases) { order in
                                Text(order.displayTitleKey).tag(order)
                            }
                        }
                    } label: {
                        Label("Sort", systemImage: "arrow.up.arrow.down")
                    }
                    .help("Sort Items")

                    Button { appState.beginCreatingNewItem() } label: {
                        Label("New Item", systemImage: "plus")
                    }
                    .help("New Item (⌘N)")
                }
            }
        }
    }

    @ViewBuilder
    private func listRowView(
        item: VaultItemIndex,
        store: VaultStore,
        folderNamesByID: [String: String]
    ) -> some View {
        let subtitle = VaultFeedbackFormatter.hiddenSubtitle(
            for: item,
            folderNamesByID: folderNamesByID,
            locale: appState.localeOverride
        )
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
    private func listEmptyOverlay(store: VaultStore, displayedCount: Int) -> some View {
        if store.isSyncing && displayedCount == 0 {
            ProgressView("Syncing vault…")
        } else if displayedCount == 0 {
            let empty = emptyStateContent(isSearching: !store.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            ContentUnavailableView(empty.title, systemImage: empty.symbol, description: Text(empty.description))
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
            Text(appState.store.folders.first { $0.id == folderID }?.name ?? "Folder")
        case .some(let destination):
            destination.isWorkspaceOnly ? Text("Vault") : Text(destination.title)
        case .none:
            Text("All Items")
        }
    }

    @ViewBuilder
    private func bulkContextMenu(ids: Set<String>) -> some View {
        let store = appState.store
        let count = ids.count
        let busy = store.isMutating
        if appState.sidebarSelection == .trash {
            Button("Restore \(count) Items") { Task { await store.bulkRestore(ids: ids) } }
                .disabled(busy)
            Button("Delete \(count) Items Permanently…", role: .destructive) {
                let items = ids.compactMap { store.item(for: $0) }
                if !items.isEmpty { store.activeDialog = .bulkPermanentDelete(items) }
            }
            .disabled(busy)
        } else {
            Menu("Move \(count) Items to Folder") {
                Button("Unfiled") { Task { await store.bulkMove(ids: ids, toFolderID: nil) } }
                    .disabled(busy)
                if !store.folders.isEmpty {
                    Divider()
                    ForEach(store.folders) { folder in
                        Button(folder.name) { Task { await store.bulkMove(ids: ids, toFolderID: folder.id) } }
                            .disabled(busy)
                    }
                }
            }
            .disabled(busy)

            if appState.sidebarSelection == .archive {
                Button("Unarchive \(count) Items") { Task { await store.bulkArchive(ids: ids, archived: false) } }
                    .disabled(busy)
            } else {
                Button("Archive \(count) Items") { Task { await store.bulkArchive(ids: ids, archived: true) } }
                    .disabled(busy)
            }

            Divider()

            Button("Move \(count) Items to Trash", role: .destructive) { Task { await store.bulkTrash(ids: ids) } }
                .disabled(busy)
        }
    }

    @ViewBuilder
    private func rowContextMenu(for item: VaultItemIndex) -> some View {
        let store = appState.store
        if item.isTrashed {
            Button("Restore") { Task { await store.restore(id: item.id) } }
            Button("Delete Permanently…", role: .destructive) {
                store.activeDialog = .permanentDelete(item)
            }
        } else {
            if item.type == .login, let username = item.subtitle, !username.isEmpty {
                Button("Copy Username") { appState.copyUsername(username, cipherID: item.id) }
            }
            if item.type == .login {
                Button("Copy Password") { appState.copyPassword(for: item) }
            }
            if item.hasValidTOTP {
                Button("Copy Verification Code") { appState.copyTOTP(for: item) }
            }

            Divider()

            Button("Edit…") { appState.beginEditingItem(item) }
            Button(item.favorite ? "Unpin" : "Pin") { Task { await store.toggleFavorite(id: item.id) } }
            Button("Clone Item") { appState.beginCloningItem(item) }

            Divider()

            Button("Move to Trash", role: .destructive) { store.softDelete(item: item) }
            Button(item.isArchived ? "Unarchive" : "Archive") {
                Task {
                    if item.isArchived { await store.unarchive(id: item.id) }
                    else { await store.archive(id: item.id) }
                }
            }
        }
    }
}

// MARK: - Detail Column

struct MacVaultDetailColumnView: View {
    let appState: MacAppState
    let account: AccountInfo

    var body: some View {
        let store = appState.store
        let lifetime = appState.clipboardLifetime

        switch appState.sidebarSelection {
        case .codes:
            CodesScreen(
                store: store,
                onAddCodeLogin: { appState.beginCreatingNewItem() }
            )
        case .generator:
            GeneratorScreen(viewModel: appState.generatorModel, clipboardLifetime: lifetime)
        case .sync:
            SyncStatusScreen(store: store)
        default:
            if store.selectedCipherIDs.count > 1 {
                MacBulkSelectionDetailView(appState: appState, selectedIDs: store.selectedCipherIDs)
            } else if let selectedID = store.selectedCipherID {
                let selectedItem = store.item(for: selectedID)
                ItemDetailScreen(
                    viewModel: appState.itemDetailModel,
                    cipherID: selectedID,
                    clipboardLifetime: lifetime,
                    folders: store.folders,
                    editCommandTrigger: appState.editCommandTrigger,
                    infoCommandTrigger: appState.infoCommandTrigger,
                    contextResetToken: String(describing: appState.sidebarSelection),
                    onEdit: { cipher in
                        appState.beginEditing(
                            cipher: cipher,
                            repromptPassword: appState.itemDetailModel.currentVerifiedRepromptPassword()
                        )
                    },
                    onTrash: {
                        guard let item = selectedItem, !item.isTrashed else { return }
                        store.softDelete(item: item)
                    },
                    onArchive: {
                        Task {
                            if selectedItem?.isArchived == true { await store.unarchive(id: selectedID) }
                            else { await store.archive(id: selectedID) }
                        }
                    },
                    onToggleFavorite: { Task { await store.toggleFavorite(id: selectedID) } },
                    onRestore: { Task { await store.restore(id: selectedID) } },
                    onDeletePermanently: {
                        if let item = selectedItem {
                            store.activeDialog = .permanentDelete(item)
                        }
                    },
                    onCloned: { clonedID in
                        appState.selectClonedItem(clonedID)
                    },
                    onPasskeyDeleted: { Task { await store.refreshProjections() } }
                )
            } else {
                ContentUnavailableView(
                    "Select an Item",
                    systemImage: "key.viewfinder",
                    description: Text("Choose an item from the list to inspect details or copy credentials.")
                )
            }
        }
    }
}

private struct MacBulkSelectionDetailView: View {
    let appState: MacAppState
    let selectedIDs: Set<String>

    private var isTrashScope: Bool { appState.sidebarSelection == .trash }
    private var isArchiveScope: Bool { appState.sidebarSelection == .archive }

    var body: some View {
        let store = appState.store
        VStack(spacing: VaultTokens.Spacing.lg) {
            Image(systemName: "checklist")
                .font(.system(size: 40))
                .foregroundStyle(Color.accentColor)

            VStack(spacing: VaultTokens.Spacing.xs) {
                Text("\(selectedIDs.count) Items Selected").font(VaultTokens.Typography.title)
                Text("Apply a bulk action to all selected vault items.")
                    .font(VaultTokens.Typography.subheadline)
                    .foregroundStyle(.secondary)
            }

            if store.isMutating {
                ProgressView("Applying bulk action…")
            } else {
                VStack(spacing: VaultTokens.Spacing.sm) {
                    if isTrashScope {
                        Button { Task { await store.bulkRestore(ids: selectedIDs) } } label: {
                            Label("Restore Selected Items", systemImage: "arrow.uturn.backward").frame(maxWidth: 260)
                        }
                        .buttonStyle(.borderedProminent)

                        Button(role: .destructive) {
                            let items = selectedIDs.compactMap { store.item(for: $0) }
                            if !items.isEmpty { store.activeDialog = .bulkPermanentDelete(items) }
                        } label: {
                            Label("Delete Permanently…", systemImage: "trash.slash").frame(maxWidth: 260)
                        }
                        .buttonStyle(.bordered)
                    } else {
                        Menu {
                            Button("Unfiled") { Task { await store.bulkMove(ids: selectedIDs, toFolderID: nil) } }
                            if !store.folders.isEmpty {
                                Divider()
                                ForEach(store.folders) { folder in
                                    Button(folder.name) { Task { await store.bulkMove(ids: selectedIDs, toFolderID: folder.id) } }
                                }
                            }
                        } label: {
                            Label("Move to Folder…", systemImage: "folder").frame(maxWidth: 260)
                        }
                        .buttonStyle(.borderedProminent)

                        Button {
                            Task { await store.bulkArchive(ids: selectedIDs, archived: !isArchiveScope) }
                        } label: {
                            Label(isArchiveScope ? "Unarchive Selected" : "Archive Selected", systemImage: "archivebox")
                                .frame(maxWidth: 260)
                        }
                        .buttonStyle(.bordered)

                        Button(role: .destructive) {
                            Task { await store.bulkTrash(ids: selectedIDs) }
                        } label: {
                            Label("Move to Trash", systemImage: "trash").frame(maxWidth: 260)
                        }
                        .buttonStyle(.bordered)
                    }

                    Button("Clear Selection") { store.clearSelection() }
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

struct EditSheetToken: Identifiable {
    var id: ObjectIdentifier { ObjectIdentifier(viewModel) }
    let viewModel: ItemEditViewModel
}
