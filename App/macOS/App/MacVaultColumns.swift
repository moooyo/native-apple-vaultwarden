import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - List Column (`Mac-Vault.dc.html`, `Mac-Trash.dc.html`)

struct MacVaultListColumnView: View {
    let appState: MacAppState
    @Bindable var store: VaultStore
    var isSidebarCollapsed: Bool = false
    @State private var lastVaultRevision: UInt64 = 0
    @State private var lastReconciledSidebar: MacSidebarDestination?

    var body: some View {
        let displayed = store.items(matching: appState.currentQuery)
        let displayedIDs = displayed.map(\.id)
        let showHiddenSubtitles = appState.sidebarSelection == .trash || appState.sidebarSelection == .archive

        VStack(spacing: 0) {
            if isSidebarCollapsed {
                HStack(spacing: 8) {
                    Spacer(minLength: 0)
                    sortOrderMenu(compact: true)
                    if appState.sidebarSelection == .trash {
                        emptyTrashButton(compact: true)
                    } else if appState.sidebarSelection != .archive {
                        newItemButton(compact: true)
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
        .navigationTitle(listColumnTitleText)
        .toolbar {
            if !isSidebarCollapsed {
                ToolbarItem(placement: .primaryAction) {
                    sortOrderMenu(compact: false)
                }
                if appState.sidebarSelection == .trash {
                    ToolbarItem(placement: .primaryAction) {
                        emptyTrashButton(compact: false)
                    }
                } else if appState.sidebarSelection != .archive {
                    ToolbarItem(placement: .primaryAction) {
                        newItemButton(compact: false)
                    }
                }
            }
        }
        .onAppear {
            lastVaultRevision = store.vaultRevision
            lastReconciledSidebar = appState.sidebarSelection
            reconcileSelection(oldIDs: displayedIDs, newIDs: displayedIDs, allowAdjacentFallback: false)
        }
        .onChange(of: displayedIDs) { oldIDs, newIDs in
            let mutatedInSameSection = store.vaultRevision != lastVaultRevision
                && lastReconciledSidebar == appState.sidebarSelection
            reconcileSelection(oldIDs: oldIDs, newIDs: newIDs, allowAdjacentFallback: mutatedInSameSection)
            lastVaultRevision = store.vaultRevision
            lastReconciledSidebar = appState.sidebarSelection
        }
        .onChange(of: store.vaultRevision) { _, newRevision in
            lastVaultRevision = newRevision
        }
        .onChange(of: appState.sidebarSelection) { _, newSelection in
            lastReconciledSidebar = newSelection
        }
    }

    private func reconcileSelection(
        oldIDs: [String],
        newIDs: [String],
        allowAdjacentFallback: Bool
    ) {
        let currentSelected = store.selectedCipherIDs
        guard !currentSelected.isEmpty else { return }
        let newIDSet = Set(newIDs)
        let remaining = currentSelected.intersection(newIDSet)
        if remaining == currentSelected { return }

        if !remaining.isEmpty {
            store.selectedCipherIDs = remaining
            return
        }

        if allowAdjacentFallback,
           currentSelected.count == 1,
           let removedID = currentSelected.first,
           let oldIndex = oldIDs.firstIndex(of: removedID),
           !newIDs.isEmpty {
            let nextIndex = min(oldIndex, newIDs.count - 1)
            store.selectedCipherIDs = [newIDs[nextIndex]]
        } else {
            store.selectedCipherIDs = []
        }
    }

    @ViewBuilder
    private func emptyTrashButton(compact: Bool) -> some View {
        let button = Button(role: .destructive) {
            store.activeDialog = .emptyTrash(count: store.trashedCount)
        } label: {
            if compact {
                Text("Empty Trash…", bundle: .vaultUI)
                    .font(.system(size: 12, weight: .medium))
            } else {
                Text("Empty Trash…", bundle: .vaultUI)
            }
        }
        .disabled(store.trashedCount == 0)
        .help(Text("Empty Trash", bundle: .vaultUI))

        if compact {
            button
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
                .controlSize(.small)
        } else {
            button
        }
    }

    @ViewBuilder
    private func sortOrderMenu(compact: Bool) -> some View {
        let menu = Menu {
            Picker(selection: $store.sortOrder) {
                ForEach(VaultSortOrder.allCases) { order in
                    Text(order.titleKey, bundle: .vaultUI).tag(order)
                }
            } label: {
                Text("Sort By", bundle: .vaultUI)
            }
        } label: {
            if compact {
                Image(systemName: "arrow.up.arrow.down")
                    .font(.system(size: 12, weight: .medium))
                    .frame(width: 26, height: 24)
            } else {
                Label { Text("Sort", bundle: .vaultUI) } icon: { Image(systemName: "arrow.up.arrow.down") }
            }
        }
        .menuIndicator(.hidden)
        .help(Text("Sort Items", bundle: .vaultUI))

        if compact {
            menu.menuStyle(.borderlessButton)
        } else {
            menu
        }
    }

    @ViewBuilder
    private func newItemButton(compact: Bool) -> some View {
        let button = Button { appState.beginCreatingNewItem() } label: {
            if compact {
                Image(systemName: "plus")
                    .font(.system(size: 13, weight: .medium))
                    .frame(width: 26, height: 24)
            } else {
                Label { Text("New Item", bundle: .vaultUI) } icon: { Image(systemName: "plus") }
            }
        }
        .help(Text("New Item (⌘N)", bundle: .vaultUI))

        if compact {
            button.buttonStyle(.borderless)
        } else {
            button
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
            let isSearching = !appState.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            let empty = emptyStateContent(isSearching: isSearching)
            ContentUnavailableView {
                Label { Text(empty.title, bundle: .vaultUI) } icon: { Image(systemName: empty.symbol) }
            } description: {
                Text(empty.description, bundle: .vaultUI)
            } actions: {
                if isSearching {
                    Button {
                        appState.searchQuery = ""
                        appState.isSearchPresented = false
                    } label: {
                        Text("Clear Search", bundle: .vaultUI)
                    }
                    .buttonStyle(.bordered)
                    .buttonBorderShape(.capsule)
                } else if appState.sidebarSelection != .trash && appState.sidebarSelection != .archive {
                    Button {
                        appState.beginCreatingNewItem()
                    } label: {
                        Label { Text("New Item", bundle: .vaultUI) } icon: { Image(systemName: "plus") }
                    }
                    .buttonStyle(.borderedProminent)
                    .buttonBorderShape(.capsule)
                }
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

    private var listColumnTitleText: Text {
        switch appState.sidebarSelection {
        case .folder(let folderID):
            if let name = store.folderNamesByID[folderID] {
                Text(verbatim: name)
            } else {
                Text("Folder", bundle: .vaultUI)
            }
        case .some(let destination):
            destination.isWorkspaceOnly
                ? Text("Vault", bundle: .vaultUI)
                : Text(destination.title, bundle: .vaultUI)
        case .none:
            Text("All Items", bundle: .vaultUI)
        }
    }

    @ViewBuilder
    private func bulkContextMenu(ids: Set<String>) -> some View {
        let summary = MacBulkSelectionSummary(store: store, selectedIDs: ids)
        let busy = store.isMutating

        if summary.allTrashed {
            let count = summary.trashedItems.count
            Button { Task { await store.bulkRestore(ids: summary.trashedIDs) } } label: { Text("Restore \(count) Items", bundle: .vaultUI) }
                .disabled(busy)
            Button(role: .destructive) {
                store.activeDialog = .bulkPermanentDelete(summary.trashedItems)
            } label: { Text("Delete \(count) Items Permanently…", bundle: .vaultUI) }
            .disabled(busy)
        } else if !summary.nonTrashedItems.isEmpty {
            let count = summary.nonTrashedItems.count
            Menu {
                MacBulkFolderMenuContent(store: store, ids: summary.nonTrashedIDs, disabled: busy)
            } label: { Text("Move \(count) Items to Folder", bundle: .vaultUI) }
            .disabled(busy)

            if summary.allArchived {
                Button { Task { await store.bulkArchive(ids: summary.nonTrashedIDs, archived: false) } } label: { Text("Unarchive \(count) Items", bundle: .vaultUI) }
                    .disabled(busy)
            } else {
                Button { Task { await store.bulkArchive(ids: summary.nonTrashedIDs, archived: true) } } label: { Text("Archive \(count) Items", bundle: .vaultUI) }
                    .disabled(busy)
            }

            Divider()

            Button(role: .destructive) { Task { await store.bulkTrash(ids: summary.nonTrashedIDs) } } label: { Text("Move \(count) Items to Trash", bundle: .vaultUI) }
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
            if item.hasPassword {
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
            Menu {
                MacBulkFolderMenuContent(store: store, ids: [item.id], disabled: store.isMutating)
            } label: {
                Text("Move to Folder", bundle: .vaultUI)
            }
            .disabled(store.isMutating)
            Button {
                store.clone(item: item) { clonedID in appState.selectClonedItem(clonedID) }
            } label: { Text("Clone Item", bundle: .vaultUI) }

            Divider()

            Button {
                Task {
                    if item.isArchived { await store.unarchive(id: item.id) }
                    else { await store.archive(id: item.id) }
                }
            } label: { Text(item.isArchived ? "Unarchive" : "Archive", bundle: .vaultUI) }

            Divider()

            Button(role: .destructive) { store.softDelete(item: item) } label: { Text("Move to Trash", bundle: .vaultUI) }
        }
    }
}

// MARK: - Detail Column

struct MacVaultDetailColumnView: View {
    let appState: MacAppState
    let store: VaultStore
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
            SendScreen(store: store, newSendTrigger: appState.newSendCommandTrigger)
                .onAppear { appState.setSendScreenMounted(true) }
                .onDisappear { appState.setSendScreenMounted(false) }
        default:
            if store.selectedCipherIDs.count > 1 {
                MacBulkSelectionDetailView(store: store, selectedIDs: store.selectedCipherIDs)
                    .macDetailToolbarSearch(toolbarSearch) {
                        appState.selectFirstDisplayedItem()
                    }
            } else if let selectedID = store.selectedCipherID {
                ItemDetailScreen(
                    store: store,
                    cipherID: selectedID,
                    infoCommandTrigger: appState.infoCommandTrigger,
                    editCommandTrigger: appState.editCommandTrigger,
                    macToolbarSearch: toolbarSearch,
                    onCloned: { clonedID in
                        appState.selectClonedItem(clonedID)
                    },
                    autoOpenEdit: appState.pendingAutoOpenEditCipherID == selectedID,
                    onAutoOpenEditConsumed: {
                        if appState.pendingAutoOpenEditCipherID == selectedID {
                            appState.pendingAutoOpenEditCipherID = nil
                        }
                    },
                    autoOpenInfo: appState.pendingAutoOpenInfoCipherID == selectedID,
                    onAutoOpenInfoConsumed: {
                        if appState.pendingAutoOpenInfoCipherID == selectedID {
                            appState.pendingAutoOpenInfoCipherID = nil
                        }
                    }
                )
            } else {
                ContentUnavailableView {
                    Label { Text("No Item Selected", bundle: .vaultUI) } icon: { Image(systemName: "lock.shield") }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .macDetailToolbarSearch(toolbarSearch) {
                    appState.selectFirstDisplayedItem()
                }
            }
        }
    }
}

// MARK: - Shared Bulk Selection & Toolbar Helpers

/// Resolves bulk-selection eligibility strictly from each selected item's actual state (`isTrashed`/`isArchived`)
/// so cross-scope selection can never trigger permanent deletion on active or archived items.
@MainActor
private struct MacBulkSelectionSummary {
    let items: [VaultItemIndex]
    let trashedItems: [VaultItemIndex]
    let nonTrashedItems: [VaultItemIndex]
    let trashedIDs: Set<String>
    let nonTrashedIDs: Set<String>
    let allTrashed: Bool
    let allArchived: Bool

    init(store: VaultStore, selectedIDs: Set<String>) {
        let resolved = selectedIDs.compactMap { store.item(for: $0) }
        let trashed = resolved.filter(\.isTrashed)
        let nonTrashed = resolved.filter { !$0.isTrashed }
        self.items = resolved
        self.trashedItems = trashed
        self.nonTrashedItems = nonTrashed
        self.trashedIDs = Set(trashed.map(\.id))
        self.nonTrashedIDs = Set(nonTrashed.map(\.id))
        self.allTrashed = !resolved.isEmpty && trashed.count == resolved.count
        self.allArchived = !nonTrashed.isEmpty && nonTrashed.allSatisfy(\.isArchived)
    }
}

private struct MacBulkFolderMenuContent: View {
    let store: VaultStore
    let ids: Set<String>
    var disabled: Bool = false

    var body: some View {
        Button { Task { await store.bulkMove(ids: ids, toFolderID: nil) } } label: { Text("No Folder", bundle: .vaultUI) }
            .disabled(disabled)
        if !store.folders.isEmpty {
            Divider()
            ForEach(store.folders) { folder in
                Button(folder.name) { Task { await store.bulkMove(ids: ids, toFolderID: folder.id) } }
                    .disabled(disabled)
            }
        }
    }
}

private extension View {
    func macDetailToolbarSearch(
        _ search: MacToolbarSearchConfig?,
        onSubmitOrArrowDown: (() -> Void)? = nil
    ) -> some View {
        toolbar {
            ToolbarSpacer(.flexible, placement: .primaryAction)
            if let search {
                ToolbarItem(placement: .primaryAction) {
                    MacToolbarSearchField(
                        text: search.text,
                        isPresented: search.isPresented,
                        prompt: search.prompt,
                        onSubmitOrArrowDown: onSubmitOrArrowDown
                    )
                }
            }
        }
    }
}

private struct MacBulkSelectionDetailView: View {
    let store: VaultStore
    let selectedIDs: Set<String>

    var body: some View {
        let summary = MacBulkSelectionSummary(store: store, selectedIDs: selectedIDs)

        VStack(spacing: VaultTokens.Spacing.lg) {
            Image(systemName: "checklist")
                .font(.largeTitle)
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)

            VStack(spacing: VaultTokens.Spacing.xs) {
                Text("\(summary.items.count) Items Selected", bundle: .vaultUI).font(VaultTokens.Typography.title)
                Text("Apply a bulk action to all selected vault items.", bundle: .vaultUI)
                    .font(VaultTokens.Typography.subheadline)
                    .foregroundStyle(.secondary)
            }

            if store.isMutating {
                ProgressView { Text("Applying bulk action…", bundle: .vaultUI) }
            } else {
                VStack(spacing: VaultTokens.Spacing.sm) {
                    if summary.allTrashed {
                        Button { Task { await store.bulkRestore(ids: summary.trashedIDs) } } label: {
                            Label { Text("Restore Selected Items", bundle: .vaultUI) } icon: { Image(systemName: "arrow.uturn.backward") }
                                .frame(maxWidth: 260)
                        }
                        .buttonStyle(.borderedProminent)

                        Button(role: .destructive) {
                            store.activeDialog = .bulkPermanentDelete(summary.trashedItems)
                        } label: {
                            Label { Text("Delete Permanently…", bundle: .vaultUI) } icon: { Image(systemName: "trash.slash") }
                                .frame(maxWidth: 260)
                        }
                        .buttonStyle(.bordered)
                    } else if !summary.nonTrashedItems.isEmpty {
                        Menu {
                            MacBulkFolderMenuContent(store: store, ids: summary.nonTrashedIDs)
                        } label: {
                            Label { Text("Move to Folder…", bundle: .vaultUI) } icon: { Image(systemName: "folder") }
                                .frame(maxWidth: 260)
                        }
                        .buttonStyle(.borderedProminent)

                        Button {
                            Task { await store.bulkArchive(ids: summary.nonTrashedIDs, archived: !summary.allArchived) }
                        } label: {
                            Label { Text(summary.allArchived ? "Unarchive Selected" : "Archive Selected", bundle: .vaultUI) } icon: { Image(systemName: "archivebox") }
                                .frame(maxWidth: 260)
                        }
                        .buttonStyle(.bordered)

                        Button(role: .destructive) {
                            Task { await store.bulkTrash(ids: summary.nonTrashedIDs) }
                        } label: {
                            Label { Text("Move to Trash", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                                .frame(maxWidth: 260)
                        }
                        .buttonStyle(.bordered)
                    }

                    Button { store.clearSelection() } label: { Text("Clear Selection", bundle: .vaultUI) }
                        .buttonStyle(.borderless)
                        .keyboardShortcut(.cancelAction)
                        .padding(.top, VaultTokens.Spacing.xs)
                }
            }
        }
        .padding(VaultTokens.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
