import SwiftUI
import VaultCore
import VaultPrimitives
import VaultUI

// MARK: - List Column

struct MacVaultListColumnView: View {
    let appState: MacAppState
    let account: AccountInfo

    var body: some View {
        @Bindable var vaultListModel = appState.vaultListModel
        let folderNamesByID: [String: String] = (appState.sidebarSelection == .trash || appState.sidebarSelection == .archive)
            ? Dictionary(uniqueKeysWithValues: vaultListModel.folders.map { ($0.id, $0.name) })
            : [:]

        let selectionBinding = Binding<Set<String>>(
            get: {
                if !vaultListModel.selectedCipherIDs.isEmpty { return vaultListModel.selectedCipherIDs }
                return vaultListModel.selectedCipherID.map { [$0] } ?? []
            },
            set: { newSet in
                vaultListModel.selectedCipherIDs = newSet
                vaultListModel.selectedCipherID = newSet.count == 1 ? newSet.first : nil
            }
        )

        return List(selection: selectionBinding) {
            ForEach(vaultListModel.items) { summary in
                VaultItemRow(
                    summary: summary,
                    showUsername: appState.settingsModel.showUsernamesInList,
                    subtitleOverride: VaultFeedbackFormatter.hiddenSubtitle(
                        for: summary,
                        folderNamesByID: folderNamesByID,
                        locale: appState.localeOverride
                    )
                )
                .tag(summary.id)
                .contextMenu {
                    if vaultListModel.selectedCipherIDs.count > 1,
                       vaultListModel.selectedCipherIDs.contains(summary.id) {
                        bulkContextMenu(ids: vaultListModel.selectedCipherIDs)
                    } else {
                        rowContextMenu(for: summary)
                    }
                }
            }
        }
        .listStyle(.inset)
        .overlay { listEmptyOverlay(vaultListModel: vaultListModel) }
        .navigationTitle(listColumnTitle)
        .toolbar {
            if appState.sidebarSelection == .trash {
                ToolbarItemGroup(placement: .primaryAction) {
                    Text("\(vaultListModel.items.count) items")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 4)

                    Button(role: .destructive) {
                        appState.commandCoordinator.destructiveConfirmation = .emptyTrash
                    } label: {
                        Text("Empty Trash…")
                            .foregroundStyle(vaultListModel.items.isEmpty ? Color.secondary : VaultTokens.Colors.weak)
                    }
                    .tint(VaultTokens.Colors.weak)
                    .disabled(vaultListModel.items.isEmpty)
                    .help("Empty Trash")
                }
            } else {
                ToolbarItemGroup(placement: .primaryAction) {
                    Menu {
                        Picker("Sort By", selection: $vaultListModel.sortOrder) {
                            ForEach(VaultSortOrder.allCases, id: \.self) { order in
                                Text(order.macDisplayTitle).tag(order)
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
    private func listEmptyOverlay(vaultListModel: VaultListViewModel) -> some View {
        if vaultListModel.isLoading && vaultListModel.items.isEmpty {
            ProgressView("Loading items…")
        } else if appState.syncModel.isSyncing && vaultListModel.items.isEmpty {
            ProgressView("Syncing vault…")
        } else if let error = vaultListModel.errorMessage, vaultListModel.items.isEmpty {
            ErrorBannerView(message: error) { Task { await vaultListModel.reload() } }
                .padding(VaultTokens.Spacing.lg)
        } else if vaultListModel.items.isEmpty {
            let empty = emptyStateContent(isSearching: !vaultListModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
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
            Text(appState.vaultListModel.folders.first { $0.id == folderID }?.name ?? "Folder")
        case .some(let destination):
            destination.isWorkspaceOnly ? Text("Vault") : Text(destination.title)
        case .none:
            Text("All Items")
        }
    }

    @ViewBuilder
    private func bulkContextMenu(ids: Set<String>) -> some View {
        let count = ids.count
        let busy = appState.vaultListModel.isMutating
        if appState.sidebarSelection == .trash {
            Button("Restore \(count) Items") { appState.runBulkAction(.restored, ids: ids) }
                .disabled(busy)
        } else {
            Menu("Move \(count) Items to Folder") {
                Button("Unfiled") { appState.runBulkAction(.moved, ids: ids, folderID: nil) }
                    .disabled(busy)
                if !appState.vaultListModel.folders.isEmpty {
                    Divider()
                    ForEach(appState.vaultListModel.folders) { folder in
                        Button(folder.name) { appState.runBulkAction(.moved, ids: ids, folderID: folder.id) }
                            .disabled(busy)
                    }
                }
            }
            .disabled(busy)

            if appState.sidebarSelection == .archive {
                Button("Unarchive \(count) Items") { appState.runBulkAction(.unarchived, ids: ids) }.disabled(busy)
            } else {
                Button("Archive \(count) Items") { appState.runBulkAction(.archived, ids: ids) }.disabled(busy)
            }

            Divider()

            Button("Move \(count) Items to Trash", role: .destructive) { appState.runBulkAction(.trashed, ids: ids) }
                .disabled(busy)
        }
    }

    @ViewBuilder
    private func rowContextMenu(for summary: CipherSummary) -> some View {
        if summary.isTrashed {
            Button("Restore") { appState.restoreCipher(id: summary.id, summary: summary) }
            Button("Delete Permanently…", role: .destructive) {
                appState.commandCoordinator.destructiveConfirmation = .permanentlyDeleteCipher(id: summary.id)
            }
        } else {
            if summary.type == .login, let username = summary.subtitle, !username.isEmpty {
                Button("Copy Username") { appState.copyUsername(username, cipherID: summary.id) }
            }
            if summary.type == .login {
                Button("Copy Password") {
                    appState.copySecretWithRepromptSupport(
                        cipherID: summary.id,
                        reprompt: summary.reprompt,
                        field: .password,
                        toastMessage: appState.localized("Copied password")
                    )
                }
            }
            if summary.hasTOTP {
                Button("Copy Verification Code") { appState.copyTOTP(cipherID: summary.id) }
            }

            Divider()

            Button("Edit…") { appState.beginEditingCipher(summary: summary) }
            Button(summary.favorite ? "Unpin" : "Pin") { appState.toggleFavorite(cipherID: summary.id) }
            Button("Clone Item") { appState.beginCloningCipher(summary: summary) }

            Divider()

            Button("Move to Trash", role: .destructive) { appState.trashCipher(id: summary.id) }
            Button(summary.isArchived ? "Unarchive" : "Archive") {
                appState.toggleArchiveCipher(id: summary.id, isArchived: summary.isArchived)
            }
        }
    }
}

// MARK: - Detail Column

struct MacVaultDetailColumnView: View {
    let appState: MacAppState
    let account: AccountInfo

    var body: some View {
        let lifetime = appState.clipboardLifetime

        switch appState.sidebarSelection {
        case .codes:
            CodesScreen(
                viewModel: appState.codesModel,
                accountID: account.id,
                clipboardLifetime: lifetime,
                onAddCodeLogin: { appState.beginCreatingNewItem() }
            )
        case .send:
            SendWorkspaceScreen(
                viewModel: appState.sendModel,
                accountID: account.id,
                serverBaseURL: account.serverURL,
                clipboardLifetime: lifetime,
                createTrigger: appState.createSendTrigger
            )
        case .generator:
            GeneratorScreen(viewModel: appState.generatorModel, accountID: account.id, clipboardLifetime: lifetime)
        case .sync:
            SyncStatusScreen(viewModel: appState.syncModel, accountID: account.id)
        default:
            if appState.vaultListModel.selectedCipherIDs.count > 1 {
                MacBulkSelectionDetailView(appState: appState, selectedIDs: appState.vaultListModel.selectedCipherIDs)
            } else if let selectedID = appState.vaultListModel.selectedCipherID {
                let selectedSummary = appState.vaultListModel.items.first { $0.id == selectedID }
                ItemDetailScreen(
                    viewModel: appState.itemDetailModel,
                    accountID: account.id,
                    cipherID: selectedID,
                    clipboardLifetime: lifetime,
                    folders: appState.vaultListModel.folders,
                    editCommandTrigger: appState.editCommandTrigger,
                    infoCommandTrigger: appState.infoCommandTrigger,
                    contextResetToken: String(describing: appState.sidebarSelection),
                    onEdit: { cipher in
                        appState.beginEditing(
                            cipher: cipher,
                            repromptPassword: appState.itemDetailModel.consumePendingEditRepromptPassword()
                        )
                    },
                    onTrash: {
                        guard selectedSummary?.isTrashed != true else { return }
                        appState.trashCipher(id: selectedID)
                    },
                    onArchive: {
                        appState.toggleArchiveCipher(id: selectedID, isArchived: selectedSummary?.isArchived == true)
                    },
                    onToggleFavorite: { appState.toggleFavorite(cipherID: selectedID) },
                    onRestore: { appState.restoreCipher(id: selectedID, summary: selectedSummary) },
                    onDeletePermanently: {
                        appState.commandCoordinator.destructiveConfirmation = .permanentlyDeleteCipher(id: selectedID)
                    },
                    onCloned: { cloned in
                        let needsScopeSwitch = appState.sidebarSelection == .archive || appState.sidebarSelection == .favorites
                        if needsScopeSwitch { appState.sidebarSelection = .allItems }
                        Task {
                            if needsScopeSwitch { await Task.yield() }
                            await appState.store.refreshVaultProjections()
                            await appState.applySidebarSelection(appState.sidebarSelection ?? .allItems, accountID: account.id)
                            appState.vaultListModel.selectedCipherID = cloned.id
                            appState.vaultListModel.selectedCipherIDs = [cloned.id]
                        }
                    },
                    onPasskeyDeleted: { Task { await appState.store.refreshVaultProjections() } }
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

            if appState.vaultListModel.isMutating {
                ProgressView("Applying bulk action…")
            } else {
                VStack(spacing: VaultTokens.Spacing.sm) {
                    if isTrashScope {
                        Button { appState.runBulkAction(.restored, ids: selectedIDs) } label: {
                            Label("Restore Selected Items", systemImage: "arrow.uturn.backward").frame(maxWidth: 260)
                        }
                        .buttonStyle(.borderedProminent)

                        Button(role: .destructive) {
                            appState.commandCoordinator.destructiveConfirmation = .bulkPermanentlyDelete(ids: selectedIDs)
                        } label: {
                            Label("Delete Permanently…", systemImage: "trash.slash").frame(maxWidth: 260)
                        }
                        .buttonStyle(.bordered)
                    } else {
                        Menu {
                            Button("Unfiled") { appState.runBulkAction(.moved, ids: selectedIDs, folderID: nil) }
                            if !appState.vaultListModel.folders.isEmpty {
                                Divider()
                                ForEach(appState.vaultListModel.folders) { folder in
                                    Button(folder.name) { appState.runBulkAction(.moved, ids: selectedIDs, folderID: folder.id) }
                                }
                            }
                        } label: {
                            Label("Move to Folder…", systemImage: "folder").frame(maxWidth: 260)
                        }
                        .buttonStyle(.borderedProminent)

                        Button {
                            appState.runBulkAction(isArchiveScope ? .unarchived : .archived, ids: selectedIDs)
                        } label: {
                            Label(isArchiveScope ? "Unarchive Selected" : "Archive Selected", systemImage: "archivebox")
                                .frame(maxWidth: 260)
                        }
                        .buttonStyle(.bordered)

                        Button(role: .destructive) {
                            appState.runBulkAction(.trashed, ids: selectedIDs)
                        } label: {
                            Label("Move to Trash", systemImage: "trash").frame(maxWidth: 260)
                        }
                        .buttonStyle(.bordered)
                    }

                    Button("Clear Selection") { appState.vaultListModel.exitMultiSelectMode() }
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
