import SwiftUI
import VaultCore
import VaultPrimitives
import VaultUI

// MARK: List Column (§7.4 — no Sync button in toolbar)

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
                if !vaultListModel.selectedCipherIDs.isEmpty {
                    return vaultListModel.selectedCipherIDs
                }
                if let single = vaultListModel.selectedCipherID {
                    return [single]
                }
                return []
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
                    subtitleOverride: hiddenSubtitle(for: summary, folderNamesByID: folderNamesByID)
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
        .overlay {
            if vaultListModel.isLoading && vaultListModel.items.isEmpty {
                ProgressView("Loading items…")
            } else if appState.syncModel.isSyncing && vaultListModel.items.isEmpty {
                ProgressView("Syncing vault…")
            } else if let error = vaultListModel.errorMessage, vaultListModel.items.isEmpty {
                VStack(spacing: VaultTokens.Spacing.md) {
                    ErrorBannerView(message: error) {
                        Task { await vaultListModel.reload() }
                    }
                }
                .padding(VaultTokens.Spacing.lg)
            } else if vaultListModel.items.isEmpty {
                let empty = emptyStateContent(
                    isSearching: !vaultListModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                )
                ContentUnavailableView(
                    empty.title,
                    systemImage: empty.symbol,
                    description: Text(empty.description)
                )
            }
        }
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

                    Button {
                        appState.beginCreatingNewItem()
                    } label: {
                        Label("New Item", systemImage: "plus")
                    }
                    .help("New Item (⌘N)")
                }
            }
        }
    }

    private func hiddenSubtitle(for summary: CipherSummary, folderNamesByID: [String: String]) -> String? {
        VaultFeedbackFormatter.hiddenSubtitle(
            for: summary,
            folderNamesByID: folderNamesByID,
            locale: appState.localeOverride
        )
    }

    private func emptyStateContent(isSearching: Bool) -> (title: LocalizedStringKey, symbol: String, description: LocalizedStringKey) {
        if isSearching {
            return (
                "No Matching Items",
                "magnifyingglass",
                "Try a different search term or clear your filter."
            )
        }
        switch appState.sidebarSelection {
        case .trash:
            return ("Trash Is Empty", "trash", "Deleted items appear here before permanent removal.")
        case .archive:
            return ("No Archived Items", "archivebox", "Archived items are hidden from your main vault list and search.")
        case .favorites:
            return ("No Pinned Items", "star", "Pin frequently used items to access them quickly here.")
        case .folder:
            return ("Folder Is Empty", "folder", "Create a new item in this folder or move existing items here.")
        default:
            return ("No Items", "tray", "Create a new item or sync your vault to see items here.")
        }
    }

    private var listColumnTitle: Text {
        switch appState.sidebarSelection {
        case .folder(let folderID):
            if let folderName = appState.vaultListModel.folders.first(where: { $0.id == folderID })?.name {
                return Text(folderName)
            }
            return Text("Folder")
        case .some(let destination):
            return destination.isWorkspaceOnly ? Text("Vault") : Text(destination.title)
        case .none:
            return Text("All Items")
        }
    }

    @ViewBuilder
    private func bulkContextMenu(ids: Set<String>) -> some View {
        let count = ids.count
        let busy = appState.vaultListModel.isMutating
        if appState.sidebarSelection == .trash {
            Button("Restore \(count) Items") {
                Task {
                    let result = await appState.vaultListModel.bulkRestore(cipherIDs: ids)
                    clearDetailIfAffected(ids)
                    appState.showResultToast(macBulkToast(appState: appState, action: .restored, result: result))
                }
            }
            .disabled(busy)
        } else {
            Menu("Move \(count) Items to Folder") {
                Button("Unfiled") {
                    Task {
                        let result = await appState.vaultListModel.bulkMoveToFolder(
                            cipherIDs: ids,
                            folderID: nil
                        )
                        appState.showResultToast(macBulkToast(appState: appState, action: .moved, result: result))
                    }
                }
                .disabled(busy)
                if !appState.vaultListModel.folders.isEmpty {
                    Divider()
                    ForEach(appState.vaultListModel.folders) { folder in
                        Button(folder.name) {
                            Task {
                                let result = await appState.vaultListModel.bulkMoveToFolder(
                                    cipherIDs: ids,
                                    folderID: folder.id
                                )
                                appState.showResultToast(macBulkToast(appState: appState, action: .moved, result: result))
                            }
                        }
                        .disabled(busy)
                    }
                }
            }
            .disabled(busy)

            if appState.sidebarSelection == .archive {
                Button("Unarchive \(count) Items") {
                    Task {
                        let result = await appState.vaultListModel.bulkUnarchive(cipherIDs: ids)
                        clearDetailIfAffected(ids)
                        appState.showResultToast(macBulkToast(appState: appState, action: .unarchived, result: result))
                    }
                }
                .disabled(busy)
            } else {
                Button("Archive \(count) Items") {
                    Task {
                        let result = await appState.vaultListModel.bulkArchive(cipherIDs: ids)
                        clearDetailIfAffected(ids)
                        appState.showResultToast(macBulkToast(appState: appState, action: .archived, result: result))
                    }
                }
                .disabled(busy)
            }

            Divider()

            Button("Move \(count) Items to Trash", role: .destructive) {
                Task {
                    let result = await appState.vaultListModel.bulkSoftDelete(cipherIDs: ids)
                    clearDetailIfAffected(ids)
                    appState.showResultToast(macBulkToast(appState: appState, action: .trashed, result: result))
                }
            }
            .disabled(busy)
        }
    }

    private func clearDetailIfAffected(_ ids: Set<String>) {
        if let activeID = appState.itemDetailModel.cipherID, ids.contains(activeID) {
            appState.itemDetailModel.clear()
        }
    }

    @ViewBuilder
    private func rowContextMenu(for summary: CipherSummary) -> some View {
        if summary.isTrashed {
            Button("Restore") {
                Task {
                    do {
                        _ = try await appState.vaultListModel.restoreCipher(cipherID: summary.id)
                        if appState.itemDetailModel.cipherID == summary.id {
                            appState.itemDetailModel.clear()
                        }
                        appState.showResultToast(
                            VaultFeedbackFormatter.restoreToast(
                                for: summary,
                                folders: appState.vaultListModel.folders,
                                locale: appState.localeOverride
                            )
                        )
                    } catch {
                        appState.showResultToast(VaultCoreError.map(error).localizedDescription)
                    }
                }
            }
            Button("Delete Permanently…", role: .destructive) {
                appState.commandCoordinator.destructiveConfirmation = .permanentlyDeleteCipher(id: summary.id)
            }
        } else {
            if summary.type == .login, let username = summary.subtitle, !username.isEmpty {
                Button("Copy Username") {
                    appState.platformBridge.copySecret(
                        username,
                        lifetime: appState.settingsModel.clipboardLifetime.timeInterval
                    )
                    appState.showResultToast(appState.localized("Copied username"))
                    Task {
                        await appState.session.recordItemUse(id: summary.id)
                    }
                }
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
                Button("Copy Verification Code") {
                    Task {
                        if let snapshot = try? await appState.session.totpCode(
                            cipherID: summary.id,
                            at: Date()
                        ) {
                            appState.platformBridge.copySecret(
                                snapshot.code,
                                lifetime: appState.settingsModel.clipboardLifetime.timeInterval
                            )
                            await appState.session.recordItemUse(id: summary.id)
                            appState.showResultToast(appState.localized("Copied verification code"))
                        }
                    }
                }
            }

            Divider()

            Button("Edit…") {
                appState.beginEditingCipher(summary: summary)
            }

            Button(summary.favorite ? "Unpin" : "Pin") {
                Task {
                    do {
                        _ = try await appState.vaultListModel.toggleFavorite(cipherID: summary.id)
                    } catch {
                        appState.showResultToast(VaultCoreError.map(error).localizedDescription)
                    }
                }
            }

            Button("Clone Item") {
                appState.beginCloningCipher(summary: summary)
            }

            Divider()

            Button("Move to Trash", role: .destructive) {
                Task {
                    do {
                        try await appState.vaultListModel.softDeleteCipher(cipherID: summary.id)
                        if appState.itemDetailModel.cipherID == summary.id {
                            appState.itemDetailModel.clear()
                        }
                    } catch {
                        appState.showResultToast(VaultCoreError.map(error).localizedDescription)
                    }
                }
            }

            if summary.isArchived {
                Button("Unarchive") {
                    Task {
                        do {
                            _ = try await appState.vaultListModel.unarchiveCipher(cipherID: summary.id)
                            if appState.itemDetailModel.cipherID == summary.id {
                                appState.itemDetailModel.clear()
                            }
                        } catch {
                            appState.showResultToast(VaultCoreError.map(error).localizedDescription)
                        }
                    }
                }
            } else {
                Button("Archive") {
                    Task {
                        do {
                            _ = try await appState.vaultListModel.archiveCipher(cipherID: summary.id)
                            if appState.itemDetailModel.cipherID == summary.id {
                                appState.itemDetailModel.clear()
                            }
                        } catch {
                            appState.showResultToast(VaultCoreError.map(error).localizedDescription)
                        }
                    }
                }
            }
        }
    }
}

// MARK: Detail Column

struct MacVaultDetailColumnView: View {
    let appState: MacAppState
    let account: AccountInfo

    var body: some View {
        let clipboardLifetime = appState.settingsModel.clipboardLifetime.timeInterval

        switch appState.sidebarSelection {
        case .codes:
            CodesScreen(
                viewModel: appState.codesModel,
                accountID: account.id,
                clipboardLifetime: clipboardLifetime,
                onAddCodeLogin: {
                    appState.beginCreatingNewItem()
                }
            )

        case .send:
            SendWorkspaceScreen(
                viewModel: appState.sendModel,
                accountID: account.id,
                serverBaseURL: account.serverURL,
                clipboardLifetime: clipboardLifetime,
                createTrigger: appState.createSendTrigger
            )

        case .generator:
            GeneratorScreen(
                viewModel: appState.generatorModel,
                accountID: account.id,
                clipboardLifetime: clipboardLifetime
            )

        case .sync:
            SyncStatusScreen(
                viewModel: appState.syncModel,
                accountID: account.id
            )

        default:
            if appState.vaultListModel.selectedCipherIDs.count > 1 {
                MacBulkSelectionDetailView(
                    appState: appState,
                    account: account,
                    selectedIDs: appState.vaultListModel.selectedCipherIDs
                )
            } else if let selectedID = appState.vaultListModel.selectedCipherID {
                let selectedSummary = appState.vaultListModel.items.first { $0.id == selectedID }
                let sidebarToken = String(describing: appState.sidebarSelection)
                ItemDetailScreen(
                    viewModel: appState.itemDetailModel,
                    accountID: account.id,
                    cipherID: selectedID,
                    clipboardLifetime: clipboardLifetime,
                    folders: appState.vaultListModel.folders,
                    editCommandTrigger: appState.editCommandTrigger,
                    infoCommandTrigger: appState.infoCommandTrigger,
                    contextResetToken: sidebarToken,
                    onEdit: { cipher in
                        appState.beginEditing(
                            cipher: cipher,
                            repromptPassword: appState.itemDetailModel.consumePendingEditRepromptPassword()
                        )
                    },
                    onTrash: {
                        guard selectedSummary?.isTrashed != true else { return }
                        Task {
                            do {
                                try await appState.vaultListModel.softDeleteCipher(cipherID: selectedID)
                                if appState.itemDetailModel.cipherID == selectedID {
                                    appState.itemDetailModel.clear()
                                }
                            } catch {
                                appState.showResultToast(VaultCoreError.map(error).localizedDescription)
                            }
                        }
                    },
                    onArchive: {
                        Task {
                            do {
                                if selectedSummary?.isArchived == true {
                                    _ = try await appState.vaultListModel.unarchiveCipher(cipherID: selectedID)
                                } else {
                                    _ = try await appState.vaultListModel.archiveCipher(cipherID: selectedID)
                                }
                                if appState.itemDetailModel.cipherID == selectedID {
                                    appState.itemDetailModel.clear()
                                }
                            } catch {
                                appState.showResultToast(VaultCoreError.map(error).localizedDescription)
                            }
                        }
                    },
                    onToggleFavorite: {
                        Task {
                            do {
                                _ = try await appState.vaultListModel.toggleFavorite(cipherID: selectedID)
                            } catch {
                                appState.showResultToast(VaultCoreError.map(error).localizedDescription)
                            }
                        }
                    },
                    onRestore: {
                        Task {
                            do {
                                _ = try await appState.vaultListModel.restoreCipher(cipherID: selectedID)
                                if appState.itemDetailModel.cipherID == selectedID {
                                    appState.itemDetailModel.clear()
                                }
                                appState.showResultToast(
                                    VaultFeedbackFormatter.restoreToast(
                                        for: selectedSummary,
                                        folders: appState.vaultListModel.folders,
                                        locale: appState.localeOverride
                                    )
                                )
                            } catch {
                                appState.showResultToast(VaultCoreError.map(error).localizedDescription)
                            }
                        }
                    },
                    onDeletePermanently: {
                        appState.commandCoordinator.destructiveConfirmation = .permanentlyDeleteCipher(id: selectedID)
                    },
                    onCloned: { cloned in
                        let needsScopeSwitch = (appState.sidebarSelection == .archive || appState.sidebarSelection == .favorites)
                        if needsScopeSwitch {
                            appState.sidebarSelection = .allItems
                        }
                        Task {
                            if needsScopeSwitch {
                                await Task.yield()
                            }
                            await appState.store.refreshVaultProjections()
                            await appState.applySidebarSelection(
                                appState.sidebarSelection ?? .allItems,
                                accountID: account.id
                            )
                            appState.vaultListModel.selectedCipherID = cloned.id
                            appState.vaultListModel.selectedCipherIDs = [cloned.id]
                        }
                    },
                    onPasskeyDeleted: {
                        Task {
                            await appState.store.refreshVaultProjections()
                            await appState.vaultListModel.reload()
                        }
                    }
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
    let account: AccountInfo
    let selectedIDs: Set<String>

    private var isTrashScope: Bool {
        appState.sidebarSelection == .trash
    }

    private var isArchiveScope: Bool {
        appState.sidebarSelection == .archive
    }

    var body: some View {
        VStack(spacing: VaultTokens.Spacing.lg) {
            Image(systemName: "checklist")
                .font(.system(size: 40))
                .foregroundStyle(Color.accentColor)

            VStack(spacing: VaultTokens.Spacing.xs) {
                Text("\(selectedIDs.count) Items Selected")
                    .font(VaultTokens.Typography.title)
                Text("Apply a bulk action to all selected vault items.")
                    .font(VaultTokens.Typography.subheadline)
                    .foregroundStyle(.secondary)
            }

            if appState.vaultListModel.isMutating {
                ProgressView("Applying bulk action…")
                    .controlSize(.regular)
            } else {
                VStack(spacing: VaultTokens.Spacing.sm) {
                    if isTrashScope {
                        Button {
                            Task {
                                let result = await appState.vaultListModel.bulkRestore(cipherIDs: selectedIDs)
                                clearDetailIfAffected(selectedIDs)
                                appState.showResultToast(macBulkToast(appState: appState, action: .restored, result: result))
                            }
                        } label: {
                            Label("Restore Selected Items", systemImage: "arrow.uturn.backward")
                                .frame(maxWidth: 260)
                        }
                        .buttonStyle(.borderedProminent)

                        Button(role: .destructive) {
                            appState.commandCoordinator.destructiveConfirmation = .bulkPermanentlyDelete(ids: selectedIDs)
                        } label: {
                            Label("Delete Permanently…", systemImage: "trash.slash")
                                .frame(maxWidth: 260)
                        }
                        .buttonStyle(.bordered)
                    } else {
                        Menu {
                            Button("Unfiled") {
                                runBulkMove(folderID: nil)
                            }
                            if !appState.vaultListModel.folders.isEmpty {
                                Divider()
                                ForEach(appState.vaultListModel.folders) { folder in
                                    Button(folder.name) {
                                        runBulkMove(folderID: folder.id)
                                    }
                                }
                            }
                        } label: {
                            Label("Move to Folder…", systemImage: "folder")
                                .frame(maxWidth: 260)
                        }
                        .buttonStyle(.borderedProminent)

                        Button {
                            Task {
                                let result: VaultListViewModel.BulkOperationResult
                                if isArchiveScope {
                                    result = await appState.vaultListModel.bulkUnarchive(cipherIDs: selectedIDs)
                                    clearDetailIfAffected(selectedIDs)
                                    appState.showResultToast(macBulkToast(appState: appState, action: .unarchived, result: result))
                                } else {
                                    result = await appState.vaultListModel.bulkArchive(cipherIDs: selectedIDs)
                                    clearDetailIfAffected(selectedIDs)
                                    appState.showResultToast(macBulkToast(appState: appState, action: .archived, result: result))
                                }
                            }
                        } label: {
                            Label(
                                isArchiveScope ? "Unarchive Selected" : "Archive Selected",
                                systemImage: "archivebox"
                            )
                            .frame(maxWidth: 260)
                        }
                        .buttonStyle(.bordered)

                        Button(role: .destructive) {
                            Task {
                                let result = await appState.vaultListModel.bulkSoftDelete(cipherIDs: selectedIDs)
                                clearDetailIfAffected(selectedIDs)
                                appState.showResultToast(macBulkToast(appState: appState, action: .trashed, result: result))
                            }
                        } label: {
                            Label("Move to Trash", systemImage: "trash")
                                .frame(maxWidth: 260)
                        }
                        .buttonStyle(.bordered)
                    }

                    Button("Clear Selection") {
                        appState.vaultListModel.exitMultiSelectMode()
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(.secondary)
                    .padding(.top, VaultTokens.Spacing.xs)
                }
            }
        }
        .padding(VaultTokens.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func clearDetailIfAffected(_ ids: Set<String>) {
        if let activeID = appState.itemDetailModel.cipherID, ids.contains(activeID) {
            appState.itemDetailModel.clear()
        }
    }

    private func runBulkMove(folderID: String?) {
        let ids = selectedIDs
        Task {
            let result = await appState.vaultListModel.bulkMoveToFolder(
                cipherIDs: ids,
                folderID: folderID
            )
            appState.showResultToast(macBulkToast(appState: appState, action: .moved, result: result))
        }
    }
}

@MainActor
private func macBulkToast(
    appState: MacAppState,
    action: VaultBulkFeedbackAction,
    result: VaultListViewModel.BulkOperationResult
) -> String {
    VaultFeedbackFormatter.bulkToast(
        action: action,
        result: result,
        locale: appState.localeOverride
    )
}

struct EditSheetToken: Identifiable {
    var id: ObjectIdentifier { ObjectIdentifier(viewModel) }
    let viewModel: ItemEditViewModel
}
