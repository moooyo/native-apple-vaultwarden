import SwiftUI
import VaultCoreAPI
import VaultPrimitives
import VaultUI

// MARK: List Column (§7.4 — no Sync button in toolbar)

struct MacVaultListColumnView: View {
    let appState: MacAppState
    let account: AccountInfo
    @Binding var isConfirmingEmptyTrash: Bool
    @Binding var pendingPermanentDeleteID: String?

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
            ForEach(vaultListModel.summaries) { summary in
                VaultItemRow(
                    summary: summary,
                    showUsername: appState.settingsModel.showUsernamesInList,
                    showWebsiteIcons: appState.settingsModel.showWebsiteIcons,
                    subtitleOverride: hiddenSubtitle(for: summary, folderNamesByID: folderNamesByID)
                )
                    .tag(summary.id)
                    .onAppear {
                        Task {
                            await vaultListModel.loadNextPageIfNeeded(
                                accountID: account.id,
                                currentItemID: summary.id
                            )
                        }
                    }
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
        .safeAreaInset(edge: .top, spacing: 0) {
            if vaultListModel.searchIndexStatus != .ready && !vaultListModel.isSearchDeferred {
                SearchRecoveryStatusBanner(
                    status: vaultListModel.searchIndexStatus,
                    isRetrying: vaultListModel.isRetryingSearchIndex,
                    onRetry: {
                        Task {
                            await vaultListModel.retrySearchIndex(accountID: account.id)
                        }
                    }
                )
                .padding(.horizontal, VaultTokens.Spacing.sm)
                .padding(.vertical, VaultTokens.Spacing.xs)
                .background(.bar)
                .overlay(alignment: .bottom) {
                    Divider()
                }
            }
        }
        .overlay {
            if vaultListModel.isLoading && vaultListModel.summaries.isEmpty {
                ProgressView("Loading items…")
            } else if vaultListModel.isSearchDeferred {
                DeferredSearchStateView(
                    status: vaultListModel.searchIndexStatus,
                    query: vaultListModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines),
                    isRetrying: vaultListModel.isRetryingSearchIndex,
                    onClearSearch: {
                        vaultListModel.searchQuery = ""
                    },
                    onRetry: {
                        Task {
                            await vaultListModel.retrySearchIndex(accountID: account.id)
                        }
                    }
                )
            } else if appState.syncModel.isSyncing && vaultListModel.summaries.isEmpty {
                ProgressView("Syncing vault…")
            } else if let error = vaultListModel.errorMessage, vaultListModel.summaries.isEmpty {
                VStack(spacing: VaultTokens.Spacing.md) {
                    ErrorBannerView(message: error) {
                        Task { await vaultListModel.load(accountID: account.id) }
                    }
                }
                .padding(VaultTokens.Spacing.lg)
            } else if vaultListModel.summaries.isEmpty {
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
                    if !vaultListModel.isSearchDeferred {
                        Text("\(max(vaultListModel.totalMatchedCount, vaultListModel.summaries.count)) items")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 4)
                    }

                    Button(role: .destructive) {
                        isConfirmingEmptyTrash = true
                    } label: {
                        Text("Empty Trash…")
                            .foregroundStyle(vaultListModel.summaries.isEmpty ? Color.secondary : VaultTokens.Colors.weak)
                    }
                    .tint(VaultTokens.Colors.weak)
                    .disabled(vaultListModel.summaries.isEmpty)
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
        let activeLocale = appState.localeOverride ?? .current
        if summary.isTrashed {
            let effectiveDate = summary.deletedDate ?? summary.revisionDate
            let dateText = effectiveDate.formatted(.dateTime.month(.abbreviated).day().locale(activeLocale))
            if let folderID = summary.folderID,
               let folderName = folderNamesByID[folderID] {
                return appState.localized("Deleted \(dateText) · Was in \(folderName)")
            }
            return appState.localized("Deleted \(dateText)")
        }
        if summary.isArchived {
            let effectiveDate = summary.archivedDate ?? summary.revisionDate
            let dateText = effectiveDate.formatted(.dateTime.month(.abbreviated).day().locale(activeLocale))
            if let folderID = summary.folderID,
               let folderName = folderNamesByID[folderID] {
                return appState.localized("Archived \(dateText) · \(folderName)")
            }
            return appState.localized("Archived \(dateText)")
        }
        return nil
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
        case .organization:
            return ("No Organization Items", "building.2", "Shared items belonging to this organization appear here.")
        case .collection:
            return ("Collection Is Empty", "rectangle.stack", "Create a new item in this collection or assign existing organization items here.")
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
        case .organization(let organizationID):
            if let orgName = appState.vaultListModel.organizations.first(where: { $0.id == organizationID })?.name {
                return Text(orgName)
            }
            return Text("Organization")
        case .collection(let collectionID):
            if let colName = appState.vaultListModel.collections.first(where: { $0.id == collectionID })?.name {
                return Text(colName)
            }
            return Text("Collection")
        case .some(let destination):
            return destination.isWorkspaceOnly ? Text("Vault") : Text(destination.title)
        case .none:
            return Text("All Items")
        }
    }

    @ViewBuilder
    private func bulkContextMenu(ids: Set<String>) -> some View {
        let count = ids.count
        let busy = appState.vaultListModel.isPerformingBulkAction
        if appState.sidebarSelection == .trash {
            Button("Restore \(count) Items") {
                Task {
                    let result = await appState.vaultListModel.bulkRestore(accountID: account.id, cipherIDs: ids)
                    clearDetailIfAffected(ids)
                    await appState.refreshRecentActiveSummaries(accountID: account.id)
                    appState.showResultToast(macBulkToast(appState: appState, action: .restored, result: result))
                }
            }
            .disabled(busy)
        } else {
            Menu("Move \(count) Items to Folder") {
                Button("Unfiled") {
                    Task {
                        let result = await appState.vaultListModel.bulkMoveToFolder(
                            accountID: account.id,
                            cipherIDs: ids,
                            folderID: nil
                        )
                        await appState.refreshRecentActiveSummaries(accountID: account.id)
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
                                    accountID: account.id,
                                    cipherIDs: ids,
                                    folderID: folder.id
                                )
                                await appState.refreshRecentActiveSummaries(accountID: account.id)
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
                        let result = await appState.vaultListModel.bulkUnarchive(accountID: account.id, cipherIDs: ids)
                        clearDetailIfAffected(ids)
                        await appState.refreshRecentActiveSummaries(accountID: account.id)
                        appState.showResultToast(macBulkToast(appState: appState, action: .unarchived, result: result))
                    }
                }
                .disabled(busy)
            } else {
                Button("Archive \(count) Items") {
                    Task {
                        let result = await appState.vaultListModel.bulkArchive(accountID: account.id, cipherIDs: ids)
                        clearDetailIfAffected(ids)
                        await appState.refreshRecentActiveSummaries(accountID: account.id)
                        appState.showResultToast(macBulkToast(appState: appState, action: .archived, result: result))
                    }
                }
                .disabled(busy)
            }

            Divider()

            Button("Move \(count) Items to Trash", role: .destructive) {
                Task {
                    let result = await appState.vaultListModel.bulkTrash(accountID: account.id, cipherIDs: ids)
                    clearDetailIfAffected(ids)
                    await appState.refreshRecentActiveSummaries(accountID: account.id)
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
                        try await appState.vaultListModel.restoreCipher(
                            accountID: account.id,
                            cipherID: summary.id
                        )
                        await appState.refreshRecentActiveSummaries(accountID: account.id)
                        if appState.itemDetailModel.cipherID == summary.id {
                            appState.itemDetailModel.clear()
                        }
                        appState.showResultToast(macRestoreToastMessage(appState: appState, for: summary))
                    } catch {
                        appState.showResultToast(error.localizedDescription)
                    }
                }
            }
            Button("Delete Permanently…", role: .destructive) {
                pendingPermanentDeleteID = summary.id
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
                        try? await appState.core.recordUse(
                            accountID: account.id,
                            cipherID: summary.id,
                            context: "list.context.username"
                        )
                    }
                }
            }

            if summary.type == .login {
                Button("Copy Password") {
                    appState.copySecretWithRepromptSupport(
                        accountID: account.id,
                        cipherID: summary.id,
                        reprompt: summary.reprompt,
                        field: .password,
                        context: "list.context.password",
                        toastMessage: appState.localized("Copied password")
                    )
                }
            }

            if summary.hasTOTP {
                Button("Copy Verification Code") {
                    Task {
                        if let snapshot = try? await appState.core.totpCode(
                            accountID: account.id,
                            cipherID: summary.id,
                            at: Date()
                        ) {
                            appState.platformBridge.copySecret(
                                snapshot.code,
                                lifetime: appState.settingsModel.clipboardLifetime.timeInterval
                            )
                            try? await appState.core.recordUse(
                                accountID: account.id,
                                cipherID: summary.id,
                                context: "list.context.totp"
                            )
                            appState.showResultToast(appState.localized("Copied verification code"))
                        }
                    }
                }
            }

            Divider()

            let isReadOnly = appState.itemDetailModel.cipher?.id == summary.id
                && appState.itemDetailModel.cipher?.edit == false
            if !isReadOnly {
                Button("Edit…") {
                    appState.beginEditingCipher(accountID: account.id, summary: summary)
                }
            }

            Button(summary.favorite ? "Unpin" : "Pin") {
                Task {
                    do {
                        try await appState.vaultListModel.toggleFavorite(
                            accountID: account.id,
                            cipherID: summary.id
                        )
                        await appState.refreshRecentActiveSummaries(accountID: account.id)
                    } catch {
                        appState.showResultToast(error.localizedDescription)
                    }
                }
            }

            let cannotViewPassword = appState.itemDetailModel.cipher?.id == summary.id
                && appState.itemDetailModel.cipher?.viewPassword == false
            if !cannotViewPassword {
                Button("Clone Item") {
                    appState.beginCloningCipher(accountID: account.id, summary: summary)
                }
            }

            Divider()

            Button("Move to Trash", role: .destructive) {
                Task {
                    do {
                        try await appState.vaultListModel.trashCipher(
                            accountID: account.id,
                            cipherID: summary.id
                        )
                        await appState.refreshRecentActiveSummaries(accountID: account.id)
                        if appState.itemDetailModel.cipherID == summary.id {
                            appState.itemDetailModel.clear()
                        }
                    } catch {
                        appState.showResultToast(error.localizedDescription)
                    }
                }
            }

            if summary.isArchived {
                Button("Unarchive") {
                    Task {
                        do {
                            try await appState.vaultListModel.unarchiveCipher(
                                accountID: account.id,
                                cipherID: summary.id
                            )
                            await appState.refreshRecentActiveSummaries(accountID: account.id)
                            if appState.itemDetailModel.cipherID == summary.id {
                                appState.itemDetailModel.clear()
                            }
                        } catch {
                            appState.showResultToast(error.localizedDescription)
                        }
                    }
                }
            } else {
                Button("Archive") {
                    Task {
                        do {
                            try await appState.vaultListModel.archiveCipher(
                                accountID: account.id,
                                cipherID: summary.id
                            )
                            await appState.refreshRecentActiveSummaries(accountID: account.id)
                            if appState.itemDetailModel.cipherID == summary.id {
                                appState.itemDetailModel.clear()
                            }
                        } catch {
                            appState.showResultToast(error.localizedDescription)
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
    @Binding var pendingPermanentDeleteID: String?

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

        case .audit:
            AuditScreen(
                viewModel: appState.auditModel,
                accountID: account.id,
                onSelectCipher: { cipherID in
                    appState.navigateToCipher(id: cipherID)
                }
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
                let selectedSummary = appState.vaultListModel.summaries.first { $0.id == selectedID }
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
                                try await appState.vaultListModel.trashCipher(
                                    accountID: account.id,
                                    cipherID: selectedID
                                )
                                await appState.refreshRecentActiveSummaries(accountID: account.id)
                                if appState.itemDetailModel.cipherID == selectedID {
                                    appState.itemDetailModel.clear()
                                }
                            } catch {
                                appState.showResultToast(error.localizedDescription)
                            }
                        }
                    },
                    onArchive: {
                        Task {
                            do {
                                if selectedSummary?.isArchived == true {
                                    try await appState.vaultListModel.unarchiveCipher(
                                        accountID: account.id,
                                        cipherID: selectedID
                                    )
                                } else {
                                    try await appState.vaultListModel.archiveCipher(
                                        accountID: account.id,
                                        cipherID: selectedID
                                    )
                                }
                                await appState.refreshRecentActiveSummaries(accountID: account.id)
                                if appState.itemDetailModel.cipherID == selectedID {
                                    appState.itemDetailModel.clear()
                                }
                            } catch {
                                appState.showResultToast(error.localizedDescription)
                            }
                        }
                    },
                    onToggleFavorite: {
                        Task {
                            do {
                                try await appState.vaultListModel.toggleFavorite(
                                    accountID: account.id,
                                    cipherID: selectedID
                                )
                                await appState.refreshRecentActiveSummaries(accountID: account.id)
                            } catch {
                                appState.showResultToast(error.localizedDescription)
                            }
                        }
                    },
                    onRestore: {
                        Task {
                            do {
                                try await appState.vaultListModel.restoreCipher(
                                    accountID: account.id,
                                    cipherID: selectedID
                                )
                                await appState.refreshRecentActiveSummaries(accountID: account.id)
                                if appState.itemDetailModel.cipherID == selectedID {
                                    appState.itemDetailModel.clear()
                                }
                                appState.showResultToast(macRestoreToastMessage(appState: appState, for: selectedSummary))
                            } catch {
                                appState.showResultToast(error.localizedDescription)
                            }
                        }
                    },
                    onDeletePermanently: {
                        pendingPermanentDeleteID = selectedID
                    },
                    onCloned: { cloned in
                        let needsScopeSwitch: Bool = switch appState.sidebarSelection {
                        case .archive, .favorites, .organization, .collection:
                            true
                        default:
                            false
                        }
                        if needsScopeSwitch {
                            appState.sidebarSelection = .allItems
                        }
                        Task {
                            // Yield one tick when switching `sidebarSelection` so `.onChange` applies
                            // filters first, then run a single full overview+list reload without racing.
                            if needsScopeSwitch {
                                await Task.yield()
                            }
                            await appState.applySidebarSelection(
                                appState.sidebarSelection ?? .allItems,
                                accountID: account.id,
                                forceReload: true
                            )
                            appState.vaultListModel.selectedCipherID = cloned.id
                            appState.vaultListModel.selectedCipherIDs = [cloned.id]
                            await appState.refreshRecentActiveSummaries(accountID: account.id)
                        }
                    },
                    onPasskeyDeleted: {
                        Task {
                            await appState.vaultListModel.load(accountID: account.id)
                            await appState.refreshRecentActiveSummaries(accountID: account.id)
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
    @State private var isConfirmingPermanentDelete = false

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

            if appState.vaultListModel.isPerformingBulkAction {
                ProgressView("Applying bulk action…")
                    .controlSize(.regular)
            } else {
                VStack(spacing: VaultTokens.Spacing.sm) {
                    if isTrashScope {
                        Button {
                            Task {
                                let result = await appState.vaultListModel.bulkRestore(
                                    accountID: account.id,
                                    cipherIDs: selectedIDs
                                )
                                clearDetailIfAffected(selectedIDs)
                                await appState.refreshRecentActiveSummaries(accountID: account.id)
                                appState.showResultToast(macBulkToast(appState: appState, action: .restored, result: result))
                            }
                        } label: {
                            Label("Restore Selected Items", systemImage: "arrow.uturn.backward")
                                .frame(maxWidth: 260)
                        }
                        .buttonStyle(.borderedProminent)

                        Button(role: .destructive) {
                            isConfirmingPermanentDelete = true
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
                                    result = await appState.vaultListModel.bulkUnarchive(
                                        accountID: account.id,
                                        cipherIDs: selectedIDs
                                    )
                                    clearDetailIfAffected(selectedIDs)
                                    appState.showResultToast(macBulkToast(appState: appState, action: .unarchived, result: result))
                                } else {
                                    result = await appState.vaultListModel.bulkArchive(
                                        accountID: account.id,
                                        cipherIDs: selectedIDs
                                    )
                                    clearDetailIfAffected(selectedIDs)
                                    appState.showResultToast(macBulkToast(appState: appState, action: .archived, result: result))
                                }
                                await appState.refreshRecentActiveSummaries(accountID: account.id)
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
                                let result = await appState.vaultListModel.bulkTrash(
                                    accountID: account.id,
                                    cipherIDs: selectedIDs
                                )
                                clearDetailIfAffected(selectedIDs)
                                await appState.refreshRecentActiveSummaries(accountID: account.id)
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
        .alert("Delete \(selectedIDs.count) Items Permanently?", isPresented: $isConfirmingPermanentDelete) {
            Button("Delete Permanently", role: .destructive) {
                let ids = selectedIDs
                Task {
                    let result = await appState.vaultListModel.bulkPermanentlyDelete(
                        accountID: account.id,
                        cipherIDs: ids
                    )
                    clearDetailIfAffected(ids)
                    await appState.refreshRecentActiveSummaries(accountID: account.id)
                    appState.showResultToast(macBulkToast(appState: appState, action: .deletedPermanently, result: result))
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("These items will be permanently destroyed and cannot be recovered.")
        }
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
                accountID: account.id,
                cipherIDs: ids,
                folderID: folderID
            )
            await appState.refreshRecentActiveSummaries(accountID: account.id)
            appState.showResultToast(macBulkToast(appState: appState, action: .moved, result: result))
        }
    }
}

private enum MacBulkToastAction {
    case moved
    case archived
    case unarchived
    case trashed
    case restored
    case deletedPermanently
}

@MainActor
private func macBulkToast(
    appState: MacAppState,
    action: MacBulkToastAction,
    result: VaultListViewModel.BulkOperationResult
) -> String {
    let ok = result.succeededCount
    let skipped = result.failedCount
    switch action {
    case .moved:
        return skipped > 0
            ? appState.localized("Moved \(ok) items (\(skipped) skipped)")
            : appState.localized("Moved \(ok) items")
    case .archived:
        return skipped > 0
            ? appState.localized("Archived \(ok) items (\(skipped) skipped)")
            : appState.localized("Archived \(ok) items")
    case .unarchived:
        return skipped > 0
            ? appState.localized("Unarchived \(ok) items (\(skipped) skipped)")
            : appState.localized("Unarchived \(ok) items")
    case .trashed:
        return skipped > 0
            ? appState.localized("Moved \(ok) items to Trash (\(skipped) skipped)")
            : appState.localized("Moved \(ok) items to Trash")
    case .restored:
        return skipped > 0
            ? appState.localized("Restored \(ok) items (\(skipped) skipped)")
            : appState.localized("Restored \(ok) items")
    case .deletedPermanently:
        return skipped > 0
            ? appState.localized("Deleted \(ok) items permanently (\(skipped) skipped)")
            : appState.localized("Deleted \(ok) items permanently")
    }
}

@MainActor
private func macRestoreToastMessage(appState: MacAppState, for summary: CipherSummary?) -> String {
    if let folderID = summary?.folderID,
       let folderName = appState.vaultListModel.folders.first(where: { $0.id == folderID })?.name {
        return appState.localized("Restored to \"\(folderName)\"")
    }
    if let name = summary?.name, !name.isEmpty {
        return appState.localized("Restored \"\(name)\"")
    }
    return appState.localized("Restored item")
}

struct EditSheetToken: Identifiable {
    let id = UUID()
    let viewModel: ItemEditViewModel
}
