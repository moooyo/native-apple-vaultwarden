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

        return List(selection: Binding(
            get: { vaultListModel.selectedCipherID },
            set: { newID in
                vaultListModel.selectedCipherID = newID
            }
        )) {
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
                        rowContextMenu(for: summary)
                    }
            }
        }
        .listStyle(.inset)
        .overlay {
            if (vaultListModel.isLoading || appState.syncModel.isSyncing) && vaultListModel.summaries.isEmpty {
                ProgressView(appState.syncModel.isSyncing ? "Syncing vault…" : "Loading items…")
            } else if let error = vaultListModel.errorMessage, vaultListModel.summaries.isEmpty {
                VStack(spacing: VaultTokens.Spacing.md) {
                    ErrorBannerView(message: error) {
                        Task { await vaultListModel.load(accountID: account.id) }
                    }
                }
                .padding(VaultTokens.Spacing.lg)
            } else if vaultListModel.summaries.isEmpty {
                let empty = emptyStateContent(isSearching: !vaultListModel.searchQuery.isEmpty)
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
                    Text("\(max(vaultListModel.totalMatchedCount, vaultListModel.summaries.count)) items")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 4)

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
            if let selectedID = appState.vaultListModel.selectedCipherID {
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
