import SwiftUI
import VaultCoreAPI
import VaultProtocol
import VaultSharedUI
import VaultViewModels

// MARK: List Column (§7.4 — no Sync button in toolbar)

struct MacVaultListColumnView: View {
    let appState: MacAppState
    let account: AccountInfo
    @Binding var isConfirmingEmptyTrash: Bool
    @Binding var pendingPermanentDeleteID: String?

    var body: some View {
        @Bindable var vaultListModel = appState.vaultListModel
        let folderNamesByID: [String: String] = appState.sidebarSelection == .trash
            ? Dictionary(uniqueKeysWithValues: vaultListModel.folders.map { ($0.id, $0.name) })
            : [:]

        return List(selection: Binding(
            get: { vaultListModel.selectedCipherID },
            set: { newID in
                vaultListModel.selectedCipherID = newID
                if newID != nil, appState.sidebarSelection?.isWorkspaceOnly == true {
                    appState.sidebarSelection = .allItems
                }
            }
        )) {
            ForEach(vaultListModel.summaries) { summary in
                VaultItemRow(
                    summary: summary,
                    showUsername: appState.settingsModel.showUsernamesInList,
                    showWebsiteIcons: appState.settingsModel.showWebsiteIcons,
                    subtitleOverride: trashSubtitle(for: summary, folderNamesByID: folderNamesByID)
                )
                    .tag(summary.id)
                    .contextMenu {
                        rowContextMenu(for: summary)
                    }
            }
        }
        .listStyle(.inset)
        .overlay {
            if (vaultListModel.isLoading || appState.syncModel.isSyncing) && vaultListModel.summaries.isEmpty {
                ProgressView(appState.syncModel.isSyncing ? "Syncing vault…" : "Loading items…")
            } else if vaultListModel.summaries.isEmpty {
                ContentUnavailableView(
                    vaultListModel.searchQuery.isEmpty ? LocalizedStringKey("No Items") : LocalizedStringKey("No Matching Items"),
                    systemImage: vaultListModel.searchQuery.isEmpty ? "tray" : "magnifyingglass",
                    description: Text(
                        vaultListModel.searchQuery.isEmpty
                            ? LocalizedStringKey("Create a new item or sync your vault to see items here.")
                            : LocalizedStringKey("Try a different search term or clear your filter.")
                    )
                )
            }
        }
        .navigationTitle(listColumnTitle)
        .toolbar {
            if appState.sidebarSelection == .trash {
                ToolbarItemGroup(placement: .primaryAction) {
                    Text("\(vaultListModel.summaries.count) items")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 4)

                    Button(role: .destructive) {
                        isConfirmingEmptyTrash = true
                    } label: {
                        Text("Empty Trash…")
                    }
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

    private func trashSubtitle(for summary: CipherSummary, folderNamesByID: [String: String]) -> String? {
        guard summary.isTrashed else { return nil }
        let effectiveDate = summary.deletedDate ?? summary.revisionDate
        let activeLocale = appState.localeOverride ?? .current
        let dateText = effectiveDate.formatted(.dateTime.month(.abbreviated).day().locale(activeLocale))
        if let folderID = summary.folderID,
           let folderName = folderNamesByID[folderID] {
            return appState.localized("Deleted \(dateText) · Was in \(folderName)")
        }
        return appState.localized("Deleted \(dateText)")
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
            if summary.type == .login {
                Button("Copy Password") {
                    Task {
                        if let secret = try? await appState.core.revealSecret(
                            accountID: account.id,
                            cipherID: summary.id,
                            field: .password
                        ) {
                            appState.platformBridge.copySecret(
                                secret,
                                lifetime: appState.settingsModel.clipboardLifetime.timeInterval
                            )
                            appState.showResultToast(appState.localized("Copied password"))
                        }
                    }
                }
            }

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
                accountID: account.id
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
                        appState.beginEditing(cipher: cipher)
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
                    onSaveInPlace: { patch in
                        _ = try await appState.core.patchCipher(
                            accountID: account.id,
                            patch: patch
                        )
                        await appState.vaultListModel.load(accountID: account.id)
                        await appState.refreshRecentActiveSummaries(accountID: account.id)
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
