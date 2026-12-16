import SwiftUI
import VaultCore
import VaultPrimitives
import VaultUI

// MARK: - Search Tab (Native Bottom Search)

struct IOSSearchTab: View {
    let session: VaultSession
    let store: VaultStore
    let account: AccountInfo
    let sessionModel: AppSessionViewModel
    let settingsModel: SettingsViewModel
    @Bindable var searchModel: VaultListViewModel
    let vaultListModel: VaultListViewModel
    let commandCoordinator: WorkspaceCommandCoordinator
    @Binding var isSearchPresented: Bool
    var onBrowseVault: (() -> Void)? = nil
    let onOpenSettings: () -> Void
    let onActivity: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.locale) private var locale
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.vaultToastCoordinator) private var toastCoordinator
    @State private var searchPath: [String] = []
    @State private var editPresentation: IOSEditPresentation?
    @State private var chipHapticTrigger: Int = 0
    @State private var trashHapticTrigger: Int = 0
    @State private var detailReloadToken: Int = 0

    private var searchKey: String {
        let typePart = searchModel.typeFilter.map { String($0.rawValue) } ?? "all"
        return "\(account.id)|\(store.vaultRevision)|\(searchModel.searchQuery)|\(typePart)|\(searchModel.onlyFavorites)|\(searchModel.onlyWithTOTP)"
    }

    var body: some View {
        NavigationStack(path: $searchPath) {
            searchListContent
            .listStyle(.insetGrouped)
            .scrollDismissesKeyboard(.interactively)
            .navigationTitle("Search")
            .searchable(text: $searchModel.searchQuery, isPresented: $isSearchPresented, prompt: Text("Search vault"))
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    IOSSettingsGearButton(action: onOpenSettings)
                }
            }
            .vaultHaptic(.selection, trigger: chipHapticTrigger)
            .vaultHaptic(.mediumImpact, trigger: trashHapticTrigger)
            .navigationDestination(for: String.self) { cipherID in
                IOSItemDetailHost(
                    session: session,
                    accountID: account.id,
                    cipherID: cipherID,
                    clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                    folders: vaultListModel.folders,
                    reloadToken: detailReloadToken,
                    onEdit: { cipher, repromptPassword in
                        editPresentation = .edit(cipher, repromptPassword: repromptPassword)
                    },
                    onTrash: {
                        trashHapticTrigger &+= 1
                        if !searchPath.isEmpty {
                            searchPath.removeLast()
                        }
                        Task {
                            try? await vaultListModel.softDeleteCipher(cipherID: cipherID)
                        }
                    },
                    onArchive: {
                        trashHapticTrigger &+= 1
                        if !searchPath.isEmpty {
                            searchPath.removeLast()
                        }
                        Task {
                            _ = try? await vaultListModel.archiveCipher(cipherID: cipherID)
                        }
                    },
                    onToggleFavorite: {
                        Task {
                            _ = try? await vaultListModel.toggleFavorite(cipherID: cipherID)
                        }
                    }
                )
            }
            .task(id: searchKey) {
                onActivity()
                let trimmed = searchModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    try? await Task.sleep(for: .milliseconds(80))
                    guard !Task.isCancelled else { return }
                }
                await searchModel.reload()
            }
            .sheet(item: $editPresentation) { presentation in
                IOSItemEditHost(
                    session: session,
                    accountID: account.id,
                    folders: vaultListModel.folders,
                    presentation: presentation,
                    onSaved: { _ in
                        editPresentation = nil
                        detailReloadToken &+= 1
                        Task {
                            await store.refreshVaultProjections()
                            await searchModel.reload()
                        }
                    },
                    onCancel: {
                        editPresentation = nil
                    }
                )
                .presentationSizing(.form)
            }
        }
    }

    private var searchListContent: some View {
        let trimmedQuery = searchModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        let hasActiveChipFilter = searchModel.typeFilter != nil || searchModel.onlyFavorites || searchModel.onlyWithTOTP

        return List {
            if trimmedQuery.isEmpty || hasActiveChipFilter {
                Section {
                    IOSTypeFilterStrip(
                        vaultListModel: searchModel,
                        onChipChanged: {
                            chipHapticTrigger &+= 1
                            onActivity()
                        }
                    )
                    .listRowInsets(EdgeInsets(top: 6, leading: 0, bottom: 6, trailing: 0))
                    .listRowBackground(Color.clear)
                }
            }

            if trimmedQuery.isEmpty && !hasActiveChipFilter {
                ContentUnavailableView(
                    "Search Vault",
                    systemImage: "magnifyingglass",
                    description: Text("Search by item name, username, or website.")
                )
                .listRowBackground(Color.clear)
            } else if searchModel.isLoading && searchModel.items.isEmpty {
                ProgressView()
                    .frame(maxWidth: .infinity, alignment: .center)
            } else if let error = searchModel.errorMessage, searchModel.items.isEmpty {
                ErrorBannerView(message: error) {
                    onActivity()
                    Task {
                        await searchModel.reload()
                    }
                }
                .listRowBackground(Color.clear)
            } else if searchModel.items.isEmpty {
                Group {
                    if trimmedQuery.isEmpty {
                        ContentUnavailableView.search
                    } else {
                        ContentUnavailableView.search(text: searchModel.searchQuery)
                    }
                }
                .listRowBackground(Color.clear)
            } else {
                let count = searchModel.items.count
                Section(count == 1 ? "1 Result" : "\(count) Results") {
                    ForEach(searchModel.items) { summary in
                        NavigationLink(value: summary.id) {
                            VaultItemRow(
                                summary: summary,
                                showUsername: settingsModel.showUsernamesInList
                            )
                        }
                        .swipeActions(edge: .leading, allowsFullSwipe: true) {
                            if summary.type == .login {
                                Button {
                                    copyPasswordFromSearch(summary)
                                } label: {
                                    Label("Copy Password", systemImage: "key.fill")
                                }
                                .tint(.blue)
                            }
                        }
                        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                            Button(role: .destructive) {
                                trashHapticTrigger &+= 1
                                Task {
                                    try? await vaultListModel.softDeleteCipher(cipherID: summary.id)
                                }
                            } label: {
                                Label("Trash", systemImage: "trash")
                            }

                            Button {
                                trashHapticTrigger &+= 1
                                Task {
                                    _ = try? await vaultListModel.archiveCipher(cipherID: summary.id)
                                }
                            } label: {
                                Label("Archive", systemImage: "archivebox")
                            }
                            .tint(.orange)
                        }
                        .contextMenu {
                            if summary.type == .login {
                                Button {
                                    copyPasswordFromSearch(summary)
                                } label: {
                                    Label("Copy Password", systemImage: "key.fill")
                                }
                            }
                            Button(role: .destructive) {
                                trashHapticTrigger &+= 1
                                Task {
                                    try? await vaultListModel.softDeleteCipher(cipherID: summary.id)
                                }
                            } label: {
                                Label("Move to Trash", systemImage: "trash")
                            }
                            Button {
                                trashHapticTrigger &+= 1
                                Task {
                                    _ = try? await vaultListModel.archiveCipher(cipherID: summary.id)
                                }
                            } label: {
                                Label("Archive", systemImage: "archivebox")
                            }
                        }
                    }
                }
            }
        }
    }

    private func copyPasswordFromSearch(_ summary: CipherSummary) {
        let toast = IOSLocalized.text("Copied password", locale: locale)
        if summary.reprompt != 0 {
            commandCoordinator.pendingRepromptAction = .copySecret(
                cipherID: summary.id,
                field: .password,
                toastMessage: toast
            )
            return
        }
        Task {
            if let detail = try? await session.cipherDetail(id: summary.id),
               let password = detail.login?.password, !password.isEmpty {
                platformBridge.copySecret(password, lifetime: settingsModel.clipboardLifetime.timeInterval)
                await session.recordItemUse(id: summary.id)
                toastCoordinator?.show(message:toast)
            }
        }
    }
}
