import SwiftUI
import VaultCoreAPI
import VaultUI
import VaultPrimitives

// MARK: - Search Tab (Native Bottom Search)

struct IOSSearchTab: View {
    let core: any VaultCoreServicing
    let account: AccountInfo
    let sessionModel: AppSessionViewModel
    let settingsModel: SettingsViewModel
    @Bindable var searchModel: VaultListViewModel
    let vaultListModel: VaultListViewModel
    @Binding var isSearchPresented: Bool
    var onBrowseVault: (() -> Void)? = nil
    let onOpenSettings: () -> Void
    let onActivity: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.locale) private var locale
    @Environment(\.vaultToastCoordinator) private var toastCoordinator
    @State private var searchPath: [String] = []
    @State private var editPresentation: IOSEditPresentation?
    @State private var chipHapticTrigger: Int = 0
    @State private var copyHapticTrigger: Int = 0
    @State private var trashHapticTrigger: Int = 0
    @State private var detailReloadToken: Int = 0
    @State private var lastLoadedSearchRevision: UInt64?

    private var searchKey: String {
        let typePart = searchModel.typeFilter.map { String($0.rawValue) } ?? "all"
        return "\(account.id)|\(searchModel.searchQuery)|\(typePart)|\(searchModel.favoritesOnly)|\(searchModel.codesOnly)|\(sessionModel.vaultChangeRevision)"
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
            .vaultHaptic(.lightImpact, trigger: copyHapticTrigger)
            .vaultHaptic(.mediumImpact, trigger: trashHapticTrigger)
            .navigationDestination(for: String.self) { cipherID in
                IOSItemDetailHost(
                    core: core,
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
                            try? await vaultListModel.trashCipher(accountID: account.id, cipherID: cipherID)
                            await searchModel.search(accountID: account.id)
                        }
                    },
                    onArchive: {
                        trashHapticTrigger &+= 1
                        if !searchPath.isEmpty {
                            searchPath.removeLast()
                        }
                        Task {
                            try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: cipherID)
                            await searchModel.search(accountID: account.id)
                        }
                    },
                    onToggleFavorite: {
                        Task {
                            try? await vaultListModel.toggleFavorite(accountID: account.id, cipherID: cipherID)
                            await searchModel.search(accountID: account.id)
                        }
                    }
                )
            }
            .task(id: account.id) {
                lastLoadedSearchRevision = sessionModel.vaultChangeRevision
                await searchModel.load(accountID: account.id)
            }
            .task(id: searchKey) {
                onActivity()
                let trimmed = searchModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty && searchModel.typeFilter == nil && !searchModel.favoritesOnly && !searchModel.codesOnly {
                    if lastLoadedSearchRevision != sessionModel.vaultChangeRevision {
                        lastLoadedSearchRevision = sessionModel.vaultChangeRevision
                        await searchModel.load(accountID: account.id)
                    } else {
                        await searchModel.restoreCachedSnapshotIfAvailable(accountID: account.id)
                    }
                    return
                }
                if !trimmed.isEmpty {
                    try? await Task.sleep(for: .milliseconds(120))
                    guard !Task.isCancelled else { return }
                }
                await searchModel.search(accountID: account.id)
            }
            .sheet(item: $editPresentation) { presentation in
                IOSItemEditHost(
                    core: core,
                    accountID: account.id,
                    folders: vaultListModel.folders,
                    presentation: presentation,
                    onSaved: { _ in
                        editPresentation = nil
                        detailReloadToken &+= 1
                        Task {
                            await searchModel.search(accountID: account.id)
                            await vaultListModel.load(accountID: account.id)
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
        let hasActiveChipFilter = searchModel.typeFilter != nil || searchModel.favoritesOnly || searchModel.codesOnly

        return List {
            // Keep type filter chips visible whenever a chip filter is active so active filters are never silently hidden.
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

            if searchModel.searchIndexStatus != .ready && !searchModel.isSearchDeferred {
                Section {
                    SearchRecoveryStatusBanner(
                        status: searchModel.searchIndexStatus,
                        isRetrying: searchModel.isRetryingSearchIndex,
                        showTemporaryOrderNote: hasActiveChipFilter,
                        onRetry: {
                            onActivity()
                            Task {
                                await searchModel.retrySearchIndex(accountID: account.id)
                            }
                        }
                    )
                    .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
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
            } else if searchModel.isLoading && searchModel.summaries.isEmpty {
                ProgressView()
                    .frame(maxWidth: .infinity, alignment: .center)
            } else if searchModel.isSearchDeferred {
                DeferredSearchStateView(
                    status: searchModel.searchIndexStatus,
                    query: trimmedQuery,
                    isRetrying: searchModel.isRetryingSearchIndex,
                    onClearSearch: {
                        onActivity()
                        searchModel.searchQuery = ""
                        if !hasActiveChipFilter {
                            isSearchPresented = false
                            onBrowseVault?()
                        }
                    },
                    onRetry: {
                        onActivity()
                        Task {
                            await searchModel.retrySearchIndex(accountID: account.id)
                        }
                    }
                )
                .listRowBackground(Color.clear)
            } else if let error = searchModel.errorMessage, searchModel.summaries.isEmpty {
                ErrorBannerView(message: error) {
                    onActivity()
                    Task {
                        await searchModel.search(accountID: account.id)
                    }
                }
                .listRowBackground(Color.clear)
            } else if searchModel.summaries.isEmpty {
                Group {
                    if trimmedQuery.isEmpty {
                        ContentUnavailableView.search
                    } else {
                        ContentUnavailableView.search(text: searchModel.searchQuery)
                    }
                }
                .listRowBackground(Color.clear)
            } else {
                let count = searchModel.summaries.count
                Section(count == 1 ? "1 Result" : "\(count) Results") {
                    ForEach(searchModel.summaries) { summary in
                        NavigationLink(value: summary.id) {
                            VaultItemRow(
                                summary: summary,
                                showUsername: settingsModel.showUsernamesInList,
                                showWebsiteIcons: settingsModel.showWebsiteIcons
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
                                    try? await vaultListModel.trashCipher(accountID: account.id, cipherID: summary.id)
                                    await searchModel.search(accountID: account.id)
                                }
                            } label: {
                                Label("Trash", systemImage: "trash")
                            }

                            Button {
                                trashHapticTrigger &+= 1
                                Task {
                                    try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: summary.id)
                                    await searchModel.search(accountID: account.id)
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
                                    try? await vaultListModel.trashCipher(accountID: account.id, cipherID: summary.id)
                                    await searchModel.search(accountID: account.id)
                                }
                            } label: {
                                Label("Move to Trash", systemImage: "trash")
                            }
                            Button {
                                trashHapticTrigger &+= 1
                                Task {
                                    try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: summary.id)
                                    await searchModel.search(accountID: account.id)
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
        Task {
            if let secret = try? await core.revealSecret(
                accountID: account.id,
                cipherID: summary.id,
                field: .password
            ) {
                platformBridge.copySecret(secret, lifetime: settingsModel.clipboardLifetime.timeInterval)
                try? await core.recordUse(accountID: account.id, cipherID: summary.id, context: "search.swipe")
                copyHapticTrigger &+= 1
                showSearchToast(IOSLocalized.text("Copied password", locale: locale))
            }
        }
    }

    private func showSearchToast(_ message: String) {
        vaultListModel.dismissUndoBanner()
        toastCoordinator?.show(message: message, duration: VaultMotion.resultToastDuration)
    }
}
