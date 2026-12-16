import SwiftUI
import VaultCore
import VaultPrimitives
import VaultUI

// MARK: - Search Tab (Native Bottom Search)

struct IOSSearchTab: View {
    let session: VaultSession
    let store: VaultStore
    let account: AccountInfo
    let settingsModel: SettingsViewModel
    @Bindable var searchModel: VaultListViewModel
    let vaultListModel: VaultListViewModel
    let commandCoordinator: WorkspaceCommandCoordinator
    @Binding var isSearchPresented: Bool
    let onOpenSettings: () -> Void
    let onActivity: () -> Void

    @Environment(\.locale) private var locale
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.vaultToastCoordinator) private var toastCoordinator
    @State private var searchPath: [String] = []
    @State private var editPresentation: IOSEditPresentation?
    @State private var chipHapticTrigger = 0
    @State private var trashHapticTrigger = 0
    @State private var detailReloadToken = 0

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
                        onEdit: { editPresentation = .edit($0, repromptPassword: $1) },
                        onTrash: {
                            trashHapticTrigger &+= 1
                            if !searchPath.isEmpty { searchPath.removeLast() }
                            Task { try? await vaultListModel.softDeleteCipher(cipherID: cipherID) }
                        },
                        onArchive: {
                            trashHapticTrigger &+= 1
                            if !searchPath.isEmpty { searchPath.removeLast() }
                            Task { _ = try? await vaultListModel.archiveCipher(cipherID: cipherID) }
                        },
                        onToggleFavorite: {
                            Task { _ = try? await vaultListModel.toggleFavorite(cipherID: cipherID) }
                        }
                    )
                }
                .onChange(of: searchModel.searchQuery) { _, _ in onActivity() }
                .sheet(item: $editPresentation) { presentation in
                    IOSItemEditHost(
                        session: session,
                        accountID: account.id,
                        folders: vaultListModel.folders,
                        presentation: presentation,
                        onSaved: { _ in
                            editPresentation = nil
                            detailReloadToken &+= 1
                            Task { await store.refreshVaultProjections() }
                        },
                        onCancel: { editPresentation = nil }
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
                    IOSTypeFilterStrip(vaultListModel: searchModel) {
                        chipHapticTrigger &+= 1
                        onActivity()
                    }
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
                ProgressView().frame(maxWidth: .infinity)
            } else if let error = searchModel.errorMessage, searchModel.items.isEmpty {
                ErrorBannerView(message: error) {
                    onActivity()
                    Task { await searchModel.reload() }
                }
                .listRowBackground(Color.clear)
            } else if searchModel.items.isEmpty {
                Group {
                    if trimmedQuery.isEmpty { ContentUnavailableView.search }
                    else { ContentUnavailableView.search(text: searchModel.searchQuery) }
                }
                .listRowBackground(Color.clear)
            } else {
                let count = searchModel.items.count
                Section(count == 1 ? "1 Result" : "\(count) Results") {
                    ForEach(searchModel.items) { summary in
                        NavigationLink(value: summary.id) {
                            VaultItemRow(summary: summary, showUsername: settingsModel.showUsernamesInList)
                        }
                        .iosVaultRowActions(
                            summary: summary,
                            onCopyPassword: {
                                IOSVaultRowHelper.copyPassword(
                                    summary: summary,
                                    session: session,
                                    platformBridge: platformBridge,
                                    clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                                    commandCoordinator: commandCoordinator,
                                    toastCoordinator: toastCoordinator,
                                    locale: locale
                                )
                            },
                            onTrash: {
                                trashHapticTrigger &+= 1
                                Task { try? await vaultListModel.softDeleteCipher(cipherID: summary.id) }
                            },
                            onArchive: {
                                trashHapticTrigger &+= 1
                                Task { _ = try? await vaultListModel.archiveCipher(cipherID: summary.id) }
                            }
                        )
                    }
                }
            }
        }
    }
}
