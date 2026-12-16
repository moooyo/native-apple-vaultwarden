import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - Search Tab (Native Bottom Search backed directly by VaultStore)

struct IOSSearchTab: View {
    let store: VaultStore
    let detailReloadToken: Int
    @Binding var isSearchPresented: Bool
    let onPresentEdit: (IOSEditPresentation) -> Void
    let onOpenSettings: () -> Void
    let onActivity: () -> Void

    @Environment(\.platformBridge) private var platformBridge
    @State private var searchQuery = ""
    @State private var typeFilter: CipherType?
    @State private var onlyFavorites = false
    @State private var searchPath: [String] = []
    @State private var chipHapticTrigger = 0
    @State private var trashHapticTrigger = 0

    private var trimmedQuery: String {
        searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var hasActiveChipFilter: Bool {
        typeFilter != nil || onlyFavorites
    }

    private var matchingItems: [VaultItemIndex] {
        guard !trimmedQuery.isEmpty || hasActiveChipFilter else { return [] }
        return store.filteredItems(
            scope: .active,
            typeFilter: .some(typeFilter),
            folderFilter: .all,
            favoritesOnly: onlyFavorites,
            searchQuery: trimmedQuery,
            sortOrder: .nameAscending
        )
    }

    var body: some View {
        NavigationStack(path: $searchPath) {
            searchListContent
                .listStyle(.insetGrouped)
                .scrollDismissesKeyboard(.interactively)
                .navigationTitle("Search")
                .searchable(text: $searchQuery, isPresented: $isSearchPresented, prompt: Text("Search vault"))
                .toolbar {
                    ToolbarItem(placement: .topBarTrailing) {
                        IOSSettingsGearButton(action: onOpenSettings)
                    }
                }
                .vaultHaptic(.selection, trigger: chipHapticTrigger)
                .vaultHaptic(.mediumImpact, trigger: trashHapticTrigger)
                .navigationDestination(for: String.self) { cipherID in
                    IOSItemDetailHost(
                        store: store,
                        cipherID: cipherID,
                        clipboardLifetime: store.clipboardLifetime,
                        folders: store.folders,
                        reloadToken: detailReloadToken,
                        onEdit: { onPresentEdit(.edit($0, repromptPassword: $1)) },
                        onTrash: {
                            guard let item = store.item(for: cipherID) else { return }
                            trashHapticTrigger &+= 1
                            if !searchPath.isEmpty { searchPath.removeLast() }
                            store.softDelete(item: item)
                        },
                        onArchive: {
                            trashHapticTrigger &+= 1
                            if !searchPath.isEmpty { searchPath.removeLast() }
                            Task { await store.archive(id: cipherID) }
                        },
                        onToggleFavorite: {
                            Task { await store.toggleFavorite(id: cipherID) }
                        }
                    )
                }
                .onChange(of: searchQuery) { _, _ in onActivity() }
        }
    }

    private var searchListContent: some View {
        List {
            if trimmedQuery.isEmpty || hasActiveChipFilter {
                Section {
                    IOSTypeFilterStrip(
                        store: store,
                        typeFilter: $typeFilter,
                        onlyFavorites: $onlyFavorites,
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
            } else if matchingItems.isEmpty {
                Group {
                    if trimmedQuery.isEmpty { ContentUnavailableView.search }
                    else { ContentUnavailableView.search(text: searchQuery) }
                }
                .listRowBackground(Color.clear)
            } else {
                let results = matchingItems
                Section(results.count == 1 ? "1 Result" : "\(results.count) Results") {
                    ForEach(results) { item in
                        NavigationLink(value: item.id) {
                            VaultItemRow(summary: item, showUsername: store.policy.showUsernamesInList)
                        }
                        .iosVaultRowActions(
                            item: item,
                            onCopyPassword: { store.copyPassword(for: item, platform: platformBridge) },
                            onTrash: {
                                trashHapticTrigger &+= 1
                                store.softDelete(item: item)
                            },
                            onArchive: {
                                trashHapticTrigger &+= 1
                                Task { await store.archive(id: item.id) }
                            }
                        )
                    }
                }
            }
        }
    }
}
