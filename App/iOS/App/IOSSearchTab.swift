import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - Search Tab (Native Bottom Search backed directly by VaultStore)

struct IOSSearchTab: View {
    let store: VaultStore
    let onPresentEdit: (IOSEditPresentation) -> Void
    let onOpenSettings: () -> Void
    let onActivity: () -> Void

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
        return store.items(matching: VaultQuery(
            scope: .active,
            type: typeFilter,
            folder: .all,
            favoritesOnly: onlyFavorites,
            searchQuery: trimmedQuery,
            sortOrder: .nameAscending
        ))
    }

    var body: some View {
        NavigationStack(path: $searchPath) {
            searchListContent
                .listStyle(.insetGrouped)
                .vaultToastHost(coordinator: store.toastCoordinator)
                .scrollDismissesKeyboard(.interactively)
                .navigationTitle(Text("Search", bundle: .vaultUI))
                .searchable(text: $searchQuery, prompt: Text("Search vault", bundle: .vaultUI))
                .toolbar {
                    ToolbarItem(placement: .topBarTrailing) {
                        IOSSettingsGearButton(action: onOpenSettings)
                    }
                }
                .sensoryFeedback(.selection, trigger: chipHapticTrigger)
                .sensoryFeedback(.impact(weight: .medium), trigger: trashHapticTrigger)
                .navigationDestination(for: String.self) { cipherID in
                    ItemDetailScreen(
                        store: store,
                        cipherID: cipherID,
                        dismissOnDelete: true,
                        onEdit: { onPresentEdit(.edit($0, repromptPassword: $1)) }
                    )
                    .vaultToastHost(coordinator: store.toastCoordinator)
                }
                .onChange(of: searchQuery) { _, _ in onActivity() }
        }
    }

    private var searchListContent: some View {
        let results = matchingItems
        return List {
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

            if !results.isEmpty {
                Section {
                    ForEach(results) { item in
                        NavigationLink(value: item.id) {
                            VaultItemRow(summary: item, showUsername: store.policy.showUsernamesInList)
                        }
                        .iosVaultRowActions(
                            item: item,
                            onCopyPassword: { store.copyPassword(for: item) },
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
                } header: {
                    if results.count == 1 {
                        Text("1 Result", bundle: .vaultUI)
                    } else {
                        Text("\(results.count) Results", bundle: .vaultUI)
                    }
                }
            }
        }
        .overlay {
            if trimmedQuery.isEmpty && !hasActiveChipFilter {
                ContentUnavailableView {
                    Label { Text("Search Vault", bundle: .vaultUI) } icon: { Image(systemName: "magnifyingglass") }
                } description: {
                    Text("Search by item name, username, or website.", bundle: .vaultUI)
                }
                .allowsHitTesting(false)
            } else if results.isEmpty {
                Group {
                    if trimmedQuery.isEmpty { ContentUnavailableView.search }
                    else { ContentUnavailableView.search(text: searchQuery) }
                }
                .allowsHitTesting(false)
            }
        }
    }
}
