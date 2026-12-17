import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - Folder Detail

struct IOSFolderDetailView: View {
    let store: VaultStore
    let folderID: String
    let onNewItemInFolder: () -> Void

    @State private var trashHapticTrigger = 0

    private var folder: FolderSummary? {
        store.folders.first { $0.id == folderID }
    }

    private var items: [VaultItemIndex] {
        store.items(matching: VaultQuery(
            scope: .active,
            folder: .folder(folderID),
            sortOrder: store.sortOrder
        ))
    }

    var body: some View {
        let items = items
        List(items) { item in
            NavigationLink(value: IOSVaultRoute.item(item.id)) {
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
        .listStyle(.insetGrouped)
        .vaultToastHost(coordinator: store.toastCoordinator)
        .overlay {
            if items.isEmpty {
                ContentUnavailableView {
                    Label { Text("Empty Folder", bundle: .vaultUI) } icon: { Image(systemName: "folder") }
                } description: {
                    Text("Add an item to this folder using the + button.", bundle: .vaultUI)
                }
            }
        }
        .navigationTitle(folder.map { Text(verbatim: $0.name) } ?? Text("Folder", bundle: .vaultUI))
        .navigationBarTitleDisplayMode(.large)
        .sensoryFeedback(.impact(weight: .medium), trigger: trashHapticTrigger)
        .toolbar {
            if let folder {
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Button { store.beginRenameFolder(folder) } label: {
                            Label { Text("Rename Folder", bundle: .vaultUI) } icon: { Image(systemName: "pencil") }
                        }
                        Button(role: .destructive) { store.beginDeleteFolder(folder) } label: {
                            Label { Text("Delete Folder", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                        }
                    } label: { Image(systemName: "ellipsis") }
                    .accessibilityLabel(Text("Folder Actions", bundle: .vaultUI))
                }

                ToolbarSpacer(.fixed, placement: .topBarTrailing)
            }

            ToolbarItem(placement: .topBarTrailing) {
                Button(action: onNewItemInFolder) { Image(systemName: "plus") }
                    .accessibilityLabel(Text("New Item", bundle: .vaultUI))
            }
        }
    }
}

// MARK: - Hidden Items (Archived or Trash)

struct IOSHiddenItemsView: View {
    let store: VaultStore
    let scope: VaultScope
    let onPresentEdit: (IOSEditPresentation) -> Void

    @State private var warningHapticTrigger = 0
    @State private var trashHapticTrigger = 0
    @State private var successHapticTrigger = 0

    private var primaryItems: [VaultItemIndex] {
        store.items(matching: VaultQuery(scope: scope, sortOrder: .modifiedDescending))
    }

    var body: some View {
        let isTrash = scope == .trashed
        let items = primaryItems
        List(items) { item in
            hiddenRow(item: item, isTrashed: isTrash)
        }
        .listStyle(.insetGrouped)
        .vaultToastHost(coordinator: store.toastCoordinator)
        .overlay {
            if items.isEmpty {
                ContentUnavailableView {
                    Label {
                        Text(isTrash ? "Trash Is Empty" : "No Archived Items", bundle: .vaultUI)
                    } icon: {
                        Image(systemName: isTrash ? "trash" : "archivebox")
                    }
                } description: {
                    Text(
                        isTrash
                            ? "Deleted items appear here before permanent removal."
                            : "Archived items are hidden from your main vault list and search.",
                        bundle: .vaultUI
                    )
                }
            }
        }
        .navigationTitle(Text(isTrash ? "Trash" : "Archived", bundle: .vaultUI))
        .sensoryFeedback(.warning, trigger: warningHapticTrigger)
        .sensoryFeedback(.impact(weight: .medium), trigger: trashHapticTrigger)
        .sensoryFeedback(.success, trigger: successHapticTrigger)
        .navigationDestination(for: String.self) { cipherID in
            ItemDetailScreen(
                store: store,
                cipherID: cipherID,
                dismissOnDelete: true,
                onEdit: { onPresentEdit(.edit($0, repromptPassword: $1)) }
            )
            .vaultToastHost(coordinator: store.toastCoordinator)
        }
        .toolbar {
            if isTrash && !primaryItems.isEmpty {
                ToolbarItem(placement: .topBarTrailing) {
                    Button(role: .destructive) {
                        warningHapticTrigger &+= 1
                        store.activeDialog = .emptyTrash(count: store.trashedCount)
                    } label: {
                        Text("Empty", bundle: .vaultUI)
                    }
                }
            }
        }
    }

    private func hiddenRow(item: VaultItemIndex, isTrashed: Bool) -> some View {
        let subtitle = item.hiddenSubtitle(folderNamesByID: store.folderNamesByID)
        return NavigationLink(value: item.id) {
            VaultItemRow(
                summary: item,
                showUsername: store.policy.showUsernamesInList,
                subtitleOverride: subtitle
            )
        }
        .swipeActions(edge: .leading, allowsFullSwipe: true) {
            Button {
                successHapticTrigger &+= 1
                Task {
                    if isTrashed { await store.restore(id: item.id) }
                    else { await store.unarchive(id: item.id) }
                }
            } label: {
                Label { Text(isTrashed ? "Restore" : "Unarchive", bundle: .vaultUI) } icon: { Image(systemName: "arrow.uturn.backward") }
            }
            .tint(.blue)
        }
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            if isTrashed {
                Button(role: .destructive) {
                    warningHapticTrigger &+= 1
                    store.activeDialog = .permanentDelete(item)
                } label: {
                    Label { Text("Delete", bundle: .vaultUI) } icon: { Image(systemName: "trash.slash") }
                }
            } else {
                Button(role: .destructive) {
                    trashHapticTrigger &+= 1
                    store.softDelete(item: item)
                } label: {
                    Label { Text("Trash", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                }
            }
        }
        .contextMenu {
            Button {
                successHapticTrigger &+= 1
                Task {
                    if isTrashed { await store.restore(id: item.id) }
                    else { await store.unarchive(id: item.id) }
                }
            } label: {
                Label { Text(isTrashed ? "Restore" : "Unarchive", bundle: .vaultUI) } icon: { Image(systemName: "arrow.uturn.backward") }
            }
            if isTrashed {
                Button(role: .destructive) {
                    warningHapticTrigger &+= 1
                    store.activeDialog = .permanentDelete(item)
                } label: {
                    Label { Text("Delete Permanently", bundle: .vaultUI) } icon: { Image(systemName: "trash.slash") }
                }
            } else {
                Button(role: .destructive) {
                    trashHapticTrigger &+= 1
                    store.softDelete(item: item)
                } label: {
                    Label { Text("Move to Trash", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                }
            }
        }
    }
}
