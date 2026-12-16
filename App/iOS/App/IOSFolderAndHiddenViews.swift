import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - Folder Detail

struct IOSFolderDetailView: View {
    let store: VaultStore
    let folderID: String
    let onCopyPassword: (VaultItemIndex) -> Void
    let onNewItemInFolder: () -> Void
    let onRenameFolder: (FolderSummary) -> Void
    let onDeleteFolder: (FolderSummary) -> Void

    @State private var trashHapticTrigger = 0

    private var folder: FolderSummary? {
        store.folders.first { $0.id == folderID }
    }

    private var items: [VaultItemIndex] {
        store.filteredItems(
            scope: .active,
            typeFilter: .some(nil),
            folderFilter: .folder(folderID),
            favoritesOnly: false,
            searchQuery: ""
        )
    }

    var body: some View {
        List {
            if items.isEmpty {
                ContentUnavailableView(
                    "Empty Folder",
                    systemImage: "folder",
                    description: Text("Add an item to this folder using the + button.")
                )
                .listRowBackground(Color.clear)
            } else {
                ForEach(items) { item in
                    NavigationLink(value: IOSVaultRoute.item(item.id)) {
                        VaultItemRow(summary: item, showUsername: store.policy.showUsernamesInList)
                    }
                    .iosVaultRowActions(
                        item: item,
                        onCopyPassword: { onCopyPassword(item) },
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
        .listStyle(.insetGrouped)
        .navigationTitle(folder.map { Text(verbatim: $0.name) } ?? Text("Folder"))
        .navigationBarTitleDisplayMode(.large)
        .vaultHaptic(.mediumImpact, trigger: trashHapticTrigger)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                if let folder {
                    Menu {
                        Button { onRenameFolder(folder) } label: { Label("Rename Folder", systemImage: "pencil") }
                        Button(role: .destructive) { onDeleteFolder(folder) } label: { Label("Delete Folder", systemImage: "trash") }
                    } label: { Image(systemName: "ellipsis") }
                    .accessibilityLabel("Folder Actions")
                }
                Button(action: onNewItemInFolder) { Image(systemName: "plus") }
                    .accessibilityLabel("New Item")
            }
        }
    }
}

// MARK: - Hidden Items (Archived & Trash)

struct IOSHiddenItemsView: View {
    let store: VaultStore
    let scope: VaultScope
    var includeArchivedSection: Bool = false
    let clipboardLifetime: TimeInterval?
    let showUsername: Bool
    let detailReloadToken: Int
    let onPresentEdit: (IOSEditPresentation) -> Void
    var onSelectCipher: ((String) -> Void)? = nil

    @Environment(\.locale) private var locale
    @State private var warningHapticTrigger = 0
    @State private var trashHapticTrigger = 0
    @State private var successHapticTrigger = 0

    private var primaryItems: [VaultItemIndex] {
        store.allItems
            .filter { scope == .trashed ? $0.isTrashed : $0.isArchived }
            .sorted { $0.revisionDate > $1.revisionDate }
    }

    private var archivedItems: [VaultItemIndex] {
        store.allItems
            .filter(\.isArchived)
            .sorted { $0.revisionDate > $1.revisionDate }
    }

    var body: some View {
        List {
            if includeArchivedSection {
                hiddenSection(title: "Trash", emptyText: "Trash is empty", isTrashed: true, items: primaryItems)
                hiddenSection(title: "Archived", emptyText: "No archived items", isTrashed: false, items: archivedItems)
            } else if primaryItems.isEmpty {
                ContentUnavailableView(
                    scope == .trashed ? "Trash Is Empty" : "No Archived Items",
                    systemImage: scope == .trashed ? "trash" : "archivebox",
                    description: Text(
                        scope == .trashed
                            ? "Deleted items appear here before permanent removal."
                            : "Archived items are hidden from your main vault list and search."
                    )
                )
                .listRowBackground(Color.clear)
            } else {
                ForEach(primaryItems) { hiddenRow(item: $0, isTrashed: scope == .trashed) }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(includeArchivedSection ? "Trash & Archive" : (scope == .trashed ? "Trash" : "Archived"))
        .vaultHaptic(.warning, trigger: warningHapticTrigger)
        .vaultHaptic(.mediumImpact, trigger: trashHapticTrigger)
        .vaultHaptic(.success, trigger: successHapticTrigger)
        .navigationDestination(for: String.self) { cipherID in
            hiddenDetailDestination(cipherID: cipherID)
        }
        .toolbar {
            if (scope == .trashed || includeArchivedSection) && !primaryItems.isEmpty {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Empty", role: .destructive) {
                        warningHapticTrigger &+= 1
                        store.activeDialog = .emptyTrash(count: store.trashedCount)
                    }
                }
            }
        }
    }

    private func hiddenSection(
        title: LocalizedStringKey,
        emptyText: LocalizedStringKey,
        isTrashed: Bool,
        items: [VaultItemIndex]
    ) -> some View {
        Section(title) {
            if items.isEmpty {
                Text(emptyText).font(VaultTokens.Typography.subheadline).foregroundStyle(.secondary)
            } else {
                ForEach(items) { hiddenRow(item: $0, isTrashed: isTrashed) }
            }
        }
    }

    private func hiddenDetailDestination(cipherID: String) -> some View {
        let targetItem = store.item(for: cipherID)
        let isTrashedItem = targetItem?.isTrashed == true

        return IOSDismissibleDetailWrapper(dismissTrigger: targetItem == nil ? 1 : 0) { dismiss in
            IOSItemDetailHost(
                store: store,
                cipherID: cipherID,
                clipboardLifetime: clipboardLifetime,
                folders: store.folders,
                reloadToken: detailReloadToken,
                onEdit: { onPresentEdit(.edit($0, repromptPassword: $1)) },
                onTrash: {
                    guard let targetItem else { return }
                    dismiss()
                    trashHapticTrigger &+= 1
                    store.softDelete(item: targetItem)
                },
                onArchive: {
                    dismiss()
                    if !isTrashedItem {
                        successHapticTrigger &+= 1
                        Task { await store.unarchive(id: cipherID) }
                    }
                },
                onToggleFavorite: nil,
                onRestore: isTrashedItem ? {
                    dismiss()
                    successHapticTrigger &+= 1
                    Task { await store.restore(id: cipherID) }
                } : nil,
                onDeletePermanently: isTrashedItem ? {
                    if let targetItem {
                        warningHapticTrigger &+= 1
                        store.activeDialog = .permanentDelete(targetItem)
                    }
                } : nil
            )
        }
    }

    @ViewBuilder
    private func hiddenRow(item: VaultItemIndex, isTrashed: Bool) -> some View {
        let folderNamesByID = Dictionary(uniqueKeysWithValues: store.folders.map { ($0.id, $0.name) })
        let row = VaultItemRow(
            summary: item,
            showUsername: showUsername,
            subtitleOverride: VaultFeedbackFormatter.hiddenSubtitle(for: item, folderNamesByID: folderNamesByID, locale: locale)
        )
        Group {
            if let onSelectCipher {
                Button { onSelectCipher(item.id) } label: { row }.tint(.primary)
            } else {
                NavigationLink(value: item.id) { row }
            }
        }
        .swipeActions(edge: .leading, allowsFullSwipe: true) {
            Button {
                successHapticTrigger &+= 1
                Task {
                    if isTrashed { await store.restore(id: item.id) }
                    else { await store.unarchive(id: item.id) }
                }
            } label: {
                Label(isTrashed ? "Restore" : "Unarchive", systemImage: "arrow.uturn.backward")
            }
            .tint(.blue)
        }
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            if isTrashed {
                Button(role: .destructive) {
                    warningHapticTrigger &+= 1
                    store.activeDialog = .permanentDelete(item)
                } label: { Label("Delete", systemImage: "trash.slash") }
            } else {
                Button(role: .destructive) {
                    trashHapticTrigger &+= 1
                    store.softDelete(item: item)
                } label: { Label("Trash", systemImage: "trash") }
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
                Label(isTrashed ? "Restore" : "Unarchive", systemImage: "arrow.uturn.backward")
            }
            if isTrashed {
                Button(role: .destructive) {
                    warningHapticTrigger &+= 1
                    store.activeDialog = .permanentDelete(item)
                } label: { Label("Delete Permanently", systemImage: "trash.slash") }
            } else {
                Button(role: .destructive) {
                    trashHapticTrigger &+= 1
                    store.softDelete(item: item)
                } label: { Label("Move to Trash", systemImage: "trash") }
            }
        }
    }
}
