import SwiftUI
import VaultBase
import VaultCore
import VaultUI

/// Folder detail view supporting both named folders and "No Folder" (`folderID == nil`).
/// Aligned with `iPhone-Folder.dc.html`: actions and `+` New Item share a single grouped glass capsule.
struct IOSFolderDetailView: View {
    @Environment(\.dismiss) private var dismiss

    let store: VaultStore
    let folderID: String?
    let onPresentEdit: (IOSEditPresentation) -> Void
    let onActivity: () -> Void

    private var folder: FolderSummary? {
        guard let folderID else { return nil }
        return store.folders.first(where: { $0.id == folderID })
    }

    private var items: [VaultItemIndex] {
        let filter: VaultFolderFilter = folderID.map { .folder($0) } ?? .unfiled
        return store.items(matching: VaultQuery(scope: .active, folder: filter, sortOrder: store.sortOrder))
    }

    var body: some View {
        let folderItems = items

        List {
            if folderItems.isEmpty {
                Text("No items in this folder", bundle: .vaultUI)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(folderItems) { item in
                    NavigationLink(value: IOSVaultRoute.item(item.id)) {
                        VaultItemRow(
                            summary: item,
                            showUsername: store.policy.showUsernamesInList,
                            showWebsiteIcons: store.policy.showWebsiteIcons
                        )
                        .equatable()
                    }
                    .swipeActions(edge: .leading, allowsFullSwipe: true) {
                        if item.hasPassword {
                            Button {
                                onActivity()
                                store.copyPassword(for: item)
                            } label: {
                                Label { Text("Copy Password", bundle: .vaultUI) } icon: { Image(systemName: "key.fill") }
                            }
                            .tint(.blue)
                        }
                    }
                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                        Button(role: .destructive) {
                            onActivity()
                            store.softDelete(item: item)
                        } label: {
                            Label { Text("Delete", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                        }
                    }
                    .contextMenu {
                        if item.hasPassword {
                            Button {
                                onActivity()
                                store.copyPassword(for: item)
                            } label: {
                                Label { Text("Copy Password", bundle: .vaultUI) } icon: { Image(systemName: "key.fill") }
                            }
                        }
                        Button {
                            onActivity()
                            Task { await store.toggleFavorite(id: item.id) }
                        } label: {
                            Label {
                                Text(item.favorite ? "Unpin" : "Pin", bundle: .vaultUI)
                            } icon: {
                                Image(systemName: item.favorite ? "star.slash" : "star")
                            }
                        }
                        Button {
                            onActivity()
                            Task { await store.archive(id: item.id) }
                        } label: {
                            Label { Text("Archive", bundle: .vaultUI) } icon: { Image(systemName: "archivebox") }
                        }
                        Button(role: .destructive) {
                            onActivity()
                            store.softDelete(item: item)
                        } label: {
                            Label { Text("Move to Trash", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .refreshable {
            onActivity()
            _ = await store.sync(forceFullSync: true)
        }
        .navigationTitle(folder.map { Text($0.name) } ?? Text("No Folder", bundle: .vaultUI))
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                if let folder {
                    Menu {
                        Button {
                            onActivity()
                            store.beginRenameFolder(folder)
                        } label: {
                            Label { Text("Rename…", bundle: .vaultUI) } icon: { Image(systemName: "pencil") }
                        }
                        Button(role: .destructive) {
                            onActivity()
                            store.beginDeleteFolder(folder)
                        } label: {
                            Label { Text("Delete Folder…", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                        }
                    } label: {
                        Image(systemName: "ellipsis")
                    }
                    .accessibilityLabel(Text("Folder Actions", bundle: .vaultUI))
                }

                Button {
                    onActivity()
                    onPresentEdit(.create(type: .login, folderID: folderID))
                } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel(Text("New item in this folder", bundle: .vaultUI))
            }
        }
        .onChange(of: store.vaultRevision) { _, _ in
            if let folderID, !store.folders.contains(where: { $0.id == folderID }) { dismiss() }
        }
    }
}

/// Dedicated Archive screen for iPhone and compact iPad windows.
struct IOSArchivedItemsView: View {
    let store: VaultStore
    let onSelectItem: (String) -> Void
    let onActivity: () -> Void

    private var archivedItems: [VaultItemIndex] {
        store.items(matching: VaultQuery(scope: .archived, sortOrder: .modifiedDescending))
    }

    var body: some View {
        let archived = archivedItems

        List {
            if archived.isEmpty {
                ContentUnavailableView {
                    Label { Text("No Archived Items", bundle: .vaultUI) } icon: { Image(systemName: "archivebox") }
                } description: {
                    Text("Archived items do not appear in your vault list or AutoFill.", bundle: .vaultUI)
                }
                .listRowBackground(Color.clear)
            } else {
                ForEach(archived) { item in
                    HStack(spacing: 8) {
                        Button {
                            onSelectItem(item.id)
                        } label: {
                            VaultItemRow(
                                summary: item,
                                showUsername: store.policy.showUsernamesInList,
                                showWebsiteIcons: store.policy.showWebsiteIcons,
                                subtitleOverride: item.hiddenSubtitle(folderNamesByID: store.folderNamesByID)
                            )
                            .equatable()
                        }
                        .buttonStyle(.plain)

                        Button {
                            onActivity()
                            Task { await store.unarchive(id: item.id) }
                        } label: {
                            Text("Unarchive", bundle: .vaultUI)
                                .font(.caption.weight(.semibold))
                                .padding(.horizontal, 12)
                                .frame(minHeight: 30)
                                .background(VaultTokens.Colors.subtleFill, in: Capsule())
                                .frame(
                                    minWidth: VaultTokens.Spacing.minTouchTarget,
                                    minHeight: VaultTokens.Spacing.minTouchTarget
                                )
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.borderless)
                        .foregroundStyle(Color.accentColor)
                        .fixedSize()
                    }
                    .swipeActions(edge: .leading, allowsFullSwipe: true) {
                        Button {
                            onActivity()
                            Task { await store.unarchive(id: item.id) }
                        } label: {
                            Label { Text("Unarchive", bundle: .vaultUI) } icon: { Image(systemName: "tray.and.arrow.up") }
                        }
                        .tint(.blue)
                    }
                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                        Button(role: .destructive) {
                            onActivity()
                            store.softDelete(item: item)
                        } label: {
                            Label { Text("Move to Trash", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                        }
                    }
                    .contextMenu {
                        Button {
                            onActivity()
                            Task { await store.unarchive(id: item.id) }
                        } label: {
                            Label { Text("Unarchive", bundle: .vaultUI) } icon: { Image(systemName: "tray.and.arrow.up") }
                        }
                        Button(role: .destructive) {
                            onActivity()
                            store.softDelete(item: item)
                        } label: {
                            Label { Text("Move to Trash", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .refreshable {
            onActivity()
            _ = await store.sync(forceFullSync: true)
        }
        .navigationTitle(Text("Archive", bundle: .vaultUI))
    }
}

/// Dedicated Trash screen for iPhone and compact iPad windows.
struct IOSTrashedItemsView: View {
    let store: VaultStore
    let onSelectItem: (String) -> Void
    let onActivity: () -> Void

    private var trashedItems: [VaultItemIndex] {
        store.items(matching: VaultQuery(scope: .trashed, sortOrder: .modifiedDescending))
    }

    var body: some View {
        let trashed = trashedItems

        List {
            if trashed.isEmpty {
                ContentUnavailableView {
                    Label { Text("Trash is Empty", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                } description: {
                    Text("Deleted items are placed here first.", bundle: .vaultUI)
                }
                .listRowBackground(Color.clear)
            } else {
                ForEach(trashed) { item in
                    Button {
                        onSelectItem(item.id)
                    } label: {
                        VaultItemRow(
                            summary: item,
                            showUsername: store.policy.showUsernamesInList,
                            showWebsiteIcons: store.policy.showWebsiteIcons,
                            subtitleOverride: item.hiddenSubtitle(folderNamesByID: store.folderNamesByID)
                        )
                        .equatable()
                    }
                    .buttonStyle(.plain)
                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                        Button(role: .destructive) {
                            onActivity()
                            store.activeDialog = .permanentDelete(item)
                        } label: {
                            Text("Delete", bundle: .vaultUI)
                        }
                        Button {
                            onActivity()
                            Task { await store.restore(id: item.id) }
                        } label: {
                            Text("Restore", bundle: .vaultUI)
                        }
                        .tint(.blue)
                    }
                    .contextMenu {
                        Button {
                            onActivity()
                            Task { await store.restore(id: item.id) }
                        } label: {
                            Label { Text("Restore", bundle: .vaultUI) } icon: { Image(systemName: "arrow.uturn.backward") }
                        }
                        Button(role: .destructive) {
                            onActivity()
                            store.activeDialog = .permanentDelete(item)
                        } label: {
                            Label { Text("Delete Permanently", bundle: .vaultUI) } icon: { Image(systemName: "trash.slash") }
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .refreshable {
            onActivity()
            _ = await store.sync(forceFullSync: true)
        }
        .navigationTitle(Text("Trash", bundle: .vaultUI))
        .toolbar {
            if !trashed.isEmpty {
                ToolbarItem(placement: .topBarTrailing) {
                    Button(role: .destructive) {
                        onActivity()
                        store.activeDialog = .emptyTrash(count: trashed.count)
                    } label: {
                        Text("Empty", bundle: .vaultUI)
                    }
                    .accessibilityLabel(Text("Empty Trash", bundle: .vaultUI))
                }
            }
        }
    }
}
