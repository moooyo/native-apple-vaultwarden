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
                }
            }
        }
        .listStyle(.insetGrouped)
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

/// Combined Trash & Archive screen for iPhone (`iPhone-Trash.dc.html`):
/// - Trash section at top with trailing "Empty" toolbar button and side-by-side Restore/Delete trailing swipe
/// - Archive section below with inline trailing "Unarchive" pill button
/// - Compact muted empty rows without extraneous explanatory copy
struct IOSCombinedTrashAndArchiveView: View {
    let store: VaultStore
    let onSelectItem: (String) -> Void
    let onActivity: () -> Void

    private var trashedItems: [VaultItemIndex] {
        store.items(matching: VaultQuery(scope: .trashed, sortOrder: .modifiedDescending))
    }

    private var archivedItems: [VaultItemIndex] {
        store.items(matching: VaultQuery(scope: .archived, sortOrder: .modifiedDescending))
    }

    var body: some View {
        let trashed = trashedItems
        let archived = archivedItems

        List {
            // Trash Section (no duplicate "Trash" header since navigationTitle is "Trash", `iPhone-Trash.dc.html`)
            Section {
                if trashed.isEmpty {
                    Text("Trash is empty", bundle: .vaultUI)
                        .foregroundStyle(.secondary)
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
                    }
                }
            }

            // Archive Section (no unwanted `>` chevron next to Unarchive pill, `iPhone-Trash.dc.html:56-60`)
            Section {
                if archived.isEmpty {
                    Text("No archived items", bundle: .vaultUI)
                        .foregroundStyle(.secondary)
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
                            }
                            .buttonStyle(.bordered)
                            .buttonBorderShape(.capsule)
                            .controlSize(.small)
                            .fixedSize()
                        }
                    }
                }
            } header: {
                HStack {
                    Text("Archive", bundle: .vaultUI)
                        .font(.title3.weight(.semibold))
                        .foregroundStyle(Color(uiColor: .label))
                        .textCase(nil)
                    Spacer()
                    if !archived.isEmpty {
                        Text("\(archived.count) items", bundle: .vaultUI)
                            .font(.footnote)
                            .foregroundStyle(Color(uiColor: .secondaryLabel))
                            .textCase(nil)
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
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
                }
            }
        }
    }
}
