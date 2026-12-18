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
        List {
            if items.isEmpty {
                Text("No items in this folder", bundle: .vaultUI)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(items) { item in
                    NavigationLink {
                        ItemDetailScreen(
                            store: store,
                            cipherID: item.id,
                            dismissOnDelete: true,
                            onEdit: { cipher, pw in onPresentEdit(.edit(cipher: cipher, repromptPassword: pw)) }
                        )
                        .vaultToastHost(coordinator: store.toastCoordinator)
                    } label: {
                        VaultItemRow(
                            summary: item,
                            showUsername: store.policy.showUsernamesInList,
                            showWebsiteIcons: store.policy.showWebsiteIcons
                        )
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
                        Button { store.beginRenameFolder(folder) } label: {
                            Label { Text("Rename…", bundle: .vaultUI) } icon: { Image(systemName: "pencil") }
                        }
                        Button(role: .destructive) { store.beginDeleteFolder(folder) } label: {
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
        .onChange(of: store.folders.map(\.id)) { _, ids in
            if let folderID, !ids.contains(folderID) { dismiss() }
        }
    }
}

/// Combined Trash & Archive screen for iPhone (`iPhone-Trash.dc.html`):
/// - Trash section at top with trailing "Empty" toolbar button and side-by-side Restore/Delete trailing swipe
/// - Archive section below with inline trailing "Unarchive" pill button
/// - Compact muted empty rows without extraneous explanatory copy
struct IOSCombinedTrashAndArchiveView: View {
    let store: VaultStore
    let onPresentEdit: (IOSEditPresentation) -> Void

    private var trashedItems: [VaultItemIndex] {
        store.items(matching: VaultQuery(scope: .trashed, sortOrder: .modifiedDescending))
    }

    private var archivedItems: [VaultItemIndex] {
        store.items(matching: VaultQuery(scope: .archived, sortOrder: .modifiedDescending))
    }

    @State private var inspectedItemID: String?

    var body: some View {
        List {
            // Trash Section (no duplicate "Trash" header since navigationTitle is "Trash", `iPhone-Trash.dc.html`)
            Section {
                if trashedItems.isEmpty {
                    Text("Trash is empty", bundle: .vaultUI)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(trashedItems) { item in
                        Button {
                            inspectedItemID = item.id
                        } label: {
                            VaultItemRow(
                                summary: item,
                                showUsername: store.policy.showUsernamesInList,
                                showWebsiteIcons: store.policy.showWebsiteIcons,
                                subtitleOverride: item.hiddenSubtitle(folderNamesByID: store.folderNamesByID)
                            )
                        }
                        .buttonStyle(.plain)
                        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                            Button(role: .destructive) {
                                store.activeDialog = .permanentDelete(item)
                            } label: {
                                Text("Delete", bundle: .vaultUI)
                            }
                            Button {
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
                if archivedItems.isEmpty {
                    Text("No archived items", bundle: .vaultUI)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(archivedItems) { item in
                        HStack(spacing: 8) {
                            Button {
                                inspectedItemID = item.id
                            } label: {
                                VaultItemRow(
                                    summary: item,
                                    showUsername: store.policy.showUsernamesInList,
                                    showWebsiteIcons: store.policy.showWebsiteIcons,
                                    subtitleOverride: item.hiddenSubtitle(folderNamesByID: store.folderNamesByID)
                                )
                            }
                            .buttonStyle(.plain)

                            Button {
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
                    if !archivedItems.isEmpty {
                        Text("\(archivedItems.count) items", bundle: .vaultUI)
                            .font(.footnote)
                            .foregroundStyle(Color(uiColor: .secondaryLabel))
                            .textCase(nil)
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(Text("Trash", bundle: .vaultUI))
        .navigationDestination(item: $inspectedItemID) { itemID in
            ItemDetailScreen(
                store: store,
                cipherID: itemID,
                dismissOnDelete: true,
                onEdit: { cipher, pw in onPresentEdit(.edit(cipher: cipher, repromptPassword: pw)) }
            )
            .vaultToastHost(coordinator: store.toastCoordinator)
        }
        .toolbar {
            if !trashedItems.isEmpty {
                ToolbarItem(placement: .topBarTrailing) {
                    Button(role: .destructive) {
                        store.activeDialog = .emptyTrash(count: trashedItems.count)
                    } label: {
                        Text("Empty", bundle: .vaultUI)
                    }
                }
            }
        }
    }
}
