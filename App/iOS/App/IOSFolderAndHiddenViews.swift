import SwiftUI
import VaultCore
import VaultPrimitives
import VaultUI

// MARK: - Folder Detail

struct IOSFolderDetailView: View {
    let store: VaultStore
    let folderID: String
    let settingsModel: SettingsViewModel
    let vaultListModel: VaultListViewModel
    let onCopyPassword: (CipherSummary) -> Void
    let onNewItemInFolder: () -> Void
    let onRenameFolder: (FolderSummary) -> Void
    let onDeleteFolder: (FolderSummary) -> Void

    @State private var trashHapticTrigger = 0

    private var folder: FolderSummary? {
        store.folders.first { $0.id == folderID }
    }

    private var items: [CipherSummary] {
        store.queryCiphers(
            filter: VaultFilter(scope: .active, folderID: folderID),
            sort: vaultListModel.sortOrder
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
                ForEach(items) { summary in
                    NavigationLink(value: IOSVaultRoute.item(summary.id)) {
                        VaultItemRow(summary: summary, showUsername: settingsModel.showUsernamesInList)
                    }
                    .iosVaultRowActions(
                        summary: summary,
                        onCopyPassword: { onCopyPassword(summary) },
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
    let session: VaultSession
    let store: VaultStore
    let commandCoordinator: WorkspaceCommandCoordinator
    let accountID: String
    let scope: VaultScope
    var includeArchivedSection: Bool = false
    let clipboardLifetime: TimeInterval?
    let showUsername: Bool
    let detailReloadToken: Int
    let onPresentEdit: (IOSEditPresentation) -> Void
    var onSelectCipher: ((String) -> Void)? = nil

    @Environment(\.locale) private var locale
    @Environment(\.vaultToastCoordinator) private var toastCoordinator
    @State private var warningHapticTrigger = 0
    @State private var trashHapticTrigger = 0
    @State private var successHapticTrigger = 0

    private var primaryItems: [CipherSummary] {
        store.queryCiphers(filter: VaultFilter(scope: scope))
    }

    private var archivedItems: [CipherSummary] {
        store.queryCiphers(filter: VaultFilter(scope: .archived))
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
                ForEach(primaryItems) { hiddenRow(summary: $0, isTrashed: scope == .trashed) }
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
                        commandCoordinator.destructiveConfirmation = .emptyTrash
                    }
                }
            }
        }
    }

    private func hiddenSection(
        title: LocalizedStringKey,
        emptyText: LocalizedStringKey,
        isTrashed: Bool,
        items: [CipherSummary]
    ) -> some View {
        Section(title) {
            if items.isEmpty {
                Text(emptyText).font(VaultTokens.Typography.subheadline).foregroundStyle(.secondary)
            } else {
                ForEach(items) { hiddenRow(summary: $0, isTrashed: isTrashed) }
            }
        }
    }

    private func hiddenDetailDestination(cipherID: String) -> some View {
        let targetSummary = store.summary(for: cipherID)
        let isTrashedItem = targetSummary?.isTrashed == true

        return IOSDismissibleDetailWrapper(dismissTrigger: targetSummary == nil ? 1 : 0) { dismiss in
            IOSItemDetailHost(
                store: store,
                accountID: accountID,
                cipherID: cipherID,
                clipboardLifetime: clipboardLifetime,
                folders: store.folders,
                reloadToken: detailReloadToken,
                onEdit: { onPresentEdit(.edit($0, repromptPassword: $1)) },
                onTrash: {
                    dismiss()
                    moveArchivedToTrash(id: cipherID, name: targetSummary?.name)
                },
                onArchive: {
                    dismiss()
                    if !isTrashedItem {
                        restoreOrUnarchive(id: cipherID, summary: targetSummary, isTrashed: false)
                    }
                },
                onToggleFavorite: nil,
                onRestore: isTrashedItem ? {
                    dismiss()
                    restoreOrUnarchive(id: cipherID, summary: targetSummary, isTrashed: true)
                } : nil,
                onDeletePermanently: isTrashedItem ? {
                    warningHapticTrigger &+= 1
                    commandCoordinator.destructiveConfirmation = .permanentlyDeleteCipher(id: cipherID)
                } : nil
            )
        }
    }

    @ViewBuilder
    private func hiddenRow(summary: CipherSummary, isTrashed: Bool) -> some View {
        let row = VaultItemRow(
            summary: summary,
            showUsername: showUsername,
            subtitleOverride: isTrashed ? trashedSubtitle(for: summary) : nil
        )
        Group {
            if let onSelectCipher {
                Button { onSelectCipher(summary.id) } label: { row }.tint(.primary)
            } else {
                NavigationLink(value: summary.id) { row }
            }
        }
        .swipeActions(edge: .leading, allowsFullSwipe: true) {
            Button {
                restoreOrUnarchive(id: summary.id, summary: summary, isTrashed: isTrashed)
            } label: {
                Label(isTrashed ? "Restore" : "Unarchive", systemImage: "arrow.uturn.backward")
            }
            .tint(.blue)
        }
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            if isTrashed {
                Button(role: .destructive) {
                    warningHapticTrigger &+= 1
                    commandCoordinator.destructiveConfirmation = .permanentlyDeleteCipher(id: summary.id)
                } label: { Label("Delete", systemImage: "trash.slash") }
            } else {
                Button(role: .destructive) {
                    moveArchivedToTrash(id: summary.id, name: summary.name)
                } label: { Label("Trash", systemImage: "trash") }
            }
        }
        .contextMenu {
            Button {
                restoreOrUnarchive(id: summary.id, summary: summary, isTrashed: isTrashed)
            } label: {
                Label(isTrashed ? "Restore" : "Unarchive", systemImage: "arrow.uturn.backward")
            }
            if isTrashed {
                Button(role: .destructive) {
                    warningHapticTrigger &+= 1
                    commandCoordinator.destructiveConfirmation = .permanentlyDeleteCipher(id: summary.id)
                } label: { Label("Delete Permanently", systemImage: "trash.slash") }
            } else {
                Button(role: .destructive) {
                    moveArchivedToTrash(id: summary.id, name: summary.name)
                } label: { Label("Move to Trash", systemImage: "trash") }
            }
        }
    }

    private func restoreOrUnarchive(id: String, summary: CipherSummary?, isTrashed: Bool) {
        runHiddenOp {
            if isTrashed {
                _ = try await session.restoreCipher(id: id)
                await store.refreshVaultProjections()
                successHapticTrigger &+= 1
                toastCoordinator?.show(message: VaultFeedbackFormatter.restoreToast(for: summary, folders: store.folders, locale: locale))
            } else {
                _ = try await session.unarchiveCipher(id: id)
                await store.refreshVaultProjections()
                successHapticTrigger &+= 1
                if let name = summary?.name {
                    toastCoordinator?.show(message: IOSLocalized.text("Unarchived \"\(name)\"", locale: locale))
                }
            }
        }
    }

    private func moveArchivedToTrash(id: String, name: String?) {
        trashHapticTrigger &+= 1
        runHiddenOp {
            try await session.softDeleteCipher(id: id)
            await store.refreshVaultProjections()
            if let name { toastCoordinator?.show(message: IOSLocalized.text("Moved \"\(name)\" to Trash", locale: locale)) }
        }
    }

    private func runHiddenOp(_ op: @escaping () async throws -> Void) {
        Task {
            do { try await op() }
            catch { toastCoordinator?.show(message: VaultCoreError.map(error).localizedDescription) }
        }
    }

    private func trashedSubtitle(for summary: CipherSummary) -> String {
        let folderNamesByID = Dictionary(uniqueKeysWithValues: store.folders.map { ($0.id, $0.name) })
        return VaultFeedbackFormatter.hiddenSubtitle(for: summary, folderNamesByID: folderNamesByID, locale: locale) ?? ""
    }
}
