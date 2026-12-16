import SwiftUI
import VaultCore
import VaultPrimitives
import VaultUI

// MARK: - Folder Detail

struct IOSFolderDetailView: View {
    let session: VaultSession
    let store: VaultStore
    let account: AccountInfo
    let folderID: String
    let settingsModel: SettingsViewModel
    let vaultListModel: VaultListViewModel
    let onCopyPassword: (CipherSummary) -> Void
    let onNewItemInFolder: () -> Void
    let onRenameFolder: (FolderSummary) -> Void
    let onDeleteFolder: (FolderSummary) -> Void

    @State private var folderModel: VaultListViewModel
    @State private var trashHapticTrigger = 0

    init(
        session: VaultSession,
        store: VaultStore,
        account: AccountInfo,
        folderID: String,
        settingsModel: SettingsViewModel,
        vaultListModel: VaultListViewModel,
        onCopyPassword: @escaping (CipherSummary) -> Void,
        onNewItemInFolder: @escaping () -> Void,
        onRenameFolder: @escaping (FolderSummary) -> Void,
        onDeleteFolder: @escaping (FolderSummary) -> Void
    ) {
        self.session = session
        self.store = store
        self.account = account
        self.folderID = folderID
        self.settingsModel = settingsModel
        self.vaultListModel = vaultListModel
        self.onCopyPassword = onCopyPassword
        self.onNewItemInFolder = onNewItemInFolder
        self.onRenameFolder = onRenameFolder
        self.onDeleteFolder = onDeleteFolder
        let model = VaultListViewModel(store: store)
        model.sortOrder = vaultListModel.sortOrder
        model.scope = .active
        model.folderFilter = folderID
        _folderModel = State(initialValue: model)
    }

    private var folder: FolderSummary? {
        vaultListModel.folders.first { $0.id == folderID } ?? folderModel.folders.first { $0.id == folderID }
    }

    var body: some View {
        List {
            if let error = folderModel.errorMessage {
                Section {
                    ErrorBannerView(message: error) { Task { await folderModel.reload() } }
                }
            }

            if folderModel.isLoading && folderModel.items.isEmpty {
                ProgressView().frame(maxWidth: .infinity)
            } else if folderModel.items.isEmpty && folderModel.errorMessage == nil {
                ContentUnavailableView(
                    "Empty Folder",
                    systemImage: "folder",
                    description: Text("Add an item to this folder using the + button.")
                )
                .listRowBackground(Color.clear)
            } else {
                ForEach(folderModel.items) { summary in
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
        .onChange(of: vaultListModel.sortOrder, initial: true) { _, newSortOrder in
            folderModel.sortOrder = newSortOrder
            folderModel.scope = .active
            folderModel.folderFilter = folderID
        }
    }
}

// MARK: - Hidden Items (Archived & Trash)

struct IOSHiddenItemsView: View {
    let session: VaultSession
    let store: VaultStore
    let accountID: String
    let scope: VaultScope
    let includeArchivedSection: Bool
    let clipboardLifetime: TimeInterval?
    let folders: [FolderSummary]
    let showUsername: Bool
    let onSelectCipher: ((String) -> Void)?

    @Environment(\.locale) private var locale
    @Environment(\.vaultToastCoordinator) private var toastCoordinator
    @State private var viewModel: VaultListViewModel
    @State private var archivedViewModel: VaultListViewModel
    @State private var pendingDeleteCipher: CipherSummary?
    @State private var isConfirmingEmptyTrash = false
    @State private var editPresentation: IOSEditPresentation?
    @State private var warningHapticTrigger = 0
    @State private var trashHapticTrigger = 0
    @State private var successHapticTrigger = 0
    @State private var detailDismissSignal = 0
    @State private var detailReloadToken = 0

    init(
        session: VaultSession,
        store: VaultStore,
        accountID: String,
        scope: VaultScope,
        includeArchivedSection: Bool = false,
        clipboardLifetime: TimeInterval?,
        folders: [FolderSummary],
        showUsername: Bool,
        onSelectCipher: ((String) -> Void)? = nil
    ) {
        self.session = session
        self.store = store
        self.accountID = accountID
        self.scope = scope
        self.includeArchivedSection = includeArchivedSection
        self.clipboardLifetime = clipboardLifetime
        self.folders = folders
        self.showUsername = showUsername
        self.onSelectCipher = onSelectCipher
        let model = VaultListViewModel(store: store)
        model.scope = scope
        _viewModel = State(initialValue: model)
        let archModel = VaultListViewModel(store: store)
        archModel.scope = .archived
        _archivedViewModel = State(initialValue: archModel)
    }

    var body: some View {
        List {
            if let error = viewModel.errorMessage ?? archivedViewModel.errorMessage {
                Section { ErrorBannerView(message: error) }
            }

            if includeArchivedSection {
                hiddenSection(title: "Trash", emptyText: "Trash is empty", isTrashed: true, model: viewModel)
                hiddenSection(title: "Archived", emptyText: "No archived items", isTrashed: false, model: archivedViewModel)
            } else if viewModel.isLoading && viewModel.items.isEmpty {
                ProgressView().frame(maxWidth: .infinity)
            } else if viewModel.items.isEmpty {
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
                ForEach(viewModel.items) { hiddenRow(summary: $0, isTrashed: scope == .trashed, model: viewModel) }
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
            if (scope == .trashed || includeArchivedSection) && !viewModel.items.isEmpty {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Empty", role: .destructive) {
                        warningHapticTrigger &+= 1
                        isConfirmingEmptyTrash = true
                    }
                }
            }
        }
        .task(id: "\(accountID)::\(store.vaultRevision)") {
            await store.refreshVaultProjections()
        }
        .alert(
            "Delete Item Permanently?",
            isPresented: Binding(get: { pendingDeleteCipher != nil }, set: { if !$0 { pendingDeleteCipher = nil } })
        ) {
            Button("Delete Permanently", role: .destructive) {
                guard let target = pendingDeleteCipher else { return }
                pendingDeleteCipher = nil
                detailDismissSignal &+= 1
                runHiddenOp {
                    try await viewModel.deleteCipherPermanently(cipherID: target.id)
                    showToast(IOSLocalized.text("Deleted permanently", locale: locale))
                }
            }
            Button("Cancel", role: .cancel) { pendingDeleteCipher = nil }
        } message: {
            Text("This item will be permanently destroyed and cannot be recovered.")
        }
        .alert("Empty Trash?", isPresented: $isConfirmingEmptyTrash) {
            Button("Empty Trash", role: .destructive) {
                runHiddenOp {
                    _ = try await viewModel.emptyTrash()
                    showToast(IOSLocalized.text("Trash emptied", locale: locale))
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("All trashed items will be permanently destroyed and cannot be recovered.")
        }
        .sheet(item: $editPresentation) { presentation in
            IOSItemEditHost(
                session: session,
                accountID: accountID,
                folders: folders,
                presentation: presentation,
                onSaved: { _ in
                    editPresentation = nil
                    detailReloadToken &+= 1
                },
                onCancel: { editPresentation = nil }
            )
            .presentationSizing(.form)
        }
    }

    private func hiddenSection(
        title: LocalizedStringKey,
        emptyText: LocalizedStringKey,
        isTrashed: Bool,
        model: VaultListViewModel
    ) -> some View {
        Section(title) {
            if model.isLoading && model.items.isEmpty {
                ProgressView().frame(maxWidth: .infinity)
            } else if model.items.isEmpty {
                Text(emptyText).font(VaultTokens.Typography.subheadline).foregroundStyle(.secondary)
            } else {
                ForEach(model.items) { hiddenRow(summary: $0, isTrashed: isTrashed, model: model) }
            }
        }
    }

    private func hiddenDetailDestination(cipherID: String) -> some View {
        let isTrashedItem = viewModel.items.contains { $0.id == cipherID && $0.isTrashed }
        let archiveTargetModel = includeArchivedSection ? archivedViewModel : viewModel
        let targetSummary = (isTrashedItem ? viewModel : archiveTargetModel).items.first { $0.id == cipherID }

        return IOSDismissibleDetailWrapper(dismissTrigger: detailDismissSignal) { dismiss in
            IOSItemDetailHost(
                session: session,
                accountID: accountID,
                cipherID: cipherID,
                clipboardLifetime: clipboardLifetime,
                folders: folders,
                reloadToken: detailReloadToken,
                onEdit: { editPresentation = .edit($0, repromptPassword: $1) },
                onTrash: {
                    dismiss()
                    moveArchivedToTrash(id: cipherID, name: targetSummary?.name, model: archiveTargetModel)
                },
                onArchive: {
                    dismiss()
                    if !isTrashedItem {
                        restoreOrUnarchive(id: cipherID, summary: targetSummary, isTrashed: false, model: archiveTargetModel)
                    }
                },
                onToggleFavorite: nil,
                onRestore: isTrashedItem ? {
                    dismiss()
                    restoreOrUnarchive(id: cipherID, summary: targetSummary, isTrashed: true, model: viewModel)
                } : nil,
                onDeletePermanently: isTrashedItem ? {
                    if let target = viewModel.items.first(where: { $0.id == cipherID }) {
                        warningHapticTrigger &+= 1
                        pendingDeleteCipher = target
                    }
                } : nil
            )
        }
    }

    @ViewBuilder
    private func hiddenRow(summary: CipherSummary, isTrashed: Bool, model: VaultListViewModel) -> some View {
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
                restoreOrUnarchive(id: summary.id, summary: summary, isTrashed: isTrashed, model: model)
            } label: {
                Label(isTrashed ? "Restore" : "Unarchive", systemImage: "arrow.uturn.backward")
            }
            .tint(.blue)
        }
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            if isTrashed {
                Button(role: .destructive) {
                    warningHapticTrigger &+= 1
                    pendingDeleteCipher = summary
                } label: { Label("Delete", systemImage: "trash.slash") }
            } else {
                Button(role: .destructive) {
                    moveArchivedToTrash(id: summary.id, name: summary.name, model: model)
                } label: { Label("Trash", systemImage: "trash") }
            }
        }
        .contextMenu {
            Button {
                restoreOrUnarchive(id: summary.id, summary: summary, isTrashed: isTrashed, model: model)
            } label: {
                Label(isTrashed ? "Restore" : "Unarchive", systemImage: "arrow.uturn.backward")
            }
            if isTrashed {
                Button(role: .destructive) {
                    warningHapticTrigger &+= 1
                    pendingDeleteCipher = summary
                } label: { Label("Delete Permanently", systemImage: "trash.slash") }
            } else {
                Button(role: .destructive) {
                    moveArchivedToTrash(id: summary.id, name: summary.name, model: model)
                } label: { Label("Move to Trash", systemImage: "trash") }
            }
        }
    }

    private func restoreOrUnarchive(id: String, summary: CipherSummary?, isTrashed: Bool, model: VaultListViewModel) {
        runHiddenOp {
            if isTrashed {
                _ = try await model.restoreCipher(cipherID: id)
                successHapticTrigger &+= 1
                showToast(VaultFeedbackFormatter.restoreToast(for: summary, folders: folders, locale: locale))
            } else {
                _ = try await model.unarchiveCipher(cipherID: id)
                successHapticTrigger &+= 1
                if let name = summary?.name {
                    showToast(IOSLocalized.text("Unarchived \"\(name)\"", locale: locale))
                }
            }
        }
    }

    private func moveArchivedToTrash(id: String, name: String?, model: VaultListViewModel) {
        trashHapticTrigger &+= 1
        runHiddenOp {
            try await model.softDeleteCipher(cipherID: id)
            if let name { showToast(IOSLocalized.text("Moved \"\(name)\" to Trash", locale: locale)) }
        }
    }

    private func runHiddenOp(_ op: @escaping () async throws -> Void) {
        Task {
            do { try await op() }
            catch { showToast(VaultCoreError.map(error).localizedDescription) }
        }
    }

    private func trashedSubtitle(for summary: CipherSummary) -> String {
        let folderNamesByID = Dictionary(uniqueKeysWithValues: folders.map { ($0.id, $0.name) })
        return VaultFeedbackFormatter.hiddenSubtitle(for: summary, folderNamesByID: folderNamesByID, locale: locale) ?? ""
    }

    private func showToast(_ message: String) {
        toastCoordinator?.show(message: message)
    }
}
