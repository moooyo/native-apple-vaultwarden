import SwiftUI
import VaultCore
import VaultPrimitives
import VaultUI

// MARK: - Folder Detail (iPhone §5.6)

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
        vaultListModel.folders.first { $0.id == folderID }
            ?? folderModel.folders.first { $0.id == folderID }
    }

    var body: some View {
        List {
            if let error = folderModel.errorMessage {
                Section {
                    ErrorBannerView(message: error) {
                        Task { await loadFolderItems() }
                    }
                }
            }

            if folderModel.isLoading && folderModel.items.isEmpty {
                ProgressView()
                    .frame(maxWidth: .infinity, alignment: .center)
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
                        VaultItemRow(
                            summary: summary,
                            showUsername: settingsModel.showUsernamesInList
                        )
                    }
                    .swipeActions(edge: .leading, allowsFullSwipe: true) {
                        if summary.type == .login {
                            Button {
                                onCopyPassword(summary)
                            } label: {
                                Label("Copy Password", systemImage: "key.fill")
                            }
                            .tint(.blue)
                        }
                    }
                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                        Button(role: .destructive) {
                            trashHapticTrigger &+= 1
                            Task {
                                try? await vaultListModel.softDeleteCipher(cipherID: summary.id)
                            }
                        } label: {
                            Label("Trash", systemImage: "trash")
                        }

                        Button {
                            trashHapticTrigger &+= 1
                            Task {
                                _ = try? await vaultListModel.archiveCipher(cipherID: summary.id)
                            }
                        } label: {
                            Label("Archive", systemImage: "archivebox")
                        }
                        .tint(.orange)
                    }
                    .contextMenu {
                        if summary.type == .login {
                            Button {
                                onCopyPassword(summary)
                            } label: {
                                Label("Copy Password", systemImage: "key.fill")
                            }
                        }
                        Button(role: .destructive) {
                            trashHapticTrigger &+= 1
                            Task {
                                try? await vaultListModel.softDeleteCipher(cipherID: summary.id)
                            }
                        } label: {
                            Label("Move to Trash", systemImage: "trash")
                        }
                        Button {
                            trashHapticTrigger &+= 1
                            Task {
                                _ = try? await vaultListModel.archiveCipher(cipherID: summary.id)
                            }
                        } label: {
                            Label("Archive", systemImage: "archivebox")
                        }
                    }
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
                        Button {
                            onRenameFolder(folder)
                        } label: {
                            Label("Rename Folder", systemImage: "pencil")
                        }
                        Button(role: .destructive) {
                            onDeleteFolder(folder)
                        } label: {
                            Label("Delete Folder", systemImage: "trash")
                        }
                    } label: {
                        Image(systemName: "ellipsis")
                    }
                    .accessibilityLabel("Folder Actions")
                }

                Button {
                    onNewItemInFolder()
                } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel("New Item")
            }
        }
        .task(id: "\(account.id)::\(folderID)::\(store.vaultRevision)") {
            await loadFolderItems()
        }
        .onChange(of: vaultListModel.sortOrder) { _, newSortOrder in
            folderModel.sortOrder = newSortOrder
            Task { await loadFolderItems() }
        }
    }

    private func loadFolderItems() async {
        folderModel.sortOrder = vaultListModel.sortOrder
        folderModel.scope = .active
        folderModel.folderFilter = folderID
        await folderModel.reload()
    }
}

// MARK: - Hidden Items (Archived & Trash — Combined on iPhone §5.15, Scoped on iPad Sidebar)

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

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.locale) private var locale
    @Environment(\.vaultToastCoordinator) private var toastCoordinator
    @State private var viewModel: VaultListViewModel
    @State private var archivedViewModel: VaultListViewModel
    @State private var pendingDeleteCipher: CipherSummary?
    @State private var isConfirmingEmptyTrash: Bool = false
    @State private var editPresentation: IOSEditPresentation?
    @State private var warningHapticTrigger: Int = 0
    @State private var trashHapticTrigger: Int = 0
    @State private var successHapticTrigger: Int = 0
    @State private var detailDismissSignal: Int = 0
    @State private var detailReloadToken: Int = 0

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
                Section {
                    ErrorBannerView(message: error)
                }
            }

            if includeArchivedSection {
                Section("Trash") {
                    if viewModel.isLoading && viewModel.items.isEmpty {
                        ProgressView()
                            .frame(maxWidth: .infinity, alignment: .center)
                    } else if viewModel.items.isEmpty {
                        Text("Trash is empty")
                            .font(VaultTokens.Typography.subheadline)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(viewModel.items) { summary in
                            hiddenRow(summary: summary, isTrashed: true, model: viewModel)
                        }
                    }
                }

                Section("Archived") {
                    if archivedViewModel.isLoading && archivedViewModel.items.isEmpty {
                        ProgressView()
                            .frame(maxWidth: .infinity, alignment: .center)
                    } else if archivedViewModel.items.isEmpty {
                        Text("No archived items")
                            .font(VaultTokens.Typography.subheadline)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(archivedViewModel.items) { summary in
                            hiddenRow(summary: summary, isTrashed: false, model: archivedViewModel)
                        }
                    }
                }
            } else if viewModel.isLoading && viewModel.items.isEmpty {
                ProgressView()
                    .frame(maxWidth: .infinity, alignment: .center)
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
                ForEach(viewModel.items) { summary in
                    hiddenRow(summary: summary, isTrashed: scope == .trashed, model: viewModel)
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(includeArchivedSection ? "Trash & Archive" : (scope == .trashed ? "Trash" : "Archived"))
        .vaultHaptic(.warning, trigger: warningHapticTrigger)
        .vaultHaptic(.mediumImpact, trigger: trashHapticTrigger)
        .vaultHaptic(.success, trigger: successHapticTrigger)
        .navigationDestination(for: String.self) { cipherID in
            let isTrashedItem = viewModel.items.contains(where: { $0.id == cipherID && $0.isTrashed })
            let archiveTargetModel = includeArchivedSection ? archivedViewModel : viewModel
            let targetName = archiveTargetModel.items.first(where: { $0.id == cipherID })?.name
            IOSDismissibleDetailWrapper(dismissTrigger: detailDismissSignal) { dismiss in
                IOSItemDetailHost(
                    session: session,
                    accountID: accountID,
                    cipherID: cipherID,
                    clipboardLifetime: clipboardLifetime,
                    folders: folders,
                    reloadToken: detailReloadToken,
                    onEdit: { cipher, repromptPassword in
                        editPresentation = .edit(cipher, repromptPassword: repromptPassword)
                    },
                    onTrash: {
                        trashHapticTrigger &+= 1
                        dismiss()
                        Task {
                            do {
                                try await archiveTargetModel.softDeleteCipher(cipherID: cipherID)
                                if let targetName {
                                    showToast(IOSLocalized.text("Moved \"\(targetName)\" to Trash", locale: locale))
                                }
                            } catch {
                                showToast(VaultCoreError.map(error).localizedDescription)
                            }
                        }
                    },
                    onArchive: {
                        trashHapticTrigger &+= 1
                        dismiss()
                        Task {
                            if !isTrashedItem {
                                do {
                                    _ = try await archiveTargetModel.unarchiveCipher(cipherID: cipherID)
                                    if let targetName {
                                        showToast(IOSLocalized.text("Unarchived \"\(targetName)\"", locale: locale))
                                    }
                                } catch {
                                    showToast(VaultCoreError.map(error).localizedDescription)
                                }
                            }
                        }
                    },
                    onToggleFavorite: nil,
                    onRestore: isTrashedItem ? {
                        dismiss()
                        Task {
                            let restored = viewModel.items.first(where: { $0.id == cipherID })
                            do {
                                _ = try await viewModel.restoreCipher(cipherID: cipherID)
                                showToast(restoreMessage(for: restored))
                            } catch {
                                showToast(VaultCoreError.map(error).localizedDescription)
                            }
                        }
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
            await reloadHiddenLists()
        }
        .alert(
            "Delete Item Permanently?",
            isPresented: Binding(
                get: { pendingDeleteCipher != nil },
                set: { if !$0 { pendingDeleteCipher = nil } }
            )
        ) {
            Button("Delete Permanently", role: .destructive) {
                guard let target = pendingDeleteCipher else { return }
                pendingDeleteCipher = nil
                detailDismissSignal &+= 1
                Task {
                    do {
                        try await viewModel.deleteCipherPermanently(cipherID: target.id)
                        showToast(IOSLocalized.text("Deleted permanently", locale: locale))
                    } catch {
                        showToast(VaultCoreError.map(error).localizedDescription)
                    }
                }
            }
            Button("Cancel", role: .cancel) {
                pendingDeleteCipher = nil
            }
        } message: {
            Text("This item will be permanently destroyed and cannot be recovered.")
        }
        .alert("Empty Trash?", isPresented: $isConfirmingEmptyTrash) {
            Button("Empty Trash", role: .destructive) {
                Task {
                    do {
                        _ = try await viewModel.emptyTrash()
                        showToast(IOSLocalized.text("Trash emptied", locale: locale))
                    } catch {
                        showToast(VaultCoreError.map(error).localizedDescription)
                    }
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
                onCancel: {
                    editPresentation = nil
                }
            )
            .presentationSizing(.form)
        }
    }

    @ViewBuilder
    private func hiddenRow(
        summary: CipherSummary,
        isTrashed: Bool,
        model: VaultListViewModel
    ) -> some View {
        Group {
            if let onSelectCipher {
                Button {
                    onSelectCipher(summary.id)
                } label: {
                    VaultItemRow(
                        summary: summary,
                        showUsername: showUsername,
                        subtitleOverride: isTrashed ? trashedSubtitle(for: summary) : nil
                    )
                }
                .tint(.primary)
            } else {
                NavigationLink(value: summary.id) {
                    VaultItemRow(
                        summary: summary,
                        showUsername: showUsername,
                        subtitleOverride: isTrashed ? trashedSubtitle(for: summary) : nil
                    )
                }
            }
        }
        .swipeActions(edge: .leading, allowsFullSwipe: true) {
            Button {
                Task {
                    do {
                        if isTrashed {
                            _ = try await model.restoreCipher(cipherID: summary.id)
                            successHapticTrigger &+= 1
                            showToast(restoreMessage(for: summary))
                        } else {
                            _ = try await model.unarchiveCipher(cipherID: summary.id)
                            successHapticTrigger &+= 1
                            showToast(IOSLocalized.text("Unarchived \"\(summary.name)\"", locale: locale))
                        }
                    } catch {
                        showToast(VaultCoreError.map(error).localizedDescription)
                    }
                }
            } label: {
                Label(
                    isTrashed ? "Restore" : "Unarchive",
                    systemImage: "arrow.uturn.backward"
                )
            }
            .tint(.blue)
        }
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            if isTrashed {
                Button(role: .destructive) {
                    warningHapticTrigger &+= 1
                    pendingDeleteCipher = summary
                } label: {
                    Label("Delete", systemImage: "trash.slash")
                }
            } else {
                Button(role: .destructive) {
                    trashHapticTrigger &+= 1
                    Task {
                        do {
                            try await model.softDeleteCipher(cipherID: summary.id)
                            showToast(IOSLocalized.text("Moved \"\(summary.name)\" to Trash", locale: locale))
                        } catch {
                            showToast(VaultCoreError.map(error).localizedDescription)
                        }
                    }
                } label: {
                    Label("Trash", systemImage: "trash")
                }
            }
        }
        .contextMenu {
            Button {
                Task {
                    do {
                        if isTrashed {
                            _ = try await model.restoreCipher(cipherID: summary.id)
                            successHapticTrigger &+= 1
                            showToast(restoreMessage(for: summary))
                        } else {
                            _ = try await model.unarchiveCipher(cipherID: summary.id)
                            successHapticTrigger &+= 1
                            showToast(IOSLocalized.text("Unarchived \"\(summary.name)\"", locale: locale))
                        }
                    } catch {
                        showToast(VaultCoreError.map(error).localizedDescription)
                    }
                }
            } label: {
                Label(
                    isTrashed ? "Restore" : "Unarchive",
                    systemImage: "arrow.uturn.backward"
                )
            }

            if isTrashed {
                Button(role: .destructive) {
                    warningHapticTrigger &+= 1
                    pendingDeleteCipher = summary
                } label: {
                    Label("Delete Permanently", systemImage: "trash.slash")
                }
            } else {
                Button(role: .destructive) {
                    trashHapticTrigger &+= 1
                    Task {
                        do {
                            try await model.softDeleteCipher(cipherID: summary.id)
                            showToast(IOSLocalized.text("Moved \"\(summary.name)\" to Trash", locale: locale))
                        } catch {
                            showToast(VaultCoreError.map(error).localizedDescription)
                        }
                    }
                } label: {
                    Label("Move to Trash", systemImage: "trash")
                }
            }
        }
    }

    private func trashedSubtitle(for summary: CipherSummary) -> String {
        let folderNamesByID = Dictionary(uniqueKeysWithValues: folders.map { ($0.id, $0.name) })
        return VaultFeedbackFormatter.hiddenSubtitle(
            for: summary,
            folderNamesByID: folderNamesByID,
            locale: locale
        ) ?? ""
    }

    private func restoreMessage(for summary: CipherSummary?) -> String {
        VaultFeedbackFormatter.restoreToast(
            for: summary,
            folders: folders,
            locale: locale
        )
    }

    private func reloadHiddenLists() async {
        await viewModel.reload()
        if includeArchivedSection {
            await archivedViewModel.reload()
        }
    }

    private func showToast(_ message: String) {
        toastCoordinator?.show(message:message)
    }
}
