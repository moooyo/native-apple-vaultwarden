import SwiftUI
import VaultCoreAPI
import VaultUI
import VaultPrimitives

// MARK: - Folder Detail (iPhone §5.6)

struct IOSFolderDetailView: View {
    let core: any VaultCoreServicing
    let account: AccountInfo
    let folderID: String
    let revisionToken: String
    let settingsModel: SettingsViewModel
    let vaultListModel: VaultListViewModel
    let onCopyPassword: (CipherSummary) -> Void
    let onNewItemInFolder: () -> Void
    let onRenameFolder: (FolderSummary) -> Void
    let onDeleteFolder: (FolderSummary) -> Void
    let onMutated: () -> Void

    @State private var folderModel: VaultListViewModel
    @State private var trashHapticTrigger = 0

    init(
        core: any VaultCoreServicing,
        account: AccountInfo,
        folderID: String,
        revisionToken: String,
        settingsModel: SettingsViewModel,
        vaultListModel: VaultListViewModel,
        onCopyPassword: @escaping (CipherSummary) -> Void,
        onNewItemInFolder: @escaping () -> Void,
        onRenameFolder: @escaping (FolderSummary) -> Void,
        onDeleteFolder: @escaping (FolderSummary) -> Void,
        onMutated: @escaping () -> Void
    ) {
        self.core = core
        self.account = account
        self.folderID = folderID
        self.revisionToken = revisionToken
        self.settingsModel = settingsModel
        self.vaultListModel = vaultListModel
        self.onCopyPassword = onCopyPassword
        self.onNewItemInFolder = onNewItemInFolder
        self.onRenameFolder = onRenameFolder
        self.onDeleteFolder = onDeleteFolder
        self.onMutated = onMutated
        let model = VaultListViewModel(core: core)
        model.sortOrder = vaultListModel.sortOrder
        model.applyFilters(scope: .active, typeFilter: nil, folderFilter: folderID)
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

            if folderModel.searchIndexStatus != .ready {
                Section {
                    SearchRecoveryStatusBanner(
                        status: folderModel.searchIndexStatus,
                        isRetrying: folderModel.isRetryingSearchIndex,
                        onRetry: {
                            Task {
                                await folderModel.retrySearchIndex(accountID: account.id)
                            }
                        }
                    )
                    .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                    .listRowBackground(Color.clear)
                }
            }

            if folderModel.isLoading && folderModel.summaries.isEmpty {
                ProgressView()
                    .frame(maxWidth: .infinity, alignment: .center)
            } else if folderModel.summaries.isEmpty && folderModel.errorMessage == nil {
                ContentUnavailableView(
                    "Empty Folder",
                    systemImage: "folder",
                    description: Text("Add an item to this folder using the + button.")
                )
                .listRowBackground(Color.clear)
            } else {
                ForEach(folderModel.summaries) { summary in
                    NavigationLink(value: IOSVaultRoute.item(summary.id)) {
                        VaultItemRow(
                            summary: summary,
                            showUsername: settingsModel.showUsernamesInList,
                            showWebsiteIcons: settingsModel.showWebsiteIcons
                        )
                    }
                    .onAppear {
                        Task {
                            await folderModel.loadNextPageIfNeeded(
                                accountID: account.id,
                                currentItemID: summary.id
                            )
                        }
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
                                try? await vaultListModel.trashCipher(accountID: account.id, cipherID: summary.id)
                                await loadFolderItems()
                                onMutated()
                            }
                        } label: {
                            Label("Trash", systemImage: "trash")
                        }

                        Button {
                            trashHapticTrigger &+= 1
                            Task {
                                try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: summary.id)
                                await loadFolderItems()
                                onMutated()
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
                                try? await vaultListModel.trashCipher(accountID: account.id, cipherID: summary.id)
                                await loadFolderItems()
                                onMutated()
                            }
                        } label: {
                            Label("Move to Trash", systemImage: "trash")
                        }
                        Button {
                            trashHapticTrigger &+= 1
                            Task {
                                try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: summary.id)
                                await loadFolderItems()
                                onMutated()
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
        .task(id: "\(account.id)::\(folderID)::\(revisionToken)::\(vaultListModel.summaries.count)::\(vaultListModel.sortOrder)") {
            await loadFolderItems()
        }
    }

    private func loadFolderItems() async {
        folderModel.sortOrder = vaultListModel.sortOrder
        folderModel.applyFilters(scope: .active, typeFilter: nil, folderFilter: folderID)
        await folderModel.load(accountID: account.id)
    }
}

// MARK: - Hidden Items (Archived & Trash — Combined on iPhone §5.15, Scoped on iPad Sidebar)

struct IOSHiddenItemsView: View {
    let core: any VaultCoreServicing
    let accountID: String
    let scope: VaultScope
    let includeArchivedSection: Bool
    let clipboardLifetime: TimeInterval?
    let folders: [FolderSummary]
    let showUsername: Bool
    let showWebsiteIcons: Bool
    let revisionToken: UInt64
    let onSelectCipher: ((String) -> Void)?
    let onMutated: () -> Void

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
        core: any VaultCoreServicing,
        accountID: String,
        scope: VaultScope,
        includeArchivedSection: Bool = false,
        clipboardLifetime: TimeInterval?,
        folders: [FolderSummary],
        showUsername: Bool,
        showWebsiteIcons: Bool = false,
        revisionToken: UInt64 = 0,
        onSelectCipher: ((String) -> Void)? = nil,
        onMutated: @escaping () -> Void
    ) {
        self.core = core
        self.accountID = accountID
        self.scope = scope
        self.includeArchivedSection = includeArchivedSection
        self.clipboardLifetime = clipboardLifetime
        self.folders = folders
        self.showUsername = showUsername
        self.showWebsiteIcons = showWebsiteIcons
        self.revisionToken = revisionToken
        self.onSelectCipher = onSelectCipher
        self.onMutated = onMutated
        let model = VaultListViewModel(core: core)
        model.scope = scope
        _viewModel = State(initialValue: model)

        let archModel = VaultListViewModel(core: core)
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

            let degradedStatus: SearchIndexStatus = viewModel.searchIndexStatus != .ready
                ? viewModel.searchIndexStatus
                : archivedViewModel.searchIndexStatus
            if degradedStatus != .ready {
                Section {
                    SearchRecoveryStatusBanner(
                        status: degradedStatus,
                        isRetrying: viewModel.isRetryingSearchIndex || archivedViewModel.isRetryingSearchIndex,
                        onRetry: {
                            Task {
                                await viewModel.retrySearchIndex(accountID: accountID)
                                if includeArchivedSection {
                                    await archivedViewModel.load(accountID: accountID)
                                }
                            }
                        }
                    )
                    .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                    .listRowBackground(Color.clear)
                }
            }

            if includeArchivedSection {
                Section("Trash") {
                    if viewModel.isLoading && viewModel.summaries.isEmpty {
                        ProgressView()
                            .frame(maxWidth: .infinity, alignment: .center)
                    } else if viewModel.summaries.isEmpty {
                        Text("Trash is empty")
                            .font(VaultTokens.Typography.subheadline)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(viewModel.summaries) { summary in
                            hiddenRow(summary: summary, isTrashed: true, model: viewModel)
                        }
                    }
                }

                Section("Archived") {
                    if archivedViewModel.isLoading && archivedViewModel.summaries.isEmpty {
                        ProgressView()
                            .frame(maxWidth: .infinity, alignment: .center)
                    } else if archivedViewModel.summaries.isEmpty {
                        Text("No archived items")
                            .font(VaultTokens.Typography.subheadline)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(archivedViewModel.summaries) { summary in
                            hiddenRow(summary: summary, isTrashed: false, model: archivedViewModel)
                        }
                    }
                }
            } else if viewModel.isLoading && viewModel.summaries.isEmpty {
                ProgressView()
                    .frame(maxWidth: .infinity, alignment: .center)
            } else if viewModel.summaries.isEmpty {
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
                ForEach(viewModel.summaries) { summary in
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
            let isTrashedItem = viewModel.summaries.contains(where: { $0.id == cipherID && $0.isTrashed })
            let archiveTargetModel = includeArchivedSection ? archivedViewModel : viewModel
            let targetName = archiveTargetModel.summaries.first(where: { $0.id == cipherID })?.name
            IOSDismissibleDetailWrapper(dismissTrigger: detailDismissSignal) { dismiss in
                IOSItemDetailHost(
                    core: core,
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
                                try await archiveTargetModel.trashCipher(accountID: accountID, cipherID: cipherID)
                                if let targetName {
                                    showToast(IOSLocalized.text("Moved \"\(targetName)\" to Trash", locale: locale))
                                }
                                await reloadHiddenLists()
                                onMutated()
                            } catch {
                                showToast(error.localizedDescription)
                            }
                        }
                    },
                    onArchive: {
                        trashHapticTrigger &+= 1
                        dismiss()
                        Task {
                            if !isTrashedItem {
                                do {
                                    try await archiveTargetModel.unarchiveCipher(accountID: accountID, cipherID: cipherID)
                                    if let targetName {
                                        showToast(IOSLocalized.text("Unarchived \"\(targetName)\"", locale: locale))
                                    }
                                    await reloadHiddenLists()
                                    onMutated()
                                } catch {
                                    showToast(error.localizedDescription)
                                }
                            }
                        }
                    },
                    onToggleFavorite: nil,
                    onRestore: isTrashedItem ? {
                        dismiss()
                        Task {
                            let restored = viewModel.summaries.first(where: { $0.id == cipherID })
                            do {
                                try await viewModel.restoreCipher(accountID: accountID, cipherID: cipherID)
                                showToast(restoreMessage(for: restored))
                                await reloadHiddenLists()
                                onMutated()
                            } catch {
                                showToast(error.localizedDescription)
                            }
                        }
                    } : nil,
                    onDeletePermanently: isTrashedItem ? {
                        if let target = viewModel.summaries.first(where: { $0.id == cipherID }) {
                            warningHapticTrigger &+= 1
                            pendingDeleteCipher = target
                        }
                    } : nil
                )
            }
        }
        .toolbar {
            if (scope == .trashed || includeArchivedSection) && !viewModel.summaries.isEmpty {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Empty", role: .destructive) {
                        warningHapticTrigger &+= 1
                        isConfirmingEmptyTrash = true
                    }
                }
            }
        }
        .task(id: "\(accountID)|\(revisionToken)") {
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
                        try await viewModel.permanentlyDeleteCipher(accountID: accountID, cipherID: target.id)
                        showToast(IOSLocalized.text("Deleted permanently", locale: locale))
                        await reloadHiddenLists()
                        onMutated()
                    } catch {
                        showToast(error.localizedDescription)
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
                        _ = try await viewModel.emptyTrash(accountID: accountID)
                        showToast(IOSLocalized.text("Trash emptied", locale: locale))
                        await reloadHiddenLists()
                        onMutated()
                    } catch {
                        showToast(error.localizedDescription)
                    }
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("All trashed items will be permanently destroyed and cannot be recovered.")
        }
        .sheet(item: $editPresentation) { presentation in
            IOSItemEditHost(
                core: core,
                accountID: accountID,
                folders: folders,
                presentation: presentation,
                onSaved: { _ in
                    editPresentation = nil
                    detailReloadToken &+= 1
                    Task {
                        await reloadHiddenLists()
                        onMutated()
                    }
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
                        showWebsiteIcons: showWebsiteIcons,
                        subtitleOverride: isTrashed ? trashedSubtitle(for: summary) : nil
                    )
                }
                .tint(.primary)
            } else {
                NavigationLink(value: summary.id) {
                    VaultItemRow(
                        summary: summary,
                        showUsername: showUsername,
                        showWebsiteIcons: showWebsiteIcons,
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
                            try await model.restoreCipher(accountID: accountID, cipherID: summary.id)
                            successHapticTrigger &+= 1
                            showToast(restoreMessage(for: summary))
                        } else {
                            try await model.unarchiveCipher(accountID: accountID, cipherID: summary.id)
                            successHapticTrigger &+= 1
                            showToast(IOSLocalized.text("Unarchived \"\(summary.name)\"", locale: locale))
                        }
                        await reloadHiddenLists()
                        onMutated()
                    } catch {
                        showToast(error.localizedDescription)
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
                            try await model.trashCipher(accountID: accountID, cipherID: summary.id)
                            showToast(IOSLocalized.text("Moved \"\(summary.name)\" to Trash", locale: locale))
                            await reloadHiddenLists()
                            onMutated()
                        } catch {
                            showToast(error.localizedDescription)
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
                            try await model.restoreCipher(accountID: accountID, cipherID: summary.id)
                            successHapticTrigger &+= 1
                            showToast(restoreMessage(for: summary))
                        } else {
                            try await model.unarchiveCipher(accountID: accountID, cipherID: summary.id)
                            successHapticTrigger &+= 1
                            showToast(IOSLocalized.text("Unarchived \"\(summary.name)\"", locale: locale))
                        }
                        await reloadHiddenLists()
                        onMutated()
                    } catch {
                        showToast(error.localizedDescription)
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
                            try await model.trashCipher(accountID: accountID, cipherID: summary.id)
                            showToast(IOSLocalized.text("Moved \"\(summary.name)\" to Trash", locale: locale))
                            await reloadHiddenLists()
                            onMutated()
                        } catch {
                            showToast(error.localizedDescription)
                        }
                    }
                } label: {
                    Label("Move to Trash", systemImage: "trash")
                }
            }
        }
    }

    private func trashedSubtitle(for summary: CipherSummary) -> String {
        let effectiveDate = summary.deletedDate ?? summary.revisionDate
        let dateText = effectiveDate.formatted(.dateTime.month(.abbreviated).day().locale(locale))
        if let folderID = summary.folderID,
           let folderName = folders.first(where: { $0.id == folderID })?.name {
            return IOSLocalized.text("Deleted \(dateText) · Was in \(folderName)", locale: locale)
        }
        return IOSLocalized.text("Deleted \(dateText)", locale: locale)
    }

    private func restoreMessage(for summary: CipherSummary?) -> String {
        if let folderID = summary?.folderID,
           let folderName = folders.first(where: { $0.id == folderID })?.name {
            return IOSLocalized.text("Restored to \"\(folderName)\"", locale: locale)
        }
        if let name = summary?.name, !name.isEmpty {
            return IOSLocalized.text("Restored \"\(name)\"", locale: locale)
        }
        return IOSLocalized.text("Restored item", locale: locale)
    }

    private func reloadHiddenLists() async {
        await viewModel.load(accountID: accountID)
        if includeArchivedSection {
            await archivedViewModel.load(accountID: accountID)
        }
    }

    private func showToast(_ message: String) {
        toastCoordinator?.show(message: message, duration: VaultMotion.resultToastDuration)
    }
}
