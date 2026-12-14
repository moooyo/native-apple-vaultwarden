import SwiftUI
import VaultCoreAPI
import VaultUI
import VaultPrimitives

// MARK: - Vault Tab

enum IOSVaultRoute: Hashable {
    case item(String)
    case pinnedItem(String)
    case folder(String)
    case hidden(VaultScope)
    case combinedHidden
}

enum IOSEditPresentation: Identifiable {
    case create(
        type: CipherType,
        folderID: String?,
        organizationID: String? = nil,
        collectionIDs: [String] = []
    )
    case edit(CipherEditDraft, repromptPassword: String? = nil)

    var id: String {
        switch self {
        case .create(let type, let folderID, let organizationID, let collectionIDs):
            return "create-\(type.rawValue)-\(folderID ?? "none")-\(organizationID ?? "personal")-\(collectionIDs.joined(separator: ","))"
        case .edit(let draft, _):
            return "edit-\(draft.cipherID)"
        }
    }
}

struct IOSVaultTab: View {
    let core: any VaultCoreServicing
    let account: AccountInfo
    let sessionModel: AppSessionViewModel
    let settingsModel: SettingsViewModel
    @Bindable var vaultListModel: VaultListViewModel
    let syncModel: SyncStatusViewModel
    var forcedTitleKey: LocalizedStringKey? = nil
    var forcedVerbatimTitle: String? = nil
    var pendingCompactHiddenRoute: Binding<VaultScope?> = .constant(nil)
    var pendingAuditCipherID: Binding<String?> = .constant(nil)
    var editCommandTrigger: Int = 0
    var onSwitchToVaultTab: (() -> Void)? = nil
    let onOpenSettings: () -> Void
    let onActivity: () -> Void

    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.locale) private var locale
    @Environment(\.vaultToastCoordinator) private var toastCoordinator

    @Namespace private var pinnedZoomNamespace
    @State private var availableWidth: CGFloat = 0
    @State private var navigationPath: [IOSVaultRoute] = []
    @State private var hasExplicitSelection: Bool = false
    @State private var editPresentation: IOSEditPresentation?
    @State private var archivedCount: Int = 0
    @State private var trashedCount: Int = 0
    @State private var isCreatingFolder: Bool = false
    @State private var newFolderName: String = ""
    @State private var renamingFolder: FolderSummary?
    @State private var renameFolderName: String = ""
    @State private var deletingFolder: FolderSummary?
    @State private var pendingPermanentDeleteCipherID: String?
    @State private var copyHapticTrigger: Int = 0
    @State private var trashHapticTrigger: Int = 0
    @State private var chipHapticTrigger: Int = 0
    @State private var detailReloadToken: Int = 0

    private var reloadKey: String {
        "\(account.id)|\(sessionModel.vaultChangeRevision)"
    }

    private var usesPadSplitLayout: Bool {
        let minSplitWidth: CGFloat = dynamicTypeSize.isAccessibilitySize ? 960 : 680
        let meetsWidth = availableWidth == 0
            ? !dynamicTypeSize.isAccessibilitySize
            : availableWidth >= minSplitWidth
        return horizontalSizeClass == .regular && meetsWidth
    }

    private var showPinnedOverview: Bool {
        !usesPadSplitLayout
            && vaultListModel.typeFilter == nil
            && !vaultListModel.favoritesOnly
            && !vaultListModel.codesOnly
            && vaultListModel.folderFilter == nil
            && !vaultListModel.unfiledOnly
            && vaultListModel.organizationFilter == nil
            && vaultListModel.collectionFilter == nil
            && !vaultListModel.pinnedSummaries.isEmpty
    }

    private func makeCreatePresentation(type: CipherType) -> IOSEditPresentation {
        if let collectionID = vaultListModel.collectionFilter,
           let collection = vaultListModel.collections.first(where: { $0.id == collectionID }),
           !collection.readOnly {
            return .create(
                type: type,
                folderID: nil,
                organizationID: collection.organizationID,
                collectionIDs: [collection.id]
            )
        }
        if let orgID = vaultListModel.organizationFilter,
           let defaultCollection = vaultListModel.collections(for: orgID).first(where: { !$0.readOnly }) {
            return .create(
                type: type,
                folderID: nil,
                organizationID: orgID,
                collectionIDs: [defaultCollection.id]
            )
        }
        return .create(type: type, folderID: vaultListModel.folderFilter)
    }

    var body: some View {
        Group {
            if usesPadSplitLayout {
                NavigationSplitView(columnVisibility: .constant(.all)) {
                    vaultListContent(isSplitView: true)
                        .navigationSplitViewColumnWidth(
                            min: dynamicTypeSize.isAccessibilitySize ? 340 : 300,
                            ideal: dynamicTypeSize.isAccessibilitySize ? 380 : 340,
                            max: dynamicTypeSize.isAccessibilitySize ? 440 : 400
                        )
                        .toolbar(removing: .sidebarToggle)
                        .navigationDestination(for: IOSVaultRoute.self) { route in
                            routeDestination(route, popOnMutate: false)
                        }
                } detail: {
                    if let selectedID = vaultListModel.selectedCipherID {
                        itemDetailDestination(cipherID: selectedID, popOnMutate: false)
                    } else {
                        ContentUnavailableView(
                            "Select an Item",
                            systemImage: "lock.fill",
                            description: Text("Choose an item from your vault to view its details.")
                        )
                    }
                }
                .navigationSplitViewStyle(.balanced)
            } else {
                NavigationStack(path: $navigationPath) {
                    vaultListContent(isSplitView: false)
                        .navigationDestination(for: IOSVaultRoute.self) { route in
                            routeDestination(route, popOnMutate: true)
                        }
                }
            }
        }
        .onGeometryChange(for: CGFloat.self) { proxy in
            proxy.size.width
        } action: { newWidth in
            availableWidth = newWidth
        }
        .vaultHaptic(.lightImpact, trigger: copyHapticTrigger)
        .vaultHaptic(.mediumImpact, trigger: trashHapticTrigger)
        .vaultHaptic(.selection, trigger: chipHapticTrigger)
        .task(id: reloadKey) {
            vaultListModel.sortPinnedFirst = usesPadSplitLayout
            await reloadVaultAndCounts()
        }
        .onChange(of: usesPadSplitLayout) { wasSplit, isSplit in
            vaultListModel.sortPinnedFirst = isSplit

            if !wasSplit, isSplit {
                // Promote active compact navigation target into the split-view selection/filter.
                if let topRoute = navigationPath.last {
                    switch topRoute {
                    case .item(let id), .pinnedItem(let id):
                        vaultListModel.selectedCipherID = id
                        hasExplicitSelection = true
                    case .folder(let folderID):
                        vaultListModel.folderFilter = folderID
                    case .hidden, .combinedHidden:
                        break
                    }
                    navigationPath.removeAll()
                }
            } else if wasSplit, !isSplit {
                // Preserve an explicitly opened item when collapsing from Split View into compact width.
                if let pendingScope = pendingCompactHiddenRoute.wrappedValue {
                    navigationPath = [.hidden(pendingScope)]
                    pendingCompactHiddenRoute.wrappedValue = nil
                } else if hasExplicitSelection,
                          let selectedID = vaultListModel.selectedCipherID,
                          navigationPath.isEmpty {
                    navigationPath = [.item(selectedID)]
                }
            }
        }
        .onChange(of: pendingCompactHiddenRoute.wrappedValue, initial: true) { _, newScope in
            guard let scope = newScope, !usesPadSplitLayout else { return }
            navigationPath = [.hidden(scope)]
            pendingCompactHiddenRoute.wrappedValue = nil
        }
        .onChange(of: pendingAuditCipherID.wrappedValue, initial: true) { _, targetID in
            guard let targetID else { return }
            pendingAuditCipherID.wrappedValue = nil
            vaultListModel.selectedCipherID = targetID
            hasExplicitSelection = true
            if !usesPadSplitLayout {
                navigationPath = [.item(targetID)]
            }
        }
        .onChange(of: navigationPath) { _, newPath in
            if case .item(let id) = newPath.last {
                vaultListModel.selectedCipherID = id
                hasExplicitSelection = true
            } else if case .pinnedItem(let id) = newPath.last {
                vaultListModel.selectedCipherID = id
                hasExplicitSelection = true
            }
        }
        .sheet(item: $editPresentation) { presentation in
            IOSItemEditHost(
                core: core,
                accountID: account.id,
                folders: vaultListModel.folders,
                organizations: vaultListModel.organizations,
                collections: vaultListModel.collections,
                presentation: presentation,
                onSaved: { saved in
                    editPresentation = nil
                    vaultListModel.selectedCipherID = saved.id
                    detailReloadToken &+= 1
                    Task {
                        await reloadVaultAndCounts()
                    }
                },
                onCancel: {
                    editPresentation = nil
                }
            )
            .presentationSizing(.form)
        }
        .alert("New Folder", isPresented: $isCreatingFolder) {
            TextField("Folder name", text: $newFolderName)
                .onSubmit {
                    let name = newFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !name.isEmpty else { return }
                    newFolderName = ""
                    isCreatingFolder = false
                    Task {
                        _ = try? await vaultListModel.createFolder(accountID: account.id, name: name)
                    }
                }
            Button("Save") {
                let name = newFolderName
                newFolderName = ""
                Task {
                    _ = try? await vaultListModel.createFolder(accountID: account.id, name: name)
                }
            }
            .disabled(newFolderName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            Button("Cancel", role: .cancel) {
                newFolderName = ""
            }
        }
        .alert(
            "Rename Folder",
            isPresented: Binding(
                get: { renamingFolder != nil },
                set: { if !$0 { renamingFolder = nil } }
            )
        ) {
            TextField("Folder name", text: $renameFolderName)
                .onSubmit {
                    guard let folder = renamingFolder else { return }
                    let updatedName = renameFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !updatedName.isEmpty else { return }
                    renamingFolder = nil
                    renameFolderName = ""
                    Task {
                        _ = try? await vaultListModel.renameFolder(
                            accountID: account.id,
                            folderID: folder.id,
                            name: updatedName
                        )
                    }
                }
            Button("Save") {
                guard let folder = renamingFolder else { return }
                let updatedName = renameFolderName
                renamingFolder = nil
                renameFolderName = ""
                Task {
                    _ = try? await vaultListModel.renameFolder(
                        accountID: account.id,
                        folderID: folder.id,
                        name: updatedName
                    )
                }
            }
            .disabled(renameFolderName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            Button("Cancel", role: .cancel) {
                renamingFolder = nil
                renameFolderName = ""
            }
        }
        .alert(
            deletingFolder.map { Text("Delete \"\($0.name)\"?") } ?? Text("Delete Folder?"),
            isPresented: Binding(
                get: { deletingFolder != nil },
                set: { if !$0 { deletingFolder = nil } }
            )
        ) {
            Button("Delete Folder", role: .destructive) {
                guard let folder = deletingFolder else { return }
                deletingFolder = nil
                navigationPath.removeAll { route in
                    if case .folder(let id) = route { return id == folder.id }
                    return false
                }
                Task {
                    do {
                        try await vaultListModel.deleteFolder(accountID: account.id, folderID: folder.id)
                        showResultToast(IOSLocalized.text("Deleted folder \"\(folder.name)\"", locale: locale))
                    } catch {
                        showResultToast(error.localizedDescription)
                    }
                }
            }
            Button("Cancel", role: .cancel) {
                deletingFolder = nil
            }
        } message: {
            if let folder = deletingFolder {
                Text("The \(folder.itemCount) item(s) in this folder will not be deleted and will move to Unfiled.")
            }
        }
        .alert(
            "Delete Item Permanently?",
            isPresented: Binding(
                get: { pendingPermanentDeleteCipherID != nil },
                set: { if !$0 { pendingPermanentDeleteCipherID = nil } }
            )
        ) {
            Button("Delete Permanently", role: .destructive) {
                guard let targetID = pendingPermanentDeleteCipherID else { return }
                pendingPermanentDeleteCipherID = nil
                if !usesPadSplitLayout && !navigationPath.isEmpty {
                    navigationPath.removeLast()
                }
                if vaultListModel.selectedCipherID == targetID {
                    vaultListModel.selectedCipherID = nil
                }
                Task {
                    do {
                        try await vaultListModel.permanentlyDeleteCipher(accountID: account.id, cipherID: targetID)
                        showResultToast(IOSLocalized.text("Deleted permanently", locale: locale))
                        await reloadVaultAndCounts()
                    } catch {
                        showResultToast(error.localizedDescription)
                    }
                }
            }
            Button("Cancel", role: .cancel) {
                pendingPermanentDeleteCipherID = nil
            }
        } message: {
            Text("This item will be permanently destroyed and cannot be recovered.")
        }
    }

    @ViewBuilder
    private func routeDestination(_ route: IOSVaultRoute, popOnMutate: Bool) -> some View {
        switch route {
        case .item(let cipherID):
            itemDetailDestination(cipherID: cipherID, popOnMutate: popOnMutate)

        case .pinnedItem(let cipherID):
            itemDetailDestination(cipherID: cipherID, popOnMutate: popOnMutate)
                .navigationTransition(.zoom(sourceID: cipherID, in: pinnedZoomNamespace))

        case .folder(let folderID):
            IOSFolderDetailView(
                core: core,
                account: account,
                folderID: folderID,
                revisionToken: "\(sessionModel.vaultChangeRevision)::\(detailReloadToken)",
                settingsModel: settingsModel,
                vaultListModel: vaultListModel,
                onCopyPassword: { summary in
                    copyPasswordFromList(summary: summary)
                },
                onNewItemInFolder: {
                    editPresentation = .create(type: .login, folderID: folderID)
                },
                onRenameFolder: { folder in
                    renamingFolder = folder
                    renameFolderName = folder.name
                },
                onDeleteFolder: { folder in
                    handleDeleteFolder(folder)
                    if folder.itemCount == 0 && !navigationPath.isEmpty {
                        navigationPath.removeLast()
                    }
                },
                onMutated: {
                    Task {
                        await reloadVaultAndCounts()
                    }
                }
            )

        case .hidden(let scope):
            IOSHiddenItemsView(
                core: core,
                accountID: account.id,
                scope: scope,
                includeArchivedSection: false,
                clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                folders: vaultListModel.folders,
                showUsername: settingsModel.showUsernamesInList,
                showWebsiteIcons: settingsModel.showWebsiteIcons,
                revisionToken: sessionModel.vaultChangeRevision,
                onSelectCipher: { cipherID in
                    vaultListModel.selectedCipherID = cipherID
                    hasExplicitSelection = true
                    if !usesPadSplitLayout {
                        navigationPath.append(.item(cipherID))
                    }
                },
                onMutated: {
                    Task {
                        await reloadVaultAndCounts()
                    }
                }
            )

        case .combinedHidden:
            IOSHiddenItemsView(
                core: core,
                accountID: account.id,
                scope: .trashed,
                includeArchivedSection: true,
                clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                folders: vaultListModel.folders,
                showUsername: settingsModel.showUsernamesInList,
                showWebsiteIcons: settingsModel.showWebsiteIcons,
                revisionToken: sessionModel.vaultChangeRevision,
                onSelectCipher: { cipherID in
                    vaultListModel.selectedCipherID = cipherID
                    hasExplicitSelection = true
                    if !usesPadSplitLayout {
                        navigationPath.append(.item(cipherID))
                    }
                },
                onMutated: {
                    Task {
                        await reloadVaultAndCounts()
                    }
                }
            )
        }
    }

    private func itemDetailDestination(cipherID: String, popOnMutate: Bool) -> some View {
        IOSItemDetailHost(
            core: core,
            accountID: account.id,
            cipherID: cipherID,
            clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
            folders: vaultListModel.folders,
            reloadToken: detailReloadToken,
            editCommandTrigger: editCommandTrigger,
            onEdit: { cipher, repromptPassword in
                editPresentation = .edit(cipher, repromptPassword: repromptPassword)
            },
            onTrash: {
                trashHapticTrigger &+= 1
                if popOnMutate && !navigationPath.isEmpty {
                    navigationPath.removeLast()
                }
                Task {
                    try? await vaultListModel.trashCipher(accountID: account.id, cipherID: cipherID)
                    await refreshHiddenCounts()
                }
            },
            onArchive: {
                trashHapticTrigger &+= 1
                if popOnMutate && !navigationPath.isEmpty {
                    navigationPath.removeLast()
                }
                Task {
                    let detail = try? await core.cipherDetail(accountID: account.id, cipherID: cipherID)
                    if detail?.archivedDate != nil {
                        do {
                            try await vaultListModel.unarchiveCipher(accountID: account.id, cipherID: cipherID)
                            if let name = detail?.name {
                                showResultToast(IOSLocalized.text("Unarchived \"\(name)\"", locale: locale))
                            }
                        } catch {
                            showResultToast(error.localizedDescription)
                        }
                    } else {
                        try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: cipherID)
                    }
                    await reloadVaultAndCounts()
                }
            },
            onToggleFavorite: {
                Task {
                    try? await vaultListModel.toggleFavorite(accountID: account.id, cipherID: cipherID)
                }
            },
            onRestore: {
                if popOnMutate && !navigationPath.isEmpty {
                    navigationPath.removeLast()
                }
                Task {
                    do {
                        try await vaultListModel.restoreCipher(accountID: account.id, cipherID: cipherID)
                        showResultToast(IOSLocalized.text("Restored item", locale: locale))
                        await reloadVaultAndCounts()
                    } catch {
                        showResultToast(error.localizedDescription)
                    }
                }
            },
            onDeletePermanently: {
                pendingPermanentDeleteCipherID = cipherID
            },
            onCloned: { cloned in
                let isInOrgOrCollectionTab = vaultListModel.organizationFilter != nil || vaultListModel.collectionFilter != nil
                if vaultListModel.favoritesOnly || isInOrgOrCollectionTab {
                    vaultListModel.applyFilters(
                        scope: .active,
                        typeFilter: nil,
                        folderFilter: cloned.folderID
                    )
                    if isInOrgOrCollectionTab {
                        onSwitchToVaultTab?()
                    }
                }
                vaultListModel.selectedCipherID = cloned.id
                hasExplicitSelection = true
                if !usesPadSplitLayout {
                    navigationPath = [.item(cloned.id)]
                }
                Task {
                    await reloadVaultAndCounts()
                }
            },
            onPasskeyDeleted: {
                Task {
                    await reloadVaultAndCounts()
                }
            }
        )
    }

    @ViewBuilder
    private func vaultListContent(isSplitView: Bool) -> some View {
        let isScopedSidebarView = (forcedTitleKey != nil || forcedVerbatimTitle != nil)
        let splitSelection = Binding<String?>(
            get: { vaultListModel.selectedCipherID },
            set: { newID in
                guard let newID else { return }
                vaultListModel.selectedCipherID = newID
                hasExplicitSelection = true
                onActivity()
            }
        )

        Group {
            if isSplitView && !vaultListModel.isMultiSelectMode {
                List(selection: splitSelection) {
                    vaultListSections(isSplitView: true, isScopedSidebarView: isScopedSidebarView)
                }
                .listStyle(.sidebar)
            } else if isSplitView {
                List {
                    vaultListSections(isSplitView: true, isScopedSidebarView: isScopedSidebarView)
                }
                .listStyle(.sidebar)
            } else {
                List {
                    vaultListSections(isSplitView: false, isScopedSidebarView: isScopedSidebarView)
                }
                .listStyle(.insetGrouped)
            }
        }
        .navigationTitle(resolvedNavigationTitle)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if vaultListModel.isMultiSelectMode {
                iosBulkActionBar
            }
        }
        .refreshable {
            onActivity()
            _ = try? await syncModel.sync(accountID: account.id)
            await reloadVaultAndCounts()
        }
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                if vaultListModel.isMultiSelectMode {
                    Button {
                        if vaultListModel.areAllDisplayedSelected {
                            vaultListModel.selectedCipherIDs.removeAll()
                        } else {
                            vaultListModel.selectAllDisplayed()
                        }
                    } label: {
                        Text(vaultListModel.areAllDisplayedSelected ? "Deselect All" : "Select All")
                    }
                    .disabled(vaultListModel.isPerformingBulkAction)
                } else {
                    Menu {
                        Picker("Sort By", selection: $vaultListModel.sortOrder) {
                            Text("Name").tag(VaultSortOrder.name)
                            Text("Modified Date").tag(VaultSortOrder.modifiedDate)
                            Text("Type").tag(VaultSortOrder.type)
                        }

                        Divider()

                        if !vaultListModel.summaries.isEmpty {
                            Button {
                                vaultListModel.selectedCipherIDs.removeAll()
                                vaultListModel.isMultiSelectMode = true
                            } label: {
                                Label("Select Items", systemImage: "checkmark.circle")
                            }
                        }

                        Button {
                            newFolderName = ""
                            isCreatingFolder = true
                        } label: {
                            Label("New Folder", systemImage: "folder.badge.plus")
                        }

                        Button {
                            Task {
                                _ = try? await syncModel.sync(accountID: account.id)
                                await reloadVaultAndCounts()
                            }
                        } label: {
                            Label("Sync Vault", systemImage: "arrow.triangle.2.circlepath")
                        }
                    } label: {
                        Image(systemName: "ellipsis")
                    }
                    .accessibilityLabel("Vault Options")
                }
            }

            ToolbarItemGroup(placement: .topBarTrailing) {
                if vaultListModel.isMultiSelectMode {
                    Button("Done") {
                        vaultListModel.exitMultiSelectMode()
                    }
                    .disabled(vaultListModel.isPerformingBulkAction)
                } else {
                    Menu {
                        Button {
                            editPresentation = makeCreatePresentation(type: .login)
                        } label: {
                            Label("Login", systemImage: "key.fill")
                        }
                        Button {
                            editPresentation = makeCreatePresentation(type: .card)
                        } label: {
                            Label("Card", systemImage: "creditcard.fill")
                        }
                        Button {
                            editPresentation = makeCreatePresentation(type: .identity)
                        } label: {
                            Label("Identity", systemImage: "person.text.rectangle.fill")
                        }
                        Button {
                            editPresentation = makeCreatePresentation(type: .secureNote)
                        } label: {
                            Label("Secure Note", systemImage: "note.text")
                        }
                        Button {
                            editPresentation = makeCreatePresentation(type: .sshKey)
                        } label: {
                            Label("SSH Key", systemImage: "terminal.fill")
                        }
                    } label: {
                        Image(systemName: "plus")
                    }
                    .accessibilityLabel("New Item")
                    .accessibilityIdentifier("new-item-menu-button")

                    IOSSettingsGearButton(action: onOpenSettings)
                }
            }
        }
    }

    @ViewBuilder
    private func vaultListSections(isSplitView: Bool, isScopedSidebarView: Bool) -> some View {
            if !isScopedSidebarView {
                Section {
                    IOSTypeFilterStrip(
                        vaultListModel: vaultListModel,
                        onChipChanged: {
                            chipHapticTrigger &+= 1
                            onActivity()
                        }
                    )
                    .listRowInsets(EdgeInsets(top: 2, leading: 0, bottom: 2, trailing: 0))
                    .listRowBackground(Color.clear)
                }
            }

            if let error = vaultListModel.errorMessage {
                Section {
                    Label(error, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                        .font(VaultTokens.Typography.footnote)
                }
            }

            if vaultListModel.searchIndexStatus != .ready && !vaultListModel.isSearchDeferred {
                Section {
                    SearchRecoveryStatusBanner(
                        status: vaultListModel.searchIndexStatus,
                        isRetrying: vaultListModel.isRetryingSearchIndex,
                        onRetry: {
                            onActivity()
                            Task {
                                await vaultListModel.retrySearchIndex(accountID: account.id)
                            }
                        }
                    )
                    .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                    .listRowBackground(Color.clear)
                }
            }

            // 4-column Pinned overview grid (2-column at AX1-AX5) with matched zoom transition (§3.7, §5.3)
            if showPinnedOverview {
                let pinnedColumns = dynamicTypeSize.isAccessibilitySize ? 2 : 4
                Section("Pinned") {
                    LazyVGrid(
                        columns: Array(repeating: GridItem(.flexible(), spacing: 8), count: pinnedColumns),
                        spacing: 12
                    ) {
                        ForEach(vaultListModel.pinnedSummaries.prefix(4)) { pinned in
                            NavigationLink(value: IOSVaultRoute.pinnedItem(pinned.id)) {
                                VStack(spacing: 7) {
                                    ItemTileBadge(
                                        symbolName: pinned.type.symbolName,
                                        monogram: pinned.name,
                                        accentColor: pinned.type.accentColor,
                                        size: 52
                                    )
                                    Text(pinned.name)
                                        .font(VaultTokens.Typography.footnote.weight(.medium))
                                        .foregroundStyle(.primary)
                                        .lineLimit(dynamicTypeSize.isAccessibilitySize ? 2 : 1)
                                        .multilineTextAlignment(.center)
                                }
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 4)
                            }
                            .buttonStyle(VaultPressButtonStyle(pressedScale: 0.95))
                            .matchedTransitionSource(id: pinned.id, in: pinnedZoomNamespace)
                        }
                    }
                    .padding(.vertical, 6)
                }
            }

            if !isScopedSidebarView && (!isSplitView || !vaultListModel.folders.isEmpty || vaultListModel.folderFilter != nil || vaultListModel.unfiledOnly) {
                Section {
                    if vaultListModel.folderFilter != nil || vaultListModel.unfiledOnly {
                        Button {
                            vaultListModel.folderFilter = nil
                            vaultListModel.unfiledOnly = false
                            onActivity()
                        } label: {
                            Label("All Folders", systemImage: "folder")
                        }
                    }

                    if vaultListModel.folders.isEmpty && !isSplitView {
                        Text("No folders yet")
                            .font(VaultTokens.Typography.subheadline)
                            .foregroundStyle(.secondary)
                    }

                    ForEach(vaultListModel.folders) { folder in
                        Group {
                            if isSplitView {
                                Button {
                                    vaultListModel.folderFilter = (vaultListModel.folderFilter == folder.id) ? nil : folder.id
                                    onActivity()
                                } label: {
                                    HStack {
                                        Label(
                                            folder.name,
                                            systemImage: vaultListModel.folderFilter == folder.id ? "folder.fill" : "folder"
                                        )
                                        Spacer()
                                        Text("\(folder.itemCount)")
                                            .font(VaultTokens.Typography.footnote)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                .tint(.primary)
                                .accessibilityAddTraits(vaultListModel.folderFilter == folder.id ? .isSelected : [])
                            } else {
                                NavigationLink(value: IOSVaultRoute.folder(folder.id)) {
                                    HStack {
                                        Label(folder.name, systemImage: "folder")
                                        Spacer()
                                        Text("\(folder.itemCount)")
                                            .font(VaultTokens.Typography.footnote)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }
                        .contextMenu {
                            Button {
                                editPresentation = .create(type: .login, folderID: folder.id)
                            } label: {
                                Label("New Item in Folder", systemImage: "plus")
                            }
                            Button {
                                renamingFolder = folder
                                renameFolderName = folder.name
                            } label: {
                                Label("Rename Folder", systemImage: "pencil")
                            }
                            Button(role: .destructive) {
                                handleDeleteFolder(folder)
                            } label: {
                                Label("Delete Folder", systemImage: "trash")
                            }
                        }
                    }

                    if vaultListModel.unfiledCount > 0 {
                        Button {
                            vaultListModel.unfiledOnly.toggle()
                            onActivity()
                        } label: {
                            HStack {
                                Label(
                                    "Unfiled",
                                    systemImage: vaultListModel.unfiledOnly ? "tray.fill" : "tray"
                                )
                                .foregroundStyle(vaultListModel.unfiledOnly ? Color.accentColor : .primary)
                                Spacer()
                                if vaultListModel.unfiledOnly {
                                    Image(systemName: "checkmark")
                                        .font(.footnote.weight(.semibold))
                                        .foregroundStyle(Color.accentColor)
                                        .accessibilityHidden(true)
                                }
                                Text("\(vaultListModel.unfiledCount)")
                                    .font(VaultTokens.Typography.footnote)
                                    .foregroundStyle(vaultListModel.unfiledOnly ? Color.accentColor : .secondary)
                            }
                        }
                        .tint(.primary)
                        .accessibilityAddTraits(vaultListModel.unfiledOnly ? .isSelected : [])
                    }
                } header: {
                    HStack {
                        Text("Folders")
                        Spacer()
                        Button {
                            newFolderName = ""
                            isCreatingFolder = true
                        } label: {
                            Image(systemName: "plus")
                                .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: 28, alignment: .trailing)
                                .contentShape(Rectangle().inset(by: -8))
                        }
                        .accessibilityLabel("New Folder")
                    }
                }
            }

            let enabledOrgs = vaultListModel.organizations.filter(\.enabled)
            if !isScopedSidebarView && !enabledOrgs.isEmpty {
                Section("Collections") {
                    if vaultListModel.organizationFilter != nil || vaultListModel.collectionFilter != nil {
                        Button {
                            vaultListModel.organizationFilter = nil
                            vaultListModel.collectionFilter = nil
                            onActivity()
                        } label: {
                            Label("All Collections", systemImage: "rectangle.stack")
                        }
                    }

                    ForEach(enabledOrgs) { org in
                        Button {
                            if vaultListModel.organizationFilter == org.id && vaultListModel.collectionFilter == nil {
                                vaultListModel.organizationFilter = nil
                            } else {
                                vaultListModel.collectionFilter = nil
                                vaultListModel.organizationFilter = org.id
                            }
                            onActivity()
                        } label: {
                            HStack {
                                Label(org.name, systemImage: "building.2")
                                Spacer()
                                if vaultListModel.organizationFilter == org.id && vaultListModel.collectionFilter == nil {
                                    Image(systemName: "checkmark")
                                        .font(.footnote.weight(.semibold))
                                        .foregroundStyle(Color.accentColor)
                                }
                            }
                        }
                        .tint(.primary)

                        ForEach(vaultListModel.collections(for: org.id)) { collection in
                            Button {
                                if vaultListModel.collectionFilter == collection.id {
                                    vaultListModel.collectionFilter = nil
                                } else {
                                    vaultListModel.organizationFilter = nil
                                    vaultListModel.collectionFilter = collection.id
                                }
                                onActivity()
                            } label: {
                                HStack {
                                    Label(collection.name, systemImage: "rectangle.stack")
                                        .padding(.leading, 12)
                                    Spacer()
                                    if vaultListModel.collectionFilter == collection.id {
                                        Image(systemName: "checkmark")
                                            .font(.footnote.weight(.semibold))
                                            .foregroundStyle(Color.accentColor)
                                    }
                                }
                            }
                            .tint(.primary)
                            .contextMenu {
                                if !collection.readOnly {
                                    Button {
                                        editPresentation = .create(
                                            type: .login,
                                            folderID: nil,
                                            organizationID: collection.organizationID,
                                            collectionIDs: [collection.id]
                                        )
                                    } label: {
                                        Label("New Item in Collection", systemImage: "plus")
                                    }
                                }
                            }
                        }
                    }
                }
            }

            Section {
                if vaultListModel.isLoading && vaultListModel.summaries.isEmpty {
                    ProgressView()
                        .frame(maxWidth: .infinity, alignment: .center)
                } else if vaultListModel.isSearchDeferred {
                    DeferredSearchStateView(
                        status: vaultListModel.searchIndexStatus,
                        query: vaultListModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines),
                        isRetrying: vaultListModel.isRetryingSearchIndex,
                        onClearSearch: {
                            onActivity()
                            Task {
                                await vaultListModel.clearSearchAndBrowse(accountID: account.id)
                            }
                        },
                        onRetry: {
                            onActivity()
                            Task {
                                await vaultListModel.retrySearchIndex(accountID: account.id)
                            }
                        }
                    )
                    .listRowBackground(Color.clear)
                } else if syncModel.isSyncing && vaultListModel.summaries.isEmpty {
                    ProgressView()
                        .frame(maxWidth: .infinity, alignment: .center)
                } else if vaultListModel.summaries.isEmpty {
                    ContentUnavailableView(
                        "No Vault Items",
                        systemImage: "lock.fill",
                        description: Text("Create a new item or clear active filters to view your vault.")
                    )
                    .listRowBackground(Color.clear)
                } else {
                    ForEach(vaultListModel.summaries) { summary in
                        vaultItemRowLink(summary: summary, isSplitView: isSplitView)
                            .accessibilityIdentifier("vault-item-\(summary.id)")
                            .onAppear {
                                Task {
                                    await vaultListModel.loadNextPageIfNeeded(
                                        accountID: account.id,
                                        currentItemID: summary.id
                                    )
                                }
                            }
                            // Leading swipe: Copy Password (§1.1 #14; disabled during multi-select)
                            .swipeActions(edge: .leading, allowsFullSwipe: true) {
                                if !vaultListModel.isMultiSelectMode, summary.type == .login {
                                    Button {
                                        copyPasswordFromList(summary: summary)
                                    } label: {
                                        Label("Copy Password", systemImage: "key.fill")
                                    }
                                    .tint(.blue)
                                }
                            }
                            // Trailing swipe: Trash + Archive (disabled during multi-select)
                            .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                                if !vaultListModel.isMultiSelectMode {
                                    Button(role: .destructive) {
                                        trashHapticTrigger &+= 1
                                        Task {
                                            try? await vaultListModel.trashCipher(accountID: account.id, cipherID: summary.id)
                                            await refreshHiddenCounts()
                                        }
                                    } label: {
                                        Label("Trash", systemImage: "trash")
                                    }

                                    Button {
                                        trashHapticTrigger &+= 1
                                        Task {
                                            try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: summary.id)
                                            await refreshHiddenCounts()
                                        }
                                    } label: {
                                        Label("Archive", systemImage: "archivebox")
                                    }
                                    .tint(.orange)
                                }
                            }
                            // Context menu matches swipe order: Copy Password first, Trash second (§1.1 #14)
                            .contextMenu {
                                if !vaultListModel.isMultiSelectMode {
                                    if summary.type == .login {
                                        Button {
                                            copyPasswordFromList(summary: summary)
                                        } label: {
                                            Label("Copy Password", systemImage: "key.fill")
                                        }
                                    }
                                    Button(role: .destructive) {
                                        trashHapticTrigger &+= 1
                                        Task {
                                            try? await vaultListModel.trashCipher(accountID: account.id, cipherID: summary.id)
                                            await refreshHiddenCounts()
                                        }
                                    } label: {
                                        Label("Move to Trash", systemImage: "trash")
                                    }
                                    Button {
                                        trashHapticTrigger &+= 1
                                        Task {
                                            try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: summary.id)
                                            await refreshHiddenCounts()
                                        }
                                    } label: {
                                        Label("Archive", systemImage: "archivebox")
                                    }
                                }
                            }
                            .tag(summary.id)
                    }
                }
            } header: {
                itemsSectionHeaderView
            }

            if !isScopedSidebarView {
                Section("Hidden Items") {
                    NavigationLink(value: isSplitView ? IOSVaultRoute.hidden(.archived) : IOSVaultRoute.combinedHidden) {
                        HStack {
                            Label("Archived", systemImage: "archivebox")
                            Spacer()
                            Text("\(archivedCount)")
                                .font(VaultTokens.Typography.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }

                    NavigationLink(value: isSplitView ? IOSVaultRoute.hidden(.trashed) : IOSVaultRoute.combinedHidden) {
                        HStack {
                            Label("Trash", systemImage: "trash")
                            Spacer()
                            Text("\(trashedCount)")
                                .font(VaultTokens.Typography.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .accessibilityIdentifier("hidden-trash-row")
                }
            }
    }

    @ViewBuilder
    private var iosBulkActionBar: some View {
        let selected = vaultListModel.selectedCipherIDs
        let disabled = selected.isEmpty || vaultListModel.isPerformingBulkAction

        HStack(spacing: VaultTokens.Spacing.md) {
            Text("\(selected.count) selected")
                .font(VaultTokens.Typography.footnote.weight(.semibold))
                .foregroundStyle(.secondary)
                .monospacedDigit()

            Spacer()

            Menu {
                Button("Unfiled") {
                    Task {
                        let result = await vaultListModel.bulkMoveToFolder(
                            accountID: account.id,
                            cipherIDs: selected,
                            folderID: nil
                        )
                        await refreshHiddenCounts()
                        showResultToast(iosBulkToast(verb: "Moved", result: result))
                    }
                }
                if !vaultListModel.folders.isEmpty {
                    Divider()
                    ForEach(vaultListModel.folders) { folder in
                        Button(folder.name) {
                            Task {
                                let result = await vaultListModel.bulkMoveToFolder(
                                    accountID: account.id,
                                    cipherIDs: selected,
                                    folderID: folder.id
                                )
                                await refreshHiddenCounts()
                                showResultToast(iosBulkToast(verb: "Moved", result: result))
                            }
                        }
                    }
                }
            } label: {
                Label("Folder", systemImage: "folder")
                    .labelStyle(.iconOnly)
                    .frame(minWidth: 36, minHeight: 36)
            }
            .disabled(disabled)
            .accessibilityLabel("Move to Folder")

            Button {
                trashHapticTrigger &+= 1
                Task {
                    let result = await vaultListModel.bulkArchive(
                        accountID: account.id,
                        cipherIDs: selected
                    )
                    await refreshHiddenCounts()
                    showResultToast(iosBulkToast(verb: "Archived", result: result))
                }
            } label: {
                Image(systemName: "archivebox")
                    .frame(minWidth: 36, minHeight: 36)
            }
            .disabled(disabled)
            .accessibilityLabel("Archive Selected")

            Button(role: .destructive) {
                trashHapticTrigger &+= 1
                Task {
                    let result = await vaultListModel.bulkTrash(
                        accountID: account.id,
                        cipherIDs: selected
                    )
                    await refreshHiddenCounts()
                    showResultToast(iosBulkToast(verb: "Trashed", result: result))
                }
            } label: {
                Image(systemName: "trash")
                    .frame(minWidth: 36, minHeight: 36)
            }
            .disabled(disabled)
            .accessibilityLabel("Trash Selected")
        }
        .padding(.horizontal, VaultTokens.Spacing.lg)
        .padding(.vertical, VaultTokens.Spacing.sm)
        .background(.bar)
        .overlay(alignment: .top) {
            Divider()
        }
    }

    private func iosBulkToast(verb: String, result: VaultListViewModel.BulkOperationResult) -> String {
        let ok = result.succeededCount
        let skipped = result.failedCount
        switch verb {
        case "Moved":
            return skipped > 0
                ? IOSLocalized.text("Moved \(ok) items (\(skipped) skipped)", locale: locale)
                : IOSLocalized.text("Moved \(ok) items", locale: locale)
        case "Archived":
            return skipped > 0
                ? IOSLocalized.text("Archived \(ok) items (\(skipped) skipped)", locale: locale)
                : IOSLocalized.text("Archived \(ok) items", locale: locale)
        default:
            return skipped > 0
                ? IOSLocalized.text("Moved \(ok) items to Trash (\(skipped) skipped)", locale: locale)
                : IOSLocalized.text("Moved \(ok) items to Trash", locale: locale)
        }
    }

    @ViewBuilder
    private func vaultItemRowLink(summary: CipherSummary, isSplitView: Bool) -> some View {
        if vaultListModel.isMultiSelectMode {
            let isChecked = vaultListModel.selectedCipherIDs.contains(summary.id)
            Button {
                chipHapticTrigger &+= 1
                if isChecked {
                    vaultListModel.selectedCipherIDs.remove(summary.id)
                } else {
                    vaultListModel.selectedCipherIDs.insert(summary.id)
                }
            } label: {
                HStack(spacing: VaultTokens.Spacing.sm) {
                    Image(systemName: isChecked ? "checkmark.circle.fill" : "circle")
                        .font(.title3)
                        .foregroundStyle(isChecked ? Color.accentColor : .secondary)
                    VaultItemRow(
                        summary: summary,
                        showUsername: settingsModel.showUsernamesInList,
                        showWebsiteIcons: settingsModel.showWebsiteIcons
                    )
                }
            }
            .tint(.primary)
        } else if isSplitView {
            NavigationLink(value: summary.id) {
                VaultItemRow(
                    summary: summary,
                    showUsername: settingsModel.showUsernamesInList,
                    showWebsiteIcons: settingsModel.showWebsiteIcons,
                    isSelected: vaultListModel.selectedCipherID == summary.id
                )
            }
        } else {
            NavigationLink(value: IOSVaultRoute.item(summary.id)) {
                VaultItemRow(
                    summary: summary,
                    showUsername: settingsModel.showUsernamesInList,
                    showWebsiteIcons: settingsModel.showWebsiteIcons
                )
            }
        }
    }

    private var resolvedNavigationTitle: Text {
        if let forcedVerbatimTitle {
            return Text(verbatim: forcedVerbatimTitle)
        }
        if let forcedTitleKey {
            return Text(forcedTitleKey)
        }
        return Text("Vault")
    }

    @ViewBuilder
    private var itemsSectionHeaderView: some View {
        if let collectionID = vaultListModel.collectionFilter,
           let collection = vaultListModel.collections.first(where: { $0.id == collectionID }) {
            Text(verbatim: collection.name)
        } else if let organizationID = vaultListModel.organizationFilter,
                  let organization = vaultListModel.organizations.first(where: { $0.id == organizationID }) {
            Text(verbatim: organization.name)
        } else if vaultListModel.unfiledOnly {
            Text("Unfiled")
        } else if let folderID = vaultListModel.folderFilter,
                  let folder = vaultListModel.folders.first(where: { $0.id == folderID }) {
            Text(verbatim: folder.name)
        } else if vaultListModel.favoritesOnly {
            Text("Pinned")
        } else if vaultListModel.codesOnly {
            Text("Codes")
        } else if let typeFilter = vaultListModel.typeFilter {
            Text(Self.label(for: typeFilter))
        } else {
            Text("All Items")
        }
    }

    private func handleDeleteFolder(_ folder: FolderSummary) {
        if folder.itemCount == 0 {
            // Empty folders delete immediately without confirmation (§5.7, §9.2)
            Task {
                do {
                    try await vaultListModel.deleteFolder(accountID: account.id, folderID: folder.id)
                    showResultToast(IOSLocalized.text("Deleted folder \"\(folder.name)\"", locale: locale))
                } catch {
                    showResultToast(error.localizedDescription)
                }
            }
        } else {
            deletingFolder = folder
        }
    }

    private func copyPasswordFromList(summary: CipherSummary) {
        Task {
            if let secret = try? await core.revealSecret(
                accountID: account.id,
                cipherID: summary.id,
                field: .password
            ) {
                platformBridge.copySecret(secret, lifetime: settingsModel.clipboardLifetime.timeInterval)
                try? await core.recordUse(accountID: account.id, cipherID: summary.id, context: "list.swipe")
                copyHapticTrigger &+= 1
                showResultToast(IOSLocalized.text("Copied password", locale: locale))
            }
        }
    }

    private func showResultToast(_ message: String) {
        vaultListModel.dismissUndoBanner()
        toastCoordinator?.show(message: message, duration: VaultMotion.resultToastDuration)
    }

    private func reloadVaultAndCounts() async {
        await vaultListModel.load(accountID: account.id)
        await refreshHiddenCounts()
    }

    private func refreshHiddenCounts() async {
        if vaultListModel.hasLoadedSnapshot(accountID: account.id, scope: vaultListModel.scope) {
            archivedCount = vaultListModel.archivedCount
            trashedCount = vaultListModel.trashedCount
            return
        }
        let overview: VaultOverview?
        if let recovery = core as? any SearchRecoveryServicing {
            overview = try? await recovery.interactiveVaultOverview(accountID: account.id)
        } else {
            overview = try? await core.vaultOverview(accountID: account.id)
        }
        if let overview {
            archivedCount = overview.archivedCount
            trashedCount = overview.trashedCount
        }
    }

    private static func label(for type: CipherType) -> LocalizedStringKey {
        switch type {
        case .login:
            return "Logins"
        case .secureNote:
            return "Secure Notes"
        case .card:
            return "Cards"
        case .identity:
            return "Identities"
        case .sshKey:
            return "SSH Keys"
        }
    }
}
