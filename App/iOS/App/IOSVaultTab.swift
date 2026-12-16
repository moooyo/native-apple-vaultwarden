import SwiftUI
import VaultCore
import VaultPrimitives
import VaultUI

// MARK: - Vault Tab

enum IOSVaultRoute: Hashable {
    case item(String)
    case pinnedItem(String)
    case folder(String)
    case hidden(VaultScope)
    case combinedHidden
}

enum IOSEditPresentation: Identifiable {
    case create(type: CipherType, folderID: String?)
    case edit(PlaintextCipher, repromptPassword: String? = nil)

    var id: String {
        switch self {
        case .create(let type, let folderID): "create-\(type.rawValue)-\(folderID ?? "none")"
        case .edit(let cipher, _): "edit-\(cipher.id ?? "new")"
        }
    }
}

struct IOSVaultTab: View {
    let session: VaultSession
    let store: VaultStore
    let account: AccountInfo
    let settingsModel: SettingsViewModel
    @Bindable var vaultListModel: VaultListViewModel
    let syncModel: SyncStatusViewModel
    let commandCoordinator: WorkspaceCommandCoordinator
    var forcedTitleKey: LocalizedStringKey? = nil
    var forcedVerbatimTitle: String? = nil
    var pendingCompactHiddenRoute: Binding<VaultScope?> = .constant(nil)
    var editCommandTrigger: Int = 0
    var deletedFolderID: String? = nil
    var permanentlyDeletedCipherIDs: Set<String> = []
    let onOpenSettings: () -> Void
    let onActivity: () -> Void

    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.locale) private var locale
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.vaultToastCoordinator) private var toastCoordinator

    @Namespace private var pinnedZoomNamespace
    @State private var availableWidth: CGFloat = 0
    @State private var navigationPath: [IOSVaultRoute] = []
    @State private var hasExplicitSelection = false
    @State private var editPresentation: IOSEditPresentation?
    @State private var trashHapticTrigger = 0
    @State private var chipHapticTrigger = 0
    @State private var detailReloadToken = 0

    private static let creatableTypes: [(type: CipherType, title: LocalizedStringKey, symbol: String)] = [
        (.login, "Login", "key.fill"),
        (.card, "Card", "creditcard.fill"),
        (.identity, "Identity", "person.text.rectangle.fill"),
        (.secureNote, "Secure Note", "note.text"),
        (.sshKey, "SSH Key", "terminal.fill"),
    ]

    private var usesPadSplitLayout: Bool {
        let minSplitWidth: CGFloat = dynamicTypeSize.isAccessibilitySize ? 960 : 680
        let meetsWidth = availableWidth == 0 ? !dynamicTypeSize.isAccessibilitySize : availableWidth >= minSplitWidth
        return horizontalSizeClass == .regular && meetsWidth
    }

    private var showPinnedOverview: Bool {
        !usesPadSplitLayout
            && vaultListModel.typeFilter == nil
            && !vaultListModel.onlyFavorites
            && !vaultListModel.onlyWithTOTP
            && vaultListModel.folderFilter == nil
            && !vaultListModel.unfiledOnly
            && !vaultListModel.pinnedSummaries.isEmpty
    }

    private func makeCreatePresentation(type: CipherType) -> IOSEditPresentation {
        let defaults = NewItemDefaults.resolve(from: vaultListModel, preferredType: type)
        return .create(type: defaults.type, folderID: defaults.folderID)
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
                        .navigationDestination(for: IOSVaultRoute.self) { routeDestination($0, popOnMutate: false) }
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
                        .navigationDestination(for: IOSVaultRoute.self) { routeDestination($0, popOnMutate: true) }
                }
            }
        }
        .onGeometryChange(for: CGFloat.self, of: \.size.width) { availableWidth = $0 }
        .vaultHaptic(.mediumImpact, trigger: trashHapticTrigger)
        .vaultHaptic(.selection, trigger: chipHapticTrigger)
        .onChange(of: usesPadSplitLayout) { wasSplit, isSplit in
            if !wasSplit, isSplit, let topRoute = navigationPath.last {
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
            } else if wasSplit, !isSplit {
                if let pendingScope = pendingCompactHiddenRoute.wrappedValue {
                    navigationPath = [.hidden(pendingScope)]
                    pendingCompactHiddenRoute.wrappedValue = nil
                } else if hasExplicitSelection, let selectedID = vaultListModel.selectedCipherID, navigationPath.isEmpty {
                    navigationPath = [.item(selectedID)]
                }
            }
        }
        .onChange(of: pendingCompactHiddenRoute.wrappedValue, initial: true) { _, newScope in
            guard let scope = newScope, !usesPadSplitLayout else { return }
            navigationPath = [.hidden(scope)]
            pendingCompactHiddenRoute.wrappedValue = nil
        }
        .onChange(of: navigationPath) { _, newPath in
            switch newPath.last {
            case .item(let id), .pinnedItem(let id):
                vaultListModel.selectedCipherID = id
                hasExplicitSelection = true
            default:
                break
            }
        }
        .sheet(item: $editPresentation) { presentation in
            IOSItemEditHost(
                session: session,
                accountID: account.id,
                folders: vaultListModel.folders,
                presentation: presentation,
                onSaved: { saved in
                    editPresentation = nil
                    vaultListModel.selectedCipherID = saved.id
                    detailReloadToken &+= 1
                    Task { await store.refreshVaultProjections() }
                },
                onCancel: { editPresentation = nil }
            )
            .presentationSizing(.form)
        }
        .onChange(of: deletedFolderID) { _, removedID in
            guard let removedID else { return }
            navigationPath.removeAll { if case .folder(let id) = $0 { return id == removedID }; return false }
        }
        .onChange(of: permanentlyDeletedCipherIDs) { _, deletedIDs in
            guard !deletedIDs.isEmpty else { return }
            navigationPath.removeAll {
                switch $0 {
                case .item(let id), .pinnedItem(let id): deletedIDs.contains(id)
                default: false
                }
            }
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
                session: session,
                store: store,
                account: account,
                folderID: folderID,
                settingsModel: settingsModel,
                vaultListModel: vaultListModel,
                onCopyPassword: { copyPasswordFromList(summary: $0) },
                onNewItemInFolder: { editPresentation = .create(type: .login, folderID: folderID) },
                onRenameFolder: { commandCoordinator.beginRenameFolder($0) },
                onDeleteFolder: { folder in
                    commandCoordinator.beginDeleteFolder(folder)
                    if folder.itemCount == 0 && !navigationPath.isEmpty { navigationPath.removeLast() }
                }
            )

        case .hidden(let scope):
            hiddenDestinationView(scope: scope, includeArchivedSection: false)

        case .combinedHidden:
            hiddenDestinationView(scope: .trashed, includeArchivedSection: true)
        }
    }

    private func hiddenDestinationView(scope: VaultScope, includeArchivedSection: Bool) -> some View {
        IOSHiddenItemsView(
            session: session,
            store: store,
            accountID: account.id,
            scope: scope,
            includeArchivedSection: includeArchivedSection,
            clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
            folders: vaultListModel.folders,
            showUsername: settingsModel.showUsernamesInList,
            onSelectCipher: { cipherID in
                vaultListModel.selectedCipherID = cipherID
                hasExplicitSelection = true
                if !usesPadSplitLayout { navigationPath.append(.item(cipherID)) }
            }
        )
    }

    private func itemDetailDestination(cipherID: String, popOnMutate: Bool) -> some View {
        IOSItemDetailHost(
            session: session,
            accountID: account.id,
            cipherID: cipherID,
            clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
            folders: vaultListModel.folders,
            reloadToken: detailReloadToken,
            editCommandTrigger: editCommandTrigger,
            onEdit: { editPresentation = .edit($0, repromptPassword: $1) },
            onTrash: {
                trashHapticTrigger &+= 1
                if popOnMutate && !navigationPath.isEmpty { navigationPath.removeLast() }
                Task { try? await vaultListModel.softDeleteCipher(cipherID: cipherID) }
            },
            onArchive: {
                trashHapticTrigger &+= 1
                if popOnMutate && !navigationPath.isEmpty { navigationPath.removeLast() }
                Task {
                    if store.allSummaries.first(where: { $0.id == cipherID })?.isArchived == true {
                        do {
                            let unarchived = try await vaultListModel.unarchiveCipher(cipherID: cipherID)
                            toastCoordinator?.show(message: IOSLocalized.text("Unarchived \"\(unarchived.name)\"", locale: locale))
                        } catch {
                            toastCoordinator?.show(message: VaultCoreError.map(error).localizedDescription)
                        }
                    } else {
                        _ = try? await vaultListModel.archiveCipher(cipherID: cipherID)
                    }
                }
            },
            onToggleFavorite: { Task { _ = try? await vaultListModel.toggleFavorite(cipherID: cipherID) } },
            onRestore: {
                if popOnMutate && !navigationPath.isEmpty { navigationPath.removeLast() }
                Task {
                    do {
                        _ = try await vaultListModel.restoreCipher(cipherID: cipherID)
                        toastCoordinator?.show(message: IOSLocalized.text("Restored item", locale: locale))
                    } catch {
                        toastCoordinator?.show(message: VaultCoreError.map(error).localizedDescription)
                    }
                }
            },
            onDeletePermanently: {
                commandCoordinator.destructiveConfirmation = .permanentlyDeleteCipher(id: cipherID)
            },
            onCloned: { cloned in
                if vaultListModel.onlyFavorites {
                    vaultListModel.resetFilters(keepingScope: false)
                    vaultListModel.folderFilter = cloned.folderID
                }
                vaultListModel.selectedCipherID = cloned.id
                hasExplicitSelection = true
                if !usesPadSplitLayout { navigationPath = [.item(cloned.id)] }
                Task {
                    await store.refreshVaultProjections()
                    await vaultListModel.reload()
                }
            },
            onPasskeyDeleted: {
                Task {
                    await store.refreshVaultProjections()
                    await vaultListModel.reload()
                }
            }
        )
    }

    @ViewBuilder
    private func vaultListContent(isSplitView: Bool) -> some View {
        let isScopedSidebarView = forcedTitleKey != nil || forcedVerbatimTitle != nil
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
                List { vaultListSections(isSplitView: true, isScopedSidebarView: isScopedSidebarView) }
                    .listStyle(.sidebar)
            } else {
                List { vaultListSections(isSplitView: false, isScopedSidebarView: isScopedSidebarView) }
                    .listStyle(.insetGrouped)
            }
        }
        .navigationTitle(resolvedNavigationTitle)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if vaultListModel.isMultiSelectMode { iosBulkActionBar }
        }
        .refreshable {
            onActivity()
            _ = try? await syncModel.sync(forceFullSync: false)
        }
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                if vaultListModel.isMultiSelectMode {
                    Button(vaultListModel.areAllDisplayedSelected ? "Deselect All" : "Select All") {
                        if vaultListModel.areAllDisplayedSelected {
                            vaultListModel.selectedCipherIDs.removeAll()
                        } else {
                            vaultListModel.selectAllDisplayed()
                        }
                    }
                    .disabled(vaultListModel.isMutating)
                } else {
                    Menu {
                        Picker("Sort By", selection: $vaultListModel.sortOrder) {
                            Text("Name (A–Z)").tag(VaultSortOrder.nameAscending)
                            Text("Name (Z–A)").tag(VaultSortOrder.nameDescending)
                            Text("Recently Used").tag(VaultSortOrder.recentlyUsed)
                            Text("Modified Date").tag(VaultSortOrder.recentlyModified)
                            Text("Created Date").tag(VaultSortOrder.recentlyCreated)
                        }
                        Divider()
                        if !vaultListModel.items.isEmpty {
                            Button {
                                vaultListModel.selectedCipherIDs.removeAll()
                                vaultListModel.isMultiSelectMode = true
                            } label: { Label("Select Items", systemImage: "checkmark.circle") }
                        }
                        Button { commandCoordinator.beginCreateFolder() } label: {
                            Label("New Folder", systemImage: "folder.badge.plus")
                        }
                        Button {
                            Task {
                                do {
                                    _ = try await syncModel.sync(forceFullSync: false)
                                    toastCoordinator?.show(message: IOSLocalized.text("Vault synced", locale: locale))
                                } catch {
                                    toastCoordinator?.show(message: VaultCoreError.map(error).localizedDescription)
                                }
                            }
                        } label: { Label("Sync Vault", systemImage: "arrow.triangle.2.circlepath") }
                    } label: { Image(systemName: "ellipsis") }
                    .accessibilityLabel("Vault Options")
                }
            }

            ToolbarItemGroup(placement: .topBarTrailing) {
                if vaultListModel.isMultiSelectMode {
                    Button("Done") { vaultListModel.exitMultiSelectMode() }
                        .disabled(vaultListModel.isMutating)
                } else {
                    Menu {
                        ForEach(Self.creatableTypes, id: \.type) { entry in
                            Button { editPresentation = makeCreatePresentation(type: entry.type) } label: {
                                Label(entry.title, systemImage: entry.symbol)
                            }
                        }
                    } label: { Image(systemName: "plus") }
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
                IOSTypeFilterStrip(vaultListModel: vaultListModel) {
                    chipHapticTrigger &+= 1
                    onActivity()
                }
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

        if showPinnedOverview {
            let columns = dynamicTypeSize.isAccessibilitySize ? 2 : 4
            Section("Pinned") {
                LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 8), count: columns), spacing: 12) {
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
            foldersSection(isSplitView: isSplitView)
        }

        Section {
            if (vaultListModel.isLoading || syncModel.isSyncing) && vaultListModel.items.isEmpty {
                ProgressView().frame(maxWidth: .infinity)
            } else if vaultListModel.items.isEmpty {
                ContentUnavailableView(
                    "No Vault Items",
                    systemImage: "lock.fill",
                    description: Text("Create a new item or clear active filters to view your vault.")
                )
                .listRowBackground(Color.clear)
            } else {
                ForEach(vaultListModel.items) { summary in
                    vaultItemRowLink(summary: summary, isSplitView: isSplitView)
                        .accessibilityIdentifier("vault-item-\(summary.id)")
                        .iosVaultRowActions(
                            summary: summary,
                            enabled: !vaultListModel.isMultiSelectMode,
                            onCopyPassword: { copyPasswordFromList(summary: summary) },
                            onTrash: {
                                trashHapticTrigger &+= 1
                                Task { try? await vaultListModel.softDeleteCipher(cipherID: summary.id) }
                            },
                            onArchive: {
                                trashHapticTrigger &+= 1
                                Task { _ = try? await vaultListModel.archiveCipher(cipherID: summary.id) }
                            }
                        )
                        .tag(summary.id)
                }
            }
        } header: {
            itemsSectionHeaderView
        }

        if !isScopedSidebarView {
            Section("Hidden Items") {
                NavigationLink(value: isSplitView ? IOSVaultRoute.hidden(.archived) : IOSVaultRoute.combinedHidden) {
                    countRow(title: "Archived", systemImage: "archivebox", count: store.archivedCount)
                }
                NavigationLink(value: isSplitView ? IOSVaultRoute.hidden(.trashed) : IOSVaultRoute.combinedHidden) {
                    countRow(title: "Trash", systemImage: "trash", count: store.trashedCount)
                }
                .accessibilityIdentifier("hidden-trash-row")
            }
        }
    }

    private func foldersSection(isSplitView: Bool) -> some View {
        Section {
            if vaultListModel.folderFilter != nil || vaultListModel.unfiledOnly {
                Button {
                    vaultListModel.folderFilter = nil
                    vaultListModel.unfiledOnly = false
                    onActivity()
                } label: { Label("All Folders", systemImage: "folder") }
            }

            if vaultListModel.folders.isEmpty && !isSplitView {
                Text("No folders yet").font(VaultTokens.Typography.subheadline).foregroundStyle(.secondary)
            }

            ForEach(vaultListModel.folders) { folder in
                Group {
                    if isSplitView {
                        let isSelected = vaultListModel.folderFilter == folder.id
                        Button {
                            vaultListModel.folderFilter = isSelected ? nil : folder.id
                            onActivity()
                        } label: {
                            countRow(title: folder.name, systemImage: isSelected ? "folder.fill" : "folder", count: folder.itemCount)
                        }
                        .tint(.primary)
                        .accessibilityAddTraits(isSelected ? .isSelected : [])
                    } else {
                        NavigationLink(value: IOSVaultRoute.folder(folder.id)) {
                            countRow(title: folder.name, systemImage: "folder", count: folder.itemCount)
                        }
                    }
                }
                .contextMenu {
                    Button { editPresentation = .create(type: .login, folderID: folder.id) } label: {
                        Label("New Item in Folder", systemImage: "plus")
                    }
                    Button { commandCoordinator.beginRenameFolder(folder) } label: {
                        Label("Rename Folder", systemImage: "pencil")
                    }
                    Button(role: .destructive) { commandCoordinator.beginDeleteFolder(folder) } label: {
                        Label("Delete Folder", systemImage: "trash")
                    }
                }
            }

            if vaultListModel.unfiledCount > 0 {
                let active = vaultListModel.unfiledOnly
                Button {
                    vaultListModel.unfiledOnly.toggle()
                    onActivity()
                } label: {
                    HStack {
                        Label("Unfiled", systemImage: active ? "tray.fill" : "tray")
                            .foregroundStyle(active ? Color.accentColor : .primary)
                        Spacer()
                        if active {
                            Image(systemName: "checkmark")
                                .font(.footnote.weight(.semibold))
                                .foregroundStyle(Color.accentColor)
                                .accessibilityHidden(true)
                        }
                        Text("\(vaultListModel.unfiledCount)")
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(active ? Color.accentColor : .secondary)
                    }
                }
                .tint(.primary)
                .accessibilityAddTraits(active ? .isSelected : [])
            }
        } header: {
            HStack {
                Text("Folders")
                Spacer()
                Button { commandCoordinator.beginCreateFolder() } label: {
                    Image(systemName: "plus")
                        .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: 28, alignment: .trailing)
                        .contentShape(Rectangle().inset(by: -8))
                }
                .accessibilityLabel("New Folder")
            }
        }
    }

    private func countRow(title: LocalizedStringKey, systemImage: String, count: Int) -> some View {
        HStack {
            Label(title, systemImage: systemImage)
            Spacer()
            Text("\(count)").font(VaultTokens.Typography.footnote).foregroundStyle(.secondary)
        }
    }

    private func countRow(title: String, systemImage: String, count: Int) -> some View {
        HStack {
            Label(title, systemImage: systemImage)
            Spacer()
            Text("\(count)").font(VaultTokens.Typography.footnote).foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private var iosBulkActionBar: some View {
        let selected = vaultListModel.selectedCipherIDs
        let disabled = selected.isEmpty || vaultListModel.isMutating

        HStack(spacing: VaultTokens.Spacing.md) {
            Text("\(selected.count) selected")
                .font(VaultTokens.Typography.footnote.weight(.semibold))
                .foregroundStyle(.secondary)
                .monospacedDigit()

            Spacer()

            Menu {
                Button("Unfiled") { runBulkMove(ids: selected, folderID: nil) }
                if !vaultListModel.folders.isEmpty {
                    Divider()
                    ForEach(vaultListModel.folders) { folder in
                        Button(folder.name) { runBulkMove(ids: selected, folderID: folder.id) }
                    }
                }
            } label: {
                Label("Folder", systemImage: "folder").labelStyle(.iconOnly).frame(minWidth: 36, minHeight: 36)
            }
            .disabled(disabled)
            .accessibilityLabel("Move to Folder")

            Button {
                trashHapticTrigger &+= 1
                Task {
                    let result = await vaultListModel.bulkArchive(cipherIDs: selected)
                    toastCoordinator?.show(message: VaultFeedbackFormatter.bulkToast(action: .archived, result: result, locale: locale))
                }
            } label: { Image(systemName: "archivebox").frame(minWidth: 36, minHeight: 36) }
            .disabled(disabled)
            .accessibilityLabel("Archive Selected")

            Button(role: .destructive) {
                trashHapticTrigger &+= 1
                Task {
                    let result = await vaultListModel.bulkSoftDelete(cipherIDs: selected)
                    toastCoordinator?.show(message: VaultFeedbackFormatter.bulkToast(action: .trashed, result: result, locale: locale))
                }
            } label: { Image(systemName: "trash").frame(minWidth: 36, minHeight: 36) }
            .disabled(disabled)
            .accessibilityLabel("Trash Selected")
        }
        .padding(.horizontal, VaultTokens.Spacing.lg)
        .padding(.vertical, VaultTokens.Spacing.sm)
        .background(.bar)
        .overlay(alignment: .top) { Divider() }
    }

    private func runBulkMove(ids: Set<String>, folderID: String?) {
        Task {
            let result = await vaultListModel.bulkMoveToFolder(cipherIDs: ids, folderID: folderID)
            toastCoordinator?.show(message: VaultFeedbackFormatter.bulkToast(action: .moved, result: result, locale: locale))
        }
    }

    @ViewBuilder
    private func vaultItemRowLink(summary: CipherSummary, isSplitView: Bool) -> some View {
        if vaultListModel.isMultiSelectMode {
            let isChecked = vaultListModel.selectedCipherIDs.contains(summary.id)
            Button {
                chipHapticTrigger &+= 1
                if isChecked { vaultListModel.selectedCipherIDs.remove(summary.id) }
                else { vaultListModel.selectedCipherIDs.insert(summary.id) }
            } label: {
                HStack(spacing: VaultTokens.Spacing.sm) {
                    Image(systemName: isChecked ? "checkmark.circle.fill" : "circle")
                        .font(.title3)
                        .foregroundStyle(isChecked ? Color.accentColor : .secondary)
                    VaultItemRow(summary: summary, showUsername: settingsModel.showUsernamesInList)
                }
            }
            .tint(.primary)
        } else if isSplitView {
            NavigationLink(value: summary.id) {
                VaultItemRow(
                    summary: summary,
                    showUsername: settingsModel.showUsernamesInList,
                    isSelected: vaultListModel.selectedCipherID == summary.id
                )
            }
        } else {
            NavigationLink(value: IOSVaultRoute.item(summary.id)) {
                VaultItemRow(summary: summary, showUsername: settingsModel.showUsernamesInList)
            }
        }
    }

    private var resolvedNavigationTitle: Text {
        if let forcedVerbatimTitle { return Text(verbatim: forcedVerbatimTitle) }
        if let forcedTitleKey { return Text(forcedTitleKey) }
        return Text("Vault")
    }

    @ViewBuilder
    private var itemsSectionHeaderView: some View {
        if vaultListModel.unfiledOnly {
            Text("Unfiled")
        } else if let folderID = vaultListModel.folderFilter,
                  let folder = vaultListModel.folders.first(where: { $0.id == folderID }) {
            Text(verbatim: folder.name)
        } else if vaultListModel.onlyFavorites {
            Text("Pinned")
        } else if vaultListModel.onlyWithTOTP {
            Text("Codes")
        } else if let typeFilter = vaultListModel.typeFilter {
            Text(typeFilter.pluralLocalizationKey)
        } else {
            Text("All Items")
        }
    }

    private func copyPasswordFromList(summary: CipherSummary) {
        IOSVaultRowHelper.copyPassword(
            summary: summary,
            session: session,
            platformBridge: platformBridge,
            clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
            commandCoordinator: commandCoordinator,
            toastCoordinator: toastCoordinator,
            locale: locale
        )
    }
}
