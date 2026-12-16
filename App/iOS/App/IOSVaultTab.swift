import SwiftUI
import VaultBase
import VaultCore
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
    @Bindable var store: VaultStore
    var forcedTitleKey: LocalizedStringKey? = nil
    var forcedVerbatimTitle: String? = nil
    var pendingCompactHiddenRoute: Binding<VaultScope?> = .constant(nil)
    var editCommandTrigger: Int = 0
    let detailReloadToken: Int
    let onPresentEdit: (IOSEditPresentation) -> Void
    let onOpenSettings: () -> Void
    let onActivity: () -> Void

    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.locale) private var locale
    @Environment(\.platformBridge) private var platformBridge

    @Namespace private var pinnedZoomNamespace
    @State private var navigationPath: [IOSVaultRoute] = []
    @State private var hasExplicitSelection = false
    @State private var isMultiSelectMode = false
    @State private var trashHapticTrigger = 0
    @State private var chipHapticTrigger = 0

    private static let creatableTypes: [CipherType] = [.login, .card, .identity, .secureNote, .sshKey]

    private var usesPadSplitLayout: Bool {
        horizontalSizeClass == .regular && !dynamicTypeSize.isAccessibilitySize
    }

    private var displayedItems: [VaultItemIndex] {
        store.filteredItems()
    }

    private var pinnedItems: [VaultItemIndex] {
        store.allItems.filter { $0.isActive && $0.favorite }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    private var showPinnedOverview: Bool {
        !usesPadSplitLayout
            && store.typeFilter == nil
            && !store.favoritesOnly
            && store.folderFilter == .all
            && !pinnedItems.isEmpty
    }

    private var areAllDisplayedSelected: Bool {
        let displayed = displayedItems
        guard !displayed.isEmpty else { return false }
        return displayed.allSatisfy { store.selectedCipherIDs.contains($0.id) }
    }

    private func makeCreatePresentation(type: CipherType) -> IOSEditPresentation {
        let folderID: String? = if case .folder(let id) = store.folderFilter { id } else { nil }
        return .create(type: type, folderID: folderID)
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
                    if let selectedID = store.selectedCipherID {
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
        .vaultHaptic(.mediumImpact, trigger: trashHapticTrigger)
        .vaultHaptic(.selection, trigger: chipHapticTrigger)
        .onChange(of: usesPadSplitLayout) { wasSplit, isSplit in
            if !wasSplit, isSplit, let topRoute = navigationPath.last {
                switch topRoute {
                case .item(let id), .pinnedItem(let id):
                    store.selectedCipherID = id
                    hasExplicitSelection = true
                case .folder(let folderID):
                    store.folderFilter = .folder(folderID)
                case .hidden, .combinedHidden:
                    break
                }
                navigationPath.removeAll()
            } else if wasSplit, !isSplit {
                if let pendingScope = pendingCompactHiddenRoute.wrappedValue {
                    navigationPath = [.hidden(pendingScope)]
                    pendingCompactHiddenRoute.wrappedValue = nil
                } else if hasExplicitSelection, let selectedID = store.selectedCipherID, navigationPath.isEmpty {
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
                store.selectedCipherID = id
                hasExplicitSelection = true
            default:
                break
            }
        }
        // Only pop a folder route AFTER deletion actually succeeds (fixes premature pop on Cancel).
        .onChange(of: store.folders.map(\.id)) { _, validFolderIDs in
            let validSet = Set(validFolderIDs)
            navigationPath.removeAll { route in
                if case .folder(let id) = route { return !validSet.contains(id) }
                return false
            }
        }
        .onChange(of: store.vaultRevision) { _, _ in
            navigationPath.removeAll { route in
                switch route {
                case .item(let id), .pinnedItem(let id):
                    return store.item(for: id) == nil
                default:
                    return false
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
                store: store,
                folderID: folderID,
                onCopyPassword: { store.copyPassword(for: $0, platform: platformBridge) },
                onNewItemInFolder: { onPresentEdit(.create(type: .login, folderID: folderID)) },
                onRenameFolder: { store.beginRenameFolder($0) },
                onDeleteFolder: { store.beginDeleteFolder($0) }
            )

        case .hidden(let scope):
            hiddenDestinationView(scope: scope, includeArchivedSection: false)

        case .combinedHidden:
            hiddenDestinationView(scope: .trashed, includeArchivedSection: true)
        }
    }

    private func hiddenDestinationView(scope: VaultScope, includeArchivedSection: Bool) -> some View {
        IOSHiddenItemsView(
            store: store,
            scope: scope,
            includeArchivedSection: includeArchivedSection,
            clipboardLifetime: store.clipboardLifetime,
            showUsername: store.policy.showUsernamesInList,
            detailReloadToken: detailReloadToken,
            onPresentEdit: onPresentEdit,
            onSelectCipher: { cipherID in
                store.selectedCipherID = cipherID
                hasExplicitSelection = true
                if !usesPadSplitLayout { navigationPath.append(.item(cipherID)) }
            }
        )
    }

    private func itemDetailDestination(cipherID: String, popOnMutate: Bool) -> some View {
        IOSItemDetailHost(
            store: store,
            cipherID: cipherID,
            clipboardLifetime: store.clipboardLifetime,
            folders: store.folders,
            reloadToken: detailReloadToken,
            editCommandTrigger: editCommandTrigger,
            onEdit: { onPresentEdit(.edit($0, repromptPassword: $1)) },
            onTrash: {
                guard let item = store.item(for: cipherID) else { return }
                trashHapticTrigger &+= 1
                if popOnMutate && !navigationPath.isEmpty { navigationPath.removeLast() }
                store.softDelete(item: item)
            },
            onArchive: {
                trashHapticTrigger &+= 1
                if popOnMutate && !navigationPath.isEmpty { navigationPath.removeLast() }
                let currentlyArchived = store.item(for: cipherID)?.isArchived == true
                Task {
                    if currentlyArchived { await store.unarchive(id: cipherID) }
                    else { await store.archive(id: cipherID) }
                }
            },
            onToggleFavorite: { Task { await store.toggleFavorite(id: cipherID) } },
            onRestore: {
                if popOnMutate && !navigationPath.isEmpty { navigationPath.removeLast() }
                Task { await store.restore(id: cipherID) }
            },
            onDeletePermanently: {
                if let item = store.item(for: cipherID) {
                    store.activeDialog = .permanentDelete(item)
                }
            },
            onCloned: { clonedID in
                if store.favoritesOnly {
                    store.resetFilters()
                }
                store.selectedCipherID = clonedID
                hasExplicitSelection = true
                if !usesPadSplitLayout { navigationPath = [.item(clonedID)] }
            },
            onPasskeyDeleted: {
                Task { await store.refreshProjections() }
            }
        )
    }

    @ViewBuilder
    private func vaultListContent(isSplitView: Bool) -> some View {
        let isScopedSidebarView = forcedTitleKey != nil || forcedVerbatimTitle != nil
        let displayed = displayedItems
        let splitSelection = Binding<String?>(
            get: { store.selectedCipherID },
            set: { newID in
                guard let newID else { return }
                store.selectedCipherID = newID
                hasExplicitSelection = true
                onActivity()
            }
        )

        Group {
            if isSplitView && !isMultiSelectMode {
                List(selection: splitSelection) {
                    vaultListSections(isSplitView: true, isScopedSidebarView: isScopedSidebarView, displayed: displayed)
                }
                .listStyle(.sidebar)
            } else if isSplitView {
                List { vaultListSections(isSplitView: true, isScopedSidebarView: isScopedSidebarView, displayed: displayed) }
                    .listStyle(.sidebar)
            } else {
                List { vaultListSections(isSplitView: false, isScopedSidebarView: isScopedSidebarView, displayed: displayed) }
                    .listStyle(.insetGrouped)
            }
        }
        .navigationTitle(resolvedNavigationTitle)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if isMultiSelectMode { iosBulkActionBar }
        }
        .refreshable {
            onActivity()
            _ = await store.sync(forceFullSync: false)
        }
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                if isMultiSelectMode {
                    Button(areAllDisplayedSelected ? "Deselect All" : "Select All") {
                        if areAllDisplayedSelected {
                            store.clearSelection()
                        } else {
                            store.selectedCipherIDs = Set(displayed.map(\.id))
                        }
                    }
                    .disabled(store.isMutating)
                } else {
                    Menu {
                        Picker("Sort By", selection: $store.sortOrder) {
                            ForEach(VaultSortOrder.allCases) { order in
                                Text(order.displayTitleKey).tag(order)
                            }
                        }
                        Divider()
                        if !displayed.isEmpty {
                            Button {
                                store.clearSelection()
                                isMultiSelectMode = true
                            } label: { Label("Select Items", systemImage: "checkmark.circle") }
                        }
                        Button { store.beginCreateFolder() } label: {
                            Label("New Folder", systemImage: "folder.badge.plus")
                        }
                        Button {
                            Task {
                                if await store.sync(forceFullSync: true) != nil {
                                    store.toastCoordinator.show(message: IOSLocalized.text("Vault synced", locale: locale))
                                }
                            }
                        } label: { Label("Sync Vault", systemImage: "arrow.triangle.2.circlepath") }
                    } label: { Image(systemName: "ellipsis") }
                    .accessibilityLabel("Vault Options")
                }
            }

            ToolbarItemGroup(placement: .topBarTrailing) {
                if isMultiSelectMode {
                    Button("Done") {
                        isMultiSelectMode = false
                        store.clearSelection()
                    }
                    .disabled(store.isMutating)
                } else {
                    Menu {
                        ForEach(Self.creatableTypes, id: \.self) { cipherType in
                            Button { onPresentEdit(makeCreatePresentation(type: cipherType)) } label: {
                                Label(cipherType.localizationKey, systemImage: cipherType.symbolName)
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
    private func vaultListSections(isSplitView: Bool, isScopedSidebarView: Bool, displayed: [VaultItemIndex]) -> some View {
        if !isScopedSidebarView {
            Section {
                IOSTypeFilterStrip(
                    store: store,
                    typeFilter: $store.typeFilter,
                    onlyFavorites: $store.favoritesOnly,
                    onResetFolder: { store.folderFilter = .all },
                    onChipChanged: {
                        chipHapticTrigger &+= 1
                        onActivity()
                    }
                )
                .listRowInsets(EdgeInsets(top: 2, leading: 0, bottom: 2, trailing: 0))
                .listRowBackground(Color.clear)
            }
        }

        if showPinnedOverview {
            let columns = dynamicTypeSize.isAccessibilitySize ? 2 : 4
            Section("Pinned") {
                LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 8), count: columns), spacing: 12) {
                    ForEach(pinnedItems.prefix(4)) { pinned in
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

        if !isScopedSidebarView && (!isSplitView || !store.folders.isEmpty || store.folderFilter != .all) {
            foldersSection(isSplitView: isSplitView)
        }

        Section {
            if store.isSyncing && displayed.isEmpty {
                ProgressView().frame(maxWidth: .infinity)
            } else if displayed.isEmpty {
                ContentUnavailableView(
                    "No Vault Items",
                    systemImage: "lock.fill",
                    description: Text("Create a new item or clear active filters to view your vault.")
                )
                .listRowBackground(Color.clear)
            } else {
                ForEach(displayed) { item in
                    vaultItemRowLink(item: item, isSplitView: isSplitView)
                        .accessibilityIdentifier("vault-item-\(item.id)")
                        .iosVaultRowActions(
                            item: item,
                            enabled: !isMultiSelectMode,
                            onCopyPassword: { store.copyPassword(for: item, platform: platformBridge) },
                            onTrash: {
                                trashHapticTrigger &+= 1
                                store.softDelete(item: item)
                            },
                            onArchive: {
                                trashHapticTrigger &+= 1
                                Task { await store.archive(id: item.id) }
                            }
                        )
                        .tag(item.id)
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
            if store.folderFilter != .all {
                Button {
                    store.folderFilter = .all
                    onActivity()
                } label: { Label("All Folders", systemImage: "folder") }
            }

            if store.folders.isEmpty && !isSplitView {
                Text("No folders yet").font(VaultTokens.Typography.subheadline).foregroundStyle(.secondary)
            }

            ForEach(store.folders) { folder in
                Group {
                    if isSplitView {
                        let isSelected = (store.folderFilter == .folder(folder.id))
                        Button {
                            store.folderFilter = isSelected ? .all : .folder(folder.id)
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
                    Button { onPresentEdit(.create(type: .login, folderID: folder.id)) } label: {
                        Label("New Item in Folder", systemImage: "plus")
                    }
                    Button { store.beginRenameFolder(folder) } label: {
                        Label("Rename Folder", systemImage: "pencil")
                    }
                    Button(role: .destructive) { store.beginDeleteFolder(folder) } label: {
                        Label("Delete Folder", systemImage: "trash")
                    }
                }
            }

            if store.unfiledCount > 0 {
                let active = (store.folderFilter == .unfiled)
                Button {
                    store.folderFilter = active ? .all : .unfiled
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
                        Text("\(store.unfiledCount)")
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
                Button { store.beginCreateFolder() } label: {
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
        let selected = store.selectedCipherIDs
        let disabled = selected.isEmpty || store.isMutating

        HStack(spacing: VaultTokens.Spacing.md) {
            Text("\(selected.count) selected")
                .font(VaultTokens.Typography.footnote.weight(.semibold))
                .foregroundStyle(.secondary)
                .monospacedDigit()

            Spacer()

            Menu {
                Button("Unfiled") {
                    Task {
                        await store.bulkMove(ids: selected, toFolderID: nil)
                        isMultiSelectMode = false
                    }
                }
                if !store.folders.isEmpty {
                    Divider()
                    ForEach(store.folders) { folder in
                        Button(folder.name) {
                            Task {
                                await store.bulkMove(ids: selected, toFolderID: folder.id)
                                isMultiSelectMode = false
                            }
                        }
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
                    await store.bulkArchive(ids: selected, archived: true)
                    isMultiSelectMode = false
                }
            } label: { Image(systemName: "archivebox").frame(minWidth: 36, minHeight: 36) }
            .disabled(disabled)
            .accessibilityLabel("Archive Selected")

            Button(role: .destructive) {
                trashHapticTrigger &+= 1
                Task {
                    await store.bulkTrash(ids: selected)
                    isMultiSelectMode = false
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

    @ViewBuilder
    private func vaultItemRowLink(item: VaultItemIndex, isSplitView: Bool) -> some View {
        if isMultiSelectMode {
            let isChecked = store.selectedCipherIDs.contains(item.id)
            Button {
                chipHapticTrigger &+= 1
                if isChecked { store.selectedCipherIDs.remove(item.id) }
                else { store.selectedCipherIDs.insert(item.id) }
            } label: {
                HStack(spacing: VaultTokens.Spacing.sm) {
                    Image(systemName: isChecked ? "checkmark.circle.fill" : "circle")
                        .font(.title3)
                        .foregroundStyle(isChecked ? Color.accentColor : .secondary)
                    VaultItemRow(summary: item, showUsername: store.policy.showUsernamesInList)
                }
            }
            .tint(.primary)
        } else if isSplitView {
            NavigationLink(value: item.id) {
                VaultItemRow(
                    summary: item,
                    showUsername: store.policy.showUsernamesInList,
                    isSelected: store.selectedCipherID == item.id
                )
            }
        } else {
            NavigationLink(value: IOSVaultRoute.item(item.id)) {
                VaultItemRow(summary: item, showUsername: store.policy.showUsernamesInList)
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
        switch store.folderFilter {
        case .unfiled:
            Text("Unfiled")
        case .folder(let folderID):
            if let folder = store.folders.first(where: { $0.id == folderID }) {
                Text(verbatim: folder.name)
            } else {
                Text("Folder")
            }
        case .all:
            if store.favoritesOnly {
                Text("Pinned")
            } else if let typeFilter = store.typeFilter {
                Text(typeFilter.pluralLocalizationKey)
            } else {
                Text("All Items")
            }
        }
    }
}
