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
}

enum IOSEditPresentation {
    case create(type: CipherType, folderID: String?)
    case edit(PlaintextCipher, repromptPassword: String? = nil)
}

struct IOSVaultTab: View {
    @Bindable var store: VaultStore
    var scopedQuery: VaultQuery? = nil
    var forcedTitleKey: LocalizedStringKey? = nil
    var forcedVerbatimTitle: String? = nil
    let onPresentEdit: (IOSEditPresentation) -> Void
    let onOpenSettings: () -> Void
    let onActivity: () -> Void

    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Namespace private var pinnedZoomNamespace
    @State private var navigationPath: [IOSVaultRoute] = []
    @State private var typeFilter: CipherType? = nil
    @State private var folderFilter: VaultFolderFilter = .all
    @State private var onlyFavorites = false
    @State private var trashHapticTrigger = 0
    @State private var chipHapticTrigger = 0

    private var effectiveQuery: VaultQuery {
        if var scoped = scopedQuery {
            scoped.sortOrder = store.sortOrder
            return scoped
        }
        return VaultQuery(
            scope: .active,
            type: typeFilter,
            folder: folderFilter,
            favoritesOnly: onlyFavorites,
            searchQuery: "",
            sortOrder: store.sortOrder
        )
    }

    private var displayedItems: [VaultItemIndex] {
        store.items(matching: effectiveQuery)
    }

    private var pinnedItems: [VaultItemIndex] {
        store.items(matching: VaultQuery(scope: .active, favoritesOnly: true, sortOrder: .nameAscending))
    }

    private var showPinnedOverview: Bool {
        scopedQuery == nil
            && typeFilter == nil
            && !onlyFavorites
            && folderFilter == .all
            && !pinnedItems.isEmpty
    }

    private func makeCreatePresentation(type: CipherType) -> IOSEditPresentation {
        let targetFolder: VaultFolderFilter = scopedQuery?.folder ?? folderFilter
        let folderID: String? = if case .folder(let id) = targetFolder { id } else { nil }
        return .create(type: type, folderID: folderID)
    }

    var body: some View {
        let isScopedSidebarView = scopedQuery != nil
        let displayed = displayedItems

        NavigationStack(path: $navigationPath) {
            List {
                if !isScopedSidebarView {
                    Section {
                        IOSTypeFilterStrip(
                            store: store,
                            typeFilter: $typeFilter,
                            onlyFavorites: $onlyFavorites,
                            isFolderAll: folderFilter == .all,
                            onResetFolder: { folderFilter = .all },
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
                    Section {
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
                                .buttonStyle(.plain)
                                .matchedTransitionSource(id: pinned.id, in: pinnedZoomNamespace)
                            }
                        }
                        .padding(.vertical, 6)
                    } header: {
                        Text("Pinned", bundle: .vaultUI)
                    }
                }

                if !isScopedSidebarView {
                    foldersSection
                }

                Section {
                    if store.isSyncing && displayed.isEmpty {
                        ProgressView().frame(maxWidth: .infinity)
                    } else if displayed.isEmpty {
                        ContentUnavailableView {
                            Label { Text("No Vault Items", bundle: .vaultUI) } icon: { Image(systemName: "lock.fill") }
                        } description: {
                            Text("Create a new item or clear active filters to view your vault.", bundle: .vaultUI)
                        }
                        .listRowBackground(Color.clear)
                    } else {
                        ForEach(displayed) { item in
                            NavigationLink(value: IOSVaultRoute.item(item.id)) {
                                VaultItemRow(summary: item, showUsername: store.policy.showUsernamesInList)
                            }
                            .accessibilityIdentifier("vault-item-\(item.id)")
                            .iosVaultRowActions(
                                item: item,
                                onCopyPassword: { store.copyPassword(for: item) },
                                onTrash: {
                                    trashHapticTrigger &+= 1
                                    store.softDelete(item: item)
                                },
                                onArchive: {
                                    trashHapticTrigger &+= 1
                                    Task { await store.archive(id: item.id) }
                                }
                            )
                        }
                    }
                } header: {
                    itemsSectionHeaderView
                }

                if !isScopedSidebarView {
                    Section {
                        NavigationLink(value: IOSVaultRoute.hidden(.archived)) {
                            countRow(title: Text("Archived", bundle: .vaultUI), systemImage: "archivebox", count: store.archivedCount)
                        }
                        NavigationLink(value: IOSVaultRoute.hidden(.trashed)) {
                            countRow(title: Text("Trash", bundle: .vaultUI), systemImage: "trash", count: store.trashedCount)
                        }
                        .accessibilityIdentifier("hidden-trash-row")
                    } header: {
                        Text("Hidden Items", bundle: .vaultUI)
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle(resolvedNavigationTitle)
            .refreshable {
                onActivity()
                _ = await store.sync(forceFullSync: false)
            }
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Menu {
                        Picker(selection: $store.sortOrder) {
                            ForEach(VaultSortOrder.allCases) { order in
                                Text(order.titleKey, bundle: .vaultUI).tag(order)
                            }
                        } label: {
                            Text("Sort By", bundle: .vaultUI)
                        }
                        Divider()
                        Button { store.beginCreateFolder() } label: {
                            Label { Text("New Folder", bundle: .vaultUI) } icon: { Image(systemName: "folder.badge.plus") }
                        }
                        Button {
                            Task {
                                if await store.sync(forceFullSync: true) != nil {
                                    store.toastCoordinator.show(message: String(localized: "Vault synced", bundle: .vaultUI))
                                }
                            }
                        } label: {
                            Label { Text("Sync Vault", bundle: .vaultUI) } icon: { Image(systemName: "arrow.triangle.2.circlepath") }
                        }
                    } label: { Image(systemName: "ellipsis") }
                    .accessibilityLabel(Text("Vault Options", bundle: .vaultUI))
                }

                ToolbarItemGroup(placement: .topBarTrailing) {
                    Menu {
                        ForEach(CipherType.allCases, id: \.self) { cipherType in
                            Button { onPresentEdit(makeCreatePresentation(type: cipherType)) } label: {
                                Label { cipherType.labelText } icon: { Image(systemName: cipherType.symbolName) }
                            }
                        }
                    } label: { Image(systemName: "plus") }
                    .accessibilityLabel(Text("New Item", bundle: .vaultUI))
                    .accessibilityIdentifier("new-item-menu-button")

                    IOSSettingsGearButton(action: onOpenSettings)
                }
            }
            .navigationDestination(for: IOSVaultRoute.self) { routeDestination($0) }
        }
        .sensoryFeedback(.impact(weight: .medium), trigger: trashHapticTrigger)
        .sensoryFeedback(.selection, trigger: chipHapticTrigger)
        .onChange(of: store.folders.map(\.id)) { _, validFolderIDs in
            let validSet = Set(validFolderIDs)
            if case .folder(let activeID) = folderFilter, !validSet.contains(activeID) {
                folderFilter = .all
            }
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
    private func routeDestination(_ route: IOSVaultRoute) -> some View {
        switch route {
        case .item(let cipherID):
            itemDetailDestination(cipherID: cipherID)

        case .pinnedItem(let cipherID):
            itemDetailDestination(cipherID: cipherID)
                .navigationTransition(.zoom(sourceID: cipherID, in: pinnedZoomNamespace))

        case .folder(let folderID):
            IOSFolderDetailView(
                store: store,
                folderID: folderID,
                onNewItemInFolder: { onPresentEdit(.create(type: .login, folderID: folderID)) }
            )

        case .hidden(let scope):
            IOSHiddenItemsView(
                store: store,
                scope: scope,
                onPresentEdit: onPresentEdit
            )
        }
    }

    private func itemDetailDestination(cipherID: String) -> some View {
        ItemDetailScreen(
            store: store,
            cipherID: cipherID,
            dismissOnDelete: true,
            onEdit: { onPresentEdit(.edit($0, repromptPassword: $1)) },
            onCloned: { clonedID in
                if onlyFavorites {
                    onlyFavorites = false
                    typeFilter = nil
                    folderFilter = .all
                }
                navigationPath = [.item(clonedID)]
            }
        )
    }

    private var foldersSection: some View {
        Section {
            if folderFilter != .all {
                Button {
                    folderFilter = .all
                    onActivity()
                } label: {
                    Label { Text("All Folders", bundle: .vaultUI) } icon: { Image(systemName: "folder") }
                }
            }

            if store.folders.isEmpty {
                Text("No folders yet", bundle: .vaultUI).font(VaultTokens.Typography.subheadline).foregroundStyle(.secondary)
            }

            ForEach(store.folders) { folder in
                NavigationLink(value: IOSVaultRoute.folder(folder.id)) {
                    countRow(title: Text(verbatim: folder.name), systemImage: "folder", count: folder.itemCount)
                }
                .contextMenu {
                    Button { onPresentEdit(.create(type: .login, folderID: folder.id)) } label: {
                        Label { Text("New Item in Folder", bundle: .vaultUI) } icon: { Image(systemName: "plus") }
                    }
                    Button { store.beginRenameFolder(folder) } label: {
                        Label { Text("Rename Folder", bundle: .vaultUI) } icon: { Image(systemName: "pencil") }
                    }
                    Button(role: .destructive) { store.beginDeleteFolder(folder) } label: {
                        Label { Text("Delete Folder", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                    }
                }
            }

            if store.unfiledCount > 0 {
                let active = (folderFilter == .unfiled)
                Button {
                    folderFilter = active ? .all : .unfiled
                    onActivity()
                } label: {
                    HStack {
                        Label { Text("Unfiled", bundle: .vaultUI) } icon: { Image(systemName: active ? "tray.fill" : "tray") }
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
                Text("Folders", bundle: .vaultUI)
                Spacer()
                Button { store.beginCreateFolder() } label: {
                    Image(systemName: "plus")
                        .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: 28, alignment: .trailing)
                        .contentShape(Rectangle().inset(by: -8))
                }
                .accessibilityLabel(Text("New Folder", bundle: .vaultUI))
            }
        }
    }

    private func countRow(title: Text, systemImage: String, count: Int) -> some View {
        HStack {
            Label { title } icon: { Image(systemName: systemImage) }
            Spacer()
            Text("\(count)").font(VaultTokens.Typography.footnote).foregroundStyle(.secondary)
        }
    }

    private var resolvedNavigationTitle: Text {
        if let forcedVerbatimTitle { return Text(verbatim: forcedVerbatimTitle) }
        if let forcedTitleKey { return Text(forcedTitleKey, bundle: .vaultUI) }
        return Text("Vault", bundle: .vaultUI)
    }

    @ViewBuilder
    private var itemsSectionHeaderView: some View {
        switch effectiveQuery.folder {
        case .unfiled:
            Text("Unfiled", bundle: .vaultUI)
        case .folder(let folderID):
            if let folderName = store.folderNamesByID[folderID] {
                Text(verbatim: folderName)
            } else {
                Text("Folder", bundle: .vaultUI)
            }
        case .all:
            if effectiveQuery.favoritesOnly {
                Text("Pinned", bundle: .vaultUI)
            } else if let activeType = effectiveQuery.type {
                activeType.pluralLabelText
            } else {
                Text("All Items", bundle: .vaultUI)
            }
        }
    }
}

// MARK: - Shared iOS Controls

struct IOSSettingsGearButton: View {
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: "gearshape")
        }
        .accessibilityLabel(Text("Settings", bundle: .vaultUI))
        .accessibilityIdentifier("settings-gear-button")
    }
}

extension View {
    func iosVaultRowActions(
        item: VaultItemIndex,
        onCopyPassword: @escaping () -> Void,
        onTrash: @escaping () -> Void,
        onArchive: @escaping () -> Void
    ) -> some View {
        self
            .swipeActions(edge: .leading, allowsFullSwipe: true) {
                if item.type == .login {
                    Button(action: onCopyPassword) {
                        Label { Text("Copy Password", bundle: .vaultUI) } icon: { Image(systemName: "key.fill") }
                    }
                    .tint(.blue)
                }
            }
            .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                Button(role: .destructive, action: onTrash) {
                    Label { Text("Trash", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                }
                Button(action: onArchive) {
                    Label { Text("Archive", bundle: .vaultUI) } icon: { Image(systemName: "archivebox") }
                }
                .tint(.orange)
            }
            .contextMenu {
                if item.type == .login {
                    Button(action: onCopyPassword) {
                        Label { Text("Copy Password", bundle: .vaultUI) } icon: { Image(systemName: "key.fill") }
                    }
                }
                Button(role: .destructive, action: onTrash) {
                    Label { Text("Move to Trash", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                }
                Button(action: onArchive) {
                    Label { Text("Archive", bundle: .vaultUI) } icon: { Image(systemName: "archivebox") }
                }
            }
    }
}

struct IOSTypeFilterStrip: View {
    let store: VaultStore
    @Binding var typeFilter: CipherType?
    @Binding var onlyFavorites: Bool
    var isFolderAll: Bool = true
    var onResetFolder: (() -> Void)? = nil
    let onChipChanged: () -> Void

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            GlassEffectContainer(spacing: VaultTokens.Spacing.sm) {
                HStack(spacing: VaultTokens.Spacing.sm) {
                    chip(
                        title: "All",
                        count: store.activeCount(),
                        systemImage: "square.grid.2x2.fill",
                        isSelected: typeFilter == nil && !onlyFavorites && isFolderAll
                    ) {
                        typeFilter = nil
                        onlyFavorites = false
                        onResetFolder?()
                        onChipChanged()
                    }

                    chip(
                        title: "Pinned",
                        count: store.activeCount(favoritesOnly: true),
                        systemImage: "star.fill",
                        isSelected: onlyFavorites
                    ) {
                        typeFilter = nil
                        onlyFavorites.toggle()
                        onChipChanged()
                    }

                    ForEach(CipherType.allCases, id: \.self) { cipherType in
                        chip(
                            title: cipherType.pluralLocalizationKey,
                            count: store.activeCount(for: cipherType),
                            systemImage: cipherType.symbolName,
                            isSelected: typeFilter == cipherType
                        ) {
                            typeFilter = (typeFilter == cipherType) ? nil : cipherType
                            onlyFavorites = false
                            onChipChanged()
                        }
                    }
                }
                .padding(.horizontal, VaultTokens.Spacing.lg)
                .padding(.vertical, 2)
            }
        }
        .scrollEdgeEffectStyle(.soft, for: .horizontal)
    }

    @ViewBuilder
    private func chip(
        title: LocalizedStringKey,
        count: Int,
        systemImage: String,
        isSelected: Bool,
        action: @escaping () -> Void
    ) -> some View {
        let label = HStack(spacing: 5) {
            Image(systemName: systemImage)
                .font(.caption.weight(.semibold))
                .accessibilityHidden(true)
            Text(title, bundle: .vaultUI).font(VaultTokens.Typography.footnote.weight(.semibold))
            if count > 0 {
                Text("\(count)")
                    .font(VaultTokens.Typography.caption.weight(.semibold))
                    .monospacedDigit()
                    .opacity(isSelected ? 0.85 : 0.65)
            }
        }

        if isSelected {
            Button(action: action) { label }
                .buttonStyle(.glassProminent)
                .buttonBorderShape(.capsule)
                .controlSize(.small)
                .accessibilityAddTraits(.isSelected)
        } else {
            Button(action: action) { label }
                .buttonStyle(.glass)
                .buttonBorderShape(.capsule)
                .controlSize(.small)
        }
    }
}
