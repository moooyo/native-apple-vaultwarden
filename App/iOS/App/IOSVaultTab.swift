import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - Vault Tab

enum IOSVaultRoute: Hashable {
    case item(String)
    case pinnedItem(String)
    case folder(String)
    case combinedHidden
}

enum IOSEditPresentation {
    case create(type: CipherType, folderID: String?)
    case edit(PlaintextCipher, repromptPassword: String? = nil)
}

struct IOSVaultTab: View {
    @Bindable var store: VaultStore
    var forcedTitleKey: LocalizedStringKey? = nil
    var forcedVerbatimTitle: String? = nil
    let detailReloadToken: Int
    let onPresentEdit: (IOSEditPresentation) -> Void
    let onOpenSettings: () -> Void
    let onActivity: () -> Void

    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Namespace private var pinnedZoomNamespace
    @State private var navigationPath: [IOSVaultRoute] = []
    @State private var trashHapticTrigger = 0
    @State private var chipHapticTrigger = 0

    private static let creatableTypes: [CipherType] = [.login, .card, .identity, .secureNote, .sshKey]

    private var displayedItems: [VaultItemIndex] {
        store.filteredItems()
    }

    private var pinnedItems: [VaultItemIndex] {
        store.allItems.filter { $0.isActive && $0.favorite }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    private var showPinnedOverview: Bool {
        forcedTitleKey == nil
            && forcedVerbatimTitle == nil
            && store.typeFilter == nil
            && !store.favoritesOnly
            && store.folderFilter == .all
            && !pinnedItems.isEmpty
    }

    private func makeCreatePresentation(type: CipherType) -> IOSEditPresentation {
        let folderID: String? = if case .folder(let id) = store.folderFilter { id } else { nil }
        return .create(type: type, folderID: folderID)
    }

    var body: some View {
        let isScopedSidebarView = forcedTitleKey != nil || forcedVerbatimTitle != nil
        let displayed = displayedItems

        NavigationStack(path: $navigationPath) {
            List {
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
                                .buttonStyle(.plain)
                                .matchedTransitionSource(id: pinned.id, in: pinnedZoomNamespace)
                            }
                        }
                        .padding(.vertical, 6)
                    }
                }

                if !isScopedSidebarView {
                    foldersSection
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
                    Section("Hidden Items") {
                        NavigationLink(value: IOSVaultRoute.combinedHidden) {
                            countRow(title: "Archived", systemImage: "archivebox", count: store.archivedCount)
                        }
                        NavigationLink(value: IOSVaultRoute.combinedHidden) {
                            countRow(title: "Trash", systemImage: "trash", count: store.trashedCount)
                        }
                        .accessibilityIdentifier("hidden-trash-row")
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
                        Picker("Sort By", selection: $store.sortOrder) {
                            ForEach(VaultSortOrder.allCases) { order in
                                Text(order.displayTitleKey).tag(order)
                            }
                        }
                        Divider()
                        Button { store.beginCreateFolder() } label: {
                            Label("New Folder", systemImage: "folder.badge.plus")
                        }
                        Button {
                            Task {
                                if await store.sync(forceFullSync: true) != nil {
                                    store.toastCoordinator.show(message: String(localized: "Vault synced", bundle: .main))
                                }
                            }
                        } label: { Label("Sync Vault", systemImage: "arrow.triangle.2.circlepath") }
                    } label: { Image(systemName: "ellipsis") }
                    .accessibilityLabel("Vault Options")
                }

                ToolbarItemGroup(placement: .topBarTrailing) {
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
            .navigationDestination(for: IOSVaultRoute.self) { routeDestination($0) }
        }
        .sensoryFeedback(.impact(weight: .medium), trigger: trashHapticTrigger)
        .sensoryFeedback(.selection, trigger: chipHapticTrigger)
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

        case .combinedHidden:
            IOSHiddenItemsView(
                store: store,
                scope: .trashed,
                includeArchivedSection: true,
                detailReloadToken: detailReloadToken,
                onPresentEdit: onPresentEdit
            )
        }
    }

    private func itemDetailDestination(cipherID: String) -> some View {
        ItemDetailScreen(
            store: store,
            cipherID: cipherID,
            reloadToken: detailReloadToken,
            dismissOnDelete: true,
            onEdit: { onPresentEdit(.edit($0, repromptPassword: $1)) },
            onCloned: { clonedID in
                if store.favoritesOnly {
                    store.resetFilters()
                }
                navigationPath = [.item(clonedID)]
            }
        )
    }

    private var foldersSection: some View {
        Section {
            if store.folderFilter != .all {
                Button {
                    store.folderFilter = .all
                    onActivity()
                } label: { Label("All Folders", systemImage: "folder") }
            }

            if store.folders.isEmpty {
                Text("No folders yet").font(VaultTokens.Typography.subheadline).foregroundStyle(.secondary)
            }

            ForEach(store.folders) { folder in
                NavigationLink(value: IOSVaultRoute.folder(folder.id)) {
                    countRow(title: folder.name, systemImage: "folder", count: folder.itemCount)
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
            if let folderName = store.folderNamesByID[folderID] {
                Text(verbatim: folderName)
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

// MARK: - Shared iOS Controls

struct IOSSettingsGearButton: View {
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: "gearshape")
        }
        .accessibilityLabel("Settings")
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
                        Label("Copy Password", systemImage: "key.fill")
                    }
                    .tint(.blue)
                }
            }
            .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                Button(role: .destructive, action: onTrash) {
                    Label("Trash", systemImage: "trash")
                }
                Button(action: onArchive) {
                    Label("Archive", systemImage: "archivebox")
                }
                .tint(.orange)
            }
            .contextMenu {
                if item.type == .login {
                    Button(action: onCopyPassword) {
                        Label("Copy Password", systemImage: "key.fill")
                    }
                }
                Button(role: .destructive, action: onTrash) {
                    Label("Move to Trash", systemImage: "trash")
                }
                Button(action: onArchive) {
                    Label("Archive", systemImage: "archivebox")
                }
            }
    }
}

struct IOSTypeFilterStrip: View {
    let store: VaultStore
    @Binding var typeFilter: CipherType?
    @Binding var onlyFavorites: Bool
    var onResetFolder: (() -> Void)? = nil
    let onChipChanged: () -> Void

    private static let filterTypes: [CipherType] = [.login, .card, .identity, .secureNote, .sshKey]

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            GlassEffectContainer(spacing: VaultTokens.Spacing.sm) {
                HStack(spacing: VaultTokens.Spacing.sm) {
                    chip(
                        title: "All",
                        count: store.activeCount(),
                        systemImage: "square.grid.2x2.fill",
                        isSelected: typeFilter == nil && !onlyFavorites && store.folderFilter == .all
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

                    ForEach(Self.filterTypes, id: \.self) { cipherType in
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
            Text(title).font(VaultTokens.Typography.footnote.weight(.semibold))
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
