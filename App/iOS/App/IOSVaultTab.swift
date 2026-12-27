import SwiftUI
import VaultBase
import VaultCore
import VaultUI

enum IOSEditPresentation {
    case create(type: CipherType, folderID: String?)
    case edit(cipher: PlaintextCipher, repromptPassword: String?)
}

enum IOSVaultFilterChip: Hashable, Identifiable {
    case all
    case pinned
    case totp
    case type(CipherType)

    var id: String {
        switch self {
        case .all: return "all"
        case .pinned: return "pinned"
        case .totp: return "totp"
        case .type(let t): return "type-\(t.rawValue)"
        }
    }

    static let phoneChips: [IOSVaultFilterChip] = [
        .all, .pinned, .type(.login), .totp, .type(.card), .type(.identity), .type(.secureNote), .type(.sshKey),
    ]

    static let padChips: [IOSVaultFilterChip] = [
        .all, .pinned, .type(.login), .type(.card), .type(.identity), .type(.secureNote), .type(.sshKey),
    ]

    var labelKey: LocalizedStringKey {
        switch self {
        case .all: return "All"
        case .pinned: return "Pinned"
        case .totp: return "Codes"
        case .type(let t): return t.localizationKey
        }
    }
}

enum IOSVaultRoute: Hashable {
    case item(String)
    case folder(String)
    case unfiled
    case archived
    case trashed
    case search
}

/// Unified Vault workspace: single-column NavigationStack on iPhone (`Main.dc.html`),
/// two-column split with independent pane headers/toolbars on iPad (`iPad-Vault.dc.html`).
struct IOSVaultTab: View {
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    let store: VaultStore
    let isActiveTab: Bool
    let scopedQuery: VaultQuery?
    let forcedTitleKey: LocalizedStringKey?
    let forcedVerbatimTitle: String?
    var externalPath: Binding<[IOSVaultRoute]>? = nil
    var externalActiveChip: Binding<IOSVaultFilterChip>? = nil
    var onSelectDestination: ((IOSDestination) -> Void)? = nil
    var onUserSelectedItem: ((String?) -> Void)? = nil
    let onPresentEdit: (IOSEditPresentation) -> Void
    let onActivity: () -> Void

    @State private var localActiveChip: IOSVaultFilterChip = .all
    @State private var localPath: [IOSVaultRoute] = []
    @State private var padSelectedCipherID: String?
    @State private var didUserSelectPadItem = false
    @State private var padNarrowPath: [IOSVaultRoute] = []
    @State private var isPadNarrowLayout = false
    @State private var lastPadItemIDs: [String] = []
    @State private var lastPadActiveID: String?
    @State private var isShowingPadSearch = false
    @State private var padSearchPath: [IOSVaultRoute] = []

    private var pathBinding: Binding<[IOSVaultRoute]> {
        externalPath ?? $localPath
    }

    private var path: [IOSVaultRoute] {
        get { externalPath?.wrappedValue ?? localPath }
        nonmutating set {
            if let externalPath {
                externalPath.wrappedValue = newValue
            } else {
                localPath = newValue
            }
        }
    }

    private var activeChipBinding: Binding<IOSVaultFilterChip> {
        externalActiveChip ?? $localActiveChip
    }

    private var activeChip: IOSVaultFilterChip {
        get { externalActiveChip?.wrappedValue ?? localActiveChip }
        nonmutating set {
            if let externalActiveChip {
                externalActiveChip.wrappedValue = newValue
            } else {
                localActiveChip = newValue
            }
        }
    }

    private var isPadRegular: Bool {
        horizontalSizeClass == .regular
    }

    private var activeScopedFolder: FolderSummary? {
        guard case .folder(let fid) = scopedQuery?.folder else { return nil }
        return store.folders.first(where: { $0.id == fid })
    }

    private var currentQuery: VaultQuery {
        if var q = scopedQuery {
            q.sortOrder = store.sortOrder
            q.pinnedFirst = isPadRegular && q.scope == .active
            return q
        }
        switch activeChip {
        case .all:
            return VaultQuery(scope: .active, pinnedFirst: isPadRegular, sortOrder: store.sortOrder)
        case .pinned:
            return VaultQuery(scope: .active, favoritesOnly: true, pinnedFirst: isPadRegular, sortOrder: store.sortOrder)
        case .totp:
            return VaultQuery(scope: .active, totpOnly: true, pinnedFirst: isPadRegular, sortOrder: store.sortOrder)
        case .type(let t):
            return VaultQuery(scope: .active, type: t, pinnedFirst: isPadRegular, sortOrder: store.sortOrder)
        }
    }

    private var displayedItems: [VaultItemIndex] {
        store.items(matching: currentQuery)
    }

    private var pinnedItems: [VaultItemIndex] {
        store.items(matching: VaultQuery(scope: .active, favoritesOnly: true, sortOrder: .nameAscending))
    }

    private var showPhoneOverview: Bool {
        scopedQuery == nil && activeChip == .all
    }

    private var currentFolderIDForNewItem: String? {
        if case .folder(let fid) = scopedQuery?.folder { return fid }
        return nil
    }

    private var defaultNewItemType: CipherType {
        if let t = scopedQuery?.type { return t }
        if case .type(let t) = activeChip { return t }
        return .login
    }

    var body: some View {
        Group {
            if isPadRegular {
                padTwoColumnWorkspace
            } else {
                phoneNavigationStack
            }
        }
        .onChange(of: path) { _, newPath in
            if !isPadRegular, newPath.isEmpty {
                didUserSelectPadItem = false
                onUserSelectedItem?(nil)
            }
        }
        .onChange(of: horizontalSizeClass) { oldClass, newClass in
            guard oldClass != newClass else { return }
            if newClass == .regular {
                if activeChip == .totp {
                    activeChip = .all
                }
                if scopedQuery == nil, let firstRoute = path.first {
                    let trailingItemID: String? = if case .item(let id) = path.last { id } else { nil }
                    switch firstRoute {
                    case .folder(let fid) where store.folders.contains(where: { $0.id == fid }):
                        if let trailingItemID {
                            store.selectedCipherID = trailingItemID
                        }
                        path.removeAll()
                        onSelectDestination?(.folder(fid))
                        return
                    case .unfiled:
                        if let trailingItemID {
                            store.selectedCipherID = trailingItemID
                        }
                        path.removeAll()
                        onSelectDestination?(.unfiled)
                        return
                    case .archived:
                        if let trailingItemID {
                            store.selectedCipherID = trailingItemID
                        }
                        path.removeAll()
                        onSelectDestination?(.archived)
                        return
                    case .trashed:
                        if let trailingItemID {
                            store.selectedCipherID = trailingItemID
                        }
                        path.removeAll()
                        onSelectDestination?(.trashed)
                        return
                    case .search:
                        isShowingPadSearch = true
                        padSearchPath = Array(path.dropFirst())
                        path.removeAll()
                        return
                    case .item(let id):
                        padSelectedCipherID = id
                        didUserSelectPadItem = true
                        onUserSelectedItem?(id)
                        if activeChip != .all,
                           !displayedItems.contains(where: { $0.id == id }) {
                            activeChip = .all
                        }
                        isShowingPadSearch = false
                        path.removeAll()
                        return
                    case .folder:
                        path.removeAll()
                        return
                    }
                }
                path.removeAll()
            } else {
                guard isActiveTab else { return }
                if isShowingPadSearch {
                    path = [.search] + padSearchPath
                    padSearchPath.removeAll()
                    isShowingPadSearch = false
                } else if didUserSelectPadItem,
                          path.isEmpty,
                          let selectedID = padSelectedCipherID {
                    path = [.item(selectedID)]
                }
            }
        }
    }

    private func consumeSelectedCipherForPhone() {
        guard isActiveTab, let targetID = store.selectedCipherID else { return }
        store.selectedCipherID = nil
        if path.last != .item(targetID) {
            path.append(.item(targetID))
        }
    }

    private func consumeSelectedCipherForPad() {
        guard isActiveTab else { return }
        if let targetID = store.selectedCipherID {
            store.selectedCipherID = nil
            isShowingPadSearch = false
            padSearchPath.removeAll()
            if scopedQuery == nil,
               activeChip != .all,
               !displayedItems.contains(where: { $0.id == targetID }) {
                activeChip = .all
            }
            padSelectedCipherID = targetID
            didUserSelectPadItem = true
            onUserSelectedItem?(targetID)
            if isPadNarrowLayout, padNarrowPath.last != .item(targetID) {
                padNarrowPath.append(.item(targetID))
            }
        } else if padSelectedCipherID == nil {
            padSelectedCipherID = displayedItems.first?.id
        }
    }

    // MARK: - iPhone Single-Column NavigationStack (`Main.dc.html`)

    private var phoneNavigationStack: some View {
        NavigationStack(path: pathBinding) {
            List {
                if scopedQuery == nil {
                    Section {
                        IOSVaultFilterChipStrip(
                            store: store,
                            chips: IOSVaultFilterChip.phoneChips,
                            selection: activeChipBinding,
                            wrapping: false,
                            onActivity: onActivity
                        )
                        .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                        .listRowBackground(Color.clear)
                        .listRowSeparator(.hidden)
                    }
                }

                if showPhoneOverview && !pinnedItems.isEmpty {
                    Section {
                        phonePinnedGrid
                            .listRowInsets(EdgeInsets(top: 14, leading: 8, bottom: 14, trailing: 8))
                    } header: {
                        HStack(alignment: .firstTextBaseline) {
                            Text("Pinned", bundle: .vaultUI)
                                .font(.title3.weight(.semibold))
                                .foregroundStyle(Color(uiColor: .label))
                                .textCase(nil)
                            Spacer()
                            if pinnedItems.count > 8 {
                                Button {
                                    onActivity()
                                    activeChip = .pinned
                                } label: {
                                    Text("See All", bundle: .vaultUI)
                                        .font(.subheadline.weight(.medium))
                                        .foregroundStyle(Color.accentColor)
                                        .textCase(nil)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                }

                if showPhoneOverview {
                    Section {
                        ForEach(store.folders) { folder in
                            NavigationLink(value: IOSVaultRoute.folder(folder.id)) {
                                HStack(spacing: 12) {
                                    Image(systemName: "folder")
                                        .foregroundStyle(Color.accentColor)
                                        .frame(width: 24)
                                    Text(folder.name)
                                        .foregroundStyle(.primary)
                                    Spacer()
                                    Text("\(folder.itemCount)")
                                        .foregroundStyle(.secondary)
                                        .monospacedDigit()
                                }
                            }
                            .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                                Button(role: .destructive) {
                                    onActivity()
                                    store.beginDeleteFolder(folder)
                                } label: {
                                    Label { Text("Delete", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                                }
                                Button {
                                    onActivity()
                                    store.beginRenameFolder(folder)
                                } label: {
                                    Label { Text("Rename…", bundle: .vaultUI) } icon: { Image(systemName: "pencil") }
                                }
                                .tint(.blue)
                            }
                            .contextMenu {
                                Button {
                                    onActivity()
                                    store.beginRenameFolder(folder)
                                } label: {
                                    Label { Text("Rename…", bundle: .vaultUI) } icon: { Image(systemName: "pencil") }
                                }
                                Button(role: .destructive) {
                                    onActivity()
                                    store.beginDeleteFolder(folder)
                                } label: {
                                    Label { Text("Delete Folder…", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                                }
                            }
                        }

                        NavigationLink(value: IOSVaultRoute.unfiled) {
                            HStack(spacing: 12) {
                                Image(systemName: "tray")
                                    .foregroundStyle(Color.accentColor)
                                    .frame(width: 24)
                                Text("No Folder", bundle: .vaultUI)
                                    .foregroundStyle(.primary)
                                Spacer()
                                Text("\(store.unfiledCount)")
                                    .foregroundStyle(.secondary)
                                    .monospacedDigit()
                            }
                        }
                    } header: {
                        HStack {
                            Text("Folders", bundle: .vaultUI)
                                .font(.title3.weight(.semibold))
                                .foregroundStyle(Color(uiColor: .label))
                                .textCase(nil)
                            Spacer()
                            Button {
                                onActivity()
                                store.beginCreateFolder()
                            } label: {
                                Image(systemName: "plus")
                                    .font(.system(size: 14, weight: .bold))
                                    .foregroundStyle(Color.accentColor)
                                    .frame(width: 30, height: 30)
                                    .background(VaultTokens.Colors.subtleFill, in: Circle())
                                    .frame(width: 44, height: 44)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel(Text("New Folder", bundle: .vaultUI))
                        }
                    }
                }

                Section {
                    if displayedItems.isEmpty {
                        ContentUnavailableView {
                            Label { Text("No Items", bundle: .vaultUI) } icon: { Image(systemName: "lock.shield") }
                        } description: {
                            Text("Create a new item or import from another password manager.", bundle: .vaultUI)
                        }
                        .listRowBackground(Color.clear)
                    } else {
                        ForEach(displayedItems) { item in
                            NavigationLink(value: IOSVaultRoute.item(item.id)) {
                                VaultItemRow(
                                    summary: item,
                                    showUsername: store.policy.showUsernamesInList,
                                    showWebsiteIcons: store.policy.showWebsiteIcons,
                                    showTrailingPinStar: false
                                )
                                .equatable()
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
                            .contextMenu {
                                if item.hasPassword {
                                    Button {
                                        onActivity()
                                        store.copyPassword(for: item)
                                    } label: {
                                        Label { Text("Copy Password", bundle: .vaultUI) } icon: { Image(systemName: "key.fill") }
                                    }
                                }
                                Button(role: .destructive) {
                                    onActivity()
                                    store.softDelete(item: item)
                                } label: {
                                    Label { Text("Move to Trash", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                                }
                                Button {
                                    onActivity()
                                    Task { await store.archive(id: item.id) }
                                } label: {
                                    Label { Text("Archive", bundle: .vaultUI) } icon: { Image(systemName: "archivebox") }
                                }
                            }
                        }
                    }
                } header: {
                    HStack(alignment: .firstTextBaseline) {
                        Text(activeChip == .all ? "All Items" : activeChip.labelKey, bundle: .vaultUI)
                            .font(.title3.weight(.semibold))
                            .foregroundStyle(Color(uiColor: .label))
                            .textCase(nil)
                        Spacer()
                        Text(store.sortOrder.headerLabelKey, bundle: .vaultUI)
                            .font(.footnote)
                            .foregroundStyle(Color(uiColor: .secondaryLabel))
                            .textCase(nil)
                    }
                }

                if scopedQuery == nil {
                    Section {
                        NavigationLink(value: IOSVaultRoute.archived) {
                            HStack(spacing: 12) {
                                Image(systemName: "archivebox")
                                    .foregroundStyle(Color.accentColor)
                                    .frame(width: 24)
                                Text("Archive", bundle: .vaultUI).foregroundStyle(.primary)
                                Spacer()
                                Text("\(store.archivedCount)").foregroundStyle(.secondary).monospacedDigit()
                            }
                        }
                        NavigationLink(value: IOSVaultRoute.trashed) {
                            HStack(spacing: 12) {
                                Image(systemName: "trash")
                                    .foregroundStyle(Color.accentColor)
                                    .frame(width: 24)
                                Text("Trash", bundle: .vaultUI).foregroundStyle(.primary)
                                Spacer()
                                Text("\(store.trashedCount)").foregroundStyle(.secondary).monospacedDigit()
                            }
                        }
                    } header: {
                        Text("Hidden Items", bundle: .vaultUI)
                            .font(.title3.weight(.semibold))
                            .foregroundStyle(Color(uiColor: .label))
                            .textCase(nil)
                    }
                }
            }
            .listStyle(.insetGrouped)
            .refreshable {
                onActivity()
                _ = await store.sync(forceFullSync: true)
            }
            .navigationTitle(navigationTitleText)
            .toolbar { phoneVaultToolbar }
            .navigationDestination(for: IOSVaultRoute.self) { route in
                switch route {
                case .item(let id):
                    ItemDetailScreen(
                        store: store,
                        cipherID: id,
                        dismissOnDelete: true,
                        onCloned: { clonedID in path.append(.item(clonedID)) }
                    )

                case .folder(let folderID):
                    IOSFolderDetailView(
                        store: store,
                        folderID: folderID,
                        onPresentEdit: onPresentEdit,
                        onActivity: onActivity
                    )

                case .unfiled:
                    IOSFolderDetailView(
                        store: store,
                        folderID: nil,
                        onPresentEdit: onPresentEdit,
                        onActivity: onActivity
                    )

                case .archived:
                    IOSArchivedItemsView(
                        store: store,
                        onSelectItem: { id in
                            onActivity()
                            path.append(.item(id))
                        },
                        onActivity: onActivity
                    )

                case .trashed:
                    IOSTrashedItemsView(
                        store: store,
                        onSelectItem: { id in
                            onActivity()
                            path.append(.item(id))
                        },
                        onActivity: onActivity
                    )

                case .search:
                    IOSSearchScreen(
                        store: store,
                        onActivity: onActivity
                    )
                }
            }
        }
        .onAppear {
            consumeSelectedCipherForPhone()
        }
        .onChange(of: store.selectedCipherID) { _, _ in
            consumeSelectedCipherForPhone()
        }
        .onChange(of: isActiveTab) { _, _ in
            consumeSelectedCipherForPhone()
        }
    }

    // Use Buttons (not NavigationLinks) inside List so UIKit does not inject disclosure chevrons (`>`).
    private var phonePinnedGrid: some View {
        let isAccessibility = dynamicTypeSize.isAccessibilitySize
        let cols = Array(repeating: GridItem(.flexible(), spacing: isAccessibility ? 10 : 4), count: isAccessibility ? 2 : 4)
        return LazyVGrid(columns: cols, spacing: 12) {
            ForEach(pinnedItems.prefix(8)) { item in
                Button {
                    onActivity()
                    path.append(.item(item.id))
                } label: {
                    VStack(spacing: 7) {
                        item.tileBadge(size: 52, showWebsiteIcons: store.policy.showWebsiteIcons)
                        Text(item.name)
                            .font(.footnote.weight(.medium))
                            .foregroundStyle(.primary)
                            .multilineTextAlignment(.center)
                            .lineLimit(isAccessibility ? 2 : 1)
                            .truncationMode(.tail)
                    }
                    .frame(maxWidth: .infinity)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .contextMenu {
                    if item.hasPassword {
                        Button {
                            onActivity()
                            store.copyPassword(for: item)
                        } label: {
                            Label { Text("Copy Password", bundle: .vaultUI) } icon: { Image(systemName: "key.fill") }
                        }
                    }
                    Button {
                        onActivity()
                        Task { await store.toggleFavorite(id: item.id) }
                    } label: {
                        Label { Text("Unpin", bundle: .vaultUI) } icon: { Image(systemName: "star.slash") }
                    }
                }
            }
        }
    }

    // MARK: - iPad Two-Column Split Workspace (`iPad-Vault.dc.html`)

    private var padTwoColumnWorkspace: some View {
        let items = displayedItems
        let activeID = padSelectedCipherID.flatMap { id in items.contains(where: { $0.id == id }) ? id : nil } ?? items.first?.id

        return Group {
            if isShowingPadSearch {
                NavigationStack(path: $padSearchPath) {
                    IOSSearchScreen(
                        store: store,
                        onActivity: onActivity,
                        onClose: {
                            padSearchPath.removeAll()
                            isShowingPadSearch = false
                        }
                    )
                    .navigationDestination(for: IOSVaultRoute.self) { route in
                        if case .item(let id) = route {
                            ItemDetailScreen(
                                store: store,
                                cipherID: id,
                                dismissOnDelete: true,
                                onCloned: { clonedID in padSearchPath.append(.item(clonedID)) }
                            )
                        }
                    }
                }
            } else {
                GeometryReader { proxy in
                    let useSingleColumn = proxy.size.width < 640
                    let leftColumnWidth = min(360, max(270, proxy.size.width * 0.38))

                    Group {
                        if useSingleColumn {
                            NavigationStack(path: $padNarrowPath) {
                                padLeftColumnContent(
                                    items: items,
                                    activeID: nil,
                                    onSelectItem: { item in
                                        onActivity()
                                        padSelectedCipherID = item.id
                                        lastPadActiveID = item.id
                                        didUserSelectPadItem = true
                                        onUserSelectedItem?(item.id)
                                        if padNarrowPath.last != .item(item.id) {
                                            padNarrowPath.append(.item(item.id))
                                        }
                                    }
                                )
                                .toolbar(.hidden, for: .navigationBar)
                                .navigationDestination(for: IOSVaultRoute.self) { route in
                                    if case .item(let id) = route {
                                        ItemDetailScreen(
                                            store: store,
                                            cipherID: id,
                                            dismissOnDelete: true,
                                            onCloned: { clonedID in
                                                padSelectedCipherID = clonedID
                                                lastPadActiveID = clonedID
                                                didUserSelectPadItem = true
                                                onUserSelectedItem?(clonedID)
                                                padNarrowPath.append(.item(clonedID))
                                            }
                                        )
                                    }
                                }
                            }
                        } else {
                            HStack(spacing: 0) {
                                padLeftColumnContent(
                                    items: items,
                                    activeID: activeID,
                                    onSelectItem: { item in
                                        onActivity()
                                        padSelectedCipherID = item.id
                                        lastPadActiveID = item.id
                                        didUserSelectPadItem = true
                                        onUserSelectedItem?(item.id)
                                    }
                                )
                                .frame(width: leftColumnWidth)

                                Divider()

                                NavigationStack {
                                    if let activeID {
                                        ItemDetailScreen(
                                            store: store,
                                            cipherID: activeID,
                                            dismissOnDelete: false,
                                            onCloned: { clonedID in
                                                padSelectedCipherID = clonedID
                                                lastPadActiveID = clonedID
                                                didUserSelectPadItem = true
                                                onUserSelectedItem?(clonedID)
                                            }
                                        )
                                        .id(activeID)
                                    } else {
                                        VStack {
                                            Text("No Item Selected", bundle: .vaultUI)
                                                .font(.title3.weight(.medium))
                                                .foregroundStyle(.secondary)
                                        }
                                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                                        .background(VaultTokens.Colors.groupedBackground)
                                    }
                                }
                                .frame(maxWidth: .infinity, maxHeight: .infinity)
                            }
                        }
                    }
                    .onChange(of: useSingleColumn, initial: true) { _, isNarrow in
                        isPadNarrowLayout = isNarrow
                        if isNarrow {
                            if didUserSelectPadItem,
                               let selectedID = padSelectedCipherID,
                               padNarrowPath.last != .item(selectedID) {
                                padNarrowPath = [.item(selectedID)]
                            }
                        } else {
                            if case .item(let id) = padNarrowPath.last {
                                padSelectedCipherID = id
                                lastPadActiveID = id
                                didUserSelectPadItem = true
                                onUserSelectedItem?(id)
                            }
                            padNarrowPath.removeAll()
                        }
                    }
                    .onChange(of: padNarrowPath) { _, newPath in
                        if useSingleColumn, newPath.isEmpty {
                            didUserSelectPadItem = false
                            onUserSelectedItem?(nil)
                        }
                    }
                }
            }
        }
        .onAppear {
            consumeSelectedCipherForPad()
            lastPadItemIDs = displayedItems.map(\.id)
            lastPadActiveID = padSelectedCipherID ?? lastPadItemIDs.first
        }
        .onChange(of: store.selectedCipherID) { _, _ in
            consumeSelectedCipherForPad()
            lastPadItemIDs = displayedItems.map(\.id)
            lastPadActiveID = padSelectedCipherID ?? lastPadItemIDs.first
        }
        .onChange(of: isActiveTab) { _, active in
            if active {
                consumeSelectedCipherForPad()
                lastPadItemIDs = displayedItems.map(\.id)
                lastPadActiveID = padSelectedCipherID ?? lastPadItemIDs.first
            } else {
                didUserSelectPadItem = false
            }
        }
        .onChange(of: store.vaultRevision) { _, _ in
            let newIDs = displayedItems.map(\.id)
            if let previousSelected = padSelectedCipherID ?? lastPadActiveID,
               !newIDs.contains(previousSelected),
               let oldIndex = lastPadItemIDs.firstIndex(of: previousSelected) {
                let newSet = Set(newIDs)
                let adjacentID = lastPadItemIDs[(oldIndex + 1)...].first { newSet.contains($0) }
                    ?? lastPadItemIDs[..<oldIndex].reversed().first { newSet.contains($0) }
                    ?? newIDs.first
                padSelectedCipherID = adjacentID
                if didUserSelectPadItem {
                    onUserSelectedItem?(adjacentID)
                }
            }
            lastPadItemIDs = newIDs
            lastPadActiveID = padSelectedCipherID ?? newIDs.first
        }
        .onChange(of: activeChip) { _, _ in
            lastPadItemIDs = displayedItems.map(\.id)
            lastPadActiveID = padSelectedCipherID ?? lastPadItemIDs.first
        }
        .onChange(of: store.sortOrder) { _, _ in
            lastPadItemIDs = displayedItems.map(\.id)
            lastPadActiveID = padSelectedCipherID ?? lastPadItemIDs.first
        }
    }

    private func padLeftColumnContent(
        items: [VaultItemIndex],
        activeID: String?,
        onSelectItem: @escaping (VaultItemIndex) -> Void
    ) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 8) {
                padLeftColumnTitle
                    .font(.title.bold())
                    .foregroundStyle(.primary)
                    .lineLimit(dynamicTypeSize.isAccessibilitySize ? 2 : 1)

                Spacer(minLength: 8)

                Button {
                    onActivity()
                    isShowingPadSearch = true
                } label: {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 16, weight: .medium))
                        .foregroundStyle(.primary)
                        .frame(width: 40, height: 40)
                        .glassEffect(.regular.interactive(), in: Circle())
                        .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel(Text("Search", bundle: .vaultUI))

                if let folder = activeScopedFolder {
                    Menu {
                        Button {
                            onActivity()
                            store.beginRenameFolder(folder)
                        } label: {
                            Label { Text("Rename…", bundle: .vaultUI) } icon: { Image(systemName: "pencil") }
                        }
                        Button(role: .destructive) {
                            onActivity()
                            store.beginDeleteFolder(folder)
                        } label: {
                            Label { Text("Delete Folder…", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                        }
                    } label: {
                        Image(systemName: "ellipsis")
                            .font(.system(size: 16, weight: .medium))
                            .foregroundStyle(.primary)
                            .frame(width: 40, height: 40)
                            .glassEffect(.regular.interactive(), in: Circle())
                            .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(Text("Folder Actions", bundle: .vaultUI))
                }

                if scopedQuery?.scope == .trashed {
                    Button(role: .destructive) {
                        onActivity()
                        store.activeDialog = .emptyTrash(count: store.trashedCount)
                    } label: {
                        Text("Empty", bundle: .vaultUI)
                            .font(.subheadline.weight(.semibold))
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                            .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(items.isEmpty ? Color.secondary : Color.red)
                    .disabled(items.isEmpty)
                    .glassEffect(.regular.interactive(), in: Capsule())
                    .accessibilityLabel(Text("Empty Trash", bundle: .vaultUI))
                } else if scopedQuery?.scope != .archived {
                    HStack(spacing: 2) {
                        Menu {
                            Picker(String(localized: "Sort By", bundle: .vaultUI), selection: Binding(
                                get: { store.sortOrder },
                                set: {
                                    onActivity()
                                    store.sortOrder = $0
                                }
                            )) {
                                ForEach(VaultSortOrder.allCases) { order in
                                    Text(order.titleKey, bundle: .vaultUI).tag(order)
                                }
                            }
                        } label: {
                            Image(systemName: "arrow.up.arrow.down")
                                .font(.system(size: 15, weight: .medium))
                                .foregroundStyle(.primary)
                                .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(Text("Sort By", bundle: .vaultUI))

                        Button {
                            onActivity()
                            onPresentEdit(.create(type: defaultNewItemType, folderID: currentFolderIDForNewItem))
                        } label: {
                            Image(systemName: "plus")
                                .font(.system(size: 16, weight: .medium))
                                .foregroundStyle(.primary)
                                .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(Text("New Item", bundle: .vaultUI))
                        .accessibilityIdentifier("new-item-menu-button")
                    }
                    .padding(.horizontal, 4)
                    .glassEffect(.regular.interactive(), in: Capsule())
                }
            }
            .padding(.horizontal, 18)
            .padding(.top, 16)
            .padding(.bottom, 10)

            if scopedQuery == nil {
                IOSVaultFilterChipStrip(
                    store: store,
                    chips: IOSVaultFilterChip.padChips,
                    selection: activeChipBinding,
                    wrapping: true,
                    onActivity: onActivity
                )
                .padding(.horizontal, 16)
                .padding(.bottom, 12)
            }

            if items.isEmpty {
                ScrollView {
                    padEmptyListState
                        .frame(maxWidth: .infinity)
                        .containerRelativeFrame(.vertical)
                }
                .refreshable {
                    onActivity()
                    _ = await store.sync(forceFullSync: true)
                }
            } else {
                ScrollView {
                    LazyVStack(spacing: 2) {
                        ForEach(items) { item in
                            let isSelected = activeID != nil && item.id == activeID
                            Button {
                                onSelectItem(item)
                            } label: {
                                VaultItemRow(
                                    summary: item,
                                    showUsername: store.policy.showUsernamesInList,
                                    showWebsiteIcons: store.policy.showWebsiteIcons,
                                    showTrailingPinStar: item.isActive,
                                    subtitleOverride: item.isActive ? nil : item.hiddenSubtitle(folderNamesByID: store.folderNamesByID)
                                )
                                .equatable()
                                .padding(.horizontal, 12)
                                .background(
                                    isSelected ? Color.accentColor.opacity(contrast == .increased ? 0.22 : 0.14) : Color.clear,
                                    in: RoundedRectangle(cornerRadius: 16, style: .continuous)
                                )
                                .overlay {
                                    if isSelected && contrast == .increased {
                                        RoundedRectangle(cornerRadius: 16, style: .continuous)
                                            .strokeBorder(Color.accentColor, lineWidth: 1.5)
                                    }
                                }
                            }
                            .buttonStyle(.plain)
                            .accessibilityAddTraits(isSelected ? .isSelected : [])
                            .contextMenu {
                                if item.isActive {
                                    if item.hasPassword {
                                        Button {
                                            onActivity()
                                            store.copyPassword(for: item)
                                        } label: {
                                            Label { Text("Copy Password", bundle: .vaultUI) } icon: { Image(systemName: "key.fill") }
                                        }
                                    }
                                    Button {
                                        onActivity()
                                        Task { await store.toggleFavorite(id: item.id) }
                                    } label: {
                                        Label {
                                            Text(item.favorite ? "Unpin" : "Pin", bundle: .vaultUI)
                                        } icon: {
                                            Image(systemName: item.favorite ? "star.slash" : "star")
                                        }
                                    }
                                    Button {
                                        onActivity()
                                        Task { await store.archive(id: item.id) }
                                    } label: {
                                        Label { Text("Archive", bundle: .vaultUI) } icon: { Image(systemName: "archivebox") }
                                    }
                                    Button(role: .destructive) {
                                        onActivity()
                                        store.softDelete(item: item)
                                    } label: {
                                        Label { Text("Move to Trash", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                                    }
                                } else if item.isTrashed {
                                    Button {
                                        onActivity()
                                        Task { await store.restore(id: item.id) }
                                    } label: {
                                        Label { Text("Restore", bundle: .vaultUI) } icon: { Image(systemName: "arrow.uturn.backward") }
                                    }
                                    Button(role: .destructive) {
                                        onActivity()
                                        store.activeDialog = .permanentDelete(item)
                                    } label: {
                                        Label { Text("Delete Permanently", bundle: .vaultUI) } icon: { Image(systemName: "trash.slash") }
                                    }
                                } else if item.isArchived {
                                    Button {
                                        onActivity()
                                        Task { await store.unarchive(id: item.id) }
                                    } label: {
                                        Label { Text("Unarchive", bundle: .vaultUI) } icon: { Image(systemName: "tray.and.arrow.up") }
                                    }
                                    Button(role: .destructive) {
                                        onActivity()
                                        store.softDelete(item: item)
                                    } label: {
                                        Label { Text("Move to Trash", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                                    }
                                }
                            }
                        }
                    }
                    .padding(.horizontal, 8)
                    .padding(.bottom, 24)
                }
                .refreshable {
                    onActivity()
                    _ = await store.sync(forceFullSync: true)
                }
            }
        }
        .background(VaultTokens.Colors.cardBackground)
    }

    private var padLeftColumnTitle: Text {
        if let forcedVerbatimTitle { return Text(forcedVerbatimTitle) }
        if let forcedTitleKey { return Text(forcedTitleKey, bundle: .vaultUI) }
        if activeChip != .all { return Text(activeChip.labelKey, bundle: .vaultUI) }
        return Text("Vault", bundle: .vaultUI)
    }

    @ViewBuilder
    private var padEmptyListState: some View {
        switch scopedQuery?.scope {
        case .trashed:
            ContentUnavailableView {
                Label { Text("Trash is Empty", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
            } description: {
                Text("Deleted items are placed here first.", bundle: .vaultUI)
            }
        case .archived:
            ContentUnavailableView {
                Label { Text("No Archived Items", bundle: .vaultUI) } icon: { Image(systemName: "archivebox") }
            } description: {
                Text("Archived items do not appear in your vault list or AutoFill.", bundle: .vaultUI)
            }
        default:
            ContentUnavailableView {
                Label { Text("No Items", bundle: .vaultUI) } icon: { Image(systemName: "lock.shield") }
            } description: {
                Text("Create a new item or import from another password manager.", bundle: .vaultUI)
            }
        }
    }

    @ToolbarContentBuilder
    private var phoneVaultToolbar: some ToolbarContent {
        ToolbarItem(placement: .topBarTrailing) {
            Button {
                onActivity()
                path.append(.search)
            } label: {
                Image(systemName: "magnifyingglass")
            }
            .accessibilityLabel(Text("Search", bundle: .vaultUI))
        }

        ToolbarSpacer(.fixed, placement: .topBarTrailing)

        ToolbarItemGroup(placement: .topBarTrailing) {
            Menu {
                Picker(String(localized: "Sort By", bundle: .vaultUI), selection: Binding(
                    get: { store.sortOrder },
                    set: {
                        onActivity()
                        store.sortOrder = $0
                    }
                )) {
                    ForEach(VaultSortOrder.allCases) { order in
                        Text(order.titleKey, bundle: .vaultUI).tag(order)
                    }
                }
            } label: {
                Image(systemName: "arrow.up.arrow.down")
            }
            .accessibilityLabel(Text("Sort By", bundle: .vaultUI))

            Button {
                onActivity()
                onPresentEdit(.create(type: defaultNewItemType, folderID: currentFolderIDForNewItem))
            } label: {
                Image(systemName: "plus")
            }
            .accessibilityLabel(Text("New Item", bundle: .vaultUI))
            .accessibilityIdentifier("new-item-menu-button")
        }
    }

    private var navigationTitleText: Text {
        if let forcedVerbatimTitle { return Text(forcedVerbatimTitle) }
        if let forcedTitleKey { return Text(forcedTitleKey, bundle: .vaultUI) }
        return Text("Vault", bundle: .vaultUI)
    }
}

// MARK: - Pure-White-Selected-Count Filter Chip Strip (`CHANGES-2026-12-18.md §8`)

struct IOSVaultFilterChipStrip: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    let store: VaultStore
    let chips: [IOSVaultFilterChip]
    @Binding var selection: IOSVaultFilterChip
    let wrapping: Bool
    let onActivity: () -> Void

    @State private var selectionTrigger = 0

    private func count(for chip: IOSVaultFilterChip) -> Int {
        switch chip {
        case .all: return store.activeCount()
        case .pinned: return store.activeCount(favoritesOnly: true)
        case .totp: return store.totpItemCount
        case .type(let t): return store.activeCount(for: t)
        }
    }

    var body: some View {
        Group {
            if wrapping {
                FlowLayout(spacing: 8) {
                    ForEach(chips) { chip in chipButton(chip) }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(chips) { chip in chipButton(chip) }
                    }
                    .padding(.vertical, 2)
                }
                .scrollClipDisabled()
            }
        }
        .sensoryFeedback(.selection, trigger: selectionTrigger)
    }

    private func chipButton(_ chip: IOSVaultFilterChip) -> some View {
        let isSelected = selection == chip
        let onFill = VaultTokens.Colors.onFill(colorScheme: colorScheme, contrast: contrast)

        return Button {
            onActivity()
            selection = chip
            selectionTrigger &+= 1
        } label: {
            HStack(spacing: 6) {
                Text(chip.labelKey, bundle: .vaultUI)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(isSelected ? onFill : Color.primary)
                // CHANGES-2026-12-18.md §8: Selected count is pure white (onFill), zero opacity dimming.
                Text("\(count(for: chip))")
                    .font(.subheadline)
                    .monospacedDigit()
                    .foregroundStyle(isSelected ? onFill : Color.secondary)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
            .background(
                isSelected ? Color.accentColor : VaultTokens.Colors.subtleFill,
                in: Capsule()
            )
            .overlay {
                if !isSelected && contrast == .increased {
                    Capsule().strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                }
            }
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }
}

/// Wrapping flow layout preserving full proposed width so List/ScrollView never shrinks it to last row width.
struct FlowLayout: Layout {
    var spacing: CGFloat = 8

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxWidth = proposal.width ?? .infinity
        var x: CGFloat = 0
        var y: CGFloat = 0
        var rowHeight: CGFloat = 0
        var maxLineWidth: CGFloat = 0

        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if x > 0 && x + size.width > maxWidth {
                maxLineWidth = max(maxLineWidth, x - spacing)
                x = 0
                y += rowHeight + spacing
                rowHeight = 0
            }
            rowHeight = max(rowHeight, size.height)
            x += size.width + spacing
        }
        if x > 0 {
            maxLineWidth = max(maxLineWidth, x - spacing)
        }
        let finalWidth = maxWidth.isFinite ? maxWidth : maxLineWidth
        return CGSize(width: finalWidth, height: y + rowHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX
        var y = bounds.minY
        var rowHeight: CGFloat = 0
        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if x > bounds.minX && x + size.width > bounds.maxX {
                x = bounds.minX
                y += rowHeight + spacing
                rowHeight = 0
            }
            subview.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(size))
            rowHeight = max(rowHeight, size.height)
            x += size.width + spacing
        }
    }
}
