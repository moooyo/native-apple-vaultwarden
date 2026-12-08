import SwiftUI
import VaultCore
import VaultDesignSystem
import VaultProtocol
import VaultSharedUI
import VaultViewModels

// MARK: - App Entry Point

@main
struct OpenVaultIOSApp: App {
    @State private var root = IOSCompositionRoot()

    var body: some Scene {
        WindowGroup {
            IOSRootView(root: root)
                .environment(\.platformBridge, root.platformBridge)
                .iosDocumentCoordinator(root.platformBridge)
                .preferredColorScheme(preferredColorScheme)
                .modifier(OptionalLocaleModifier(locale: resolvedLocale))
        }
    }

    private var preferredColorScheme: ColorScheme? {
        switch root.settingsModel?.appearance ?? .system {
        case .system:
            return nil
        case .light:
            return .light
        case .dark:
            return .dark
        }
    }

    private var resolvedLocale: Locale? {
        switch root.settingsModel?.language ?? .system {
        case .system:
            return nil
        case .english:
            return Locale(identifier: "en")
        case .simplifiedChinese:
            return Locale(identifier: "zh-Hans")
        }
    }
}

private struct OptionalLocaleModifier: ViewModifier {
    let locale: Locale?

    func body(content: Content) -> some View {
        if let locale {
            content.environment(\.locale, locale)
        } else {
            content
        }
    }
}

// MARK: - Root Scene Lifecycle & Privacy Shield

private struct IOSRootView: View {
    let root: IOSCompositionRoot

    @Environment(\.scenePhase) private var scenePhase

    private var showPrivacyShield: Bool {
        scenePhase != .active || !root.foregroundReady
    }

    var body: some View {
        ZStack {
            content
                .allowsHitTesting(!showPrivacyShield)
                .accessibilityHidden(showPrivacyShield)

            IOSPrivacyShield(isVisible: showPrivacyShield)
        }
        .onChange(of: scenePhase, initial: true) { _, newPhase in
            switch newPhase {
            case .active:
                root.enqueuePrepareForeground()
            case .inactive:
                root.handleSceneInactive()
            case .background:
                root.enqueueEnterBackground()
            @unknown default:
                root.handleSceneInactive()
            }
        }
    }

    @ViewBuilder
    private var content: some View {
        if let error = root.bootstrapError, root.container == nil {
            IOSBootstrapErrorView(message: error) {
                Task {
                    await root.retryBootstrap()
                }
            }
        } else if let container = root.container,
                  let sessionModel = root.sessionModel,
                  let settingsModel = root.settingsModel,
                  let vaultListModel = root.vaultListModel,
                  let searchListModel = root.searchListModel,
                  let codesModel = root.codesModel,
                  let sendModel = root.sendModel,
                  let generatorModel = root.generatorModel,
                  let transferModel = root.transferModel,
                  let auditModel = root.auditModel,
                  let syncModel = root.syncModel {
            IOSSessionRouterView(
                root: root,
                core: container,
                sessionModel: sessionModel,
                settingsModel: settingsModel,
                vaultListModel: vaultListModel,
                searchListModel: searchListModel,
                codesModel: codesModel,
                sendModel: sendModel,
                generatorModel: generatorModel,
                transferModel: transferModel,
                auditModel: auditModel,
                syncModel: syncModel
            )
        } else {
            IOSLaunchLoadingView()
        }
    }
}

private struct IOSLaunchLoadingView: View {
    var body: some View {
        VStack(spacing: VaultTokens.Spacing.lg) {
            OpenVaultMark(size: 72)
            ProgressView()
                .controlSize(.regular)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
    }
}

private struct IOSBootstrapErrorView: View {
    let message: String
    let onRetry: () -> Void

    var body: some View {
        VStack(spacing: VaultTokens.Spacing.lg) {
            OpenVaultMark(size: 64)

            Text("Unable to Open Vault")
                .font(VaultTokens.Typography.title)

            Text(message)
                .font(VaultTokens.Typography.body)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 360)

            ProminentActionButton(title: "Retry", systemImage: "arrow.clockwise", fullWidth: false) {
                onRetry()
            }
        }
        .padding(VaultTokens.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
    }
}

// MARK: - Reactive Session Router (Zero Polling)

private struct IOSSessionRouterView: View {
    let root: IOSCompositionRoot
    let core: any VaultCoreServicing
    let sessionModel: AppSessionViewModel
    let settingsModel: SettingsViewModel
    let vaultListModel: VaultListViewModel
    let searchListModel: VaultListViewModel
    let codesModel: CodesViewModel
    let sendModel: SendWorkspaceViewModel
    let generatorModel: GeneratorViewModel
    let transferModel: TransferViewModel
    let auditModel: AuditViewModel
    let syncModel: SyncStatusViewModel

    @Environment(\.horizontalSizeClass) private var horizontalSizeClass

    var body: some View {
        Group {
            switch sessionModel.phase {
            case .loading:
                IOSLaunchLoadingView()

            case .signedOut:
                IOSCenteredAuthContainer(maxWidth: horizontalSizeClass == .regular ? 420 : .infinity) {
                    IOSLoginHostView(core: core) {
                        root.recordUserActivity()
                    }
                }

            case .locked(let account):
                IOSCenteredAuthContainer(maxWidth: horizontalSizeClass == .regular ? 400 : .infinity) {
                    IOSUnlockHostView(core: core, account: account) {
                        Task {
                            await sessionModel.signOut(accountID: account.id)
                        }
                    }
                }
                .id(account.id)

            case .unlocked(let account):
                IOSUnlockedWorkspace(
                    root: root,
                    core: core,
                    account: account,
                    sessionModel: sessionModel,
                    settingsModel: settingsModel,
                    vaultListModel: vaultListModel,
                    searchListModel: searchListModel,
                    codesModel: codesModel,
                    sendModel: sendModel,
                    generatorModel: generatorModel,
                    transferModel: transferModel,
                    auditModel: auditModel,
                    syncModel: syncModel
                )
                .id(sessionModel.contentGeneration)
            }
        }
        .onChange(of: sessionModel.phase) { _, newPhase in
            switch newPhase {
            case .unlocked(let account):
                root.recordUserActivity()
                Task {
                    await settingsModel.loadStatus(for: account)
                    await root.drainPasskeyHandoffsIfUnlocked(accountID: account.id)
                }
            case .locked, .signedOut:
                root.clearUnlockedViewModels()
            case .loading:
                break
            }
        }
    }
}

private struct IOSCenteredAuthContainer<Content: View>: View {
    let maxWidth: CGFloat
    let content: Content

    init(maxWidth: CGFloat, @ViewBuilder content: () -> Content) {
        self.maxWidth = maxWidth
        self.content = content()
    }

    var body: some View {
        ZStack {
            VaultTokens.Colors.groupedBackground
                .ignoresSafeArea()
            content
                .frame(maxWidth: maxWidth)
        }
    }
}

private struct IOSLoginHostView: View {
    @State private var viewModel: LoginViewModel
    let onAuthenticated: () -> Void

    init(core: any VaultCoreServicing, onAuthenticated: @escaping () -> Void) {
        _viewModel = State(initialValue: LoginViewModel(core: core))
        self.onAuthenticated = onAuthenticated
    }

    var body: some View {
        LoginScreen(viewModel: viewModel, onAuthenticated: onAuthenticated)
    }
}

private struct IOSUnlockHostView: View {
    @State private var viewModel: UnlockViewModel
    let onSignOut: () -> Void

    init(core: any VaultCoreServicing, account: AccountInfo, onSignOut: @escaping () -> Void) {
        _viewModel = State(initialValue: UnlockViewModel(core: core, account: account))
        self.onSignOut = onSignOut
    }

    var body: some View {
        UnlockScreen(viewModel: viewModel, onSignOut: onSignOut)
    }
}

// MARK: - Unlocked Workspace (4 Primary Tabs + Native Bottom Search)

private enum IOSDestination: Hashable {
    case vault
    case codes
    case send
    case generator
    case search
}

private struct IOSUnlockedWorkspace: View {
    let root: IOSCompositionRoot
    let core: any VaultCoreServicing
    let account: AccountInfo
    let sessionModel: AppSessionViewModel
    let settingsModel: SettingsViewModel
    let vaultListModel: VaultListViewModel
    let searchListModel: VaultListViewModel
    let codesModel: CodesViewModel
    let sendModel: SendWorkspaceViewModel
    let generatorModel: GeneratorViewModel
    let transferModel: TransferViewModel
    let auditModel: AuditViewModel
    let syncModel: SyncStatusViewModel

    @State private var selectedTab: IOSDestination = .vault
    @State private var isShowingSettings: Bool = false

    var body: some View {
        TabView(selection: $selectedTab) {
            Tab("Vault", systemImage: "lock.fill", value: IOSDestination.vault) {
                IOSVaultTab(
                    core: core,
                    account: account,
                    sessionModel: sessionModel,
                    settingsModel: settingsModel,
                    vaultListModel: vaultListModel,
                    syncModel: syncModel,
                    onOpenSettings: { isShowingSettings = true },
                    onActivity: { root.recordUserActivity() }
                )
            }

            Tab("Codes", systemImage: "number.square.fill", value: IOSDestination.codes) {
                NavigationStack {
                    CodesScreen(
                        viewModel: codesModel,
                        accountID: account.id,
                        clipboardLifetime: settingsModel.clipboardLifetime.timeInterval
                    )
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) {
                            IOSSettingsGearButton {
                                isShowingSettings = true
                            }
                        }
                    }
                }
            }

            Tab("Send", systemImage: "paperplane.fill", value: IOSDestination.send) {
                NavigationStack {
                    SendWorkspaceScreen(
                        viewModel: sendModel,
                        accountID: account.id,
                        serverBaseURL: account.serverURL
                    )
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) {
                            IOSSettingsGearButton {
                                isShowingSettings = true
                            }
                        }
                    }
                }
            }

            Tab("Generator", systemImage: "key.fill", value: IOSDestination.generator) {
                NavigationStack {
                    GeneratorScreen(
                        viewModel: generatorModel,
                        accountID: account.id,
                        clipboardLifetime: settingsModel.clipboardLifetime.timeInterval
                    )
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) {
                            IOSSettingsGearButton {
                                isShowingSettings = true
                            }
                        }
                    }
                }
            }

            Tab(value: IOSDestination.search, role: .search) {
                IOSSearchTab(
                    core: core,
                    account: account,
                    sessionModel: sessionModel,
                    settingsModel: settingsModel,
                    searchModel: searchListModel,
                    vaultListModel: vaultListModel,
                    onActivity: { root.recordUserActivity() }
                )
            }
        }
        .tabViewStyle(.sidebarAdaptable)
        .tabBarMinimizeBehavior(.onScrollDown)
        .onChange(of: selectedTab) { _, _ in
            root.recordUserActivity()
        }
        .sheet(isPresented: $isShowingSettings) {
            NavigationStack {
                SettingsScreen(
                    settingsModel: settingsModel,
                    syncModel: syncModel,
                    auditModel: auditModel,
                    transferModel: transferModel,
                    sessionModel: sessionModel,
                    account: account,
                    folders: vaultListModel.folders
                )
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") {
                            isShowingSettings = false
                        }
                    }
                }
            }
        }
    }
}

/// Dedicated Settings gear button honoring Product Correction #2 in `HANDOFF.md`.
private struct IOSSettingsGearButton: View {
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: "gearshape")
        }
        .accessibilityLabel("Settings")
    }
}

// MARK: - Vault Tab

private enum IOSVaultRoute: Hashable {
    case item(String)
    case hidden(VaultScope)
}

private enum IOSEditPresentation: Identifiable {
    case create(type: CipherType, folderID: String?)
    case edit(PlaintextCipher)

    var id: String {
        switch self {
        case .create(let type, let folderID):
            return "create-\(type.rawValue)-\(folderID ?? "none")"
        case .edit(let cipher):
            return "edit-\(cipher.id ?? UUID().uuidString)"
        }
    }
}

private struct IOSVaultTab: View {
    let core: any VaultCoreServicing
    let account: AccountInfo
    let sessionModel: AppSessionViewModel
    let settingsModel: SettingsViewModel
    @Bindable var vaultListModel: VaultListViewModel
    let syncModel: SyncStatusViewModel
    let onOpenSettings: () -> Void
    let onActivity: () -> Void

    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var navigationPath: [IOSVaultRoute] = []
    @State private var editPresentation: IOSEditPresentation?
    @State private var archivedCount: Int = 0
    @State private var trashedCount: Int = 0
    @State private var isCreatingFolder: Bool = false
    @State private var newFolderName: String = ""
    @State private var renamingFolder: FolderSummary?
    @State private var renameFolderName: String = ""
    @State private var deletingFolder: FolderSummary?

    private var reloadKey: String {
        "\(account.id)|\(sessionModel.vaultChangeRevision)"
    }

    var body: some View {
        Group {
            if horizontalSizeClass == .regular {
                NavigationSplitView {
                    vaultListContent(isSplitView: true)
                        .navigationDestination(for: IOSVaultRoute.self) { route in
                            switch route {
                            case .item(let cipherID):
                                IOSItemDetailHost(
                                    core: core,
                                    accountID: account.id,
                                    cipherID: cipherID,
                                    clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                                    onEdit: { cipher in
                                        editPresentation = .edit(cipher)
                                    },
                                    onTrash: {
                                        Task {
                                            try? await vaultListModel.trashCipher(accountID: account.id, cipherID: cipherID)
                                            await refreshHiddenCounts()
                                        }
                                    },
                                    onArchive: {
                                        Task {
                                            try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: cipherID)
                                            await refreshHiddenCounts()
                                        }
                                    }
                                )
                            case .hidden(let scope):
                                IOSHiddenItemsView(
                                    core: core,
                                    accountID: account.id,
                                    scope: scope,
                                    clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                                    folders: vaultListModel.folders,
                                    onMutated: {
                                        Task {
                                            await reloadVaultAndCounts()
                                        }
                                    }
                                )
                            }
                        }
                } detail: {
                    if let selectedID = vaultListModel.selectedCipherID {
                        IOSItemDetailHost(
                            core: core,
                            accountID: account.id,
                            cipherID: selectedID,
                            clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                            onEdit: { cipher in
                                editPresentation = .edit(cipher)
                            },
                            onTrash: {
                                Task {
                                    try? await vaultListModel.trashCipher(accountID: account.id, cipherID: selectedID)
                                    await refreshHiddenCounts()
                                }
                            },
                            onArchive: {
                                Task {
                                    try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: selectedID)
                                    await refreshHiddenCounts()
                                }
                            }
                        )
                        .id(selectedID)
                    } else {
                        ContentUnavailableView(
                            "Select an Item",
                            systemImage: "lock.fill",
                            description: Text("Choose an item from your vault to view its details.")
                        )
                    }
                }
            } else {
                NavigationStack(path: $navigationPath) {
                    vaultListContent(isSplitView: false)
                        .navigationDestination(for: IOSVaultRoute.self) { route in
                            switch route {
                            case .item(let cipherID):
                                IOSItemDetailHost(
                                    core: core,
                                    accountID: account.id,
                                    cipherID: cipherID,
                                    clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                                    onEdit: { cipher in
                                        editPresentation = .edit(cipher)
                                    },
                                    onTrash: {
                                        if !navigationPath.isEmpty {
                                            navigationPath.removeLast()
                                        }
                                        Task {
                                            try? await vaultListModel.trashCipher(accountID: account.id, cipherID: cipherID)
                                            await refreshHiddenCounts()
                                        }
                                    },
                                    onArchive: {
                                        if !navigationPath.isEmpty {
                                            navigationPath.removeLast()
                                        }
                                        Task {
                                            try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: cipherID)
                                            await refreshHiddenCounts()
                                        }
                                    }
                                )

                            case .hidden(let scope):
                                IOSHiddenItemsView(
                                    core: core,
                                    accountID: account.id,
                                    scope: scope,
                                    clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                                    folders: vaultListModel.folders,
                                    onMutated: {
                                        Task {
                                            await reloadVaultAndCounts()
                                        }
                                    }
                                )
                            }
                        }
                }
            }
        }
        .task(id: reloadKey) {
            await reloadVaultAndCounts()
        }
        .overlay(alignment: .bottom) {
            if let banner = vaultListModel.undoBanner {
                IOSUndoBanner(message: banner.message) {
                    Task {
                        try? await vaultListModel.performUndo(accountID: account.id)
                        await refreshHiddenCounts()
                    }
                } onDismiss: {
                    vaultListModel.dismissUndoBanner()
                }
                .padding(.horizontal, VaultTokens.Spacing.lg)
                .padding(.bottom, VaultTokens.Spacing.md)
                .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
                .task(id: banner.id) {
                    try? await Task.sleep(for: .seconds(4))
                    guard !Task.isCancelled else { return }
                    if vaultListModel.undoBanner?.id == banner.id {
                        vaultListModel.dismissUndoBanner()
                    }
                }
            }
        }
        .animation(VaultMotion.feedback(reduceMotion: reduceMotion), value: vaultListModel.undoBanner?.id)
        .sheet(item: $editPresentation) { presentation in
            IOSItemEditHost(
                core: core,
                accountID: account.id,
                folders: vaultListModel.folders,
                presentation: presentation,
                onSaved: { saved in
                    editPresentation = nil
                    vaultListModel.selectedCipherID = saved.id
                    Task {
                        await reloadVaultAndCounts()
                    }
                },
                onCancel: {
                    editPresentation = nil
                }
            )
        }
        .alert("New Folder", isPresented: $isCreatingFolder) {
            TextField("Folder name", text: $newFolderName)
            Button("Create") {
                let name = newFolderName
                newFolderName = ""
                Task {
                    _ = try? await vaultListModel.createFolder(accountID: account.id, name: name)
                }
            }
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
            Button("Cancel", role: .cancel) {
                renamingFolder = nil
                renameFolderName = ""
            }
        }
        .confirmationDialog(
            "Delete Folder?",
            isPresented: Binding(
                get: { deletingFolder != nil },
                set: { if !$0 { deletingFolder = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Delete Folder", role: .destructive) {
                guard let folder = deletingFolder else { return }
                deletingFolder = nil
                Task {
                    try? await vaultListModel.deleteFolder(accountID: account.id, folderID: folder.id)
                }
            }
            Button("Cancel", role: .cancel) {
                deletingFolder = nil
            }
        } message: {
            Text("Items in this folder will become unfiled and will not be deleted.")
        }
    }

    @ViewBuilder
    private func vaultListContent(isSplitView: Bool) -> some View {
        List {
            Section {
                IOSTypeFilterStrip(
                    selectedType: $vaultListModel.typeFilter,
                    favoritesOnly: $vaultListModel.favoritesOnly
                )
                .listRowInsets(EdgeInsets(top: 6, leading: 0, bottom: 6, trailing: 0))
                .listRowBackground(Color.clear)
            }

            if let error = vaultListModel.errorMessage {
                Section {
                    Label(error, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                        .font(VaultTokens.Typography.footnote)
                }
            }

            if !vaultListModel.folders.isEmpty || vaultListModel.folderFilter != nil {
                Section {
                    if vaultListModel.folderFilter != nil {
                        Button {
                            vaultListModel.folderFilter = nil
                            onActivity()
                        } label: {
                            Label("All Folders", systemImage: "folder")
                        }
                    }

                    ForEach(vaultListModel.folders) { folder in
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
                                deletingFolder = folder
                            } label: {
                                Label("Delete Folder", systemImage: "trash")
                            }
                        }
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
                        }
                        .accessibilityLabel("New Folder")
                    }
                }
            }

            Section {
                if vaultListModel.isLoading && vaultListModel.summaries.isEmpty {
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
                            .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                                Button(role: .destructive) {
                                    Task {
                                        try? await vaultListModel.trashCipher(accountID: account.id, cipherID: summary.id)
                                        await refreshHiddenCounts()
                                    }
                                } label: {
                                    Label("Trash", systemImage: "trash")
                                }

                                Button {
                                    Task {
                                        try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: summary.id)
                                        await refreshHiddenCounts()
                                    }
                                } label: {
                                    Label("Archive", systemImage: "archivebox")
                                }
                                .tint(.orange)
                            }
                            .contextMenu {
                                Button {
                                    Task {
                                        try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: summary.id)
                                        await refreshHiddenCounts()
                                    }
                                } label: {
                                    Label("Archive", systemImage: "archivebox")
                                }
                                Button(role: .destructive) {
                                    Task {
                                        try? await vaultListModel.trashCipher(accountID: account.id, cipherID: summary.id)
                                        await refreshHiddenCounts()
                                    }
                                } label: {
                                    Label("Move to Trash", systemImage: "trash")
                                }
                            }
                    }
                }
            } header: {
                Text(itemsSectionHeader)
            }

            Section("Hidden Items") {
                NavigationLink(value: IOSVaultRoute.hidden(.archived)) {
                    HStack {
                        Label("Archived", systemImage: "archivebox")
                        Spacer()
                        Text("\(archivedCount)")
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                    }
                }

                NavigationLink(value: IOSVaultRoute.hidden(.trashed)) {
                    HStack {
                        Label("Trash", systemImage: "trash")
                        Spacer()
                        Text("\(trashedCount)")
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("Vault")
        .refreshable {
            onActivity()
            _ = try? await syncModel.sync(accountID: account.id)
            await reloadVaultAndCounts()
        }
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Menu {
                    Picker("Sort By", selection: $vaultListModel.sortOrder) {
                        Text("Name").tag(VaultSortOrder.name)
                        Text("Modified Date").tag(VaultSortOrder.modifiedDate)
                        Text("Type").tag(VaultSortOrder.type)
                    }

                    Divider()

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
                    Image(systemName: "ellipsis.circle")
                }
                .accessibilityLabel("Vault Options")
            }

            ToolbarItemGroup(placement: .topBarTrailing) {
                Menu {
                    Button {
                        editPresentation = .create(type: .login, folderID: vaultListModel.folderFilter)
                    } label: {
                        Label("Login", systemImage: "key.fill")
                    }
                    Button {
                        editPresentation = .create(type: .card, folderID: vaultListModel.folderFilter)
                    } label: {
                        Label("Card", systemImage: "creditcard.fill")
                    }
                    Button {
                        editPresentation = .create(type: .identity, folderID: vaultListModel.folderFilter)
                    } label: {
                        Label("Identity", systemImage: "person.text.rectangle.fill")
                    }
                    Button {
                        editPresentation = .create(type: .secureNote, folderID: vaultListModel.folderFilter)
                    } label: {
                        Label("Secure Note", systemImage: "note.text")
                    }
                    Button {
                        editPresentation = .create(type: .sshKey, folderID: vaultListModel.folderFilter)
                    } label: {
                        Label("SSH Key", systemImage: "terminal.fill")
                    }
                } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel("New Item")

                IOSSettingsGearButton(action: onOpenSettings)
            }
        }
    }

    @ViewBuilder
    private func vaultItemRowLink(summary: CipherSummary, isSplitView: Bool) -> some View {
        if isSplitView {
            Button {
                vaultListModel.selectedCipherID = summary.id
                onActivity()
            } label: {
                VaultItemRow(summary: summary)
            }
            .tint(.primary)
            .listRowBackground(
                vaultListModel.selectedCipherID == summary.id
                    ? Color.accentColor.opacity(0.14)
                    : nil
            )
        } else {
            NavigationLink(value: IOSVaultRoute.item(summary.id)) {
                VaultItemRow(summary: summary)
            }
        }
    }

    private var itemsSectionHeader: String {
        if let folderID = vaultListModel.folderFilter,
           let folder = vaultListModel.folders.first(where: { $0.id == folderID }) {
            return folder.name
        }
        if vaultListModel.favoritesOnly {
            return "Pinned"
        }
        if let typeFilter = vaultListModel.typeFilter {
            return Self.label(for: typeFilter)
        }
        return "Items (\(vaultListModel.summaries.count))"
    }

    private func reloadVaultAndCounts() async {
        await vaultListModel.load(accountID: account.id)
        await refreshHiddenCounts()
    }

    private func refreshHiddenCounts() async {
        if let archived = try? await core.vaultSnapshot(accountID: account.id, scope: .archived) {
            archivedCount = archived.summaries.count
        }
        if let trashed = try? await core.vaultSnapshot(accountID: account.id, scope: .trashed) {
            trashedCount = trashed.summaries.count
        }
    }

    private static func label(for type: CipherType) -> String {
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

// MARK: - Search Tab (Product Correction #1: Native Bottom Search)

private struct IOSSearchTab: View {
    let core: any VaultCoreServicing
    let account: AccountInfo
    let sessionModel: AppSessionViewModel
    let settingsModel: SettingsViewModel
    @Bindable var searchModel: VaultListViewModel
    let vaultListModel: VaultListViewModel
    let onActivity: () -> Void

    @State private var editPresentation: IOSEditPresentation?

    private var searchKey: String {
        let typePart = searchModel.typeFilter.map { String($0.rawValue) } ?? "all"
        return "\(account.id)|\(searchModel.searchQuery)|\(typePart)|\(sessionModel.vaultChangeRevision)"
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    IOSTypeFilterStrip(
                        selectedType: $searchModel.typeFilter,
                        favoritesOnly: $searchModel.favoritesOnly
                    )
                    .listRowInsets(EdgeInsets(top: 6, leading: 0, bottom: 6, trailing: 0))
                    .listRowBackground(Color.clear)
                }

                let trimmedQuery = searchModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)

                if trimmedQuery.isEmpty && searchModel.typeFilter == nil && !searchModel.favoritesOnly {
                    ContentUnavailableView(
                        "Search Vault",
                        systemImage: "magnifyingglass",
                        description: Text("Search by item name, username, or website.")
                    )
                    .listRowBackground(Color.clear)
                } else if searchModel.isLoading && searchModel.summaries.isEmpty {
                    ProgressView()
                        .frame(maxWidth: .infinity, alignment: .center)
                } else if searchModel.summaries.isEmpty {
                    ContentUnavailableView.search(text: searchModel.searchQuery)
                        .listRowBackground(Color.clear)
                } else {
                    Section("\(searchModel.summaries.count) Results") {
                        ForEach(searchModel.summaries) { summary in
                            NavigationLink(value: summary.id) {
                                VaultItemRow(summary: summary)
                            }
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("Search")
            .searchable(text: $searchModel.searchQuery, prompt: Text("Search vault"))
            .navigationDestination(for: String.self) { cipherID in
                IOSItemDetailHost(
                    core: core,
                    accountID: account.id,
                    cipherID: cipherID,
                    clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                    onEdit: { cipher in
                        editPresentation = .edit(cipher)
                    },
                    onTrash: {
                        Task {
                            try? await vaultListModel.trashCipher(accountID: account.id, cipherID: cipherID)
                            await searchModel.search(accountID: account.id)
                        }
                    },
                    onArchive: {
                        Task {
                            try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: cipherID)
                            await searchModel.search(accountID: account.id)
                        }
                    }
                )
            }
            .task(id: searchKey) {
                onActivity()
                let trimmed = searchModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty && searchModel.typeFilter == nil && !searchModel.favoritesOnly {
                    searchModel.clear()
                    return
                }
                await searchModel.search(accountID: account.id)
            }
            .sheet(item: $editPresentation) { presentation in
                IOSItemEditHost(
                    core: core,
                    accountID: account.id,
                    folders: vaultListModel.folders,
                    presentation: presentation,
                    onSaved: { _ in
                        editPresentation = nil
                        Task {
                            await searchModel.search(accountID: account.id)
                            await vaultListModel.load(accountID: account.id)
                        }
                    },
                    onCancel: {
                        editPresentation = nil
                    }
                )
            }
        }
    }
}

// MARK: - Hidden Items (Archived & Trash)

private struct IOSHiddenItemsView: View {
    let core: any VaultCoreServicing
    let accountID: String
    let scope: VaultScope
    let clipboardLifetime: TimeInterval?
    let folders: [FolderSummary]
    let onMutated: () -> Void

    @State private var viewModel: VaultListViewModel
    @State private var pendingDeleteCipher: CipherSummary?
    @State private var isConfirmingEmptyTrash: Bool = false
    @State private var editPresentation: IOSEditPresentation?

    init(
        core: any VaultCoreServicing,
        accountID: String,
        scope: VaultScope,
        clipboardLifetime: TimeInterval?,
        folders: [FolderSummary],
        onMutated: @escaping () -> Void
    ) {
        self.core = core
        self.accountID = accountID
        self.scope = scope
        self.clipboardLifetime = clipboardLifetime
        self.folders = folders
        self.onMutated = onMutated
        let model = VaultListViewModel(core: core)
        model.scope = scope
        _viewModel = State(initialValue: model)
    }

    var body: some View {
        List {
            if viewModel.isLoading && viewModel.summaries.isEmpty {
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
                    NavigationLink(value: summary.id) {
                        VaultItemRow(summary: summary)
                    }
                    .swipeActions(edge: .leading, allowsFullSwipe: true) {
                        Button {
                            Task {
                                if scope == .trashed {
                                    try? await viewModel.restoreCipher(accountID: accountID, cipherID: summary.id)
                                } else {
                                    try? await viewModel.unarchiveCipher(accountID: accountID, cipherID: summary.id)
                                }
                                onMutated()
                            }
                        } label: {
                            Label(
                                scope == .trashed ? "Restore" : "Unarchive",
                                systemImage: "arrow.uturn.backward"
                            )
                        }
                        .tint(.blue)
                    }
                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                        if scope == .trashed {
                            Button(role: .destructive) {
                                pendingDeleteCipher = summary
                            } label: {
                                Label("Delete", systemImage: "trash.slash")
                            }
                        } else {
                            Button(role: .destructive) {
                                Task {
                                    try? await viewModel.trashCipher(accountID: accountID, cipherID: summary.id)
                                    onMutated()
                                }
                            } label: {
                                Label("Trash", systemImage: "trash")
                            }
                        }
                    }
                    .contextMenu {
                        Button {
                            Task {
                                if scope == .trashed {
                                    try? await viewModel.restoreCipher(accountID: accountID, cipherID: summary.id)
                                } else {
                                    try? await viewModel.unarchiveCipher(accountID: accountID, cipherID: summary.id)
                                }
                                onMutated()
                            }
                        } label: {
                            Label(
                                scope == .trashed ? "Restore" : "Unarchive",
                                systemImage: "arrow.uturn.backward"
                            )
                        }

                        if scope == .trashed {
                            Button(role: .destructive) {
                                pendingDeleteCipher = summary
                            } label: {
                                Label("Delete Permanently", systemImage: "trash.slash")
                            }
                        } else {
                            Button(role: .destructive) {
                                Task {
                                    try? await viewModel.trashCipher(accountID: accountID, cipherID: summary.id)
                                    onMutated()
                                }
                            } label: {
                                Label("Move to Trash", systemImage: "trash")
                            }
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(scope == .trashed ? "Trash" : "Archived")
        .navigationDestination(for: String.self) { cipherID in
            IOSItemDetailHost(
                core: core,
                accountID: accountID,
                cipherID: cipherID,
                clipboardLifetime: clipboardLifetime,
                onEdit: { cipher in
                    editPresentation = .edit(cipher)
                },
                onTrash: {
                    Task {
                        try? await viewModel.trashCipher(accountID: accountID, cipherID: cipherID)
                        onMutated()
                    }
                },
                onArchive: {
                    Task {
                        if scope == .archived {
                            try? await viewModel.unarchiveCipher(accountID: accountID, cipherID: cipherID)
                        } else {
                            try? await viewModel.archiveCipher(accountID: accountID, cipherID: cipherID)
                        }
                        onMutated()
                    }
                }
            )
        }
        .toolbar {
            if scope == .trashed && !viewModel.summaries.isEmpty {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Empty Trash", role: .destructive) {
                        isConfirmingEmptyTrash = true
                    }
                }
            }
        }
        .task(id: accountID) {
            await viewModel.load(accountID: accountID)
        }
        .confirmationDialog(
            "Delete Item Permanently?",
            isPresented: Binding(
                get: { pendingDeleteCipher != nil },
                set: { if !$0 { pendingDeleteCipher = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Delete Permanently", role: .destructive) {
                guard let target = pendingDeleteCipher else { return }
                pendingDeleteCipher = nil
                Task {
                    try? await viewModel.permanentlyDeleteCipher(accountID: accountID, cipherID: target.id)
                    onMutated()
                }
            }
            Button("Cancel", role: .cancel) {
                pendingDeleteCipher = nil
            }
        } message: {
            Text("This item will be permanently destroyed and cannot be recovered.")
        }
        .confirmationDialog(
            "Empty Trash?",
            isPresented: $isConfirmingEmptyTrash,
            titleVisibility: .visible
        ) {
            Button("Empty Trash", role: .destructive) {
                Task {
                    _ = try? await viewModel.emptyTrash(accountID: accountID)
                    onMutated()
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
                    Task {
                        await viewModel.load(accountID: accountID)
                        onMutated()
                    }
                },
                onCancel: {
                    editPresentation = nil
                }
            )
        }
    }
}

// MARK: - Detail & Editor Host Wrappers

private struct IOSItemDetailHost: View {
    @State private var viewModel: ItemDetailViewModel
    let accountID: String
    let cipherID: String
    let clipboardLifetime: TimeInterval?
    let onEdit: (PlaintextCipher) -> Void
    let onTrash: () -> Void
    let onArchive: () -> Void

    @Environment(\.scenePhase) private var scenePhase

    init(
        core: any VaultCoreServicing,
        accountID: String,
        cipherID: String,
        clipboardLifetime: TimeInterval?,
        onEdit: @escaping (PlaintextCipher) -> Void,
        onTrash: @escaping () -> Void,
        onArchive: @escaping () -> Void
    ) {
        _viewModel = State(initialValue: ItemDetailViewModel(core: core))
        self.accountID = accountID
        self.cipherID = cipherID
        self.clipboardLifetime = clipboardLifetime
        self.onEdit = onEdit
        self.onTrash = onTrash
        self.onArchive = onArchive
    }

    var body: some View {
        ItemDetailScreen(
            viewModel: viewModel,
            accountID: accountID,
            cipherID: cipherID,
            clipboardLifetime: clipboardLifetime,
            onEdit: onEdit,
            onTrash: onTrash,
            onArchive: onArchive
        )
        .onChange(of: scenePhase) { _, newPhase in
            if newPhase != .active {
                viewModel.hideAllSecrets()
            }
        }
    }
}

private struct IOSItemEditHost: View {
    @State private var viewModel: ItemEditViewModel
    let accountID: String
    let folders: [FolderSummary]
    let onSaved: (CipherSummary) -> Void
    let onCancel: () -> Void

    init(
        core: any VaultCoreServicing,
        accountID: String,
        folders: [FolderSummary],
        presentation: IOSEditPresentation,
        onSaved: @escaping (CipherSummary) -> Void,
        onCancel: @escaping () -> Void
    ) {
        switch presentation {
        case .create(let type, let folderID):
            _viewModel = State(initialValue: ItemEditViewModel(core: core, type: type, folderID: folderID))
        case .edit(let cipher):
            _viewModel = State(initialValue: ItemEditViewModel(core: core, existing: cipher))
        }
        self.accountID = accountID
        self.folders = folders
        self.onSaved = onSaved
        self.onCancel = onCancel
    }

    var body: some View {
        ItemEditSheet(
            viewModel: viewModel,
            accountID: accountID,
            folders: folders,
            onSaved: onSaved,
            onCancel: onCancel
        )
    }
}

// MARK: - Supporting Controls

private struct IOSTypeFilterStrip: View {
    @Binding var selectedType: CipherType?
    @Binding var favoritesOnly: Bool

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: VaultTokens.Spacing.sm) {
                chip(title: "All", systemImage: "square.grid.2x2.fill", isSelected: selectedType == nil && !favoritesOnly) {
                    selectedType = nil
                    favoritesOnly = false
                }

                chip(title: "Pinned", systemImage: "star.fill", isSelected: favoritesOnly) {
                    favoritesOnly.toggle()
                }

                chip(title: "Logins", systemImage: "key.fill", isSelected: selectedType == .login) {
                    toggle(.login)
                }

                chip(title: "Cards", systemImage: "creditcard.fill", isSelected: selectedType == .card) {
                    toggle(.card)
                }

                chip(title: "Identities", systemImage: "person.text.rectangle.fill", isSelected: selectedType == .identity) {
                    toggle(.identity)
                }

                chip(title: "Notes", systemImage: "note.text", isSelected: selectedType == .secureNote) {
                    toggle(.secureNote)
                }

                chip(title: "SSH", systemImage: "terminal.fill", isSelected: selectedType == .sshKey) {
                    toggle(.sshKey)
                }
            }
            .padding(.horizontal, VaultTokens.Spacing.lg)
        }
    }

    private func toggle(_ type: CipherType) {
        selectedType = (selectedType == type) ? nil : type
    }

    private func chip(
        title: String,
        systemImage: String,
        isSelected: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            Label(title, systemImage: systemImage)
                .font(VaultTokens.Typography.footnote.weight(.semibold))
                .padding(.horizontal, VaultTokens.Spacing.md)
                .padding(.vertical, VaultTokens.Spacing.sm)
                .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 8)
                .background(
                    isSelected ? Color.accentColor : VaultTokens.Colors.cardBackground,
                    in: Capsule()
                )
                .foregroundStyle(isSelected ? Color.white : Color.primary)
        }
        .buttonStyle(.plain)
    }
}

private struct IOSUndoBanner: View {
    let message: String
    let onUndo: () -> Void
    let onDismiss: () -> Void

    var body: some View {
        GlassScrim(in: Capsule()) {
            HStack(spacing: VaultTokens.Spacing.md) {
                Text(message)
                    .font(VaultTokens.Typography.subheadline)
                    .lineLimit(2)

                Spacer(minLength: VaultTokens.Spacing.sm)

                Button("Undo", action: onUndo)
                    .font(VaultTokens.Typography.subheadline.weight(.semibold))

                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .font(.caption.weight(.semibold))
                }
                .accessibilityLabel("Dismiss")
            }
            .padding(.horizontal, VaultTokens.Spacing.lg)
            .padding(.vertical, VaultTokens.Spacing.md)
        }
    }
}
