import SwiftUI
import VaultCoreAPI
import VaultUI
import VaultPrimitives

// MARK: - Unlocked Workspace (4 Primary Tabs + Native Bottom Search + iPad Adaptable Sidebar §6, §8)

enum IOSDestination: Hashable {
    case vault
    case codes
    case send
    case generator
    case search
    case type(CipherType)
    case folder(String)
    case organization(String)
    case collection(String)
    case archived
    case trashed
}

struct IOSUnlockedWorkspace: View {
    let root: IOSCompositionRoot
    let core: any VaultCoreServicing
    let platformBridge: IOSPlatformBridge
    let account: AccountInfo
    let sessionModel: AppSessionViewModel
    let overviewStore: VaultOverviewStore
    let settingsModel: SettingsViewModel
    let generatorModel: GeneratorViewModel
    let transferModel: TransferViewModel
    let syncModel: SyncStatusViewModel

    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.locale) private var locale
    // Per-window navigation, filter, search, and selection models so side-by-side
    // iPad windows stay completely independent while sharing session, overviewStore, & VaultCore.
    @State private var vaultListModel: VaultListViewModel
    @State private var searchListModel: VaultListViewModel
    @State private var codesModel: CodesViewModel
    @State private var sendModel: SendWorkspaceViewModel
    @State private var commandCoordinator: WorkspaceCommandCoordinator
    @State private var toastCoordinator: VaultToastCoordinator
    @State private var selectedTab: IOSDestination = .vault
    @State private var preserveFiltersOnNextVaultSwitch: Bool = false
    @State private var pendingCompactHiddenRoute: VaultScope?
    @State private var isShowingSettings: Bool = false
    @State private var isPresentingAddAccountSheet: Bool = false
    @State private var addAccountLoginModel: LoginViewModel?
    @State private var codesEditPresentation: IOSEditPresentation?
    @State private var sendCreateTrigger: Int = 0
    @State private var editCommandTrigger: Int = 0
    @State private var isSearchPresented: Bool = false
    @State private var commandCopyHapticTrigger: Int = 0
    @State private var lastDeletedFolderID: String?
    @State private var lastPermanentlyDeletedCipherIDs: Set<String> = []

    init(
        root: IOSCompositionRoot,
        core: any VaultCoreServicing,
        platformBridge: IOSPlatformBridge,
        account: AccountInfo,
        sessionModel: AppSessionViewModel,
        overviewStore: VaultOverviewStore,
        settingsModel: SettingsViewModel,
        generatorModel: GeneratorViewModel,
        transferModel: TransferViewModel,
        syncModel: SyncStatusViewModel
    ) {
        self.root = root
        self.core = core
        self.platformBridge = platformBridge
        self.account = account
        self.sessionModel = sessionModel
        self.overviewStore = overviewStore
        self.settingsModel = settingsModel
        self.generatorModel = generatorModel
        self.transferModel = transferModel
        self.syncModel = syncModel
        let vaultList = VaultListViewModel(
            core: core,
            overviewStore: overviewStore,
            dispatcher: sessionModel.dispatcher
        )
        let toast = VaultToastCoordinator()
        self._vaultListModel = State(initialValue: vaultList)
        self._searchListModel = State(
            initialValue: VaultListViewModel(
                core: core,
                overviewStore: overviewStore,
                dispatcher: sessionModel.dispatcher
            )
        )
        self._codesModel = State(initialValue: CodesViewModel(core: core))
        self._sendModel = State(initialValue: SendWorkspaceViewModel(core: core))
        self._toastCoordinator = State(initialValue: toast)
        self._commandCoordinator = State(
            initialValue: WorkspaceCommandCoordinator(
                core: core,
                sessionModel: sessionModel,
                settingsModel: settingsModel,
                syncModel: syncModel,
                vaultListModel: vaultList,
                toastCoordinator: toast,
                platformBridge: platformBridge
            )
        )
    }

    private var workspaceTabView: some View {
        TabView(selection: $selectedTab) {
            Tab("Vault", systemImage: "lock.fill", value: IOSDestination.vault) {
                IOSVaultTab(
                    core: core,
                    account: account,
                    sessionModel: sessionModel,
                    settingsModel: settingsModel,
                    vaultListModel: vaultListModel,
                    syncModel: syncModel,
                    commandCoordinator: commandCoordinator,
                    pendingCompactHiddenRoute: $pendingCompactHiddenRoute,
                    editCommandTrigger: selectedTab == .vault ? editCommandTrigger : 0,
                    deletedFolderID: lastDeletedFolderID,
                    permanentlyDeletedCipherIDs: lastPermanentlyDeletedCipherIDs,
                    onOpenSettings: { isShowingSettings = true },
                    onActivity: { root.recordUserActivity() }
                )
                .vaultToastHost(coordinator: toastCoordinator, isActive: selectedTab == .vault)
            }

            Tab("Codes", systemImage: "number.square.fill", value: IOSDestination.codes) {
                NavigationStack {
                    CodesScreen(
                        viewModel: codesModel,
                        accountID: account.id,
                        clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                        onAddCodeLogin: {
                            codesEditPresentation = .create(type: .login, folderID: nil)
                        }
                    )
                    .onAppear {
                        codesModel.observe(accountID: account.id, via: sessionModel.dispatcher)
                    }
                    .onDisappear {
                        codesModel.stopObserving()
                    }
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) {
                            IOSSettingsGearButton {
                                isShowingSettings = true
                            }
                        }
                    }
                }
                .vaultToastHost(coordinator: toastCoordinator, isActive: selectedTab == .codes)
            }

            Tab("Send", systemImage: "paperplane.fill", value: IOSDestination.send) {
                NavigationStack {
                    SendWorkspaceScreen(
                        viewModel: sendModel,
                        accountID: account.id,
                        serverBaseURL: account.serverURL,
                        clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                        createTrigger: sendCreateTrigger
                    )
                    .onAppear {
                        sendModel.observe(accountID: account.id, via: sessionModel.dispatcher)
                    }
                    .onDisappear {
                        sendModel.stopObserving()
                        platformBridge.cleanupStagedSendFile(at: nil)
                    }
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) {
                            IOSSettingsGearButton {
                                isShowingSettings = true
                            }
                        }
                    }
                }
                .vaultToastHost(coordinator: toastCoordinator, isActive: selectedTab == .send)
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
                .vaultToastHost(coordinator: toastCoordinator, isActive: selectedTab == .generator)
            }

            Tab(value: IOSDestination.search, role: .search) {
                IOSSearchTab(
                    core: core,
                    account: account,
                    sessionModel: sessionModel,
                    settingsModel: settingsModel,
                    searchModel: searchListModel,
                    vaultListModel: vaultListModel,
                    commandCoordinator: commandCoordinator,
                    isSearchPresented: $isSearchPresented,
                    onBrowseVault: { selectedTab = .vault },
                    onOpenSettings: { isShowingSettings = true },
                    onActivity: { root.recordUserActivity() }
                )
                .vaultToastHost(coordinator: toastCoordinator, isActive: selectedTab == .search)
            }

            TabSection("Types") {
                ForEach([CipherType.login, .card, .identity, .secureNote, .sshKey], id: \.self) { cipherType in
                    Tab(Self.typeTitle(for: cipherType), systemImage: Self.typeSymbol(for: cipherType), value: IOSDestination.type(cipherType)) {
                        IOSVaultTab(
                            core: core,
                            account: account,
                            sessionModel: sessionModel,
                            settingsModel: settingsModel,
                            vaultListModel: vaultListModel,
                            syncModel: syncModel,
                            commandCoordinator: commandCoordinator,
                            forcedTitleKey: Self.typeTitle(for: cipherType),
                            editCommandTrigger: selectedTab == .type(cipherType) ? editCommandTrigger : 0,
                            deletedFolderID: lastDeletedFolderID,
                            permanentlyDeletedCipherIDs: lastPermanentlyDeletedCipherIDs,
                            onOpenSettings: { isShowingSettings = true },
                            onActivity: { root.recordUserActivity() }
                        )
                        .vaultToastHost(coordinator: toastCoordinator, isActive: selectedTab == .type(cipherType))
                    }
                    .badge(vaultListModel.count(for: cipherType))
                    .tabPlacement(.sidebarOnly)
                }
            }
            .defaultVisibility(.hidden, for: .tabBar)

            TabSection("Folders") {
                ForEach(vaultListModel.folders) { folder in
                    Tab(folder.name, systemImage: "folder.fill", value: IOSDestination.folder(folder.id)) {
                        IOSVaultTab(
                            core: core,
                            account: account,
                            sessionModel: sessionModel,
                            settingsModel: settingsModel,
                            vaultListModel: vaultListModel,
                            syncModel: syncModel,
                            commandCoordinator: commandCoordinator,
                            forcedVerbatimTitle: folder.name,
                            editCommandTrigger: selectedTab == .folder(folder.id) ? editCommandTrigger : 0,
                            deletedFolderID: lastDeletedFolderID,
                            permanentlyDeletedCipherIDs: lastPermanentlyDeletedCipherIDs,
                            onOpenSettings: { isShowingSettings = true },
                            onActivity: { root.recordUserActivity() }
                        )
                        .vaultToastHost(coordinator: toastCoordinator, isActive: selectedTab == .folder(folder.id))
                    }
                    .badge(folder.itemCount)
                    .tabPlacement(.sidebarOnly)
                }
            }
            .sectionActions {
                Button("New Folder", systemImage: "plus") {
                    commandCoordinator.presentCreateFolder()
                }
            }
            .defaultVisibility(.hidden, for: .tabBar)

            let enabledOrgs = vaultListModel.organizations.filter(\.enabled)
            if !enabledOrgs.isEmpty {
                TabSection("Collections") {
                    ForEach(enabledOrgs) { org in
                        Tab(org.name, systemImage: "building.2", value: IOSDestination.organization(org.id)) {
                            scopedVaultTab(
                                verbatimTitle: org.name,
                                destination: .organization(org.id)
                            )
                        }
                        .tabPlacement(.sidebarOnly)

                        ForEach(vaultListModel.collections(for: org.id)) { collection in
                            Tab(collection.name, systemImage: "rectangle.stack", value: IOSDestination.collection(collection.id)) {
                                scopedVaultTab(
                                    verbatimTitle: collection.name,
                                    destination: .collection(collection.id)
                                )
                            }
                            .tabPlacement(.sidebarOnly)
                        }
                    }
                }
                .defaultVisibility(.hidden, for: .tabBar)
            }

            TabSection("Hidden Items") {
                Tab("Archived", systemImage: "archivebox.fill", value: IOSDestination.archived) {
                    NavigationStack {
                        IOSHiddenItemsView(
                            core: core,
                            overviewStore: overviewStore,
                            dispatcher: sessionModel.dispatcher,
                            accountID: account.id,
                            scope: .archived,
                            includeArchivedSection: false,
                            clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                            folders: vaultListModel.folders,
                            showUsername: settingsModel.showUsernamesInList,
                            revisionToken: sessionModel.vaultChangeRevision,
                            onMutated: {
                                Task {
                                    await vaultListModel.load(accountID: account.id)
                                }
                            }
                        )
                        .toolbar {
                            ToolbarItem(placement: .topBarTrailing) {
                                IOSSettingsGearButton {
                                    isShowingSettings = true
                                }
                            }
                        }
                    }
                    .vaultToastHost(coordinator: toastCoordinator, isActive: selectedTab == .archived)
                }
                .badge(overviewStore.archivedCount)
                .tabPlacement(.sidebarOnly)

                Tab("Trash", systemImage: "trash.fill", value: IOSDestination.trashed) {
                    NavigationStack {
                        IOSHiddenItemsView(
                            core: core,
                            overviewStore: overviewStore,
                            dispatcher: sessionModel.dispatcher,
                            accountID: account.id,
                            scope: .trashed,
                            includeArchivedSection: false,
                            clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                            folders: vaultListModel.folders,
                            showUsername: settingsModel.showUsernamesInList,
                            revisionToken: sessionModel.vaultChangeRevision,
                            onMutated: {
                                Task {
                                    await vaultListModel.load(accountID: account.id)
                                }
                            }
                        )
                        .toolbar {
                            ToolbarItem(placement: .topBarTrailing) {
                                IOSSettingsGearButton {
                                    isShowingSettings = true
                                }
                            }
                        }
                    }
                    .vaultToastHost(coordinator: toastCoordinator, isActive: selectedTab == .trashed)
                }
                .badge(overviewStore.trashedCount)
                .tabPlacement(.sidebarOnly)
            }
            .defaultVisibility(.hidden, for: .tabBar)
        }
        .tabViewStyle(.sidebarAdaptable)
        .defaultAdaptableTabBarPlacement(.tabBar)
        .tabBarMinimizeBehavior(.onScrollDown)
    }

    var body: some View {
        workspaceTabView
        .task(id: account.id) {
            commandCoordinator.localeProvider = { locale }
            commandCoordinator.onSecretCopied = {
                commandCopyHapticTrigger &+= 1
            }
            commandCoordinator.onFolderDeleted = { folderID in
                lastDeletedFolderID = folderID
                if case .folder(let activeFolderID) = selectedTab, activeFolderID == folderID {
                    selectedTab = .vault
                }
            }
            commandCoordinator.onCipherPermanentlyDeleted = { deletedIDs in
                lastPermanentlyDeletedCipherIDs = deletedIDs
                if let selectedID = vaultListModel.selectedCipherID, deletedIDs.contains(selectedID) {
                    vaultListModel.selectedCipherID = nil
                }
                Task {
                    await vaultListModel.load(accountID: account.id)
                }
            }
            await overviewStore.load(accountID: account.id)
        }
        .onChange(of: locale) { _, newLocale in
            commandCoordinator.localeProvider = { newLocale }
        }
        .onChange(of: selectedTab) { _, destination in
            root.recordUserActivity()
            applySidebarDestination(destination)
        }
        .onChange(of: vaultListModel.folders.map(\.id)) { _, folderIDs in
            if case .folder(let activeFolderID) = selectedTab, !folderIDs.contains(activeFolderID) {
                selectedTab = .vault
            }
        }
        .onChange(of: vaultListModel.organizations) { _, _ in
            reconcileSelectedTabAfterMetadataChange()
        }
        .onChange(of: vaultListModel.collections.map(\.id)) { _, _ in
            reconcileSelectedTabAfterMetadataChange()
        }
        .onChange(of: horizontalSizeClass) { oldSize, newSize in
            // When resizing an iPad window into compact Split View, sidebar-only destinations
            // disappear from the tab bar; migrate smoothly into the Vault tab so the user is
            // never stranded on a hidden tab without filter chips or back navigation.
            guard oldSize == .regular, newSize == .compact else { return }
            switch selectedTab {
            case .type, .folder, .organization, .collection:
                preserveFiltersOnNextVaultSwitch = true
                selectedTab = .vault
            case .archived:
                pendingCompactHiddenRoute = .archived
                selectedTab = .vault
            case .trashed:
                pendingCompactHiddenRoute = .trashed
                selectedTab = .vault
            case .vault, .codes, .send, .generator, .search:
                break
            }
        }
        .sheet(item: $codesEditPresentation) { presentation in
            IOSItemEditHost(
                core: core,
                accountID: account.id,
                folders: vaultListModel.folders,
                organizations: vaultListModel.organizations,
                collections: vaultListModel.collections,
                presentation: presentation,
                onSaved: { saved in
                    codesEditPresentation = nil
                    vaultListModel.selectedCipherID = saved.id
                    Task {
                        await vaultListModel.load(accountID: account.id)
                        await codesModel.load(accountID: account.id, at: Date())
                    }
                },
                onCancel: {
                    codesEditPresentation = nil
                }
            )
            .presentationSizing(.form)
        }
        .workspaceAlertsAndReprompt(
            coordinator: commandCoordinator,
            accountID: account.id
        )
        .sheet(isPresented: $isShowingSettings) {
            NavigationStack {
                SettingsScreen(
                    settingsModel: settingsModel,
                    syncModel: syncModel,
                    transferModel: transferModel,
                    sessionModel: sessionModel,
                    account: account,
                    folders: vaultListModel.folders,
                    itemCount: vaultListModel.totalActiveCount,
                    onCreateFolder: { name in
                        _ = try? await vaultListModel.createFolder(accountID: account.id, name: name)
                    },
                    onRenameFolder: { id, name in
                        _ = try? await vaultListModel.renameFolder(accountID: account.id, folderID: id, name: name)
                    },
                    onDeleteFolder: { id in
                        try? await vaultListModel.deleteFolder(accountID: account.id, folderID: id)
                    },
                    onAddAccount: {
                        addAccountLoginModel = LoginViewModel(core: core)
                        isPresentingAddAccountSheet = true
                    }
                )
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") {
                            isShowingSettings = false
                        }
                        .accessibilityIdentifier("settings-done-button")
                    }
                }
            }
            .sheet(
                isPresented: $isPresentingAddAccountSheet,
                onDismiss: {
                    addAccountLoginModel?.reset()
                    addAccountLoginModel = nil
                }
            ) {
                if let loginModel = addAccountLoginModel {
                    NavigationStack {
                        LoginScreen(
                            viewModel: loginModel,
                            onAuthenticated: {
                                isPresentingAddAccountSheet = false
                                isShowingSettings = false
                                root.recordUserActivity(force: true)
                                Task {
                                    await sessionModel.refreshAccounts()
                                }
                            }
                        )
                        .toolbar {
                            ToolbarItem(placement: .cancellationAction) {
                                Button("Cancel") {
                                    isPresentingAddAccountSheet = false
                                }
                            }
                        }
                    }
                    .presentationSizing(.form)
                }
            }
            .presentationSizing(.page)
        }
        .environment(\.vaultToastCoordinator, toastCoordinator)
        .onChange(of: vaultListModel.undoBanner?.id) { _, _ in
            guard let banner = vaultListModel.undoBanner else { return }
            let message = IOSLocalized.undoBannerMessage(banner.kind, locale: locale)
            let bannerID = banner.id
            toastCoordinator.show(
                message: message,
                id: bannerID,
                undoTitle: "Undo",
                onUndo: {
                    Task {
                        try? await vaultListModel.performUndo(accountID: account.id)
                        if selectedTab == .search {
                            await searchListModel.search(accountID: account.id)
                        }
                    }
                },
                onDismiss: {
                    if vaultListModel.undoBanner?.id == bannerID {
                        vaultListModel.dismissUndoBanner()
                    }
                }
            )
        }
        .focusedSceneValue(\.iosWorkspaceCommands, workspaceCommandActions)
        .vaultHaptic(.lightImpact, trigger: commandCopyHapticTrigger)
    }

    private var selectedVaultSummary: CipherSummary? {
        switch selectedTab {
        case .vault, .type, .folder, .organization, .collection:
            break
        case .codes, .send, .generator, .search, .archived, .trashed:
            return nil
        }
        guard let selectedID = vaultListModel.selectedCipherID else { return nil }
        return vaultListModel.summaries.first(where: { $0.id == selectedID })
    }

    private var workspaceCommandActions: IOSWorkspaceCommandActions {
        let selected = selectedVaultSummary
        return IOSWorkspaceCommandActions(
            hasSelectedItem: selected != nil,
            canCopyUsername: selected?.type == .login && !(selected?.subtitle?.isEmpty ?? true),
            canCopyPassword: selected?.type == .login,
            canCopyTOTP: selected?.hasTOTP == true,
            newItem: {
                root.recordUserActivity()
                let defaults = NewItemDefaults.resolve(
                    from: vaultListModel,
                    overview: overviewStore
                )
                codesEditPresentation = .create(
                    type: defaults.type,
                    folderID: defaults.folderID,
                    organizationID: defaults.organizationID,
                    collectionIDs: defaults.collectionIDs
                )
            },
            newFolder: {
                root.recordUserActivity()
                commandCoordinator.presentCreateFolder()
            },
            newSend: {
                root.recordUserActivity()
                selectedTab = .send
                sendCreateTrigger &+= 1
            },
            openSettings: {
                root.recordUserActivity()
                isShowingSettings = true
            },
            syncVault: {
                root.recordUserActivity()
                Task {
                    await commandCoordinator.syncVault(accountID: account.id)
                    await vaultListModel.load(accountID: account.id)
                }
            },
            focusSearch: {
                root.recordUserActivity()
                selectedTab = .search
                isSearchPresented = true
            },
            selectTab: { destination in
                root.recordUserActivity()
                selectedTab = destination
            },
            editSelectedItem: {
                root.recordUserActivity()
                guard selected != nil else { return }
                editCommandTrigger &+= 1
            },
            copyUsername: {
                root.recordUserActivity()
                guard let selected else { return }
                Task {
                    await commandCoordinator.copyUsername(
                        accountID: account.id,
                        cipherID: selected.id,
                        context: "keyboard.copy_username"
                    )
                }
            },
            copyPassword: {
                root.recordUserActivity()
                guard let selected, selected.type == .login else { return }
                commandCoordinator.requestCopySecret(
                    accountID: account.id,
                    cipherID: selected.id,
                    reprompt: selected.reprompt,
                    field: .password,
                    context: "keyboard.copy_password",
                    toastMessage: IOSLocalized.text("Copied password", locale: locale)
                )
            },
            copyVerificationCode: {
                root.recordUserActivity()
                guard let selected, selected.hasTOTP else { return }
                Task {
                    await commandCoordinator.copyTOTP(
                        accountID: account.id,
                        cipherID: selected.id,
                        context: "keyboard.copy_totp"
                    )
                }
            },
            lockVault: {
                Task {
                    await commandCoordinator.lockVault()
                }
            }
        )
    }

    private func scopedVaultTab(
        verbatimTitle: String,
        destination: IOSDestination
    ) -> some View {
        IOSVaultTab(
            core: core,
            account: account,
            sessionModel: sessionModel,
            settingsModel: settingsModel,
            vaultListModel: vaultListModel,
            syncModel: syncModel,
            commandCoordinator: commandCoordinator,
            forcedVerbatimTitle: verbatimTitle,
            editCommandTrigger: selectedTab == destination ? editCommandTrigger : 0,
            deletedFolderID: lastDeletedFolderID,
            permanentlyDeletedCipherIDs: lastPermanentlyDeletedCipherIDs,
            onSwitchToVaultTab: { selectedTab = .vault },
            onOpenSettings: { isShowingSettings = true },
            onActivity: { root.recordUserActivity() }
        )
        .vaultToastHost(coordinator: toastCoordinator, isActive: selectedTab == destination)
    }

    private func reconcileSelectedTabAfterMetadataChange() {
        let enabledOrgIDs = Set(vaultListModel.organizations.filter(\.enabled).map(\.id))
        switch selectedTab {
        case .organization(let activeOrgID) where !enabledOrgIDs.contains(activeOrgID):
            selectedTab = .vault
        case .collection(let activeColID):
            let stillValid = vaultListModel.collections.contains {
                $0.id == activeColID && enabledOrgIDs.contains($0.organizationID)
            }
            if !stillValid {
                selectedTab = .vault
            }
        default:
            break
        }
    }

    private func applySidebarDestination(_ destination: IOSDestination) {
        switch destination {
        case .vault:
            if preserveFiltersOnNextVaultSwitch {
                preserveFiltersOnNextVaultSwitch = false
                return
            }
            vaultListModel.applyFilters(
                scope: .active,
                typeFilter: nil,
                folderFilter: nil
            )
        case .type(let cipherType):
            vaultListModel.applyFilters(
                scope: .active,
                typeFilter: cipherType,
                folderFilter: nil
            )
            if let selected = vaultListModel.selectedCipherID,
               !vaultListModel.summaries.contains(where: { $0.id == selected }) {
                vaultListModel.selectedCipherID = vaultListModel.summaries.first?.id
            }
        case .folder(let folderID):
            vaultListModel.applyFilters(
                scope: .active,
                typeFilter: nil,
                folderFilter: folderID
            )
            if let selected = vaultListModel.selectedCipherID,
               !vaultListModel.summaries.contains(where: { $0.id == selected }) {
                vaultListModel.selectedCipherID = vaultListModel.summaries.first?.id
            }
        case .organization(let organizationID):
            vaultListModel.applyFilters(
                scope: .active,
                typeFilter: nil,
                folderFilter: nil,
                organizationFilter: organizationID
            )
            if let selected = vaultListModel.selectedCipherID,
               !vaultListModel.summaries.contains(where: { $0.id == selected }) {
                vaultListModel.selectedCipherID = vaultListModel.summaries.first?.id
            }
        case .collection(let collectionID):
            vaultListModel.applyFilters(
                scope: .active,
                typeFilter: nil,
                folderFilter: nil,
                collectionFilter: collectionID
            )
            if let selected = vaultListModel.selectedCipherID,
               !vaultListModel.summaries.contains(where: { $0.id == selected }) {
                vaultListModel.selectedCipherID = vaultListModel.summaries.first?.id
            }
        case .codes, .send, .generator, .search, .archived, .trashed:
            break
        }
    }

    private static func typeTitle(for type: CipherType) -> LocalizedStringKey {
        switch type {
        case .login: "Logins"
        case .card: "Cards"
        case .identity: "Identities"
        case .secureNote: "Secure Notes"
        case .sshKey: "SSH Keys"
        }
    }

    private static func typeSymbol(for type: CipherType) -> String {
        switch type {
        case .login: "key.fill"
        case .card: "creditcard.fill"
        case .identity: "person.text.rectangle.fill"
        case .secureNote: "note.text"
        case .sshKey: "terminal.fill"
        }
    }
}

/// Dedicated Settings gear button with explicit `"Settings"` accessibility label.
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
