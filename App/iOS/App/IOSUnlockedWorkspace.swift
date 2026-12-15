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
    let account: AccountInfo
    let sessionModel: AppSessionViewModel
    let settingsModel: SettingsViewModel
    let generatorModel: GeneratorViewModel
    let transferModel: TransferViewModel
    let syncModel: SyncStatusViewModel

    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.locale) private var locale
    // Per-window navigation, filter, search, and selection models so side-by-side
    // iPad windows stay completely independent while sharing session & VaultCore.
    @State private var vaultListModel: VaultListViewModel
    @State private var searchListModel: VaultListViewModel
    @State private var codesModel: CodesViewModel
    @State private var sendModel: SendWorkspaceViewModel
    @State private var selectedTab: IOSDestination = .vault
    @State private var preserveFiltersOnNextVaultSwitch: Bool = false
    @State private var pendingCompactHiddenRoute: VaultScope?
    @State private var isShowingSettings: Bool = false
    @State private var isPresentingAddAccountSheet: Bool = false
    @State private var addAccountLoginModel: LoginViewModel?
    @State private var codesEditPresentation: IOSEditPresentation?
    @State private var isCreatingSidebarFolder: Bool = false
    @State private var sidebarNewFolderName: String = ""
    @State private var sidebarArchivedCount: Int = 0
    @State private var sidebarTrashedCount: Int = 0
    @State private var sendCreateTrigger: Int = 0
    @State private var editCommandTrigger: Int = 0
    @State private var isSearchPresented: Bool = false
    @State private var toastCoordinator = VaultToastCoordinator()
    @State private var commandCopyHapticTrigger: Int = 0
    @State private var pendingRepromptCopyCipher: CipherSummary?

    init(
        root: IOSCompositionRoot,
        core: any VaultCoreServicing,
        account: AccountInfo,
        sessionModel: AppSessionViewModel,
        settingsModel: SettingsViewModel,
        generatorModel: GeneratorViewModel,
        transferModel: TransferViewModel,
        syncModel: SyncStatusViewModel
    ) {
        self.root = root
        self.core = core
        self.account = account
        self.sessionModel = sessionModel
        self.settingsModel = settingsModel
        self.generatorModel = generatorModel
        self.transferModel = transferModel
        self.syncModel = syncModel
        self._vaultListModel = State(initialValue: VaultListViewModel(core: core, dispatcher: sessionModel.dispatcher))
        self._searchListModel = State(initialValue: VaultListViewModel(core: core, dispatcher: sessionModel.dispatcher))
        self._codesModel = State(initialValue: CodesViewModel(core: core))
        self._sendModel = State(initialValue: SendWorkspaceViewModel(core: core))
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
                    pendingCompactHiddenRoute: $pendingCompactHiddenRoute,
                    editCommandTrigger: selectedTab == .vault ? editCommandTrigger : 0,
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
                            forcedTitleKey: Self.typeTitle(for: cipherType),
                            editCommandTrigger: selectedTab == .type(cipherType) ? editCommandTrigger : 0,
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
                            forcedVerbatimTitle: folder.name,
                            editCommandTrigger: selectedTab == .folder(folder.id) ? editCommandTrigger : 0,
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
                    sidebarNewFolderName = ""
                    isCreatingSidebarFolder = true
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
                                    await refreshSidebarHiddenCounts()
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
                .badge(sidebarArchivedCount)
                .tabPlacement(.sidebarOnly)

                Tab("Trash", systemImage: "trash.fill", value: IOSDestination.trashed) {
                    NavigationStack {
                        IOSHiddenItemsView(
                            core: core,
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
                                    await refreshSidebarHiddenCounts()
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
                .badge(sidebarTrashedCount)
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
        .task(id: "\(account.id)|\(sessionModel.vaultChangeRevision)") {
            await refreshSidebarHiddenCounts(forceFetch: true)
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
        .sheet(item: $pendingRepromptCopyCipher) { summary in
            RepromptPasswordSheet(
                onVerify: { password in
                    let secret = try await core.revealSecret(
                        accountID: account.id,
                        cipherID: summary.id,
                        field: .password,
                        repromptPassword: password
                    )
                    platformBridge.copySecret(secret, lifetime: settingsModel.clipboardLifetime.timeInterval)
                    try? await core.recordUse(accountID: account.id, cipherID: summary.id, context: "keyboard.copy_password")
                    commandCopyHapticTrigger &+= 1
                    pendingRepromptCopyCipher = nil
                    showCommandToast(IOSLocalized.text("Copied password", locale: locale))
                },
                onCancel: {
                    pendingRepromptCopyCipher = nil
                }
            )
        }
        .alert("New Folder", isPresented: $isCreatingSidebarFolder) {
            TextField("Folder name", text: $sidebarNewFolderName)
                .onSubmit {
                    let name = sidebarNewFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !name.isEmpty else { return }
                    sidebarNewFolderName = ""
                    isCreatingSidebarFolder = false
                    Task {
                        _ = try? await vaultListModel.createFolder(accountID: account.id, name: name)
                    }
                }
            Button("Save") {
                let name = sidebarNewFolderName
                sidebarNewFolderName = ""
                Task {
                    _ = try? await vaultListModel.createFolder(accountID: account.id, name: name)
                }
            }
            .disabled(sidebarNewFolderName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            Button("Cancel", role: .cancel) {
                sidebarNewFolderName = ""
            }
        }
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
                        await refreshSidebarHiddenCounts()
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
                if let collectionID = vaultListModel.collectionFilter,
                   let collection = vaultListModel.collections.first(where: { $0.id == collectionID }),
                   !collection.readOnly {
                    codesEditPresentation = .create(
                        type: .login,
                        folderID: nil,
                        organizationID: collection.organizationID,
                        collectionIDs: [collection.id]
                    )
                } else if let orgID = vaultListModel.organizationFilter,
                          let defaultCollection = vaultListModel.collections(for: orgID).first(where: { !$0.readOnly }) {
                    codesEditPresentation = .create(
                        type: .login,
                        folderID: nil,
                        organizationID: orgID,
                        collectionIDs: [defaultCollection.id]
                    )
                } else {
                    codesEditPresentation = .create(type: .login, folderID: vaultListModel.folderFilter)
                }
            },
            newFolder: {
                root.recordUserActivity()
                sidebarNewFolderName = ""
                isCreatingSidebarFolder = true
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
                    _ = try? await syncModel.sync(accountID: account.id)
                    await vaultListModel.load(accountID: account.id)
                    await refreshSidebarHiddenCounts()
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
                    if let detail = try? await core.cipherDetail(accountID: account.id, cipherID: selected.id),
                       let username = detail.login?.username,
                       !username.isEmpty {
                        platformBridge.copySecret(username, lifetime: settingsModel.clipboardLifetime.timeInterval)
                        try? await core.recordUse(accountID: account.id, cipherID: selected.id, context: "keyboard.copy_username")
                        commandCopyHapticTrigger &+= 1
                        showCommandToast(IOSLocalized.text("Copied username", locale: locale))
                    }
                }
            },
            copyPassword: {
                root.recordUserActivity()
                guard let selected, selected.type == .login else { return }
                if selected.reprompt != 0 {
                    pendingRepromptCopyCipher = selected
                    return
                }
                Task {
                    do {
                        let secret = try await core.revealSecret(
                            accountID: account.id,
                            cipherID: selected.id,
                            field: .password
                        )
                        platformBridge.copySecret(secret, lifetime: settingsModel.clipboardLifetime.timeInterval)
                        try? await core.recordUse(accountID: account.id, cipherID: selected.id, context: "keyboard.copy_password")
                        commandCopyHapticTrigger &+= 1
                        showCommandToast(IOSLocalized.text("Copied password", locale: locale))
                    } catch {
                        showCommandToast(error.localizedDescription)
                    }
                }
            },
            copyVerificationCode: {
                root.recordUserActivity()
                guard let selected, selected.hasTOTP else { return }
                Task {
                    do {
                        let snapshot = try await core.totpCode(accountID: account.id, cipherID: selected.id, at: Date())
                        platformBridge.copySecret(snapshot.code, lifetime: settingsModel.clipboardLifetime.timeInterval)
                        try? await core.recordUse(accountID: account.id, cipherID: selected.id, context: "keyboard.copy_totp")
                        commandCopyHapticTrigger &+= 1
                        showCommandToast(IOSLocalized.text("Copied verification code", locale: locale))
                    } catch {
                        showCommandToast(error.localizedDescription)
                    }
                }
            },
            lockVault: {
                Task {
                    await sessionModel.lock()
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
            forcedVerbatimTitle: verbatimTitle,
            editCommandTrigger: selectedTab == destination ? editCommandTrigger : 0,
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

    private func showCommandToast(_ message: String) {
        toastCoordinator.show(message: message, duration: VaultMotion.resultToastDuration)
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

    private func refreshSidebarHiddenCounts(forceFetch: Bool = false) async {
        if !forceFetch && vaultListModel.hasLoadedSnapshot(accountID: account.id, scope: vaultListModel.scope) {
            sidebarArchivedCount = vaultListModel.archivedCount
            sidebarTrashedCount = vaultListModel.trashedCount
            return
        }
        let overview = try? await core.vaultOverview(accountID: account.id)
        if let overview {
            sidebarArchivedCount = overview.archivedCount
            sidebarTrashedCount = overview.trashedCount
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
