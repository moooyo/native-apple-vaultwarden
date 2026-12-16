import SwiftUI
import VaultCore
import VaultPrimitives
import VaultUI

// MARK: - Unlocked Workspace (4 Primary Tabs + Native Bottom Search + iPad Adaptable Sidebar)

enum IOSDestination: Hashable {
    case vault
    case codes
    case send
    case generator
    case search
    case type(CipherType)
    case folder(String)
    case archived
    case trashed
}

struct IOSUnlockedWorkspace: View {
    let root: IOSCompositionRoot
    let session: VaultSession
    let store: VaultStore
    let platformBridge: IOSPlatformBridge
    let account: AccountInfo
    let settingsModel: SettingsViewModel
    let generatorModel: GeneratorViewModel
    let syncModel: SyncStatusViewModel

    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.locale) private var locale
    @State private var vaultListModel: VaultListViewModel
    @State private var searchListModel: VaultListViewModel
    @State private var codesModel: CodesViewModel
    @State private var sendModel: SendWorkspaceViewModel
    @State private var commandCoordinator: WorkspaceCommandCoordinator
    @State private var toastCoordinator = VaultToastCoordinator()
    @State private var selectedTab: IOSDestination = .vault
    @State private var preserveFiltersOnNextVaultSwitch = false
    @State private var pendingCompactHiddenRoute: VaultScope?
    @State private var isShowingSettings = false
    @State private var isPresentingAddAccountSheet = false
    @State private var addAccountLoginModel: LoginViewModel?
    @State private var codesEditPresentation: IOSEditPresentation?
    @State private var sendCreateTrigger = 0
    @State private var editCommandTrigger = 0
    @State private var isSearchPresented = false
    @State private var commandCopyHapticTrigger = 0
    @State private var lastDeletedFolderID: String?
    @State private var lastPermanentlyDeletedCipherIDs: Set<String> = []

    init(
        root: IOSCompositionRoot,
        session: VaultSession,
        store: VaultStore,
        platformBridge: IOSPlatformBridge,
        account: AccountInfo,
        settingsModel: SettingsViewModel,
        generatorModel: GeneratorViewModel,
        syncModel: SyncStatusViewModel
    ) {
        self.root = root
        self.session = session
        self.store = store
        self.platformBridge = platformBridge
        self.account = account
        self.settingsModel = settingsModel
        self.generatorModel = generatorModel
        self.syncModel = syncModel
        self._vaultListModel = State(initialValue: VaultListViewModel(store: store))
        self._searchListModel = State(initialValue: VaultListViewModel(store: store))
        self._codesModel = State(initialValue: CodesViewModel(store: store))
        self._sendModel = State(initialValue: SendWorkspaceViewModel(session: session))
        self._commandCoordinator = State(initialValue: WorkspaceCommandCoordinator(store: store))
    }

    private var clipboardLifetime: TimeInterval? {
        settingsModel.clipboardLifetime.timeInterval
    }

    private func vaultTabContent(
        destination: IOSDestination,
        forcedTitleKey: LocalizedStringKey? = nil,
        forcedVerbatimTitle: String? = nil,
        pendingCompactHiddenRoute: Binding<VaultScope?> = .constant(nil)
    ) -> some View {
        IOSVaultTab(
            session: session,
            store: store,
            account: account,
            settingsModel: settingsModel,
            vaultListModel: vaultListModel,
            syncModel: syncModel,
            commandCoordinator: commandCoordinator,
            forcedTitleKey: forcedTitleKey,
            forcedVerbatimTitle: forcedVerbatimTitle,
            pendingCompactHiddenRoute: pendingCompactHiddenRoute,
            editCommandTrigger: selectedTab == destination ? editCommandTrigger : 0,
            deletedFolderID: lastDeletedFolderID,
            permanentlyDeletedCipherIDs: lastPermanentlyDeletedCipherIDs,
            onOpenSettings: { isShowingSettings = true },
            onActivity: { root.recordUserActivity() }
        )
        .vaultToastHost(coordinator: toastCoordinator, isActive: selectedTab == destination)
    }

    private func hiddenTabContent(scope: VaultScope, destination: IOSDestination) -> some View {
        NavigationStack {
            IOSHiddenItemsView(
                session: session,
                store: store,
                accountID: account.id,
                scope: scope,
                includeArchivedSection: false,
                clipboardLifetime: clipboardLifetime,
                folders: vaultListModel.folders,
                showUsername: settingsModel.showUsernamesInList
            )
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    IOSSettingsGearButton { isShowingSettings = true }
                }
            }
        }
        .vaultToastHost(coordinator: toastCoordinator, isActive: selectedTab == destination)
    }

    private var workspaceTabView: some View {
        TabView(selection: $selectedTab) {
            Tab("Vault", systemImage: "lock.fill", value: IOSDestination.vault) {
                vaultTabContent(destination: .vault, pendingCompactHiddenRoute: $pendingCompactHiddenRoute)
            }

            Tab("Codes", systemImage: "number.square.fill", value: IOSDestination.codes) {
                NavigationStack {
                    CodesScreen(
                        viewModel: codesModel,
                        accountID: account.id,
                        clipboardLifetime: clipboardLifetime,
                        onAddCodeLogin: { codesEditPresentation = .create(type: .login, folderID: nil) }
                    )
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) { IOSSettingsGearButton { isShowingSettings = true } }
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
                        clipboardLifetime: clipboardLifetime,
                        createTrigger: sendCreateTrigger
                    )
                    .onDisappear { platformBridge.cleanupStagedSendFile(at: nil) }
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) { IOSSettingsGearButton { isShowingSettings = true } }
                    }
                }
                .vaultToastHost(coordinator: toastCoordinator, isActive: selectedTab == .send)
            }

            Tab("Generator", systemImage: "key.fill", value: IOSDestination.generator) {
                NavigationStack {
                    GeneratorScreen(viewModel: generatorModel, accountID: account.id, clipboardLifetime: clipboardLifetime)
                        .toolbar {
                            ToolbarItem(placement: .topBarTrailing) { IOSSettingsGearButton { isShowingSettings = true } }
                        }
                }
                .vaultToastHost(coordinator: toastCoordinator, isActive: selectedTab == .generator)
            }

            Tab(value: IOSDestination.search, role: .search) {
                IOSSearchTab(
                    session: session,
                    store: store,
                    account: account,
                    settingsModel: settingsModel,
                    searchModel: searchListModel,
                    vaultListModel: vaultListModel,
                    commandCoordinator: commandCoordinator,
                    isSearchPresented: $isSearchPresented,
                    onOpenSettings: { isShowingSettings = true },
                    onActivity: { root.recordUserActivity() }
                )
                .vaultToastHost(coordinator: toastCoordinator, isActive: selectedTab == .search)
            }

            TabSection("Types") {
                ForEach([CipherType.login, .card, .identity, .secureNote, .sshKey], id: \.self) { cipherType in
                    Tab(cipherType.pluralLocalizationKey, systemImage: cipherType.symbolName, value: IOSDestination.type(cipherType)) {
                        vaultTabContent(destination: .type(cipherType), forcedTitleKey: cipherType.pluralLocalizationKey)
                    }
                    .badge(vaultListModel.count(for: cipherType))
                    .tabPlacement(.sidebarOnly)
                }
            }
            .defaultVisibility(.hidden, for: .tabBar)

            TabSection("Folders") {
                ForEach(vaultListModel.folders) { folder in
                    Tab(folder.name, systemImage: "folder.fill", value: IOSDestination.folder(folder.id)) {
                        vaultTabContent(destination: .folder(folder.id), forcedVerbatimTitle: folder.name)
                    }
                    .badge(folder.itemCount)
                    .tabPlacement(.sidebarOnly)
                }
            }
            .sectionActions {
                Button("New Folder", systemImage: "plus") { commandCoordinator.beginCreateFolder() }
            }
            .defaultVisibility(.hidden, for: .tabBar)

            TabSection("Hidden Items") {
                Tab("Archived", systemImage: "archivebox.fill", value: IOSDestination.archived) {
                    hiddenTabContent(scope: .archived, destination: .archived)
                }
                .badge(store.archivedCount)
                .tabPlacement(.sidebarOnly)

                Tab("Trash", systemImage: "trash.fill", value: IOSDestination.trashed) {
                    hiddenTabContent(scope: .trashed, destination: .trashed)
                }
                .badge(store.trashedCount)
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
                commandCoordinator.onCopySecret = { secret, toast in
                    platformBridge.copySecret(secret, lifetime: clipboardLifetime)
                    commandCopyHapticTrigger &+= 1
                    toastCoordinator.show(message: toast)
                }
                commandCoordinator.onOpenEditDraft = { draft, repromptPassword in
                    codesEditPresentation = .edit(draft, repromptPassword: repromptPassword)
                }
                commandCoordinator.onItemsMutated = {
                    if let selectedID = vaultListModel.selectedCipherID, store.summary(for: selectedID) == nil {
                        lastPermanentlyDeletedCipherIDs = [selectedID]
                        vaultListModel.selectedCipherID = nil
                    }
                }
            }
            .onChange(of: selectedTab) { _, destination in
                root.recordUserActivity()
                applySidebarDestination(destination)
            }
            .onChange(of: vaultListModel.folders.map(\.id)) { oldIDs, folderIDs in
                if let firstRemoved = Set(oldIDs).subtracting(folderIDs).first {
                    lastDeletedFolderID = firstRemoved
                }
                if case .folder(let activeFolderID) = selectedTab, !folderIDs.contains(activeFolderID) {
                    selectedTab = .vault
                }
            }
            .onChange(of: horizontalSizeClass) { oldSize, newSize in
                guard oldSize == .regular, newSize == .compact else { return }
                switch selectedTab {
                case .type, .folder:
                    preserveFiltersOnNextVaultSwitch = true
                    selectedTab = .vault
                case .archived:
                    pendingCompactHiddenRoute = .archived
                    selectedTab = .vault
                case .trashed:
                    pendingCompactHiddenRoute = .trashed
                    selectedTab = .vault
                default:
                    break
                }
            }
            .sheet(item: $codesEditPresentation) { presentation in
                IOSItemEditHost(
                    session: session,
                    accountID: account.id,
                    folders: vaultListModel.folders,
                    presentation: presentation,
                    onSaved: { saved in
                        codesEditPresentation = nil
                        vaultListModel.selectedCipherID = saved.id
                        Task { await store.refreshVaultProjections() }
                    },
                    onCancel: { codesEditPresentation = nil }
                )
                .presentationSizing(.form)
            }
            .workspaceAlertsAndReprompt(coordinator: commandCoordinator, accountID: account.id)
            .sheet(isPresented: $isShowingSettings) { settingsSheet }
            .environment(\.vaultToastCoordinator, toastCoordinator)
            .vaultUndoBannerToast(vaultListModel: vaultListModel, toastCoordinator: toastCoordinator, accountID: account.id)
            .focusedSceneValue(\.iosWorkspaceCommands, workspaceCommandActions)
            .vaultHaptic(.lightImpact, trigger: commandCopyHapticTrigger)
    }

    private var settingsSheet: some View {
        NavigationStack {
            SettingsScreen(
                settingsModel: settingsModel,
                syncModel: syncModel,
                store: store,
                account: account,
                folders: vaultListModel.folders,
                itemCount: vaultListModel.activeCount,
                onCreateFolder: { _ = try? await vaultListModel.createFolder(name: $0) },
                onRenameFolder: { _ = try? await vaultListModel.renameFolder(id: $0, name: $1) },
                onDeleteFolder: { try? await vaultListModel.deleteFolder(id: $0) },
                onAddAccount: {
                    addAccountLoginModel = LoginViewModel(session: session)
                    isPresentingAddAccountSheet = true
                }
            )
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { isShowingSettings = false }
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
                            Task { await store.refreshAll() }
                        }
                    )
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel") { isPresentingAddAccountSheet = false }
                        }
                    }
                }
                .presentationSizing(.form)
            }
        }
        .presentationSizing(.page)
    }

    private var selectedVaultSummary: CipherSummary? {
        switch selectedTab {
        case .vault, .type, .folder:
            guard let selectedID = vaultListModel.selectedCipherID else { return nil }
            return vaultListModel.items.first { $0.id == selectedID }
        default:
            return nil
        }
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
                let defaults = NewItemDefaults.resolve(from: vaultListModel)
                codesEditPresentation = .create(type: defaults.type, folderID: defaults.folderID)
            },
            newFolder: {
                root.recordUserActivity()
                commandCoordinator.beginCreateFolder()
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
                    do {
                        _ = try await syncModel.sync(forceFullSync: false)
                        toastCoordinator.show(message: IOSLocalized.text("Vault synced", locale: locale))
                    } catch {
                        toastCoordinator.show(message: VaultCoreError.map(error).localizedDescription)
                    }
                }
            },
            focusSearch: {
                root.recordUserActivity()
                selectedTab = .search
                isSearchPresented = true
            },
            selectTab: {
                root.recordUserActivity()
                selectedTab = $0
            },
            editSelectedItem: {
                root.recordUserActivity()
                if selected != nil { editCommandTrigger &+= 1 }
            },
            copyUsername: {
                root.recordUserActivity()
                guard let selected, let username = selected.subtitle, !username.isEmpty else { return }
                platformBridge.copySecret(username, lifetime: clipboardLifetime)
                commandCopyHapticTrigger &+= 1
                toastCoordinator.show(message: IOSLocalized.text("Copied username", locale: locale))
                Task { await session.recordItemUse(id: selected.id) }
            },
            copyPassword: {
                root.recordUserActivity()
                guard let selected, selected.type == .login else { return }
                IOSVaultRowHelper.copyPassword(
                    summary: selected,
                    session: session,
                    platformBridge: platformBridge,
                    clipboardLifetime: clipboardLifetime,
                    commandCoordinator: commandCoordinator,
                    toastCoordinator: toastCoordinator,
                    locale: locale
                )
            },
            copyVerificationCode: {
                root.recordUserActivity()
                guard let selected, selected.hasTOTP else { return }
                Task {
                    if let snap = try? await session.totpCode(cipherID: selected.id, at: Date()) {
                        platformBridge.copySecret(snap.code, lifetime: clipboardLifetime)
                        await session.recordItemUse(id: selected.id)
                        commandCopyHapticTrigger &+= 1
                        toastCoordinator.show(message: IOSLocalized.text("Copied verification code", locale: locale))
                    }
                }
            },
            lockVault: { Task { await store.lock() } }
        )
    }

    private func applySidebarDestination(_ destination: IOSDestination) {
        switch destination {
        case .vault:
            if preserveFiltersOnNextVaultSwitch {
                preserveFiltersOnNextVaultSwitch = false
                return
            }
            vaultListModel.resetFilters(keepingScope: false)
        case .type(let cipherType):
            vaultListModel.resetFilters(keepingScope: false)
            vaultListModel.typeFilter = cipherType
            reconcileSelection()
        case .folder(let folderID):
            vaultListModel.resetFilters(keepingScope: false)
            vaultListModel.folderFilter = folderID
            reconcileSelection()
        default:
            break
        }
    }

    private func reconcileSelection() {
        if let selected = vaultListModel.selectedCipherID,
           !vaultListModel.items.contains(where: { $0.id == selected }) {
            vaultListModel.selectedCipherID = vaultListModel.items.first?.id
        }
    }
}

struct IOSSettingsGearButton: View {
    let action: () -> Void

    var body: some View {
        Button(action: action) { Image(systemName: "gearshape") }
            .accessibilityLabel("Settings")
            .accessibilityIdentifier("settings-gear-button")
    }
}
