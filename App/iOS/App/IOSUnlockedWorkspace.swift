import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - Unlocked Workspace (4 Primary Tabs + Native Bottom Search + iPad Adaptable Sidebar)

enum IOSDestination: Hashable {
    case vault
    case codes
    case generator
    case search
    case type(CipherType)
    case folder(String)
    case archived
    case trashed
}

struct IOSUnlockedWorkspace: View {
    let root: IOSCompositionRoot
    let engine: VaultEngine
    let store: VaultStore
    let platformBridge: IOSPlatformBridge
    let account: AccountInfo
    let generatorModel: GeneratorViewModel

    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.locale) private var locale
    @State private var selectedTab: IOSDestination = .vault
    @State private var preserveFiltersOnNextVaultSwitch = false
    @State private var pendingCompactHiddenRoute: VaultScope?
    @State private var isShowingSettings = false
    @State private var editPresentation: IOSEditPresentation?
    @State private var detailReloadToken = 0
    @State private var editCommandTrigger = 0
    @State private var isSearchPresented = false
    @State private var commandCopyHapticTrigger = 0

    private var clipboardLifetime: TimeInterval? { store.clipboardLifetime }

    private func vaultTabContent(
        destination: IOSDestination,
        forcedTitleKey: LocalizedStringKey? = nil,
        forcedVerbatimTitle: String? = nil,
        pendingCompactHiddenRoute: Binding<VaultScope?> = .constant(nil)
    ) -> some View {
        IOSVaultTab(
            store: store,
            forcedTitleKey: forcedTitleKey,
            forcedVerbatimTitle: forcedVerbatimTitle,
            pendingCompactHiddenRoute: pendingCompactHiddenRoute,
            editCommandTrigger: selectedTab == destination ? editCommandTrigger : 0,
            detailReloadToken: detailReloadToken,
            onPresentEdit: { editPresentation = $0 },
            onOpenSettings: { isShowingSettings = true },
            onActivity: { root.recordUserActivity() }
        )
        .vaultToastHost(coordinator: store.toastCoordinator, isActive: selectedTab == destination)
    }

    private func hiddenTabContent(scope: VaultScope, destination: IOSDestination) -> some View {
        NavigationStack {
            IOSHiddenItemsView(
                store: store,
                scope: scope,
                includeArchivedSection: false,
                clipboardLifetime: clipboardLifetime,
                showUsername: store.policy.showUsernamesInList,
                detailReloadToken: detailReloadToken,
                onPresentEdit: { editPresentation = $0 }
            )
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    IOSSettingsGearButton { isShowingSettings = true }
                }
            }
        }
        .vaultToastHost(coordinator: store.toastCoordinator, isActive: selectedTab == destination)
    }

    private var workspaceTabView: some View {
        TabView(selection: $selectedTab) {
            Tab("Vault", systemImage: "lock.fill", value: IOSDestination.vault) {
                vaultTabContent(destination: .vault, pendingCompactHiddenRoute: $pendingCompactHiddenRoute)
            }

            Tab("Codes", systemImage: "number.square.fill", value: IOSDestination.codes) {
                NavigationStack {
                    CodesScreen(
                        store: store,
                        onAddCodeLogin: { editPresentation = .create(type: .login, folderID: nil) }
                    )
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) { IOSSettingsGearButton { isShowingSettings = true } }
                    }
                }
                .vaultToastHost(coordinator: store.toastCoordinator, isActive: selectedTab == .codes)
            }

            Tab("Generator", systemImage: "key.fill", value: IOSDestination.generator) {
                NavigationStack {
                    GeneratorScreen(viewModel: generatorModel, clipboardLifetime: clipboardLifetime)
                        .toolbar {
                            ToolbarItem(placement: .topBarTrailing) { IOSSettingsGearButton { isShowingSettings = true } }
                        }
                }
                .vaultToastHost(coordinator: store.toastCoordinator, isActive: selectedTab == .generator)
            }

            Tab(value: IOSDestination.search, role: .search) {
                IOSSearchTab(
                    store: store,
                    detailReloadToken: detailReloadToken,
                    isSearchPresented: $isSearchPresented,
                    onPresentEdit: { editPresentation = $0 },
                    onOpenSettings: { isShowingSettings = true },
                    onActivity: { root.recordUserActivity() }
                )
                .vaultToastHost(coordinator: store.toastCoordinator, isActive: selectedTab == .search)
            }

            TabSection("Types") {
                ForEach([CipherType.login, .card, .identity, .secureNote, .sshKey], id: \.self) { cipherType in
                    Tab(cipherType.pluralLocalizationKey, systemImage: cipherType.symbolName, value: IOSDestination.type(cipherType)) {
                        vaultTabContent(destination: .type(cipherType), forcedTitleKey: cipherType.pluralLocalizationKey)
                    }
                    .badge(store.activeCount(for: cipherType))
                    .tabPlacement(.sidebarOnly)
                }
            }
            .defaultVisibility(.hidden, for: .tabBar)

            TabSection("Folders") {
                ForEach(store.folders) { folder in
                    Tab(folder.name, systemImage: "folder.fill", value: IOSDestination.folder(folder.id)) {
                        vaultTabContent(destination: .folder(folder.id), forcedVerbatimTitle: folder.name)
                    }
                    .badge(folder.itemCount)
                    .tabPlacement(.sidebarOnly)
                }
            }
            .sectionActions {
                Button("New Folder", systemImage: "plus") { store.beginCreateFolder() }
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
            .onChange(of: selectedTab) { _, destination in
                root.recordUserActivity()
                applySidebarDestination(destination)
            }
            .onChange(of: store.folders.map(\.id)) { _, folderIDs in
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
            .sheet(item: $editPresentation) { presentation in
                IOSItemEditHost(
                    store: store,
                    folders: store.folders,
                    presentation: presentation,
                    onSaved: { saved in
                        editPresentation = nil
                        if let savedID = saved.id {
                            store.selectedCipherID = savedID
                        }
                        detailReloadToken &+= 1
                        Task { await store.refreshProjections() }
                    },
                    onCancel: { editPresentation = nil }
                )
                .presentationSizing(.form)
            }
            .workspaceAlertsAndReprompt(store: store)
            .sheet(isPresented: $isShowingSettings) { settingsSheet }
            .environment(\.vaultToastCoordinator, store.toastCoordinator)
            .focusedSceneValue(\.iosWorkspaceCommands, workspaceCommandActions)
            .vaultHaptic(.lightImpact, trigger: commandCopyHapticTrigger)
    }

    private var settingsSheet: some View {
        NavigationStack {
            SettingsScreen(store: store)
                .workspaceAlertsAndReprompt(store: store)
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") { isShowingSettings = false }
                            .accessibilityIdentifier("settings-done-button")
                    }
                }
        }
        .presentationSizing(.page)
    }

    private var selectedVaultItem: VaultItemIndex? {
        switch selectedTab {
        case .vault, .type, .folder:
            guard let selectedID = store.selectedCipherID else { return nil }
            return store.item(for: selectedID)
        default:
            return nil
        }
    }

    private var workspaceCommandActions: IOSWorkspaceCommandActions {
        let selected = selectedVaultItem
        return IOSWorkspaceCommandActions(
            hasSelectedItem: selected != nil,
            canCopyUsername: selected?.type == .login && !(selected?.subtitle?.isEmpty ?? true),
            canCopyPassword: selected?.type == .login,
            canCopyTOTP: selected?.hasValidTOTP == true,
            newItem: {
                root.recordUserActivity()
                let folderID: String? = if case .folder(let id) = store.folderFilter { id } else { nil }
                editPresentation = .create(type: store.typeFilter ?? .login, folderID: folderID)
            },
            newFolder: {
                root.recordUserActivity()
                store.beginCreateFolder()
            },
            openSettings: {
                root.recordUserActivity()
                isShowingSettings = true
            },
            syncVault: {
                root.recordUserActivity()
                Task {
                    if await store.sync(forceFullSync: true) != nil {
                        store.toastCoordinator.show(message: IOSLocalized.text("Vault synced", locale: locale))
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
                store.copyPlaintext(
                    username,
                    label: IOSLocalized.text("Username", locale: locale),
                    cipherID: selected.id,
                    isSensitive: false,
                    platform: platformBridge
                )
                commandCopyHapticTrigger &+= 1
            },
            copyPassword: {
                root.recordUserActivity()
                guard let selected, selected.type == .login else { return }
                store.copyPassword(for: selected, platform: platformBridge)
                commandCopyHapticTrigger &+= 1
            },
            copyVerificationCode: {
                root.recordUserActivity()
                guard let selected, selected.hasValidTOTP else { return }
                store.copyTOTP(for: selected, platform: platformBridge)
                commandCopyHapticTrigger &+= 1
            },
            lockVault: {
                root.recordUserActivity()
                Task { await store.lock() }
            }
        )
    }

    private func applySidebarDestination(_ destination: IOSDestination) {
        switch destination {
        case .vault:
            if preserveFiltersOnNextVaultSwitch {
                preserveFiltersOnNextVaultSwitch = false
                return
            }
            store.scope = .active
            store.typeFilter = nil
            store.folderFilter = .all
            store.favoritesOnly = false
        case .type(let cipherType):
            store.scope = .active
            store.typeFilter = cipherType
            store.folderFilter = .all
            store.favoritesOnly = false
        case .folder(let folderID):
            store.scope = .active
            store.typeFilter = nil
            store.folderFilter = .folder(folderID)
            store.favoritesOnly = false
        case .archived, .trashed, .codes, .generator, .search:
            break
        }
    }
}
