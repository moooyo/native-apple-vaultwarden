import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - Unlocked Workspace (4 Primary Tabs + iPad Adaptable Sidebar)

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

private struct IOSEditSheetToken: Identifiable {
    var id: ObjectIdentifier { ObjectIdentifier(viewModel) }
    let viewModel: ItemEditViewModel
}

struct IOSUnlockedWorkspace: View {
    let root: IOSCompositionRoot
    let store: VaultStore
    let generatorModel: GeneratorViewModel

    @State private var selectedTab: IOSDestination = .vault
    @State private var isShowingSettings = false
    @State private var activeEditModel: ItemEditViewModel?
    @State private var detailReloadToken = 0
    @State private var isSearchPresented = false

    private func presentEdit(_ presentation: IOSEditPresentation) {
        activeEditModel?.clear()
        switch presentation {
        case .create(let type, let folderID):
            activeEditModel = ItemEditViewModel(store: store, type: type, folderID: folderID)
        case .edit(let cipher, let repromptPassword):
            activeEditModel = ItemEditViewModel(store: store, existing: cipher, repromptPassword: repromptPassword)
        }
    }

    private func vaultTabContent(
        destination: IOSDestination,
        forcedTitleKey: LocalizedStringKey? = nil,
        forcedVerbatimTitle: String? = nil
    ) -> some View {
        IOSVaultTab(
            store: store,
            forcedTitleKey: forcedTitleKey,
            forcedVerbatimTitle: forcedVerbatimTitle,
            detailReloadToken: detailReloadToken,
            onPresentEdit: { presentEdit($0) },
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
                detailReloadToken: detailReloadToken,
                onPresentEdit: { presentEdit($0) }
            )
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    IOSSettingsGearButton { isShowingSettings = true }
                }
            }
        }
        .vaultToastHost(coordinator: store.toastCoordinator, isActive: selectedTab == destination)
    }

    var body: some View {
        TabView(selection: $selectedTab) {
            Tab("Vault", systemImage: "lock.fill", value: IOSDestination.vault) {
                vaultTabContent(destination: .vault)
            }

            Tab("Codes", systemImage: "number.square.fill", value: IOSDestination.codes) {
                NavigationStack {
                    CodesScreen(
                        store: store,
                        onAddCodeLogin: { presentEdit(.create(type: .login, folderID: nil)) }
                    )
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) { IOSSettingsGearButton { isShowingSettings = true } }
                    }
                }
                .vaultToastHost(coordinator: store.toastCoordinator, isActive: selectedTab == .codes)
            }

            Tab("Generator", systemImage: "key.fill", value: IOSDestination.generator) {
                NavigationStack {
                    GeneratorScreen(viewModel: generatorModel, clipboardLifetime: store.clipboardLifetime)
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
                    onPresentEdit: { presentEdit($0) },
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
        .onChange(of: selectedTab) { _, destination in
            root.recordUserActivity()
            applySidebarDestination(destination)
        }
        .onChange(of: store.folders.map(\.id)) { _, folderIDs in
            if case .folder(let activeFolderID) = selectedTab, !folderIDs.contains(activeFolderID) {
                selectedTab = .vault
            }
        }
        .sheet(item: Binding(
            get: { activeEditModel.map(IOSEditSheetToken.init) },
            set: { if $0 == nil { activeEditModel?.clear(); activeEditModel = nil } }
        )) { token in
            ItemEditSheet(
                viewModel: token.viewModel,
                onSaved: { saved in
                    token.viewModel.clear()
                    activeEditModel = nil
                    if let savedID = saved.id {
                        store.selectedCipherID = savedID
                    }
                    detailReloadToken &+= 1
                    Task { await store.refreshProjections() }
                },
                onCancel: {
                    token.viewModel.clear()
                    activeEditModel = nil
                }
            )
            .onDisappear { token.viewModel.clear() }
            .presentationSizing(.form)
        }
        .workspaceAlertsAndReprompt(store: store)
        .sheet(isPresented: $isShowingSettings) { settingsSheet }
        .environment(\.vaultToastCoordinator, store.toastCoordinator)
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

    private func applySidebarDestination(_ destination: IOSDestination) {
        switch destination {
        case .vault:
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
