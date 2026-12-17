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

struct IOSUnlockedWorkspace: View {
    let root: IOSCompositionRoot
    let store: VaultStore

    @State private var selectedTab: IOSDestination = .vault
    @State private var isShowingSettings = false
    @State private var editSheetToken: EditSheetToken?

    private func presentEdit(_ presentation: IOSEditPresentation) {
        editSheetToken?.viewModel.clear()
        switch presentation {
        case .create(let type, let folderID):
            editSheetToken = EditSheetToken(viewModel: ItemEditViewModel(store: store, type: type, folderID: folderID))
        case .edit(let cipher, let repromptPassword):
            editSheetToken = EditSheetToken(viewModel: ItemEditViewModel(store: store, existing: cipher, repromptPassword: repromptPassword))
        }
    }

    private func vaultTabContent(
        scopedQuery: VaultQuery? = nil,
        forcedTitleKey: LocalizedStringKey? = nil,
        forcedVerbatimTitle: String? = nil
    ) -> some View {
        IOSVaultTab(
            store: store,
            scopedQuery: scopedQuery,
            forcedTitleKey: forcedTitleKey,
            forcedVerbatimTitle: forcedVerbatimTitle,
            onPresentEdit: { presentEdit($0) },
            onOpenSettings: { isShowingSettings = true },
            onActivity: { root.recordUserActivity() }
        )
    }

    private func hiddenTabContent(scope: VaultScope) -> some View {
        NavigationStack {
            IOSHiddenItemsView(
                store: store,
                scope: scope,
                onPresentEdit: { presentEdit($0) }
            )
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    IOSSettingsGearButton { isShowingSettings = true }
                }
            }
        }
    }

    var body: some View {
        TabView(selection: $selectedTab) {
            Tab(value: IOSDestination.vault) {
                vaultTabContent()
            } label: {
                Label { Text("Vault", bundle: .vaultUI) } icon: { Image(systemName: "lock") }
            }

            Tab(value: IOSDestination.codes) {
                NavigationStack {
                    CodesScreen(
                        store: store,
                        onAddCodeLogin: { presentEdit(.create(type: .login, folderID: nil)) }
                    )
                    .vaultToastHost(coordinator: store.toastCoordinator)
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) { IOSSettingsGearButton { isShowingSettings = true } }
                    }
                }
            } label: {
                Label { Text("Codes", bundle: .vaultUI) } icon: { Image(systemName: "number.square") }
            }

            Tab(value: IOSDestination.generator) {
                NavigationStack {
                    GeneratorScreen(store: store)
                        .vaultToastHost(coordinator: store.toastCoordinator)
                        .toolbar {
                            ToolbarItem(placement: .topBarTrailing) { IOSSettingsGearButton { isShowingSettings = true } }
                        }
                }
            } label: {
                Label { Text("Generator", bundle: .vaultUI) } icon: { Image(systemName: "key") }
            }

            Tab(value: IOSDestination.search, role: .search) {
                IOSSearchTab(
                    store: store,
                    onPresentEdit: { presentEdit($0) },
                    onOpenSettings: { isShowingSettings = true },
                    onActivity: { root.recordUserActivity() }
                )
            }

            TabSection {
                ForEach(CipherType.allCases, id: \.self) { cipherType in
                    Tab(value: IOSDestination.type(cipherType)) {
                        vaultTabContent(
                            scopedQuery: VaultQuery(scope: .active, type: cipherType),
                            forcedTitleKey: cipherType.pluralLocalizationKey
                        )
                    } label: {
                        Label { cipherType.pluralLabelText } icon: { Image(systemName: cipherType.symbolName) }
                    }
                    .badge(store.activeCount(for: cipherType))
                    .tabPlacement(.sidebarOnly)
                }
            } header: {
                Text("Types", bundle: .vaultUI)
            }
            .defaultVisibility(.hidden, for: .tabBar)

            TabSection {
                ForEach(store.folders) { folder in
                    Tab(folder.name, systemImage: "folder", value: IOSDestination.folder(folder.id)) {
                        vaultTabContent(
                            scopedQuery: VaultQuery(scope: .active, folder: .folder(folder.id)),
                            forcedVerbatimTitle: folder.name
                        )
                    }
                    .badge(folder.itemCount)
                    .tabPlacement(.sidebarOnly)
                }
            } header: {
                Text("Folders", bundle: .vaultUI)
            }
            .sectionActions {
                Button { store.beginCreateFolder() } label: {
                    Label { Text("New Folder", bundle: .vaultUI) } icon: { Image(systemName: "plus") }
                }
            }
            .defaultVisibility(.hidden, for: .tabBar)

            TabSection {
                Tab(value: IOSDestination.archived) {
                    hiddenTabContent(scope: .archived)
                } label: {
                    Label { Text("Archived", bundle: .vaultUI) } icon: { Image(systemName: "archivebox") }
                }
                .badge(store.archivedCount)
                .tabPlacement(.sidebarOnly)

                Tab(value: IOSDestination.trashed) {
                    hiddenTabContent(scope: .trashed)
                } label: {
                    Label { Text("Trash", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                }
                .badge(store.trashedCount)
                .tabPlacement(.sidebarOnly)
            } header: {
                Text("Hidden Items", bundle: .vaultUI)
            }
            .defaultVisibility(.hidden, for: .tabBar)
        }
        .tabViewStyle(.sidebarAdaptable)
        .defaultAdaptableTabBarPlacement(.sidebar)
        .tabBarMinimizeBehavior(.onScrollDown)
        .onChange(of: selectedTab) { _, _ in
            root.recordUserActivity()
        }
        .onChange(of: store.folders.map(\.id)) { _, folderIDs in
            if case .folder(let activeFolderID) = selectedTab, !folderIDs.contains(activeFolderID) {
                selectedTab = .vault
            }
        }
        .vaultItemEditSheet(token: $editSheetToken, store: store)
        .workspaceAlertsAndReprompt(store: store, isActive: !isShowingSettings)
        .sheet(isPresented: $isShowingSettings) { settingsSheet }
    }

    private var settingsSheet: some View {
        NavigationStack {
            SettingsScreen(
                store: store,
                onLockVault: {
                    isShowingSettings = false
                    Task { await store.lock() }
                }
            )
            .workspaceAlertsAndReprompt(store: store, isActive: isShowingSettings)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .close) { isShowingSettings = false } label: {
                        Text("Close", bundle: .vaultUI)
                    }
                    .accessibilityIdentifier("settings-done-button")
                }
            }
        }
        .presentationSizing(.form)
    }
}
