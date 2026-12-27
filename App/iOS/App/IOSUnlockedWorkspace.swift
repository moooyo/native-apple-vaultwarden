import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - Unlocked Workspace (4 Filled Primary Tabs + Detached Account Avatar Tab + iPad Adaptable Sidebar)

enum IOSDestination: Hashable {
    case vault
    case codes
    case send
    case generator
    case account
    case type(CipherType)
    case folder(String)
    case unfiled
    case archived
    case trashed

    var isSidebarOnly: Bool {
        switch self {
        case .type, .folder, .unfiled, .archived, .trashed: true
        case .vault, .codes, .send, .generator, .account: false
        }
    }

    var isVaultDestination: Bool {
        switch self {
        case .vault, .type, .folder, .unfiled, .archived, .trashed: true
        case .codes, .send, .generator, .account: false
        }
    }
}

struct IOSUnlockedWorkspace: View {
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    let store: VaultStore
    let onActivity: () -> Void

    @State private var selectedTab: IOSDestination = .vault
    @State private var vaultPath: [IOSVaultRoute] = []
    @State private var vaultActiveChip: IOSVaultFilterChip = .all
    @State private var userSelectedItemByDestination: [IOSDestination: String] = [:]
    @State private var editSheetToken: EditSheetToken?
    @State private var deferredEditTask: Task<Void, Never>?

    private static let sidebarCipherTypes: [CipherType] = [.login, .card, .identity, .secureNote, .sshKey]

    private func makeEditToken(for presentation: IOSEditPresentation) -> EditSheetToken {
        switch presentation {
        case .create(let type, let folderID):
            return EditSheetToken(viewModel: ItemEditViewModel(store: store, type: type, folderID: folderID))
        case .edit(let cipher, let repromptPassword):
            return EditSheetToken(viewModel: ItemEditViewModel(store: store, existing: cipher, repromptPassword: repromptPassword))
        }
    }

    private func presentEdit(_ presentation: IOSEditPresentation) {
        deferredEditTask?.cancel()
        deferredEditTask = nil
        editSheetToken?.viewModel.clear()

        if store.pendingReprompt != nil {
            // Defer modal presentation until `RepromptPasswordSheet` clears and completes its
            // UIKit dismissal transition so `ItemEditSheet` is never dropped.
            deferredEditTask = Task { @MainActor in
                while store.pendingReprompt != nil && !Task.isCancelled {
                    try? await Task.sleep(for: .milliseconds(25))
                }
                guard !Task.isCancelled else { return }
                try? await Task.sleep(for: .milliseconds(350))
                guard !Task.isCancelled, store.isUnlocked, store.pendingReprompt == nil else { return }
                editSheetToken = makeEditToken(for: presentation)
                deferredEditTask = nil
            }
            return
        }

        editSheetToken = makeEditToken(for: presentation)
    }

    private func vaultTabContent(
        destination: IOSDestination,
        scopedQuery: VaultQuery? = nil,
        forcedTitleKey: LocalizedStringKey? = nil,
        forcedVerbatimTitle: String? = nil
    ) -> some View {
        IOSVaultTab(
            store: store,
            isActiveTab: selectedTab == destination,
            scopedQuery: scopedQuery,
            forcedTitleKey: forcedTitleKey,
            forcedVerbatimTitle: forcedVerbatimTitle,
            externalPath: destination == .vault ? $vaultPath : nil,
            externalActiveChip: destination == .vault ? $vaultActiveChip : nil,
            onSelectDestination: destination == .vault ? { selectedTab = $0 } : nil,
            onUserSelectedItem: { itemID in
                userSelectedItemByDestination[destination] = itemID
            },
            onPresentEdit: { presentEdit($0) },
            onActivity: onActivity
        )
    }

    private var isPadDevice: Bool {
        UIDevice.current.userInterfaceIdiom == .pad
    }

    var body: some View {
        Group {
            if isPadDevice {
                tabViewContent
                    .tabViewStyle(.sidebarAdaptable)
                    .defaultAdaptableTabBarPlacement(.tabBar)
            } else {
                tabViewContent
                    .tabBarMinimizeBehavior(.never)
            }
        }
        .onChange(of: selectedTab) { oldTab, _ in
            onActivity()
            userSelectedItemByDestination[oldTab] = nil
        }
        .onChange(of: horizontalSizeClass) { _, newClass in
            if newClass != .regular, selectedTab.isSidebarOnly {
                let selectedItem = userSelectedItemByDestination[selectedTab]
                switch selectedTab {
                case .folder(let fid):
                    vaultActiveChip = .all
                    vaultPath = selectedItem.map { [.folder(fid), .item($0)] } ?? [.folder(fid)]
                case .unfiled:
                    vaultActiveChip = .all
                    vaultPath = selectedItem.map { [.unfiled, .item($0)] } ?? [.unfiled]
                case .archived:
                    vaultActiveChip = .all
                    vaultPath = selectedItem.map { [.archived, .item($0)] } ?? [.archived]
                case .trashed:
                    vaultActiveChip = .all
                    vaultPath = selectedItem.map { [.trashed, .item($0)] } ?? [.trashed]
                case .type(let cipherType):
                    vaultActiveChip = .type(cipherType)
                    vaultPath = selectedItem.map { [.item($0)] } ?? []
                case .vault, .codes, .send, .generator, .account:
                    break
                }
                selectedTab = .vault
            }
        }
        .onChange(of: store.vaultRevision) { _, _ in
            if case .folder(let activeFolderID) = selectedTab,
               !store.folders.contains(where: { $0.id == activeFolderID }) {
                selectedTab = .vault
            }
        }
        .onDisappear {
            deferredEditTask?.cancel()
            deferredEditTask = nil
        }
        .vaultToastHost(coordinator: store.toastCoordinator, bottomInset: isPadDevice ? 20 : 68)
        .vaultItemEditSheet(token: $editSheetToken, store: store) { saved in
            if selectedTab.isVaultDestination {
                if let savedID = saved.id {
                    store.selectedCipherID = savedID
                }
            } else if store.selectedCipherID == saved.id {
                store.selectedCipherID = nil
            }
        }
        .workspaceAlertsAndReprompt(
            store: store,
            isActive: true,
            isModalSheetPresented: editSheetToken != nil
        )
    }

    private var tabViewContent: some View {
        TabView(selection: $selectedTab) {
            // 1. Vault (no tab-bar notification badge per HANDOFF §8 & Main.dc.html)
            Tab(value: IOSDestination.vault) {
                vaultTabContent(destination: .vault)
            } label: {
                Label { Text("Vault", bundle: .vaultUI) } icon: { Image(systemName: "lock.shield.fill") }
            }

            // 2. Verification Codes
            Tab(value: IOSDestination.codes) {
                NavigationStack {
                    CodesScreen(
                        store: store,
                        isActive: selectedTab == .codes,
                        onAddCodeLogin: { presentEdit(.create(type: .login, folderID: nil)) },
                        onOpenLoginItem: { cipherID in
                            store.selectedCipherID = cipherID
                            selectedTab = .vault
                        },
                        onEditLoginItem: { cipher, pw in
                            presentEdit(.edit(cipher: cipher, repromptPassword: pw))
                        }
                    )
                }
            } label: {
                Label { Text("Codes", bundle: .vaultUI) } icon: { Image(systemName: "clock.fill") }
            }

            // 3. Send
            Tab(value: IOSDestination.send) {
                if horizontalSizeClass == .regular {
                    SendScreen(store: store)
                } else {
                    NavigationStack {
                        SendScreen(store: store)
                    }
                }
            } label: {
                Label { Text("Send", bundle: .vaultUI) } icon: { Image(systemName: "paperplane.fill") }
            }

            // 4. Generator
            Tab(value: IOSDestination.generator) {
                NavigationStack {
                    GeneratorScreen(store: store)
                }
            } label: {
                Label { Text("Generator", bundle: .vaultUI) } icon: { Image(systemName: "sparkles") }
            }

            // Detached trailing circular glass slot: icon-only circular Account Avatar -> Settings (`HANDOFF §8`)
            Tab(value: IOSDestination.account, role: .search) {
                NavigationStack {
                    SettingsScreen(
                        store: store,
                        onLock: { Task { await store.lock() } },
                        onSignOut: { Task { await store.signOut() } }
                    )
                }
            } label: {
                let avatarTraits = UITraitCollection { traits in
                    traits.userInterfaceStyle = colorScheme == .dark ? .dark : .light
                    traits.accessibilityContrast = contrast == .increased ? .high : .normal
                }
                Image(
                    uiImage: AccountInitialsAvatar.renderTabImage(
                        email: store.activeAccount?.email ?? "OV",
                        name: store.activeAccount?.name,
                        size: 30,
                        isSelected: selectedTab == .account,
                        traits: avatarTraits
                    )
                )
                .renderingMode(.original)
                .accessibilityLabel(Text("Account & Settings", bundle: .vaultUI))
            }

            // iPad Sidebar-Only Sections (strictly gated to regular horizontal size class so iPhone NEVER overflows into More,
            // and marked `.tabPlacement(.sidebarOnly)` so Types/Folders/Hidden Items NEVER leak into the iPad top tab bar!)
            if horizontalSizeClass == .regular {
                TabSection {
                    ForEach(Self.sidebarCipherTypes, id: \.self) { cipherType in
                        Tab(value: IOSDestination.type(cipherType)) {
                            vaultTabContent(
                                destination: .type(cipherType),
                                scopedQuery: VaultQuery(scope: .active, type: cipherType),
                                forcedTitleKey: cipherType.localizationKey
                            )
                        } label: {
                            Label { cipherType.labelText } icon: { Image(systemName: cipherType.symbolName) }
                        }
                        .badge(store.activeCount(for: cipherType))
                        .tabPlacement(.sidebarOnly)
                    }
                } header: {
                    Text("Types", bundle: .vaultUI)
                }
                .tabPlacement(.sidebarOnly)

                TabSection {
                    ForEach(store.folders) { folder in
                        Tab(folder.name, systemImage: "folder", value: IOSDestination.folder(folder.id)) {
                            vaultTabContent(
                                destination: .folder(folder.id),
                                scopedQuery: VaultQuery(scope: .active, folder: .folder(folder.id)),
                                forcedVerbatimTitle: folder.name
                            )
                        }
                        .badge(folder.itemCount)
                        .tabPlacement(.sidebarOnly)
                    }

                    Tab(value: IOSDestination.unfiled) {
                        vaultTabContent(
                            destination: .unfiled,
                            scopedQuery: VaultQuery(scope: .active, folder: .unfiled),
                            forcedTitleKey: "No Folder"
                        )
                    } label: {
                        Label { Text("No Folder", bundle: .vaultUI) } icon: { Image(systemName: "tray") }
                    }
                    .badge(store.unfiledCount)
                    .tabPlacement(.sidebarOnly)
                } header: {
                    Text("Folders", bundle: .vaultUI)
                }
                .sectionActions {
                    Button {
                        onActivity()
                        store.beginCreateFolder()
                    } label: {
                        Label { Text("New Folder", bundle: .vaultUI) } icon: { Image(systemName: "plus") }
                    }
                }
                .tabPlacement(.sidebarOnly)

                TabSection {
                    Tab(value: IOSDestination.archived) {
                        vaultTabContent(
                            destination: .archived,
                            scopedQuery: VaultQuery(scope: .archived),
                            forcedTitleKey: "Archive"
                        )
                    } label: {
                        Label { Text("Archive", bundle: .vaultUI) } icon: { Image(systemName: "archivebox") }
                    }
                    .badge(store.archivedCount)
                    .tabPlacement(.sidebarOnly)

                    Tab(value: IOSDestination.trashed) {
                        vaultTabContent(
                            destination: .trashed,
                            scopedQuery: VaultQuery(scope: .trashed),
                            forcedTitleKey: "Trash"
                        )
                    } label: {
                        Label { Text("Trash", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                    }
                    .badge(store.trashedCount)
                    .tabPlacement(.sidebarOnly)
                } header: {
                    Text("Hidden Items", bundle: .vaultUI)
                }
                .tabPlacement(.sidebarOnly)
            }
        }
    }
}
