import Foundation
import Observation
import SwiftUI
import VaultCoreAPI
import VaultUI
import VaultPrimitives
import VaultAutoFillEngine

// MARK: - Launch Configuration

struct IOSFixtureLaunchConfig: Sendable {
    let mode: InterfaceFixtureCore.InitialMode
    let appearanceOverride: AppAppearance?
    let localeIdentifier: String?
    let showAutoFillPreview: Bool

    static func parse(arguments: [String] = ProcessInfo.processInfo.arguments) -> IOSFixtureLaunchConfig {
        func value(after flag: String) -> String? {
            guard let index = arguments.firstIndex(of: flag), index + 1 < arguments.count else {
                return nil
            }
            return arguments[index + 1]
        }

        let modeRaw = value(after: "--mode") ?? "unlocked"
        let mode = InterfaceFixtureCore.InitialMode(rawValue: modeRaw) ?? .unlocked

        let appearanceOverride: AppAppearance?
        switch value(after: "--appearance")?.lowercased() {
        case "light":
            appearanceOverride = .light
        case "dark":
            appearanceOverride = .dark
        default:
            appearanceOverride = nil
        }

        let localeIdentifier = value(after: "--locale")
        let showAutoFillPreview = arguments.contains("--show-autofill-preview")

        return IOSFixtureLaunchConfig(
            mode: mode,
            appearanceOverride: appearanceOverride,
            localeIdentifier: localeIdentifier,
            showAutoFillPreview: showAutoFillPreview
        )
    }
}

// MARK: - In-Memory Fixture Platform Bridge

@MainActor
final class IOSFixturePlatformBridge: PlatformBridge {
    struct CopiedSecret: Sendable, Equatable {
        let value: String
        let lifetime: TimeInterval?
    }

    let supportsSSHAgent: Bool = false
    let supportsSystemAutoFill: Bool = true

    private(set) var copiedSecrets: [CopiedSecret] = []
    private(set) var copiedPlaintexts: [String] = []

    func copySecret(_ value: String, lifetime: TimeInterval?) {
        copiedSecrets.append(CopiedSecret(value: value, lifetime: lifetime))
    }

    func copyPlaintext(_ value: String) {
        copiedPlaintexts.append(value)
    }

    func evaluateBiometricsForUnlock(reason: String) async throws -> Data? {
        // Cancel automatic biometric unlock in UI tests so UnlockScreen stays
        // visible for inspection and master-password unlock verification.
        throw VaultCoreError.biometricCanceled
    }

    func pickImportFile() async throws -> (data: Data, fileName: String)? {
        nil
    }

    func saveExportFile(_ data: Data, suggestedName: String) async throws -> Bool {
        true
    }

    func pickSendFileURL() async throws -> URL? {
        nil
    }
}

// MARK: - Fixture Composition Root

@MainActor
@Observable
final class IOSFixtureRoot {
    let config: IOSFixtureLaunchConfig
    let core: InterfaceFixtureCore
    let platformBridge: IOSFixturePlatformBridge
    let defaults: UserDefaults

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

    private var hasStarted = false

    init(config: IOSFixtureLaunchConfig = .parse()) {
        self.config = config
        let fixtureCore = InterfaceFixtureCore(mode: config.mode)
        self.core = fixtureCore
        self.platformBridge = IOSFixturePlatformBridge()

        let suiteName = "dev.moooyo.openvault.fixture.\(UUID().uuidString)"
        let isolatedDefaults = UserDefaults(suiteName: suiteName) ?? .standard
        self.defaults = isolatedDefaults

        self.sessionModel = AppSessionViewModel(core: fixtureCore)

        let settings = SettingsViewModel(core: fixtureCore, defaults: isolatedDefaults)
        if let appearanceOverride = config.appearanceOverride {
            settings.appearance = appearanceOverride
        }
        if let localeID = config.localeIdentifier {
            switch localeID {
            case "en":
                settings.language = .english
            case "zh-Hans":
                settings.language = .simplifiedChinese
            default:
                break
            }
        }
        self.settingsModel = settings

        self.vaultListModel = VaultListViewModel(core: fixtureCore)
        self.searchListModel = VaultListViewModel(core: fixtureCore)
        self.codesModel = CodesViewModel(core: fixtureCore)
        self.sendModel = SendWorkspaceViewModel(core: fixtureCore)
        self.generatorModel = GeneratorViewModel(core: fixtureCore)
        self.transferModel = TransferViewModel(core: fixtureCore)
        self.auditModel = AuditViewModel(core: fixtureCore)
        self.syncModel = SyncStatusViewModel(core: fixtureCore)
    }

    func startIfNeeded() async {
        guard !hasStarted else { return }
        hasStarted = true
        await sessionModel.start()
        await settingsModel.loadStatus(for: sessionModel.activeAccount)
    }

    func clearUnlockedViewModels() {
        vaultListModel.clear()
        searchListModel.clear()
        codesModel.clear()
        sendModel.clear()
        generatorModel.clear()
        transferModel.clear()
        auditModel.clear()
        syncModel.clear()
    }
}

// MARK: - App Entry Point

@main
struct IOSFixtureApp: App {
    @State private var root = IOSFixtureRoot()

    var body: some Scene {
        WindowGroup {
            Group {
                if root.config.showAutoFillPreview {
                    IOSAutoFillPreviewHost()
                } else {
                    IOSFixtureSessionRouterView(root: root)
                        .task {
                            await root.startIfNeeded()
                        }
                }
            }
            .environment(\.platformBridge, root.platformBridge)
            .preferredColorScheme(preferredColorScheme)
            .modifier(OptionalLocaleModifier(locale: resolvedLocale))
        }
    }

    private var preferredColorScheme: ColorScheme? {
        switch root.settingsModel.appearance {
        case .system:
            return nil
        case .light:
            return .light
        case .dark:
            return .dark
        }
    }

    private var resolvedLocale: Locale? {
        if let explicit = root.config.localeIdentifier, !explicit.isEmpty {
            return Locale(identifier: explicit)
        }
        switch root.settingsModel.language {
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

// MARK: - AutoFill Preview Host

private struct IOSAutoFillPreviewHost: View {
    private static let allCandidates: [CredentialCandidate] = [
        CredentialCandidate(
            id: "cipher-github:passkey",
            cipherID: "cipher-github",
            accountID: InterfaceFixtureCore.primaryAccountID,
            kind: .passkey,
            title: "GitHub",
            username: "alex@example.test",
            domain: "github.com",
            rpID: "github.com",
            credentialID: Data("fixture-github-passkey".utf8),
            hasTOTP: true,
            recentlyUsed: true
        ),
        CredentialCandidate(
            id: "cipher-github:password",
            cipherID: "cipher-github",
            accountID: InterfaceFixtureCore.primaryAccountID,
            kind: .password,
            title: "GitHub",
            username: "alex@example.test",
            domain: "github.com",
            hasTOTP: true,
            recentlyUsed: true
        ),
        CredentialCandidate(
            id: "cipher-github:totp",
            cipherID: "cipher-github",
            accountID: InterfaceFixtureCore.primaryAccountID,
            kind: .oneTimeCode,
            title: "GitHub Verification Code",
            username: "alex@example.test",
            domain: "github.com",
            hasTOTP: true,
            recentlyUsed: false
        ),
        CredentialCandidate(
            id: "cipher-cloud:password",
            cipherID: "cipher-cloud",
            accountID: InterfaceFixtureCore.primaryAccountID,
            kind: .password,
            title: "Cloud Console",
            username: "admin@cloud.example.test",
            domain: "console.cloud.example.test",
            hasTOTP: true,
            recentlyUsed: false
        ),
    ]

    @State private var query: String = ""
    @State private var selectedTitle: String?

    private var filteredCandidates: [CredentialCandidate] {
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !needle.isEmpty else { return Self.allCandidates }
        return Self.allCandidates.filter { candidate in
            candidate.title.lowercased().contains(needle)
                || (candidate.username?.lowercased().contains(needle) ?? false)
                || (candidate.domain?.lowercased().contains(needle) ?? false)
        }
    }

    var body: some View {
        AutoFillPickerView(
            requestingDomain: "github.com",
            candidates: filteredCandidates,
            statusMessage: selectedTitle.map { "Selected \($0)" },
            statusKind: selectedTitle == nil ? .info : .success,
            activeSearchQuery: query.trimmingCharacters(in: .whitespacesAndNewlines),
            onSearch: { newValue in
                query = newValue
            },
            onSelect: { candidate in
                selectedTitle = candidate.title
            },
            onCancel: {
                selectedTitle = nil
            }
        )
    }
}

// MARK: - Session Router (Mirrors Production OpenVaultIOSApp)

private struct IOSFixtureSessionRouterView: View {
    let root: IOSFixtureRoot

    @Environment(\.horizontalSizeClass) private var horizontalSizeClass

    var body: some View {
        Group {
            switch root.sessionModel.phase {
            case .loading:
                VStack(spacing: VaultTokens.Spacing.lg) {
                    OpenVaultMark(size: 72)
                    ProgressView()
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())

            case .signedOut:
                IOSFixtureCenteredAuthContainer(maxWidth: horizontalSizeClass == .regular ? 420 : .infinity) {
                    IOSFixtureLoginHostView(core: root.core, defaults: root.defaults) {}
                }

            case .locked(let account):
                IOSFixtureUnlockHostView(core: root.core, account: account) {
                    Task {
                        await root.sessionModel.signOut(accountID: account.id)
                    }
                }
                .id(account.id)

            case .unlocked(let account):
                IOSFixtureUnlockedWorkspace(root: root, account: account)
                    .id(root.sessionModel.contentGeneration)
            }
        }
        .onChange(of: root.sessionModel.phase) { _, newPhase in
            switch newPhase {
            case .unlocked(let account):
                Task {
                    await root.settingsModel.loadStatus(for: account)
                }
            case .locked, .signedOut:
                root.clearUnlockedViewModels()
            case .loading:
                break
            }
        }
    }
}

private struct IOSFixtureCenteredAuthContainer<Content: View>: View {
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

private struct IOSFixtureLoginHostView: View {
    @State private var viewModel: LoginViewModel
    let onAuthenticated: () -> Void

    init(
        core: any VaultCoreServicing,
        defaults: UserDefaults,
        onAuthenticated: @escaping () -> Void
    ) {
        _viewModel = State(
            initialValue: LoginViewModel(
                core: core,
                defaults: defaults,
                initialServerURL: InterfaceFixtureCore.serverURL
            )
        )
        self.onAuthenticated = onAuthenticated
    }

    var body: some View {
        LoginScreen(viewModel: viewModel, onAuthenticated: onAuthenticated)
    }
}

private struct IOSFixtureUnlockHostView: View {
    @State private var viewModel: UnlockViewModel
    let onSignOut: () -> Void

    init(
        core: any VaultCoreServicing,
        account: AccountInfo,
        onSignOut: @escaping () -> Void
    ) {
        _viewModel = State(initialValue: UnlockViewModel(core: core, account: account))
        self.onSignOut = onSignOut
    }

    var body: some View {
        UnlockScreen(viewModel: viewModel, onSignOut: onSignOut)
    }
}

// MARK: - Unlocked Workspace (4 Primary Tabs + Native Bottom Search + Separate Settings Gear)

private enum IOSFixtureDestination: Hashable {
    case vault
    case codes
    case send
    case generator
    case search
}

private struct IOSFixtureUnlockedWorkspace: View {
    let root: IOSFixtureRoot
    let account: AccountInfo

    @State private var selectedTab: IOSFixtureDestination = .vault
    @State private var isShowingSettings: Bool = false

    var body: some View {
        TabView(selection: $selectedTab) {
            Tab("Vault", systemImage: "lock.fill", value: IOSFixtureDestination.vault) {
                IOSFixtureVaultTab(
                    core: root.core,
                    account: account,
                    sessionModel: root.sessionModel,
                    settingsModel: root.settingsModel,
                    vaultListModel: root.vaultListModel,
                    syncModel: root.syncModel,
                    onOpenSettings: { isShowingSettings = true }
                )
            }

            Tab("Codes", systemImage: "number.square.fill", value: IOSFixtureDestination.codes) {
                NavigationStack {
                    CodesScreen(
                        viewModel: root.codesModel,
                        accountID: account.id,
                        clipboardLifetime: root.settingsModel.clipboardLifetime.timeInterval
                    )
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) {
                            IOSFixtureSettingsGearButton {
                                isShowingSettings = true
                            }
                        }
                    }
                }
            }

            Tab("Send", systemImage: "paperplane.fill", value: IOSFixtureDestination.send) {
                NavigationStack {
                    SendWorkspaceScreen(
                        viewModel: root.sendModel,
                        accountID: account.id,
                        serverBaseURL: account.serverURL
                    )
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) {
                            IOSFixtureSettingsGearButton {
                                isShowingSettings = true
                            }
                        }
                    }
                }
            }

            Tab("Generator", systemImage: "key.fill", value: IOSFixtureDestination.generator) {
                NavigationStack {
                    GeneratorScreen(
                        viewModel: root.generatorModel,
                        accountID: account.id,
                        clipboardLifetime: root.settingsModel.clipboardLifetime.timeInterval
                    )
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) {
                            IOSFixtureSettingsGearButton {
                                isShowingSettings = true
                            }
                        }
                    }
                }
            }

            Tab(value: IOSFixtureDestination.search, role: .search) {
                IOSFixtureSearchTab(
                    core: root.core,
                    account: account,
                    sessionModel: root.sessionModel,
                    settingsModel: root.settingsModel,
                    searchModel: root.searchListModel,
                    vaultListModel: root.vaultListModel
                )
            }
        }
        .tabViewStyle(.sidebarAdaptable)
        .tabBarMinimizeBehavior(.onScrollDown)
        .sheet(isPresented: $isShowingSettings) {
            NavigationStack {
                SettingsScreen(
                    settingsModel: root.settingsModel,
                    syncModel: root.syncModel,
                    auditModel: root.auditModel,
                    transferModel: root.transferModel,
                    sessionModel: root.sessionModel,
                    account: account,
                    folders: root.vaultListModel.folders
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
            .presentationSizing(.page)
        }
    }
}

private struct IOSFixtureSettingsGearButton: View {
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: "gearshape")
        }
        .accessibilityLabel("Settings")
        .accessibilityIdentifier("settings-gear-button")
    }
}

// MARK: - Vault Tab

private enum IOSFixtureVaultRoute: Hashable {
    case item(String)
    case hidden(VaultScope)
}

private enum IOSFixtureEditPresentation: Identifiable {
    case create(type: CipherType, folderID: String?)
    case edit(CipherEditDraft)

    var id: String {
        switch self {
        case .create(let type, let folderID):
            return "create-\(type.rawValue)-\(folderID ?? "none")"
        case .edit(let draft):
            return "edit-\(draft.cipherID)"
        }
    }
}

private struct IOSFixtureVaultTab: View {
    let core: any VaultCoreServicing
    let account: AccountInfo
    let sessionModel: AppSessionViewModel
    let settingsModel: SettingsViewModel
    @Bindable var vaultListModel: VaultListViewModel
    let syncModel: SyncStatusViewModel
    let onOpenSettings: () -> Void

    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var availableWidth: CGFloat = 0
    @State private var navigationPath: [IOSFixtureVaultRoute] = []
    @State private var editPresentation: IOSFixtureEditPresentation?
    @State private var archivedCount: Int = 0
    @State private var trashedCount: Int = 0
    @State private var isCreatingFolder: Bool = false
    @State private var newFolderName: String = ""

    private var reloadKey: String {
        "\(account.id)|\(sessionModel.vaultChangeRevision)"
    }

    private var usesPadSplitLayout: Bool {
        let minSplitWidth: CGFloat = dynamicTypeSize.isAccessibilitySize ? 960 : 680
        let meetsWidth = availableWidth == 0
            ? !dynamicTypeSize.isAccessibilitySize
            : availableWidth >= minSplitWidth
        return horizontalSizeClass == .regular && meetsWidth
    }

    var body: some View {
        Group {
            if usesPadSplitLayout {
                NavigationSplitView {
                    vaultListContent(isSplitView: true)
                        .navigationSplitViewColumnWidth(
                            min: dynamicTypeSize.isAccessibilitySize ? 340 : 300,
                            ideal: dynamicTypeSize.isAccessibilitySize ? 380 : 340,
                            max: dynamicTypeSize.isAccessibilitySize ? 440 : 400
                        )
                        .toolbar(removing: .sidebarToggle)
                        .navigationDestination(for: IOSFixtureVaultRoute.self) { route in
                            routeDestination(route, popOnMutate: false)
                        }
                } detail: {
                    if let selectedID = vaultListModel.selectedCipherID {
                        IOSFixtureItemDetailHost(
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
                        .navigationDestination(for: IOSFixtureVaultRoute.self) { route in
                            routeDestination(route, popOnMutate: true)
                        }
                }
            }
        }
        .onGeometryChange(for: CGFloat.self) { proxy in
            proxy.size.width
        } action: { newWidth in
            availableWidth = newWidth
        }
        .task(id: reloadKey) {
            await reloadVaultAndCounts()
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if let banner = vaultListModel.undoBanner {
                VaultToastBanner(
                    message: banner.message,
                    undoTitle: "Undo",
                    onUndo: {
                        Task {
                            try? await vaultListModel.performUndo(accountID: account.id)
                            await refreshHiddenCounts()
                        }
                    },
                    onDismiss: {
                        vaultListModel.dismissUndoBanner()
                    }
                )
                .id(banner.id)
                .padding(.horizontal, VaultTokens.Spacing.lg)
                .padding(.bottom, VaultTokens.Spacing.sm)
                .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
            }
        }
        .sheet(item: $editPresentation) { presentation in
            IOSFixtureItemEditHost(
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
    }

    @ViewBuilder
    private func routeDestination(_ route: IOSFixtureVaultRoute, popOnMutate: Bool) -> some View {
        switch route {
        case .item(let cipherID):
            IOSFixtureItemDetailHost(
                core: core,
                accountID: account.id,
                cipherID: cipherID,
                clipboardLifetime: settingsModel.clipboardLifetime.timeInterval,
                onEdit: { cipher in
                    editPresentation = .edit(cipher)
                },
                onTrash: {
                    if popOnMutate, !navigationPath.isEmpty {
                        navigationPath.removeLast()
                    }
                    Task {
                        try? await vaultListModel.trashCipher(accountID: account.id, cipherID: cipherID)
                        await refreshHiddenCounts()
                    }
                },
                onArchive: {
                    if popOnMutate, !navigationPath.isEmpty {
                        navigationPath.removeLast()
                    }
                    Task {
                        try? await vaultListModel.archiveCipher(accountID: account.id, cipherID: cipherID)
                        await refreshHiddenCounts()
                    }
                }
            )
        case .hidden(let scope):
            IOSFixtureHiddenItemsView(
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

    @ViewBuilder
    private func vaultListContent(isSplitView: Bool) -> some View {
        let splitSelection = Binding<String?>(
            get: { vaultListModel.selectedCipherID },
            set: { newID in
                guard let newID else { return }
                vaultListModel.selectedCipherID = newID
            }
        )

        Group {
            if isSplitView {
                List(selection: splitSelection) {
                    fixtureVaultListSections(isSplitView: true)
                }
                .listStyle(.sidebar)
            } else {
                List {
                    fixtureVaultListSections(isSplitView: false)
                }
                .listStyle(.insetGrouped)
            }
        }
        .navigationTitle("Vault")
        .refreshable {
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
                    Image(systemName: "ellipsis")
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
                .accessibilityIdentifier("new-item-menu-button")

                IOSFixtureSettingsGearButton(action: onOpenSettings)
            }
        }
    }

    @ViewBuilder
    private func fixtureVaultListSections(isSplitView: Bool) -> some View {
            Section {
                IOSFixtureTypeFilterStrip(
                    selectedType: $vaultListModel.typeFilter,
                    favoritesOnly: $vaultListModel.favoritesOnly
                )
                .listRowInsets(EdgeInsets(top: 2, leading: 0, bottom: 2, trailing: 0))
                .listRowBackground(Color.clear)
            }

            if !vaultListModel.folders.isEmpty || vaultListModel.folderFilter != nil {
                Section {
                    if vaultListModel.folderFilter != nil {
                        Button {
                            vaultListModel.folderFilter = nil
                        } label: {
                            Label("All Folders", systemImage: "folder")
                        }
                    }

                    ForEach(vaultListModel.folders) { folder in
                        Button {
                            vaultListModel.folderFilter = (vaultListModel.folderFilter == folder.id) ? nil : folder.id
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
                                .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: 28, alignment: .trailing)
                                .contentShape(Rectangle().inset(by: -8))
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
                    }
                }
            } header: {
                itemsSectionHeaderView
            }

            Section("Hidden Items") {
                NavigationLink(value: IOSFixtureVaultRoute.hidden(.archived)) {
                    HStack {
                        Label("Archived", systemImage: "archivebox")
                        Spacer()
                        Text("\(archivedCount)")
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                .accessibilityIdentifier("hidden-archived-row")

                NavigationLink(value: IOSFixtureVaultRoute.hidden(.trashed)) {
                    HStack {
                        Label("Trash", systemImage: "trash")
                        Spacer()
                        Text("\(trashedCount)")
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                .accessibilityIdentifier("hidden-trash-row")
            }
    }

    @ViewBuilder
    private func vaultItemRowLink(summary: CipherSummary, isSplitView: Bool) -> some View {
        if isSplitView {
            NavigationLink(value: summary.id) {
                VaultItemRow(
                    summary: summary,
                    isSelected: vaultListModel.selectedCipherID == summary.id
                )
            }
            .accessibilityIdentifier("vault-item-\(summary.id)")
            .tag(summary.id)
        } else {
            NavigationLink(value: IOSFixtureVaultRoute.item(summary.id)) {
                VaultItemRow(summary: summary)
            }
            .accessibilityIdentifier("vault-item-\(summary.id)")
        }
    }

    @ViewBuilder
    private var itemsSectionHeaderView: some View {
        if let folderID = vaultListModel.folderFilter,
           let folder = vaultListModel.folders.first(where: { $0.id == folderID }) {
            Text(verbatim: folder.name)
        } else if vaultListModel.favoritesOnly {
            Text("Pinned")
        } else if let typeFilter = vaultListModel.typeFilter {
            switch typeFilter {
            case .login: Text("Logins")
            case .secureNote: Text("Secure Notes")
            case .card: Text("Cards")
            case .identity: Text("Identities")
            case .sshKey: Text("SSH Keys")
            }
        } else {
            Text("Items (\(vaultListModel.summaries.count))")
        }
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
}

// MARK: - Search Tab (Native Bottom Search)

private struct IOSFixtureSearchTab: View {
    let core: any VaultCoreServicing
    let account: AccountInfo
    let sessionModel: AppSessionViewModel
    let settingsModel: SettingsViewModel
    @Bindable var searchModel: VaultListViewModel
    let vaultListModel: VaultListViewModel

    @State private var editPresentation: IOSFixtureEditPresentation?

    private var searchKey: String {
        let typePart = searchModel.typeFilter.map { String($0.rawValue) } ?? "all"
        return "\(account.id)|\(searchModel.searchQuery)|\(typePart)|\(sessionModel.vaultChangeRevision)"
    }

    var body: some View {
        NavigationStack {
            let trimmedQuery = searchModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)

            List {
                if trimmedQuery.isEmpty {
                    Section {
                        IOSFixtureTypeFilterStrip(
                            selectedType: $searchModel.typeFilter,
                            favoritesOnly: $searchModel.favoritesOnly
                        )
                        .listRowInsets(EdgeInsets(top: 6, leading: 0, bottom: 6, trailing: 0))
                        .listRowBackground(Color.clear)
                    }
                }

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
                    let count = searchModel.summaries.count
                    Section(count == 1 ? "1 Result" : "\(count) Results") {
                        ForEach(searchModel.summaries) { summary in
                            NavigationLink(value: summary.id) {
                                VaultItemRow(summary: summary)
                            }
                            .accessibilityIdentifier("search-result-\(summary.id)")
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("Search")
            .searchable(text: $searchModel.searchQuery, prompt: Text("Search vault"))
            .navigationDestination(for: String.self) { cipherID in
                IOSFixtureItemDetailHost(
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
                let trimmed = searchModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty && searchModel.typeFilter == nil && !searchModel.favoritesOnly {
                    searchModel.clear()
                    return
                }
                await searchModel.search(accountID: account.id)
            }
            .sheet(item: $editPresentation) { presentation in
                IOSFixtureItemEditHost(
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

// MARK: - Hidden Items View (Archived & Trash)

private struct IOSFixtureHiddenItemsView: View {
    let core: any VaultCoreServicing
    let accountID: String
    let scope: VaultScope
    let clipboardLifetime: TimeInterval?
    let folders: [FolderSummary]
    let onMutated: () -> Void

    @State private var viewModel: VaultListViewModel
    @State private var isConfirmingEmptyTrash: Bool = false
    @State private var editPresentation: IOSFixtureEditPresentation?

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
                    .accessibilityIdentifier("hidden-item-\(summary.id)")
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(scope == .trashed ? "Trash" : "Archived")
        .navigationDestination(for: String.self) { cipherID in
            IOSFixtureItemDetailHost(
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
            IOSFixtureItemEditHost(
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

private struct IOSFixtureItemDetailHost: View {
    @State private var viewModel: ItemDetailViewModel
    let accountID: String
    let cipherID: String
    let clipboardLifetime: TimeInterval?
    let onEdit: (CipherEditDraft) -> Void
    let onTrash: () -> Void
    let onArchive: () -> Void

    init(
        core: any VaultCoreServicing,
        accountID: String,
        cipherID: String,
        clipboardLifetime: TimeInterval?,
        onEdit: @escaping (CipherEditDraft) -> Void,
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
    }
}

private struct IOSFixtureItemEditHost: View {
    @State private var viewModel: ItemEditViewModel
    let accountID: String
    let folders: [FolderSummary]
    let onSaved: (CipherSummary) -> Void
    let onCancel: () -> Void

    init(
        core: any VaultCoreServicing,
        accountID: String,
        folders: [FolderSummary],
        presentation: IOSFixtureEditPresentation,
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

// MARK: - Type Filter Strip

private struct IOSFixtureTypeFilterStrip: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Binding var selectedType: CipherType?
    @Binding var favoritesOnly: Bool

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            GlassEffectContainer(spacing: VaultTokens.Spacing.sm) {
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
        .scrollEdgeEffectStyle(.soft, for: .horizontal)
    }

    private func toggle(_ type: CipherType) {
        selectedType = (selectedType == type) ? nil : type
    }

    private func chip(
        title: LocalizedStringKey,
        systemImage: String,
        isSelected: Bool,
        action: @escaping () -> Void
    ) -> some View {
        let selectedFg = VaultTokens.Colors.onAccentForeground(
            colorScheme: colorScheme,
            contrast: contrast
        )
        let unselectedFill: Color = colorScheme == .dark
            ? VaultTokens.Colors.subtleFill
            : VaultTokens.Colors.cardBackground

        return Button(action: action) {
            Label(title, systemImage: systemImage)
                .font(VaultTokens.Typography.footnote.weight(.semibold))
                .padding(.horizontal, VaultTokens.Spacing.md)
                .padding(.vertical, VaultTokens.Spacing.sm)
                .background(
                    isSelected ? Color.accentColor : unselectedFill,
                    in: Capsule()
                )
                .overlay {
                    if !isSelected {
                        if contrast == .increased {
                            Capsule()
                                .strokeBorder(VaultTokens.Colors.highContrastBorder, lineWidth: 1)
                        } else if colorScheme == .dark {
                            Capsule()
                                .strokeBorder(Color.white.opacity(0.14), lineWidth: 0.5)
                        }
                    }
                }
                .foregroundStyle(isSelected ? selectedFg : Color.primary)
                .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                .contentShape(Capsule())
        }
        .buttonStyle(.plain)
    }
}
