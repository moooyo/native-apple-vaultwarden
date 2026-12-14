import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// Unified cross-platform Settings screen displaying account & KDF details, multi-account
/// switching, biometric/auto-lock/clipboard security controls, AutoFill & runtime profile status,
/// optional macOS SSH agent controls, appearance & language selectors, tools links, lock, and
/// confirmed sign-out.
public struct SettingsScreen: View {
    @Environment(\.platformBridge) var platformBridge
    @Environment(\.dynamicTypeSize) var dynamicTypeSize
    @Environment(\.colorSchemeContrast) private var contrast
    #if os(iOS)
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.openURL) var openURL
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    let settingsModel: SettingsViewModel
    let syncModel: SyncStatusViewModel
    let auditModel: AuditViewModel
    let transferModel: TransferViewModel
    let sessionModel: AppSessionViewModel
    let account: AccountInfo
    let folders: [FolderSummary]
    let itemCount: Int?
    let onCreateFolder: ((String) async -> Void)?
    let onRenameFolder: ((String, String) async -> Void)?
    let onDeleteFolder: ((String) async -> Void)?
    let onSelectAuditCipher: ((String) -> Void)?
    let onAddAccount: (() -> Void)?
    let onLockVault: (() -> Void)?

    @State var showSignOutConfirmation = false
    @State var removalAssessment: RemovalAssessment?
    @State var showDeviceApprovalsSheet = false
    @State var showTwoFactorSheet = false
    @State var showChangeMasterPasswordSheet = false
    @State var showKDFSettingsSheet = false
    @State var showHomelabNetworkSheet = false
    @State var showServerRelocationSheet = false
    @State var isSwitchingAccount = false
    @State var copiedSocketPath = false
    @State var copiedSocketTrigger = 0
    #if os(macOS)
    @State private var selectedMacTab: MacSettingsTab = .general
    @State private var hoveredMacTab: MacSettingsTab?
    @FocusState private var focusedMacTab: MacSettingsTab?
    #elseif os(iOS)
    @State private var selectedPadCategory: PadSettingsCategory? = .account
    @State private var availableWidth: CGFloat = 0
    #endif

    public init(
        settingsModel: SettingsViewModel,
        syncModel: SyncStatusViewModel,
        auditModel: AuditViewModel,
        transferModel: TransferViewModel,
        sessionModel: AppSessionViewModel,
        account: AccountInfo,
        folders: [FolderSummary],
        itemCount: Int? = nil,
        onCreateFolder: ((String) async -> Void)? = nil,
        onRenameFolder: ((String, String) async -> Void)? = nil,
        onDeleteFolder: ((String) async -> Void)? = nil,
        onSelectAuditCipher: ((String) -> Void)? = nil,
        onAddAccount: (() -> Void)? = nil,
        onLockVault: (() -> Void)? = nil
    ) {
        self.settingsModel = settingsModel
        self.syncModel = syncModel
        self.auditModel = auditModel
        self.transferModel = transferModel
        self.sessionModel = sessionModel
        self.account = account
        self.folders = folders
        self.itemCount = itemCount
        self.onCreateFolder = onCreateFolder
        self.onRenameFolder = onRenameFolder
        self.onDeleteFolder = onDeleteFolder
        self.onSelectAuditCipher = onSelectAuditCipher
        self.onAddAccount = onAddAccount
        self.onLockVault = onLockVault
    }

    #if os(iOS)
    private enum PadSettingsCategory: String, CaseIterable, Identifiable {
        case account
        case security
        case autoFill
        case display
        case folders
        case transfer
        case syncStatus
        case passwordHealth
        case about

        var id: String { rawValue }
    }

    private var usesPadSplitLayout: Bool {
        let minSplitWidth: CGFloat = dynamicTypeSize.isAccessibilitySize ? 960 : 680
        let meetsWidth = availableWidth == 0
            ? !dynamicTypeSize.isAccessibilitySize
            : availableWidth >= minSplitWidth
        return horizontalSizeClass == .regular && meetsWidth
    }
    #endif

    public var body: some View {
        @Bindable var settingsModel = settingsModel

        Group {
            #if os(macOS)
            macTabbedSettings(settingsModel: settingsModel)
            #elseif os(iOS)
            if usesPadSplitLayout {
                padSplitSettings(settingsModel: settingsModel)
            } else {
                compactSettingsForm(settingsModel: settingsModel)
            }
            #else
            compactSettingsForm(settingsModel: settingsModel)
            #endif
        }
        #if os(iOS)
        .onGeometryChange(for: CGFloat.self) { proxy in
            proxy.size.width
        } action: { newWidth in
            availableWidth = newWidth
        }
        #endif
        .navigationTitle(Text("Settings", bundle: .module))
        .task(id: "\(account.id)::\(sessionModel.phase.isUnlocked)") {
            await settingsModel.loadStatus(for: account)
            await syncModel.loadOutbox(accountID: account.id)
            if case .unlocked(let unlockedAccount) = sessionModel.phase, unlockedAccount.id == account.id {
                await settingsModel.loadPendingDeviceApprovals(accountID: account.id)
                await settingsModel.loadTwoFactorProviders(accountID: account.id)
            } else {
                settingsModel.clearTransientSessionState()
                showDeviceApprovalsSheet = false
                showTwoFactorSheet = false
                showChangeMasterPasswordSheet = false
                showKDFSettingsSheet = false
                showHomelabNetworkSheet = false
                showServerRelocationSheet = false
            }
        }
        .onChange(of: sessionModel.contentGeneration) { _, _ in
            removalAssessment = nil
            showDeviceApprovalsSheet = false
            showTwoFactorSheet = false
            showChangeMasterPasswordSheet = false
            showKDFSettingsSheet = false
            showHomelabNetworkSheet = false
            showServerRelocationSheet = false
        }
        .onChange(of: sessionModel.deviceApprovalRevision) { _, _ in
            guard case .unlocked(let unlockedAccount) = sessionModel.phase,
                  unlockedAccount.id == account.id else {
                return
            }
            Task {
                await settingsModel.loadPendingDeviceApprovals(accountID: account.id)
            }
        }
        .sheet(isPresented: $showDeviceApprovalsSheet) {
            deviceApprovalsSheet
        }
        .sheet(isPresented: $showTwoFactorSheet) {
            TwoFactorManagementSheet(
                settingsModel: settingsModel,
                account: account,
                onDismiss: { showTwoFactorSheet = false }
            )
        }
        .sheet(isPresented: $showChangeMasterPasswordSheet) {
            ChangeMasterPasswordSheet(
                settingsModel: settingsModel,
                sessionModel: sessionModel,
                account: account,
                onDismiss: { showChangeMasterPasswordSheet = false }
            )
        }
        .sheet(isPresented: $showKDFSettingsSheet) {
            KDFSettingsSheet(
                settingsModel: settingsModel,
                sessionModel: sessionModel,
                account: account,
                onDismiss: { showKDFSettingsSheet = false }
            )
        }
        .sheet(isPresented: $showHomelabNetworkSheet) {
            HomelabNetworkSheet(
                settingsModel: settingsModel,
                account: account,
                onDismiss: { showHomelabNetworkSheet = false }
            )
        }
        .sheet(isPresented: $showServerRelocationSheet) {
            ServerRelocationSheet(
                sessionModel: sessionModel,
                settingsModel: settingsModel,
                account: account,
                onDismiss: { showServerRelocationSheet = false }
            )
        }
        .alert(
            Text("Sign Out of OpenVault?", bundle: .module),
            isPresented: $showSignOutConfirmation
        ) {
            Button(role: .cancel) {
            } label: {
                Text("Cancel", bundle: .module)
            }
            Button(role: .destructive) {
                Task {
                    await sessionModel.signOut(accountID: account.id)
                }
            } label: {
                Text("Sign Out", bundle: .module)
            }
        } message: {
            Text(
                "Signing out ends access to \(account.email) on this device. Encrypted data and pending changes are kept until you sign in again.",
                bundle: .module
            )
        }
    }

    private func compactSettingsForm(settingsModel: SettingsViewModel) -> some View {
        Form {
            if let error = settingsModel.errorMessage ?? sessionModel.lastError {
                Section {
                    ErrorBannerView(message: error)
                }
            }

            accountSection
            accountsSwitcherSection
            customEndpointsSection(settingsModel: settingsModel)
            securitySection(settingsModel: settingsModel)
            autoFillSection
            if platformBridge.supportsSSHAgent {
                sshAgentSection(settingsModel: settingsModel)
            }
            appearanceAndLanguageSection(settingsModel: settingsModel)
            toolsSection
            sessionSection
            aboutSection
        }
        .formStyle(.grouped)
    }

    #if os(macOS)
    private enum MacSettingsTab: String, CaseIterable, Identifiable {
        case general
        case account
        case security
        case sync
        case autoFill

        var id: String { rawValue }

        var title: Text {
            switch self {
            case .general: Text("General", bundle: .module)
            case .account: Text("Account", bundle: .module)
            case .security: Text("Security", bundle: .module)
            case .sync: Text("Sync", bundle: .module)
            case .autoFill: Text("AutoFill", bundle: .module)
            }
        }

        var systemImage: String {
            switch self {
            case .general: "gearshape"
            case .account: "person.crop.circle"
            case .security: "lock.shield"
            case .sync: "arrow.triangle.2.circlepath"
            case .autoFill: "key.viewfinder"
            }
        }
    }

    private func macTabbedSettings(settingsModel: SettingsViewModel) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: VaultTokens.Spacing.xs) {
                ForEach(Array(MacSettingsTab.allCases.enumerated()), id: \.element.id) { index, tab in
                    let isSelected = selectedMacTab == tab
                    let isHovered = hoveredMacTab == tab
                    let isFocused = focusedMacTab == tab
                    Button {
                        selectedMacTab = tab
                    } label: {
                        VStack(spacing: 4) {
                            Image(systemName: tab.systemImage)
                                .font(.system(size: 17, weight: isSelected ? .semibold : .regular))
                                .frame(height: 20)
                            tab.title
                                .font(.system(size: 11, weight: isSelected ? .semibold : .medium))
                                .lineLimit(1)
                        }
                        .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
                        .frame(minWidth: 72)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(
                            isSelected
                                ? Color.accentColor.opacity(contrast == .increased ? 0.22 : 0.14)
                                : (isHovered ? VaultTokens.Colors.subtleFill.opacity(0.7) : Color.clear),
                            in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                        )
                        .overlay {
                            if isFocused {
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .strokeBorder(Color.accentColor.opacity(0.85), lineWidth: 1.5)
                            } else if isSelected && contrast == .increased {
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .strokeBorder(VaultTokens.Colors.highContrastBorder, lineWidth: 1)
                            }
                        }
                        .contentShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                    }
                    .buttonStyle(.plain)
                    .focused($focusedMacTab, equals: tab)
                    .keyboardShortcut(KeyEquivalent(Character("\(index + 1)")), modifiers: .command)
                    .onHover { hovering in
                        hoveredMacTab = hovering ? tab : (hoveredMacTab == tab ? nil : hoveredMacTab)
                    }
                    .accessibilityAddTraits(isSelected ? .isSelected : [])
                }
            }
            .padding(.horizontal, VaultTokens.Spacing.lg)
            .padding(.vertical, VaultTokens.Spacing.sm)
            .frame(maxWidth: .infinity)
            .background(VaultTokens.Colors.groupedBackground)

            Divider()

            Group {
                switch selectedMacTab {
                case .general:
                    Form {
                        appearanceAndLanguageSection(settingsModel: settingsModel)
                        aboutSection
                    }
                    .formStyle(.grouped)
                case .account:
                    Form {
                        if let error = settingsModel.errorMessage ?? sessionModel.lastError {
                            Section {
                                ErrorBannerView(message: error)
                            }
                        }
                        accountSection
                        accountsSwitcherSection
                        customEndpointsSection(settingsModel: settingsModel)
                        sessionSection
                    }
                    .formStyle(.grouped)
                case .security:
                    Form {
                        if let error = settingsModel.errorMessage {
                            Section {
                                ErrorBannerView(message: error)
                            }
                        }
                        securitySection(settingsModel: settingsModel)
                        if platformBridge.supportsSSHAgent {
                            sshAgentSection(settingsModel: settingsModel)
                        }
                    }
                    .formStyle(.grouped)
                case .sync:
                    SyncStatusScreen(
                        viewModel: syncModel,
                        accountID: account.id,
                        showsNavigationTitle: false
                    )
                case .autoFill:
                    Form {
                        if let error = settingsModel.errorMessage {
                            Section {
                                ErrorBannerView(message: error)
                            }
                        }
                        autoFillSection
                    }
                    .formStyle(.grouped)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }
    #endif

    #if os(iOS)
    private func padSplitSettings(settingsModel: SettingsViewModel) -> some View {
        let sidebarWidth: CGFloat = if dynamicTypeSize.isAccessibilitySize {
            availableWidth > 0 ? min(340, max(300, availableWidth * 0.34)) : 310
        } else {
            availableWidth > 0 ? min(260, max(242, availableWidth * 0.32)) : 248
        }
        return HStack(spacing: 0) {
            List(PadSettingsCategory.allCases, selection: $selectedPadCategory) { category in
                let isSelected = (selectedPadCategory ?? .account) == category
                let useDarkHighContrastSelectionFg = isSelected && colorScheme == .dark && contrast == .increased
                Group {
                    if useDarkHighContrastSelectionFg {
                        padCategoryLabel(category)
                            .foregroundStyle(Color.black)
                            .tint(Color.black)
                    } else {
                        padCategoryLabel(category)
                    }
                }
                .tag(category)
            }
            .listStyle(.sidebar)
            .frame(width: sidebarWidth)

            VaultTokens.Colors.separator.opacity(0.45)
                .frame(width: 0.5)
                .ignoresSafeArea(.container, edges: .vertical)

            Group {
                switch selectedPadCategory ?? .account {
                case .account:
                    Form {
                        if let error = settingsModel.errorMessage ?? sessionModel.lastError {
                            Section { ErrorBannerView(message: error) }
                        }
                        accountSection
                        accountsSwitcherSection
                        customEndpointsSection(settingsModel: settingsModel)
                        sessionSection
                    }
                    .formStyle(.grouped)
                case .security:
                    Form {
                        if let error = settingsModel.errorMessage {
                            Section { ErrorBannerView(message: error) }
                        }
                        securitySection(settingsModel: settingsModel)
                    }
                    .formStyle(.grouped)
                case .autoFill:
                    Form {
                        autoFillSection
                    }
                    .formStyle(.grouped)
                case .display:
                    Form {
                        appearanceAndLanguageSection(settingsModel: settingsModel)
                    }
                    .formStyle(.grouped)
                case .folders:
                    SettingsFoldersScreen(
                        folders: folders,
                        onCreateFolder: onCreateFolder,
                        onRenameFolder: onRenameFolder,
                        onDeleteFolder: onDeleteFolder
                    )
                case .transfer:
                    TransferScreen(
                        viewModel: transferModel,
                        accountID: account.id,
                        folders: folders,
                        accountEmail: account.email,
                        itemCount: itemCount
                    )
                case .syncStatus:
                    SyncStatusScreen(viewModel: syncModel, accountID: account.id)
                case .passwordHealth:
                    AuditScreen(
                        viewModel: auditModel,
                        accountID: account.id,
                        onSelectCipher: onSelectAuditCipher
                    )
                case .about:
                    Form {
                        aboutSection
                    }
                    .formStyle(.grouped)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    @ViewBuilder
    private func padCategoryLabel(_ category: PadSettingsCategory) -> some View {
        switch category {
        case .account:
            Label { Text("Account", bundle: .module) } icon: { Image(systemName: "person.crop.circle") }
        case .security:
            Label { Text("Security", bundle: .module) } icon: { Image(systemName: "lock.shield") }
        case .autoFill:
            Label { Text("AutoFill", bundle: .module) } icon: { Image(systemName: "key.viewfinder") }
        case .display:
            Label { Text("Display", bundle: .module) } icon: { Image(systemName: "paintbrush") }
        case .folders:
            Label { Text("Folders", bundle: .module) } icon: { Image(systemName: "folder") }
        case .transfer:
            Label { Text("Import & Export", bundle: .module) } icon: { Image(systemName: "arrow.up.arrow.down") }
        case .syncStatus:
            Label { Text("Sync Status", bundle: .module) } icon: { Image(systemName: "arrow.triangle.2.circlepath") }
        case .passwordHealth:
            Label { Text("Password Health", bundle: .module) } icon: { Image(systemName: "shield.lefthalf.filled") }
        case .about:
            Label { Text("About", bundle: .module) } icon: { Image(systemName: "info.circle") }
        }
    }
    #endif
}
