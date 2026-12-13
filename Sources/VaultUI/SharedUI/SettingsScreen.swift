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
    #if os(iOS)
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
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

    @State var showSignOutConfirmation = false
    @State var copiedSocketPath = false
    #if os(iOS)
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
        onAddAccount: (() -> Void)? = nil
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
            #if os(iOS)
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
        .task(id: account.id) {
            await settingsModel.loadStatus(for: account)
            await syncModel.loadOutbox(accountID: account.id)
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
                "Signing out removes the locally cached vault and encryption keys for \(account.email) from this device.",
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
