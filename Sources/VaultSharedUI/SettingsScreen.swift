import SwiftUI
import VaultCoreAPI
import VaultDesignSystem
import VaultProtocol
import VaultViewModels

/// Unified cross-platform Settings screen displaying account & KDF details, multi-account
/// switching, biometric/auto-lock/clipboard security controls, AutoFill & runtime profile status,
/// optional macOS SSH agent controls, appearance & language selectors, tools links, lock, and
/// confirmed sign-out.
public struct SettingsScreen: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    #if os(iOS)
    @Environment(\.openURL) private var openURL
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    private let settingsModel: SettingsViewModel
    private let syncModel: SyncStatusViewModel
    private let auditModel: AuditViewModel
    private let transferModel: TransferViewModel
    private let sessionModel: AppSessionViewModel
    private let account: AccountInfo
    private let folders: [FolderSummary]
    private let itemCount: Int?
    private let onCreateFolder: ((String) async -> Void)?
    private let onRenameFolder: ((String, String) async -> Void)?
    private let onDeleteFolder: ((String) async -> Void)?

    @State private var showSignOutConfirmation = false
    @State private var copiedSocketPath = false
    @State private var selectedPadCategory: PadSettingsCategory? = .account
    #if os(iOS)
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
        onDeleteFolder: ((String) async -> Void)? = nil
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
    }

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

    #if os(iOS)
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
                let useHighContrastSelectionFg = isSelected && colorScheme == .dark && contrast == .increased
                padCategoryLabel(category)
                    .foregroundStyle(useHighContrastSelectionFg ? Color.black : Color.primary)
                    .tint(useHighContrastSelectionFg ? Color.black : Color.accentColor)
                    .tag(category)
            }
            .listStyle(.sidebar)
            .frame(width: sidebarWidth)

            Divider()

            Group {
                switch selectedPadCategory ?? .account {
                case .account:
                    Form {
                        if let error = settingsModel.errorMessage ?? sessionModel.lastError {
                            Section { ErrorBannerView(message: error) }
                        }
                        accountSection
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
                    AuditScreen(viewModel: auditModel, accountID: account.id)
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

    // MARK: - Account Section

    private var accountSection: some View {
        let isAccessibility = dynamicTypeSize.isAccessibilitySize
        return Section {
            if isAccessibility {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                    AccountInitialsAvatar(email: account.email, size: 42)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(account.email)
                            .font(VaultTokens.Typography.headline)
                            .lineLimit(4)
                            .fixedSize(horizontal: false, vertical: true)
                        Text(displayHost(account.serverURL))
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(3)
                            .fixedSize(horizontal: false, vertical: true)
                            .environment(\.layoutDirection, .leftToRight)
                    }
                }
                .padding(.vertical, 2)
                .accessibilityElement(children: .combine)
            } else {
                HStack(spacing: VaultTokens.Spacing.md) {
                    AccountInitialsAvatar(email: account.email, size: 42)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(account.email)
                            .font(VaultTokens.Typography.headline)
                            .lineLimit(1)
                        Text(displayHost(account.serverURL))
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .environment(\.layoutDirection, .leftToRight)
                    }
                    Spacer()
                }
                .padding(.vertical, 2)
                .accessibilityElement(children: .combine)
            }

            let syncLayout = isAccessibility
                ? AnyLayout(VStackLayout(alignment: .leading, spacing: VaultTokens.Spacing.sm))
                : AnyLayout(HStackLayout())

            syncLayout {
                HStack(spacing: 6) {
                    Circle()
                        .fill(VaultTokens.Colors.strong)
                        .frame(width: 7, height: 7)
                    if let syncedAt = syncModel.lastSyncedAt ?? account.lastSyncedAt {
                        Text("Synced · \(syncedAt, format: .relative(presentation: .named))", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        Text("Synced", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                if !isAccessibility {
                    Spacer()
                }
                Button {
                    Task {
                        _ = try? await syncModel.sync(accountID: account.id)
                    }
                } label: {
                    if syncModel.isSyncing {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Text("Sync Now", bundle: .module)
                            .font(VaultTokens.Typography.footnote.weight(.semibold))
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(syncModel.isSyncing)
                .accessibilityLabel(Text("Sync Now", bundle: .module))
            }

            if account.isKdfBelowRecommendation {
                HStack(alignment: .top, spacing: VaultTokens.Spacing.sm) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(VaultTokens.Colors.fair)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                        Text("KDF Below Recommendation", bundle: .module)
                            .font(VaultTokens.Typography.footnote.weight(.semibold))
                        Text(
                            "Your account uses fewer than 600,000 PBKDF2 iterations. Consider upgrading to at least 600,000 iterations or Argon2id in your web vault.",
                            bundle: .module
                        )
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, VaultTokens.Spacing.xxs)
                .accessibilityElement(children: .combine)
            }
        } header: {
            Text("Account", bundle: .module)
        }
    }

    private func displayHost(_ rawURL: String) -> String {
        if let host = URL(string: rawURL)?.host, !host.isEmpty {
            return host
        }
        return rawURL
    }

    // MARK: - Custom Server Endpoints Section

    @ViewBuilder
    private func customEndpointsSection(settingsModel: SettingsViewModel) -> some View {
        @Bindable var settingsModel = settingsModel

        Section {
            TextField(
                text: $settingsModel.customIdentityURL,
                prompt: Text("Identity URL (Optional)", bundle: .module)
            ) {
                Text("Identity URL", bundle: .module)
            }
            .textContentType(.URL)
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            .keyboardType(.URL)
            #endif

            TextField(
                text: $settingsModel.customAPIURL,
                prompt: Text("API URL (Optional)", bundle: .module)
            ) {
                Text("API URL", bundle: .module)
            }
            .textContentType(.URL)
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            .keyboardType(.URL)
            #endif
        } header: {
            Text("Custom Server Endpoints", bundle: .module)
        } footer: {
            Text(
                "Optional overrides for split-host Bitwarden or self-hosted deployments. Leave blank to derive endpoints from the server URL.",
                bundle: .module
            )
        }
    }

    // MARK: - Security Section

    @ViewBuilder
    private func securitySection(settingsModel: SettingsViewModel) -> some View {
        @Bindable var settingsModel = settingsModel

        let policyChoices: [AutoLockPolicy] = {
            if AutoLockPolicy.standardPresets.contains(settingsModel.autoLockPolicy) {
                return AutoLockPolicy.standardPresets
            }
            return [settingsModel.autoLockPolicy] + AutoLockPolicy.standardPresets
        }()

        Section {
            Toggle(
                isOn: Binding(
                    get: { settingsModel.biometricEnabled },
                    set: { enabled in
                        Task {
                            if (try? await settingsModel.setBiometricEnabled(
                                enabled,
                                accountID: account.id
                            )) != nil {
                                await sessionModel.refreshAccounts()
                            }
                        }
                    }
                )
            ) {
                #if os(macOS)
                Text("Unlock with Touch ID", bundle: .module)
                #else
                Text("Unlock with Face ID", bundle: .module)
                #endif
            }
            .disabled(settingsModel.isUpdatingBiometrics)

            Picker(selection: $settingsModel.autoLockPolicy) {
                ForEach(policyChoices, id: \.self) { policy in
                    policy.labelText.tag(policy)
                }
            } label: {
                Text("Auto-Lock", bundle: .module)
            }

            Picker(selection: $settingsModel.timeoutAction) {
                ForEach(TimeoutAction.allCases, id: \.self) { action in
                    action.labelText.tag(action)
                }
            } label: {
                Text("Timeout Action", bundle: .module)
            }

            Picker(selection: $settingsModel.clipboardLifetime) {
                ForEach(ClipboardLifetime.allCases, id: \.self) { lifetime in
                    lifetime.labelText.tag(lifetime)
                }
            } label: {
                Text("Clear Clipboard", bundle: .module)
            }

            Toggle(isOn: $settingsModel.copyCodeAfterFill) {
                Text("Copy Verification Code After AutoFill", bundle: .module)
            }
        } header: {
            Text("Security", bundle: .module)
        }
    }

    // MARK: - AutoFill & Build Profile Section

    private var autoFillSection: some View {
        @Bindable var bindableSettings = settingsModel

        return Section {
            LabeledContent {
                if platformBridge.supportsSystemAutoFill {
                    StatusPillBadge(
                        text: Text("Enabled", bundle: .module),
                        systemImage: "checkmark.circle.fill",
                        tint: VaultTokens.Colors.strong
                    )
                } else {
                    StatusPillBadge(
                        text: Text("Unavailable", bundle: .module),
                        systemImage: "info.circle",
                        tint: .secondary
                    )
                }
            } label: {
                Text("System AutoFill & Passkeys", bundle: .module)
            }

            if platformBridge.supportsSystemAutoFill {
                Toggle(
                    isOn: Binding(
                        get: { settingsModel.autoFillIndependentBiometric },
                        set: { enabled in
                            Task {
                                _ = try? await settingsModel.setAutoFillIndependentBiometric(
                                    enabled,
                                    accountID: account.id
                                )
                            }
                        }
                    )
                ) {
                    Text("Independent Biometric AutoFill", bundle: .module)
                }
                .disabled(
                    settingsModel.isUpdatingAutoFillAccessMode
                        || (!settingsModel.biometricEnabled && !settingsModel.autoFillIndependentBiometric)
                )

                Toggle(isOn: $bindableSettings.autoFillConditionalPasskeyUpgrade) {
                    Text("Automatic Passkey Upgrade", bundle: .module)
                }
            }

            #if os(iOS)
            Button {
                if let url = URL(string: UIApplication.openSettingsURLString) {
                    openURL(url)
                }
            } label: {
                LabeledContent {
                    Text("System Settings", bundle: .module)
                        .foregroundStyle(.secondary)
                } label: {
                    Text("Passwords & Passkeys AutoFill", bundle: .module)
                }
            }
            #endif
        } header: {
            Text("AutoFill", bundle: .module)
        } footer: {
            if platformBridge.supportsSystemAutoFill {
                Text(
                    "Independent Biometric AutoFill lets Safari and apps unlock credentials with biometrics even when OpenVault is locked. Automatic Passkey Upgrade lets supported websites silently add a passkey right after you fill a password.",
                    bundle: .module
                )
            }
        }
    }

    // MARK: - SSH Agent Section (macOS only via platformBridge.supportsSSHAgent)

    @ViewBuilder
    private func sshAgentSection(settingsModel: SettingsViewModel) -> some View {
        let status = settingsModel.sshAgentStatus

        Section {
            Toggle(
                isOn: Binding(
                    get: { status?.isEnabled ?? false },
                    set: { enabled in
                        Task {
                            _ = try? await settingsModel.setSSHAgentEnabled(enabled)
                        }
                    }
                )
            ) {
                Text("Enable SSH Agent", bundle: .module)
            }
            .disabled(settingsModel.isUpdatingSSHAgent)

            if let status {
                Toggle(
                    isOn: Binding(
                        get: { status.useBitwardenCompatPath },
                        set: { compat in
                            Task {
                                _ = try? await settingsModel.setSSHAgentEnabled(
                                    status.isEnabled,
                                    useBitwardenCompatPath: compat
                                )
                            }
                        }
                    )
                ) {
                    Text("Use Bitwarden Compatible Socket Path", bundle: .module)
                }
                .disabled(settingsModel.isUpdatingSSHAgent)

                LabeledContent {
                    StatusPillBadge(
                        text: status.isRunning
                            ? Text("Running", bundle: .module)
                            : Text("Stopped", bundle: .module),
                        tint: status.isRunning ? VaultTokens.Colors.strong : .secondary
                    )
                } label: {
                    Text("Status", bundle: .module)
                }

                LabeledContent {
                    Text("\(status.indexedKeyCount)")
                        .monospacedDigit()
                } label: {
                    Text("Available SSH Keys", bundle: .module)
                }

                if !status.socketPath.isEmpty {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Socket Path", bundle: .module)
                                .font(VaultTokens.Typography.caption)
                                .foregroundStyle(.secondary)
                            Text(status.socketPath)
                                .font(VaultTokens.Typography.caption)
                                .monospaced()
                                .lineLimit(2)
                                .environment(\.layoutDirection, .leftToRight)
                        }
                        Spacer()
                        InlineCopyBadge(isPresented: $copiedSocketPath)
                        Button {
                            platformBridge.copyPlaintext(status.socketPath)
                            copiedSocketPath = true
                        } label: {
                            Image(systemName: "doc.on.doc")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(Text("Copy socket path", bundle: .module))
                    }
                }
            }
        } header: {
            Text("SSH Agent", bundle: .module)
        }
    }

    // MARK: - Appearance & Language Section (Appearance follows System per §1.1 #12)

    @ViewBuilder
    private func appearanceAndLanguageSection(settingsModel: SettingsViewModel) -> some View {
        @Bindable var settingsModel = settingsModel

        Section {
            Toggle(isOn: $settingsModel.showWebsiteIcons) {
                Text("Show Website Icons", bundle: .module)
            }

            Toggle(isOn: $settingsModel.showUsernamesInList) {
                Text("Show Usernames in List", bundle: .module)
            }

            #if os(macOS)
            Toggle(isOn: $settingsModel.showInMenuBar) {
                Text("Show OpenVault in Menu Bar", bundle: .module)
            }
            #endif

            Picker(selection: $settingsModel.language) {
                ForEach(AppLanguage.allCases, id: \.self) { lang in
                    lang.labelText.tag(lang)
                }
            } label: {
                Text("Language", bundle: .module)
            }
        } header: {
            Text("Display", bundle: .module)
        }
    }

    // MARK: - Vault Tools Section

    private var toolsSection: some View {
        Section {
            NavigationLink {
                SettingsFoldersScreen(
                    folders: folders,
                    onCreateFolder: onCreateFolder,
                    onRenameFolder: onRenameFolder,
                    onDeleteFolder: onDeleteFolder
                )
            } label: {
                LabeledContent {
                    Text("\(folders.count)")
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                } label: {
                    Label {
                        Text("Folders", bundle: .module)
                    } icon: {
                        Image(systemName: "folder")
                    }
                }
            }

            NavigationLink {
                TransferScreen(
                    viewModel: transferModel,
                    accountID: account.id,
                    folders: folders,
                    accountEmail: account.email,
                    itemCount: itemCount
                )
            } label: {
                Label {
                    Text("Import & Export", bundle: .module)
                } icon: {
                    Image(systemName: "arrow.up.arrow.down")
                }
            }

            NavigationLink {
                SyncStatusScreen(viewModel: syncModel, accountID: account.id)
            } label: {
                HStack {
                    Label {
                        Text("Sync Status", bundle: .module)
                    } icon: {
                        Image(systemName: "arrow.triangle.2.circlepath")
                    }
                    Spacer()
                    if syncModel.hasOutboxIssues {
                        StatusPillBadge(
                            text: Text("\(syncModel.conflictedOutbox.count)"),
                            tint: VaultTokens.Colors.weak
                        )
                        .accessibilityLabel(
                            Text("Conflicts & Sync Issues (\(syncModel.conflictedOutbox.count))", bundle: .module)
                        )
                    } else if !syncModel.pendingOutbox.isEmpty {
                        StatusPillBadge(
                            text: Text("\(syncModel.pendingOutbox.count)"),
                            tint: .secondary
                        )
                        .accessibilityLabel(
                            Text("Pending Changes (\(syncModel.pendingOutbox.count))", bundle: .module)
                        )
                    }
                }
            }

            NavigationLink {
                AuditScreen(viewModel: auditModel, accountID: account.id)
            } label: {
                Label {
                    Text("Password Health", bundle: .module)
                } icon: {
                    Image(systemName: "shield.lefthalf.filled")
                }
            }
        } header: {
            Text("Vault", bundle: .module)
        }
    }

    // MARK: - Session Section

    private var sessionSection: some View {
        Section {
            Button {
                Task {
                    await sessionModel.lock()
                }
            } label: {
                Label {
                    Text("Lock Vault Now", bundle: .module)
                } icon: {
                    Image(systemName: "lock.fill")
                }
            }

            Button(role: .destructive) {
                showSignOutConfirmation = true
            } label: {
                Label {
                    Text("Sign Out", bundle: .module)
                } icon: {
                    Image(systemName: "rectangle.portrait.and.arrow.forward")
                }
            }
        } header: {
            Text("Session", bundle: .module)
        }
    }

    private var aboutSection: some View {
        let appVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0"
        let buildNumber = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "1"
        return Section {
            HStack(spacing: VaultTokens.Spacing.md) {
                OpenVaultAppIconTile(size: 40)
                VStack(alignment: .leading, spacing: 2) {
                    Text("OpenVault")
                        .font(VaultTokens.Typography.headline)
                    Text("Version \(appVersion) (\(buildNumber))", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
            }
            .padding(.vertical, VaultTokens.Spacing.xxs)
            .accessibilityElement(children: .combine)
        } header: {
            Text("About", bundle: .module)
        }
    }
}

// MARK: - Settings Folders Management Screen (§5.7, §5.11, §6.9)

private struct SettingsFoldersScreen: View {
    let folders: [FolderSummary]
    let onCreateFolder: ((String) async -> Void)?
    let onRenameFolder: ((String, String) async -> Void)?
    let onDeleteFolder: ((String) async -> Void)?

    @State private var showCreateAlert = false
    @State private var newFolderName = ""
    @State private var renamingFolder: FolderSummary?
    @State private var renameDraft = ""
    @State private var pendingDeleteFolder: FolderSummary?

    var body: some View {
        List {
            if folders.isEmpty {
                ContentUnavailableView {
                    Label {
                        Text("No Folders", bundle: .module)
                    } icon: {
                        Image(systemName: "folder")
                    }
                } description: {
                    Text("Create a folder to organize your vault items.", bundle: .module)
                }
            } else {
                ForEach(folders) { folder in
                    HStack {
                        Label(folder.name, systemImage: "folder")
                        Spacer()
                        Text("\(folder.itemCount)")
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                            .accessibilityLabel(Text("\(folder.itemCount) items", bundle: .module))
                    }
                    .accessibilityElement(children: .combine)
                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                        if onDeleteFolder != nil {
                            Button(role: .destructive) {
                                if folder.itemCount == 0 {
                                    Task { await onDeleteFolder?(folder.id) }
                                } else {
                                    pendingDeleteFolder = folder
                                }
                            } label: {
                                Label { Text("Delete", bundle: .module) } icon: { Image(systemName: "trash") }
                            }
                        }
                        if onRenameFolder != nil {
                            Button {
                                renamingFolder = folder
                                renameDraft = folder.name
                            } label: {
                                Label { Text("Rename", bundle: .module) } icon: { Image(systemName: "pencil") }
                            }
                            .tint(.accentColor)
                        }
                    }
                    .contextMenu {
                        if onRenameFolder != nil {
                            Button {
                                renamingFolder = folder
                                renameDraft = folder.name
                            } label: {
                                Label { Text("Rename", bundle: .module) } icon: { Image(systemName: "pencil") }
                            }
                        }
                        if onDeleteFolder != nil {
                            Button(role: .destructive) {
                                if folder.itemCount == 0 {
                                    Task { await onDeleteFolder?(folder.id) }
                                } else {
                                    pendingDeleteFolder = folder
                                }
                            } label: {
                                Label { Text("Delete", bundle: .module) } icon: { Image(systemName: "trash") }
                            }
                        }
                    }
                }
            }
        }
        #if os(iOS)
        .listStyle(.insetGrouped)
        #else
        .listStyle(.inset)
        #endif
        .navigationTitle(Text("Folders", bundle: .module))
        .toolbar {
            if onCreateFolder != nil {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        newFolderName = ""
                        showCreateAlert = true
                    } label: {
                        Image(systemName: "plus")
                    }
                    .accessibilityLabel(Text("New Folder", bundle: .module))
                }
            }
        }
        .alert(Text("New Folder", bundle: .module), isPresented: $showCreateAlert) {
            TextField(text: $newFolderName) {
                Text("Folder name", bundle: .module)
            }
            .onSubmit {
                let trimmed = newFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else { return }
                newFolderName = ""
                showCreateAlert = false
                Task { await onCreateFolder?(trimmed) }
            }
            Button(role: .cancel) { newFolderName = "" } label: { Text("Cancel", bundle: .module) }
            Button {
                let trimmed = newFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else { return }
                newFolderName = ""
                Task { await onCreateFolder?(trimmed) }
            } label: {
                Text("Save", bundle: .module)
            }
            .disabled(newFolderName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
        .alert(
            Text("Rename Folder", bundle: .module),
            isPresented: Binding(
                get: { renamingFolder != nil },
                set: { if !$0 { renamingFolder = nil } }
            )
        ) {
            TextField(text: $renameDraft) {
                Text("Folder name", bundle: .module)
            }
            .onSubmit {
                let trimmed = renameDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                guard let folder = renamingFolder, !trimmed.isEmpty else { return }
                renamingFolder = nil
                Task { await onRenameFolder?(folder.id, trimmed) }
            }
            Button(role: .cancel) { renamingFolder = nil } label: { Text("Cancel", bundle: .module) }
            Button {
                let trimmed = renameDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                guard let folder = renamingFolder, !trimmed.isEmpty else { return }
                renamingFolder = nil
                Task { await onRenameFolder?(folder.id, trimmed) }
            } label: {
                Text("Save", bundle: .module)
            }
            .disabled(renameDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
        .alert(
            Text("Delete \"\(pendingDeleteFolder?.name ?? "")\"?", bundle: .module),
            isPresented: Binding(
                get: { pendingDeleteFolder != nil },
                set: { if !$0 { pendingDeleteFolder = nil } }
            )
        ) {
            Button(role: .cancel) { pendingDeleteFolder = nil } label: { Text("Cancel", bundle: .module) }
            Button(role: .destructive) {
                guard let folder = pendingDeleteFolder else { return }
                pendingDeleteFolder = nil
                Task { await onDeleteFolder?(folder.id) }
            } label: {
                Text("Delete", bundle: .module)
            }
        } message: {
            Text(
                "The \(pendingDeleteFolder?.itemCount ?? 0) items in this folder will not be deleted and will move to Unfiled.",
                bundle: .module
            )
        }
    }
}
