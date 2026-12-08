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

    private let settingsModel: SettingsViewModel
    private let syncModel: SyncStatusViewModel
    private let auditModel: AuditViewModel
    private let transferModel: TransferViewModel
    private let sessionModel: AppSessionViewModel
    private let account: AccountInfo
    private let folders: [FolderSummary]

    @State private var showSignOutConfirmation = false
    @State private var copiedSocketPath = false

    public init(
        settingsModel: SettingsViewModel,
        syncModel: SyncStatusViewModel,
        auditModel: AuditViewModel,
        transferModel: TransferViewModel,
        sessionModel: AppSessionViewModel,
        account: AccountInfo,
        folders: [FolderSummary]
    ) {
        self.settingsModel = settingsModel
        self.syncModel = syncModel
        self.auditModel = auditModel
        self.transferModel = transferModel
        self.sessionModel = sessionModel
        self.account = account
        self.folders = folders
    }

    public var body: some View {
        @Bindable var settingsModel = settingsModel

        Form {
            if let error = settingsModel.errorMessage ?? sessionModel.lastError {
                Section {
                    ErrorBannerView(message: error)
                }
            }

            accountSection
            if sessionModel.accounts.count > 1 {
                multiAccountSection
            }
            securitySection(settingsModel: settingsModel)
            autoFillSection
            if platformBridge.supportsSSHAgent {
                sshAgentSection(settingsModel: settingsModel)
            }
            appearanceAndLanguageSection(settingsModel: settingsModel)
            toolsSection
            sessionSection
        }
        .formStyle(.grouped)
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

    // MARK: - Account & KDF Section

    private var accountSection: some View {
        Section {
            LabeledContent {
                Text(account.email)
                    .foregroundStyle(.primary)
            } label: {
                Text("Email", bundle: .module)
            }

            LabeledContent {
                Text(account.serverURL)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            } label: {
                Text("Server", bundle: .module)
            }

            LabeledContent {
                Text(kdfSummary)
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(.secondary)
            } label: {
                Text("Key Derivation", bundle: .module)
            }

            if let syncedAt = account.lastSyncedAt {
                LabeledContent {
                    Text(syncedAt, format: .dateTime.month().day().hour().minute())
                        .foregroundStyle(.secondary)
                } label: {
                    Text("Last Synced", bundle: .module)
                }
            }

            if account.isKdfBelowRecommendation {
                HStack(alignment: .top, spacing: VaultTokens.Spacing.sm) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(VaultTokens.Colors.fair)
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
            }
        } header: {
            Text("Account", bundle: .module)
        }
    }

    private var kdfSummary: String {
        switch account.kdfType {
        case .pbkdf2:
            return "\(account.kdfType.displayName) (\(account.kdfIterations))"
        case .argon2id:
            let mem = account.kdfMemory ?? 64
            let par = account.kdfParallelism ?? 4
            return "\(account.kdfType.displayName) (\(account.kdfIterations), \(mem) MB, p=\(par))"
        }
    }

    // MARK: - Multi-Account Switcher

    private var multiAccountSection: some View {
        Section {
            ForEach(sessionModel.accounts) { item in
                Button {
                    if item.id != account.id {
                        Task {
                            await sessionModel.switchAccount(item.id)
                        }
                    }
                } label: {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.email)
                                .font(VaultTokens.Typography.body)
                                .foregroundStyle(.primary)
                            Text(item.serverURL)
                                .font(VaultTokens.Typography.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }

                        Spacer()

                        if item.id == account.id {
                            Image(systemName: "checkmark")
                                .foregroundStyle(Color.accentColor)
                        } else if !item.isUnlocked {
                            Image(systemName: "lock.fill")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .buttonStyle(.plain)
            }
        } header: {
            Text("Accounts", bundle: .module)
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
                            _ = try? await settingsModel.setBiometricEnabled(
                                enabled,
                                accountID: account.id
                            )
                        }
                    }
                )
            ) {
                Text("Unlock with Biometrics", bundle: .module)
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
        Section {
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

            LabeledContent {
                StatusPillBadge(
                    text: platformBridge.runtimeProfile.labelText,
                    systemImage: platformBridge.runtimeProfile == .signed ? "checkmark.seal.fill" : "wrench.and.screwdriver.fill",
                    tint: platformBridge.runtimeProfile == .signed ? VaultTokens.Colors.good : VaultTokens.Colors.fair
                )
            } label: {
                Text("Build Profile", bundle: .module)
            }
        } header: {
            Text("AutoFill", bundle: .module)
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

    // MARK: - Appearance & Language Section

    @ViewBuilder
    private func appearanceAndLanguageSection(settingsModel: SettingsViewModel) -> some View {
        @Bindable var settingsModel = settingsModel

        Section {
            Picker(selection: $settingsModel.appearance) {
                ForEach(AppAppearance.allCases, id: \.self) { mode in
                    mode.labelText.tag(mode)
                }
            } label: {
                Text("Appearance", bundle: .module)
            }

            Picker(selection: $settingsModel.language) {
                ForEach(AppLanguage.allCases, id: \.self) { lang in
                    lang.labelText.tag(lang)
                }
            } label: {
                Text("Language", bundle: .module)
            }

            Toggle(isOn: $settingsModel.showWebsiteIcons) {
                Text("Show Website Icons", bundle: .module)
            }
        } header: {
            Text("Appearance & Language", bundle: .module)
        }
    }

    // MARK: - Vault Tools Section

    private var toolsSection: some View {
        Section {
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
                    } else if !syncModel.pendingOutbox.isEmpty {
                        StatusPillBadge(
                            text: Text("\(syncModel.pendingOutbox.count)"),
                            tint: .secondary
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

            NavigationLink {
                TransferScreen(
                    viewModel: transferModel,
                    accountID: account.id,
                    folders: folders
                )
            } label: {
                Label {
                    Text("Import & Export", bundle: .module)
                } icon: {
                    Image(systemName: "arrow.up.arrow.down")
                }
            }
        } header: {
            Text("Vault Tools", bundle: .module)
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
                    Image(systemName: "rectangle.portrait.and.arrow.right")
                }
            }
        } header: {
            Text("Session", bundle: .module)
        }
    }
}
