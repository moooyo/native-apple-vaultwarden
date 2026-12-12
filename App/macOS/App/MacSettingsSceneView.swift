import AppKit
import AuthenticationServices
import SwiftUI
import VaultCoreAPI
import VaultDesignSystem
import VaultProtocol
import VaultSharedUI
import VaultViewModels

// MARK: - Tabbed macOS Settings Window (⌘, — 6 Panes §7.11)

struct MacSettingsSceneView: View {
    @Bindable var appState: MacAppState
    @State private var showSignOutConfirmation = false
    @State private var copiedSocketPath = false
    @State private var isAutoFillEnabledInSystem: Bool?
    @State private var isRefreshingAutoFillIndex = false

    var body: some View {
        Group {
            if let account = appState.sessionModel.activeAccount {
                TabView {
                    generalPane
                        .tabItem {
                            Label("General", systemImage: "gearshape")
                        }

                    accountPane(account: account)
                        .tabItem {
                            Label("Account", systemImage: "person.crop.circle")
                        }

                    securityPane(account: account)
                        .tabItem {
                            Label("Security", systemImage: "lock.shield")
                        }

                    syncPane(account: account)
                        .tabItem {
                            Label("Sync", systemImage: "arrow.triangle.2.circlepath")
                        }

                    sshPane
                        .tabItem {
                            Label("SSH", systemImage: "terminal")
                        }

                    autoFillPane
                        .tabItem {
                            Label("AutoFill", systemImage: "key.fill")
                        }
                }
                .frame(width: 720, height: 430)
                .task(id: account.id) {
                    await appState.settingsModel.loadStatus(for: account)
                    await appState.syncModel.loadOutbox(accountID: account.id)
                }
                .alert("Sign Out of OpenVault?", isPresented: $showSignOutConfirmation) {
                    Button("Cancel", role: .cancel) {}
                    Button("Sign Out", role: .destructive) {
                        Task {
                            await appState.sessionModel.signOut(accountID: account.id)
                        }
                    }
                } message: {
                    Text("Signing out removes the locally cached vault and encryption keys for \(account.email) from this Mac.")
                }
            } else {
                signedOutSettingsPane
                    .frame(width: 560, height: 320)
            }
        }
        .background(
            MacSettingsWindowConfigurator()
                .allowsHitTesting(false)
        )
    }

    private var signedOutSettingsPane: some View {
        @Bindable var settings = appState.settingsModel
        return Form {
            customServerEndpointsSection

            Section("General") {
                Picker("Language", selection: $settings.language) {
                    Text("System").tag(AppLanguage.system)
                    Text("English").tag(AppLanguage.english)
                    Text("简体中文").tag(AppLanguage.simplifiedChinese)
                }
            }
        }
        .formStyle(.grouped)
    }

    private var customServerEndpointsSection: some View {
        @Bindable var settings = appState.settingsModel
        return Section {
            TextField(
                "Identity URL",
                text: $settings.customIdentityURL,
                prompt: Text("Identity URL (Optional)")
            )
            .textContentType(.URL)
            .autocorrectionDisabled()

            TextField(
                "API URL",
                text: $settings.customAPIURL,
                prompt: Text("API URL (Optional)")
            )
            .textContentType(.URL)
            .autocorrectionDisabled()
        } header: {
            Text("Custom Server Endpoints")
        } footer: {
            Text("Optional overrides for split-host Bitwarden or self-hosted deployments. Leave blank to derive endpoints from the server URL.")
        }
    }

    private var generalPane: some View {
        @Bindable var settings = appState.settingsModel
        return Form {
            Section {
                Toggle("Show OpenVault in Menu Bar", isOn: $settings.showInMenuBar)

                Picker("Clear Clipboard", selection: $settings.clipboardLifetime) {
                    ForEach(ClipboardLifetime.allCases, id: \.self) { lifetime in
                        Text(clipboardLabel(lifetime)).tag(lifetime)
                    }
                }

                Toggle("Show Website Icons", isOn: $settings.showWebsiteIcons)
                Toggle("Show Usernames in List", isOn: $settings.showUsernamesInList)

                Picker("Language", selection: $settings.language) {
                    Text("System").tag(AppLanguage.system)
                    Text("English").tag(AppLanguage.english)
                    Text("简体中文").tag(AppLanguage.simplifiedChinese)
                }
            }
        }
        .formStyle(.grouped)
    }

    private func accountPane(account: AccountInfo) -> some View {
        Form {
            Section {
                HStack(spacing: 12) {
                    AccountInitialsAvatar(email: account.email, size: 40)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(account.email)
                            .font(.system(size: 13, weight: .semibold))
                        Text(account.serverURL)
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .padding(.vertical, 4)

                LabeledContent("Key Derivation") {
                    Text(account.kdfType == .argon2id ? "Argon2id" : "PBKDF2-SHA256 (\(account.kdfIterations))")
                        .foregroundStyle(.secondary)
                }
            }

            customServerEndpointsSection

            Section {
                HStack {
                    Spacer()
                    Button("Sign Out…", role: .destructive) {
                        showSignOutConfirmation = true
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    private func securityPane(account: AccountInfo) -> some View {
        @Bindable var settings = appState.settingsModel
        let presets: [AutoLockPolicy] = [
            .immediately, .minutes(1), .minutes(5), .minutes(15), .minutes(60), .onSleep, .never
        ]

        return Form {
            Section {
                Toggle(
                    "Unlock with Touch ID",
                    isOn: Binding(
                        get: { settings.biometricEnabled },
                        set: { enabled in
                            Task {
                                if (try? await settings.setBiometricEnabled(enabled, accountID: account.id)) != nil {
                                    await appState.sessionModel.refreshAccounts()
                                }
                            }
                        }
                    )
                )
                .disabled(settings.isUpdatingBiometrics)

                Picker("Auto-Lock", selection: $settings.autoLockPolicy) {
                    ForEach(presets, id: \.self) { policy in
                        Text(autoLockLabel(policy)).tag(policy)
                    }
                }

                Toggle("Lock Immediately on Sleep or Screen Lock", isOn: $settings.lockOnSleepOrScreenLock)
            }
        }
        .formStyle(.grouped)
    }

    private func syncPane(account: AccountInfo) -> some View {
        Form {
            Section {
                HStack(spacing: 8) {
                    Circle()
                        .fill(VaultTokens.Colors.strong)
                        .frame(width: 7, height: 7)
                    if let syncedAt = appState.syncModel.lastSyncedAt ?? account.lastSyncedAt {
                        Text("Synced \(syncedAt, style: .relative)")
                    } else {
                        Text("Synced")
                    }
                    Spacer()
                    Button {
                        appState.triggerSync()
                    } label: {
                        if appState.syncModel.isSyncing {
                            ProgressView().controlSize(.small)
                        } else {
                            Text("Sync Now")
                        }
                    }
                    .disabled(appState.syncModel.isSyncing)
                    .accessibilityLabel("Sync Now")
                }

                if appState.syncModel.hasOutboxIssues {
                    LabeledContent("Pending Conflicts") {
                        Text("\(appState.syncModel.conflictedOutbox.count)")
                            .foregroundStyle(VaultTokens.Colors.weak)
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    private var sshPane: some View {
        @Bindable var settings = appState.settingsModel
        let status = settings.sshAgentStatus
        return Form {
            Section {
                Toggle(
                    "Enable SSH Agent",
                    isOn: Binding(
                        get: { status?.isEnabled ?? false },
                        set: { enabled in
                            Task {
                                _ = try? await settings.setSSHAgentEnabled(enabled)
                            }
                        }
                    )
                )
                .disabled(settings.isUpdatingSSHAgent)

                Picker("Before using key", selection: $settings.sshApprovalPolicy) {
                    Text("Ask every time").tag(SSHApprovalPolicy.askEveryTime)
                    Text("Cache for 15 minutes").tag(SSHApprovalPolicy.cache15Minutes)
                    Text("Until vault locks").tag(SSHApprovalPolicy.untilVaultLocks)
                }

                if let status {
                    Toggle(
                        "Use Bitwarden Compatible Socket Path",
                        isOn: Binding(
                            get: { status.useBitwardenCompatPath },
                            set: { compat in
                                Task {
                                    _ = try? await settings.setSSHAgentEnabled(
                                        status.isEnabled,
                                        useBitwardenCompatPath: compat
                                    )
                                }
                            }
                        )
                    )
                    .disabled(settings.isUpdatingSSHAgent)

                    if !status.socketPath.isEmpty {
                        HStack {
                            Text("export SSH_AUTH_SOCK=\(status.socketPath)")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                                .environment(\.layoutDirection, .leftToRight)
                            Spacer()
                            InlineCopyBadge(isPresented: $copiedSocketPath)
                            Button {
                                appState.platformBridge.copyPlaintext("export SSH_AUTH_SOCK=\"\(status.socketPath)\"")
                                copiedSocketPath = true
                            } label: {
                                Image(systemName: "doc.on.doc")
                            }
                            .buttonStyle(.borderless)
                            .help("Copy export command")
                            .accessibilityLabel("Copy export command")
                        }
                    }
                }
            } footer: {
                if let status {
                    Text("\(status.indexedKeyCount) SSH key(s) loaded.")
                }
            }
        }
        .formStyle(.grouped)
    }

    private var autoFillPane: some View {
        @Bindable var settings = appState.settingsModel

        return Form {
            Section {
                LabeledContent("Passwords & Passkeys AutoFill") {
                    if !appState.platformBridge.supportsSystemAutoFill {
                        Text("Local Build")
                            .foregroundStyle(.secondary)
                    } else if isAutoFillEnabledInSystem == true {
                        Text("Enabled")
                            .foregroundStyle(VaultTokens.Colors.strong)
                    } else if isAutoFillEnabledInSystem == false {
                        Text("Disabled in System Settings")
                            .foregroundStyle(.secondary)
                    } else {
                        Text("Checking…")
                            .foregroundStyle(.secondary)
                    }
                }

                HStack(spacing: 10) {
                    Button("Open System Settings…") {
                        if let url = URL(string: "x-apple.systempreferences:com.apple.Passwords-Settings.extension"),
                           NSWorkspace.shared.open(url) {
                            return
                        }
                        if let fallback = URL(string: "x-apple.systempreferences:") {
                            NSWorkspace.shared.open(fallback)
                        }
                    }

                    if appState.platformBridge.supportsSystemAutoFill,
                       case .unlocked(let account) = appState.sessionModel.phase {
                        Button {
                            Task {
                                isRefreshingAutoFillIndex = true
                                defer { isRefreshingAutoFillIndex = false }
                                _ = try? await appState.syncModel.sync(accountID: account.id, forceFullSync: true)
                                await refreshAutoFillStoreState(autoRepublishIfNewlyEnabled: false)
                            }
                        } label: {
                            if isRefreshingAutoFillIndex {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Text("Refresh AutoFill Index")
                            }
                        }
                        .disabled(isRefreshingAutoFillIndex || appState.syncModel.isSyncing)
                    }
                }
            } footer: {
                Text("Choose OpenVault in System Settings › General › AutoFill & Passwords.")
            }

            if appState.platformBridge.supportsSystemAutoFill {
                Section {
                    Toggle(
                        "Independent Biometric AutoFill",
                        isOn: Binding(
                            get: { appState.settingsModel.autoFillIndependentBiometric },
                            set: { enabled in
                                let accountID: String?
                                if case .unlocked(let account) = appState.sessionModel.phase {
                                    accountID = account.id
                                } else {
                                    accountID = appState.sessionModel.activeAccount?.id
                                }
                                Task {
                                    _ = try? await appState.settingsModel.setAutoFillIndependentBiometric(
                                        enabled,
                                        accountID: accountID
                                    )
                                }
                            }
                        )
                    )
                    .disabled(
                        appState.settingsModel.isUpdatingAutoFillAccessMode
                            || (!appState.settingsModel.biometricEnabled
                                && !appState.settingsModel.autoFillIndependentBiometric)
                    )

                    Toggle(
                        "Automatic Passkey Upgrade",
                        isOn: $settings.autoFillConditionalPasskeyUpgrade
                    )
                } header: {
                    Text("AutoFill Behavior")
                } footer: {
                    Text(
                        "Independent Biometric AutoFill lets Safari and apps unlock credentials with Touch ID even when OpenVault is locked or closed. Automatic Passkey Upgrade lets supported websites silently add a passkey right after you fill a password."
                    )
                }
            }
        }
        .formStyle(.grouped)
        .task {
            await refreshAutoFillStoreState(autoRepublishIfNewlyEnabled: false)
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            Task {
                await refreshAutoFillStoreState(autoRepublishIfNewlyEnabled: true)
            }
        }
    }

    private func refreshAutoFillStoreState(autoRepublishIfNewlyEnabled: Bool) async {
        guard appState.platformBridge.supportsSystemAutoFill else {
            isAutoFillEnabledInSystem = false
            return
        }
        let previouslyEnabled = isAutoFillEnabledInSystem
        let state = await ASCredentialIdentityStore.shared.state()
        isAutoFillEnabledInSystem = state.isEnabled
        if autoRepublishIfNewlyEnabled,
           previouslyEnabled == false,
           state.isEnabled,
           case .unlocked(let account) = appState.sessionModel.phase {
            _ = try? await appState.syncModel.sync(accountID: account.id, forceFullSync: true)
        }
    }

    private func clipboardLabel(_ lifetime: ClipboardLifetime) -> LocalizedStringKey {
        switch lifetime {
        case .tenSeconds: "10 seconds"
        case .twentySeconds: "20 seconds"
        case .thirtySeconds: "30 seconds"
        case .oneMinute: "1 minute"
        case .twoMinutes: "2 minutes"
        case .fiveMinutes: "5 minutes"
        case .never: "Never"
        }
    }

    private func autoLockLabel(_ policy: AutoLockPolicy) -> LocalizedStringKey {
        switch policy {
        case .immediately: "Immediately"
        case .minutes(1): "1 minute"
        case .minutes(60): "1 hour"
        case .minutes(let m): "\(m) minutes"
        case .onSystemIdle(let m): "Idle (\(m) min)"
        case .onSleep: "On System Sleep"
        case .onScreenLock: "On Screen Lock"
        case .onRestart: "On App Restart"
        case .never: "Never"
        }
    }
}
