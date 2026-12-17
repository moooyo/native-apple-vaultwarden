import SwiftUI
import VaultBase
import VaultCore

/// Unified cross-platform Store-First Settings screen backed directly by `VaultStore`.
public struct SettingsScreen: View {
    @Bindable private var store: VaultStore
    private let onLockVault: (() -> Void)?

    @State private var showSignOutConfirmation = false
    @State private var showHomelabNetworkSheet = false
    @State private var copiedSocketPath = false
    @State private var copySocketTask: Task<Void, Never>?
    @State private var isUpdatingBiometrics = false
    @State private var isUpdatingSSH = false

    public init(store: VaultStore, onLockVault: (() -> Void)? = nil) {
        self.store = store
        self.onLockVault = onLockVault
    }

    public var body: some View {
        Form {
            if let account = store.activeAccount {
                accountSection(account)
            }
            securitySection
            autoFillSection
            #if os(macOS)
            sshAgentSection
            #endif
            displaySection
            if store.isUnlocked {
                foldersSection
                sessionSection
            }
        }
        .formStyle(.grouped)
        .navigationTitle(Text("Settings", bundle: .module))
        .sheet(isPresented: $showHomelabNetworkSheet) {
            HomelabNetworkSheet(store: store, onDismiss: { showHomelabNetworkSheet = false })
        }
        .confirmationDialog(Text("Sign Out of OpenVault?", bundle: .module), isPresented: $showSignOutConfirmation, titleVisibility: .visible) {
            Button(role: .destructive) { Task { await store.signOut() } } label: {
                Text("Sign Out", bundle: .module)
            }
            Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
        }
    }

    private func accountSection(_ account: AccountInfo) -> some View {
        Section {
            HStack(spacing: VaultTokens.Spacing.md) {
                AccountInitialsAvatar(email: account.email, size: 36)
                VStack(alignment: .leading, spacing: 2) {
                    Text(account.email).font(VaultTokens.Typography.headline)
                    Text(account.serverURL).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                }
            }

            if store.isUnlocked {
                LabeledContent {
                    Text("\(store.allItems.count)").foregroundStyle(.secondary)
                } label: { Text("Vault Items", bundle: .module) }

                Button { showHomelabNetworkSheet = true } label: {
                    Label { Text("Homelab Networking", bundle: .module) } icon: { Image(systemName: "network.badge.shield.half.filled") }
                }
            }
        } header: { Text("Account", bundle: .module) }
    }

    private var securitySection: some View {
        Section {
            if store.isUnlocked {
                Toggle(isOn: Binding(
                    get: { store.biometricAvailable },
                    set: { enabled in
                        isUpdatingBiometrics = true
                        Task {
                            await store.setBiometricUnlock(enabled)
                            isUpdatingBiometrics = false
                        }
                    }
                )) {
                    VaultBiometryDisplay().unlockTitle
                }
                .disabled(isUpdatingBiometrics)
            }

            Picker(selection: Binding(
                get: { store.policy.autoLockPolicy },
                set: { next in Task { await store.updatePolicy { $0.autoLockPolicy = next } } }
            )) {
                ForEach(AutoLockPolicy.standardPresets, id: \.self) { preset in preset.labelText.tag(preset) }
            } label: { Text("Auto-Lock", bundle: .module) }

            Picker(selection: Binding(
                get: { store.policy.timeoutAction },
                set: { next in Task { await store.updatePolicy { $0.timeoutAction = next } } }
            )) {
                ForEach(TimeoutAction.allCases, id: \.self) { a in a.labelText.tag(a) }
            } label: { Text("Timeout Action", bundle: .module) }

            Toggle(isOn: Binding(
                get: { store.policy.lockOnSleep || store.policy.lockOnScreenLock },
                set: { next in Task { await store.updatePolicy { $0.lockOnSleep = next; $0.lockOnScreenLock = next } } }
            )) {
                Text("Lock on Sleep / Screen Lock", bundle: .module)
            }

            Picker(selection: Binding(
                get: { store.policy.clipboardClearSeconds },
                set: { next in Task { await store.updatePolicy { $0.clipboardClearSeconds = next } } }
            )) {
                Text("Never", bundle: .module).tag(0)
                Text("10 seconds", bundle: .module).tag(10)
                Text("30 seconds", bundle: .module).tag(30)
                Text("1 minute", bundle: .module).tag(60)
                Text("2 minutes", bundle: .module).tag(120)
                Text("5 minutes", bundle: .module).tag(300)
            } label: { Text("Clear Clipboard", bundle: .module) }

            Picker(selection: Binding(
                get: { store.policy.syncIntervalSeconds },
                set: { next in Task { await store.updatePolicy { $0.syncIntervalSeconds = next } } }
            )) {
                Text("1 minute", bundle: .module).tag(60)
                Text("5 minutes", bundle: .module).tag(300)
                Text("15 minutes", bundle: .module).tag(900)
                Text("30 minutes", bundle: .module).tag(1800)
            } label: { Text("Background Sync", bundle: .module) }

            #if os(macOS)
            Toggle(isOn: Binding(
                get: { store.policy.globalLockHotKeyEnabled },
                set: { next in Task { await store.updatePolicy { $0.globalLockHotKeyEnabled = next } } }
            )) {
                Text("Global Lock Shortcut (⇧⌘L)", bundle: .module)
            }
            #endif
        } header: { Text("Security", bundle: .module) }
    }

    private var autoFillSection: some View {
        Section {
            Toggle(isOn: Binding(
                get: { store.policy.autoCopyTOTPOnFill },
                set: { next in Task { await store.updatePolicy { $0.autoCopyTOTPOnFill = next } } }
            )) {
                Text("Copy Verification Code After AutoFill", bundle: .module)
            }
        } header: { Text("AutoFill & Passkeys", bundle: .module) }
    }

    #if os(macOS)
    private var sshAgentSection: some View {
        let status = store.sshAgentStatus
        return Section {
            Toggle(isOn: Binding(
                get: { status.enabled },
                set: { enabled in
                    isUpdatingSSH = true
                    Task {
                        await store.setSSHAgentEnabled(enabled)
                        isUpdatingSSH = false
                    }
                }
            )) {
                Text("Enable SSH Agent", bundle: .module)
            }
            .disabled(isUpdatingSSH)

            Picker(selection: Binding(
                get: { store.policy.sshApprovalPolicy },
                set: { next in Task { await store.setSSHApprovalPolicy(next) } }
            )) {
                Text("Ask every time", bundle: .module).tag(SSHApprovalPolicyPreference.askEveryTime)
                Text("Cache for 15 minutes", bundle: .module).tag(SSHApprovalPolicyPreference.cache15Minutes)
                Text("Until vault locks", bundle: .module).tag(SSHApprovalPolicyPreference.untilVaultLocks)
            } label: { Text("Approval Policy", bundle: .module) }
            .disabled(!status.enabled || isUpdatingSSH)

            LabeledContent { Text("\(status.identityCount)").foregroundStyle(.secondary) } label: {
                Text("Available SSH Keys", bundle: .module)
            }

            if let sshError = status.errorMessage, !sshError.isEmpty {
                ErrorBannerView(message: sshError, isInline: true)
            }

            if !status.socketPath.isEmpty {
                HStack {
                    Text(status.socketPath)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer()
                    Button {
                        VaultClipboard.shared.copyPlaintext(status.socketPath)
                        copiedSocketPath = true
                        copySocketTask?.cancel()
                        copySocketTask = Task {
                            try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
                            guard !Task.isCancelled else { return }
                            copiedSocketPath = false
                        }
                    } label: {
                        Text(copiedSocketPath ? "Copied" : "Copy Path", bundle: .module)
                            .font(VaultTokens.Typography.caption)
                    }
                }
            }

            Button { Task { await store.engine.clearSSHApprovals() } } label: {
                Text("Clear Cached Approvals", bundle: .module)
            }
            .disabled(!status.running)
        } header: { Text("SSH Agent", bundle: .module) } footer: {
            Text("Supports Ed25519 and ECDSA keys. Add `IdentityAgent \"\(status.socketPath)\"` to `~/.ssh/config`.", bundle: .module)
        }
    }
    #endif

    private var displaySection: some View {
        Section {
            Picker(selection: Binding(
                get: { store.policy.appearanceMode },
                set: { next in Task { await store.updatePolicy { $0.appearanceMode = next } } }
            )) {
                Text("System", bundle: .module).tag(VaultAppearanceMode.system)
                Text("Light", bundle: .module).tag(VaultAppearanceMode.light)
                Text("Dark", bundle: .module).tag(VaultAppearanceMode.dark)
            } label: { Text("Appearance", bundle: .module) }

            Toggle(isOn: Binding(
                get: { store.policy.showUsernamesInList },
                set: { next in Task { await store.updatePolicy { $0.showUsernamesInList = next } } }
            )) {
                Text("Show Usernames in List", bundle: .module)
            }

            #if os(macOS)
            Toggle(isOn: Binding(
                get: { store.policy.showInMenuBar },
                set: { next in Task { await store.updatePolicy { $0.showInMenuBar = next } } }
            )) {
                Text("Show in Menu Bar", bundle: .module)
            }
            #endif
        } header: { Text("Display", bundle: .module) }
    }

    private var foldersSection: some View {
        Section {
            ForEach(store.folders) { folder in
                LabeledContent {
                    HStack {
                        Text(folder.itemCount, format: .number).monospacedDigit()
                        Menu {
                            Button { store.beginRenameFolder(folder) } label: {
                                Label { Text("Rename Folder", bundle: .module) } icon: { Image(systemName: "pencil") }
                            }
                            Button(role: .destructive) { store.beginDeleteFolder(folder) } label: {
                                Label { Text("Delete Folder", bundle: .module) } icon: { Image(systemName: "trash") }
                            }
                        } label: {
                            Label { Text("Folder Actions", bundle: .module) } icon: { Image(systemName: "ellipsis") }
                                .labelStyle(.iconOnly)
                                #if os(iOS)
                                .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                                .contentShape(Rectangle())
                                #endif
                        }
                        #if os(macOS)
                        .menuStyle(.borderlessButton)
                        #endif
                    }
                } label: {
                    Label(folder.name, systemImage: "folder")
                }
            }
            Button { store.beginCreateFolder() } label: {
                Label { Text("New Folder", bundle: .module) } icon: { Image(systemName: "folder.badge.plus") }
            }
        } header: { Text("Folders", bundle: .module) }
    }

    private var sessionSection: some View {
        Section {
            NavigationLink {
                SyncStatusScreen(store: store)
            } label: {
                Label { Text("Sync Status", bundle: .module) } icon: { Image(systemName: "arrow.triangle.2.circlepath") }
            }

            if let onLockVault {
                Button(action: onLockVault) {
                    Label { Text("Lock Vault Now", bundle: .module) } icon: { Image(systemName: "lock.fill") }
                }
            }

            Button(role: .destructive) { showSignOutConfirmation = true } label: {
                Label { Text("Sign Out", bundle: .module) } icon: { Image(systemName: "rectangle.portrait.and.arrow.right") }
            }
        } header: { Text("Session", bundle: .module) }
    }
}
