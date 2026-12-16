import SwiftUI
import VaultCore
import VaultPrimitives

/// Unified cross-platform Settings screen (Account, Security, AutoFill, SSH Agent, Display, Folders, Sync).
public struct SettingsScreen: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.locale) private var locale

    private let settingsModel: SettingsViewModel
    private let syncModel: SyncStatusViewModel
    private let store: VaultStore
    private let account: AccountInfo
    private let folders: [FolderSummary]
    private let itemCount: Int?
    private let onCreateFolder: ((String) async -> Void)?
    private let onRenameFolder: ((String, String) async -> Void)?
    private let onDeleteFolder: ((String) async -> Void)?
    private let onAddAccount: (() -> Void)?
    private let onLockVault: (() -> Void)?

    @State private var showSignOutConfirmation = false
    @State private var showHomelabNetworkSheet = false
    @State private var isSwitchingAccount = false
    @State private var copiedSocketPath = false
    @State private var newFolderName = ""
    @State private var isCreatingFolder = false
    @State private var renamingFolder: FolderSummary?
    @State private var renameDraft = ""
    @State private var deletingFolder: FolderSummary?

    public init(
        settingsModel: SettingsViewModel,
        syncModel: SyncStatusViewModel,
        store: VaultStore,
        account: AccountInfo,
        folders: [FolderSummary],
        itemCount: Int? = nil,
        onCreateFolder: ((String) async -> Void)? = nil,
        onRenameFolder: ((String, String) async -> Void)? = nil,
        onDeleteFolder: ((String) async -> Void)? = nil,
        onAddAccount: (() -> Void)? = nil,
        onLockVault: (() -> Void)? = nil
    ) {
        self.settingsModel = settingsModel
        self.syncModel = syncModel
        self.store = store
        self.account = account
        self.folders = folders
        self.itemCount = itemCount
        self.onCreateFolder = onCreateFolder
        self.onRenameFolder = onRenameFolder
        self.onDeleteFolder = onDeleteFolder
        self.onAddAccount = onAddAccount
        self.onLockVault = onLockVault
    }

    public var body: some View {
        @Bindable var settingsModel = settingsModel

        Form {
            if let error = settingsModel.errorMessage {
                Section { ErrorBannerView(message: error) }
            }

            accountSection
            securitySection(settingsModel: settingsModel)
            if platformBridge.supportsSystemAutoFill {
                autoFillSection(settingsModel: settingsModel)
            }
            if platformBridge.supportsSSHAgent {
                sshAgentSection(settingsModel: settingsModel)
            }
            displaySection(settingsModel: settingsModel)
            foldersSection
            toolsAndSessionSection
        }
        .formStyle(.grouped)
        .navigationTitle(Text("Settings", bundle: .module))
        .task(id: account.id) { await settingsModel.loadStatus(for: account) }
        .sheet(isPresented: $showHomelabNetworkSheet) {
            HomelabNetworkSheet(settingsModel: settingsModel, account: account, onDismiss: { showHomelabNetworkSheet = false })
        }
        .alert(Text("New Folder", bundle: .module), isPresented: $isCreatingFolder) {
            TextField(text: $newFolderName, prompt: Text("Folder name", bundle: .module)) { Text("Folder name", bundle: .module) }
            Button {
                let name = newFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
                newFolderName = ""
                if !name.isEmpty, let onCreateFolder { Task { await onCreateFolder(name) } }
            } label: { Text("Save", bundle: .module) }
            Button(role: .cancel) { newFolderName = "" } label: { Text("Cancel", bundle: .module) }
        }
        .alert(Text("Rename Folder", bundle: .module), isPresented: Binding(get: { renamingFolder != nil }, set: { if !$0 { renamingFolder = nil } })) {
            TextField(text: $renameDraft, prompt: Text("Folder name", bundle: .module)) { Text("Folder name", bundle: .module) }
            Button {
                if let folder = renamingFolder, let onRenameFolder {
                    let name = renameDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                    renamingFolder = nil
                    if !name.isEmpty { Task { await onRenameFolder(folder.id, name) } }
                }
            } label: { Text("Save", bundle: .module) }
            Button(role: .cancel) { renamingFolder = nil } label: { Text("Cancel", bundle: .module) }
        }
        .alert(Text("Delete Folder?", bundle: .module), isPresented: Binding(get: { deletingFolder != nil }, set: { if !$0 { deletingFolder = nil } })) {
            Button(role: .destructive) {
                if let folder = deletingFolder, let onDeleteFolder {
                    deletingFolder = nil
                    Task { await onDeleteFolder(folder.id) }
                }
            } label: { Text("Delete", bundle: .module) }
            Button(role: .cancel) { deletingFolder = nil } label: { Text("Cancel", bundle: .module) }
        } message: {
            Text("Items inside this folder will become unfiled and will not be deleted.", bundle: .module)
        }
        .confirmationDialog(Text("Sign Out of OpenVault?", bundle: .module), isPresented: $showSignOutConfirmation, titleVisibility: .visible) {
            Button(role: .destructive) { Task { await store.signOut(accountID: account.id) } } label: {
                Text("Sign Out", bundle: .module)
            }
            Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
        }
    }

    // MARK: - Sections

    private var accountSection: some View {
        Section {
            HStack(spacing: VaultTokens.Spacing.md) {
                AccountInitialsAvatar(email: account.email, size: 36)
                VStack(alignment: .leading, spacing: 2) {
                    Text(account.email).font(VaultTokens.Typography.headline)
                    Text(account.serverURL).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                }
            }
            LabeledContent {
                Text(KdfType(rawValue: account.kdfConfig.kdfType)?.displayName ?? "PBKDF2-SHA256").foregroundStyle(.secondary)
            } label: { Text("KDF", bundle: .module) }

            if let itemCount {
                LabeledContent { Text("\(itemCount)").foregroundStyle(.secondary) } label: {
                    Text("Vault Items", bundle: .module)
                }
            }

            Button { showHomelabNetworkSheet = true } label: {
                Label { Text("Homelab Networking", bundle: .module) } icon: { Image(systemName: "network.badge.shield.half.filled") }
            }

            if store.accounts.count > 1 {
                ForEach(store.accounts.filter { $0.id != account.id }) { other in
                    Button {
                        isSwitchingAccount = true
                        Task {
                            await store.switchAccount(to: other.id)
                            isSwitchingAccount = false
                        }
                    } label: {
                        Label(other.email, systemImage: "person.crop.circle")
                    }
                    .disabled(isSwitchingAccount)
                }
            }

            if let onAddAccount {
                Button(action: onAddAccount) {
                    Label { Text("Add Account", bundle: .module) } icon: { Image(systemName: "person.badge.plus") }
                }
            }
        } header: { Text("Account", bundle: .module) }
    }

    private func securitySection(settingsModel: SettingsViewModel) -> some View {
        @Bindable var settingsModel = settingsModel
        return Section {
            Toggle(isOn: Binding(
                get: { settingsModel.biometricEnabled },
                set: { enabled in Task { _ = try? await settingsModel.setBiometricEnabled(enabled) } }
            )) {
                #if os(macOS)
                Text("Unlock with Touch ID", bundle: .module)
                #else
                Text("Unlock with Face ID", bundle: .module)
                #endif
            }
            .disabled(settingsModel.isUpdatingBiometrics)

            Picker(selection: $settingsModel.autoLockPolicy) {
                ForEach(AutoLockPolicy.standardPresets, id: \.self) { preset in preset.labelText.tag(preset) }
            } label: { Text("Auto-Lock", bundle: .module) }

            Picker(selection: $settingsModel.timeoutAction) {
                ForEach(TimeoutAction.allCases, id: \.self) { a in a.labelText.tag(a) }
            } label: { Text("Timeout Action", bundle: .module) }

            Toggle(isOn: $settingsModel.lockOnSleepOrScreenLock) {
                Text("Lock on Sleep / Screen Lock", bundle: .module)
            }

            Picker(selection: $settingsModel.clipboardLifetime) {
                ForEach(ClipboardLifetime.allCases, id: \.self) { c in c.labelText.tag(c) }
            } label: { Text("Clear Clipboard", bundle: .module) }
        } header: { Text("Security", bundle: .module) }
    }

    private func autoFillSection(settingsModel: SettingsViewModel) -> some View {
        @Bindable var settingsModel = settingsModel
        return Section {
            Toggle(isOn: Binding(
                get: { settingsModel.autoFillIndependentBiometric },
                set: { enabled in Task { _ = try? await settingsModel.setAutoFillIndependentBiometric(enabled) } }
            )) {
                Text("Unlock AutoFill Independently with Biometrics", bundle: .module)
            }
            .disabled(!settingsModel.biometricEnabled || settingsModel.isUpdatingAutoFillAccessMode)

            Toggle(isOn: $settingsModel.copyCodeAfterFill) {
                Text("Copy Verification Code After AutoFill", bundle: .module)
            }
            Toggle(isOn: $settingsModel.autoFillConditionalPasskeyUpgrade) {
                Text("Allow Automatic Passkey Upgrades", bundle: .module)
            }
        } header: { Text("AutoFill & Passkeys", bundle: .module) }
    }

    private func sshAgentSection(settingsModel: SettingsViewModel) -> some View {
        @Bindable var settingsModel = settingsModel
        let status = settingsModel.sshAgentStatus
        return Section {
            Toggle(isOn: Binding(
                get: { status.isEnabled },
                set: { enabled in Task { _ = try? await settingsModel.setSSHAgentEnabled(enabled) } }
            )) {
                Text("Enable SSH Agent", bundle: .module)
            }
            .disabled(settingsModel.isUpdatingSSHAgent)

            Picker(selection: $settingsModel.sshApprovalPolicy) {
                Text("Ask every time", bundle: .module).tag(SSHApprovalPolicy.askEveryTime)
                Text("Cache for 15 minutes", bundle: .module).tag(SSHApprovalPolicy.cache15Minutes)
                Text("Until vault locks", bundle: .module).tag(SSHApprovalPolicy.untilVaultLocks)
            } label: { Text("Approval Policy", bundle: .module) }
            .disabled(!status.isEnabled || settingsModel.isUpdatingSSHAgent)

            LabeledContent { Text("\(status.indexedKeyCount)").foregroundStyle(.secondary) } label: {
                Text("Available SSH Keys", bundle: .module)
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
                        platformBridge.copyPlaintext(status.socketPath)
                        copiedSocketPath = true
                        Task {
                            try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
                            copiedSocketPath = false
                        }
                    } label: {
                        Text(copiedSocketPath ? "Copied" : "Copy Path", bundle: .module)
                            .font(VaultTokens.Typography.caption)
                    }
                }
            }

            if status.cachedApprovalCount > 0 {
                Button { Task { await settingsModel.clearSSHApprovals() } } label: {
                    Text("Clear Cached Approvals (\(status.cachedApprovalCount))", bundle: .module)
                }
            }
        } header: { Text("SSH Agent", bundle: .module) } footer: {
            Text("Add `IdentityAgent \"\(status.socketPath)\"` to `~/.ssh/config` to connect OpenSSH to OpenVault.")
        }
    }

    private func displaySection(settingsModel: SettingsViewModel) -> some View {
        @Bindable var settingsModel = settingsModel
        return Section {
            Picker(selection: $settingsModel.appearance) {
                ForEach(AppAppearance.allCases, id: \.self) { a in a.labelText.tag(a) }
            } label: { Text("Appearance", bundle: .module) }

            Picker(selection: $settingsModel.language) {
                ForEach(AppLanguage.allCases, id: \.self) { l in l.labelText.tag(l) }
            } label: { Text("Language", bundle: .module) }

            Toggle(isOn: $settingsModel.showUsernamesInList) { Text("Show Usernames in List", bundle: .module) }
            #if os(macOS)
            Toggle(isOn: $settingsModel.showInMenuBar) { Text("Show in Menu Bar", bundle: .module) }
            #endif
        } header: { Text("Display", bundle: .module) }
    }

    private var foldersSection: some View {
        Section {
            ForEach(folders) { folder in
                HStack {
                    Label(folder.name, systemImage: "folder")
                    Spacer()
                    Text("\(folder.itemCount)").font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                    if onRenameFolder != nil {
                        Button { renameDraft = folder.name; renamingFolder = folder } label: {
                            Image(systemName: "pencil").foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                    if onDeleteFolder != nil {
                        Button(role: .destructive) { deletingFolder = folder } label: {
                            Image(systemName: "trash").foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            if onCreateFolder != nil {
                Button { newFolderName = ""; isCreatingFolder = true } label: {
                    Label { Text("New Folder", bundle: .module) } icon: { Image(systemName: "folder.badge.plus") }
                }
            }
        } header: { Text("Folders", bundle: .module) }
    }

    private var toolsAndSessionSection: some View {
        Section {
            NavigationLink {
                SyncStatusScreen(viewModel: syncModel, accountID: account.id)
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
