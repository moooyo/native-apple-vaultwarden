import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// Modal sheet for changing the account master password (`POST /api/accounts/password`).
///
/// Clears all plaintext password inputs on dismissal or backgrounding so master passwords
/// never linger in view state.
public struct ChangeMasterPasswordSheet: View {
    @Environment(\.scenePhase) private var scenePhase

    let settingsModel: SettingsViewModel
    let sessionModel: AppSessionViewModel
    let account: AccountInfo
    let onDismiss: () -> Void

    @State private var currentPassword: String = ""
    @State private var newPassword: String = ""
    @State private var confirmPassword: String = ""
    @State private var hint: String = ""
    @State private var completionBanner: String?
    @State private var requiresReauthNotice: Bool = false

    private var passwordsMatch: Bool {
        !newPassword.isEmpty && newPassword == confirmPassword
    }

    private var canSubmit: Bool {
        !currentPassword.isEmpty
            && newPassword.count >= 8
            && passwordsMatch
            && newPassword != currentPassword
            && !settingsModel.isUpdatingAccountCredentials
    }

    public var body: some View {
        NavigationStack {
            Form {
                if let error = settingsModel.credentialChangeErrorMessage {
                    Section {
                        ErrorBannerView(message: error)
                    }
                }

                if let banner = completionBanner {
                    Section {
                        Label {
                            Text(banner)
                                .font(VaultTokens.Typography.footnote)
                        } icon: {
                            Image(systemName: requiresReauthNotice ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                                .foregroundStyle(requiresReauthNotice ? VaultTokens.Colors.fair : VaultTokens.Colors.strong)
                        }
                    }
                }

                Section {
                    SecureField(
                        String(localized: "Current Master Password", bundle: .module),
                        text: $currentPassword
                    )
                    .textContentType(.password)
                } header: {
                    Text("Verify Current Password", bundle: .module)
                }

                Section {
                    SecureField(
                        String(localized: "New Master Password (8+ characters)", bundle: .module),
                        text: $newPassword
                    )
                    .textContentType(.newPassword)

                    SecureField(
                        String(localized: "Confirm New Master Password", bundle: .module),
                        text: $confirmPassword
                    )
                    .textContentType(.newPassword)

                    if !confirmPassword.isEmpty && !passwordsMatch {
                        Text("Passwords do not match.", bundle: .module)
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(VaultTokens.Colors.weak)
                    } else if !newPassword.isEmpty && newPassword.count < 8 {
                        Text("Use at least 8 characters (12+ recommended).", bundle: .module)
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(VaultTokens.Colors.fair)
                    }

                    TextField(
                        String(localized: "Password Hint (Optional)", bundle: .module),
                        text: $hint
                    )
                } header: {
                    Text("New Master Password", bundle: .module)
                } footer: {
                    Text(
                        "Re-wraps your vault key under the new master password without re-encrypting individual items. Other signed-in devices may be asked to sign in again.",
                        bundle: .module
                    )
                }

                Section {
                    ProminentActionButton(
                        "Update Master Password",
                        bundle: .module,
                        systemImage: "key.fill",
                        isLoading: settingsModel.isUpdatingAccountCredentials
                    ) {
                        submitPasswordChange()
                    }
                    .disabled(!canSubmit)
                }
            }
            .formStyle(.grouped)
            .navigationTitle(Text("Change Master Password", bundle: .module))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        clearSensitiveFields()
                        onDismiss()
                    } label: {
                        Text("Close", bundle: .module)
                    }
                    .disabled(settingsModel.isUpdatingAccountCredentials)
                }
            }
            .onDisappear {
                clearSensitiveFields()
            }
            .onChange(of: scenePhase) { _, newPhase in
                if newPhase != .active {
                    clearSensitiveFields()
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 440, idealWidth: 480, minHeight: 420)
        #endif
    }

    private func submitPasswordChange() {
        let current = currentPassword
        let next = newPassword
        let hintValue = hint
        Task {
            do {
                let result = try await settingsModel.changeMasterPassword(
                    accountID: account.id,
                    currentPassword: current,
                    newPassword: next,
                    hint: hintValue
                )
                await sessionModel.refreshAccounts()
                currentPassword = ""
                newPassword = ""
                confirmPassword = ""
                requiresReauthNotice = result.sessionRequiresReauth
                if result.sessionRequiresReauth {
                    completionBanner = String(
                        localized: "Master password updated. Sign in again on your next sync to refresh two-factor session tokens.",
                        bundle: .module
                    )
                } else {
                    completionBanner = String(
                        localized: "Master password updated successfully.",
                        bundle: .module
                    )
                }
            } catch {
                // Error surfaced inline via `settingsModel.credentialChangeErrorMessage`.
            }
        }
    }

    private func clearSensitiveFields() {
        currentPassword = ""
        newPassword = ""
        confirmPassword = ""
        settingsModel.credentialChangeErrorMessage = nil
    }
}

/// Modal sheet for viewing and upgrading account KDF settings (`POST /api/accounts/kdf`),
/// including upgrading PBKDF2-SHA256 accounts to Argon2id.
public struct KDFSettingsSheet: View {
    @Environment(\.scenePhase) private var scenePhase

    let settingsModel: SettingsViewModel
    let sessionModel: AppSessionViewModel
    let account: AccountInfo
    let onDismiss: () -> Void

    @State private var selectedKdfType: KdfType
    @State private var pbkdf2Iterations: Int
    @State private var argon2Iterations: Int
    @State private var argon2MemoryMiB: Int
    @State private var argon2Parallelism: Int
    @State private var masterPassword: String = ""
    @State private var completionBanner: String?
    @State private var requiresReauthNotice: Bool = false

    public init(
        settingsModel: SettingsViewModel,
        sessionModel: AppSessionViewModel,
        account: AccountInfo,
        onDismiss: @escaping () -> Void
    ) {
        self.settingsModel = settingsModel
        self.sessionModel = sessionModel
        self.account = account
        self.onDismiss = onDismiss
        // Default picker to Argon2id when currently on PBKDF2 so upgrading is one tap away.
        _selectedKdfType = State(initialValue: .argon2id)
        _pbkdf2Iterations = State(initialValue: max(account.kdfIterations, KDF.recommendedPBKDF2Iterations))
        _argon2Iterations = State(initialValue: account.kdfType == .argon2id ? max(1, min(10, account.kdfIterations)) : 3)
        _argon2MemoryMiB = State(initialValue: account.kdfMemory.map { max(15, min(1024, $0)) } ?? 64)
        _argon2Parallelism = State(initialValue: account.kdfParallelism.map { max(1, min(16, $0)) } ?? 4)
    }

    private var targetParameters: KdfParameters {
        switch selectedKdfType {
        case .pbkdf2:
            return .pbkdf2(iterations: pbkdf2Iterations)
        case .argon2id:
            return .argon2id(
                iterations: argon2Iterations,
                memoryMiB: argon2MemoryMiB,
                parallelism: argon2Parallelism
            )
        }
    }

    private var currentParameters: KdfParameters {
        switch account.kdfType {
        case .pbkdf2:
            return .pbkdf2(iterations: account.kdfIterations)
        case .argon2id:
            return .argon2id(
                iterations: account.kdfIterations,
                memoryMiB: account.kdfMemory ?? 64,
                parallelism: account.kdfParallelism ?? 4
            )
        }
    }

    private var canSubmit: Bool {
        !masterPassword.isEmpty
            && targetParameters != currentParameters
            && !settingsModel.isUpdatingAccountCredentials
    }

    public var body: some View {
        NavigationStack {
            Form {
                if let error = settingsModel.credentialChangeErrorMessage {
                    Section {
                        ErrorBannerView(message: error)
                    }
                }

                if let banner = completionBanner {
                    Section {
                        Label {
                            Text(banner)
                                .font(VaultTokens.Typography.footnote)
                        } icon: {
                            Image(systemName: requiresReauthNotice ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                                .foregroundStyle(requiresReauthNotice ? VaultTokens.Colors.fair : VaultTokens.Colors.strong)
                        }
                    }
                }

                Section {
                    HStack {
                        Text("Current Algorithm", bundle: .module)
                        Spacer()
                        Text(Self.summaryLabel(for: account))
                            .foregroundStyle(.secondary)
                    }
                } header: {
                    Text("Active Configuration", bundle: .module)
                }

                Section {
                    Picker(
                        String(localized: "Target Algorithm", bundle: .module),
                        selection: $selectedKdfType
                    ) {
                        Text("Argon2id (Recommended)", bundle: .module).tag(KdfType.argon2id)
                        Text("PBKDF2-SHA256", bundle: .module).tag(KdfType.pbkdf2)
                    }

                    switch selectedKdfType {
                    case .argon2id:
                        Stepper(
                            value: $argon2MemoryMiB,
                            in: 16...512,
                            step: 16
                        ) {
                            HStack {
                                Text("Memory", bundle: .module)
                                Spacer()
                                Text("\(argon2MemoryMiB) MiB")
                                    .foregroundStyle(.secondary)
                                    .monospacedDigit()
                            }
                        }

                        Stepper(
                            value: $argon2Iterations,
                            in: 1...10
                        ) {
                            HStack {
                                Text("Iterations", bundle: .module)
                                Spacer()
                                Text("\(argon2Iterations)")
                                    .foregroundStyle(.secondary)
                                    .monospacedDigit()
                            }
                        }

                        Stepper(
                            value: $argon2Parallelism,
                            in: 1...16
                        ) {
                            HStack {
                                Text("Parallelism", bundle: .module)
                                Spacer()
                                Text("\(argon2Parallelism)")
                                    .foregroundStyle(.secondary)
                                    .monospacedDigit()
                            }
                        }

                    case .pbkdf2:
                        Stepper(
                            value: $pbkdf2Iterations,
                            in: 600_000...2_000_000,
                            step: 100_000
                        ) {
                            HStack {
                                Text("Iterations", bundle: .module)
                                Spacer()
                                Text("\(pbkdf2Iterations)")
                                    .foregroundStyle(.secondary)
                                    .monospacedDigit()
                            }
                        }
                    }
                } header: {
                    Text("New KDF Parameters", bundle: .module)
                } footer: {
                    Text(
                        "Argon2id (64 MiB, 3 iterations, 4 threads) provides stronger resistance against GPU cracking while remaining fast on Apple Silicon and iPhone AutoFill extensions.",
                        bundle: .module
                    )
                }

                Section {
                    SecureField(
                        String(localized: "Master Password", bundle: .module),
                        text: $masterPassword
                    )
                    .textContentType(.password)
                } header: {
                    Text("Confirm with Master Password", bundle: .module)
                }

                Section {
                    ProminentActionButton(
                        "Update Encryption KDF",
                        bundle: .module,
                        systemImage: "lock.shield.fill",
                        isLoading: settingsModel.isUpdatingAccountCredentials
                    ) {
                        submitKDFChange()
                    }
                    .disabled(!canSubmit)
                }
            }
            .formStyle(.grouped)
            .navigationTitle(Text("Encryption KDF", bundle: .module))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        clearSensitiveFields()
                        onDismiss()
                    } label: {
                        Text("Close", bundle: .module)
                    }
                    .disabled(settingsModel.isUpdatingAccountCredentials)
                }
            }
            .onDisappear {
                clearSensitiveFields()
            }
            .onChange(of: scenePhase) { _, newPhase in
                if newPhase != .active {
                    clearSensitiveFields()
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 460, idealWidth: 500, minHeight: 480)
        #endif
    }

    static func summaryLabel(for account: AccountInfo) -> String {
        switch account.kdfType {
        case .pbkdf2:
            return "PBKDF2 (\(account.kdfIterations.formatted()))"
        case .argon2id:
            let mem = account.kdfMemory ?? 64
            let par = account.kdfParallelism ?? 4
            return "Argon2id (\(mem) MiB · \(account.kdfIterations)×\(par))"
        }
    }

    private func submitKDFChange() {
        let password = masterPassword
        let params = targetParameters
        Task {
            do {
                let result = try await settingsModel.changeKDF(
                    accountID: account.id,
                    masterPassword: password,
                    newParameters: params
                )
                await sessionModel.refreshAccounts()
                masterPassword = ""
                requiresReauthNotice = result.sessionRequiresReauth
                if result.sessionRequiresReauth {
                    completionBanner = String(
                        localized: "Encryption KDF updated. Sign in again on your next sync to refresh two-factor session tokens.",
                        bundle: .module
                    )
                } else {
                    completionBanner = String(
                        localized: "Encryption KDF updated successfully.",
                        bundle: .module
                    )
                }
            } catch {
                // Error surfaced inline via `settingsModel.credentialChangeErrorMessage`.
            }
        }
    }

    private func clearSensitiveFields() {
        masterPassword = ""
        settingsModel.credentialChangeErrorMessage = nil
    }
}
