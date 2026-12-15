import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// Modal sheet for changing the account master password (`POST /api/accounts/password`).
///
/// Protected against macOS screen capture, prevents interactive dismissal while a credential
/// rotation is in flight, and clears all plaintext password and hint inputs on submission,
/// dismissal, or backgrounding.
public struct ChangeMasterPasswordSheet: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.locale) private var locale

    let settingsModel: SettingsViewModel
    let sessionModel: AppSessionViewModel
    let account: AccountInfo
    let onDismiss: () -> Void

    @State private var currentPassword: String = ""
    @State private var newPassword: String = ""
    @State private var confirmPassword: String = ""
    @State private var hint: String = ""
    @State private var isSubmitting: Bool = false
    @State private var sheetGeneration: UInt64 = 0
    @State private var localErrorMessage: String?
    @State private var completionBanner: String?
    @State private var requiresReauthNotice: Bool = false

    private var accountSecurity: AccountSecurityViewModel {
        settingsModel.accountSecurity
    }

    private var isBusy: Bool {
        isSubmitting || accountSecurity.isUpdatingAccountCredentials
    }

    private var passwordsMatch: Bool {
        !newPassword.isEmpty && newPassword == confirmPassword
    }

    private var canSubmit: Bool {
        !currentPassword.isEmpty
            && newPassword.count >= 8
            && passwordsMatch
            && newPassword != currentPassword
            && !isBusy
    }

    public var body: some View {
        NavigationStack {
            Form {
                if let error = localErrorMessage {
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
                                .accessibilityHidden(true)
                        }
                    }
                }

                Section {
                    SecureField(
                        VaultSharedStrings.localized("Current Master Password", locale: locale),
                        text: $currentPassword
                    )
                    .textContentType(.password)
                    .privacySensitive()
                } header: {
                    Text("Verify Current Password", bundle: .module)
                }

                Section {
                    SecureField(
                        VaultSharedStrings.localized("New Master Password (8+ characters)", locale: locale),
                        text: $newPassword
                    )
                    .textContentType(.newPassword)
                    .privacySensitive()

                    SecureField(
                        VaultSharedStrings.localized("Confirm New Master Password", locale: locale),
                        text: $confirmPassword
                    )
                    .textContentType(.newPassword)
                    .privacySensitive()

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
                        VaultSharedStrings.localized("Password Hint (Optional)", locale: locale),
                        text: $hint
                    )
                    .privacySensitive()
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
                        isLoading: isBusy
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
                        teardownOnDismiss()
                        onDismiss()
                    } label: {
                        Text("Close", bundle: .module)
                    }
                    .disabled(isBusy)
                }
            }
            .interactiveDismissDisabled(isBusy)
            .onDisappear {
                teardownOnDismiss()
            }
            .onChange(of: scenePhase) { _, newPhase in
                if newPhase != .active {
                    clearPlaintextInputs()
                }
            }
        }
        #if os(macOS)
        .macScreenCaptureProtected()
        .frame(minWidth: 440, idealWidth: 480, minHeight: 420)
        #endif
    }

    private func submitPasswordChange() {
        guard !isBusy else { return }
        let current = currentPassword
        let next = newPassword
        let hintValue = hint
        let capturedGeneration = sheetGeneration
        // Immediately wipe sensitive inputs from SwiftUI state before awaiting KDF + network I/O.
        currentPassword = ""
        newPassword = ""
        confirmPassword = ""
        hint = ""
        localErrorMessage = nil
        completionBanner = nil
        isSubmitting = true

        Task {
            defer {
                if sheetGeneration == capturedGeneration {
                    isSubmitting = false
                }
            }
            do {
                let result = try await accountSecurity.changeMasterPassword(
                    accountID: account.id,
                    currentPassword: current,
                    newPassword: next,
                    hint: hintValue
                )
                await sessionModel.refreshAccounts()
                guard sheetGeneration == capturedGeneration else { return }
                requiresReauthNotice = result.sessionRequiresReauth
                if result.sessionRequiresReauth {
                    completionBanner = VaultSharedStrings.localized(
                        "Master password updated. Sign in again on your next sync to refresh two-factor session tokens.",
                        locale: locale
                    )
                } else {
                    completionBanner = VaultSharedStrings.localized(
                        "Master password updated successfully.",
                        locale: locale
                    )
                }
            } catch {
                guard sheetGeneration == capturedGeneration else { return }
                localErrorMessage = error.localizedDescription
            }
        }
    }

    private func clearPlaintextInputs() {
        currentPassword = ""
        newPassword = ""
        confirmPassword = ""
        hint = ""
    }

    private func teardownOnDismiss() {
        sheetGeneration &+= 1
        clearPlaintextInputs()
        isSubmitting = false
        localErrorMessage = nil
        accountSecurity.credentialChangeErrorMessage = nil
    }
}

/// Modal sheet for viewing and upgrading account KDF settings (`POST /api/accounts/kdf`),
/// including upgrading PBKDF2-SHA256 accounts to Argon2id.
public struct KDFSettingsSheet: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.locale) private var locale

    let settingsModel: SettingsViewModel
    let sessionModel: AppSessionViewModel
    let onDismiss: () -> Void

    @State private var displayedAccount: AccountInfo
    @State private var selectedKdfType: KdfType
    @State private var pbkdf2Iterations: Int
    @State private var argon2Iterations: Int
    @State private var argon2MemoryMiB: Int
    @State private var argon2Parallelism: Int
    @State private var masterPassword: String = ""
    @State private var isSubmitting: Bool = false
    @State private var sheetGeneration: UInt64 = 0
    @State private var localErrorMessage: String?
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
        self.onDismiss = onDismiss
        _displayedAccount = State(initialValue: account)
        // Default picker to Argon2id when currently on PBKDF2 so upgrading is one tap away.
        _selectedKdfType = State(initialValue: .argon2id)
        let clampedPBKDF2 = min(
            max(account.kdfIterations, AccountSecurityViewModel.pbkdf2Range.lowerBound),
            AccountSecurityViewModel.pbkdf2Range.upperBound
        )
        _pbkdf2Iterations = State(initialValue: clampedPBKDF2)
        let initialArgon2Iter = account.kdfType == .argon2id
            ? min(
                max(account.kdfIterations, AccountSecurityViewModel.argon2IterationsRange.lowerBound),
                AccountSecurityViewModel.argon2IterationsRange.upperBound
            )
            : 3
        _argon2Iterations = State(initialValue: initialArgon2Iter)
        let rawMem = account.kdfMemory ?? 64
        let clampedMem = min(
            max(rawMem, AccountSecurityViewModel.argon2MemoryRange.lowerBound),
            AccountSecurityViewModel.argon2MemoryRange.upperBound
        )
        _argon2MemoryMiB = State(initialValue: clampedMem)
        let rawPar = account.kdfParallelism ?? 4
        let clampedPar = min(
            max(rawPar, AccountSecurityViewModel.argon2ParallelismRange.lowerBound),
            AccountSecurityViewModel.argon2ParallelismRange.upperBound
        )
        _argon2Parallelism = State(initialValue: clampedPar)
    }

    private var accountSecurity: AccountSecurityViewModel {
        settingsModel.accountSecurity
    }

    private var isBusy: Bool {
        isSubmitting || accountSecurity.isUpdatingAccountCredentials
    }

    private var exceedsArgon2WorkFactor: Bool {
        selectedKdfType == .argon2id
            && AccountSecurityViewModel.exceedsArgon2WorkFactor(
                iterations: argon2Iterations,
                memoryMiB: argon2MemoryMiB
            )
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
        switch displayedAccount.kdfType {
        case .pbkdf2:
            return .pbkdf2(iterations: displayedAccount.kdfIterations)
        case .argon2id:
            return .argon2id(
                iterations: displayedAccount.kdfIterations,
                memoryMiB: displayedAccount.kdfMemory ?? 64,
                parallelism: displayedAccount.kdfParallelism ?? 4
            )
        }
    }

    private var canSubmit: Bool {
        !masterPassword.isEmpty
            && !exceedsArgon2WorkFactor
            && targetParameters != currentParameters
            && !isBusy
    }

    public var body: some View {
        NavigationStack {
            Form {
                if let error = localErrorMessage {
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
                                .accessibilityHidden(true)
                        }
                    }
                }

                Section {
                    HStack {
                        Text("Current Algorithm", bundle: .module)
                        Spacer()
                        Text(Self.summaryLabel(for: displayedAccount))
                            .foregroundStyle(.secondary)
                    }
                } header: {
                    Text("Active Configuration", bundle: .module)
                }

                Section {
                    Picker(
                        VaultSharedStrings.localized("Target Algorithm", locale: locale),
                        selection: $selectedKdfType
                    ) {
                        Text("Argon2id (Recommended)", bundle: .module).tag(KdfType.argon2id)
                        Text("PBKDF2-SHA256", bundle: .module).tag(KdfType.pbkdf2)
                    }

                    switch selectedKdfType {
                    case .argon2id:
                        Stepper(
                            value: $argon2MemoryMiB,
                            in: AccountSecurityViewModel.argon2MemoryRange,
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
                            in: AccountSecurityViewModel.argon2IterationsRange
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
                            in: AccountSecurityViewModel.argon2ParallelismRange
                        ) {
                            HStack {
                                Text("Parallelism", bundle: .module)
                                Spacer()
                                Text("\(argon2Parallelism)")
                                    .foregroundStyle(.secondary)
                                    .monospacedDigit()
                            }
                        }

                        if exceedsArgon2WorkFactor {
                            Text(
                                "Iterations × Memory must not exceed \(AccountSecurityViewModel.maximumArgon2WorkMiBPasses) MiB-passes.",
                                bundle: .module
                            )
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(VaultTokens.Colors.weak)
                        }

                    case .pbkdf2:
                        Stepper(
                            value: $pbkdf2Iterations,
                            in: AccountSecurityViewModel.pbkdf2Range,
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
                        VaultSharedStrings.localized("Master Password", locale: locale),
                        text: $masterPassword
                    )
                    .textContentType(.password)
                    .privacySensitive()
                } header: {
                    Text("Confirm with Master Password", bundle: .module)
                }

                Section {
                    ProminentActionButton(
                        "Update Encryption KDF",
                        bundle: .module,
                        systemImage: "lock.shield.fill",
                        isLoading: isBusy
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
                        teardownOnDismiss()
                        onDismiss()
                    } label: {
                        Text("Close", bundle: .module)
                    }
                    .disabled(isBusy)
                }
            }
            .interactiveDismissDisabled(isBusy)
            .onDisappear {
                teardownOnDismiss()
            }
            .onChange(of: scenePhase) { _, newPhase in
                if newPhase != .active {
                    clearPlaintextInputs()
                }
            }
        }
        #if os(macOS)
        .macScreenCaptureProtected()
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
        guard !isBusy else { return }
        let password = masterPassword
        let params = targetParameters
        let accountID = displayedAccount.id
        let capturedGeneration = sheetGeneration
        masterPassword = ""
        localErrorMessage = nil
        completionBanner = nil
        isSubmitting = true

        Task {
            defer {
                if sheetGeneration == capturedGeneration {
                    isSubmitting = false
                }
            }
            do {
                let result = try await accountSecurity.changeKDF(
                    accountID: accountID,
                    masterPassword: password,
                    newParameters: params
                )
                if sheetGeneration == capturedGeneration {
                    displayedAccount = result.account
                }
                await sessionModel.refreshAccounts()
                guard sheetGeneration == capturedGeneration else { return }
                requiresReauthNotice = result.sessionRequiresReauth
                if result.sessionRequiresReauth {
                    completionBanner = VaultSharedStrings.localized(
                        "Encryption KDF updated. Sign in again on your next sync to refresh two-factor session tokens.",
                        locale: locale
                    )
                } else {
                    completionBanner = VaultSharedStrings.localized(
                        "Encryption KDF updated successfully.",
                        locale: locale
                    )
                }
            } catch {
                guard sheetGeneration == capturedGeneration else { return }
                localErrorMessage = error.localizedDescription
            }
        }
    }

    private func clearPlaintextInputs() {
        masterPassword = ""
    }

    private func teardownOnDismiss() {
        sheetGeneration &+= 1
        clearPlaintextInputs()
        isSubmitting = false
        localErrorMessage = nil
        accountSecurity.credentialChangeErrorMessage = nil
    }
}
