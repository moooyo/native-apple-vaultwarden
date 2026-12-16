import SwiftUI
import VaultCore
import VaultPrimitives

/// Unified cross-platform vault lock screen (macOS 26 / iOS 26 / iPadOS 26).
public struct UnlockScreen: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.locale) private var locale
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    #if os(macOS)
    @Environment(\.controlActiveState) private var controlActiveState
    #endif

    private let viewModel: UnlockViewModel
    private let showsFrostedBackdrop: Bool
    private let isBiometricAutoTriggerPaused: Bool
    private let onSignOut: () -> Void
    private let onUnlocked: (() -> Void)?

    @State private var showSignOutConfirmation = false
    @State private var showPassword = false
    @State private var hasAttemptedAutoBiometrics = false
    @State private var wasBackgrounded = false
    @State private var isBiometricScanning = false
    @State private var biometricGeneration = 0
    @State private var passwordClearTask: Task<Void, Never>?
    @State private var biometricTask: Task<Void, Never>?
    @FocusState private var isPasswordFieldFocused: Bool

    public init(
        viewModel: UnlockViewModel,
        showsFrostedBackdrop: Bool = true,
        isBiometricAutoTriggerPaused: Bool = false,
        onSignOut: @escaping () -> Void,
        onUnlocked: (() -> Void)? = nil
    ) {
        self.viewModel = viewModel
        self.showsFrostedBackdrop = showsFrostedBackdrop
        self.isBiometricAutoTriggerPaused = isBiometricAutoTriggerPaused
        self.onSignOut = onSignOut
        self.onUnlocked = onUnlocked
    }

    private var errorText: String? {
        guard let raw = viewModel.errorMessage else { return nil }
        if !viewModel.showPasswordInput && raw == VaultCoreError.biometricUnavailable.localizedDescription {
            #if os(macOS)
            return VaultSharedStrings.localized("Touch ID Not Recognized", locale: locale)
            #else
            return VaultSharedStrings.localized("Face ID Not Recognized", locale: locale)
            #endif
        }
        if viewModel.showPasswordInput && (
            raw == VaultCoreError.invalidMasterPassword.localizedDescription
                || raw == VaultCoreError.invalidCredentials.localizedDescription
        ) {
            return VaultSharedStrings.localized("Incorrect master password", locale: locale)
        }
        return raw
    }

    public var body: some View {
        unlockContent
        .vaultHaptic(.success, trigger: viewModel.unlockSuccessCount)
        .vaultHaptic(.error, trigger: viewModel.biometricFailureCount + viewModel.passwordFailureCount)
        .onChange(of: errorText) { _, newErr in
            if let newErr { VaultAccessibility.announce(newErr) }
        }
        .task(id: viewModel.account.id) {
            hasAttemptedAutoBiometrics = false
            if viewModel.showPasswordInput {
                isPasswordFieldFocused = true
            } else {
                #if os(macOS)
                if controlActiveState == .key { startBiometricEvaluation(automatic: true) }
                #else
                if !isBiometricAutoTriggerPaused { startBiometricEvaluation(automatic: true) }
                #endif
            }
        }
        .onChange(of: isBiometricAutoTriggerPaused) { _, paused in
            #if !os(macOS)
            if !paused && scenePhase == .active && !hasAttemptedAutoBiometrics && !viewModel.showPasswordInput && !viewModel.didUnlock {
                startBiometricEvaluation(automatic: true)
            }
            #endif
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background {
                wasBackgrounded = true
                cancelBiometricScan()
            } else if phase == .active && wasBackgrounded {
                wasBackgrounded = false
                hasAttemptedAutoBiometrics = false
                viewModel.resetBiometricRetries()
                #if os(macOS)
                if controlActiveState == .key { startBiometricEvaluation(automatic: true) }
                #else
                if !viewModel.showPasswordInput && !isBiometricAutoTriggerPaused { startBiometricEvaluation(automatic: true) }
                #endif
            }
        }
        #if os(macOS)
        .onChange(of: controlActiveState) { _, state in
            if state == .key {
                if viewModel.showPasswordInput {
                    isPasswordFieldFocused = true
                } else if !viewModel.didUnlock && viewModel.account.biometricUnlockEnabled && viewModel.canRetryBiometrics && !isBiometricScanning {
                    startBiometricEvaluation(automatic: false)
                }
            } else {
                cancelBiometricScan()
            }
        }
        #endif
        .onChange(of: viewModel.showPasswordInput) { _, showing in
            if showing {
                cancelBiometricScan()
                isPasswordFieldFocused = true
            } else {
                isPasswordFieldFocused = false
            }
        }
        .onChange(of: viewModel.passwordFailureCount) { _, count in
            if count > 0 { scheduleClearAfterShake() }
        }
        .onDisappear {
            cancelBiometricScan()
            passwordClearTask?.cancel()
        }
        .alert(Text("Sign Out of OpenVault?", bundle: .module), isPresented: $showSignOutConfirmation) {
            Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
            Button(role: .destructive) { onSignOut() } label: { Text("Sign Out", bundle: .module) }
        } message: {
            Text(
                "Signing out ends access to \(viewModel.account.email) on this device. Encrypted data and pending changes are kept until you sign in again.",
                bundle: .module
            )
        }
    }

    private var unlockContent: some View {
        ZStack {
            if showsFrostedBackdrop {
                VaultSkeletonBackdrop()
            } else {
                VaultTokens.Colors.groupedBackground.ignoresSafeArea()
            }

            VStack(spacing: VaultTokens.Spacing.lg) {
                Spacer(minLength: 24)
                accountHeader
                actionSection
                Spacer(minLength: 24)
                footerActions
            }
        }
    }

    private var accountHeader: some View {
        VStack(spacing: VaultTokens.Spacing.sm) {
            OpenVaultLockBadgeIcon(
                size: 84,
                isUnlocked: viewModel.didUnlock,
                unlockTrigger: viewModel.unlockSuccessCount
            )
            Text(viewModel.account.email)
                .font(.callout.weight(.medium))
                .foregroundStyle(.primary)
                .lineLimit(1)
                .truncationMode(.middle)
            Text(viewModel.account.serverURL)
                .font(VaultTokens.Typography.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }

    private var actionSection: some View {
        VStack(spacing: VaultTokens.Spacing.md) {
            if let err = errorText {
                Text(err)
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
                    .transition(.opacity)
            }
            if viewModel.showPasswordInput {
                passwordInputGroup(viewModel: viewModel)
            } else {
                biometricActionGroup
            }
        }
        .frame(maxWidth: 340)
        .padding(.horizontal, VaultTokens.Spacing.xl)
    }

    private var footerActions: some View {
        HStack(spacing: VaultTokens.Spacing.lg) {
            if viewModel.account.biometricUnlockEnabled {
                Button {
                    viewModel.showPasswordInput.toggle()
                    if !viewModel.showPasswordInput {
                        startBiometricEvaluation(automatic: false)
                    }
                } label: {
                    Text(
                        viewModel.showPasswordInput
                            ? biometricButtonTitle
                            : VaultSharedStrings.localized("Use Master Password", locale: locale)
                    )
                    .font(VaultTokens.Typography.footnote)
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
            }

            Button(role: .destructive) {
                showSignOutConfirmation = true
            } label: {
                Text("Sign Out", bundle: .module)
                    .font(VaultTokens.Typography.footnote)
            }
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)
        }
        .padding(.bottom, VaultTokens.Spacing.xl)
    }

    private var biometricSymbolName: String {
        #if os(macOS)
        return "touchid"
        #else
        return "faceid"
        #endif
    }

    private var biometricButtonTitle: String {
        #if os(macOS)
        return VaultSharedStrings.localized("Unlock with Touch ID", locale: locale)
        #else
        return VaultSharedStrings.localized("Unlock with Face ID", locale: locale)
        #endif
    }

    private var biometricActionGroup: some View {
        ProminentActionButton(
            title: biometricButtonTitle,
            systemImage: biometricSymbolName,
            isLoading: isBiometricScanning || viewModel.isVerifying,
            action: { startBiometricEvaluation(automatic: false) }
        )
        .disabled(isBiometricScanning || viewModel.isVerifying)
        .accessibilityIdentifier("unlock-biometric-button")
    }

    @ViewBuilder
    private func passwordInputGroup(viewModel: UnlockViewModel) -> some View {
        @Bindable var viewModel = viewModel
        VStack(spacing: VaultTokens.Spacing.md) {
            HStack(spacing: 8) {
                Group {
                    if showPassword {
                        TextField(text: $viewModel.password, prompt: Text("Master Password", bundle: .module)) {
                            Text("Master Password", bundle: .module)
                        }
                    } else {
                        SecureField(text: $viewModel.password, prompt: Text("Master Password", bundle: .module)) {
                            Text("Master Password", bundle: .module)
                        }
                    }
                }
                .textFieldStyle(.roundedBorder)
                .focused($isPasswordFieldFocused)
                .onSubmit { submitPassword() }
                .accessibilityIdentifier("unlock-password-field")

                Button { showPassword.toggle() } label: {
                    Image(systemName: showPassword ? "eye.slash" : "eye")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            }

            ProminentActionButton(
                title: VaultSharedStrings.localized("Unlock", locale: locale),
                systemImage: "lock.open.fill",
                isLoading: viewModel.isVerifying,
                action: submitPassword
            )
            .disabled(viewModel.password.isEmpty || viewModel.isVerifying)
            .accessibilityIdentifier("unlock-submit-button")
        }
    }

    private func submitPassword() {
        guard !viewModel.password.isEmpty, !viewModel.isVerifying, !viewModel.didUnlock else { return }
        passwordClearTask?.cancel()
        Task {
            if await viewModel.unlockWithPassword() != nil {
                await finishUnlockTransition()
            }
        }
    }

    private func scheduleClearAfterShake() {
        passwordClearTask?.cancel()
        isPasswordFieldFocused = true
        let rev = viewModel.passwordRevision
        passwordClearTask = Task {
            if !reduceMotion { try? await Task.sleep(for: .milliseconds(500)) }
            guard !Task.isCancelled else { return }
            if viewModel.passwordRevision == rev && !viewModel.password.isEmpty {
                let err = viewModel.errorMessage
                viewModel.password = ""
                viewModel.errorMessage = err
            }
            isPasswordFieldFocused = true
        }
    }

    private func cancelBiometricScan() {
        biometricGeneration &+= 1
        biometricTask?.cancel()
        biometricTask = nil
        isBiometricScanning = false
    }

    private func startBiometricEvaluation(automatic: Bool) {
        guard viewModel.account.biometricUnlockEnabled,
              viewModel.canRetryBiometrics,
              !viewModel.isVerifying,
              !viewModel.didUnlock,
              !isBiometricScanning else { return }
        if automatic && hasAttemptedAutoBiometrics { return }
        if automatic { hasAttemptedAutoBiometrics = true }

        isBiometricScanning = true
        biometricGeneration &+= 1
        let gen = biometricGeneration
        let reason = VaultSharedStrings.localized("Unlock OpenVault to access your vault", locale: locale)

        biometricTask?.cancel()
        biometricTask = Task {
            defer { if biometricGeneration == gen { isBiometricScanning = false } }
            guard !Task.isCancelled else { return }
            if await viewModel.unlockWithBiometrics(reason: reason) != nil {
                await finishUnlockTransition()
            }
        }
    }

    private func finishUnlockTransition() async {
        if !reduceMotion { try? await Task.sleep(for: VaultMotion.unlockExitDelay) }
        onUnlocked?()
    }
}
