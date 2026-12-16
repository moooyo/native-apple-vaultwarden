import SwiftUI
import VaultCore
import VaultPrimitives

/// Vault lock screen displaying the folded-key logo with an animated lock badge and account email.
/// Platform-specific layouts live in `UnlockScreen+iOS.swift` and `UnlockScreen+macOS.swift`.
public struct UnlockScreen: View {
    @Environment(\.platformBridge) var platformBridge
    @Environment(\.scenePhase) var scenePhase
    @Environment(\.locale) var locale
    @Environment(\.accessibilityReduceMotion) var reduceMotion
    @Environment(\.accessibilityReduceTransparency) var reduceTransparency
    @Environment(\.colorScheme) var colorScheme
    @Environment(\.dynamicTypeSize) var dynamicTypeSize
    @Environment(\.colorSchemeContrast) var colorSchemeContrast
    #if os(macOS)
    @Environment(\.controlActiveState) var controlActiveState
    #else
    @Environment(\.horizontalSizeClass) var horizontalSizeClass
    #endif

    let viewModel: UnlockViewModel
    let showsFrostedBackdrop: Bool
    let isBiometricAutoTriggerPaused: Bool
    let onSignOut: () -> Void
    let onUnlocked: (() -> Void)?

    @State var showSignOutConfirmation = false
    @State var showPassword = false
    @State var hasAttemptedAutoBiometrics = false
    @State var wasBackgrounded = false
    @State var isBiometricScanning = false
    @State var biometricGeneration = 0
    @State var passwordClearTask: Task<Void, Never>?
    @State var biometricTask: Task<Void, Never>?
    @FocusState var isPasswordFieldFocused: Bool
    @FocusState var isMacStageFocused: Bool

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

    var activeBiometricFailTrigger: Int {
        viewModel.biometricFailureCount
    }

    var combinedErrorCount: Int {
        activeBiometricFailTrigger + viewModel.passwordFailureCount
    }

    var biometricErrorText: String? {
        guard !viewModel.showPasswordInput, let vmError = viewModel.errorMessage else {
            return nil
        }
        if vmError == VaultCoreError.biometricUnavailable.localizedDescription {
            #if os(macOS)
            return VaultSharedStrings.localized("Touch ID Not Recognized", locale: locale)
            #else
            return VaultSharedStrings.localized("Face ID Not Recognized", locale: locale)
            #endif
        }
        return vmError
    }

    var passwordErrorText: String? {
        guard viewModel.showPasswordInput, let error = viewModel.errorMessage else {
            return nil
        }
        if error == VaultCoreError.invalidMasterPassword.localizedDescription
            || error == VaultCoreError.invalidCredentials.localizedDescription {
            return VaultSharedStrings.localized("Incorrect master password", locale: locale)
        }
        return error
    }

    public var body: some View {
        Group {
            #if os(macOS)
            macUnlockBody
            #else
            iosUnlockBody
            #endif
        }
        .vaultHaptic(.success, trigger: viewModel.unlockSuccessCount)
        .vaultHaptic(.error, trigger: combinedErrorCount)
        .onChange(of: passwordErrorText) { _, newError in
            if let newError {
                VaultAccessibility.announce(newError)
            }
        }
        .onChange(of: biometricErrorText) { _, newError in
            if let newError {
                VaultAccessibility.announce(newError)
            }
        }
        .task(id: viewModel.account.id) {
            hasAttemptedAutoBiometrics = false
            #if os(macOS)
            isMacStageFocused = !viewModel.showPasswordInput
            if viewModel.showPasswordInput {
                isPasswordFieldFocused = true
            } else if controlActiveState == .key {
                startBiometricEvaluation(automatic: true)
            }
            #else
            if viewModel.showPasswordInput {
                isPasswordFieldFocused = true
            } else if !isBiometricAutoTriggerPaused {
                startBiometricEvaluation(automatic: true)
            }
            #endif
        }
        .onChange(of: isBiometricAutoTriggerPaused) { _, paused in
            #if !os(macOS)
            if !paused && scenePhase == .active && !hasAttemptedAutoBiometrics && !viewModel.showPasswordInput && !viewModel.didUnlock {
                startBiometricEvaluation(automatic: true)
            }
            #endif
        }
        .onChange(of: scenePhase) { _, newPhase in
            switch newPhase {
            case .background:
                wasBackgrounded = true
                cancelBiometricScan()
            case .active:
                if wasBackgrounded {
                    wasBackgrounded = false
                    hasAttemptedAutoBiometrics = false
                    viewModel.resetBiometricRetries()
                    #if os(macOS)
                    if controlActiveState == .key {
                        startBiometricEvaluation(automatic: true)
                    }
                    #else
                    if !viewModel.showPasswordInput && !isBiometricAutoTriggerPaused {
                        startBiometricEvaluation(automatic: true)
                    }
                    #endif
                }
            default:
                break
            }
        }
        #if os(macOS)
        .onChange(of: controlActiveState) { _, newState in
            if newState == .key {
                isMacStageFocused = !viewModel.showPasswordInput
                if viewModel.showPasswordInput {
                    Task { @MainActor in
                        isPasswordFieldFocused = true
                    }
                } else if !viewModel.didUnlock
                    && viewModel.account.biometricEnabled
                    && viewModel.canRetryBiometrics
                    && !isBiometricScanning {
                    startBiometricEvaluation(automatic: false)
                }
            } else {
                cancelBiometricScan()
            }
        }
        #endif
        .onChange(of: viewModel.showPasswordInput) { _, showingPassword in
            if showingPassword {
                #if !os(macOS)
                cancelBiometricScan()
                #endif
                Task { @MainActor in
                    isPasswordFieldFocused = true
                }
            } else {
                isPasswordFieldFocused = false
                #if os(macOS)
                isMacStageFocused = true
                #endif
            }
        }
        .onChange(of: viewModel.passwordFailureCount) { _, newCount in
            guard newCount > 0 else { return }
            scheduleClearAfterShake()
        }
        .onDisappear {
            cancelBiometricScan()
            passwordClearTask?.cancel()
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
                onSignOut()
            } label: {
                Text("Sign Out", bundle: .module)
            }
        } message: {
            Text(
                "Signing out ends access to \(viewModel.account.email) on this device. Encrypted data and pending changes are kept until you sign in again.",
                bundle: .module
            )
        }
    }

    // MARK: - Actions & Timing

    func submitPassword() {
        guard !viewModel.password.isEmpty, !viewModel.isVerifying, !viewModel.didUnlock else { return }
        passwordClearTask?.cancel()
        Task {
            let unlocked = await viewModel.unlockWithPassword()
            if unlocked != nil {
                await finishUnlockTransition()
            }
        }
    }

    func scheduleClearAfterShake() {
        passwordClearTask?.cancel()
        isPasswordFieldFocused = true
        let submittedRevision = viewModel.passwordRevision
        passwordClearTask = Task {
            if !reduceMotion {
                try? await Task.sleep(for: .milliseconds(500))
            }
            guard !Task.isCancelled else { return }
            if viewModel.passwordRevision == submittedRevision && !viewModel.password.isEmpty {
                let savedError = viewModel.errorMessage
                viewModel.password = ""
                viewModel.errorMessage = savedError
            }
            isPasswordFieldFocused = true
        }
    }

    func cancelBiometricScan() {
        biometricGeneration &+= 1
        biometricTask?.cancel()
        biometricTask = nil
        isBiometricScanning = false
    }

    func startBiometricEvaluation(automatic: Bool) {
        guard viewModel.account.biometricEnabled,
              viewModel.canRetryBiometrics,
              !viewModel.isVerifying,
              !viewModel.didUnlock,
              !isBiometricScanning else {
            return
        }
        if automatic && hasAttemptedAutoBiometrics {
            return
        }
        if automatic {
            hasAttemptedAutoBiometrics = true
        }

        isBiometricScanning = true
        biometricGeneration &+= 1
        let myGeneration = biometricGeneration

        let reason = VaultSharedStrings.localized(
            "Unlock OpenVault to access your vault",
            locale: locale
        )

        biometricTask?.cancel()
        biometricTask = Task {
            defer {
                if biometricGeneration == myGeneration {
                    isBiometricScanning = false
                }
            }
            guard !Task.isCancelled else { return }
            let unlocked = await viewModel.unlockWithBiometrics(reason: reason)
            if unlocked != nil {
                await finishUnlockTransition()
            }
        }
    }

    func finishUnlockTransition() async {
        if !reduceMotion {
            try? await Task.sleep(for: VaultMotion.unlockExitDelay)
        }
        onUnlocked?()
    }
}
