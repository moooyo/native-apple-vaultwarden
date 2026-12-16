import SwiftUI
import VaultBase
import VaultCore

/// Unified cross-platform vault lock screen backed directly by `VaultStore`.
public struct UnlockScreen: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.locale) private var locale
    #if os(macOS)
    @Environment(\.controlActiveState) private var controlActiveState
    #endif

    private let store: VaultStore
    private let account: AccountInfo
    private let isBiometricAutoTriggerPaused: Bool
    private let onSignOut: () -> Void
    private let onUnlocked: (() -> Void)?

    @State private var password = ""
    @State private var showPassword = false
    @State private var showPasswordInput = false
    @State private var isUnlocking = false
    @State private var errorMessage: String?
    @State private var showSignOutConfirmation = false
    @State private var hasAttemptedAutoBiometrics = false
    @State private var successCount = 0
    @State private var failCount = 0
    @FocusState private var isPasswordFieldFocused: Bool

    public init(
        store: VaultStore,
        account: AccountInfo,
        isBiometricAutoTriggerPaused: Bool = false,
        onSignOut: @escaping () -> Void,
        onUnlocked: (() -> Void)? = nil
    ) {
        self.store = store
        self.account = account
        self.isBiometricAutoTriggerPaused = isBiometricAutoTriggerPaused
        self.onSignOut = onSignOut
        self.onUnlocked = onUnlocked
    }

    private var canUseBiometrics: Bool {
        account.biometricUnlockEnabled && store.biometricAvailable
    }

    public var body: some View {
        VStack(spacing: VaultTokens.Spacing.xl) {
            Spacer()

            VStack(spacing: VaultTokens.Spacing.md) {
                OpenVaultLockBadgeIcon(size: 64)
                Text("OpenVault", bundle: .module)
                    .font(.title2.weight(.bold))
                Text(account.email)
                    .font(VaultTokens.Typography.subheadline)
                    .foregroundStyle(.secondary)
            }

            if let errorMessage {
                ErrorBannerView(message: errorMessage)
                    .frame(maxWidth: 360)
            }

            VStack(spacing: VaultTokens.Spacing.md) {
                if !showPasswordInput && canUseBiometrics {
                    #if os(macOS)
                    ProminentActionButton(
                        title: VaultSharedStrings.localized("Unlock with Touch ID", locale: locale),
                        systemImage: "touchid",
                        isLoading: isUnlocking,
                        action: { triggerBiometricUnlock() }
                    )
                    #else
                    ProminentActionButton(
                        title: VaultSharedStrings.localized("Unlock with Face ID", locale: locale),
                        systemImage: "faceid",
                        isLoading: isUnlocking,
                        action: { triggerBiometricUnlock() }
                    )
                    #endif

                    Button {
                        showPasswordInput = true
                        errorMessage = nil
                        isPasswordFieldFocused = true
                    } label: {
                        Text("Use Master Password", bundle: .module)
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(.secondary)
                } else {
                    HStack {
                        Group {
                            if showPassword {
                                TextField(text: $password, prompt: Text("Master Password", bundle: .module)) {
                                    Text("Master Password", bundle: .module)
                                }
                            } else {
                                SecureField(text: $password, prompt: Text("Master Password", bundle: .module)) {
                                    Text("Master Password", bundle: .module)
                                }
                            }
                        }
                        .textContentType(.password)
                        .focused($isPasswordFieldFocused)
                        .onSubmit { submitPassword() }

                        Button { showPassword.toggle() } label: {
                            Image(systemName: showPassword ? "eye.slash" : "eye").foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(12)
                    .background(VaultTokens.Colors.cardBackground, in: RoundedRectangle(cornerRadius: 12))

                    ProminentActionButton(
                        title: VaultSharedStrings.localized("Unlock", locale: locale),
                        isLoading: isUnlocking,
                        action: { submitPassword() }
                    )
                    .disabled(password.isEmpty || isUnlocking)

                    if canUseBiometrics {
                        Button {
                            showPasswordInput = false
                            password = ""
                            errorMessage = nil
                            triggerBiometricUnlock()
                        } label: {
                            #if os(macOS)
                            Label { Text("Use Touch ID", bundle: .module) } icon: { Image(systemName: "touchid") }
                            #else
                            Label { Text("Use Face ID", bundle: .module) } icon: { Image(systemName: "faceid") }
                            #endif
                        }
                        .buttonStyle(.plain)
                        .foregroundStyle(.secondary)
                    }
                }
            }
            .frame(maxWidth: 340)

            Spacer()

            Button(role: .destructive) { showSignOutConfirmation = true } label: {
                Text("Sign Out", bundle: .module)
                    .font(VaultTokens.Typography.footnote)
            }
            .buttonStyle(.plain)
            .padding(.bottom, VaultTokens.Spacing.lg)
        }
        .padding(VaultTokens.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        .vaultHaptic(.success, trigger: successCount)
        .vaultHaptic(.error, trigger: failCount)
        .confirmationDialog(Text("Sign Out of OpenVault?", bundle: .module), isPresented: $showSignOutConfirmation, titleVisibility: .visible) {
            Button(role: .destructive, action: onSignOut) { Text("Sign Out", bundle: .module) }
            Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
        }
        .task(id: account.id) {
            showPasswordInput = !canUseBiometrics
            if showPasswordInput {
                isPasswordFieldFocused = true
            } else if !isBiometricAutoTriggerPaused && !hasAttemptedAutoBiometrics {
                #if os(macOS)
                if controlActiveState == .key {
                    hasAttemptedAutoBiometrics = true
                    triggerBiometricUnlock()
                }
                #else
                hasAttemptedAutoBiometrics = true
                triggerBiometricUnlock()
                #endif
            }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active { password = "" }
        }
        .onDisappear { password = "" }
    }

    private func triggerBiometricUnlock() {
        guard !isUnlocking else { return }
        isUnlocking = true
        errorMessage = nil
        Task {
            defer { isUnlocking = false }
            do {
                try await store.unlockWithBiometrics()
                successCount &+= 1
                onUnlocked?()
            } catch VaultCoreError.securityBridge(.userCancelled), VaultCoreError.cancelled {
                showPasswordInput = true
                isPasswordFieldFocused = true
            } catch {
                failCount &+= 1
                errorMessage = VaultFeedbackFormatter.message(for: error)
                showPasswordInput = true
                isPasswordFieldFocused = true
            }
        }
    }

    private func submitPassword() {
        let candidate = password
        guard !candidate.isEmpty, !isUnlocking else { return }
        password = ""
        isUnlocking = true
        errorMessage = nil
        Task {
            defer { isUnlocking = false }
            do {
                try await store.unlockWithPassword(candidate)
                successCount &+= 1
                onUnlocked?()
            } catch {
                failCount &+= 1
                errorMessage = VaultFeedbackFormatter.message(for: error)
                isPasswordFieldFocused = true
            }
        }
    }
}
