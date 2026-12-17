import SwiftUI
import VaultBase
import VaultCore

/// Unified cross-platform vault lock screen backed directly by `VaultStore`.
public struct UnlockScreen: View {
    @Environment(\.scenePhase) private var scenePhase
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
                    .font(VaultTokens.Typography.title)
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
                    Button(action: triggerBiometricUnlock) {
                        HStack(spacing: VaultTokens.Spacing.sm) {
                            if isUnlocking { ProgressView().controlSize(.small) }
                            else {
                                #if os(macOS)
                                Image(systemName: "touchid")
                                #else
                                Image(systemName: "faceid")
                                #endif
                            }
                            #if os(macOS)
                            Text("Unlock with Touch ID", bundle: .module).fontWeight(.semibold)
                            #else
                            Text("Unlock with Face ID", bundle: .module).fontWeight(.semibold)
                            #endif
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(isUnlocking)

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

                    Button(action: submitPassword) {
                        HStack(spacing: VaultTokens.Spacing.sm) {
                            if isUnlocking { ProgressView().controlSize(.small) }
                            Text("Unlock", bundle: .module).fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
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
        .sensoryFeedback(.success, trigger: successCount)
        .sensoryFeedback(.error, trigger: failCount)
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
                errorMessage = VaultCoreError.map(error).localizedDescription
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
                errorMessage = VaultCoreError.map(error).localizedDescription
                isPasswordFieldFocused = true
            }
        }
    }
}
