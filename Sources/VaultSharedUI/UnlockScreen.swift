import SwiftUI
import VaultCoreAPI
import VaultProtocol
import VaultDesignSystem
import VaultViewModels

/// Vault lock screen supporting biometric unlock via `PlatformBridge`, master-password
/// fallback, and confirmed sign-out.
public struct UnlockScreen: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.locale) private var locale

    private let viewModel: UnlockViewModel
    private let onSignOut: () -> Void

    @State private var showSignOutConfirmation = false
    @State private var showPassword = false
    @State private var hasAttemptedAutoBiometrics = false
    @State private var wasBackgrounded = false

    public init(
        viewModel: UnlockViewModel,
        onSignOut: @escaping () -> Void
    ) {
        self.viewModel = viewModel
        self.onSignOut = onSignOut
    }

    public var body: some View {
        @Bindable var viewModel = viewModel

        ScrollView {
            VStack(spacing: VaultTokens.Spacing.xl) {
                headerSection

                ConcentricRectangleCard {
                    VStack(spacing: VaultTokens.Spacing.lg) {
                        if viewModel.account.biometricEnabled && !viewModel.showPasswordInput {
                            biometricSection(viewModel: viewModel)
                        } else {
                            passwordSection(viewModel: viewModel)
                        }
                    }
                }

                if let error = viewModel.errorMessage {
                    ErrorBannerView(message: error)
                }

                Button(role: .destructive) {
                    showSignOutConfirmation = true
                } label: {
                    Text("Sign Out", bundle: .module)
                        .font(VaultTokens.Typography.subheadline.weight(.medium))
                }
                .buttonStyle(.plain)
                .foregroundStyle(.red)
                .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
            }
            .frame(maxWidth: 400)
            .frame(maxWidth: .infinity)
            .padding(VaultTokens.Spacing.xl)
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        .task(id: viewModel.account.id) {
            hasAttemptedAutoBiometrics = false
            await triggerBiometricsIfEligible(automatic: true)
        }
        .onChange(of: scenePhase) { _, newPhase in
            switch newPhase {
            case .background:
                wasBackgrounded = true
            case .active:
                if wasBackgrounded {
                    wasBackgrounded = false
                    Task {
                        await triggerBiometricsIfEligible(automatic: true)
                    }
                }
            default:
                break
            }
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
                "Signing out removes the locally cached vault and encryption keys for \(viewModel.account.email) from this device.",
                bundle: .module
            )
        }
    }

    // MARK: - Subviews

    private var headerSection: some View {
        VStack(spacing: VaultTokens.Spacing.md) {
            OpenVaultMark(size: 64)

            Text("Vault Locked", bundle: .module)
                .font(VaultTokens.Typography.title)

            VStack(spacing: VaultTokens.Spacing.xxs) {
                Text(viewModel.account.email)
                    .font(VaultTokens.Typography.subheadline.weight(.medium))
                    .foregroundStyle(.primary)

                Text(viewModel.account.serverURL)
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
        }
    }

    @ViewBuilder
    private func biometricSection(viewModel: UnlockViewModel) -> some View {
        VStack(spacing: VaultTokens.Spacing.lg) {
            Image(systemName: "touchid")
                .font(.system(size: 40, weight: .regular))
                .foregroundStyle(Color.accentColor)
                .accessibilityHidden(true)

            Text("Unlock with biometrics to access your vault.", bundle: .module)
                .font(VaultTokens.Typography.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)

            ProminentActionButton(
                "Unlock with Biometrics",
                bundle: .module,
                systemImage: "faceid",
                isLoading: viewModel.isVerifying
            ) {
                Task {
                    await triggerBiometricsIfEligible(automatic: false)
                }
            }
            .disabled(!viewModel.canRetryBiometrics || viewModel.isVerifying)

            Button {
                viewModel.switchToPasswordInput()
            } label: {
                Text("Use Master Password", bundle: .module)
                    .font(VaultTokens.Typography.subheadline)
            }
            .buttonStyle(.borderless)
            .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
        }
    }

    @ViewBuilder
    private func passwordSection(viewModel: UnlockViewModel) -> some View {
        @Bindable var viewModel = viewModel

        VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
            Text("Master Password", bundle: .module)
                .font(VaultTokens.Typography.footnote.weight(.medium))
                .foregroundStyle(.secondary)

            HStack(spacing: VaultTokens.Spacing.xs) {
                Group {
                    if showPassword {
                        TextField(
                            text: $viewModel.password,
                            prompt: Text("Enter master password", bundle: .module)
                        ) {
                            Text("Master Password", bundle: .module)
                        }
                    } else {
                        SecureField(
                            text: $viewModel.password,
                            prompt: Text("Enter master password", bundle: .module)
                        ) {
                            Text("Master Password", bundle: .module)
                        }
                    }
                }
                .textFieldStyle(.roundedBorder)
                .textContentType(.password)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .onSubmit {
                    submitPassword()
                }

                Button {
                    showPassword.toggle()
                } label: {
                    Image(systemName: showPassword ? "eye.slash" : "eye")
                        .foregroundStyle(.secondary)
                        .frame(minWidth: 36, minHeight: 36)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(
                    showPassword
                        ? Text("Hide password", bundle: .module)
                        : Text("Show password", bundle: .module)
                )
            }

            ProminentActionButton(
                "Unlock Vault",
                bundle: .module,
                systemImage: "lock.open.fill",
                isLoading: viewModel.isVerifying
            ) {
                submitPassword()
            }
            .disabled(viewModel.password.isEmpty || viewModel.isVerifying)

            if viewModel.canRetryBiometrics {
                Button {
                    Task {
                        await triggerBiometricsIfEligible(automatic: false)
                    }
                } label: {
                    Label {
                        Text("Unlock with Biometrics", bundle: .module)
                    } icon: {
                        Image(systemName: "faceid")
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(viewModel.isVerifying)
            }
        }
    }

    // MARK: - Actions

    private func submitPassword() {
        guard !viewModel.password.isEmpty, !viewModel.isVerifying else { return }
        Task {
            await viewModel.unlockWithPassword()
        }
    }

    private func triggerBiometricsIfEligible(automatic: Bool) async {
        guard viewModel.account.biometricEnabled,
              viewModel.canRetryBiometrics,
              !viewModel.isVerifying else {
            return
        }
        if automatic && hasAttemptedAutoBiometrics {
            return
        }
        if automatic {
            hasAttemptedAutoBiometrics = true
        }

        let reason = VaultSharedStrings.localized(
            "Unlock OpenVault to access your vault",
            locale: locale
        )

        do {
            let externalizedContext = try await platformBridge.evaluateBiometricsForUnlock(reason: reason)
            _ = await viewModel.unlockWithBiometrics(
                reason: reason,
                externalizedContext: externalizedContext
            )
        } catch {
            // Silent cancellation on automatic trigger; fall back to master password if unavailable.
            if !automatic {
                viewModel.switchToPasswordInput()
            }
        }
    }
}
