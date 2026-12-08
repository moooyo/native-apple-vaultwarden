import SwiftUI
import VaultCoreAPI
import VaultDesignSystem
import VaultProtocol
import VaultViewModels

/// Single-page sign-in screen supporting self-hosted servers, recent server selection,
/// optional split Identity/API URLs, and server-triggered two-factor authentication.
public struct LoginScreen: View {
    private let viewModel: LoginViewModel
    private let onAuthenticated: () -> Void

    @State private var showAdvancedEndpoints = false
    @State private var showPassword = false

    public init(
        viewModel: LoginViewModel,
        onAuthenticated: @escaping () -> Void
    ) {
        self.viewModel = viewModel
        self.onAuthenticated = onAuthenticated
    }

    public var body: some View {
        @Bindable var viewModel = viewModel

        ScrollView {
            VStack(spacing: VaultTokens.Spacing.xl) {
                headerSection

                if let challenge = viewModel.twoFactorChallenge {
                    twoFactorCard(viewModel: viewModel, challenge: challenge)
                } else {
                    credentialsCard(viewModel: viewModel)
                }

                if let info = viewModel.emailCodeSentMessage {
                    HStack(spacing: VaultTokens.Spacing.sm) {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundStyle(VaultTokens.Colors.strong)
                        Text(info)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.primary)
                        Spacer()
                    }
                    .padding(VaultTokens.Spacing.md)
                    .background(
                        VaultTokens.Colors.strong.opacity(0.10),
                        in: RoundedRectangle(cornerRadius: VaultTokens.compactRadius, style: .continuous)
                    )
                }

                if let error = viewModel.errorMessage {
                    ErrorBannerView(message: error)
                }
            }
            .frame(maxWidth: 420)
            .frame(maxWidth: .infinity)
            .padding(VaultTokens.Spacing.xl)
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
    }

    // MARK: - Header

    private var headerSection: some View {
        VStack(spacing: VaultTokens.Spacing.md) {
            OpenVaultMark(size: 64)

            Text("Sign in to OpenVault", bundle: .module)
                .font(VaultTokens.Typography.title)
                .multilineTextAlignment(.center)

            Text("Connect to your Bitwarden or Vaultwarden server.", bundle: .module)
                .font(VaultTokens.Typography.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
    }

    // MARK: - Credentials Card

    @ViewBuilder
    private func credentialsCard(viewModel: LoginViewModel) -> some View {
        @Bindable var viewModel = viewModel

        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.lg) {
                // Server URL + recent servers menu
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                    HStack {
                        Text("Server URL", bundle: .module)
                            .font(VaultTokens.Typography.footnote.weight(.medium))
                            .foregroundStyle(.secondary)

                        Spacer()

                        if !viewModel.recentServers.isEmpty {
                            Menu {
                                ForEach(viewModel.recentServers, id: \.self) { url in
                                    Button(url) {
                                        viewModel.selectRecentServer(url)
                                    }
                                }
                            } label: {
                                Label {
                                    Text("Recent Servers", bundle: .module)
                                } icon: {
                                    Image(systemName: "clock.arrow.circlepath")
                                }
                                .font(VaultTokens.Typography.caption)
                            }
                        }
                    }

                    TextField(
                        text: $viewModel.serverURL,
                        prompt: Text("https://vault.example.com", bundle: .module)
                    ) {
                        Text("Server URL", bundle: .module)
                    }
                    .textFieldStyle(.roundedBorder)
                    .textContentType(.URL)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    #endif
                }

                DisclosureGroup(isExpanded: $showAdvancedEndpoints) {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                        TextField(
                            text: $viewModel.identityURL,
                            prompt: Text("Identity URL (Optional)", bundle: .module)
                        ) {
                            Text("Identity URL", bundle: .module)
                        }
                        .textFieldStyle(.roundedBorder)
                        .textContentType(.URL)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif

                        TextField(
                            text: $viewModel.apiURL,
                            prompt: Text("API URL (Optional)", bundle: .module)
                        ) {
                            Text("API URL", bundle: .module)
                        }
                        .textFieldStyle(.roundedBorder)
                        .textContentType(.URL)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif
                    }
                    .padding(.top, VaultTokens.Spacing.xs)
                } label: {
                    Text("Custom Server Endpoints", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                }

                Divider()

                // Email
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                    Text("Email Address", bundle: .module)
                        .font(VaultTokens.Typography.footnote.weight(.medium))
                        .foregroundStyle(.secondary)

                    TextField(
                        text: $viewModel.email,
                        prompt: Text("you@example.com", bundle: .module)
                    ) {
                        Text("Email Address", bundle: .module)
                    }
                    .textFieldStyle(.roundedBorder)
                    .textContentType(.emailAddress)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.emailAddress)
                    #endif
                }

                // Master Password
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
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
                            submitLogin()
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
                }

                ProminentActionButton(
                    "Sign In",
                    bundle: .module,
                    systemImage: "arrow.right.circle.fill",
                    isLoading: viewModel.isSubmitting
                ) {
                    submitLogin()
                }
                .disabled(!viewModel.canSubmit)
            }
        }
    }

    // MARK: - Two-Factor Challenge Card

    @ViewBuilder
    private func twoFactorCard(
        viewModel: LoginViewModel,
        challenge: TwoFactorChallenge
    ) -> some View {
        @Bindable var viewModel = viewModel

        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.lg) {
                HStack {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                        Text("Two-Step Verification", bundle: .module)
                            .font(VaultTokens.Typography.headline)

                        if let hint = challenge.emailHint, !hint.isEmpty {
                            Text("Verification email: \(hint)", bundle: .module)
                                .font(VaultTokens.Typography.footnote)
                                .foregroundStyle(.secondary)
                        } else {
                            Text("Enter the verification code from your second factor.", bundle: .module)
                                .font(VaultTokens.Typography.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }

                    Spacer()
                }

                if challenge.providers.count > 1 {
                    Picker(selection: $viewModel.twoFactorProvider) {
                        ForEach(challenge.providers, id: \.self) { provider in
                            provider.labelText
                                .tag(Optional(provider))
                        }
                    } label: {
                        Text("Verification Method", bundle: .module)
                    }
                    .pickerStyle(.menu)
                } else if let provider = viewModel.twoFactorProvider {
                    HStack {
                        Text("Method", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                        Spacer()
                        provider.labelText
                            .font(VaultTokens.Typography.subheadline.weight(.medium))
                    }
                }

                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                    Text("Verification Code", bundle: .module)
                        .font(VaultTokens.Typography.footnote.weight(.medium))
                        .foregroundStyle(.secondary)

                    TextField(
                        text: $viewModel.twoFactorCode,
                        prompt: Text("6-digit code", bundle: .module)
                    ) {
                        Text("Verification Code", bundle: .module)
                    }
                    .textFieldStyle(.roundedBorder)
                    .font(VaultTokens.Typography.monospacedSecret)
                    .textContentType(.oneTimeCode)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .onSubmit {
                        submitLogin()
                    }
                }

                if viewModel.twoFactorProvider == .email {
                    Button {
                        Task {
                            await viewModel.requestEmailCode()
                        }
                    } label: {
                        HStack(spacing: VaultTokens.Spacing.xs) {
                            if viewModel.isRequestingEmailCode {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Image(systemName: "envelope.badge")
                            }
                            Text("Send Verification Email", bundle: .module)
                        }
                    }
                    .buttonStyle(.bordered)
                    .disabled(viewModel.isRequestingEmailCode)
                }

                Toggle(isOn: $viewModel.rememberTwoFactor) {
                    Text("Remember this device", bundle: .module)
                        .font(VaultTokens.Typography.subheadline)
                }

                VStack(spacing: VaultTokens.Spacing.sm) {
                    ProminentActionButton(
                        "Verify & Sign In",
                        bundle: .module,
                        systemImage: "checkmark.shield.fill",
                        isLoading: viewModel.isSubmitting
                    ) {
                        submitLogin()
                    }
                    .disabled(!viewModel.canSubmit)

                    Button(role: .cancel) {
                        viewModel.cancelTwoFactor()
                    } label: {
                        Text("Back to Sign In", bundle: .module)
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                }
            }
        }
    }

    // MARK: - Actions

    private func submitLogin() {
        guard viewModel.canSubmit else { return }
        Task {
            let outcome = await viewModel.submit()
            if case .authenticated = outcome {
                onAuthenticated()
            }
        }
    }
}
