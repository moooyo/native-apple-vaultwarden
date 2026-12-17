import SwiftUI
import VaultBase
import VaultCore

/// Unified cross-platform single-server sign-in screen.
public struct LoginScreen: View {
    @Environment(\.scenePhase) private var scenePhase

    private let viewModel: LoginViewModel
    private let onAuthenticated: () -> Void

    @State private var showPassword = false
    @State private var isPresentingHomelabSheet = false
    @State private var isPresentingPasswordHintAlert = false
    @State private var passwordHintEmailDraft = ""
    @State private var authFailureCount = 0
    @State private var authSuccessCount = 0
    @State private var isPerformingWebAuthn = false
    @FocusState private var focusedField: LoginField?

    private enum LoginField: Hashable { case server, email, password, twoFactorCode }

    public init(viewModel: LoginViewModel, onAuthenticated: @escaping () -> Void) {
        self.viewModel = viewModel
        self.onAuthenticated = onAuthenticated
    }

    public var body: some View {
        @Bindable var viewModel = viewModel

        ScrollView {
            VStack(spacing: VaultTokens.Spacing.lg) {
                headerSection
                if let challenge = viewModel.twoFactorChallenge {
                    twoFactorCard(viewModel: viewModel, challenge: challenge)
                } else {
                    credentialsCard(viewModel: viewModel)
                }
            }
            .frame(maxWidth: 420)
            .padding(.horizontal, VaultTokens.Spacing.xl)
            .padding(.vertical, 32)
            .frame(maxWidth: .infinity)
        }
        .scrollBounceBehavior(.basedOnSize)
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        .sensoryFeedback(.error, trigger: authFailureCount)
        .sensoryFeedback(.success, trigger: authSuccessCount)
        .onChange(of: viewModel.twoFactorChallenge != nil) { _, is2FA in
            if is2FA {
                isPresentingHomelabSheet = false
                focusedField = .twoFactorCode
            }
        }
        .alert(Text("Master Password Hint", bundle: .module), isPresented: $isPresentingPasswordHintAlert) {
            TextField(text: $passwordHintEmailDraft, prompt: Text("you@example.com", bundle: .module)) {
                Text("Email Address", bundle: .module)
            }
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            .keyboardType(.emailAddress)
            #endif
            Button { submitPasswordHint() } label: { Text("Send Hint", bundle: .module) }
                .disabled(!isPasswordHintDraftValid)
            Button(role: .cancel) { passwordHintEmailDraft = "" } label: { Text("Cancel", bundle: .module) }
        } message: {
            Text("Enter your account email to receive your master password hint from the server.", bundle: .module)
        }
        .sheet(isPresented: $isPresentingHomelabSheet) {
            HomelabNetworkSheet(loginViewModel: viewModel, onDismiss: { isPresentingHomelabSheet = false })
        }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active {
                showPassword = false
                viewModel.clearSecretsOnBackground()
            }
        }
    }

    private var headerSection: some View {
        VStack(spacing: VaultTokens.Spacing.sm) {
            OpenVaultAppIconTile(size: 64)
            Text("OpenVault").font(.title2.weight(.bold))
            Text(
                viewModel.twoFactorChallenge == nil
                    ? "Sign in to your Vaultwarden server"
                    : "Two-Step Verification",
                bundle: .module
            )
            .font(VaultTokens.Typography.subheadline)
            .foregroundStyle(.secondary)
            .multilineTextAlignment(.center)
        }
    }

    @ViewBuilder
    private func credentialsCard(viewModel: LoginViewModel) -> some View {
        @Bindable var viewModel = viewModel
        VStack(spacing: VaultTokens.Spacing.md) {
            if let error = viewModel.errorMessage { ErrorBannerView(message: error) }
            if let hint = viewModel.passwordHintMessage { StatusNoticeBannerView(message: hint) }

            ConcentricRectangleCard {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Server", bundle: .module).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                        TextField(text: $viewModel.serverURL, prompt: Text("https://vault.example.com", bundle: .module)) {
                            Text("Server URL", bundle: .module)
                        }
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        .textContentType(.URL)
                        #endif
                        .focused($focusedField, equals: .server)
                        .onSubmit { focusedField = .email }
                        .accessibilityIdentifier("login-server-field")
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Text("Email", bundle: .module).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                        TextField(text: $viewModel.email, prompt: Text("you@example.com", bundle: .module)) {
                            Text("Email", bundle: .module)
                        }
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.emailAddress)
                        .textContentType(.username)
                        #endif
                        .focused($focusedField, equals: .email)
                        .onSubmit { focusedField = .password }
                        .accessibilityIdentifier("login-email-field")
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Text("Master Password", bundle: .module).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                        HStack(spacing: 8) {
                            Group {
                                if showPassword {
                                    TextField(text: $viewModel.password, prompt: Text("Enter master password", bundle: .module)) {
                                        Text("Master Password", bundle: .module)
                                    }
                                } else {
                                    SecureField(text: $viewModel.password, prompt: Text("Enter master password", bundle: .module)) {
                                        Text("Master Password", bundle: .module)
                                    }
                                }
                            }
                            .textFieldStyle(.roundedBorder)
                            .focused($focusedField, equals: .password)
                            .onSubmit { submitLogin() }
                            .accessibilityIdentifier("login-password-field")

                            Button { showPassword.toggle() } label: {
                                Image(systemName: showPassword ? "eye.slash" : "eye").foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                        }
                    }

                    if viewModel.hasHomelabOverrides {
                        Button { isPresentingHomelabSheet = true } label: {
                            HStack(spacing: 6) {
                                Image(systemName: "network.badge.shield.half.filled")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(VaultTokens.Colors.strong)
                                Text("Custom HTTP headers configured", bundle: .module)
                                    .font(VaultTokens.Typography.caption)
                                    .foregroundStyle(.secondary)
                                Spacer(minLength: 0)
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(VaultTokens.Colors.strong.opacity(0.10), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                        }
                        .buttonStyle(.plain)
                        .disabled(viewModel.isSubmitting)
                    }
                }
            }

            Button(action: submitLogin) {
                HStack(spacing: VaultTokens.Spacing.sm) {
                    if viewModel.isSubmitting { ProgressView().controlSize(.small) }
                    Text("Sign In", bundle: .module).fontWeight(.semibold)
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(!viewModel.canSubmit)
            .accessibilityIdentifier("login-submit-button")

            HStack(spacing: VaultTokens.Spacing.lg) {
                Button { isPresentingHomelabSheet = true } label: {
                    Label { Text("Homelab Networking", bundle: .module) } icon: { Image(systemName: "network.badge.shield.half.filled") }
                        .font(VaultTokens.Typography.footnote)
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)

                Spacer()

                Button { openPasswordHintAlert() } label: {
                    Text("Get Password Hint", bundle: .module).font(VaultTokens.Typography.footnote)
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
                .disabled(viewModel.isRequestingPasswordHint)
            }
            .padding(.horizontal, 4)
        }
    }

    @ViewBuilder
    private func twoFactorCard(viewModel: LoginViewModel, challenge: TwoFactorChallenge) -> some View {
        @Bindable var viewModel = viewModel
        VStack(spacing: VaultTokens.Spacing.md) {
            if let error = viewModel.errorMessage { ErrorBannerView(message: error) }
            if let sent = viewModel.emailCodeSentMessage { StatusNoticeBannerView(message: sent) }

            ConcentricRectangleCard {
                VStack(spacing: VaultTokens.Spacing.md) {
                    if challenge.providers.count > 1 {
                        Picker(selection: $viewModel.twoFactorProvider) {
                            ForEach(challenge.providers, id: \.self) { provider in
                                provider.labelText.tag(Optional(provider))
                            }
                        } label: { Text("Method", bundle: .module) }
                        .pickerStyle(.menu)
                    }

                    if viewModel.isWebAuthnTwoFactorActive {
                        VStack(spacing: VaultTokens.Spacing.sm) {
                            Image(systemName: "key.radiowaves.forward.fill")
                                .font(.system(size: 32))
                                .foregroundStyle(Color.accentColor)
                            Text("Use your security key or passkey to complete sign-in.", bundle: .module)
                                .font(VaultTokens.Typography.subheadline)
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)
                        }
                        .padding(.vertical, VaultTokens.Spacing.sm)
                    } else if viewModel.twoFactorProvider == .authenticator || viewModel.twoFactorProvider == .email {
                        TextField(text: $viewModel.twoFactorCode, prompt: Text("000000", bundle: .module)) {
                            Text("6-digit verification code", bundle: .module)
                        }
                        .font(.system(.title2, design: .monospaced).weight(.semibold))
                        .multilineTextAlignment(.center)
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .keyboardType(.numberPad)
                        .textContentType(.oneTimeCode)
                        #endif
                        .focused($focusedField, equals: .twoFactorCode)
                        .onSubmit { submitLogin() }
                        .accessibilityIdentifier("login-2fa-code-field")
                    } else {
                        TextField(text: $viewModel.twoFactorCode, prompt: Text("Verification code", bundle: .module)) {
                            Text("Verification code", bundle: .module)
                        }
                        .textFieldStyle(.roundedBorder)
                        .focused($focusedField, equals: .twoFactorCode)
                        .onSubmit { submitLogin() }
                    }

                    if viewModel.twoFactorProvider == .email {
                        Button { Task { await viewModel.requestEmailCode() } } label: {
                            Text(viewModel.isRequestingEmailCode ? "Sending…" : "Send Verification Email", bundle: .module)
                                .font(VaultTokens.Typography.footnote)
                        }
                        .disabled(viewModel.isRequestingEmailCode)
                    }

                    Toggle(isOn: $viewModel.rememberTwoFactor) {
                        Text("Remember this device", bundle: .module).font(VaultTokens.Typography.subheadline)
                    }
                }
            }

            if viewModel.isWebAuthnTwoFactorActive {
                Button(action: submitWebAuthnLogin) {
                    HStack(spacing: VaultTokens.Spacing.sm) {
                        if isPerformingWebAuthn || viewModel.isSubmitting { ProgressView().controlSize(.small) }
                        else { Image(systemName: "key.fill") }
                        Text("Verify with Security Key", bundle: .module).fontWeight(.semibold)
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(isPerformingWebAuthn || viewModel.isSubmitting)
            } else {
                Button(action: submitLogin) {
                    HStack(spacing: VaultTokens.Spacing.sm) {
                        if viewModel.isSubmitting { ProgressView().controlSize(.small) }
                        Text("Verify", bundle: .module).fontWeight(.semibold)
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(!viewModel.canSubmit)
            }

            Button { viewModel.cancelTwoFactor() } label: {
                Text("Back to Sign In", bundle: .module).font(VaultTokens.Typography.footnote)
            }
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)
        }
    }

    private var isPasswordHintDraftValid: Bool {
        let trimmed = passwordHintEmailDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        return !trimmed.isEmpty && trimmed.contains("@")
    }

    private func openPasswordHintAlert() {
        passwordHintEmailDraft = viewModel.email.trimmingCharacters(in: .whitespacesAndNewlines)
        isPresentingPasswordHintAlert = true
    }

    private func submitPasswordHint() {
        let email = passwordHintEmailDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !email.isEmpty, email.contains("@") else { return }
        isPresentingPasswordHintAlert = false
        passwordHintEmailDraft = ""
        viewModel.email = email
        Task { await viewModel.requestPasswordHint() }
    }

    private func submitLogin() {
        guard viewModel.canSubmit else { return }
        Task {
            if await viewModel.submit() != nil {
                authSuccessCount &+= 1
                onAuthenticated()
            } else if viewModel.errorMessage != nil {
                authFailureCount &+= 1
            }
        }
    }

    private func submitWebAuthnLogin() {
        guard !isPerformingWebAuthn, !viewModel.isSubmitting else { return }
        guard let challenge = viewModel.activeWebAuthnChallenge else {
            viewModel.errorMessage = VaultCoreError.invalidInput("WebAuthn challenge metadata is missing.").localizedDescription
            authFailureCount &+= 1
            return
        }
        isPerformingWebAuthn = true
        viewModel.errorMessage = nil
        Task {
            defer { isPerformingWebAuthn = false }
            do {
                guard let tokenJSON = try await WebAuthnTwoFactorAssertionSession.perform(challenge: challenge),
                      viewModel.activeWebAuthnChallenge == challenge else { return }
                if await viewModel.submitWebAuthnAssertion(tokenJSON) != nil {
                    authSuccessCount &+= 1
                    onAuthenticated()
                } else if viewModel.errorMessage != nil {
                    authFailureCount &+= 1
                }
            } catch {
                guard viewModel.activeWebAuthnChallenge == challenge else { return }
                viewModel.errorMessage = error.localizedDescription
                authFailureCount &+= 1
            }
        }
    }
}
