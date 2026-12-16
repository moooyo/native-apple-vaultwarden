import SwiftUI
import VaultCore
import VaultPrimitives

/// Single-page sign-in screen:
/// - Server on top, Email & Master Password paired together underneath.
/// - Fixed-top layout on macOS so icon & title never shift between credentials and 2FA.
/// - Auto-focused 6-digit 2FA input, Return submits on both steps, centered "Remember"
///   checkbox / reserved Resend slot so switching Authenticator <-> Email causes zero jump.
public struct LoginScreen: View {
    @Environment(\.platformBridge) var platformBridge
    @Environment(\.accessibilityReduceMotion) var reduceMotion
    @Environment(\.colorScheme) var colorScheme
    @Environment(\.colorSchemeContrast) var colorSchemeContrast
    @Environment(\.dynamicTypeSize) var dynamicTypeSize
    @Environment(\.locale) var locale
    #if os(macOS)
    @Environment(\.controlActiveState) var controlActiveState
    #endif

    let viewModel: LoginViewModel
    let onAuthenticated: () -> Void

    @State var showPassword = false
    @State var isPresentingOtherServerAlert = false
    @State var otherServerDraft = ""
    @State var isPresentingHomelabSheet = false
    @State var isPresentingPasswordHintAlert = false
    @State var passwordHintEmailDraft = ""
    @State var showHelpPopover = false
    @State var emailResentBanner = false
    @State var authFailureCount = 0
    @State var authSuccessCount = 0
    @State var isPerformingWebAuthn = false
    @FocusState var focusedField: LoginField?

    enum LoginField: Hashable {
        case server
        case email
        case password
        case twoFactorCode
    }

    public init(
        viewModel: LoginViewModel,
        onAuthenticated: @escaping () -> Void
    ) {
        self.viewModel = viewModel
        self.onAuthenticated = onAuthenticated
    }

    public var body: some View {
        @Bindable var viewModel = viewModel

        Group {
            #if os(macOS)
            macLoginLayout(viewModel: viewModel)
            #else
            iosLoginLayout(viewModel: viewModel)
            #endif
        }
        .vaultHaptic(.error, trigger: authFailureCount)
        .vaultHaptic(.success, trigger: authSuccessCount)
        .onChange(of: viewModel.twoFactorChallenge != nil) { _, isTwoFactor in
            if isTwoFactor {
                isPresentingHomelabSheet = false
                emailResentBanner = false
                Task { @MainActor in
                    focusedField = .twoFactorCode
                }
            }
        }
        .onChange(of: viewModel.twoFactorProvider) { _, _ in
            emailResentBanner = false
        }
        .alert(
            Text("Other Server", bundle: .module),
            isPresented: $isPresentingOtherServerAlert
        ) {
            TextField(
                text: $otherServerDraft,
                prompt: Text("https://vault.example.com", bundle: .module)
            ) {
                Text("Server URL", bundle: .module)
            }
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            .keyboardType(.URL)
            #endif
            .onSubmit {
                let trimmed = otherServerDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    viewModel.selectRecentServer(trimmed)
                    otherServerDraft = ""
                    isPresentingOtherServerAlert = false
                }
            }

            Button {
                let trimmed = otherServerDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    viewModel.selectRecentServer(trimmed)
                }
                otherServerDraft = ""
            } label: {
                Text("Save", bundle: .module)
            }
            .disabled(otherServerDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

            Button(role: .cancel) {
                otherServerDraft = ""
            } label: {
                Text("Cancel", bundle: .module)
            }
        }
        .alert(
            Text("Master Password Hint", bundle: .module),
            isPresented: $isPresentingPasswordHintAlert
        ) {
            TextField(
                text: $passwordHintEmailDraft,
                prompt: Text("you@example.com", bundle: .module)
            ) {
                Text("Email Address", bundle: .module)
            }
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            .keyboardType(.emailAddress)
            #endif
            .onSubmit {
                submitPasswordHint()
            }

            Button {
                submitPasswordHint()
            } label: {
                Text("Send Hint", bundle: .module)
            }
            .disabled(!isPasswordHintDraftValid)

            Button(role: .cancel) {
                passwordHintEmailDraft = ""
            } label: {
                Text("Cancel", bundle: .module)
            }
        } message: {
            Text("Enter your account email to receive your master password hint from the server.", bundle: .module)
        }
        .sheet(isPresented: $isPresentingHomelabSheet) {
            HomelabNetworkSheet(
                loginViewModel: viewModel,
                onDismiss: { isPresentingHomelabSheet = false }
            )
        }
    }

    // MARK: - Shared Helpers & Actions

    func loginFieldBorderColor(isFocused: Bool, unfocusedSeparatorOpacity: Double) -> Color {
        if isFocused {
            return Color.accentColor.opacity(0.85)
        }
        return colorSchemeContrast == .increased
            ? VaultTokens.Colors.highContrastBorder
            : VaultTokens.Colors.separator.opacity(unfocusedSeparatorOpacity)
    }

    func loginFieldBorderWidth(isFocused: Bool) -> CGFloat {
        isFocused ? 1.5 : (colorSchemeContrast == .increased ? 1 : 0.5)
    }

    func homelabSummaryText(for viewModel: LoginViewModel) -> String {
        HomelabNetworkSummary.summaryText(
            identityURL: viewModel.homelab.identityURL,
            apiURL: viewModel.homelab.apiURL,
            config: viewModel.homelab.stagedNetworkConfig,
            locale: locale
        )
    }

    func homelabSummaryButton(viewModel: LoginViewModel) -> some View {
        let summary = homelabSummaryText(for: viewModel)
        return Button {
            isPresentingHomelabSheet = true
        } label: {
            HStack(spacing: 6) {
                Image(systemName: "network.badge.shield.half.filled")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(VaultTokens.Colors.strong)
                    .accessibilityHidden(true)
                Text(summary)
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .multilineTextAlignment(.leading)
                #if os(macOS)
                Spacer(minLength: 0)
                #endif
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(
                VaultTokens.Colors.strong.opacity(0.10),
                in: RoundedRectangle(cornerRadius: 8, style: .continuous)
            )
        }
        .buttonStyle(.plain)
        .disabled(viewModel.isSubmitting)
        .accessibilityIdentifier("login-homelab-summary-button")
        .accessibilityLabel(Text("Homelab Networking", bundle: .module))
        .accessibilityValue(Text(summary))
    }

    var isPasswordHintDraftValid: Bool {
        let trimmed = passwordHintEmailDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        return !trimmed.isEmpty && trimmed.contains("@")
    }

    func openPasswordHintAlert() {
        passwordHintEmailDraft = viewModel.email.trimmingCharacters(in: .whitespacesAndNewlines)
        isPresentingPasswordHintAlert = true
    }

    func submitPasswordHint() {
        let email = passwordHintEmailDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !email.isEmpty, email.contains("@") else { return }
        isPresentingPasswordHintAlert = false
        passwordHintEmailDraft = ""
        Task {
            _ = await viewModel.requestPasswordHint(email: email)
        }
    }

    func submitLogin() {
        guard viewModel.canSubmit else { return }
        Task {
            let outcome = await viewModel.submit()
            if case .authenticated = outcome {
                authSuccessCount &+= 1
                onAuthenticated()
            } else if viewModel.errorMessage != nil {
                authFailureCount &+= 1
            }
        }
    }

    func submitWebAuthnLogin() {
        guard !isPerformingWebAuthn, !viewModel.isSubmitting else { return }
        guard let challenge = viewModel.activeWebAuthnChallenge else {
            viewModel.errorMessage = VaultCoreError.invalidInput(
                "WebAuthn challenge metadata is missing from the server response."
            ).localizedDescription
            authFailureCount &+= 1
            return
        }

        isPerformingWebAuthn = true
        viewModel.errorMessage = nil
        Task {
            defer { isPerformingWebAuthn = false }
            do {
                guard let tokenJSON = try await platformBridge.performWebAuthnTwoFactorAssertion(challenge) else {
                    return
                }
                guard viewModel.activeWebAuthnChallenge == challenge else {
                    return
                }
                let outcome = await viewModel.submitWebAuthnAssertion(tokenJSON)
                if case .authenticated = outcome {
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

    func serverHostname(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        if let url = URL(string: trimmed), let host = url.host, !host.isEmpty {
            return host
        }
        return trimmed
            .replacingOccurrences(of: "https://", with: "")
            .replacingOccurrences(of: "http://", with: "")
            .split(separator: "/")
            .first
            .map(String.init) ?? trimmed
    }
}
