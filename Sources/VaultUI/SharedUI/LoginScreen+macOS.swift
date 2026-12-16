#if os(macOS)
import SwiftUI
import VaultCore
import VaultPrimitives

extension LoginScreen {
    // MARK: - macOS Compact Fixed-Top Window Layout (560x500)

    func macLoginLayout(viewModel: LoginViewModel) -> some View {
        @Bindable var viewModel = viewModel
        let isTwoFactor = viewModel.twoFactorChallenge != nil

        return VStack(spacing: 0) {
            ScrollView(.vertical) {
                // Fixed top inset so icon & title never shift between Credentials and 2FA
                VStack(spacing: 0) {
                    OpenVaultAppIconTile(size: 64)

                    Text(
                        isTwoFactor ? "Two-Step Verification" : "Sign in to OpenVault",
                        bundle: .module
                    )
                    .font(.system(size: 22, weight: .bold))
                    .multilineTextAlignment(.center)
                    .padding(.top, 16)
                    .contentTransition(.opacity)
                    .accessibilityAddTraits(.isHeader)

                    Group {
                        if let challenge = viewModel.twoFactorChallenge {
                            if let hint = challenge.emailHint, !hint.isEmpty {
                                Text("Verification email: \(hint)", bundle: .module)
                            } else {
                                Text("Enter the verification code from your second factor.", bundle: .module)
                            }
                        } else {
                            Color.clear
                                .frame(height: 0)
                        }
                    }
                    .font(.system(size: 13))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .multilineTextAlignment(.center)
                    .padding(.top, isTwoFactor ? 6 : 0)

                    Group {
                        if let challenge = viewModel.twoFactorChallenge {
                            macTwoFactorFields(viewModel: viewModel, challenge: challenge)
                        } else {
                            macCredentialFields(viewModel: viewModel)
                        }
                    }
                    .frame(width: 340)
                    .padding(.top, 24)

                    if let info = viewModel.passwordHintMessage {
                        Text(info)
                            .font(.system(size: 12))
                            .foregroundStyle(VaultTokens.Colors.strong)
                            .multilineTextAlignment(.center)
                            .frame(width: 340)
                            .padding(.top, 10)
                    }

                    if let error = viewModel.errorMessage {
                        ErrorBannerView(message: error)
                            .frame(width: 340)
                            .padding(.top, 12)
                    }
                }
                .padding(.top, 44)
                .padding(.bottom, 12)
                .frame(maxWidth: .infinity)
            }
            .scrollIndicators(.automatic)
            .scrollBounceBehavior(.basedOnSize)

            // Footer: Help (?) + Network on leading, Back + Sign In / Verify on trailing
            HStack(spacing: 8) {
                Button {
                    showHelpPopover.toggle()
                } label: {
                    Image(systemName: "questionmark")
                        .font(.system(size: 11, weight: .semibold))
                        .frame(width: 24, height: 24)
                }
                .buttonStyle(.bordered)
                .clipShape(Circle())
                .accessibilityLabel(Text("Help", bundle: .module))
                .popover(isPresented: $showHelpPopover, arrowEdge: .top) {
                    VStack(alignment: .leading, spacing: 6) {
                        if isTwoFactor {
                            Text("Two-Step Verification", bundle: .module)
                                .font(.system(size: 13, weight: .semibold))
                            Text("Enter the 6-digit code from your authenticator app or email to finish signing in.", bundle: .module)
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                        } else {
                            Text("Self-Hosted & Official Servers", bundle: .module)
                                .font(.system(size: 13, weight: .semibold))
                            Text("Enter your Vaultwarden or Bitwarden server URL, then sign in with your account email and master password.", bundle: .module)
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(14)
                    .frame(width: 280)
                    .macScreenCaptureProtected()
                }

                if !isTwoFactor {
                    let isConfigured = viewModel.homelab.hasCustomNetworkConfiguration
                    Button {
                        isPresentingHomelabSheet = true
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: isConfigured ? "network.badge.shield.half.filled" : "network")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(isConfigured ? VaultTokens.Colors.strong : .secondary)
                            Text("Network…", bundle: .module)
                                .font(.system(size: 12, weight: .medium))
                            if isConfigured {
                                Circle()
                                    .fill(VaultTokens.Colors.strong)
                                    .frame(width: 6, height: 6)
                                    .accessibilityHidden(true)
                            }
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.regular)
                    .disabled(viewModel.isSubmitting)
                    .accessibilityIdentifier("login-homelab-network-button")
                    .accessibilityLabel(Text("Homelab Networking", bundle: .module))
                    .accessibilityValue(Text(homelabSummaryText(for: viewModel)))
                }

                Spacer()

                if isTwoFactor {
                    Button {
                        withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.28)) {
                            viewModel.cancelTwoFactor()
                        }
                        Task { @MainActor in
                            focusedField = .password
                        }
                    } label: {
                        Text("Back", bundle: .module)
                    }
                    .controlSize(.large)
                    .keyboardShortcut(.cancelAction)
                    .disabled(viewModel.isSubmitting || isPerformingWebAuthn)
                }

                let isWebAuthn = viewModel.isWebAuthnTwoFactorActive
                let canPrimaryAct = isWebAuthn
                    ? (viewModel.activeWebAuthnChallenge != nil && !viewModel.isSubmitting && !isPerformingWebAuthn)
                    : viewModel.canSubmit
                let isActive = canPrimaryAct || viewModel.isSubmitting || isPerformingWebAuthn
                let useDarkHCBlack = isActive && controlActiveState == .key && colorScheme == .dark && colorSchemeContrast == .increased
                Button {
                    if isWebAuthn {
                        submitWebAuthnLogin()
                    } else {
                        submitLogin()
                    }
                } label: {
                    let buttonLabel = HStack(spacing: 6) {
                        if viewModel.isSubmitting || isPerformingWebAuthn {
                            ProgressView()
                                .controlSize(.small)
                                .tint(useDarkHCBlack ? Color.black : nil)
                        }
                        if isWebAuthn {
                            Text("Verify with Security Key", bundle: .module)
                        } else {
                            Text(isTwoFactor ? "Verify" : "Sign In", bundle: .module)
                        }
                    }
                    .frame(minWidth: 72)

                    if isActive && useDarkHCBlack {
                        buttonLabel.foregroundStyle(Color.black)
                    } else {
                        buttonLabel
                    }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .keyboardShortcut(.defaultAction)
                .disabled(!canPrimaryAct)
            }
            .padding(.horizontal, 18)
            .padding(.bottom, 16)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        .onAppear {
            if !isTwoFactor && focusedField == nil {
                focusedField = viewModel.serverURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    ? .server
                    : .email
            }
        }
        .animation(
            VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.28),
            value: isTwoFactor
        )
    }

    private func macCredentialFields(viewModel: LoginViewModel) -> some View {
        @Bindable var viewModel = viewModel
        let fieldShape = RoundedRectangle(cornerRadius: 8, style: .continuous)

        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 4) {
                TextField(
                    text: $viewModel.serverURL,
                    prompt: Text("https://vault.example.com", bundle: .module)
                ) {
                    Text("Server URL", bundle: .module)
                }
                .textFieldStyle(.plain)
                .font(.system(size: 13))
                .textContentType(.URL)
                .focused($focusedField, equals: .server)
                .onSubmit { focusedField = .email }

                Menu {
                    ForEach(viewModel.recentServers, id: \.self) { url in
                        Button {
                            viewModel.selectRecentServer(url)
                        } label: {
                            if url.caseInsensitiveCompare(viewModel.serverURL) == .orderedSame {
                                Label(serverHostname(url), systemImage: "checkmark")
                            } else {
                                Text(serverHostname(url))
                            }
                        }
                    }
                    if !viewModel.recentServers.isEmpty {
                        Divider()
                    }
                    Button {
                        viewModel.serverURL = ""
                        focusedField = .server
                    } label: {
                        Text("Use Other Server…", bundle: .module)
                    }
                    Divider()
                    Button {
                        isPresentingHomelabSheet = true
                    } label: {
                        Label {
                            Text("Homelab Networking", bundle: .module)
                        } icon: {
                            Image(systemName: "network.badge.shield.half.filled")
                        }
                    }
                } label: {
                    Image(systemName: "chevron.down")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 24, height: 24)
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .accessibilityLabel(Text("Recent Servers", bundle: .module))
            }
            .padding(.leading, 10)
            .padding(.trailing, 6)
            .frame(height: 36)
            .background(VaultTokens.Colors.cardBackground, in: fieldShape)
            .overlay {
                fieldShape.strokeBorder(
                    loginFieldBorderColor(isFocused: focusedField == .server, unfocusedSeparatorOpacity: 1),
                    lineWidth: loginFieldBorderWidth(isFocused: focusedField == .server)
                )
            }

            if viewModel.homelab.hasCustomNetworkConfiguration {
                homelabSummaryButton(viewModel: viewModel)
            }

            HStack(spacing: 4) {
                TextField(
                    text: $viewModel.email,
                    prompt: Text("you@example.com", bundle: .module)
                ) {
                    Text("Email Address", bundle: .module)
                }
                .textFieldStyle(.plain)
                .font(.system(size: 13))
                .textContentType(.emailAddress)
                .autocorrectionDisabled()
                .focused($focusedField, equals: .email)
                .onSubmit { focusedField = .password }
            }
            .padding(.horizontal, 10)
            .frame(height: 36)
            .background(VaultTokens.Colors.cardBackground, in: fieldShape)
            .overlay {
                fieldShape.strokeBorder(
                    loginFieldBorderColor(isFocused: focusedField == .email, unfocusedSeparatorOpacity: 1),
                    lineWidth: loginFieldBorderWidth(isFocused: focusedField == .email)
                )
            }

            HStack(spacing: 4) {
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
                .textFieldStyle(.plain)
                .font(.system(size: 13))
                .textContentType(.password)
                .autocorrectionDisabled()
                .privacySensitive()
                .focused($focusedField, equals: .password)
                .onSubmit {
                    submitLogin()
                }

                Button {
                    let wasFocused = (focusedField == .password)
                    showPassword.toggle()
                    if wasFocused {
                        Task { @MainActor in
                            focusedField = .password
                        }
                    }
                } label: {
                    Image(systemName: showPassword ? "eye.slash" : "eye")
                        .foregroundStyle(.secondary)
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(
                    showPassword
                        ? Text("Hide password", bundle: .module)
                        : Text("Show password", bundle: .module)
                )
                .accessibilityLabel(
                    showPassword
                        ? Text("Hide password", bundle: .module)
                        : Text("Show password", bundle: .module)
                )
            }
            .padding(.leading, 10)
            .padding(.trailing, 6)
            .frame(height: 36)
            .background(VaultTokens.Colors.cardBackground, in: fieldShape)
            .overlay {
                fieldShape.strokeBorder(
                    loginFieldBorderColor(isFocused: focusedField == .password, unfocusedSeparatorOpacity: 1),
                    lineWidth: loginFieldBorderWidth(isFocused: focusedField == .password)
                )
            }
            .vaultShake(trigger: authFailureCount)

            HStack {
                Spacer()
                Button {
                    openPasswordHintAlert()
                } label: {
                    HStack(spacing: 5) {
                        if viewModel.isRequestingPasswordHint {
                            ProgressView()
                                .controlSize(.mini)
                        }
                        Text("Get Master Password Hint", bundle: .module)
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    }
                }
                .buttonStyle(.plain)
                .disabled(viewModel.isRequestingPasswordHint)
                .accessibilityIdentifier("login-password-hint-button")
            }
            .padding(.top, 2)
        }
    }

    private func macTwoFactorFields(
        viewModel: LoginViewModel,
        challenge: TwoFactorChallenge
    ) -> some View {
        @Bindable var viewModel = viewModel

        return VStack(spacing: 16) {
            if challenge.providers.count > 1 {
                Picker(selection: $viewModel.twoFactorProvider) {
                    ForEach(challenge.providers, id: \.self) { provider in
                        provider.labelText.tag(Optional(provider))
                    }
                } label: {
                    Text("Verification Method", bundle: .module)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 220)
                .disabled(viewModel.isSubmitting || isPerformingWebAuthn)
            }

            if viewModel.twoFactorProvider == .webAuthn {
                VStack(spacing: 8) {
                    Image(systemName: "key.radiowaves.forward")
                        .font(.system(size: 28))
                        .foregroundStyle(Color.accentColor)
                        .accessibilityHidden(true)

                    Text("Connect or tap your FIDO2 security key or passkey to continue.", bundle: .module)
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 260)

                    if let webAuthn = viewModel.activeWebAuthnChallenge {
                        Text(webAuthn.relyingPartyID)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.tertiary)
                    }
                }
                .padding(.vertical, 6)
            } else {
                TextField(
                    text: $viewModel.twoFactorCode,
                    prompt: Text("6-digit code", bundle: .module)
                ) {
                    Text("Verification Code", bundle: .module)
                }
                .textFieldStyle(.roundedBorder)
                .controlSize(.large)
                .font(VaultTokens.Typography.monospacedCode)
                .multilineTextAlignment(.center)
                .textContentType(.oneTimeCode)
                .autocorrectionDisabled()
                .privacySensitive()
                .environment(\.layoutDirection, .leftToRight)
                .focused($focusedField, equals: .twoFactorCode)
                .frame(width: 220)
                .vaultShake(trigger: authFailureCount)
                .onSubmit {
                    submitLogin()
                }
            }

            // Strict 3-column symmetric row (1fr auto 1fr) keeps "Remember this Mac" centered
            // without colliding with Resend in any localization
            let isEmailProvider = viewModel.twoFactorProvider == .email
            HStack(spacing: 8) {
                Color.clear
                    .frame(maxWidth: .infinity, maxHeight: 1)

                Toggle(isOn: $viewModel.rememberTwoFactor) {
                    Text("Remember this Mac", bundle: .module)
                        .font(.system(size: 13))
                }
                .fixedSize()

                HStack {
                    Spacer(minLength: 0)
                    Button {
                        emailResentBanner = false
                        Task {
                            await viewModel.requestEmailCode()
                            if viewModel.errorMessage == nil {
                                emailResentBanner = true
                            }
                        }
                    } label: {
                        Text(emailResentBanner ? "Resent" : "Resend", bundle: .module)
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    .buttonStyle(.plain)
                    .opacity(isEmailProvider ? 1 : 0)
                    .disabled(!isEmailProvider || viewModel.isRequestingEmailCode)
                    .accessibilityHidden(!isEmailProvider)
                }
                .frame(maxWidth: .infinity)
            }
            .frame(maxWidth: .infinity, minHeight: 24)
        }
    }
}
#endif
