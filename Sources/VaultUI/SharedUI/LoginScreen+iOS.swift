#if !os(macOS)
import SwiftUI
import VaultCore
import VaultPrimitives

extension LoginScreen {
    // MARK: - iOS / iPadOS Layout

    func iosLoginLayout(viewModel: LoginViewModel) -> some View {
        GeometryReader { proxy in
            ScrollView {
                VStack(spacing: 0) {
                    Spacer(minLength: VaultTokens.Spacing.lg)

                    VStack(spacing: VaultTokens.Spacing.xl) {
                        VStack(spacing: VaultTokens.Spacing.md) {
                            OpenVaultAppIconTile(size: 64)

                            Text("Sign in to OpenVault", bundle: .module)
                                .font(VaultTokens.Typography.title)
                                .multilineTextAlignment(.center)
                                .accessibilityAddTraits(.isHeader)

                            if viewModel.twoFactorChallenge == nil {
                                VStack(spacing: VaultTokens.Spacing.xs) {
                                    if dynamicTypeSize.isAccessibilitySize {
                                        VStack(spacing: VaultTokens.Spacing.xs) {
                                            serverCapsuleMenu(viewModel: viewModel)
                                            homelabNetworkCapsuleButton(viewModel: viewModel)
                                        }
                                    } else {
                                        HStack(spacing: VaultTokens.Spacing.xs) {
                                            serverCapsuleMenu(viewModel: viewModel)
                                            homelabNetworkCapsuleButton(viewModel: viewModel)
                                        }
                                    }

                                    if viewModel.homelab.hasCustomNetworkConfiguration {
                                        homelabSummaryButton(viewModel: viewModel)
                                    }
                                }
                            }
                        }

                        if let challenge = viewModel.twoFactorChallenge {
                            twoFactorCard(viewModel: viewModel, challenge: challenge)
                                .transition(reduceMotion ? .opacity : .opacity.combined(with: .offset(y: 8)))
                        } else {
                            credentialsCard(viewModel: viewModel)
                                .transition(reduceMotion ? .opacity : .opacity.combined(with: .offset(y: 8)))
                        }

                        if let info = viewModel.passwordHintMessage {
                            HStack(spacing: VaultTokens.Spacing.sm) {
                                Image(systemName: "checkmark.circle.fill")
                                    .foregroundStyle(VaultTokens.Colors.strong)
                                    .accessibilityHidden(true)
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
                            .accessibilityElement(children: .combine)
                        }

                        if let error = viewModel.errorMessage {
                            ErrorBannerView(message: error)
                        }
                    }
                    .frame(maxWidth: dynamicTypeSize.isAccessibilitySize ? 560 : 420)
                    .frame(maxWidth: .infinity)
                    .padding(.horizontal, VaultTokens.Spacing.lg)

                    // Slightly larger bottom spacer centers the form gently above vertical midline
                    Spacer(minLength: VaultTokens.Spacing.xxl)
                    Spacer(minLength: VaultTokens.Spacing.lg)
                }
                .frame(minHeight: proxy.size.height)
                .animation(
                    VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.32),
                    value: viewModel.twoFactorChallenge != nil
                )
            }
            .scrollBounceBehavior(.basedOnSize)
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
    }

    private func serverCapsuleMenu(viewModel: LoginViewModel) -> some View {
        let displayHost = serverHostname(viewModel.serverURL)
        return Menu {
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
                otherServerDraft = viewModel.serverURL
                isPresentingOtherServerAlert = true
            } label: {
                Label {
                    Text("Other Server…", bundle: .module)
                } icon: {
                    Image(systemName: "server.rack")
                }
            }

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
            HStack(spacing: 6) {
                Image(systemName: "globe")
                    .font(.caption.weight(.semibold))
                    .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                Text(displayHost.isEmpty ? "vault.example.com" : displayHost)
                    .font(VaultTokens.Typography.footnote.weight(.medium))
                    .lineLimit(2)
                    .minimumScaleFactor(0.75)
                    .multilineTextAlignment(.center)
                    .environment(\.layoutDirection, .leftToRight)
                Image(systemName: "chevron.up.chevron.down")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                    .accessibilityHidden(true)
            }
            .foregroundStyle(.primary)
            .padding(.horizontal, 14)
            .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
            .background(VaultTokens.Colors.cardBackground, in: Capsule())
            .overlay {
                Capsule()
                    .strokeBorder(
                        loginFieldBorderColor(isFocused: false, unfocusedSeparatorOpacity: 0.6),
                        lineWidth: loginFieldBorderWidth(isFocused: false)
                    )
            }
        }
        .buttonStyle(.plain)
        .accessibilityLabel(Text("Server URL", bundle: .module))
        .accessibilityValue(Text(displayHost.isEmpty ? "vault.example.com" : displayHost))
    }

    private func homelabNetworkCapsuleButton(viewModel: LoginViewModel) -> some View {
        let isConfigured = viewModel.homelab.hasCustomNetworkConfiguration
        let summary = homelabSummaryText(for: viewModel)
        return Button {
            isPresentingHomelabSheet = true
        } label: {
            HStack(spacing: 6) {
                Image(systemName: isConfigured ? "network.badge.shield.half.filled" : "network")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(isConfigured ? VaultTokens.Colors.strong : .primary)
                    .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                if dynamicTypeSize.isAccessibilitySize {
                    Text("Homelab Networking", bundle: .module)
                        .font(VaultTokens.Typography.footnote.weight(.medium))
                }
                if isConfigured {
                    Circle()
                        .fill(VaultTokens.Colors.strong)
                        .frame(width: 6, height: 6)
                        .accessibilityHidden(true)
                }
            }
            .foregroundStyle(.primary)
            .padding(.horizontal, 12)
            .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
            .background(VaultTokens.Colors.cardBackground, in: Capsule())
            .overlay {
                Capsule()
                    .strokeBorder(
                        isConfigured
                            ? VaultTokens.Colors.strong.opacity(colorSchemeContrast == .increased ? 1 : 0.6)
                            : loginFieldBorderColor(isFocused: false, unfocusedSeparatorOpacity: 0.6),
                        lineWidth: (isConfigured || colorSchemeContrast == .increased) ? 1 : 0.5
                    )
            }
        }
        .buttonStyle(.plain)
        .disabled(viewModel.isSubmitting)
        .accessibilityIdentifier("login-homelab-network-button")
        .accessibilityLabel(Text("Homelab Networking", bundle: .module))
        .accessibilityValue(Text(summary))
    }

    // MARK: - iOS / iPadOS Cards

    @ViewBuilder
    private func credentialsCard(viewModel: LoginViewModel) -> some View {
        @Bindable var viewModel = viewModel
        let fieldShape = RoundedRectangle(cornerRadius: 12, style: .continuous)

        VStack(spacing: VaultTokens.Spacing.lg) {
            ConcentricRectangleCard {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.lg) {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                        Text("Email Address", bundle: .module)
                            .font(VaultTokens.Typography.footnote.weight(.medium))
                            .foregroundStyle(.secondary)
                            .accessibilityHidden(true)

                        TextField(
                            text: $viewModel.email,
                            prompt: Text("you@example.com", bundle: .module)
                        ) {
                            Text("Email Address", bundle: .module)
                        }
                        .textFieldStyle(.plain)
                        .textContentType(.username)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .keyboardType(.emailAddress)
                        .submitLabel(.next)
                        .focused($focusedField, equals: .email)
                        .onSubmit { focusedField = .password }
                        .padding(.horizontal, VaultTokens.Spacing.md)
                        .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                        .background(VaultTokens.Colors.subtleFill, in: fieldShape)
                        .overlay {
                            fieldShape.strokeBorder(
                                loginFieldBorderColor(isFocused: focusedField == .email, unfocusedSeparatorOpacity: 0.6),
                                lineWidth: loginFieldBorderWidth(isFocused: focusedField == .email)
                            )
                        }
                    }

                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                        Text("Master Password", bundle: .module)
                            .font(VaultTokens.Typography.footnote.weight(.medium))
                            .foregroundStyle(.secondary)
                            .accessibilityHidden(true)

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
                            .textFieldStyle(.plain)
                            .textContentType(.password)
                            .privacySensitive()
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                            .submitLabel(.go)
                            .focused($focusedField, equals: .password)
                            .onSubmit {
                                submitLogin()
                            }

                            Button {
                                showPassword.toggle()
                            } label: {
                                Image(systemName: showPassword ? "eye.slash" : "eye")
                                    .foregroundStyle(.secondary)
                                    .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                                    .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel(
                                showPassword
                                    ? Text("Hide password", bundle: .module)
                                    : Text("Show password", bundle: .module)
                            )
                        }
                        .padding(.leading, VaultTokens.Spacing.md)
                        .padding(.trailing, VaultTokens.Spacing.xxs)
                        .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                        .background(VaultTokens.Colors.subtleFill, in: fieldShape)
                        .overlay {
                            fieldShape.strokeBorder(
                                loginFieldBorderColor(isFocused: focusedField == .password, unfocusedSeparatorOpacity: 0.6),
                                lineWidth: loginFieldBorderWidth(isFocused: focusedField == .password)
                            )
                        }
                    }
                }
            }
            .vaultShake(trigger: authFailureCount)

            ProminentActionButton(
                "Sign In",
                bundle: .module,
                isLoading: viewModel.isSubmitting
            ) {
                submitLogin()
            }
            .disabled(!viewModel.canSubmit)

            Button {
                openPasswordHintAlert()
            } label: {
                HStack(spacing: VaultTokens.Spacing.xs) {
                    if viewModel.isRequestingPasswordHint {
                        ProgressView()
                            .controlSize(.small)
                    }
                    Text("Get Master Password Hint", bundle: .module)
                        .font(VaultTokens.Typography.subheadline.weight(.medium))
                        .foregroundStyle(Color.accentColor)
                        .multilineTextAlignment(.center)
                }
                .padding(.vertical, VaultTokens.Spacing.xs)
                .frame(maxWidth: .infinity, minHeight: VaultTokens.Spacing.minTouchTarget)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .fixedSize(horizontal: false, vertical: true)
            .disabled(viewModel.isRequestingPasswordHint)
            .accessibilityIdentifier("login-password-hint-button")
        }
    }

    @ViewBuilder
    private func twoFactorCard(
        viewModel: LoginViewModel,
        challenge: TwoFactorChallenge
    ) -> some View {
        @Bindable var viewModel = viewModel

        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.lg) {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                    Text("Two-Step Verification", bundle: .module)
                        .font(VaultTokens.Typography.headline)
                        .accessibilityAddTraits(.isHeader)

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

                if challenge.providers.count > 1 {
                    Picker(selection: $viewModel.twoFactorProvider) {
                        ForEach(challenge.providers, id: \.self) { provider in
                            provider.labelText
                                .tag(Optional(provider))
                        }
                    } label: {
                        Text("Verification Method", bundle: .module)
                    }
                    .pickerStyle(.segmented)
                    .disabled(viewModel.isSubmitting || isPerformingWebAuthn)
                } else if let provider = viewModel.twoFactorProvider {
                    HStack {
                        Text("Method", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                        Spacer()
                        provider.labelText
                            .font(VaultTokens.Typography.subheadline.weight(.medium))
                    }
                    .accessibilityElement(children: .combine)
                }

                if viewModel.twoFactorProvider == .webAuthn {
                    VStack(alignment: .center, spacing: VaultTokens.Spacing.sm) {
                        Image(systemName: "key.radiowaves.forward")
                            .font(.system(size: 32))
                            .foregroundStyle(Color.accentColor)
                            .accessibilityHidden(true)

                        Text("Tap or connect your FIDO2 security key or passkey to verify your identity.", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)

                        if let webAuthn = viewModel.activeWebAuthnChallenge {
                            Text(webAuthn.relyingPartyID)
                                .font(VaultTokens.Typography.caption)
                                .foregroundStyle(.tertiary)
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, VaultTokens.Spacing.sm)
                } else {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                        Text("Verification Code", bundle: .module)
                            .font(VaultTokens.Typography.footnote.weight(.medium))
                            .foregroundStyle(.secondary)
                            .accessibilityHidden(true)

                        TextField(
                            text: $viewModel.twoFactorCode,
                            prompt: Text("6-digit code", bundle: .module)
                        ) {
                            Text("Verification Code", bundle: .module)
                        }
                        .textFieldStyle(.roundedBorder)
                        .font(VaultTokens.Typography.monospacedCode)
                        .textContentType(.oneTimeCode)
                        .privacySensitive()
                        .environment(\.layoutDirection, .leftToRight)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .keyboardType(
                            (viewModel.twoFactorProvider == .authenticator || viewModel.twoFactorProvider == .email)
                                ? .numberPad
                                : .default
                        )
                        .submitLabel(.done)
                        .toolbar {
                            ToolbarItemGroup(placement: .keyboard) {
                                if focusedField == .twoFactorCode {
                                    Spacer()
                                    Button {
                                        submitLogin()
                                    } label: {
                                        Text("Done", bundle: .module)
                                            .fontWeight(.semibold)
                                    }
                                    .disabled(!viewModel.canSubmit)
                                }
                            }
                        }
                        .focused($focusedField, equals: .twoFactorCode)
                        .onSubmit {
                            submitLogin()
                        }
                    }
                }

                Toggle(isOn: $viewModel.rememberTwoFactor) {
                    Text("Remember this device", bundle: .module)
                        .font(VaultTokens.Typography.subheadline)
                }

                VStack(spacing: VaultTokens.Spacing.sm) {
                    if viewModel.isWebAuthnTwoFactorActive {
                        ProminentActionButton(
                            "Verify with Security Key",
                            bundle: .module,
                            systemImage: "key.radiowaves.forward",
                            isLoading: viewModel.isSubmitting || isPerformingWebAuthn
                        ) {
                            submitWebAuthnLogin()
                        }
                        .disabled(viewModel.activeWebAuthnChallenge == nil || viewModel.isSubmitting || isPerformingWebAuthn)
                    } else {
                        ProminentActionButton(
                            "Verify & Sign In",
                            bundle: .module,
                            systemImage: "checkmark.shield.fill",
                            isLoading: viewModel.isSubmitting
                        ) {
                            submitLogin()
                        }
                        .disabled(!viewModel.canSubmit)
                    }

                    Button(role: .cancel) {
                        viewModel.cancelTwoFactor()
                    } label: {
                        Text("Back to Sign In", bundle: .module)
                            .frame(maxWidth: .infinity)
                            .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                    .disabled(viewModel.isSubmitting || isPerformingWebAuthn)

                    // Reserve Resend Email button height at the foot so switching methods never shifts layout
                    Button {
                        emailResentBanner = false
                        Task {
                            await viewModel.requestEmailCode()
                            if viewModel.errorMessage == nil {
                                emailResentBanner = true
                            }
                        }
                    } label: {
                        HStack(spacing: VaultTokens.Spacing.xs) {
                            if viewModel.isRequestingEmailCode {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Image(systemName: "envelope.badge")
                            }
                            Text(
                                emailResentBanner ? "Verification Email Resent" : "Send Verification Email",
                                bundle: .module
                            )
                        }
                        .frame(maxWidth: .infinity)
                        .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                    .disabled(viewModel.twoFactorProvider != .email || viewModel.isRequestingEmailCode)
                    .opacity(viewModel.twoFactorProvider == .email ? 1 : 0)
                    .accessibilityHidden(viewModel.twoFactorProvider != .email)
                }
            }
        }
        .vaultShake(trigger: authFailureCount)
    }
}
#endif
