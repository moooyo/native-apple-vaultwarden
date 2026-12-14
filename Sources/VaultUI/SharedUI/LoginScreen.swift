import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// Single-page sign-in screen aligned with the 2026-12-09 handoff (§5.1, §6.1, §7.1):
/// - Server on top, Email & Master Password paired together underneath.
/// - Fixed-top layout on macOS so icon & title never shift between credentials and 2FA.
/// - Auto-focused 6-digit 2FA input, Return submits on both steps, centered "Remember"
///   checkbox / reserved Resend slot so switching Authenticator <-> Email causes zero jump.
public struct LoginScreen: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.locale) private var locale
    #if os(macOS)
    @Environment(\.controlActiveState) private var controlActiveState
    #endif

    private let viewModel: LoginViewModel
    private let onAuthenticated: () -> Void

    @State private var showPassword = false
    @State private var isPresentingOtherServerAlert = false
    @State private var otherServerDraft = ""
    @State private var isPresentingHomelabSheet = false
    @State private var isPresentingPasswordHintAlert = false
    @State private var passwordHintEmailDraft = ""
    @State private var showHelpPopover = false
    @State private var emailResentBanner = false
    @State private var authFailureCount = 0
    @State private var authSuccessCount = 0
    @State private var isPerformingWebAuthn = false
    @FocusState private var focusedField: LoginField?

    private enum LoginField: Hashable {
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
        .sheet(
            isPresented: Binding(
                get: { viewModel.pendingDeviceLogin != nil && viewModel.twoFactorChallenge == nil },
                set: { isPresented in
                    if !isPresented, viewModel.pendingDeviceLogin != nil, viewModel.twoFactorChallenge == nil {
                        Task {
                            await viewModel.cancelDeviceLogin()
                        }
                    }
                }
            )
        ) {
            if let pending = viewModel.pendingDeviceLogin {
                deviceLoginPendingSheet(pending: pending)
            }
        }
    }

    // MARK: - iOS / iPadOS Layout (§5.1, §6.1)

    #if !os(macOS)
    private func iosLoginLayout(viewModel: LoginViewModel) -> some View {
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

                            // Server capsule selector + Homelab network settings below title (§5.1)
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

                                    if viewModel.hasCustomNetworkConfiguration {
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

                    // Slightly larger bottom spacer centers the form gently above vertical midline (§5.1, §6.1)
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
                        colorSchemeContrast == .increased
                            ? VaultTokens.Colors.highContrastBorder
                            : VaultTokens.Colors.separator.opacity(0.6),
                        lineWidth: colorSchemeContrast == .increased ? 1 : 0.5
                    )
            }
        }
        .buttonStyle(.plain)
        .accessibilityLabel(Text("Server URL", bundle: .module))
        .accessibilityValue(Text(displayHost.isEmpty ? "vault.example.com" : displayHost))
    }

    private func homelabNetworkCapsuleButton(viewModel: LoginViewModel) -> some View {
        let isConfigured = viewModel.hasCustomNetworkConfiguration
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
                            : (colorSchemeContrast == .increased
                                ? VaultTokens.Colors.highContrastBorder
                                : VaultTokens.Colors.separator.opacity(0.6)),
                        lineWidth: (isConfigured || colorSchemeContrast == .increased) ? 1 : 0.5
                    )
            }
        }
        .buttonStyle(.plain)
        .disabled(viewModel.isSubmitting || viewModel.isRequestingDeviceLogin)
        .accessibilityIdentifier("login-homelab-network-button")
        .accessibilityLabel(Text("Homelab Networking", bundle: .module))
        .accessibilityValue(Text(summary))
    }
    #endif

    // MARK: - macOS Compact Fixed-Top Window Layout (§7.1, 560x500)

    #if os(macOS)
    private func macLoginLayout(viewModel: LoginViewModel) -> some View {
        @Bindable var viewModel = viewModel
        let isTwoFactor = viewModel.twoFactorChallenge != nil

        return VStack(spacing: 0) {
            ScrollView(.vertical) {
                // Fixed top inset so icon & title never shift between Credentials and 2FA (§9.6 #5)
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

                    // Reserve fixed 18pt subtitle height on step 2 only; omit filler copy on step 1 (§1.5, §7.1, §9.6 #5)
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

            // Footer: Help (?) on leading, Back + Sign In / Verify on trailing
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
                    let isConfigured = viewModel.hasCustomNetworkConfiguration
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
                    .disabled(viewModel.isSubmitting || viewModel.isRequestingDeviceLogin)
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

        return VStack(alignment: .leading, spacing: 10) {
            // Server URL on top with dedicated trailing recent servers menu so long URLs never collide under icon (§0, §7.1)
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
            .background(VaultTokens.Colors.cardBackground, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(
                        focusedField == .server
                            ? Color.accentColor.opacity(0.85)
                            : (colorSchemeContrast == .increased ? VaultTokens.Colors.highContrastBorder : VaultTokens.Colors.separator),
                        lineWidth: focusedField == .server ? 1.5 : (colorSchemeContrast == .increased ? 1 : 0.5)
                    )
            }

            if viewModel.hasCustomNetworkConfiguration {
                homelabSummaryButton(viewModel: viewModel)
            }

            // Email & Master Password paired together (§0)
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
            .background(VaultTokens.Colors.cardBackground, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(
                        focusedField == .email
                            ? Color.accentColor.opacity(0.85)
                            : (colorSchemeContrast == .increased ? VaultTokens.Colors.highContrastBorder : VaultTokens.Colors.separator),
                        lineWidth: focusedField == .email ? 1.5 : (colorSchemeContrast == .increased ? 1 : 0.5)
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
            .background(VaultTokens.Colors.cardBackground, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(
                        focusedField == .password
                            ? Color.accentColor.opacity(0.85)
                            : (colorSchemeContrast == .increased ? VaultTokens.Colors.highContrastBorder : VaultTokens.Colors.separator),
                        lineWidth: focusedField == .password ? 1.5 : (colorSchemeContrast == .increased ? 1 : 0.5)
                    )
            }
            .vaultShake(trigger: authFailureCount)

            HStack {
                Button {
                    Task {
                        _ = await viewModel.startDeviceLogin()
                    }
                } label: {
                    HStack(spacing: 5) {
                        if viewModel.isRequestingDeviceLogin {
                            ProgressView()
                                .controlSize(.mini)
                        }
                        Text("Log in with device", bundle: .module)
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    }
                }
                .buttonStyle(.plain)
                .disabled(viewModel.isRequestingDeviceLogin || viewModel.isSubmitting)
                .accessibilityIdentifier("login-with-device-button")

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
            // without colliding with Resend in any localization (§1.3, §7.1, §9.6 #4)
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
    #endif

    // MARK: - Shared iOS / iPadOS Cards

    @ViewBuilder
    private func credentialsCard(viewModel: LoginViewModel) -> some View {
        @Bindable var viewModel = viewModel
        let fieldShape = RoundedRectangle(cornerRadius: 12, style: .continuous)

        VStack(spacing: VaultTokens.Spacing.lg) {
            ConcentricRectangleCard {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.lg) {
                    // Email & Master Password paired together (server is selected via top capsule menu per §5.1)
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
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.emailAddress)
                        .submitLabel(.next)
                        #endif
                        .focused($focusedField, equals: .email)
                        .onSubmit { focusedField = .password }
                        .padding(.horizontal, VaultTokens.Spacing.md)
                        .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                        .background(VaultTokens.Colors.subtleFill, in: fieldShape)
                        .overlay {
                            fieldShape.strokeBorder(
                                focusedField == .email
                                    ? Color.accentColor.opacity(0.85)
                                    : (colorSchemeContrast == .increased ? VaultTokens.Colors.highContrastBorder : VaultTokens.Colors.separator.opacity(0.6)),
                                lineWidth: focusedField == .email ? 1.5 : (colorSchemeContrast == .increased ? 1 : 0.5)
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
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            .submitLabel(.go)
                            #endif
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
                                focusedField == .password
                                    ? Color.accentColor.opacity(0.85)
                                    : (colorSchemeContrast == .increased ? VaultTokens.Colors.highContrastBorder : VaultTokens.Colors.separator.opacity(0.6)),
                                lineWidth: focusedField == .password ? 1.5 : (colorSchemeContrast == .increased ? 1 : 0.5)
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
                Task {
                    _ = await viewModel.startDeviceLogin()
                }
            } label: {
                HStack(spacing: VaultTokens.Spacing.xs) {
                    if viewModel.isRequestingDeviceLogin {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Image(systemName: "laptopcomputer.and.iphone")
                    }
                    Text("Log in with device", bundle: .module)
                }
                .frame(maxWidth: .infinity)
                #if !os(macOS)
                .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                #endif
            }
            .buttonStyle(.bordered)
            #if !os(macOS)
            .controlSize(.large)
            #endif
            .disabled(viewModel.isRequestingDeviceLogin || viewModel.isSubmitting)
            .accessibilityIdentifier("login-with-device-button")

            // Secondary text button below Sign In satisfies §5.1 / §1.3 contrast on grouped background.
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
                        #if os(iOS)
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
                        #endif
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
                            #if !os(macOS)
                            .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                            #endif
                    }
                    .buttonStyle(.bordered)
                    #if !os(macOS)
                    .controlSize(.large)
                    #endif
                    .disabled(viewModel.isSubmitting || isPerformingWebAuthn)

                    // Reserve Resend Email button height at the foot so switching methods never shifts layout
                    // and Authenticator mode never shows an empty gap between visible buttons (§5.1, §9.6 #4)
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
                        #if !os(macOS)
                        .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                        #endif
                    }
                    .buttonStyle(.bordered)
                    #if !os(macOS)
                    .controlSize(.large)
                    #endif
                    .disabled(viewModel.twoFactorProvider != .email || viewModel.isRequestingEmailCode)
                    .opacity(viewModel.twoFactorProvider == .email ? 1 : 0)
                    .accessibilityHidden(viewModel.twoFactorProvider != .email)
                }
            }
        }
        .vaultShake(trigger: authFailureCount)
        .onChange(of: viewModel.twoFactorProvider) { _, _ in
            emailResentBanner = false
        }
    }

    // MARK: - Actions & Helpers

    private func homelabSummaryText(for viewModel: LoginViewModel) -> String {
        HomelabNetworkSummary.summaryText(
            identityURL: viewModel.identityURL,
            apiURL: viewModel.apiURL,
            config: viewModel.homelabNetworkConfig,
            locale: locale
        )
    }

    private func homelabSummaryButton(viewModel: LoginViewModel) -> some View {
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
        .disabled(viewModel.isSubmitting || viewModel.isRequestingDeviceLogin)
        .accessibilityIdentifier("login-homelab-summary-button")
        .accessibilityLabel(Text("Homelab Networking", bundle: .module))
        .accessibilityValue(Text(summary))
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
        Task {
            _ = await viewModel.requestPasswordHint(email: email)
        }
    }

    private func submitLogin() {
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

    private func submitWebAuthnLogin() {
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

    private func deviceLoginPendingSheet(pending: PendingDeviceLoginRequest) -> some View {
        VStack(spacing: VaultTokens.Spacing.lg) {
            Image(systemName: "laptopcomputer.and.iphone")
                .font(.system(size: 36))
                .foregroundStyle(Color.accentColor)
                .accessibilityHidden(true)

            VStack(spacing: VaultTokens.Spacing.xs) {
                Text("Log in with device", bundle: .module)
                    .font(VaultTokens.Typography.headline)
                    .accessibilityAddTraits(.isHeader)

                Text("Approve the sign-in notification on another OpenVault or Bitwarden device for \(pending.email).", bundle: .module)
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }

            VStack(spacing: VaultTokens.Spacing.xs) {
                Text("Fingerprint Phrase", bundle: .module)
                    .font(VaultTokens.Typography.caption.weight(.semibold))
                    .foregroundStyle(.secondary)

                Text(pending.fingerprintPhrase)
                    .font(VaultTokens.Typography.monospacedCode)
                    .multilineTextAlignment(.center)
                    .textSelection(.enabled)
                    .padding(.horizontal, VaultTokens.Spacing.md)
                    .padding(.vertical, VaultTokens.Spacing.sm)
                    .frame(maxWidth: .infinity)
                    .background(
                        VaultTokens.Colors.subtleFill,
                        in: RoundedRectangle(cornerRadius: 10, style: .continuous)
                    )
            }

            if let error = viewModel.errorMessage {
                ErrorBannerView(message: error)
            }

            HStack(spacing: VaultTokens.Spacing.sm) {
                ProgressView()
                    .controlSize(.small)
                Text("Waiting for approval…", bundle: .module)
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(.secondary)
            }

            Button(role: .cancel) {
                Task {
                    await viewModel.cancelDeviceLogin()
                }
            } label: {
                Text("Cancel", bundle: .module)
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
            .controlSize(.large)
        }
        .padding(VaultTokens.Spacing.xl)
        .frame(minWidth: 340, maxWidth: 420)
        .task(id: pending.requestID) {
            var consecutiveErrors = 0
            while !Task.isCancelled && viewModel.pendingDeviceLogin?.requestID == pending.requestID {
                try? await Task.sleep(for: .seconds(2))
                guard !Task.isCancelled, viewModel.pendingDeviceLogin?.requestID == pending.requestID else {
                    break
                }
                let outcome = await viewModel.pollPendingDeviceLogin()
                switch outcome {
                case .authenticated:
                    authSuccessCount &+= 1
                    onAuthenticated()
                    return
                case .twoFactorRequired:
                    return
                case .denied, .expired:
                    authFailureCount &+= 1
                    return
                case .pending:
                    consecutiveErrors = 0
                case nil:
                    consecutiveErrors += 1
                    if consecutiveErrors >= 5 {
                        authFailureCount &+= 1
                        return
                    }
                }
            }
        }
    }

    private func serverHostname(_ raw: String) -> String {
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
