import SwiftUI
import VaultBase
import VaultCore

/// Cross-platform sign-in and two-step verification screen aligned with `iPhone-Login`, `iPad-Login`, and `Mac-Login`.
public struct LoginScreen: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorSchemeContrast) private var contrast

    private let viewModel: LoginViewModel
    private let onAuthenticated: () -> Void

    @State private var showPassword = false
    @State private var isPresentingOtherServerAlert = false
    @State private var draftOtherServer = ""
    @State private var isPresentingHomelabSheet = false
    @State private var isShowingMacHelp = false
    @State private var hintSentForEmail: String?
    @State private var emailCodeResent = false
    @State private var authFailureCount = 0
    @State private var authSuccessCount = 0
    @State private var isPerformingWebAuthn = false
    @State private var activeWebAuthnSession: WebAuthnTwoFactorAssertionSession?
    @FocusState private var focusedField: LoginField?

    private enum LoginField: Hashable { case server, email, password, twoFactorCode }

    public init(viewModel: LoginViewModel, onAuthenticated: @escaping () -> Void) {
        self.viewModel = viewModel
        self.onAuthenticated = onAuthenticated
    }

    public var body: some View {
        @Bindable var viewModel = viewModel

        Group {
            #if os(macOS)
            macLoginBody(viewModel: viewModel)
            #else
            iosLoginBody(viewModel: viewModel)
            #endif
        }
        .sensoryFeedback(.error, trigger: authFailureCount)
        .sensoryFeedback(.success, trigger: authSuccessCount)
        .task {
            await viewModel.loadRecentServers()
            applyInitialFocus()
            await viewModel.requestInitialEmailCodeIfNeeded()
        }
        .onChange(of: viewModel.twoFactorChallenge != nil) { _, is2FA in
            if is2FA {
                isPresentingHomelabSheet = false
                isShowingMacHelp = false
                emailCodeResent = false
                if !viewModel.isWebAuthnTwoFactorActive {
                    focusedField = .twoFactorCode
                }
                Task { await viewModel.requestInitialEmailCodeIfNeeded() }
            } else {
                cancelActiveWebAuthn()
                focusedField = .password
            }
        }
        .onChange(of: viewModel.twoFactorProvider) { oldProvider, newProvider in
            if oldProvider != nil, newProvider != nil, oldProvider != newProvider {
                cancelActiveWebAuthn()
                viewModel.twoFactorCode = ""
                viewModel.errorMessage = nil
                emailCodeResent = false
                if newProvider != .webAuthn {
                    focusedField = .twoFactorCode
                }
            }
            if newProvider == .email {
                Task { await viewModel.requestInitialEmailCodeIfNeeded() }
            }
        }
        .onChange(of: viewModel.errorMessage) { _, newError in
            if newError != nil,
               viewModel.twoFactorChallenge != nil,
               !viewModel.isWebAuthnTwoFactorActive,
               viewModel.twoFactorCode.isEmpty {
                focusedField = .twoFactorCode
            }
        }
        .onChange(of: viewModel.email) { _, _ in
            hintSentForEmail = nil
        }
        .onChange(of: viewModel.serverURL) { _, _ in
            hintSentForEmail = nil
        }
        .alert(Text("Other Server", bundle: .module), isPresented: $isPresentingOtherServerAlert) {
            TextField("", text: $draftOtherServer, prompt: Text(verbatim: "https://vault.example.com"))
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .keyboardType(.URL)
                #endif
            Button(role: .cancel) { draftOtherServer = "" } label: {
                Text("Cancel", bundle: .module)
            }
            Button {
                let trimmed = draftOtherServer.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty, viewModel.selectServer(url: trimmed) {
                    draftOtherServer = ""
                    isPresentingOtherServerAlert = false
                }
            } label: {
                Text("Use", bundle: .module)
            }
            .disabled(draftOtherServer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        } message: {
            Text("Enter a Vaultwarden or Bitwarden server address.", bundle: .module)
        }
        .sheet(isPresented: $isPresentingHomelabSheet) {
            HomelabNetworkSheet(loginViewModel: viewModel, onDismiss: { isPresentingHomelabSheet = false })
        }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active {
                showPassword = false
            }
            viewModel.handleScenePhaseChange(
                isActive: phase == .active,
                isBackground: phase == .background
            )
        }
        .onDisappear {
            showPassword = false
            cancelActiveWebAuthn()
        }
    }

    // MARK: - iPhone & iPad Layout (`CHANGES-2026-12-18.md §1`)

    #if !os(macOS)
    private var deviceRememberLabel: LocalizedStringKey {
        UIDevice.current.userInterfaceIdiom == .pad ? "Remember this iPad" : "Remember this iPhone"
    }

    @ViewBuilder
    private func iosLoginBody(viewModel: LoginViewModel) -> some View {
        @Bindable var viewModel = viewModel

        ZStack(alignment: .topLeading) {
            VaultTokens.Colors.groupedBackground.ignoresSafeArea()

            GeometryReader { proxy in
                ScrollView {
                    VStack(spacing: 0) {
                        Spacer(minLength: 44)
                        if let challenge = viewModel.twoFactorChallenge {
                            iosTwoFactorStep(viewModel: viewModel, challenge: challenge)
                                .transition(.opacity)
                        } else {
                            iosCredentialsStep(viewModel: viewModel)
                                .transition(.opacity)
                        }
                        Spacer(minLength: 72)
                    }
                    .frame(maxWidth: 402)
                    .padding(.horizontal, 20)
                    .frame(maxWidth: .infinity, minHeight: proxy.size.height)
                }
                .scrollBounceBehavior(.basedOnSize)
                .scrollDismissesKeyboard(.interactively)
            }

            if viewModel.twoFactorChallenge != nil {
                Button {
                    cancelActiveWebAuthn()
                    viewModel.cancelTwoFactor()
                } label: {
                    Image(systemName: "chevron.left")
                        .font(.system(size: 18, weight: .semibold))
                        .frame(width: 44, height: 44)
                }
                .buttonStyle(.plain)
                .glassEffect(.regular.interactive(), in: Circle())
                .accessibilityLabel(Text("Back", bundle: .module))
                .padding(.leading, 16)
                .padding(.top, 12)
            }
        }
        .animation(VaultMotion.smooth(reduceMotion: reduceMotion), value: viewModel.twoFactorChallenge != nil)
    }

    @ViewBuilder
    private func iosCredentialsStep(viewModel: LoginViewModel) -> some View {
        @Bindable var viewModel = viewModel
        let groupShape = RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)

        VStack(spacing: 0) {
            OpenVaultAppIconTile(size: 64)
            Text("Sign in to OpenVault", bundle: .module)
                .font(.title.weight(.bold))
                .multilineTextAlignment(.center)
                .padding(.top, 16)

            if let error = viewModel.errorMessage {
                ErrorBannerView(message: error)
                    .padding(.top, 16)
            }

            // 3-row grouped form: Server | Email | Master Password (`CHANGES-2026-12-18.md §1`)
            let isCJK = Locale.preferredLanguages.first.map { $0.hasPrefix("zh") || $0.hasPrefix("ja") || $0.hasPrefix("ko") } ?? false
            let labelWidth: CGFloat = isCJK ? 72 : 132
            let hasConfiguredServer = !viewModel.serverHostDisplay.isEmpty
            let currentHost = hasConfiguredServer ? viewModel.serverHostDisplay : "vault.example.com"
            VStack(spacing: 0) {
                // Row 1: Server menu (host in .primary when configured, placeholder gray on first launch)
                HStack(spacing: 12) {
                    Text("Server", bundle: .module)
                        .font(.body)
                        .foregroundStyle(.primary)
                        .frame(width: labelWidth, alignment: .leading)

                    Menu {
                        let hasCurrentInRecents = viewModel.recentServers.contains {
                            $0.host.caseInsensitiveCompare(currentHost) == .orderedSame
                        }
                        if hasConfiguredServer && !hasCurrentInRecents {
                            Button {
                                // Current server is already selected.
                            } label: {
                                Label(currentHost, systemImage: "checkmark")
                            }
                        }
                        ForEach(viewModel.recentServers) { record in
                            Button {
                                draftOtherServer = ""
                                viewModel.selectServer(url: record.url)
                            } label: {
                                if hasConfiguredServer && record.host.caseInsensitiveCompare(currentHost) == .orderedSame {
                                    Label(record.host, systemImage: "checkmark")
                                } else {
                                    Text(record.host)
                                }
                            }
                        }
                        if hasConfiguredServer || !viewModel.recentServers.isEmpty {
                            Divider()
                        }
                        Button {
                            if draftOtherServer.isEmpty {
                                draftOtherServer = viewModel.serverURL
                            }
                            isPresentingOtherServerAlert = true
                        } label: {
                            Text("Other Server…", bundle: .module)
                        }
                        Divider()
                        Button {
                            isPresentingHomelabSheet = true
                        } label: {
                            if viewModel.hasHomelabOverrides {
                                Label { Text("Homelab Networking…", bundle: .module) } icon: { Image(systemName: "checkmark") }
                            } else {
                                Text("Homelab Networking…", bundle: .module)
                            }
                        }
                    } label: {
                        HStack(spacing: 6) {
                            Text(verbatim: currentHost)
                                .font(.body)
                                .foregroundStyle(hasConfiguredServer ? Color.primary : VaultTokens.Colors.placeholderText)
                                .lineLimit(1)
                                .truncationMode(.middle)
                                .frame(maxWidth: .infinity, alignment: .leading)

                            if viewModel.hasHomelabOverrides {
                                StatusPillBadge(
                                    text: Text("Headers", bundle: .module),
                                    systemImage: "network",
                                    tint: .accentColor
                                )
                            }

                            Image(systemName: "chevron.up.chevron.down")
                                .imageScale(.small)
                                .foregroundStyle(Color.secondary.opacity(0.6))
                        }
                        .frame(minHeight: 44)
                        .contentShape(Rectangle())
                    }
                    .tint(.primary)
                    .menuIndicator(.hidden)
                    .accessibilityLabel(
                        hasConfiguredServer
                            ? Text("Server: \(viewModel.serverHostDisplay)", bundle: .module)
                            : Text("Server: Not configured", bundle: .module)
                    )
                    .accessibilityValue(
                        viewModel.hasHomelabOverrides
                            ? Text("Custom headers active", bundle: .module)
                            : Text("")
                    )
                    .accessibilityHint(Text("Choose a server or configure Homelab Networking", bundle: .module))
                    .accessibilityIdentifier("login-server-menu")
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)

                Divider().padding(.leading, 16)

                // Row 2: Email
                HStack(spacing: 12) {
                    Text("Email", bundle: .module)
                        .font(.body)
                        .foregroundStyle(.primary)
                        .frame(width: labelWidth, alignment: .leading)

                    TextField("", text: $viewModel.email, prompt: Text(verbatim: "name@example.com"))
                        .labelsHidden()
                        .font(.body)
                        .textFieldStyle(.plain)
                        .keyboardType(.emailAddress)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.next)
                        .focused($focusedField, equals: .email)
                        .onSubmit { focusedField = .password }
                        .accessibilityLabel(Text("Email", bundle: .module))
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)

                Divider().padding(.leading, 16)

                // Row 3: Master Password + eye reveal toggle
                HStack(spacing: 12) {
                    Text("Master Password", bundle: .module)
                        .font(.body)
                        .foregroundStyle(.primary)
                        .frame(width: labelWidth, alignment: .leading)
                        .lineLimit(1)

                    Group {
                        if showPassword {
                            TextField(text: $viewModel.password, prompt: Text("Required", bundle: .module)) {
                                Text("Master Password", bundle: .module)
                            }
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        } else {
                            SecureField(text: $viewModel.password, prompt: Text("Required", bundle: .module)) {
                                Text("Master Password", bundle: .module)
                            }
                        }
                    }
                    .font(.body)
                    .textFieldStyle(.plain)
                    .disablePasswordAutoFill()
                    .privacySensitive()
                    .submitLabel(.go)
                    .focused($focusedField, equals: .password)
                    .onSubmit { submit() }

                    Button {
                        showPassword.toggle()
                        Task { @MainActor in focusedField = .password }
                    } label: {
                        Image(systemName: showPassword ? "eye.slash" : "eye")
                            .foregroundStyle(Color.secondary)
                            .frame(width: 40, height: 44)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(showPassword ? Text("Hide master password", bundle: .module) : Text("Show master password", bundle: .module))
                }
                .padding(.leading, 16)
                .padding(.trailing, 6)
                .frame(minHeight: 52)
            }
            .background(VaultTokens.Colors.cardBackground, in: groupShape)
            .overlay {
                if contrast == .increased {
                    groupShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                }
            }
            .padding(.top, 28)

            // Primary Sign In button (content-layer opaque .borderedProminent, NEVER glass)
            Button(action: submit) {
                HStack(spacing: 8) {
                    if viewModel.isSubmitting {
                        ProgressView().controlSize(.small)
                        Text("Signing In…", bundle: .module)
                    } else {
                        Text("Sign In", bundle: .module)
                    }
                }
                .font(.body.weight(.semibold))
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.capsule)
            .controlSize(.extraLarge)
            .disabled(!viewModel.canSubmit)
            .padding(.top, 20)

            // Inline Password Hint button
            Button {
                sendPasswordHintDirectly()
            } label: {
                if let sentEmail = hintSentForEmail {
                    Text("Hint sent to \(sentEmail)", bundle: .module)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                } else {
                    Text("Get Master Password Hint", bundle: .module)
                        .font(.subheadline)
                        .foregroundStyle(canRequestPasswordHint ? Color.accentColor : Color(uiColor: .secondaryLabel))
                }
            }
            .buttonStyle(.plain)
            .disabled(!canRequestPasswordHint || viewModel.isRequestingPasswordHint)
            .frame(minHeight: 44)
            .padding(.top, 8)
        }
    }

    @ViewBuilder
    private func iosTwoFactorStep(viewModel: LoginViewModel, challenge: TwoFactorChallenge) -> some View {
        @Bindable var viewModel = viewModel
        let groupShape = RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)
        let activeProvider = viewModel.twoFactorProvider ?? challenge.providers.first ?? .authenticator
        let subtitle = twoFactorSubtitle(for: activeProvider, viewModel: viewModel)

        VStack(spacing: 0) {
            Text("Two-Step Verification", bundle: .module)
                .font(.title.weight(.bold))
                .multilineTextAlignment(.center)

            Text(subtitle)
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.top, 6)

            if let error = viewModel.errorMessage {
                ErrorBannerView(message: error)
                    .padding(.top, 14)
            } else if viewModel.isWebAuthnTwoFactorActive && viewModel.activeWebAuthnChallenge == nil {
                ErrorBannerView(
                    message: String(
                        localized: "Security key verification data was not provided by the server. Choose another verification method.",
                        bundle: .module
                    )
                )
                .padding(.top, 14)
            }

            if challenge.providers.count > 1 {
                Picker(String(localized: "Verification Method", bundle: .module), selection: Binding(
                    get: { activeProvider },
                    set: { viewModel.twoFactorProvider = $0 }
                )) {
                    ForEach(challenge.providers, id: \.self) { provider in
                        providerShortLabel(provider).tag(provider)
                    }
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 260)
                .padding(.top, 24)
            }

            if viewModel.isWebAuthnTwoFactorActive {
                Toggle(isOn: $viewModel.rememberTwoFactor) {
                    Text(deviceRememberLabel, bundle: .module)
                        .font(.body)
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)
                .background(VaultTokens.Colors.cardBackground, in: groupShape)
                .overlay {
                    if contrast == .increased {
                        groupShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                    }
                }
                .padding(.top, 24)

                Button(action: triggerWebAuthn) {
                    HStack(spacing: 8) {
                        if isPerformingWebAuthn || viewModel.isSubmitting {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "person.badge.key.fill")
                        }
                        Text("Verify with Security Key", bundle: .module)
                    }
                    .font(.body.weight(.semibold))
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .controlSize(.extraLarge)
                .disabled(isPerformingWebAuthn || viewModel.isSubmitting || viewModel.activeWebAuthnChallenge == nil)
                .padding(.top, 20)
            } else {
                if activeProvider == .authenticator || activeProvider == .email {
                    SplitOTPCodeField(
                        code: $viewModel.twoFactorCode,
                        boxWidth: 46,
                        boxHeight: 56,
                        cornerRadius: 12,
                        focusedField: $focusedField,
                        fieldValue: .twoFactorCode,
                        onSubmit: { if viewModel.canSubmit { submit() } }
                    )
                    .padding(.top, 22)
                } else {
                    TextField(text: $viewModel.twoFactorCode) {
                        Text("Verification Code", bundle: .module)
                    }
                    .textFieldStyle(.plain)
                    .font(.body.monospaced())
                    .autocorrectionDisabled()
                    .disablePasswordAutoFill()
                    .privacySensitive()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .focused($focusedField, equals: .twoFactorCode)
                    .onSubmit { if viewModel.canSubmit { submit() } }
                    .padding(.horizontal, 16)
                    .frame(minHeight: 52)
                    .background(VaultTokens.Colors.cardBackground, in: groupShape)
                    .overlay {
                        groupShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5)
                    }
                    .padding(.top, 22)
                }

                Toggle(isOn: $viewModel.rememberTwoFactor) {
                    Text(deviceRememberLabel, bundle: .module)
                        .font(.body)
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)
                .background(VaultTokens.Colors.cardBackground, in: groupShape)
                .overlay {
                    if contrast == .increased {
                        groupShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                    }
                }
                .padding(.top, 24)

                Button(action: submit) {
                    HStack(spacing: 8) {
                        if viewModel.isSubmitting { ProgressView().controlSize(.small) }
                        Text("Verify", bundle: .module)
                    }
                    .font(.body.weight(.semibold))
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .controlSize(.extraLarge)
                .disabled(!viewModel.canSubmit)
                .padding(.top, 20)

                // Fixed-height resend slot so switching methods never shifts the layout.
                Button {
                    Task {
                        await viewModel.requestEmailCode()
                        if viewModel.errorMessage == nil { emailCodeResent = true }
                    }
                } label: {
                    if emailCodeResent {
                        Text("Resent", bundle: .module)
                    } else {
                        Text("Resend Email", bundle: .module)
                    }
                }
                .font(.subheadline)
                .foregroundStyle(Color.accentColor)
                .buttonStyle(.plain)
                .disabled(viewModel.isRequestingEmailCode)
                .frame(minHeight: 44)
                .padding(.top, 8)
                .opacity(activeProvider == .email ? 1 : 0)
                .allowsHitTesting(activeProvider == .email)
                .accessibilityHidden(activeProvider != .email)
            }
        }
    }
    #endif

    // MARK: - macOS Compact 560×500 Window Layout (`Mac-Login.dc.html`)

    #if os(macOS)
    @ViewBuilder
    private func macLoginBody(viewModel: LoginViewModel) -> some View {
        @Bindable var viewModel = viewModel
        let is2FA = viewModel.twoFactorChallenge != nil
        let activeProvider = viewModel.twoFactorProvider ?? viewModel.twoFactorChallenge?.providers.first ?? .authenticator

        VStack(spacing: 0) {
            // Fixed top anchor so icon and title stay put between Credentials and Two-Step Verification
            VStack(spacing: 0) {
                OpenVaultAppIconTile(size: 64)

                Text(is2FA ? "Two-Step Verification" : "Sign in to OpenVault", bundle: .module)
                    .font(VaultTokens.Typography.macDetailTitle)
                    .multilineTextAlignment(.center)
                    .padding(.top, 16)

                if is2FA {
                    Text(twoFactorSubtitle(for: activeProvider, viewModel: viewModel))
                        .font(VaultTokens.Typography.macBody)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.top, 6)
                }

                if let error = viewModel.errorMessage {
                    ErrorBannerView(message: error)
                        .frame(width: 340)
                        .padding(.top, 12)
                } else if is2FA && viewModel.isWebAuthnTwoFactorActive && viewModel.activeWebAuthnChallenge == nil {
                    ErrorBannerView(
                        message: String(
                            localized: "Security key verification data was not provided by the server. Choose another verification method.",
                            bundle: .module
                        )
                    )
                    .frame(width: 340)
                    .padding(.top, 12)
                }

                Group {
                    if let challenge = viewModel.twoFactorChallenge {
                        macTwoFactorStep(viewModel: viewModel, challenge: challenge)
                    } else {
                        macCredentialsStep(viewModel: viewModel)
                    }
                }
                .frame(width: 340)
                .padding(.top, 24)
            }
            .padding(.top, 53)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)

            // Bottom footer concentric with window corners
            HStack(spacing: 8) {
                Button {
                    isShowingMacHelp.toggle()
                } label: {
                    Text("?")
                        .font(.system(size: 13, weight: .semibold))
                        .frame(width: 22, height: 22)
                }
                .buttonStyle(.plain)
                .background(VaultTokens.Colors.cardBackground, in: Circle())
                .overlay(Circle().strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))
                .accessibilityLabel(Text("Help", bundle: .module))
                .popover(isPresented: $isShowingMacHelp, arrowEdge: .top) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(is2FA ? "Two-Step Verification" : "Sign In", bundle: .module)
                            .font(VaultTokens.Typography.macBodySemibold)
                        Group {
                            if is2FA {
                                Text("Check your authenticator app for this account's 6-digit code. If unavailable, switch to an email verification code.", bundle: .module)
                            } else {
                                Text("Ask your administrator for the server address, for example \(Text(verbatim: "https://vault.example.com")). Your master password cannot be recovered; you can request a password hint if forgotten.", bundle: .module)
                            }
                        }
                        .font(VaultTokens.Typography.macSubheadline)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(14)
                    .frame(width: 300)
                }

                Spacer()

                if is2FA {
                    Button {
                        cancelActiveWebAuthn()
                        viewModel.cancelTwoFactor()
                    } label: {
                        Text("Back", bundle: .module)
                    }
                    .buttonStyle(.bordered)
                    .buttonBorderShape(.capsule)
                    .controlSize(.large)
                    .keyboardShortcut(.cancelAction)
                }

                if is2FA && viewModel.isWebAuthnTwoFactorActive {
                    Button(action: triggerWebAuthn) {
                        HStack(spacing: 6) {
                            if isPerformingWebAuthn || viewModel.isSubmitting {
                                ProgressView().controlSize(.small)
                            }
                            Text("Verify with Security Key", bundle: .module)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .buttonBorderShape(.capsule)
                    .controlSize(.large)
                    .disabled(isPerformingWebAuthn || viewModel.isSubmitting || viewModel.activeWebAuthnChallenge == nil)
                    .keyboardShortcut(.defaultAction)
                } else {
                    Button(action: submit) {
                        HStack(spacing: 6) {
                            if viewModel.isSubmitting {
                                ProgressView().controlSize(.small)
                                Text("Signing In…", bundle: .module)
                            } else {
                                Text(is2FA ? "Verify" : "Sign In", bundle: .module)
                            }
                        }
                        .frame(minWidth: 68)
                    }
                    .buttonStyle(.borderedProminent)
                    .buttonBorderShape(.capsule)
                    .controlSize(.large)
                    .disabled(!viewModel.canSubmit)
                    .keyboardShortcut(.defaultAction)
                }
            }
            .padding(.leading, 14)
            .padding(.trailing, 14)
            .padding(.bottom, 14)
        }
        .frame(width: 560, height: 500)
        .background(VaultTokens.Colors.groupedBackground)
    }

    @ViewBuilder
    private func macCredentialsStep(viewModel: LoginViewModel) -> some View {
        @Bindable var viewModel = viewModel
        let fieldShape = RoundedRectangle(cornerRadius: 12, style: .continuous)

        VStack(spacing: 10) {
            // Server combobox: direct URL text field + recent servers dropdown
            HStack(spacing: 6) {
                TextField("", text: $viewModel.serverURL)
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .font(.system(size: 15))
                    .macPlaceholder(when: viewModel.serverURL.isEmpty) {
                        Text("\(Text("Server address, e.g.", bundle: .module)) \(Text(verbatim: "https://vault.example.com"))")
                            .font(.system(size: 14))
                            .minimumScaleFactor(0.84)
                    }
                    .accessibilityLabel(Text("Server Address", bundle: .module))
                    .focused($focusedField, equals: .server)
                    .onSubmit { focusedField = .email }

                if viewModel.hasHomelabOverrides {
                    Button {
                        isPresentingHomelabSheet = true
                    } label: {
                        StatusPillBadge(
                            text: Text("Headers", bundle: .module),
                            systemImage: "network",
                            tint: .accentColor
                        )
                    }
                    .buttonStyle(.plain)
                    .help(Text("Custom HTTP headers active — click to edit Homelab Networking", bundle: .module))
                    .accessibilityLabel(Text("Homelab Networking: custom headers active", bundle: .module))
                }

                Menu {
                    ForEach(viewModel.recentServers) { record in
                        Button {
                            viewModel.selectServer(url: record.url)
                        } label: {
                            if record.host.caseInsensitiveCompare(viewModel.serverHostDisplay) == .orderedSame {
                                Label(record.host, systemImage: "checkmark")
                            } else {
                                Text(record.host)
                            }
                        }
                    }
                    if !viewModel.recentServers.isEmpty { Divider() }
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
                        if viewModel.hasHomelabOverrides {
                            Label(String(localized: "Homelab Networking…", bundle: .module), systemImage: "checkmark")
                        } else {
                            Text("Homelab Networking…", bundle: .module)
                        }
                    }
                } label: {
                    Image(systemName: "chevron.down")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .help(Text("Recent servers and Homelab Networking", bundle: .module))
                .accessibilityLabel(Text("Recent servers and Homelab Networking", bundle: .module))
            }
            .padding(.leading, 14)
            .padding(.trailing, 8)
            .frame(height: 40)
            .background(VaultTokens.Colors.cardBackground, in: fieldShape)
            .overlay(fieldShape.strokeBorder(
                focusedField == .server ? Color.accentColor.opacity(0.65) : VaultTokens.Colors.separator,
                lineWidth: focusedField == .server ? 2 : 0.5
            ))

            // Email input
            TextField("", text: $viewModel.email)
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(.system(size: 15))
                .macPlaceholder(when: viewModel.email.isEmpty) {
                    Text("Email Address", bundle: .module)
                        .font(.system(size: 15))
                }
                .accessibilityLabel(Text("Email Address", bundle: .module))
                .autocorrectionDisabled(true)
                .focused($focusedField, equals: .email)
                .onSubmit { focusedField = .password }
                .padding(.horizontal, 14)
                .frame(height: 40)
                .background(VaultTokens.Colors.cardBackground, in: fieldShape)
                .overlay(fieldShape.strokeBorder(
                    focusedField == .email ? Color.accentColor.opacity(0.65) : VaultTokens.Colors.separator,
                    lineWidth: focusedField == .email ? 2 : 0.5
                ))

            // Master Password input + inline reveal button
            HStack(spacing: 6) {
                Group {
                    if showPassword {
                        TextField("", text: $viewModel.password)
                    } else {
                        SecureField("", text: $viewModel.password)
                    }
                }
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(.system(size: 15))
                .macPlaceholder(when: viewModel.password.isEmpty) {
                    Text("Master Password", bundle: .module)
                        .font(.system(size: 15))
                }
                .accessibilityLabel(Text("Master Password", bundle: .module))
                .disablePasswordAutoFill()
                .privacySensitive()
                .focused($focusedField, equals: .password)
                .onSubmit { submit() }

                Button {
                    showPassword.toggle()
                    Task { @MainActor in focusedField = .password }
                } label: {
                    Image(systemName: showPassword ? "eye.slash" : "eye")
                        .font(.system(size: 14))
                        .foregroundStyle(.secondary)
                        .frame(width: 28, height: 28)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(showPassword ? Text("Hide master password", bundle: .module) : Text("Show master password", bundle: .module))
            }
            .padding(.leading, 14)
            .padding(.trailing, 6)
            .frame(height: 40)
            .background(VaultTokens.Colors.cardBackground, in: fieldShape)
            .overlay(fieldShape.strokeBorder(
                focusedField == .password ? Color.accentColor.opacity(0.65) : VaultTokens.Colors.separator,
                lineWidth: focusedField == .password ? 2 : 0.5
            ))

            HStack {
                Spacer()
                Button {
                    sendPasswordHintDirectly()
                } label: {
                    if hintSentForEmail != nil {
                        Text("Hint sent to email", bundle: .module)
                            .font(VaultTokens.Typography.macSubheadline)
                            .foregroundStyle(.secondary)
                    } else {
                        Text("Get Master Password Hint", bundle: .module)
                            .font(VaultTokens.Typography.macSubheadline)
                            .foregroundStyle(canRequestPasswordHint ? Color.accentColor : Color(nsColor: .secondaryLabelColor))
                            .underline(color: VaultTokens.Colors.placeholderText)
                    }
                }
                .buttonStyle(.plain)
                .disabled(!canRequestPasswordHint || viewModel.isRequestingPasswordHint)
            }
            .padding(.horizontal, 4)
        }
    }

    @ViewBuilder
    private func macTwoFactorStep(viewModel: LoginViewModel, challenge: TwoFactorChallenge) -> some View {
        @Bindable var viewModel = viewModel
        let activeProvider = viewModel.twoFactorProvider ?? challenge.providers.first ?? .authenticator

        VStack(spacing: 18) {
            if challenge.providers.count > 1 {
                Picker(String(localized: "Verification Method", bundle: .module), selection: Binding(
                    get: { activeProvider },
                    set: { viewModel.twoFactorProvider = $0 }
                )) {
                    ForEach(challenge.providers, id: \.self) { provider in
                        providerShortLabel(provider).tag(provider)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(minWidth: 220, maxWidth: 340)
            }

            if !viewModel.isWebAuthnTwoFactorActive {
                if activeProvider == .authenticator || activeProvider == .email {
                    SplitOTPCodeField(
                        code: $viewModel.twoFactorCode,
                        boxWidth: 44,
                        boxHeight: 52,
                        cornerRadius: 10,
                        focusedField: $focusedField,
                        fieldValue: .twoFactorCode,
                        onSubmit: { if viewModel.canSubmit { submit() } }
                    )
                } else {
                    TextField("", text: $viewModel.twoFactorCode)
                        .labelsHidden()
                        .textFieldStyle(.plain)
                        .font(.system(size: 13, design: .monospaced))
                        .macPlaceholder(when: viewModel.twoFactorCode.isEmpty) {
                            Text("Verification Code", bundle: .module)
                        }
                        .autocorrectionDisabled()
                        .disablePasswordAutoFill()
                        .privacySensitive()
                        .focused($focusedField, equals: .twoFactorCode)
                        .onSubmit { if viewModel.canSubmit { submit() } }
                        .padding(.horizontal, 12)
                        .frame(width: 314, height: 38)
                        .background(
                            VaultTokens.Colors.cardBackground,
                            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 10, style: .continuous)
                                .strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5)
                        )
                }
            }

            // 3-column symmetric layout (`1fr auto 1fr`) so checkbox stays centered regardless of Resend visibility
            HStack(spacing: 12) {
                Color.clear.frame(maxWidth: .infinity).frame(height: 1)
                Toggle(isOn: $viewModel.rememberTwoFactor) {
                    Text("Remember this Mac", bundle: .module)
                        .font(VaultTokens.Typography.macBody)
                }
                .toggleStyle(.checkbox)
                .fixedSize()

                Group {
                    if activeProvider == .email {
                        Button {
                            Task {
                                await viewModel.requestEmailCode()
                                if viewModel.errorMessage == nil { emailCodeResent = true }
                            }
                        } label: {
                            Text(emailCodeResent ? "Resent" : "Resend Email", bundle: .module)
                                .font(VaultTokens.Typography.macSubheadline)
                                .foregroundStyle(.secondary)
                                .underline(color: VaultTokens.Colors.placeholderText)
                        }
                        .buttonStyle(.plain)
                        .disabled(viewModel.isRequestingEmailCode)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }
    #endif

    // MARK: - Helpers & Actions

    private var canRequestPasswordHint: Bool {
        viewModel.isEmailValid && !viewModel.serverURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private func applyInitialFocus() {
        guard focusedField == nil else { return }
        if viewModel.twoFactorChallenge != nil {
            if !viewModel.isWebAuthnTwoFactorActive {
                focusedField = .twoFactorCode
            }
            return
        }
        let hasServer = !viewModel.serverURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let hasEmail = !viewModel.email.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        if hasServer && hasEmail {
            focusedField = .password
        } else if hasServer {
            focusedField = .email
        } else {
            #if os(macOS)
            focusedField = .server
            #else
            focusedField = .email
            #endif
        }
    }

    private func twoFactorSubtitle(for provider: TwoFactorProvider, viewModel: LoginViewModel) -> String {
        switch provider {
        case .email:
            if viewModel.isRequestingEmailCode {
                return String(localized: "Sending verification code…", bundle: .module)
            }
            let trimmedEmail = viewModel.email.trimmingCharacters(in: .whitespacesAndNewlines)
            if viewModel.emailCodeSentMessage != nil || viewModel.hasSentInitialEmailCode {
                return String(localized: "Verification code sent to \(trimmedEmail)", bundle: .module)
            }
            return String(localized: "Send a verification code to \(trimmedEmail)", bundle: .module)
        case .webAuthn:
            return String(localized: "Use your security key or passkey to complete sign-in.", bundle: .module)
        case .yubikey:
            return String(localized: "Insert your YubiKey and tap it to enter a one-time passcode.", bundle: .module)
        case .duo, .organizationDuo:
            return String(localized: "Enter the verification code from Duo Mobile.", bundle: .module)
        case .recoveryCode:
            return String(localized: "Enter one of your two-step recovery codes.", bundle: .module)
        default:
            return String(localized: "Open your authenticator app and enter the 6-digit code", bundle: .module)
        }
    }

    private func providerShortLabel(_ provider: TwoFactorProvider) -> Text {
        switch provider {
        case .authenticator: Text("Authenticator", bundle: .module)
        case .email: Text("Email", bundle: .module)
        case .webAuthn: Text("Security Key", bundle: .module)
        default: provider.labelText
        }
    }

    private func sendPasswordHintDirectly() {
        let email = viewModel.email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard canRequestPasswordHint else { return }
        Task {
            await viewModel.requestPasswordHint()
            if viewModel.passwordHintMessage != nil {
                hintSentForEmail = email
            }
        }
    }

    private func cancelActiveWebAuthn() {
        activeWebAuthnSession?.cancel()
        activeWebAuthnSession = nil
    }

    private func triggerWebAuthn() {
        guard let challenge = viewModel.activeWebAuthnChallenge, !isPerformingWebAuthn else { return }
        isPerformingWebAuthn = true
        viewModel.errorMessage = nil
        Task {
            defer {
                isPerformingWebAuthn = false
                activeWebAuthnSession = nil
            }
            do {
                if let tokenJSON = try await WebAuthnTwoFactorAssertionSession.perform(
                    challenge: challenge,
                    anchorProvider: { WebAuthnTwoFactorAssertionSession.defaultPresentationAnchor() },
                    onSessionChanged: { activeWebAuthnSession = $0 }
                ) {
                    guard viewModel.twoFactorChallenge != nil else { return }
                    if await viewModel.submitWebAuthnAssertion(tokenJSON) != nil {
                        authSuccessCount &+= 1
                        onAuthenticated()
                    } else if viewModel.errorMessage != nil {
                        authFailureCount &+= 1
                    }
                }
            } catch {
                guard viewModel.twoFactorChallenge != nil else { return }
                viewModel.errorMessage = error.localizedDescription
                authFailureCount &+= 1
            }
        }
    }

    private func submit() {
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
}

// MARK: - 6-Box Split OTP Code Field (3 + 3)

private struct SplitOTPCodeField<FocusTag: Hashable>: View {
    @Binding var code: String
    let boxWidth: CGFloat
    let boxHeight: CGFloat
    let cornerRadius: CGFloat
    var focusedField: FocusState<FocusTag?>.Binding
    let fieldValue: FocusTag
    let onSubmit: () -> Void

    private var digits: [String] {
        let clean = code.filter { $0.isASCII && $0.isNumber }.prefix(6)
        return (0..<6).map { idx in
            guard idx < clean.count else { return "" }
            return String(clean[clean.index(clean.startIndex, offsetBy: idx)])
        }
    }

    private var isFocused: Bool { focusedField.wrappedValue == fieldValue }

    var body: some View {
        let activeIndex = min(code.filter { $0.isASCII && $0.isNumber }.count, 5)
        ZStack {
            HStack(spacing: 8) {
                ForEach(0..<6, id: \.self) { idx in
                    let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    let highlighted = isFocused && idx == activeIndex
                    Text(digits[idx])
                        .font(.system(size: 24, weight: .semibold, design: .monospaced))
                        .frame(width: boxWidth, height: boxHeight)
                        .background(VaultTokens.Colors.cardBackground, in: shape)
                        .overlay {
                            shape.strokeBorder(
                                highlighted ? Color.accentColor.opacity(0.75) : VaultTokens.Colors.separator,
                                lineWidth: highlighted ? 2 : 0.5
                            )
                        }
                        .padding(.leading, idx == 3 ? 10 : 0)
                }
            }
            .privacySensitive()
            .allowsHitTesting(false)

            TextField("", text: $code)
                .textFieldStyle(.plain)
                .textContentType(.oneTimeCode)
                .privacySensitive()
                #if os(iOS)
                .keyboardType(.numberPad)
                .textInputAutocapitalization(.never)
                #endif
                .autocorrectionDisabled()
                .focused(focusedField, equals: fieldValue)
                .onChange(of: code) { _, newValue in
                    let filtered = String(newValue.filter { $0.isASCII && $0.isNumber }.prefix(6))
                    if filtered != newValue { code = filtered }
                }
                .onSubmit(onSubmit)
                .opacity(0.02)
                .frame(width: boxWidth * 6 + 50, height: boxHeight)
                .accessibilityLabel(Text("6-digit verification code", bundle: .module))
        }
        .contentShape(Rectangle())
        .onTapGesture { focusedField.wrappedValue = fieldValue }
    }
}
