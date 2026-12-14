import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// Modal sheet for per-account Server Relocation.
///
/// Always starts from a fresh pre-login `LoginViewModel` (`defaults: nil`, `initialServerURL: ""`,
/// no old credentials, headers, or defaults), runs a purely local preview first, requires explicit
/// confirmation of the reviewed canonical endpoints before sending a fresh sign-in, and scrubs all
/// state on cancel, dismissal, account switch, lock, or backgrounding.
public struct ServerRelocationSheet: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.locale) private var locale

    private let sessionModel: AppSessionViewModel
    private let settingsModel: SettingsViewModel
    private let account: AccountInfo
    private let onDismiss: () -> Void

    @State private var viewModel: LoginViewModel
    @State private var showHomelabSheet = false
    @State private var showPassword = false
    @State private var isPerformingWebAuthn = false
    @State private var emailResentBanner = false

    public init(
        sessionModel: AppSessionViewModel,
        settingsModel: SettingsViewModel,
        account: AccountInfo,
        onDismiss: @escaping () -> Void
    ) {
        self.sessionModel = sessionModel
        self.settingsModel = settingsModel
        self.account = account
        self.onDismiss = onDismiss
        _viewModel = State(
            initialValue: sessionModel.makeServerRelocationLoginViewModel(for: account)
        )
    }

    private var isBusy: Bool {
        viewModel.isPreviewingRelocation || viewModel.isSubmitting || viewModel.isRequestingEmailCode || isPerformingWebAuthn
    }

    public var body: some View {
        @Bindable var viewModel = viewModel

        NavigationStack {
            Form {
                if let error = viewModel.errorMessage {
                    Section {
                        ErrorBannerView(message: error)
                        if viewModel.didInvalidateRelocationPreviewAfterError && viewModel.relocationPreview == nil {
                            Text(
                                "Review a new local preview before confirming and signing in again.",
                                bundle: .module
                            )
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                        }
                    }
                }

                if let preview = viewModel.relocationPreview {
                    reviewedEndpointsSection(preview: preview)
                    scopeAndCountsSection(preview: preview)
                    if preview.canRelocate {
                        if let challenge = viewModel.twoFactorChallenge {
                            twoFactorSection(viewModel: viewModel, challenge: challenge)
                        } else {
                            confirmAndSignInSection(viewModel: viewModel)
                        }
                    }
                } else {
                    destinationFormSections(viewModel: viewModel)
                }
            }
            .formStyle(.grouped)
            .navigationTitle(Text("Relocate Server", bundle: .module))
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        showHomelabSheet = false
                        viewModel.scrubRelocationState()
                        onDismiss()
                    } label: {
                        Text("Cancel", bundle: .module)
                    }
                    .disabled(isBusy)
                    .accessibilityIdentifier("relocation-cancel-button")
                }
            }
            .interactiveDismissDisabled(isBusy)
            .sheet(isPresented: $showHomelabSheet) {
                HomelabNetworkSheet(
                    loginViewModel: viewModel,
                    onDismiss: { showHomelabSheet = false }
                )
            }
            .onDisappear {
                showHomelabSheet = false
                viewModel.scrubRelocationState()
            }
            .task(id: viewModel.relocationPreview?.id) {
                guard viewModel.relocationPreview?.canRelocate == true else { return }
                do { try await Task.sleep(for: LoginViewModel.relocationPreviewLifetime) } catch { return }
                await viewModel.expireRelocationPreview()
            }
            .onChange(of: scenePhase) { _, newPhase in
                // System authentication prompts can temporarily make the scene inactive.
                if newPhase == .background {
                    showHomelabSheet = false
                    viewModel.scrubRelocationState()
                }
            }
            .onChange(of: sessionModel.contentGeneration) { _, _ in
                showHomelabSheet = false
                viewModel.scrubRelocationState()
                onDismiss()
            }
            .onChange(of: sessionModel.activeAccount?.id) { _, activeID in
                if activeID != account.id {
                    showHomelabSheet = false
                    viewModel.scrubRelocationState()
                    onDismiss()
                }
            }
            .onChange(of: viewModel.twoFactorProvider) { _, _ in
                emailResentBanner = false
            }
        }
        #if os(macOS)
        .macScreenCaptureProtected()
        .frame(minWidth: 480, idealWidth: 520, minHeight: 540)
        #else
        .presentationDragIndicator(.visible)
        #endif
    }

    // MARK: - Stage 1: Destination Form

    @ViewBuilder
    private func destinationFormSections(viewModel: LoginViewModel) -> some View {
        @Bindable var viewModel = viewModel

        Section {
            Text(
                "Links this account to a moved server at its new address. This does not copy or migrate data to a different server.",
                bundle: .module
            )
            .font(VaultTokens.Typography.footnote)
            .foregroundStyle(.secondary)

            LabeledContent {
                Text(account.email)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            } label: {
                Text("Account", bundle: .module)
            }

            endpointRow(
                label: Text("Source Server", bundle: .module),
                value: account.serverURL
            )
        } header: {
            Text("Current Account", bundle: .module)
        } footer: {
            Text(
                "Only this account is affected. Other accounts on this device remain unchanged.",
                bundle: .module
            )
        }

        Section {
            TextField(
                text: $viewModel.serverURL,
                prompt: Text("https://new-vault.example.com", bundle: .module)
            ) {
                Text("Destination URL", bundle: .module)
            }
            .textContentType(.URL)
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            .keyboardType(.URL)
            #endif
            .disabled(isBusy)
            .accessibilityIdentifier("relocation-destination-url-field")

            Button {
                showHomelabSheet = true
            } label: {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Homelab Networking", bundle: .module)
                            .foregroundStyle(.primary)
                        Text(
                            HomelabNetworkSummary.summaryText(
                                identityURL: viewModel.identityURL,
                                apiURL: viewModel.apiURL,
                                config: viewModel.homelabNetworkConfig,
                                locale: locale
                            )
                        )
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                    }
                    Spacer()
                    if viewModel.hasCustomNetworkConfiguration {
                        StatusPillBadge(
                            text: Text("Configured", bundle: .module),
                            tint: VaultTokens.Colors.strong
                        )
                    }
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.tertiary)
                }
            }
            .buttonStyle(.plain)
            .disabled(isBusy)
            .accessibilityIdentifier("relocation-homelab-network-button")
        } header: {
            Text("Destination Server", bundle: .module)
        } footer: {
            Text(
                "Preview runs locally and does not contact either server. Previous server credentials, custom headers, certificates, and default endpoints are not carried over.",
                bundle: .module
            )
        }

        Section {
            ProminentActionButton(
                "Preview Relocation",
                bundle: .module,
                systemImage: "eye",
                isLoading: viewModel.isPreviewingRelocation
            ) {
                Task {
                    await viewModel.previewRelocation()
                }
            }
            .disabled(!viewModel.canPreviewRelocation)
            .accessibilityIdentifier("relocation-preview-button")
        }
    }

    // MARK: - Stage 2: Preview Review

    private func reviewedEndpointsSection(preview: ServerRelocationPreview) -> some View {
        Section {
            endpointRow(
                label: Text("Source Server", bundle: .module),
                value: preview.sourceURL
            )
            endpointRow(
                label: Text("Destination Base", bundle: .module),
                value: preview.destinationURL
            )
            endpointRow(
                label: Text("Identity Endpoint", bundle: .module),
                value: preview.identityURL
            )
            endpointRow(
                label: Text("API Endpoint", bundle: .module),
                value: preview.apiURL
            )

            if viewModel.hasCustomNetworkConfiguration {
                LabeledContent {
                    Text(
                        HomelabNetworkSummary.summaryText(
                            identityURL: viewModel.identityURL,
                            apiURL: viewModel.apiURL,
                            config: viewModel.homelabNetworkConfig,
                            locale: locale
                        )
                    )
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.trailing)
                } label: {
                    Text("Homelab Networking", bundle: .module)
                }
            }

            Button {
                Task {
                    await viewModel.cancelRelocationPreview()
                }
            } label: {
                Text("Edit Destination", bundle: .module)
            }
            .disabled(isBusy)
            .accessibilityIdentifier("relocation-edit-destination-button")
        } header: {
            Text("Reviewed Destination", bundle: .module)
        } footer: {
            Text(
                "This local preview is valid for 5 minutes. No request is sent until you explicitly confirm and sign in.",
                bundle: .module
            )
        }
    }

    private func scopeAndCountsSection(preview: ServerRelocationPreview) -> some View {
        Section {
            LabeledContent {
                Text(account.email)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            } label: {
                Text("Account Affected", bundle: .module)
            }

            LabeledContent {
                Text("\(preview.otherAccountsOnSource)")
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
            } label: {
                Text("Other Accounts on Source (Unaffected)", bundle: .module)
            }

            LabeledContent {
                Text("\(preview.queuedChanges)")
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
            } label: {
                Text("Queued Personal Creates", bundle: .module)
            }

            countRow(
                label: Text("Blocked Changes", bundle: .module),
                count: preview.blockedChanges,
                isBlocking: true
            )
            countRow(
                label: Text("Staged AutoFill Events", bundle: .module),
                count: preview.stagedEvents,
                isBlocking: true
            )
            countRow(
                label: Text("Unfinished Imports", bundle: .module),
                count: preview.unfinishedImports,
                isBlocking: true
            )
            countRow(
                label: Text("Pending File Uploads", bundle: .module),
                count: preview.pendingUploads,
                isBlocking: true
            )

            if !preview.canRelocate {
                HStack(alignment: .top, spacing: VaultTokens.Spacing.sm) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(VaultTokens.Colors.weak)
                        .accessibilityHidden(true)
                    Text(
                        "Resolve all blocked changes, staged AutoFill events, unfinished imports, and pending file uploads before relocating this account.",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(VaultTokens.Colors.weak)
                }
                .padding(.vertical, VaultTokens.Spacing.xxs)
                .accessibilityElement(children: .combine)
            }
        } header: {
            Text("Scope & Local Status", bundle: .module)
        } footer: {
            Text(
                "Only this account is affected; other accounts remain unaffected. Any queued personal creates will follow this account. This links a moved server and does not copy data to a different server. After relocating, biometric unlock and Independent Biometric AutoFill must be set up again.",
                bundle: .module
            )
        }
    }

    // MARK: - Stage 2: Explicit Confirmation & Fresh Sign-In

    @ViewBuilder
    private func confirmAndSignInSection(viewModel: LoginViewModel) -> some View {
        @Bindable var viewModel = viewModel

        Section {
            Toggle(isOn: $viewModel.hasConfirmedRelocation) {
                Text(
                    "I reviewed these endpoints and confirm this is the moved server for this account.",
                    bundle: .module
                )
                .font(VaultTokens.Typography.subheadline)
            }
            .disabled(isBusy)
            .accessibilityIdentifier("relocation-confirm-toggle")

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
                .textContentType(.password)
                .autocorrectionDisabled()
                .privacySensitive()
                .disabled(isBusy)
                .onSubmit {
                    submitRelocation()
                }
                .accessibilityIdentifier("relocation-password-field")

                Button {
                    showPassword.toggle()
                } label: {
                    Image(systemName: showPassword ? "eye.slash" : "eye")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(
                    showPassword
                        ? Text("Hide password", bundle: .module)
                        : Text("Show password", bundle: .module)
                )
            }

            ProminentActionButton(
                "Confirm & Sign In",
                bundle: .module,
                systemImage: "arrow.triangle.swap",
                isLoading: viewModel.isSubmitting
            ) {
                submitRelocation()
            }
            .disabled(isBusy || !viewModel.canSubmit)
            .accessibilityIdentifier("relocation-submit-button")
        } header: {
            Text("Confirm & Fresh Sign-In", bundle: .module)
        } footer: {
            Text(
                "A fresh sign-in is sent to the reviewed destination only after you confirm. Independent Biometric AutoFill must be set up again after relocating.",
                bundle: .module
            )
        }
    }

    @ViewBuilder
    private func twoFactorSection(
        viewModel: LoginViewModel,
        challenge: TwoFactorChallenge
    ) -> some View {
        @Bindable var viewModel = viewModel

        Section {
            if let hint = challenge.emailHint, !hint.isEmpty {
                Text("Verification email: \(hint)", bundle: .module)
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(.secondary)
            } else {
                Text("Enter the verification code from your second factor.", bundle: .module)
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(.secondary)
            }

            if challenge.providers.count > 1 {
                Picker(selection: $viewModel.twoFactorProvider) {
                    ForEach(challenge.providers, id: \.self) { provider in
                        provider.labelText.tag(Optional(provider))
                    }
                } label: {
                    Text("Verification Method", bundle: .module)
                }
                .disabled(isBusy)
            } else if let provider = viewModel.twoFactorProvider {
                LabeledContent {
                    provider.labelText
                        .foregroundStyle(.secondary)
                } label: {
                    Text("Method", bundle: .module)
                }
            }

            if viewModel.twoFactorProvider == .webAuthn {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                    Text(
                        "Connect or tap your FIDO2 security key or passkey to continue.",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(.secondary)

                    if let webAuthn = viewModel.activeWebAuthnChallenge {
                        Text(webAuthn.relyingPartyID)
                            .font(VaultTokens.Typography.caption.monospaced())
                            .foregroundStyle(.tertiary)
                    }
                }
            } else {
                TextField(
                    text: $viewModel.twoFactorCode,
                    prompt: Text("6-digit code", bundle: .module)
                ) {
                    Text("Verification Code", bundle: .module)
                }
                .font(VaultTokens.Typography.monospacedCode)
                .textContentType(.oneTimeCode)
                .privacySensitive()
                .autocorrectionDisabled()
                .environment(\.layoutDirection, .leftToRight)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .keyboardType(
                    (viewModel.twoFactorProvider == .authenticator || viewModel.twoFactorProvider == .email)
                        ? .numberPad
                        : .default
                )
                #endif
                .disabled(isBusy)
                .onSubmit {
                    submitRelocation()
                }
                .accessibilityIdentifier("relocation-2fa-code-field")
            }

            Toggle(isOn: $viewModel.rememberTwoFactor) {
                Text("Remember this device", bundle: .module)
            }
            .disabled(isBusy)

            if viewModel.twoFactorProvider == .email {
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
                }
                .disabled(isBusy || viewModel.isRequestingEmailCode)
            }

            if viewModel.isWebAuthnTwoFactorActive {
                ProminentActionButton(
                    "Verify with Security Key",
                    bundle: .module,
                    systemImage: "key.radiowaves.forward",
                    isLoading: viewModel.isSubmitting || isPerformingWebAuthn
                ) {
                    submitWebAuthnRelocation()
                }
                .disabled(viewModel.activeWebAuthnChallenge == nil || isBusy)
            } else {
                ProminentActionButton(
                    "Verify & Relocate",
                    bundle: .module,
                    systemImage: "checkmark.shield.fill",
                    isLoading: viewModel.isSubmitting
                ) {
                    submitRelocation()
                }
                .disabled(isBusy || !viewModel.canSubmit)
                .accessibilityIdentifier("relocation-2fa-submit-button")
            }

            Button(role: .cancel) {
                viewModel.cancelTwoFactor()
            } label: {
                Text("Back", bundle: .module)
            }
            .disabled(isBusy)
        } header: {
            Text("Two-Step Verification", bundle: .module)
        }
    }

    // MARK: - Helpers & Actions

    private func endpointRow(label: Text, value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            label
                .font(VaultTokens.Typography.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            Text(value)
                .font(VaultTokens.Typography.caption.monospaced())
                .textSelection(.enabled)
                .environment(\.layoutDirection, .leftToRight)
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
    }

    private func countRow(label: Text, count: Int, isBlocking: Bool) -> some View {
        LabeledContent {
            Text("\(count)")
                .monospacedDigit()
                .foregroundStyle(isBlocking && count > 0 ? VaultTokens.Colors.weak : .secondary)
                .fontWeight(isBlocking && count > 0 ? .semibold : .regular)
        } label: {
            label
        }
    }

    private func submitRelocation() {
        guard !isBusy, viewModel.canSubmit else { return }
        Task {
            let outcome = await viewModel.submit()
            if case .authenticated(let relocatedAccount) = outcome {
                await sessionModel.refreshAccounts()
                await settingsModel.loadStatus(for: sessionModel.activeAccount ?? relocatedAccount)
                onDismiss()
            }
        }
    }

    private func submitWebAuthnRelocation() {
        guard !isBusy else { return }
        guard let challenge = viewModel.activeWebAuthnChallenge else {
            viewModel.errorMessage = VaultCoreError.invalidInput(
                "WebAuthn challenge metadata is missing from the server response."
            ).localizedDescription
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
                if case .authenticated(let relocatedAccount) = outcome {
                    await sessionModel.refreshAccounts()
                    await settingsModel.loadStatus(for: sessionModel.activeAccount ?? relocatedAccount)
                    onDismiss()
                }
            } catch {
                guard viewModel.activeWebAuthnChallenge == challenge else { return }
                viewModel.errorMessage = error.localizedDescription
            }
        }
    }
}
