import CoreGraphics
import CoreImage
import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// In-app two-factor authentication management sheet allowing unlocked users to inspect
/// enabled 2FA providers, enroll or disable TOTP Authenticator App 2FA with an offline QR code,
/// disable other configured providers, and view their 2FA recovery code.
struct TwoFactorManagementSheet: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.locale) private var locale

    let settingsModel: SettingsViewModel
    let account: AccountInfo
    let onDismiss: () -> Void

    private var accountSecurity: AccountSecurityViewModel {
        settingsModel.accountSecurity
    }

    private enum PendingPasswordAction: Identifiable {
        case beginAuthenticatorSetup
        case disableProvider(TwoFactorProvider)
        case viewRecoveryCode

        var id: String {
            switch self {
            case .beginAuthenticatorSetup: return "begin-authenticator"
            case .disableProvider(let provider): return "disable-\(provider.rawValue)"
            case .viewRecoveryCode: return "view-recovery-code"
            }
        }
    }

    @State private var pendingPasswordAction: PendingPasswordAction?
    /// Ephemeral verified master password retained strictly while confirming the active TOTP setup card.
    @State private var verifiedSetupPassword: String?
    @State private var verificationCode: String = ""
    @State private var sheetLifecycleGeneration: UInt64 = 0
    @State private var cachedQRURI: String?
    @State private var cachedQRImage: Image?
    @State private var copiedSecretBadge = false
    @State private var copiedSecretTrigger = 0
    @State private var copiedRecoveryBadge = false
    @State private var copiedRecoveryTrigger = 0

    private static let sharedCIContext = CIContext()

    var body: some View {
        NavigationStack {
            Form {
                if let error = accountSecurity.twoFactorErrorMessage {
                    Section {
                        ErrorBannerView(message: error)
                    }
                }

                if let setup = accountSecurity.activeAuthenticatorSetup {
                    authenticatorSetupSection(setup: setup)
                }

                providersSection
                recoveryCodeSection
            }
            .formStyle(.grouped)
            .navigationTitle(Text("Two-Step Verification", bundle: .module))
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        clearEphemeralState()
                        onDismiss()
                    } label: {
                        Text("Done", bundle: .module)
                    }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        Task {
                            await accountSecurity.loadTwoFactorProviders(accountID: account.id)
                        }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .disabled(accountSecurity.isLoadingTwoFactorProviders || accountSecurity.isMutatingTwoFactor)
                    .accessibilityLabel(Text("Refresh", bundle: .module))
                }
            }
            .sheet(item: $pendingPasswordAction) { action in
                RepromptPasswordSheet(
                    onVerify: { password in
                        try await performPasswordAction(action, password: password)
                    },
                    onCancel: {
                        pendingPasswordAction = nil
                    }
                )
            }
            .task(id: account.id) {
                await accountSecurity.loadTwoFactorProviders(accountID: account.id)
            }
            .onChange(of: accountSecurity.activeAuthenticatorSetup?.otpauthURI) { _, newURI in
                if let newURI {
                    if cachedQRURI != newURI {
                        cachedQRURI = newURI
                        cachedQRImage = Self.renderQRCodeImage(for: newURI)
                    }
                } else {
                    cachedQRURI = nil
                    cachedQRImage = nil
                    verifiedSetupPassword = nil
                    verificationCode = ""
                }
            }
            .onDisappear {
                clearEphemeralState()
            }
            .onChange(of: scenePhase) { _, newPhase in
                if newPhase != .active {
                    clearEphemeralState()
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 480, minHeight: 460)
        .macScreenCaptureProtected()
        #endif
    }

    // MARK: - Sections

    private var providersSection: some View {
        Section {
            if accountSecurity.isLoadingTwoFactorProviders && accountSecurity.twoFactorProviders.isEmpty {
                HStack(spacing: VaultTokens.Spacing.sm) {
                    ProgressView()
                        .controlSize(.small)
                    Text("Loading two-step verification methods…", bundle: .module)
                        .font(VaultTokens.Typography.subheadline)
                        .foregroundStyle(.secondary)
                }
            } else {
                ForEach(accountSecurity.twoFactorProviders) { status in
                    HStack(spacing: VaultTokens.Spacing.sm) {
                        Image(systemName: iconName(for: status.provider))
                            .foregroundStyle(status.enabled ? Color.accentColor : Color.secondary)
                            .frame(width: 22)
                            .accessibilityHidden(true)

                        VStack(alignment: .leading, spacing: 2) {
                            status.provider.labelText
                                .font(VaultTokens.Typography.body)
                            Text(
                                status.enabled ? "Enabled" : "Not Configured",
                                bundle: .module
                            )
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(status.enabled ? VaultTokens.Colors.strong : .secondary)
                        }

                        Spacer(minLength: VaultTokens.Spacing.sm)

                        if status.enabled {
                            Button(role: .destructive) {
                                pendingPasswordAction = .disableProvider(status.provider)
                            } label: {
                                Text("Disable", bundle: .module)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(accountSecurity.isMutatingTwoFactor)
                        } else if status.provider == .authenticator {
                            Button {
                                pendingPasswordAction = .beginAuthenticatorSetup
                            } label: {
                                Text("Set Up", bundle: .module)
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .disabled(accountSecurity.isMutatingTwoFactor || accountSecurity.activeAuthenticatorSetup != nil)
                        }
                    }
                    .padding(.vertical, 2)
                }
            }
        } header: {
            Text("Verification Methods", bundle: .module)
        } footer: {
            Text("Manage Authenticator App (TOTP) setup directly here, or disable any active two-step method.", bundle: .module)
        }
    }

    private func authenticatorSetupSection(setup: AuthenticatorTwoFactorSetup) -> some View {
        let normalizedCode = String(verificationCode.filter { !$0.isWhitespace })
        let isCodeReady = normalizedCode.count == 6
            && normalizedCode.allSatisfy(\.isASCII)
            && normalizedCode.allSatisfy(\.isNumber)

        return Section {
            VStack(alignment: .center, spacing: VaultTokens.Spacing.md) {
                Text("Scan this QR code with your authenticator app, then enter the 6-digit code below to activate.", bundle: .module)
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)

                if let qrImage = cachedQRImage ?? Self.renderQRCodeImage(for: setup.otpauthURI) {
                    qrImage
                        .interpolation(.none)
                        .resizable()
                        .scaledToFit()
                        .frame(width: 180, height: 180)
                        .padding(12)
                        .background(Color.white, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        .privacySensitive()
                        .accessibilityLabel(Text("Authenticator setup QR code", bundle: .module))
                }

                HStack(spacing: VaultTokens.Spacing.sm) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Manual Setup Key", bundle: .module)
                            .font(VaultTokens.Typography.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Text(setup.secretKey)
                            .font(VaultTokens.Typography.monospacedCode)
                            .textSelection(.enabled)
                            .privacySensitive()
                    }
                    Spacer()
                    InlineCopyBadge(isPresented: $copiedSecretBadge, trigger: copiedSecretTrigger)
                    Button {
                        platformBridge.copySecret(
                            setup.secretKey,
                            lifetime: settingsModel.clipboardLifetime.timeInterval
                        )
                        copiedSecretTrigger &+= 1
                        copiedSecretBadge = true
                    } label: {
                        Image(systemName: "doc.on.doc")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(Text("Copy setup key", bundle: .module))
                }
                .padding(VaultTokens.Spacing.sm)
                .background(
                    VaultTokens.Colors.subtleFill,
                    in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                )

                TextField(
                    text: $verificationCode,
                    prompt: Text("6-digit verification code", bundle: .module)
                ) {
                    Text("Verification Code", bundle: .module)
                }
                .textFieldStyle(.roundedBorder)
                .font(VaultTokens.Typography.monospacedCode)
                .multilineTextAlignment(.center)
                .textContentType(.oneTimeCode)
                .autocorrectionDisabled()
                #if os(iOS)
                .keyboardType(.numberPad)
                .textInputAutocapitalization(.never)
                #endif

                HStack(spacing: VaultTokens.Spacing.sm) {
                    Button(role: .cancel) {
                        verifiedSetupPassword = nil
                        verificationCode = ""
                        accountSecurity.clearTwoFactorSecrets()
                    } label: {
                        Text("Cancel", bundle: .module)
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .disabled(accountSecurity.isMutatingTwoFactor)

                    Button {
                        confirmEnableAuthenticator()
                    } label: {
                        if accountSecurity.isMutatingTwoFactor {
                            ProgressView()
                                .controlSize(.small)
                                .frame(maxWidth: .infinity)
                        } else {
                            Text("Enable Authenticator", bundle: .module)
                                .frame(maxWidth: .infinity)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!isCodeReady || accountSecurity.isMutatingTwoFactor || verifiedSetupPassword == nil)
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, VaultTokens.Spacing.xs)
        } header: {
            Text("Set Up Authenticator App", bundle: .module)
        }
    }

    private var recoveryCodeSection: some View {
        Section {
            if let code = accountSecurity.revealedRecoveryCode {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                    HStack {
                        Text(code)
                            .font(VaultTokens.Typography.monospacedCode)
                            .textSelection(.enabled)
                            .privacySensitive()
                        Spacer()
                        InlineCopyBadge(isPresented: $copiedRecoveryBadge, trigger: copiedRecoveryTrigger)
                        Button {
                            platformBridge.copySecret(
                                code,
                                lifetime: settingsModel.clipboardLifetime.timeInterval
                            )
                            copiedRecoveryTrigger &+= 1
                            copiedRecoveryBadge = true
                        } label: {
                            Image(systemName: "doc.on.doc")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(Text("Copy recovery code", bundle: .module))
                    }

                    Button {
                        accountSecurity.clearRecoveryCode()
                    } label: {
                        Text("Hide Recovery Code", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(.secondary)
                }
                .padding(.vertical, 2)
            } else {
                Button {
                    pendingPasswordAction = .viewRecoveryCode
                } label: {
                    HStack {
                        Label {
                            Text("View Recovery Code", bundle: .module)
                        } icon: {
                            Image(systemName: "lifepreserver")
                        }
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
                .buttonStyle(.plain)
                .disabled(accountSecurity.isMutatingTwoFactor)
            }
        } header: {
            Text("Recovery Code", bundle: .module)
        } footer: {
            Text("Store your recovery code offline in a safe place in case you lose access to your two-step verification device.", bundle: .module)
        }
    }

    // MARK: - Actions

    private func performPasswordAction(
        _ action: PendingPasswordAction,
        password: String
    ) async throws {
        let capturedLifecycle = sheetLifecycleGeneration
        switch action {
        case .beginAuthenticatorSetup:
            let setup = try await accountSecurity.beginAuthenticatorTwoFactorSetup(
                accountID: account.id,
                masterPassword: password
            )
            guard sheetLifecycleGeneration == capturedLifecycle,
                  accountSecurity.activeAuthenticatorSetup?.otpauthURI == setup.otpauthURI else {
                return
            }
            cachedQRURI = setup.otpauthURI
            cachedQRImage = Self.renderQRCodeImage(for: setup.otpauthURI)
            verifiedSetupPassword = password
            verificationCode = ""
            pendingPasswordAction = nil
        case .disableProvider(let provider):
            try await accountSecurity.disableTwoFactorProvider(
                accountID: account.id,
                provider: provider,
                masterPassword: password
            )
            guard sheetLifecycleGeneration == capturedLifecycle else { return }
            pendingPasswordAction = nil
        case .viewRecoveryCode:
            _ = try await accountSecurity.loadTwoFactorRecoveryCode(
                accountID: account.id,
                masterPassword: password
            )
            guard sheetLifecycleGeneration == capturedLifecycle else { return }
            pendingPasswordAction = nil
        }
    }

    private func confirmEnableAuthenticator() {
        guard let password = verifiedSetupPassword else { return }
        let code = verificationCode
        let capturedLifecycle = sheetLifecycleGeneration
        Task {
            do {
                try await accountSecurity.enableAuthenticatorTwoFactor(
                    accountID: account.id,
                    masterPassword: password,
                    verificationCode: code
                )
                guard sheetLifecycleGeneration == capturedLifecycle else { return }
                verifiedSetupPassword = nil
                verificationCode = ""
            } catch {
                // `accountSecurity.twoFactorErrorMessage` already surfaces the failure inline.
            }
        }
    }

    private func clearEphemeralState() {
        sheetLifecycleGeneration &+= 1
        pendingPasswordAction = nil
        verifiedSetupPassword = nil
        verificationCode = ""
        cachedQRURI = nil
        cachedQRImage = nil
        accountSecurity.clearTwoFactorSecrets()
    }

    private func iconName(for provider: TwoFactorProvider) -> String {
        switch provider {
        case .authenticator: return "lock.app.dashed"
        case .email: return "envelope.badge.shield.half.filled"
        case .webAuthn, .u2f: return "key.radiowaves.forward"
        case .yubikey: return "cpu"
        case .duo, .organizationDuo: return "checkmark.shield"
        case .remember: return "clock.arrow.circlepath"
        }
    }

    private static func renderQRCodeImage(for uri: String) -> Image? {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(uri.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let cgImage = sharedCIContext.createCGImage(scaled, from: scaled.extent) else { return nil }
        return Image(decorative: cgImage, scale: 1.0)
    }
}
