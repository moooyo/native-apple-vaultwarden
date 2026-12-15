import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// Shared sheet for inspecting and updating custom server endpoints (`identityURL` and `apiURL`
/// before first login) and custom HTTP headers (such as Cloudflare Access service tokens).
///
/// Security: Existing custom HTTP header values are never displayed back into the UI layer.
/// Only header names are rendered; replacing them writes directly through `VaultCoreServicing`
/// (for signed-in accounts) or private non-observable storage on `HomelabNetworkViewModel`
/// (for first login).
struct HomelabNetworkSheet: View {
    @Environment(\.locale) private var locale

    private enum Mode {
        case accountSettings(homelabModel: HomelabNetworkViewModel, account: AccountInfo)
        case preLogin(homelabModel: HomelabNetworkViewModel)
    }

    private let mode: Mode
    private let onDismiss: () -> Void

    @State private var identityURL: String = ""
    @State private var apiURL: String = ""
    @State private var replacementHeadersText: String = ""
    @State private var shouldReplaceHeaders: Bool = false
    @State private var shouldClearHeaders: Bool = false
    @State private var localError: String?

    /// Account settings mode for inspecting and updating an already-signed-in account.
    init(
        settingsModel: SettingsViewModel,
        account: AccountInfo,
        onDismiss: @escaping () -> Void
    ) {
        self.mode = .accountSettings(homelabModel: settingsModel.homelab, account: account)
        self.onDismiss = onDismiss
    }

    /// Pre-login mode for staging split endpoints and custom HTTP headers before first sign-in.
    init(
        loginViewModel: LoginViewModel,
        onDismiss: @escaping () -> Void
    ) {
        self.mode = .preLogin(homelabModel: loginViewModel.homelab)
        self.onDismiss = onDismiss
    }

    private var isPreLoginMode: Bool {
        if case .preLogin = mode { return true }
        return false
    }

    private var currentConfig: HomelabNetworkConfig {
        switch mode {
        case .accountSettings(let homelabModel, _):
            return homelabModel.homelabConfig
        case .preLogin(let homelabModel):
            return homelabModel.stagedNetworkConfig
        }
    }

    private var externalErrorMessage: String? {
        switch mode {
        case .accountSettings(let homelabModel, _):
            return homelabModel.homelabConfigErrorMessage
        case .preLogin:
            return nil
        }
    }

    private var isSaving: Bool {
        switch mode {
        case .accountSettings(let homelabModel, _):
            return homelabModel.isUpdatingHomelabConfig
        case .preLogin:
            return false
        }
    }

    private var hasAnyPreLoginDraftOverride: Bool {
        !identityURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !apiURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || (!currentConfig.customHeaderNames.isEmpty && !shouldClearHeaders)
            || (shouldReplaceHeaders && !replacementHeadersText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
    }

    var body: some View {
        NavigationStack {
            Form {
                if let error = localError ?? externalErrorMessage {
                    Section {
                        ErrorBannerView(message: error)
                    }
                }

                if isPreLoginMode {
                    splitEndpointsSection
                }
                customHeadersSection

                if isPreLoginMode && hasAnyPreLoginDraftOverride {
                    Section {
                        Button(role: .destructive) {
                            resetDraftOverrides()
                        } label: {
                            Text("Reset Network Overrides", bundle: .module)
                        }
                        .accessibilityIdentifier("homelab-reset-overrides-button")
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle(Text("Homelab Networking", bundle: .module))
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        wipeTransientDraftSecrets()
                        onDismiss()
                    } label: {
                        Text("Cancel", bundle: .module)
                    }
                    .accessibilityIdentifier("homelab-cancel-button")
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        Task {
                            await saveChanges()
                        }
                    } label: {
                        if isSaving {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Text("Save", bundle: .module)
                        }
                    }
                    .disabled(isSaving)
                    .accessibilityIdentifier("homelab-save-button")
                }
            }
            .onAppear {
                loadInitialDraft()
            }
            .onDisappear {
                wipeTransientDraftSecrets()
            }
        }
        #if os(macOS)
        .macScreenCaptureProtected()
        .frame(minWidth: 440, minHeight: isPreLoginMode ? 420 : 320)
        #else
        .presentationDragIndicator(.visible)
        #endif
    }

    // MARK: - Form Sections

    private var splitEndpointsSection: some View {
        Section {
            if isPreLoginMode {
                TextField(
                    text: $identityURL,
                    prompt: Text("https://identity.example.com", bundle: .module)
                ) {
                    Text("Identity URL", bundle: .module)
                }
                .textContentType(.URL)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .keyboardType(.URL)
                #endif
                .accessibilityIdentifier("homelab-identity-url-field")

                TextField(
                    text: $apiURL,
                    prompt: Text("https://api.example.com", bundle: .module)
                ) {
                    Text("API URL", bundle: .module)
                }
                .textContentType(.URL)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .keyboardType(.URL)
                #endif
                .accessibilityIdentifier("homelab-api-url-field")
            }
        } header: {
            Text("Split Endpoints", bundle: .module)
        } footer: {
            Text(
                "Leave blank to derive identity and API endpoints from the server URL.",
                bundle: .module
            )
        }
    }

    private var customHeadersSection: some View {
        Section {
            if !currentConfig.customHeaderNames.isEmpty && !shouldClearHeaders {
                LabeledContent {
                    Text(currentConfig.customHeaderNames.joined(separator: ", "))
                        .foregroundStyle(.secondary)
                        .lineLimit(3)
                } label: {
                    Text("Active Headers", bundle: .module)
                }
            }

            Toggle(isOn: $shouldReplaceHeaders) {
                Text("Set or Replace Custom Headers", bundle: .module)
            }
            .accessibilityIdentifier("homelab-replace-headers-toggle")
            .onChange(of: shouldReplaceHeaders) { _, replacing in
                if replacing {
                    shouldClearHeaders = false
                }
            }

            if shouldReplaceHeaders {
                TextField(
                    text: $replacementHeadersText,
                    prompt: Text("CF-Access-Client-Id: value", bundle: .module),
                    axis: .vertical
                ) {
                    Text("Headers (Name: Value)", bundle: .module)
                }
                .font(VaultTokens.Typography.footnote.monospaced())
                .lineLimit(2...5)
                .autocorrectionDisabled()
                .privacySensitive()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .accessibilityIdentifier("homelab-headers-field")
            }

            if !currentConfig.customHeaderNames.isEmpty && !shouldClearHeaders {
                Button(role: .destructive) {
                    shouldClearHeaders = true
                    shouldReplaceHeaders = false
                    replacementHeadersText = ""
                } label: {
                    Text("Clear Custom Headers", bundle: .module)
                }
                .accessibilityIdentifier("homelab-clear-headers-button")
            }
        } header: {
            Text("Custom HTTP Headers", bundle: .module)
        } footer: {
            if isPreLoginMode {
                Text(
                    "Header values (such as Cloudflare Access service tokens) are sent only during sign-in, stored exclusively in Core's private Keychain, and never displayed back.",
                    bundle: .module
                )
            } else {
                Text(
                    "Header values (such as Cloudflare Access service tokens) are stored exclusively in Core's private Keychain and are never displayed back.",
                    bundle: .module
                )
            }
        }
    }

    // MARK: - Actions

    private func loadInitialDraft() {
        switch mode {
        case .accountSettings:
            identityURL = ""
            apiURL = ""
        case .preLogin(let homelabModel):
            identityURL = homelabModel.identityURL
            apiURL = homelabModel.apiURL
        }
    }

    private func resetDraftOverrides() {
        localError = nil
        identityURL = ""
        apiURL = ""
        shouldClearHeaders = true
        shouldReplaceHeaders = false
        replacementHeadersText = ""
    }

    private func wipeTransientDraftSecrets() {
        replacementHeadersText = ""
    }

    private func saveChanges() async {
        localError = nil
        let trimmedIdentity = identityURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedAPI = apiURL.trimmingCharacters(in: .whitespacesAndNewlines)

        let urlsToValidate = isPreLoginMode ? [trimmedIdentity, trimmedAPI] : []
        guard urlsToValidate.allSatisfy(HomelabNetworkValidation.isValidOptionalEndpointURL) else {
            localError = HomelabNetworkValidationError.invalidEndpointURL.localizedMessage(locale: locale)
            return
        }

        let headersPatch: [String: String]?
        if shouldClearHeaders {
            headersPatch = [:]
        } else if shouldReplaceHeaders {
            do {
                headersPatch = try HomelabNetworkValidation.validateCustomHeadersText(replacementHeadersText)
            } catch let validationError as HomelabNetworkValidationError {
                localError = validationError.localizedMessage(locale: locale)
                return
            } catch {
                localError = error.localizedDescription
                return
            }
        } else {
            headersPatch = nil
        }

        // Clear sensitive draft strings immediately before saving / suspension.
        wipeTransientDraftSecrets()

        let patch = HomelabNetworkConfigPatch(customHeaders: headersPatch)

        switch mode {
        case .accountSettings(let homelabModel, let account):
            do {
                _ = try await homelabModel.updateHomelabConfig(accountID: account.id, patch: patch)
                onDismiss()
            } catch {
                localError = error.localizedDescription
            }
        case .preLogin(let homelabModel):
            homelabModel.applyHomelabNetworkConfiguration(
                identityURL: trimmedIdentity,
                apiURL: trimmedAPI,
                patch: patch
            )
            onDismiss()
        }
    }
}
