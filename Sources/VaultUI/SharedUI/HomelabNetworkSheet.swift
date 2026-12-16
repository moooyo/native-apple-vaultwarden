import SwiftUI
import VaultCore
import VaultPrimitives

/// Shared sheet for configuring split server endpoints (`identityURL` / `apiURL`) and custom
/// HTTP headers (e.g. Cloudflare Access service tokens). Existing header values are never shown back.
struct HomelabNetworkSheet: View {
    @Environment(\.locale) private var locale

    private enum Mode {
        case accountSettings(HomelabNetworkViewModel, AccountInfo)
        case preLogin(HomelabNetworkViewModel)
    }

    private let mode: Mode
    private let onDismiss: () -> Void

    @State private var identityURL = ""
    @State private var apiURL = ""
    @State private var replacementHeadersText = ""
    @State private var shouldReplaceHeaders = false
    @State private var shouldClearHeaders = false
    @State private var localError: String?

    init(settingsModel: SettingsViewModel, account: AccountInfo, onDismiss: @escaping () -> Void) {
        self.mode = .accountSettings(settingsModel.homelab, account)
        self.onDismiss = onDismiss
    }

    init(loginViewModel: LoginViewModel, onDismiss: @escaping () -> Void) {
        self.mode = .preLogin(loginViewModel.homelab)
        self.onDismiss = onDismiss
    }

    private var isPreLogin: Bool { if case .preLogin = mode { true } else { false } }
    private var currentConfig: HomelabNetworkConfig {
        switch mode {
        case .accountSettings(let m, _): m.homelabConfig
        case .preLogin(let m): m.stagedNetworkConfig
        }
    }
    private var externalError: String? {
        if case .accountSettings(let m, _) = mode { return m.homelabConfigErrorMessage }
        return nil
    }
    private var isSaving: Bool {
        if case .accountSettings(let m, _) = mode { return m.isUpdatingHomelabConfig }
        return false
    }
    private var hasPreLoginOverrides: Bool {
        !identityURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !apiURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || (!currentConfig.customHeaderNames.isEmpty && !shouldClearHeaders)
            || (shouldReplaceHeaders && !replacementHeadersText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
    }

    var body: some View {
        NavigationStack {
            Form {
                if let error = localError ?? externalError {
                    Section { ErrorBannerView(message: error) }
                }

                if isPreLogin {
                    Section {
                        TextField(text: $identityURL, prompt: Text("https://identity.example.com", bundle: .module)) {
                            Text("Identity URL", bundle: .module)
                        }
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif

                        TextField(text: $apiURL, prompt: Text("https://api.example.com", bundle: .module)) {
                            Text("API URL", bundle: .module)
                        }
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif
                    } header: { Text("Split Endpoints", bundle: .module) } footer: {
                        Text("Leave blank to derive identity and API endpoints from the server URL.", bundle: .module)
                    }
                }

                Section {
                    if !currentConfig.customHeaderNames.isEmpty && !shouldClearHeaders {
                        LabeledContent {
                            Text(currentConfig.customHeaderNames.joined(separator: ", "))
                                .foregroundStyle(.secondary)
                                .lineLimit(3)
                        } label: { Text("Active Headers", bundle: .module) }
                    }

                    Toggle(isOn: $shouldReplaceHeaders) {
                        Text("Set or Replace Custom Headers", bundle: .module)
                    }
                    .onChange(of: shouldReplaceHeaders) { _, replacing in if replacing { shouldClearHeaders = false } }

                    if shouldReplaceHeaders {
                        TextField(text: $replacementHeadersText, prompt: Text("CF-Access-Client-Id: value", bundle: .module), axis: .vertical) {
                            Text("Headers (Name: Value)", bundle: .module)
                        }
                        .font(VaultTokens.Typography.footnote.monospaced())
                        .lineLimit(2...5)
                        .autocorrectionDisabled()
                        .privacySensitive()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                    }

                    if !currentConfig.customHeaderNames.isEmpty && !shouldClearHeaders {
                        Button(role: .destructive) {
                            shouldClearHeaders = true
                            shouldReplaceHeaders = false
                            replacementHeadersText = ""
                        } label: { Text("Clear Custom Headers", bundle: .module) }
                    }
                } header: { Text("Custom HTTP Headers", bundle: .module) } footer: {
                    Text("Header values (such as Cloudflare Access service tokens) are stored exclusively in Core's private Keychain and are never displayed back.", bundle: .module)
                }

                if isPreLogin && hasPreLoginOverrides {
                    Section {
                        Button(role: .destructive) {
                            localError = nil; identityURL = ""; apiURL = ""
                            shouldClearHeaders = true; shouldReplaceHeaders = false; replacementHeadersText = ""
                        } label: { Text("Reset Network Overrides", bundle: .module) }
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle(Text("Homelab Networking", bundle: .module))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button { replacementHeadersText = ""; onDismiss() } label: { Text("Cancel", bundle: .module) }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button { Task { await saveChanges() } } label: {
                        if isSaving { ProgressView().controlSize(.small) } else { Text("Save", bundle: .module) }
                    }
                    .disabled(isSaving)
                }
            }
            .onAppear {
                if case .preLogin(let m) = mode {
                    identityURL = m.identityURL
                    apiURL = m.apiURL
                }
            }
            .onDisappear { replacementHeadersText = "" }
        }
        #if os(macOS)
        .macScreenCaptureProtected()
        .frame(minWidth: 440, minHeight: isPreLogin ? 420 : 320)
        #endif
    }

    private func saveChanges() async {
        localError = nil
        let trimmedIdentity = identityURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedAPI = apiURL.trimmingCharacters(in: .whitespacesAndNewlines)
        if isPreLogin && (!HomelabNetworkValidation.isValidOptionalEndpointURL(trimmedIdentity) || !HomelabNetworkValidation.isValidOptionalEndpointURL(trimmedAPI)) {
            localError = HomelabNetworkValidationError.invalidEndpointURL.localizedMessage(locale: locale)
            return
        }

        let headersPatch: [String: String]?
        if shouldClearHeaders {
            headersPatch = [:]
        } else if shouldReplaceHeaders {
            do {
                headersPatch = try HomelabNetworkValidation.validateCustomHeadersText(replacementHeadersText)
            } catch let e as HomelabNetworkValidationError {
                localError = e.localizedMessage(locale: locale); return
            } catch {
                localError = error.localizedDescription; return
            }
        } else {
            headersPatch = nil
        }

        replacementHeadersText = ""
        let patch = HomelabNetworkConfigPatch(customHeaders: headersPatch)
        switch mode {
        case .accountSettings(let m, let account):
            do { _ = try await m.updateHomelabConfig(accountID: account.id, patch: patch); onDismiss() }
            catch { localError = error.localizedDescription }
        case .preLogin(let m):
            m.applyHomelabNetworkConfiguration(identityURL: trimmedIdentity, apiURL: trimmedAPI, patch: patch)
            onDismiss()
        }
    }
}
