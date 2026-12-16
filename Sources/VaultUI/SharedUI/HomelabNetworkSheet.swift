import SwiftUI
import VaultBase
import VaultCore

/// Shared sheet for configuring split server endpoints (`identityURL` / `apiURL`) and custom
/// HTTP headers (e.g. Cloudflare Access) using the single unified `HomelabNetworkValidation`.
struct HomelabNetworkSheet: View {
    @Environment(\.locale) private var locale

    private enum Mode {
        case accountSettings(VaultStore)
        case preLogin(LoginViewModel)
    }

    private let mode: Mode
    private let onDismiss: () -> Void

    @State private var identityURL = ""
    @State private var apiURL = ""
    @State private var activeHeaderNames: [String] = []
    @State private var replacementHeadersText = ""
    @State private var shouldReplaceHeaders = false
    @State private var shouldClearHeaders = false
    @State private var isSaving = false
    @State private var localError: String?

    init(store: VaultStore, onDismiss: @escaping () -> Void) {
        self.mode = .accountSettings(store)
        self.onDismiss = onDismiss
    }

    init(loginViewModel: LoginViewModel, onDismiss: @escaping () -> Void) {
        self.mode = .preLogin(loginViewModel)
        self.onDismiss = onDismiss
    }

    private var isPreLogin: Bool { if case .preLogin = mode { true } else { false } }

    var body: some View {
        NavigationStack {
            Form {
                if let error = localError {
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
                    if !activeHeaderNames.isEmpty && !shouldClearHeaders {
                        LabeledContent {
                            Text(activeHeaderNames.joined(separator: ", "))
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

                    if !activeHeaderNames.isEmpty && !shouldClearHeaders {
                        Button(role: .destructive) {
                            shouldClearHeaders = true
                            shouldReplaceHeaders = false
                            replacementHeadersText = ""
                        } label: { Text("Clear Custom Headers", bundle: .module) }
                    }
                } header: { Text("Custom HTTP Headers", bundle: .module) } footer: {
                    Text("Header values (such as Cloudflare Access service tokens) are stored exclusively in Keychain and are never displayed back.", bundle: .module)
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
            .task {
                switch mode {
                case .accountSettings(let store):
                    let cfg = await store.engine.homelabNetworkConfig()
                    activeHeaderNames = cfg.customHeaders.keys.sorted()
                case .preLogin(let loginVM):
                    identityURL = loginVM.customIdentityURL
                    apiURL = loginVM.customAPIURL
                    if let parsed = try? HomelabNetworkValidation.validateCustomHeadersText(loginVM.customHeadersText) {
                        activeHeaderNames = parsed.keys.sorted()
                    }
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
                localError = e.localizedMessage(locale: locale)
                return
            } catch {
                localError = error.localizedDescription
                return
            }
        } else {
            headersPatch = nil
        }

        let rawText = replacementHeadersText
        replacementHeadersText = ""

        switch mode {
        case .accountSettings(let store):
            guard let headersPatch else { onDismiss(); return }
            isSaving = true
            defer { isSaving = false }
            do {
                try await store.engine.updateHomelabNetworkConfig(HomelabNetworkConfig(customHeaders: headersPatch))
                onDismiss()
            } catch {
                localError = VaultFeedbackFormatter.message(for: error)
            }

        case .preLogin(let loginVM):
            loginVM.customIdentityURL = trimmedIdentity
            loginVM.customAPIURL = trimmedAPI
            if shouldClearHeaders {
                loginVM.customHeadersText = ""
            } else if shouldReplaceHeaders {
                loginVM.customHeadersText = rawText
            }
            onDismiss()
        }
    }
}
