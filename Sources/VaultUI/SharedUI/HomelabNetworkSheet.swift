import SwiftUI
import UniformTypeIdentifiers
import VaultCoreAPI
import VaultPrimitives

/// Shared sheet for inspecting and updating Homelab networking overrides
/// (`identityURL` and `apiURL` before first login, plus
/// SPKI SHA-256 certificate pins, custom Root CA DER/PEM certificates, custom HTTP headers,
/// and mTLS PKCS#12 client certificates).
///
/// Security: Existing custom HTTP header values and mTLS PKCS#12 credentials are never displayed
/// back into the UI layer. Only header names and certificate presence are rendered; replacing them
/// writes directly through `VaultCoreServicing` (for signed-in accounts) or private non-observable
/// storage on `LoginViewModel` (for first login).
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
    @State private var pinnedSPKIText: String = ""
    @State private var replacementHeadersText: String = ""
    @State private var shouldReplaceHeaders: Bool = false
    @State private var shouldClearHeaders: Bool = false
    @State private var pendingRootCADER: [Data]?
    @State private var pendingClientCertPKCS12: Data??
    @State private var clientCertPassword: String = ""
    @State private var activeFileImport: FileImportKind?
    @State private var localError: String?

    private enum FileImportKind: Identifiable {
        case rootCA
        case clientPKCS12

        var id: Int {
            switch self {
            case .rootCA: 1
            case .clientPKCS12: 2
            }
        }
    }

    /// Account settings mode for inspecting and updating an already-signed-in account.
    init(
        settingsModel: SettingsViewModel,
        account: AccountInfo,
        onDismiss: @escaping () -> Void
    ) {
        self.mode = .accountSettings(homelabModel: settingsModel.homelab, account: account)
        self.onDismiss = onDismiss
    }

    /// Pre-login mode for staging Homelab networking overrides before first sign-in.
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

    private var effectiveCACount: Int {
        (pendingRootCADER ?? currentConfig.customRootCADER).count
    }

    private var hasClientCertificate: Bool {
        switch pendingClientCertPKCS12 {
        case .some(.some):
            return true
        case .some(.none):
            return false
        case .none:
            return currentConfig.hasClientCertificate
        }
    }

    private var hasAnyPreLoginDraftOverride: Bool {
        !identityURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !apiURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !pinnedSPKIText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || effectiveCACount > 0
            || (!currentConfig.customHeaderNames.isEmpty && !shouldClearHeaders)
            || (shouldReplaceHeaders && !replacementHeadersText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            || hasClientCertificate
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
                tlsTrustAndPinningSection
                customHeadersSection
                mutualTLSSection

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
            .fileImporter(
                isPresented: Binding(
                    get: { activeFileImport != nil },
                    set: { if !$0 { activeFileImport = nil } }
                ),
                allowedContentTypes: allowedTypes(for: activeFileImport),
                allowsMultipleSelection: false
            ) { result in
                handleFileImport(result)
            }
        }
        #if os(macOS)
        .macScreenCaptureProtected()
        .frame(minWidth: 460, minHeight: isPreLoginMode ? 580 : 520)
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

    private var tlsTrustAndPinningSection: some View {
        Section {
            TextField(
                text: $pinnedSPKIText,
                prompt: Text("Base64 or hex SHA-256 pins (one per line)", bundle: .module),
                axis: .vertical
            ) {
                Text("SPKI SHA-256 Pins", bundle: .module)
            }
            .font(VaultTokens.Typography.footnote.monospaced())
            .lineLimit(2...5)
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            #endif
            .accessibilityIdentifier("homelab-spki-pins-field")

            HStack {
                Text("Custom Root CA", bundle: .module)
                Spacer()
                if effectiveCACount == 0 {
                    Text("None", bundle: .module)
                        .foregroundStyle(.secondary)
                } else {
                    Text("\(effectiveCACount) installed", bundle: .module)
                        .foregroundStyle(.secondary)
                }
            }
            .accessibilityElement(children: .combine)

            Button {
                activeFileImport = .rootCA
            } label: {
                Label {
                    Text("Import Root CA (.der / .cer / .pem)", bundle: .module)
                } icon: {
                    Image(systemName: "doc.badge.plus")
                }
            }
            .accessibilityIdentifier("homelab-import-root-ca-button")

            if effectiveCACount > 0 {
                Button(role: .destructive) {
                    pendingRootCADER = []
                } label: {
                    Text("Clear Custom Root CA", bundle: .module)
                }
                .accessibilityIdentifier("homelab-clear-root-ca-button")
            }
        } header: {
            Text("TLS Trust & Pinning", bundle: .module)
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

    private var mutualTLSSection: some View {
        Section {
            HStack {
                Text("mTLS Client Certificate", bundle: .module)
                Spacer()
                Text(hasClientCertificate ? "Configured" : "None", bundle: .module)
                    .foregroundStyle(.secondary)
            }
            .accessibilityElement(children: .combine)

            Button {
                activeFileImport = .clientPKCS12
            } label: {
                Label {
                    Text("Import PKCS#12 (.p12 / .pfx)", bundle: .module)
                } icon: {
                    Image(systemName: "key.horizontal")
                }
            }
            .accessibilityIdentifier("homelab-import-mtls-button")

            if case .some(.some) = pendingClientCertPKCS12 {
                SecureField(
                    text: $clientCertPassword,
                    prompt: Text("Certificate Password (Optional)", bundle: .module)
                ) {
                    Text("Certificate Password", bundle: .module)
                }
                .autocorrectionDisabled()
                .privacySensitive()
                .accessibilityIdentifier("homelab-mtls-password-field")
            }

            if hasClientCertificate {
                Button(role: .destructive) {
                    pendingClientCertPKCS12 = .some(nil)
                    clientCertPassword = ""
                } label: {
                    Text("Remove Client Certificate", bundle: .module)
                }
                .accessibilityIdentifier("homelab-remove-mtls-button")
            }
        } header: {
            Text("Mutual TLS (mTLS)", bundle: .module)
        }
    }

    // MARK: - Actions & File Import

    private func loadInitialDraft() {
        switch mode {
        case .accountSettings(let homelabModel, _):
            let current = homelabModel.homelabConfig
            identityURL = ""
            apiURL = ""
            pinnedSPKIText = current.pinnedSPKISHA256.joined(separator: "\n")
        case .preLogin(let homelabModel):
            identityURL = homelabModel.identityURL
            apiURL = homelabModel.apiURL
            pinnedSPKIText = homelabModel.pinnedSPKISHA256Text
        }
    }

    private func resetDraftOverrides() {
        localError = nil
        identityURL = ""
        apiURL = ""
        pinnedSPKIText = ""
        pendingRootCADER = []
        shouldClearHeaders = true
        shouldReplaceHeaders = false
        replacementHeadersText = ""
        pendingClientCertPKCS12 = .some(nil)
        clientCertPassword = ""
    }

    private func wipeTransientDraftSecrets() {
        replacementHeadersText = ""
        clientCertPassword = ""
    }

    private func allowedTypes(for kind: FileImportKind?) -> [UTType] {
        switch kind {
        case .rootCA:
            return [
                .x509Certificate,
                UTType(filenameExtension: "pem"),
                UTType(filenameExtension: "crt"),
                .data,
            ].compactMap { $0 }
        case .clientPKCS12:
            return [
                .pkcs12,
                UTType(filenameExtension: "pfx"),
                .data,
            ].compactMap { $0 }
        case .none:
            return [.data]
        }
    }

    private func handleFileImport(_ result: Result<[URL], Error>) {
        let kind = activeFileImport
        activeFileImport = nil
        localError = nil

        switch result {
        case .failure(let error):
            localError = error.localizedDescription
        case .success(let urls):
            guard let url = urls.first else { return }
            let accessed = url.startAccessingSecurityScopedResource()
            defer {
                if accessed {
                    url.stopAccessingSecurityScopedResource()
                }
            }
            do {
                let data = try Data(contentsOf: url)
                switch kind {
                case .rootCA:
                    let parsedCerts = try HomelabCertificateImport.parseRootCACertificates(from: data)
                    var updated = pendingRootCADER ?? currentConfig.customRootCADER
                    updated.append(contentsOf: parsedCerts)
                    pendingRootCADER = updated
                case .clientPKCS12:
                    let validated = try HomelabCertificateImport.validatePKCS12Archive(data)
                    pendingClientCertPKCS12 = .some(validated)
                case .none:
                    break
                }
            } catch let validationError as HomelabNetworkValidationError {
                localError = validationError.localizedMessage(locale: locale)
            } catch {
                localError = error.localizedDescription
            }
        }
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

        let pins = HomelabNetworkViewModel.parseSPKIPins(pinnedSPKIText)
        do {
            try HomelabNetworkValidation.validateSPKIPins(pins)
        } catch let validationError as HomelabNetworkValidationError {
            localError = validationError.localizedMessage(locale: locale)
            return
        } catch {
            localError = error.localizedDescription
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

        let passwordPatch: String??
        if case .some(.some) = pendingClientCertPKCS12 {
            let trimmedPassword = clientCertPassword
            passwordPatch = .some(trimmedPassword.isEmpty ? nil : trimmedPassword)
        } else if case .some(.none) = pendingClientCertPKCS12 {
            passwordPatch = .some(nil)
        } else {
            passwordPatch = nil
        }

        // Clear sensitive draft strings immediately before saving / suspension.
        wipeTransientDraftSecrets()

        let patch = HomelabNetworkConfigPatch(
            pinnedSPKISHA256: pins,
            customRootCADER: pendingRootCADER,
            customHeaders: headersPatch,
            clientCertificatePKCS12: pendingClientCertPKCS12,
            clientCertificatePassword: passwordPatch
        )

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
