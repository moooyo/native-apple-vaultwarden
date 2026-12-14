import SwiftUI
import UniformTypeIdentifiers
import VaultCoreAPI
import VaultPrimitives

/// Sheet for inspecting and updating per-account Homelab networking overrides
/// (`notificationsURL`, `iconsURL`, SPKI SHA-256 certificate pins, custom Root CA DER certificates,
/// custom HTTP headers, and mTLS PKCS#12 client certificates).
///
/// Security: Existing custom HTTP header values and mTLS PKCS#12 credentials live strictly inside
/// Core's private Keychain and are never read back into the UI layer. Only header names and
/// certificate presence are displayed; replacing them writes directly through `VaultCoreServicing`.
struct HomelabNetworkSheet: View {
    let settingsModel: SettingsViewModel
    let account: AccountInfo
    let onDismiss: () -> Void

    @State private var notificationsURL: String = ""
    @State private var iconsURL: String = ""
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

    var body: some View {
        NavigationStack {
            Form {
                if let error = localError ?? settingsModel.homelabConfigErrorMessage {
                    Section {
                        ErrorBannerView(message: error)
                    }
                }

                Section {
                    TextField(
                        text: $notificationsURL,
                        prompt: Text("https://notifications.example.com", bundle: .module)
                    ) {
                        Text("Notifications URL", bundle: .module)
                    }
                    .textContentType(.URL)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    #endif

                    TextField(
                        text: $iconsURL,
                        prompt: Text("https://icons.example.com", bundle: .module)
                    ) {
                        Text("Icons URL", bundle: .module)
                    }
                    .textContentType(.URL)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    #endif
                } header: {
                    Text("Split Endpoints", bundle: .module)
                } footer: {
                    Text(
                        "Leave blank to derive SignalR notifications and website icon endpoints from the server URL.",
                        bundle: .module
                    )
                }

                Section {
                    TextField(
                        text: $pinnedSPKIText,
                        prompt: Text("Base64 or hex SHA-256 pins (one per line)", bundle: .module),
                        axis: .vertical
                    ) {
                        Text("SPKI SHA-256 Pins", bundle: .module)
                    }
                    .lineLimit(2...5)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif

                    let effectiveCACount = (pendingRootCADER ?? settingsModel.homelabConfig.customRootCADER).count
                    HStack {
                        Text("Custom Root CA", bundle: .module)
                        Spacer()
                        Text(effectiveCACount == 0 ? "None" : "\(effectiveCACount) installed")
                            .foregroundStyle(.secondary)
                    }

                    Button {
                        activeFileImport = .rootCA
                    } label: {
                        Label {
                            Text("Import Root CA (.der / .cer)", bundle: .module)
                        } icon: {
                            Image(systemName: "doc.badge.plus")
                        }
                    }

                    if effectiveCACount > 0 {
                        Button(role: .destructive) {
                            pendingRootCADER = []
                        } label: {
                            Text("Clear Custom Root CA", bundle: .module)
                        }
                    }
                } header: {
                    Text("TLS Trust & Pinning", bundle: .module)
                }

                Section {
                    if !settingsModel.homelabConfig.customHeaderNames.isEmpty && !shouldClearHeaders {
                        LabeledContent {
                            Text(settingsModel.homelabConfig.customHeaderNames.joined(separator: ", "))
                                .foregroundStyle(.secondary)
                                .lineLimit(3)
                        } label: {
                            Text("Active Headers", bundle: .module)
                        }
                    }

                    Toggle(isOn: $shouldReplaceHeaders) {
                        Text("Set or Replace Custom Headers", bundle: .module)
                    }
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
                        .lineLimit(2...5)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                    }

                    if !settingsModel.homelabConfig.customHeaderNames.isEmpty {
                        Button(role: .destructive) {
                            shouldClearHeaders = true
                            shouldReplaceHeaders = false
                            replacementHeadersText = ""
                        } label: {
                            Text("Clear Custom Headers", bundle: .module)
                        }
                    }
                } header: {
                    Text("Custom HTTP Headers", bundle: .module)
                } footer: {
                    Text(
                        "Header values (such as Cloudflare Access service tokens) are stored exclusively in Core's private Keychain and are never displayed back.",
                        bundle: .module
                    )
                }

                Section {
                    let hasCert: Bool = switch pendingClientCertPKCS12 {
                    case .some(.some): true
                    case .some(.none): false
                    case .none: settingsModel.homelabConfig.hasClientCertificate
                    }
                    HStack {
                        Text("mTLS Client Certificate", bundle: .module)
                        Spacer()
                        Text(hasCert ? "Configured" : "None")
                            .foregroundStyle(.secondary)
                    }

                    Button {
                        activeFileImport = .clientPKCS12
                    } label: {
                        Label {
                            Text("Import PKCS#12 (.p12 / .pfx)", bundle: .module)
                        } icon: {
                            Image(systemName: "key.horizontal")
                        }
                    }

                    if case .some(.some) = pendingClientCertPKCS12 {
                        SecureField(
                            text: $clientCertPassword,
                            prompt: Text("Certificate Password (Optional)", bundle: .module)
                        ) {
                            Text("Certificate Password", bundle: .module)
                        }
                    }

                    if hasCert {
                        Button(role: .destructive) {
                            pendingClientCertPKCS12 = .some(nil)
                            clientCertPassword = ""
                        } label: {
                            Text("Remove Client Certificate", bundle: .module)
                        }
                    }
                } header: {
                    Text("Mutual TLS (mTLS)", bundle: .module)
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
                        onDismiss()
                    } label: {
                        Text("Cancel", bundle: .module)
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        Task {
                            await saveChanges()
                        }
                    } label: {
                        if settingsModel.isUpdatingHomelabConfig {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Text("Save", bundle: .module)
                        }
                    }
                    .disabled(settingsModel.isUpdatingHomelabConfig)
                }
            }
            .onAppear {
                let current = settingsModel.homelabConfig
                notificationsURL = current.notificationsURL ?? ""
                iconsURL = current.iconsURL ?? ""
                pinnedSPKIText = current.pinnedSPKISHA256.joined(separator: "\n")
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
        .frame(minWidth: 460, minHeight: 520)
        #endif
    }

    private func allowedTypes(for kind: FileImportKind?) -> [UTType] {
        switch kind {
        case .rootCA:
            return [.x509Certificate, .data]
        case .clientPKCS12:
            return [.pkcs12, .data]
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
                guard !data.isEmpty, data.count <= 262_144 else {
                    localError = "Certificate file must be non-empty and under 256 KiB."
                    return
                }
                switch kind {
                case .rootCA:
                    var updated = pendingRootCADER ?? settingsModel.homelabConfig.customRootCADER
                    updated.append(data)
                    pendingRootCADER = updated
                case .clientPKCS12:
                    pendingClientCertPKCS12 = .some(data)
                case .none:
                    break
                }
            } catch {
                localError = error.localizedDescription
            }
        }
    }

    private func saveChanges() async {
        localError = nil
        let trimmedNotif = notificationsURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedIcons = iconsURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let pins = LoginViewModel.parseSPKIPins(pinnedSPKIText)

        let headersPatch: [String: String]?
        if shouldClearHeaders {
            headersPatch = [:]
        } else if shouldReplaceHeaders {
            headersPatch = LoginViewModel.parseCustomHeaders(replacementHeadersText)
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

        // Clear sensitive draft strings immediately before suspension.
        replacementHeadersText = ""
        clientCertPassword = ""

        let patch = HomelabNetworkConfigPatch(
            notificationsURL: .some(trimmedNotif.isEmpty ? nil : trimmedNotif),
            iconsURL: .some(trimmedIcons.isEmpty ? nil : trimmedIcons),
            pinnedSPKISHA256: pins,
            customRootCADER: pendingRootCADER,
            customHeaders: headersPatch,
            clientCertificatePKCS12: pendingClientCertPKCS12,
            clientCertificatePassword: passwordPatch
        )

        do {
            _ = try await settingsModel.updateHomelabConfig(accountID: account.id, patch: patch)
            onDismiss()
        } catch {
            localError = error.localizedDescription
        }
    }
}
