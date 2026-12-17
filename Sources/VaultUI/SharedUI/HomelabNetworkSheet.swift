import SwiftUI
import VaultBase
import VaultCore

/// Sheet for configuring Homelab / reverse-proxy custom HTTP headers (e.g. Cloudflare Access).
struct HomelabNetworkSheet: View {
    private enum Mode {
        case accountSettings(VaultStore)
        case preLogin(LoginViewModel)
    }

    private let mode: Mode
    private let onDismiss: () -> Void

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

    var body: some View {
        NavigationStack {
            Form {
                if let error = localError {
                    Section { ErrorBannerView(message: error, isInline: true) }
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
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .cancel) { replacementHeadersText = ""; onDismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(role: .confirm) { Task { await saveChanges() } } label: {
                        if isSaving {
                            ProgressView()
                                .controlSize(.small)
                                .accessibilityLabel(Text("Saving…", bundle: .module))
                        } else {
                            Text("Save", bundle: .module)
                        }
                    }
                    .disabled(isSaving)
                }
            }
            .task {
                switch mode {
                case .accountSettings(let store):
                    let headers = await store.engine.customHeaders()
                    activeHeaderNames = headers.keys.sorted()
                case .preLogin(let loginVM):
                    if let parsed = try? parseCustomHeadersText(loginVM.customHeadersText) {
                        activeHeaderNames = parsed.keys.sorted()
                    }
                }
            }
            .onDisappear { replacementHeadersText = "" }
        }
        #if os(macOS)
        .macScreenCaptureProtected()
        .frame(minWidth: 440, minHeight: 320)
        #endif
    }

    private func saveChanges() async {
        localError = nil
        let headersPatch: [String: String]?
        if shouldClearHeaders {
            headersPatch = [:]
        } else if shouldReplaceHeaders {
            do {
                headersPatch = try parseCustomHeadersText(replacementHeadersText)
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
                try await store.engine.updateCustomHeaders(headersPatch)
                onDismiss()
            } catch {
                localError = VaultCoreError.map(error).localizedDescription
            }

        case .preLogin(let loginVM):
            if shouldClearHeaders { loginVM.customHeadersText = "" }
            else if shouldReplaceHeaders { loginVM.customHeadersText = rawText }
            onDismiss()
        }
    }
}
