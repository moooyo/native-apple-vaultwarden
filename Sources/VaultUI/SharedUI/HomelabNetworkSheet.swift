import SwiftUI
import VaultBase
import VaultCore

/// Sheet for configuring Homelab / reverse-proxy custom HTTP headers (e.g. Cloudflare Access).
struct HomelabNetworkSheet: View {
    private enum Mode {
        case accountSettings(VaultStore)
        case preLogin(LoginViewModel)
    }

    @Environment(\.colorScheme) private var colorScheme

    private let mode: Mode
    private let onDismiss: () -> Void

    @State private var activeHeaderNames: [String] = []
    @State private var replacementHeadersText = ""
    @State private var shouldReplaceHeaders = false
    @State private var shouldClearHeaders = false
    @State private var isSaving = false
    @State private var localError: String?
    @FocusState private var isHeadersEditorFocused: Bool

    init(store: VaultStore, onDismiss: @escaping () -> Void) {
        self.mode = .accountSettings(store)
        self.onDismiss = onDismiss
    }

    init(loginViewModel: LoginViewModel, onDismiss: @escaping () -> Void) {
        self.mode = .preLogin(loginViewModel)
        self.onDismiss = onDismiss
    }

    private var canSave: Bool {
        guard !isSaving else { return false }
        if shouldReplaceHeaders {
            return !replacementHeadersText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        return shouldClearHeaders
    }

    var body: some View {
        Group {
            #if os(macOS)
            macBody
            #else
            iosBody
            #endif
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
            if activeHeaderNames.isEmpty {
                shouldReplaceHeaders = true
            }
        }
        .onDisappear { replacementHeadersText = "" }
    }

    #if os(macOS)
    private var macBody: some View {
        let cardShape = RoundedRectangle(cornerRadius: VaultTokens.detailCardCornerRadius, style: .continuous)

        return VStack(alignment: .leading, spacing: 0) {
            Text("Homelab Networking", bundle: .module)
                .font(.system(size: 16, weight: .bold))
                .padding(.horizontal, 20)
                .padding(.top, 18)
                .padding(.bottom, 12)

            VStack(alignment: .leading, spacing: 12) {
                if let error = localError {
                    ErrorBannerView(message: error, isInline: true)
                }

                Text("Custom HTTP Headers", bundle: .module)
                    .font(VaultTokens.Typography.macSectionHeader)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 4)

                VStack(spacing: 0) {
                    if !activeHeaderNames.isEmpty && !shouldClearHeaders {
                        HStack(spacing: 12) {
                            Text("Active Headers", bundle: .module)
                                .font(VaultTokens.Typography.macBody)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Text(activeHeaderNames.joined(separator: ", "))
                                .font(VaultTokens.Typography.macBody)
                                .foregroundStyle(.primary)
                                .lineLimit(2)
                        }
                        .padding(.horizontal, 12)
                        .frame(minHeight: 38)
                        Divider().padding(.horizontal, 12)
                    }

                    HStack {
                        Toggle(isOn: $shouldReplaceHeaders) {
                            Text("Set or Replace Custom Headers", bundle: .module)
                                .font(VaultTokens.Typography.macBody)
                        }
                        .toggleStyle(.checkbox)
                        .onChange(of: shouldReplaceHeaders) { _, replacing in if replacing { shouldClearHeaders = false } }
                        Spacer()
                    }
                    .padding(.horizontal, 12)
                    .frame(height: 38)

                    if shouldReplaceHeaders {
                        Divider().padding(.horizontal, 12)
                        VStack(alignment: .leading, spacing: 6) {
                            TextEditor(text: $replacementHeadersText)
                                .scrollContentBackground(.hidden)
                                .font(.system(size: 12, design: .monospaced))
                                .autocorrectionDisabled()
                                .privacySensitive()
                                .focused($isHeadersEditorFocused)
                                .macPlaceholder(when: replacementHeadersText.isEmpty, alignment: .topLeading, singleLine: false) {
                                    Text(verbatim: "CF-Access-Client-Id: value")
                                        .font(.system(size: 12, design: .monospaced))
                                        .padding(.top, 1)
                                        .padding(.leading, 4)
                                }
                                .frame(height: 82)
                                .accessibilityLabel(Text("Headers (Name: Value)", bundle: .module))

                            Text("One header per line (Name: Value)", bundle: .module)
                                .font(VaultTokens.Typography.macFootnote)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 10)
                    }

                    if shouldClearHeaders {
                        Divider().padding(.horizontal, 12)
                        HStack(spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 12))
                                .foregroundStyle(VaultTokens.Colors.accessibleOrange(colorScheme: colorScheme))
                                .accessibilityHidden(true)
                            Text("Custom headers will be removed when you save.", bundle: .module)
                                .font(VaultTokens.Typography.macFootnote)
                                .foregroundStyle(VaultTokens.Colors.accessibleOrange(colorScheme: colorScheme))
                            Spacer()
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 10)
                    }

                    if !activeHeaderNames.isEmpty && !shouldClearHeaders {
                        Divider().padding(.horizontal, 12)
                        HStack {
                            Button(role: .destructive) {
                                shouldClearHeaders = true
                                shouldReplaceHeaders = false
                                replacementHeadersText = ""
                            } label: {
                                Text("Clear Custom Headers", bundle: .module)
                            }
                            .buttonStyle(.plain)
                            .foregroundStyle(.red)
                            Spacer()
                        }
                        .padding(.horizontal, 12)
                        .frame(height: 38)
                    }
                }
                .background(VaultTokens.Colors.cardBackground, in: cardShape)
                .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))

                Text("Header values (such as Cloudflare Access service tokens) are stored exclusively in Keychain and are never displayed back.", bundle: .module)
                    .font(VaultTokens.Typography.macFootnote)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 4)
            }
            .padding(.horizontal, 20)
            .padding(.bottom, 16)

            Divider()

            HStack {
                Spacer()
                Button(role: .cancel) {
                    replacementHeadersText = ""
                    onDismiss()
                } label: {
                    Text("Cancel", bundle: .module)
                }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
                .keyboardShortcut(.cancelAction)

                Button { Task { await saveChanges() } } label: {
                    if isSaving {
                        ProgressView()
                            .controlSize(.small)
                            .accessibilityLabel(Text("Saving…", bundle: .module))
                    } else {
                        Text("Save", bundle: .module)
                    }
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .disabled(!canSave)
                .keyboardShortcut(isHeadersEditorFocused ? nil : .defaultAction)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 14)
        }
        .frame(width: 480)
        .fixedSize(horizontal: false, vertical: true)
        .background(VaultTokens.Colors.groupedBackground)
    }
    #else
    private var iosBody: some View {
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
                        VStack(alignment: .leading, spacing: 6) {
                            TextField(text: $replacementHeadersText, prompt: Text(verbatim: "CF-Access-Client-Id: value"), axis: .vertical) {
                                Text("Headers (Name: Value)", bundle: .module)
                            }
                            .font(VaultTokens.Typography.footnote.monospaced())
                            .lineLimit(2...5)
                            .autocorrectionDisabled()
                            .privacySensitive()
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif

                            Text("One header per line (Name: Value)", bundle: .module)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }

                    if shouldClearHeaders {
                        HStack(spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(VaultTokens.Colors.accessibleOrange(colorScheme: colorScheme))
                                .accessibilityHidden(true)
                            Text("Custom headers will be removed when you save.", bundle: .module)
                                .font(.footnote)
                                .foregroundStyle(VaultTokens.Colors.accessibleOrange(colorScheme: colorScheme))
                        }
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
            .navigationTitle(String(localized: "Homelab Networking", bundle: .module))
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
                    .disabled(!canSave)
                }
            }
        }
    }
    #endif

    private func saveChanges() async {
        localError = nil
        let headersPatch: [String: String]?
        if shouldClearHeaders {
            headersPatch = [:]
        } else if shouldReplaceHeaders {
            let trimmed = replacementHeadersText.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else {
                localError = String(
                    localized: "Enter at least one header or choose Clear Custom Headers.",
                    bundle: .module
                )
                return
            }
            do {
                headersPatch = try parseCustomHeadersText(replacementHeadersText)
            } catch {
                localError = error.localizedDescription
                return
            }
        } else {
            headersPatch = nil
        }

        switch mode {
        case .accountSettings(let store):
            guard let headersPatch else {
                replacementHeadersText = ""
                onDismiss()
                return
            }
            isSaving = true
            defer { isSaving = false }
            do {
                try await store.engine.updateCustomHeaders(headersPatch)
                replacementHeadersText = ""
                onDismiss()
            } catch {
                localError = VaultCoreError.map(error).localizedDescription
            }

        case .preLogin(let loginVM):
            if shouldClearHeaders {
                loginVM.customHeadersText = ""
            } else if shouldReplaceHeaders {
                loginVM.customHeadersText = replacementHeadersText
            }
            replacementHeadersText = ""
            onDismiss()
        }
    }
}
