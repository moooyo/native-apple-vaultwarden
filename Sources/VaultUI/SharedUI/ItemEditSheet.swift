import SwiftUI
import UniformTypeIdentifiers
import VaultBase
import VaultCore

/// Unified cross-platform cipher editor supporting all 5 Bitwarden cipher types,
/// login URIs, TOTP QR import, custom fields, folder assignment, and reprompt.
public struct ItemEditSheet: View {
    private let viewModel: ItemEditViewModel
    private let onSaved: (PlaintextCipher) -> Void
    private let onCancel: () -> Void

    @State private var showLoginPassword = false
    @State private var showCardCode = false
    @State private var isConfirmingDiscard = false
    @State private var isImportingQRImage = false
    @State private var isScanningQRCamera = false
    @State private var qrScanErrorMessage: String?
    @State private var saveSuccessTrigger = 0
    @State private var saveErrorTrigger = 0

    public init(
        viewModel: ItemEditViewModel,
        onSaved: @escaping (PlaintextCipher) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.viewModel = viewModel
        self.onSaved = onSaved
        self.onCancel = onCancel
    }

    public var body: some View {
        @Bindable var viewModel = viewModel

        NavigationStack {
            Form {
                if let error = viewModel.errorMessage {
                    Section { ErrorBannerView(message: error, isInline: true) }
                }

                Section {
                    if !viewModel.isEditing {
                        Picker(selection: $viewModel.type) {
                            ForEach(CipherType.allCases, id: \.self) { t in
                                Label { t.labelText } icon: { Image(systemName: t.symbolName) }.tag(t)
                            }
                        } label: { Text("Type", bundle: .module) }
                    }
                    TextField(text: $viewModel.name, prompt: Text("Item name", bundle: .module)) {
                        Text("Name", bundle: .module)
                    }
                    Picker(selection: $viewModel.folderID) {
                        Text("No Folder", bundle: .module).tag(String?.none)
                        ForEach(viewModel.store.folders) { folder in
                            Text(folder.name).tag(Optional(folder.id))
                        }
                    } label: { Text("Folder", bundle: .module) }
                    Toggle(isOn: $viewModel.favorite) { Text("Pinned", bundle: .module) }
                    Toggle(isOn: $viewModel.reprompt) { Text("Master Password Reprompt", bundle: .module) }
                } header: { Text("General", bundle: .module) }

                switch viewModel.type {
                case .login:
                    loginSection(viewModel: viewModel)
                    loginURIsSection(viewModel: viewModel)
                case .card: cardSection(viewModel: viewModel)
                case .identity: identitySection(viewModel: viewModel)
                case .sshKey: sshKeySection(viewModel: viewModel)
                case .secureNote: EmptyView()
                }

                Section {
                    TextEditor(text: $viewModel.notes).frame(minHeight: 88)
                } header: { Text("Notes", bundle: .module) }

                customFieldsSection(viewModel: viewModel)
            }
            .formStyle(.grouped)
            .navigationTitle(sheetTitle)
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .cancel) {
                        if viewModel.hasUnsavedChanges { isConfirmingDiscard = true } else { onCancel() }
                    }
                    .confirmationDialog(Text("Discard Changes?", bundle: .module), isPresented: $isConfirmingDiscard, titleVisibility: .visible) {
                        Button(role: .destructive, action: onCancel) { Text("Discard Changes", bundle: .module) }
                        Button(role: .cancel) {} label: { Text("Keep Editing", bundle: .module) }
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(role: .confirm) { Task { await performSave() } } label: {
                        if viewModel.isSaving {
                            ProgressView()
                                .controlSize(.small)
                                .accessibilityLabel(Text("Saving…", bundle: .module))
                        } else {
                            Text("Save", bundle: .module)
                        }
                    }
                    .disabled(viewModel.validationError != nil || viewModel.isSaving)
                }
            }
            .interactiveDismissDisabled(viewModel.hasUnsavedChanges)
            .sensoryFeedback(.success, trigger: saveSuccessTrigger)
            .sensoryFeedback(.error, trigger: saveErrorTrigger)
            .fileImporter(isPresented: $isImportingQRImage, allowedContentTypes: [.image]) { result in
                qrScanErrorMessage = nil
                if case .success(let url) = result {
                    let scoped = url.startAccessingSecurityScopedResource()
                    defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                    do {
                        let data = try Data(contentsOf: url)
                        let uri = try TOTPQRCodeDecoder.decodeOTPURI(from: data)
                        try viewModel.applyScannedTOTP(uri)
                    } catch {
                        qrScanErrorMessage = error.localizedDescription
                    }
                }
            }
            #if os(iOS)
            .sheet(isPresented: $isScanningQRCamera) {
                TOTPQRCodeScannerSheet(
                    onScanned: { uri in
                        isScanningQRCamera = false
                        do { try viewModel.applyScannedTOTP(uri) }
                        catch { qrScanErrorMessage = error.localizedDescription }
                    },
                    onError: { msg in
                        isScanningQRCamera = false
                        qrScanErrorMessage = msg
                    },
                    onCancel: { isScanningQRCamera = false }
                )
            }
            #endif
        }
        #if os(macOS)
        .frame(minWidth: 520, idealWidth: 560, minHeight: 560, idealHeight: 680)
        .macScreenCaptureProtected()
        #else
        .presentationSizing(.form)
        #endif
    }

    private var sheetTitle: Text {
        if viewModel.isEditing { return Text("Edit Item", bundle: .module) }
        switch viewModel.type {
        case .login: return Text("New Login", bundle: .module)
        case .secureNote: return Text("New Secure Note", bundle: .module)
        case .card: return Text("New Card", bundle: .module)
        case .identity: return Text("New Identity", bundle: .module)
        case .sshKey: return Text("New SSH Key", bundle: .module)
        }
    }

    // MARK: - Type Sections

    private func loginSection(viewModel: ItemEditViewModel) -> some View {
        let username = viewModel.textBinding(\.login, default: PlaintextLogin(), \.username)
        let password = viewModel.textBinding(\.login, default: PlaintextLogin(), \.password)
        let totp = viewModel.textBinding(\.login, default: PlaintextLogin(), \.totp)

        return Section {
            TextField(text: username, prompt: Text("Username or email", bundle: .module)) {
                Text("Username", bundle: .module)
            }
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            #endif

            HStack {
                Group {
                    if showLoginPassword {
                        TextField(text: password, prompt: Text("Password", bundle: .module)) { Text("Password", bundle: .module) }
                            .font(VaultTokens.Typography.monospacedSecret)
                    } else {
                        SecureField(text: password, prompt: Text("Password", bundle: .module)) { Text("Password", bundle: .module) }
                    }
                }
                .privacySensitive()
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif

                editorIconButton(
                    Text(showLoginPassword ? "Hide password" : "Show password", bundle: .module),
                    systemImage: showLoginPassword ? "eye.slash" : "eye"
                ) { showLoginPassword.toggle() }
                editorIconButton(Text("Generate Password", bundle: .module), systemImage: "wand.and.stars") {
                    _ = viewModel.generateLoginPassword()
                }
            }

            HStack {
                TextField(text: totp, prompt: Text("otpauth:// or Base32 secret", bundle: .module)) {
                    Text("Authenticator Key", bundle: .module)
                }
                .font(VaultTokens.Typography.monospacedSecret)
                .privacySensitive()
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif

                Menu {
                    if TOTPQRCodeDecoder.isCameraQRScanningSupported {
                        Button { isScanningQRCamera = true } label: {
                            Label { Text("Scan QR Code", bundle: .module) } icon: { Image(systemName: "qrcode.viewfinder") }
                        }
                    }
                    Button { isImportingQRImage = true } label: {
                        Label { Text("Choose QR Image…", bundle: .module) } icon: { Image(systemName: "photo") }
                    }
                    Button { pasteQRFromClipboard() } label: {
                        Label { Text("Paste QR from Clipboard", bundle: .module) } icon: { Image(systemName: "doc.on.clipboard") }
                    }
                } label: {
                    Label { Text("Import QR Code", bundle: .module) } icon: { Image(systemName: "qrcode") }
                        .labelStyle(.iconOnly)
                        #if os(iOS)
                        .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                        .contentShape(Rectangle())
                        #endif
                }
            }

            if let qrErr = qrScanErrorMessage {
                ErrorBannerView(message: qrErr, isInline: true)
            }
        } header: { Text("Login", bundle: .module) }
    }

    private func loginURIsSection(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel
        return Section {
            ForEach($viewModel.loginURIs) { $uri in
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        TextField(text: $uri.uri, prompt: Text("https://example.com", bundle: .module)) {
                            Text("URI", bundle: .module)
                        }
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif
                        editorIconButton(Text("Remove Website", bundle: .module), systemImage: "minus.circle", role: .destructive) {
                            viewModel.removeURI(id: uri.id)
                        }
                    }
                    Picker(selection: $uri.match) {
                        Text("Default", bundle: .module).tag(UriMatchType?.none)
                        ForEach(UriMatchType.allCases, id: \.self) { m in m.labelText.tag(Optional(m)) }
                    } label: { Text("Match", bundle: .module) }
                }
            }
            Button { viewModel.addURI() } label: {
                Label { Text("Add Website", bundle: .module) } icon: { Image(systemName: "plus.circle") }
            }
        } header: { Text("Websites", bundle: .module) }
    }

    private func cardSection(viewModel: ItemEditViewModel) -> some View {
        let b = { (kp: WritableKeyPath<PlaintextCard, String?>) in viewModel.textBinding(\.card, default: PlaintextCard(), kp) }
        return Section {
            TextField(text: b(\.cardholderName)) { Text("Cardholder Name", bundle: .module) }
            TextField(text: b(\.brand)) { Text("Brand", bundle: .module) }
            Group {
                TextField(text: b(\.number)) { Text("Number", bundle: .module) }
                    .font(VaultTokens.Typography.monospacedSecret)
                    .privacySensitive()
                TextField(text: b(\.expMonth), prompt: Text("MM", bundle: .module)) { Text("Expiration Month", bundle: .module) }
                TextField(text: b(\.expYear), prompt: Text("YYYY", bundle: .module)) { Text("Expiration Year", bundle: .module) }
            }
            #if os(iOS)
            .keyboardType(.numberPad)
            #endif
            HStack {
                Group {
                    if showCardCode {
                        TextField(text: b(\.code)) { Text("Security Code", bundle: .module) }
                    } else {
                        SecureField(text: b(\.code)) { Text("Security Code", bundle: .module) }
                    }
                }
                .privacySensitive()
                #if os(iOS)
                .keyboardType(.numberPad)
                #endif
                editorIconButton(
                    Text(showCardCode ? "Hide security code" : "Show security code", bundle: .module),
                    systemImage: showCardCode ? "eye.slash" : "eye"
                ) { showCardCode.toggle() }
            }
        } header: { Text("Card", bundle: .module) }
    }

    private func identitySection(viewModel: ItemEditViewModel) -> some View {
        let b = { (kp: WritableKeyPath<PlaintextIdentity, String?>) in viewModel.textBinding(\.identity, default: PlaintextIdentity(), kp) }
        return Group {
            Section {
                TextField(text: b(\.title)) { Text("Title", bundle: .module) }
                TextField(text: b(\.firstName)) { Text("First Name", bundle: .module) }
                TextField(text: b(\.middleName)) { Text("Middle Name", bundle: .module) }
                TextField(text: b(\.lastName)) { Text("Last Name", bundle: .module) }
                TextField(text: b(\.username)) { Text("Username", bundle: .module) }
                TextField(text: b(\.company)) { Text("Company", bundle: .module) }
                TextField(text: b(\.email)) { Text("Email", bundle: .module) }
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.emailAddress)
                    #endif
                TextField(text: b(\.phone)) { Text("Phone", bundle: .module) }
                    #if os(iOS)
                    .keyboardType(.phonePad)
                    #endif
            } header: { Text("Identity", bundle: .module) }

            Section {
                TextField(text: b(\.ssn)) { Text("SSN", bundle: .module) }
                TextField(text: b(\.passportNumber)) { Text("Passport Number", bundle: .module) }
                TextField(text: b(\.licenseNumber)) { Text("License Number", bundle: .module) }
                TextField(text: b(\.address1)) { Text("Address 1", bundle: .module) }
                TextField(text: b(\.address2)) { Text("Address 2", bundle: .module) }
                TextField(text: b(\.address3)) { Text("Address 3", bundle: .module) }
                TextField(text: b(\.city)) { Text("City", bundle: .module) }
                TextField(text: b(\.state)) { Text("State / Province", bundle: .module) }
                TextField(text: b(\.postalCode)) { Text("Postal Code", bundle: .module) }
                TextField(text: b(\.country)) { Text("Country", bundle: .module) }
            } header: { Text("Identification & Address", bundle: .module) }
        }
    }

    private func sshKeySection(viewModel: ItemEditViewModel) -> some View {
        let b = { (kp: WritableKeyPath<PlaintextSshKey, String?>) in viewModel.textBinding(\.sshKey, default: PlaintextSshKey(), kp) }
        return Section {
            VStack(alignment: .leading, spacing: 4) {
                Text("Private Key", bundle: .module).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                TextEditor(text: b(\.privateKey))
                    .font(VaultTokens.Typography.monospacedSecret)
                    .frame(minHeight: 96)
                    .privacySensitive()
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
            }
            TextField(text: b(\.publicKey), prompt: Text("ssh-ed25519 AAAA...", bundle: .module)) {
                Text("Public Key", bundle: .module)
            }
            .font(VaultTokens.Typography.monospacedSecret)
            TextField(text: b(\.keyFingerprint), prompt: Text("SHA256:...", bundle: .module)) {
                Text("Fingerprint", bundle: .module)
            }
            .font(VaultTokens.Typography.monospacedSecret)
        } header: { Text("SSH Key", bundle: .module) } footer: {
            if viewModel.validationError == .incompleteSSHKey {
                Text("SSH keys require a private key and public key.", bundle: .module).foregroundStyle(.red)
            }
        }
    }

    private func customFieldsSection(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel
        return Section {
            ForEach($viewModel.fields) { $field in
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        TextField(text: $field.name, prompt: Text("Field name", bundle: .module)) { Text("Name", bundle: .module) }
                        Picker(selection: $field.type) {
                            Text("Text", bundle: .module).tag(FieldType.text)
                            Text("Hidden", bundle: .module).tag(FieldType.hidden)
                            Text("Boolean", bundle: .module).tag(FieldType.boolean)
                        } label: { Text("Field Type", bundle: .module) }
                        .labelsHidden()
                        editorIconButton(Text("Remove Custom Field", bundle: .module), systemImage: "minus.circle", role: .destructive) {
                            viewModel.removeCustomField(id: field.id)
                        }
                    }
                    if field.type == .hidden {
                        SecureField(text: $field.value, prompt: Text("Value", bundle: .module)) { Text("Value", bundle: .module) }
                    } else if field.type == .boolean {
                        Toggle(isOn: Binding(
                            get: { field.value.lowercased() == "true" },
                            set: { field.value = $0 ? "true" : "false" }
                        )) {
                            Text("Value", bundle: .module)
                        }
                    } else {
                        TextField(text: $field.value, prompt: Text("Value", bundle: .module)) { Text("Value", bundle: .module) }
                    }
                }
            }
            Button { viewModel.addCustomField() } label: {
                Label { Text("Add Custom Field", bundle: .module) } icon: { Image(systemName: "plus.circle") }
            }
        } header: { Text("Custom Fields", bundle: .module) }
    }

    private func editorIconButton(_ title: Text, systemImage: String, role: ButtonRole? = nil, action: @escaping () -> Void) -> some View {
        Button(role: role, action: action) {
            Label { title } icon: { Image(systemName: systemImage) }
                .labelStyle(.iconOnly)
                #if os(iOS)
                .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                .contentShape(Rectangle())
                #endif
        }
        .buttonStyle(.borderless)
        .help(title)
    }

    private func pasteQRFromClipboard() {
        qrScanErrorMessage = nil
        do {
            guard let data = TOTPQRCodeDecoder.readClipboardImageData() else { throw TOTPQRCodeError.noQRCodeFound }
            let uri = try TOTPQRCodeDecoder.decodeOTPURI(from: data)
            try viewModel.applyScannedTOTP(uri)
        } catch {
            qrScanErrorMessage = error.localizedDescription
        }
    }

    private func performSave() async {
        do {
            let saved = try await viewModel.save()
            saveSuccessTrigger &+= 1
            onSaved(saved)
        } catch {
            saveErrorTrigger &+= 1
        }
    }
}
