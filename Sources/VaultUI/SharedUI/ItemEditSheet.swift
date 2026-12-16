import SwiftUI
import VaultBase
import VaultCore

/// Unified cross-platform cipher editor supporting all 5 Bitwarden cipher types,
/// login URIs, TOTP QR import, custom fields, folder assignment, and reprompt.
public struct ItemEditSheet: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.locale) private var locale

    private let viewModel: ItemEditViewModel
    private let folders: [FolderSummary]
    private let onSaved: (PlaintextCipher) -> Void
    private let onCancel: () -> Void

    @State private var showLoginPassword = false
    @State private var showCardCode = false
    @State private var isPresentingRepromptForSave = false
    @State private var isConfirmingDiscard = false
    @State private var qrScanErrorMessage: String?
    @State private var saveSuccessTrigger = 0
    @State private var saveErrorTrigger = 0

    public init(
        viewModel: ItemEditViewModel,
        folders: [FolderSummary],
        onSaved: @escaping (PlaintextCipher) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.viewModel = viewModel
        self.folders = folders
        self.onSaved = onSaved
        self.onCancel = onCancel
    }

    public var body: some View {
        @Bindable var viewModel = viewModel

        NavigationStack {
            Form {
                if let error = viewModel.errorMessage {
                    Section { ErrorBannerView(message: error) }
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
                        ForEach(folders) { folder in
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
                case .card:
                    cardSection(viewModel: viewModel)
                case .identity:
                    identitySection(viewModel: viewModel)
                case .sshKey:
                    sshKeySection(viewModel: viewModel)
                case .secureNote:
                    EmptyView()
                }

                Section {
                    TextEditor(text: $viewModel.notes)
                        .frame(minHeight: 88)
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
                    Button {
                        if viewModel.hasUnsavedChanges { isConfirmingDiscard = true } else { onCancel() }
                    } label: { Text("Cancel", bundle: .module) }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button { attemptSave() } label: {
                        if viewModel.isSaving { ProgressView().controlSize(.small) } else { Text("Save", bundle: .module) }
                    }
                    .disabled(viewModel.validationError != nil || viewModel.isSaving)
                }
            }
            .interactiveDismissDisabled(viewModel.hasUnsavedChanges)
            .vaultHaptic(.success, trigger: saveSuccessTrigger)
            .vaultHaptic(.error, trigger: saveErrorTrigger)
            .confirmationDialog(Text("Discard Changes?", bundle: .module), isPresented: $isConfirmingDiscard, titleVisibility: .visible) {
                Button(role: .destructive, action: onCancel) { Text("Discard Changes", bundle: .module) }
                Button(role: .cancel) {} label: { Text("Keep Editing", bundle: .module) }
            }
            .sheet(isPresented: $isPresentingRepromptForSave) {
                RepromptPasswordSheet(
                    onVerify: { pw in
                        let valid = try await viewModel.engine.verifyMasterPassword(pw)
                        guard valid else { throw VaultCoreError.invalidCredentials }
                        viewModel.setRepromptPassword(pw)
                        isPresentingRepromptForSave = false
                        await performSave()
                    },
                    onCancel: { isPresentingRepromptForSave = false }
                )
            }
        }
        #if os(macOS)
        .frame(minWidth: 520, idealWidth: 560, minHeight: 540, idealHeight: 680)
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
        @Bindable var viewModel = viewModel
        return Section {
            TextField(text: $viewModel.loginUsername, prompt: Text("Username or email", bundle: .module)) {
                Text("Username", bundle: .module)
            }
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            #endif

            HStack {
                if showLoginPassword {
                    TextField(text: $viewModel.loginPassword, prompt: Text("Password", bundle: .module)) {
                        Text("Password", bundle: .module)
                    }
                    .font(VaultTokens.Typography.monospacedSecret)
                } else {
                    SecureField(text: $viewModel.loginPassword, prompt: Text("Password", bundle: .module)) {
                        Text("Password", bundle: .module)
                    }
                }
                Button { showLoginPassword.toggle() } label: {
                    Image(systemName: showLoginPassword ? "eye.slash" : "eye").foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                Button { _ = viewModel.generateLoginPassword() } label: {
                    Image(systemName: "wand.and.stars").foregroundStyle(Color.accentColor)
                }
                .buttonStyle(.plain)
                .help(Text("Generate Password", bundle: .module))
            }

            HStack {
                TextField(text: $viewModel.loginTOTP, prompt: Text("otpauth:// or Base32 secret", bundle: .module)) {
                    Text("Authenticator Key", bundle: .module)
                }
                .font(VaultTokens.Typography.monospacedSecret)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif

                Menu {
                    if platformBridge.supportsCameraQRScanning {
                        Button { scanTOTP(source: .camera) } label: {
                            Label { Text("Scan QR Code", bundle: .module) } icon: { Image(systemName: "qrcode.viewfinder") }
                        }
                    }
                    Button { scanTOTP(source: .imageFile) } label: {
                        Label { Text("Choose QR Image…", bundle: .module) } icon: { Image(systemName: "photo") }
                    }
                    Button { scanTOTP(source: .clipboard) } label: {
                        Label { Text("Paste QR from Clipboard", bundle: .module) } icon: { Image(systemName: "doc.on.clipboard") }
                    }
                } label: {
                    Image(systemName: "qrcode")
                }
            }

            if let qrErr = qrScanErrorMessage {
                Text(qrErr).font(VaultTokens.Typography.caption).foregroundStyle(.red)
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
                        Button(role: .destructive) { viewModel.removeURI(id: uri.id) } label: {
                            Image(systemName: "minus.circle.fill").foregroundStyle(.red)
                        }
                        .buttonStyle(.plain)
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
        @Bindable var viewModel = viewModel
        return Section {
            TextField(text: $viewModel.cardholderName) { Text("Cardholder Name", bundle: .module) }
            TextField(text: $viewModel.cardBrand) { Text("Brand", bundle: .module) }
            TextField(text: $viewModel.cardNumber) { Text("Number", bundle: .module) }
                .font(VaultTokens.Typography.monospacedSecret)
            TextField(text: $viewModel.cardExpMonth, prompt: Text("MM", bundle: .module)) { Text("Expiration Month", bundle: .module) }
            TextField(text: $viewModel.cardExpYear, prompt: Text("YYYY", bundle: .module)) { Text("Expiration Year", bundle: .module) }
            HStack {
                if showCardCode {
                    TextField(text: $viewModel.cardCode) { Text("Security Code", bundle: .module) }
                } else {
                    SecureField(text: $viewModel.cardCode) { Text("Security Code", bundle: .module) }
                }
                Button { showCardCode.toggle() } label: {
                    Image(systemName: showCardCode ? "eye.slash" : "eye").foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            }
        } header: { Text("Card", bundle: .module) }
    }

    private func identitySection(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel
        return Group {
            Section {
                TextField(text: $viewModel.identityTitle) { Text("Title", bundle: .module) }
                TextField(text: $viewModel.identityFirstName) { Text("First Name", bundle: .module) }
                TextField(text: $viewModel.identityMiddleName) { Text("Middle Name", bundle: .module) }
                TextField(text: $viewModel.identityLastName) { Text("Last Name", bundle: .module) }
                TextField(text: $viewModel.identityUsername) { Text("Username", bundle: .module) }
                TextField(text: $viewModel.identityCompany) { Text("Company", bundle: .module) }
                TextField(text: $viewModel.identityEmail) { Text("Email", bundle: .module) }
                TextField(text: $viewModel.identityPhone) { Text("Phone", bundle: .module) }
            } header: { Text("Identity", bundle: .module) }

            Section {
                TextField(text: $viewModel.identitySSN) { Text("SSN", bundle: .module) }
                TextField(text: $viewModel.identityPassportNumber) { Text("Passport Number", bundle: .module) }
                TextField(text: $viewModel.identityLicenseNumber) { Text("License Number", bundle: .module) }
                TextField(text: $viewModel.identityAddress1) { Text("Address 1", bundle: .module) }
                TextField(text: $viewModel.identityAddress2) { Text("Address 2", bundle: .module) }
                TextField(text: $viewModel.identityCity) { Text("City", bundle: .module) }
                TextField(text: $viewModel.identityState) { Text("State / Province", bundle: .module) }
                TextField(text: $viewModel.identityPostalCode) { Text("Postal Code", bundle: .module) }
                TextField(text: $viewModel.identityCountry) { Text("Country", bundle: .module) }
            } header: { Text("Identification & Address", bundle: .module) }
        }
    }

    private func sshKeySection(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel
        return Section {
            VStack(alignment: .leading, spacing: 4) {
                Text("Private Key", bundle: .module).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                TextEditor(text: $viewModel.sshPrivateKey)
                    .font(VaultTokens.Typography.monospacedSecret)
                    .frame(minHeight: 96)
            }
            TextField(text: $viewModel.sshPublicKey, prompt: Text("ssh-ed25519 AAAA...", bundle: .module)) {
                Text("Public Key", bundle: .module)
            }
            .font(VaultTokens.Typography.monospacedSecret)
            TextField(text: $viewModel.sshKeyFingerprint, prompt: Text("SHA256:...", bundle: .module)) {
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
                        TextField(text: $field.name, prompt: Text("Field name", bundle: .module)) {
                            Text("Name", bundle: .module)
                        }
                        Picker(selection: $field.type) {
                            Text("Text", bundle: .module).tag(FieldType.text)
                            Text("Hidden", bundle: .module).tag(FieldType.hidden)
                            Text("Boolean", bundle: .module).tag(FieldType.boolean)
                        } label: { EmptyView() }
                        .labelsHidden()
                        Button(role: .destructive) { viewModel.removeCustomField(id: field.id) } label: {
                            Image(systemName: "minus.circle.fill").foregroundStyle(.red)
                        }
                        .buttonStyle(.plain)
                    }
                    if field.type == .hidden {
                        SecureField(text: $field.value, prompt: Text("Value", bundle: .module)) { Text("Value", bundle: .module) }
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

    // MARK: - Actions

    private enum QRSource { case camera, imageFile, clipboard }

    private func scanTOTP(source: QRSource) {
        qrScanErrorMessage = nil
        Task {
            do {
                let raw: String?
                switch source {
                case .camera:
                    raw = try await platformBridge.scanTOTPQRCodeWithCamera()
                case .imageFile:
                    if let data = try await platformBridge.pickTOTPQRCodeImageData() {
                        raw = try TOTPQRCodeDecoder.decodeOTPURI(from: data)
                    } else { raw = nil }
                case .clipboard:
                    if let data = platformBridge.readClipboardImageData() {
                        raw = try TOTPQRCodeDecoder.decodeOTPURI(from: data)
                    } else { throw TOTPQRCodeError.noQRCodeFound }
                }
                if let raw { try viewModel.applyScannedTOTP(raw) }
            } catch {
                qrScanErrorMessage = error.localizedDescription
            }
        }
    }

    private func attemptSave() {
        if viewModel.requiresRepromptForSave {
            isPresentingRepromptForSave = true
            return
        }
        Task { await performSave() }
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
