import SwiftUI
import UniformTypeIdentifiers
import VaultBase
import VaultCore

/// Cross-platform New / Edit Item sheet aligned with `iPhone-NewItem`, `iPad-NewItem`, and `Mac-Edit`.
public struct ItemEditSheet: View {
    private enum FileImportKind {
        case qrImage
        case sshKey
    }

    private enum SheetAlert: Identifiable {
        case discardChanges
        case replaceSSHKey
        case switchType(CipherType)

        var id: String {
            switch self {
            case .discardChanges: "discardChanges"
            case .replaceSSHKey: "replaceSSHKey"
            case .switchType(let t): "switchType-\(t.rawValue)"
            }
        }
    }

    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    private let viewModel: ItemEditViewModel
    private let onSaved: (PlaintextCipher) -> Void
    private let onCancel: () -> Void

    @State private var showLoginPassword = false
    @State private var showCardCode = false
    @State private var showIdentityDetails = false
    @State private var showMoreOptions = false
    @State private var revealedCustomFieldIDs: Set<UUID> = []
    @State private var isFileImporterPresented = false
    @State private var activeFileImportKind: FileImportKind = .qrImage
    @State private var importErrorMessage: String?
    @State private var activeAlert: SheetAlert?
    #if os(iOS)
    @State private var isScanningQRCamera = false
    #endif
    @State private var saveSuccessTrigger = 0
    @State private var saveErrorTrigger = 0
    @FocusState private var isNameFocused: Bool

    private static let maxQRImageBytes = 16 * 1024 * 1024
    private static let maxSSHKeyBytes = 1 * 1024 * 1024
    private static let orderedTypes: [CipherType] = [.login, .card, .identity, .secureNote, .sshKey]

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

        Group {
            #if os(macOS)
            macSheetBody(viewModel: viewModel)
            #else
            iosSheetBody(viewModel: viewModel)
            #endif
        }
        .interactiveDismissDisabled(viewModel.hasUnsavedChanges || viewModel.isSaving)
        .sensoryFeedback(.success, trigger: saveSuccessTrigger)
        .sensoryFeedback(.error, trigger: saveErrorTrigger)
        .alert(
            activeAlert.map(alertTitle) ?? Text(""),
            isPresented: Binding(get: { activeAlert != nil }, set: { if !$0 { activeAlert = nil } }),
            presenting: activeAlert
        ) { alert in
            switch alert {
            case .discardChanges:
                Button(role: .cancel) {} label: { Text("Keep Editing", bundle: .module) }
                Button(role: .destructive, action: onCancel) { Text("Discard Changes", bundle: .module) }
            case .replaceSSHKey:
                Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
                Button(role: .destructive) {
                    viewModel.generateEd25519SSHKey()
                } label: { Text("Replace Key", bundle: .module) }
            case .switchType(let newType):
                Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
                Button(role: .destructive) {
                    applyTypeSwitch(newType)
                } label: { Text("Switch Type", bundle: .module) }
            }
        } message: { alert in
            switch alert {
            case .discardChanges:
                EmptyView()
            case .replaceSSHKey:
                Text("Generating a new Ed25519 key pair will replace the existing SSH key fields.", bundle: .module)
            case .switchType:
                Text("Fields specific to the current item type will be cleared.", bundle: .module)
            }
        }
        .fileImporter(
            isPresented: $isFileImporterPresented,
            allowedContentTypes: activeFileImportKind == .qrImage ? [.image] : [.item]
        ) { result in
            handleFileImport(result, kind: activeFileImportKind)
        }
        #if os(iOS)
        .sheet(isPresented: $isScanningQRCamera) {
            TOTPQRCodeScannerSheet(
                onScanned: { uri in
                    isScanningQRCamera = false
                    importErrorMessage = nil
                    do { try viewModel.applyScannedTOTP(uri) }
                    catch { importErrorMessage = error.localizedDescription }
                },
                onError: { msg in
                    isScanningQRCamera = false
                    importErrorMessage = msg
                },
                onCancel: { isScanningQRCamera = false }
            )
        }
        #endif
        .onChange(of: scenePhase) { _, phase in
            if phase == .background {
                resetRevealedSecrets()
            }
        }
        .onAppear {
            if viewModel.type == .login && viewModel.uris.isEmpty {
                viewModel.uris.append(.init(uri: ""))
            }
            if hasExtraIdentityContent {
                showIdentityDetails = true
            }
            if !viewModel.fields.isEmpty || viewModel.reprompt {
                showMoreOptions = true
            }
            if !viewModel.isEditing {
                isNameFocused = true
            }
        }
        .onDisappear {
            resetRevealedSecrets()
            if !viewModel.isSaving {
                viewModel.clear()
            }
        }
    }

    // MARK: - iPhone & iPad Sheet (`iPhone-NewItem`, `iPad-NewItem`)

    #if !os(macOS)
    private func iosSheetBody(viewModel: ItemEditViewModel) -> some View {
        NavigationStack {
            VStack(spacing: 0) {
                if let bannerError = activeBannerError {
                    ErrorBannerView(message: bannerError)
                        .padding(.horizontal, 16)
                        .padding(.top, 8)
                        .padding(.bottom, 8)
                }

                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        if !viewModel.isEditing {
                            iosTypePickerStrip(viewModel: viewModel)
                        }
                        iosNameAndFolderCard(viewModel: viewModel)
                        iosTypeSpecificSections(viewModel: viewModel)
                        iosNotesCard(viewModel: viewModel)
                        iosMoreOptionsCard(viewModel: viewModel)
                    }
                    .disabled(viewModel.isSaving)
                    .padding(.horizontal, 16)
                    .padding(.top, 12)
                    .padding(.bottom, 32)
                }
            }
            .background(VaultTokens.Colors.groupedBackground)
            .navigationTitle(sheetTitle)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        if viewModel.hasUnsavedChanges { activeAlert = .discardChanges } else { onCancel() }
                    } label: {
                        Image(systemName: "xmark")
                    }
                    .disabled(viewModel.isSaving)
                    .accessibilityLabel(Text("Cancel", bundle: .module))
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button { Task { await performSave() } } label: {
                        if viewModel.isSaving {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "checkmark")
                        }
                    }
                    .buttonStyle(.glassProminent)
                    .disabled(viewModel.validationError != nil || viewModel.isSaving)
                    .accessibilityLabel(saveAccessibilityLabel)
                }
            }
        }
        .presentationSizing(.form)
    }

    private func iosTypePickerStrip(viewModel: ItemEditViewModel) -> some View {
        HStack(spacing: 8) {
            ForEach(Self.orderedTypes, id: \.self) { t in
                let selected = viewModel.type == t
                Button {
                    requestTypeSwitch(t)
                } label: {
                    VStack(spacing: 6) {
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .fill(selected ? Color.accentColor : VaultTokens.Colors.cardBackground)
                            .frame(width: 48, height: 48)
                            .overlay {
                                Image(systemName: t.symbolName)
                                    .font(.system(size: 20, weight: .semibold))
                                    .foregroundStyle(
                                        selected
                                            ? VaultTokens.Colors.onFill(colorScheme: colorScheme, contrast: contrast)
                                            : Color.accentColor
                                    )
                            }
                            .overlay {
                                if !selected && contrast == .increased {
                                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                                        .strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                                }
                            }
                        t.labelText
                            .font(.caption.weight(selected ? .semibold : .regular))
                            .foregroundStyle(selected ? Color.accentColor : .secondary)
                            .lineLimit(1)
                            .minimumScaleFactor(0.8)
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(selected ? .isSelected : [])
            }
        }
        .padding(.top, 4)
    }

    private func iosNameAndFolderCard(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel
        let currentFolderName = viewModel.folderID.flatMap { id in
            viewModel.store.folders.first(where: { $0.id == id })?.name
        } ?? String(localized: "No Folder", bundle: .module)

        return iosGroupCard {
            iosFieldRow("Name") {
                TextField(text: $viewModel.name, prompt: Text("Required", bundle: .module)) {
                    Text("Item name", bundle: .module)
                }
                .textFieldStyle(.plain)
                .focused($isNameFocused)
                .accessibilityLabel(Text("Item name", bundle: .module))
            }
            Divider().padding(.leading, 16)
            iosFieldRow("Folder") {
                Menu {
                    Button { viewModel.folderID = nil } label: {
                        if viewModel.folderID == nil {
                            Label(String(localized: "No Folder", bundle: .module), systemImage: "checkmark")
                        } else {
                            Text("No Folder", bundle: .module)
                        }
                    }
                    ForEach(viewModel.store.folders) { folder in
                        Button { viewModel.folderID = folder.id } label: {
                            if viewModel.folderID == folder.id {
                                Label(folder.name, systemImage: "checkmark")
                            } else {
                                Text(folder.name)
                            }
                        }
                    }
                } label: {
                    HStack(spacing: 6) {
                        Text(currentFolderName)
                            .font(.body)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                        Spacer(minLength: 0)
                        Image(systemName: "chevron.up.chevron.down")
                            .imageScale(.small)
                            .foregroundStyle(Color.secondary.opacity(0.6))
                    }
                    .contentShape(Rectangle())
                }
                .tint(.primary)
                .menuIndicator(.hidden)
            }
        }
    }

    @ViewBuilder
    private func iosTypeSpecificSections(viewModel: ItemEditViewModel) -> some View {
        switch viewModel.type {
        case .login:
            iosLoginSection(viewModel: viewModel)
        case .card:
            iosCardSection(viewModel: viewModel)
        case .identity:
            iosIdentitySection(viewModel: viewModel)
        case .sshKey:
            iosSSHKeySection(viewModel: viewModel)
        case .secureNote:
            EmptyView()
        }
    }

    @ViewBuilder
    private func iosLoginSection(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel
        iosSectionTitle("Login Credentials")
        iosGroupCard {
            iosFieldRow("Username") {
                TextField("", text: $viewModel.username, prompt: Text(verbatim: "name@example.com"))
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }
            Divider().padding(.leading, 16)
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 12) {
                    Text("Password", bundle: .module)
                        .font(.body)
                        .frame(width: 108, alignment: .leading)
                    Group {
                        if showLoginPassword {
                            TextField("", text: $viewModel.password, prompt: Text("Password", bundle: .module))
                                .textInputAutocapitalization(.never)
                        } else {
                            SecureField("", text: $viewModel.password, prompt: Text("Password", bundle: .module))
                        }
                    }
                    .textFieldStyle(.plain)
                    .font(.system(.body, design: .monospaced))
                    .disablePasswordAutoFill()
                    .autocorrectionDisabled()
                    .privacySensitive()

                    Button { showLoginPassword.toggle() } label: {
                        Image(systemName: showLoginPassword ? "eye.slash" : "eye")
                            .foregroundStyle(Color.secondary)
                            .frame(minWidth: 32, minHeight: 36)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(showLoginPassword ? Text("Hide password", bundle: .module) : Text("Show password", bundle: .module))

                    InlinePasswordGeneratorButton(hasExistingPassword: !viewModel.password.isEmpty) { generated in
                        viewModel.password = generated
                        showLoginPassword = true
                    }
                }
                if !viewModel.password.isEmpty {
                    let bits = PasswordGenerator.entropyBits(for: viewModel.password)
                    let level = PasswordGenerator.strengthLevel(forEntropyBits: bits)
                    PasswordStrengthBar(
                        segmentsFilled: level.filledSegments,
                        tint: level.strengthColor,
                        labelText: Text(level.strengthLabelKey, bundle: .module)
                    )
                    .padding(.leading, 120)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)

            Divider().padding(.leading, 16)

            iosFieldRow("Codes") {
                TextField("", text: $viewModel.totp, prompt: Text("Base32 or otpauth://", bundle: .module))
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .font(.system(.body, design: .monospaced))
                    .textInputAutocapitalization(.never)
                    .disablePasswordAutoFill()
                    .autocorrectionDisabled()
                    .privacySensitive()
                if TOTPQRCodeDecoder.isCameraQRScanningSupported {
                    Menu {
                        Button { isScanningQRCamera = true } label: {
                            Label { Text("Scan QR Code", bundle: .module) } icon: { Image(systemName: "qrcode.viewfinder") }
                        }
                        Button {
                            activeFileImportKind = .qrImage
                            isFileImporterPresented = true
                        } label: {
                            Label { Text("Import QR Image…", bundle: .module) } icon: { Image(systemName: "photo") }
                        }
                    } label: {
                        Image(systemName: "qrcode")
                            .foregroundStyle(Color.accentColor)
                            .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                            .contentShape(Rectangle())
                    }
                    .accessibilityLabel(Text("Import authenticator QR code", bundle: .module))
                } else {
                    Button {
                        activeFileImportKind = .qrImage
                        isFileImporterPresented = true
                    } label: {
                        Image(systemName: "qrcode")
                            .foregroundStyle(Color.accentColor)
                            .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.borderless)
                    .accessibilityLabel(Text("Import QR Image…", bundle: .module))
                }
            }
        }

        iosSectionTitle("Website")
        iosGroupCard {
            ForEach($viewModel.uris) { $uriRow in
                if uriRow.id != viewModel.uris.first?.id { Divider().padding(.leading, 16) }
                HStack(spacing: 10) {
                    TextField("", text: $uriRow.uri, prompt: Text(verbatim: "https://example.com"))
                        .labelsHidden()
                        .textFieldStyle(.plain)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        .autocorrectionDisabled()
                    URIMatchTypeMenu(selection: $uriRow.match)
                    if viewModel.uris.count > 1 {
                        Button(role: .destructive) { viewModel.removeURI(id: uriRow.id) } label: {
                            Image(systemName: "minus.circle.fill")
                                .foregroundStyle(.red)
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel(Text("Remove Website", bundle: .module))
                    }
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)
            }
            Divider().padding(.leading, 16)
            Button { viewModel.addURI() } label: {
                HStack(spacing: 8) {
                    Image(systemName: "plus")
                    Text("Add Website", bundle: .module)
                }
                .font(.body)
                .foregroundStyle(Color.accentColor)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 16)
                .frame(minHeight: 48)
            }
            .buttonStyle(.plain)
        }
    }

    @ViewBuilder
    private func iosCardSection(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel
        iosSectionTitle("Card")
        iosGroupCard {
            iosFieldRow("Cardholder Name") {
                TextField("", text: $viewModel.cardholderName, prompt: Text("Name on card", bundle: .module))
                    .labelsHidden()
                    .textFieldStyle(.plain)
            }
            Divider().padding(.leading, 16)
            iosFieldRow("Brand") {
                TextField("", text: $viewModel.cardBrand, prompt: Text("Visa, Mastercard…", bundle: .module))
                    .labelsHidden()
                    .textFieldStyle(.plain)
            }
            Divider().padding(.leading, 16)
            iosFieldRow("Card Number") {
                TextField("", text: $viewModel.cardNumber, prompt: Text(verbatim: "•••• •••• •••• ••••"))
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .font(.system(.body, design: .monospaced))
                    .keyboardType(.numberPad)
                    .disablePasswordAutoFill()
                    .autocorrectionDisabled()
                    .privacySensitive()
            }
            Divider().padding(.leading, 16)
            iosFieldRow("Expiration") {
                HStack(spacing: 6) {
                    TextField("", text: $viewModel.cardExpMonth, prompt: Text("MM", bundle: .module))
                        .labelsHidden()
                        .textFieldStyle(.plain)
                        .keyboardType(.numberPad)
                        .frame(width: 46)
                        .onChange(of: viewModel.cardExpMonth) { _, newValue in
                            let clamped = clampedASCIIDigits(newValue, maxLength: 2)
                            if clamped != newValue { viewModel.cardExpMonth = clamped }
                        }
                    Text("/").foregroundStyle(.secondary)
                    TextField("", text: $viewModel.cardExpYear, prompt: Text("YYYY", bundle: .module))
                        .labelsHidden()
                        .textFieldStyle(.plain)
                        .keyboardType(.numberPad)
                        .frame(width: 68)
                        .onChange(of: viewModel.cardExpYear) { _, newValue in
                            let clamped = clampedASCIIDigits(newValue, maxLength: 4)
                            if clamped != newValue { viewModel.cardExpYear = clamped }
                        }
                    Spacer(minLength: 0)
                }
            }
            Divider().padding(.leading, 16)
            iosFieldRow("Security Code") {
                Group {
                    if showCardCode { TextField("", text: $viewModel.cardCode, prompt: Text("CVV", bundle: .module)) }
                    else { SecureField("", text: $viewModel.cardCode, prompt: Text("CVV", bundle: .module)) }
                }
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(.system(.body, design: .monospaced))
                .keyboardType(.numberPad)
                .disablePasswordAutoFill()
                .autocorrectionDisabled()
                .privacySensitive()
                Button { showCardCode.toggle() } label: {
                    Image(systemName: showCardCode ? "eye.slash" : "eye").foregroundStyle(.secondary)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(showCardCode ? Text("Hide security code", bundle: .module) : Text("Show security code", bundle: .module))
            }
        }
    }

    @ViewBuilder
    private func iosIdentitySection(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel
        iosSectionTitle("Name & Contact")
        iosGroupCard {
            iosFieldRow("First Name") { TextField("", text: $viewModel.identityFirstName).textFieldStyle(.plain) }
            Divider().padding(.leading, 16)
            iosFieldRow("Last Name") { TextField("", text: $viewModel.identityLastName).textFieldStyle(.plain) }
            Divider().padding(.leading, 16)
            iosFieldRow("Company") { TextField("", text: $viewModel.identityCompany).textFieldStyle(.plain) }
            Divider().padding(.leading, 16)
            iosFieldRow("Email") {
                TextField("", text: $viewModel.identityEmail)
                    .textFieldStyle(.plain)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.emailAddress)
            }
            Divider().padding(.leading, 16)
            iosFieldRow("Phone") {
                TextField("", text: $viewModel.identityPhone)
                    .textFieldStyle(.plain)
                    .keyboardType(.phonePad)
            }
        }

        iosGroupCard {
            DisclosureGroup(isExpanded: $showIdentityDetails) {
                VStack(spacing: 0) {
                    Divider().padding(.leading, 16)
                    iosFieldRow("Title") { TextField("", text: $viewModel.identityTitle).textFieldStyle(.plain) }
                    Divider().padding(.leading, 16)
                    iosFieldRow("Middle Name") { TextField("", text: $viewModel.identityMiddleName).textFieldStyle(.plain) }
                    Divider().padding(.leading, 16)
                    iosFieldRow("Username") {
                        TextField("", text: $viewModel.identityUsername)
                            .textFieldStyle(.plain)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    Divider().padding(.leading, 16)
                    iosFieldRow("Address 1") { TextField("", text: $viewModel.identityAddress1).textFieldStyle(.plain) }
                    Divider().padding(.leading, 16)
                    iosFieldRow("Address 2") { TextField("", text: $viewModel.identityAddress2).textFieldStyle(.plain) }
                    Divider().padding(.leading, 16)
                    iosFieldRow("Address 3") { TextField("", text: $viewModel.identityAddress3).textFieldStyle(.plain) }
                    Divider().padding(.leading, 16)
                    iosFieldRow("City") { TextField("", text: $viewModel.identityCity).textFieldStyle(.plain) }
                    Divider().padding(.leading, 16)
                    iosFieldRow("State") { TextField("", text: $viewModel.identityState).textFieldStyle(.plain) }
                    Divider().padding(.leading, 16)
                    iosFieldRow("Postal Code") { TextField("", text: $viewModel.identityPostalCode).textFieldStyle(.plain) }
                    Divider().padding(.leading, 16)
                    iosFieldRow("Country") { TextField("", text: $viewModel.identityCountry).textFieldStyle(.plain) }
                    Divider().padding(.leading, 16)
                    iosFieldRow("SSN") {
                        TextField("", text: $viewModel.identitySSN)
                            .textFieldStyle(.plain)
                            .textInputAutocapitalization(.never)
                            .disablePasswordAutoFill()
                            .autocorrectionDisabled()
                            .privacySensitive()
                    }
                    Divider().padding(.leading, 16)
                    iosFieldRow("Passport Number") {
                        TextField("", text: $viewModel.identityPassportNumber, prompt: Text("Passport or ID number", bundle: .module))
                            .labelsHidden()
                            .textFieldStyle(.plain)
                            .textInputAutocapitalization(.never)
                            .disablePasswordAutoFill()
                            .autocorrectionDisabled()
                            .privacySensitive()
                    }
                    Divider().padding(.leading, 16)
                    iosFieldRow("License Number") {
                        TextField("", text: $viewModel.identityLicenseNumber)
                            .textFieldStyle(.plain)
                            .textInputAutocapitalization(.never)
                            .disablePasswordAutoFill()
                            .autocorrectionDisabled()
                            .privacySensitive()
                    }
                }
            } label: {
                Text("Address & Identification", bundle: .module)
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 16)
                    .frame(minHeight: 48)
            }
            .padding(.trailing, 16)
        }
    }

    @ViewBuilder
    private func iosSSHKeySection(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel
        iosSectionTitle("SSH Key")
        iosGroupCard {
            HStack(spacing: 12) {
                Button {
                    requestGenerateSSHKey()
                } label: {
                    Label { Text("Generate Ed25519 Key", bundle: .module) } icon: { Image(systemName: "key.fill") }
                        .font(.subheadline.weight(.medium))
                }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
                .controlSize(.small)

                Button {
                    activeFileImportKind = .sshKey
                    isFileImporterPresented = true
                } label: {
                    Label { Text("Import Key…", bundle: .module) } icon: { Image(systemName: "square.and.arrow.down") }
                        .font(.subheadline.weight(.medium))
                }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
                .controlSize(.small)

                Spacer(minLength: 0)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)

            Divider().padding(.leading, 16)

            HStack(alignment: .top, spacing: 12) {
                Text("Private Key", bundle: .module)
                    .font(.body)
                    .frame(width: 108, alignment: .leading)
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                    .padding(.top, 2)
                TextField("", text: $viewModel.sshPrivateKey, prompt: Text(verbatim: "-----BEGIN OPENSSH PRIVATE KEY-----"), axis: .vertical)
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .font(.system(.body, design: .monospaced))
                    .lineLimit(3...8)
                    .textInputAutocapitalization(.never)
                    .disablePasswordAutoFill()
                    .autocorrectionDisabled()
                    .privacySensitive()
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .frame(minHeight: 52)
            Divider().padding(.leading, 16)
            iosFieldRow("Public Key") {
                TextField("", text: $viewModel.sshPublicKey, prompt: Text(verbatim: "ssh-ed25519 AAAA…"))
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .font(.system(.body, design: .monospaced))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }
            Divider().padding(.leading, 16)
            iosFieldRow("Fingerprint") {
                TextField("", text: $viewModel.sshKeyFingerprint, prompt: Text(verbatim: "SHA256:…"))
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .font(.system(.body, design: .monospaced))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }
        }
    }

    private func iosNotesCard(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel
        return iosGroupCard {
            Toggle(isOn: $viewModel.favorite) {
                Text("Pinned", bundle: .module).font(.body)
            }
            .padding(.horizontal, 16)
            .frame(minHeight: 52)

            Divider().padding(.leading, 16)

            HStack(alignment: .top, spacing: 12) {
                Text(viewModel.type == .secureNote ? "Content" : "Notes", bundle: .module)
                    .font(.body)
                    .frame(width: 84, alignment: .leading)
                    .padding(.top, 6)
                TextEditor(text: $viewModel.notes)
                    .scrollContentBackground(.hidden)
                    .privacySensitive()
                    .frame(minHeight: viewModel.type == .secureNote ? 180 : 80)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
        }
    }

    private func iosMoreOptionsCard(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel
        return iosGroupCard {
            DisclosureGroup(isExpanded: $showMoreOptions) {
                VStack(spacing: 0) {
                    Divider().padding(.leading, 16)
                    Toggle(isOn: $viewModel.reprompt) {
                        Text("Master Password Reprompt", bundle: .module).font(.body)
                    }
                    .padding(.horizontal, 16)
                    .frame(minHeight: 52)

                    ForEach($viewModel.fields) { $field in
                        Divider().padding(.leading, 16)
                        VStack(spacing: 8) {
                            HStack(spacing: 8) {
                                CustomFieldTypeMenu(selection: $field.type)
                                TextField("", text: $field.name, prompt: Text("Field Name", bundle: .module))
                                    .labelsHidden()
                                    .textFieldStyle(.plain)
                                Button(role: .destructive) { viewModel.removeCustomField(id: field.id) } label: {
                                    Image(systemName: "minus.circle.fill").foregroundStyle(.red)
                                }
                                .buttonStyle(.borderless)
                                .accessibilityLabel(Text("Remove Custom Field", bundle: .module))
                            }
                            HStack(spacing: 8) {
                                if field.type == .boolean {
                                    Toggle(isOn: Binding(
                                        get: { field.value.lowercased() == "true" },
                                        set: { field.value = $0 ? "true" : "false" }
                                    )) {
                                        Text("Checked", bundle: .module)
                                            .font(.subheadline)
                                            .foregroundStyle(.secondary)
                                    }
                                } else if field.type == .hidden {
                                    let isRevealed = revealedCustomFieldIDs.contains(field.id)
                                    Group {
                                        if isRevealed {
                                            TextField("", text: $field.value, prompt: Text("Value", bundle: .module))
                                                .textInputAutocapitalization(.never)
                                        } else {
                                            SecureField("", text: $field.value, prompt: Text("Value", bundle: .module))
                                        }
                                    }
                                    .labelsHidden()
                                    .textFieldStyle(.plain)
                                    .disablePasswordAutoFill()
                                    .autocorrectionDisabled()
                                    .privacySensitive()

                                    Button {
                                        if isRevealed {
                                            revealedCustomFieldIDs.remove(field.id)
                                        } else {
                                            revealedCustomFieldIDs.insert(field.id)
                                        }
                                    } label: {
                                        Image(systemName: isRevealed ? "eye.slash" : "eye")
                                            .foregroundStyle(.secondary)
                                    }
                                    .buttonStyle(.borderless)
                                    .accessibilityLabel(isRevealed ? Text("Hide value", bundle: .module) : Text("Show value", bundle: .module))
                                } else {
                                    TextField("", text: $field.value, prompt: Text("Value", bundle: .module))
                                        .labelsHidden()
                                        .textFieldStyle(.plain)
                                }
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 10)
                    }

                    Divider().padding(.leading, 16)
                    Button { viewModel.addCustomField() } label: {
                        HStack(spacing: 8) {
                            Image(systemName: "plus")
                            Text("Add Custom Field", bundle: .module)
                        }
                        .foregroundStyle(Color.accentColor)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 16)
                        .frame(minHeight: 48)
                    }
                    .buttonStyle(.plain)
                }
            } label: {
                Text("More Options", bundle: .module)
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 16)
                    .frame(minHeight: 48)
            }
            .padding(.trailing, 16)
        }
    }

    private func iosSectionTitle(_ key: LocalizedStringKey) -> some View {
        Text(key, bundle: .module)
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 16)
            .padding(.bottom, -10)
    }

    private func iosGroupCard<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)
        return VStack(spacing: 0) {
            content()
        }
        .background(VaultTokens.Colors.cardBackground, in: shape)
        .overlay {
            if contrast == .increased {
                shape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
            }
        }
    }

    private func iosFieldRow<Content: View>(_ labelKey: LocalizedStringKey, @ViewBuilder content: () -> Content) -> some View {
        HStack(spacing: 12) {
            Text(labelKey, bundle: .module)
                .font(.body)
                .frame(width: 108, alignment: .leading)
                .lineLimit(1)
                .minimumScaleFactor(0.85)
            content()
        }
        .padding(.horizontal, 16)
        .frame(minHeight: 52)
    }
    #endif

    // MARK: - macOS Fixed 600×614 Dialog Sheet (`Mac-Edit.dc.html`)

    #if os(macOS)
    private func macSheetBody(viewModel: ItemEditViewModel) -> some View {
        let cardShape = RoundedRectangle(cornerRadius: 10, style: .continuous)

        return VStack(spacing: 0) {
            HStack {
                Text(viewModel.isEditing ? "Edit Item" : "New Item", bundle: .module)
                    .font(.system(size: 16, weight: .bold))
                Spacer()
                if !viewModel.isEditing {
                    HStack(spacing: 8) {
                        Text("Type", bundle: .module)
                            .font(VaultTokens.Typography.macBody)
                            .foregroundStyle(.secondary)
                        Picker(
                            String(localized: "Type", bundle: .module),
                            selection: Binding(
                                get: { viewModel.type },
                                set: { requestTypeSwitch($0) }
                            )
                        ) {
                            ForEach(Self.orderedTypes, id: \.self) { t in
                                t.labelText.tag(t)
                            }
                        }
                        .labelsHidden()
                        .frame(width: 130)
                        .disabled(viewModel.isSaving)
                    }
                }
            }
            .padding(.horizontal, 20)
            .padding(.top, 18)
            .padding(.bottom, 12)

            if let bannerError = activeBannerError {
                ErrorBannerView(message: bannerError)
                    .padding(.horizontal, 20)
                    .padding(.bottom, 10)
            }

            ScrollView {
                VStack(spacing: 12) {
                    macPrimaryCard(viewModel: viewModel, cardShape: cardShape)
                    if viewModel.type == .identity {
                        macIdentityDetailsCard(viewModel: viewModel, cardShape: cardShape)
                    }
                    macNotesCard(viewModel: viewModel, cardShape: cardShape)
                    macCustomFieldsCard(viewModel: viewModel, cardShape: cardShape)
                }
                .disabled(viewModel.isSaving)
                .padding(.horizontal, 20)
                .padding(.bottom, 16)
            }

            Divider()

            HStack {
                Spacer()
                Button {
                    if viewModel.hasUnsavedChanges { activeAlert = .discardChanges } else { onCancel() }
                } label: {
                    Text("Cancel", bundle: .module)
                }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
                .controlSize(.large)
                .disabled(viewModel.isSaving)
                .keyboardShortcut(.cancelAction)

                Button { Task { await performSave() } } label: {
                    if viewModel.isSaving {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("Save", bundle: .module)
                    }
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .controlSize(.large)
                .disabled(viewModel.validationError != nil || viewModel.isSaving)
                .accessibilityLabel(saveAccessibilityLabel)
                .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 14)
        }
        .frame(width: 600, height: 614)
        .background(VaultTokens.Colors.groupedBackground)
    }

    private func macPrimaryCard(viewModel: ItemEditViewModel, cardShape: RoundedRectangle) -> some View {
        @Bindable var viewModel = viewModel
        return VStack(spacing: 0) {
            macFormRow("Name") {
                TextField("", text: $viewModel.name)
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .macPlaceholder(when: viewModel.name.isEmpty) {
                        Text("Required", bundle: .module).font(VaultTokens.Typography.macBody)
                    }
                    .focused($isNameFocused)
                    .accessibilityLabel(Text("Item name", bundle: .module))
            }
            Divider().padding(.horizontal, 12)
            macFormRow("Folder") {
                Picker(selection: $viewModel.folderID) {
                    Text("No Folder", bundle: .module).tag(String?.none)
                    ForEach(viewModel.store.folders) { folder in
                        Text(folder.name).tag(Optional(folder.id))
                    }
                } label: {
                    Text("Folder", bundle: .module)
                }
                .labelsHidden()
                .fixedSize()
                Spacer(minLength: 0)
            }

            if viewModel.type != .secureNote {
                Divider().padding(.horizontal, 12)
                switch viewModel.type {
                case .login:
                    macLoginFields(viewModel: viewModel)
                case .card:
                    macCardFields(viewModel: viewModel)
                case .identity:
                    macIdentityPrimaryFields(viewModel: viewModel)
                case .sshKey:
                    macSSHKeyFields(viewModel: viewModel)
                case .secureNote:
                    EmptyView()
                }
            }
        }
        .background(VaultTokens.Colors.cardBackground, in: cardShape)
        .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))
    }

    @ViewBuilder
    private func macLoginFields(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel
        macFormRow("Username") {
            TextField("", text: $viewModel.username)
                .labelsHidden()
                .textFieldStyle(.plain)
                .macPlaceholder(when: viewModel.username.isEmpty) {
                    Text("Username or email", bundle: .module).font(VaultTokens.Typography.macBody)
                }
                .accessibilityLabel(Text("Username", bundle: .module))
        }
        Divider().padding(.horizontal, 12)
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                Text("Password", bundle: .module)
                    .font(VaultTokens.Typography.macBody)
                    .foregroundStyle(.secondary)
                    .frame(width: 96, alignment: .leading)
                Group {
                    if showLoginPassword { TextField("", text: $viewModel.password).labelsHidden() }
                    else { SecureField("", text: $viewModel.password).labelsHidden() }
                }
                .textFieldStyle(.plain)
                .font(.system(size: 13, design: .monospaced))
                .macPlaceholder(when: viewModel.password.isEmpty) {
                    Text("Password", bundle: .module).font(VaultTokens.Typography.macBody)
                }
                .disablePasswordAutoFill()
                .autocorrectionDisabled()
                .privacySensitive()
                Button { showLoginPassword.toggle() } label: {
                    Image(systemName: showLoginPassword ? "eye.slash" : "eye")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .help(showLoginPassword ? Text("Hide password", bundle: .module) : Text("Show password", bundle: .module))
                .accessibilityLabel(showLoginPassword ? Text("Hide password", bundle: .module) : Text("Show password", bundle: .module))

                InlinePasswordGeneratorButton(hasExistingPassword: !viewModel.password.isEmpty) { generated in
                    viewModel.password = generated
                    showLoginPassword = true
                }
            }
            if !viewModel.password.isEmpty {
                let bits = PasswordGenerator.entropyBits(for: viewModel.password)
                let level = PasswordGenerator.strengthLevel(forEntropyBits: bits)
                PasswordStrengthBar(
                    segmentsFilled: level.filledSegments,
                    tint: level.strengthColor,
                    labelText: Text(level.strengthLabelKey, bundle: .module)
                )
                .padding(.leading, 106)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        Divider().padding(.horizontal, 12)
        macFormRow("Authenticator Key") {
            TextField("", text: $viewModel.totp)
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(.system(size: 13, design: .monospaced))
                .disablePasswordAutoFill()
                .autocorrectionDisabled()
                .privacySensitive()
                .macPlaceholder(when: viewModel.totp.isEmpty) {
                    Text("Base32 or otpauth://", bundle: .module).font(.system(size: 13, design: .monospaced))
                }
                .accessibilityLabel(Text("Authenticator Key", bundle: .module))
            Button {
                activeFileImportKind = .qrImage
                isFileImporterPresented = true
            } label: {
                Image(systemName: "qrcode")
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .help(Text("Import QR Image…", bundle: .module))
            .accessibilityLabel(Text("Import QR Image…", bundle: .module))
        }
        Divider().padding(.horizontal, 12)
        ForEach($viewModel.uris) { $uriRow in
            let isFirst = uriRow.id == viewModel.uris.first?.id
            if !isFirst { Divider().padding(.horizontal, 12) }
            macFormRow(isFirst ? "Website" : "Other Website") {
                TextField("", text: $uriRow.uri)
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .macPlaceholder(when: uriRow.uri.isEmpty) {
                        Text(verbatim: "https://").font(VaultTokens.Typography.macBody)
                    }
                    .accessibilityLabel(Text(isFirst ? "Website" : "Other Website", bundle: .module))
                URIMatchTypeMenu(selection: $uriRow.match)
                if isFirst {
                    Button { viewModel.addURI() } label: {
                        Image(systemName: "plus")
                    }
                    .buttonStyle(.plain)
                    .help(Text("Add Website", bundle: .module))
                    .accessibilityLabel(Text("Add Website", bundle: .module))
                } else {
                    Button(role: .destructive) { viewModel.removeURI(id: uriRow.id) } label: {
                        Image(systemName: "minus.circle")
                    }
                    .buttonStyle(.plain)
                    .help(Text("Remove Website", bundle: .module))
                    .accessibilityLabel(Text("Remove Website", bundle: .module))
                }
            }
        }
    }

    @ViewBuilder
    private func macCardFields(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel
        macFormRow("Cardholder Name") {
            TextField("", text: $viewModel.cardholderName)
                .labelsHidden()
                .textFieldStyle(.plain)
                .macPlaceholder(when: viewModel.cardholderName.isEmpty) {
                    Text("Name on card", bundle: .module).font(VaultTokens.Typography.macBody)
                }
        }
        Divider().padding(.horizontal, 12)
        macFormRow("Brand") {
            TextField("", text: $viewModel.cardBrand)
                .labelsHidden()
                .textFieldStyle(.plain)
                .macPlaceholder(when: viewModel.cardBrand.isEmpty) {
                    Text("Visa, Mastercard…", bundle: .module).font(VaultTokens.Typography.macBody)
                }
        }
        Divider().padding(.horizontal, 12)
        macFormRow("Card Number") {
            TextField("", text: $viewModel.cardNumber)
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(.system(size: 13, design: .monospaced))
                .macPlaceholder(when: viewModel.cardNumber.isEmpty) {
                    Text(verbatim: "•••• •••• •••• ••••").font(.system(size: 13, design: .monospaced))
                }
                .disablePasswordAutoFill()
                .autocorrectionDisabled()
                .privacySensitive()
        }
        Divider().padding(.horizontal, 12)
        macFormRow("Expiration") {
            HStack(spacing: 6) {
                TextField("", text: $viewModel.cardExpMonth)
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .macPlaceholder(when: viewModel.cardExpMonth.isEmpty) {
                        Text("MM", bundle: .module).font(VaultTokens.Typography.macBody)
                    }
                    .frame(width: 40)
                    .onChange(of: viewModel.cardExpMonth) { _, newValue in
                        let clamped = clampedASCIIDigits(newValue, maxLength: 2)
                        if clamped != newValue { viewModel.cardExpMonth = clamped }
                    }
                Text("/").foregroundStyle(.secondary)
                TextField("", text: $viewModel.cardExpYear)
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .macPlaceholder(when: viewModel.cardExpYear.isEmpty) {
                        Text("YYYY", bundle: .module).font(VaultTokens.Typography.macBody)
                    }
                    .frame(width: 60)
                    .onChange(of: viewModel.cardExpYear) { _, newValue in
                        let clamped = clampedASCIIDigits(newValue, maxLength: 4)
                        if clamped != newValue { viewModel.cardExpYear = clamped }
                    }
                Spacer()
            }
        }
        Divider().padding(.horizontal, 12)
        macFormRow("Security Code") {
            Group {
                if showCardCode { TextField("", text: $viewModel.cardCode).labelsHidden() }
                else { SecureField("", text: $viewModel.cardCode).labelsHidden() }
            }
            .textFieldStyle(.plain)
            .font(.system(size: 13, design: .monospaced))
            .macPlaceholder(when: viewModel.cardCode.isEmpty) {
                Text("CVV", bundle: .module).font(VaultTokens.Typography.macBody)
            }
            .disablePasswordAutoFill()
            .autocorrectionDisabled()
            .privacySensitive()
            Button { showCardCode.toggle() } label: {
                Image(systemName: showCardCode ? "eye.slash" : "eye")
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .help(showCardCode ? Text("Hide security code", bundle: .module) : Text("Show security code", bundle: .module))
            .accessibilityLabel(showCardCode ? Text("Hide security code", bundle: .module) : Text("Show security code", bundle: .module))
        }
    }

    @ViewBuilder
    private func macIdentityPrimaryFields(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel
        macFormRow("First Name") {
            TextField("", text: $viewModel.identityFirstName)
                .labelsHidden()
                .textFieldStyle(.plain)
                .macPlaceholder(when: viewModel.identityFirstName.isEmpty) {
                    Text("First Name", bundle: .module).font(VaultTokens.Typography.macBody)
                }
        }
        Divider().padding(.horizontal, 12)
        macFormRow("Last Name") {
            TextField("", text: $viewModel.identityLastName)
                .labelsHidden()
                .textFieldStyle(.plain)
                .macPlaceholder(when: viewModel.identityLastName.isEmpty) {
                    Text("Last Name", bundle: .module).font(VaultTokens.Typography.macBody)
                }
        }
        Divider().padding(.horizontal, 12)
        macFormRow("Company") {
            TextField("", text: $viewModel.identityCompany)
                .labelsHidden()
                .textFieldStyle(.plain)
                .macPlaceholder(when: viewModel.identityCompany.isEmpty) {
                    Text("Company", bundle: .module).font(VaultTokens.Typography.macBody)
                }
        }
        Divider().padding(.horizontal, 12)
        macFormRow("Email") {
            TextField("", text: $viewModel.identityEmail)
                .labelsHidden()
                .textFieldStyle(.plain)
                .macPlaceholder(when: viewModel.identityEmail.isEmpty) {
                    Text(verbatim: "name@example.com").font(VaultTokens.Typography.macBody)
                }
        }
        Divider().padding(.horizontal, 12)
        macFormRow("Phone") {
            TextField("", text: $viewModel.identityPhone)
                .labelsHidden()
                .textFieldStyle(.plain)
                .macPlaceholder(when: viewModel.identityPhone.isEmpty) {
                    Text("Phone", bundle: .module).font(VaultTokens.Typography.macBody)
                }
        }
    }

    private func macIdentityDetailsCard(viewModel: ItemEditViewModel, cardShape: RoundedRectangle) -> some View {
        @Bindable var viewModel = viewModel
        return VStack(spacing: 0) {
            DisclosureGroup(isExpanded: $showIdentityDetails) {
                VStack(spacing: 0) {
                    Divider().padding(.horizontal, 12)
                    macFormRow("Title") {
                        TextField("", text: $viewModel.identityTitle)
                            .labelsHidden().textFieldStyle(.plain)
                            .macPlaceholder(when: viewModel.identityTitle.isEmpty) {
                                Text("Mr, Ms, Dr…", bundle: .module).font(VaultTokens.Typography.macBody)
                            }
                    }
                    Divider().padding(.horizontal, 12)
                    macFormRow("Middle Name") {
                        TextField("", text: $viewModel.identityMiddleName)
                            .labelsHidden().textFieldStyle(.plain)
                            .macPlaceholder(when: viewModel.identityMiddleName.isEmpty) {
                                Text("Middle Name", bundle: .module).font(VaultTokens.Typography.macBody)
                            }
                    }
                    Divider().padding(.horizontal, 12)
                    macFormRow("Username") {
                        TextField("", text: $viewModel.identityUsername)
                            .labelsHidden().textFieldStyle(.plain)
                            .macPlaceholder(when: viewModel.identityUsername.isEmpty) {
                                Text("Username", bundle: .module).font(VaultTokens.Typography.macBody)
                            }
                    }
                    Divider().padding(.horizontal, 12)
                    macFormRow("Address 1") {
                        TextField("", text: $viewModel.identityAddress1)
                            .labelsHidden().textFieldStyle(.plain)
                            .macPlaceholder(when: viewModel.identityAddress1.isEmpty) {
                                Text("Street address", bundle: .module).font(VaultTokens.Typography.macBody)
                            }
                    }
                    Divider().padding(.horizontal, 12)
                    macFormRow("Address 2") {
                        TextField("", text: $viewModel.identityAddress2)
                            .labelsHidden().textFieldStyle(.plain)
                            .macPlaceholder(when: viewModel.identityAddress2.isEmpty) {
                                Text("Apt, suite, unit…", bundle: .module).font(VaultTokens.Typography.macBody)
                            }
                    }
                    Divider().padding(.horizontal, 12)
                    macFormRow("Address 3") {
                        TextField("", text: $viewModel.identityAddress3)
                            .labelsHidden().textFieldStyle(.plain)
                    }
                    Divider().padding(.horizontal, 12)
                    macFormRow("City") {
                        TextField("", text: $viewModel.identityCity)
                            .labelsHidden().textFieldStyle(.plain)
                            .macPlaceholder(when: viewModel.identityCity.isEmpty) {
                                Text("City", bundle: .module).font(VaultTokens.Typography.macBody)
                            }
                    }
                    Divider().padding(.horizontal, 12)
                    macFormRow("State") {
                        TextField("", text: $viewModel.identityState)
                            .labelsHidden().textFieldStyle(.plain)
                            .macPlaceholder(when: viewModel.identityState.isEmpty) {
                                Text("State / Province", bundle: .module).font(VaultTokens.Typography.macBody)
                            }
                    }
                    Divider().padding(.horizontal, 12)
                    macFormRow("Postal Code") {
                        TextField("", text: $viewModel.identityPostalCode)
                            .labelsHidden().textFieldStyle(.plain)
                            .macPlaceholder(when: viewModel.identityPostalCode.isEmpty) {
                                Text("Postal Code", bundle: .module).font(VaultTokens.Typography.macBody)
                            }
                    }
                    Divider().padding(.horizontal, 12)
                    macFormRow("Country") {
                        TextField("", text: $viewModel.identityCountry)
                            .labelsHidden().textFieldStyle(.plain)
                            .macPlaceholder(when: viewModel.identityCountry.isEmpty) {
                                Text("Country", bundle: .module).font(VaultTokens.Typography.macBody)
                            }
                    }
                    Divider().padding(.horizontal, 12)
                    macFormRow("SSN") {
                        TextField("", text: $viewModel.identitySSN)
                            .labelsHidden().textFieldStyle(.plain)
                            .macPlaceholder(when: viewModel.identitySSN.isEmpty) {
                                Text("SSN", bundle: .module).font(VaultTokens.Typography.macBody)
                            }
                            .disablePasswordAutoFill()
                            .autocorrectionDisabled()
                            .privacySensitive()
                    }
                    Divider().padding(.horizontal, 12)
                    macFormRow("Passport Number") {
                        TextField("", text: $viewModel.identityPassportNumber)
                            .labelsHidden().textFieldStyle(.plain)
                            .macPlaceholder(when: viewModel.identityPassportNumber.isEmpty) {
                                Text("Passport or ID number", bundle: .module).font(VaultTokens.Typography.macBody)
                            }
                            .disablePasswordAutoFill()
                            .autocorrectionDisabled()
                            .privacySensitive()
                    }
                    Divider().padding(.horizontal, 12)
                    macFormRow("License Number") {
                        TextField("", text: $viewModel.identityLicenseNumber)
                            .labelsHidden().textFieldStyle(.plain)
                            .macPlaceholder(when: viewModel.identityLicenseNumber.isEmpty) {
                                Text("License Number", bundle: .module).font(VaultTokens.Typography.macBody)
                            }
                            .disablePasswordAutoFill()
                            .autocorrectionDisabled()
                            .privacySensitive()
                    }
                }
            } label: {
                Text("Address & Identification", bundle: .module)
                    .font(VaultTokens.Typography.macBody)
                    .foregroundStyle(.secondary)
                    .frame(minHeight: 38)
            }
            .padding(.horizontal, 12)
        }
        .background(VaultTokens.Colors.cardBackground, in: cardShape)
        .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))
    }

    @ViewBuilder
    private func macSSHKeyFields(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel
        HStack(spacing: 8) {
            Button {
                requestGenerateSSHKey()
            } label: {
                Label { Text("Generate Ed25519 Key", bundle: .module) } icon: { Image(systemName: "key.fill") }
                    .font(.system(size: 12))
            }
            .buttonStyle(.bordered)
            .buttonBorderShape(.capsule)
            .controlSize(.small)

            Button {
                activeFileImportKind = .sshKey
                isFileImporterPresented = true
            } label: {
                Label { Text("Import Key…", bundle: .module) } icon: { Image(systemName: "square.and.arrow.down") }
                    .font(.system(size: 12))
            }
            .buttonStyle(.bordered)
            .buttonBorderShape(.capsule)
            .controlSize(.small)

            Spacer()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        Divider().padding(.horizontal, 12)
        HStack(alignment: .top, spacing: 10) {
            Text("Private Key", bundle: .module)
                .font(VaultTokens.Typography.macBody)
                .foregroundStyle(.secondary)
                .frame(width: 96, alignment: .leading)
                .padding(.top, 4)
            TextEditor(text: $viewModel.sshPrivateKey)
                .scrollContentBackground(.hidden)
                .font(.system(size: 13, design: .monospaced))
                .macPlaceholder(when: viewModel.sshPrivateKey.isEmpty, alignment: .topLeading) {
                    Text(verbatim: "-----BEGIN OPENSSH PRIVATE KEY-----")
                        .font(.system(size: 12, design: .monospaced))
                        .padding(.top, 1)
                        .padding(.leading, 4)
                }
                .disablePasswordAutoFill()
                .autocorrectionDisabled()
                .privacySensitive()
                .frame(minHeight: 72)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        Divider().padding(.horizontal, 12)
        macFormRow("Public Key") {
            TextField("", text: $viewModel.sshPublicKey)
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(.system(size: 13, design: .monospaced))
                .macPlaceholder(when: viewModel.sshPublicKey.isEmpty) {
                    Text(verbatim: "ssh-ed25519 AAAA…").font(.system(size: 13, design: .monospaced))
                }
                .autocorrectionDisabled()
        }
        Divider().padding(.horizontal, 12)
        macFormRow("Fingerprint") {
            TextField("", text: $viewModel.sshKeyFingerprint)
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(.system(size: 13, design: .monospaced))
                .macPlaceholder(when: viewModel.sshKeyFingerprint.isEmpty) {
                    Text(verbatim: "SHA256:…").font(.system(size: 13, design: .monospaced))
                }
                .autocorrectionDisabled()
        }
    }

    private func macNotesCard(viewModel: ItemEditViewModel, cardShape: RoundedRectangle) -> some View {
        @Bindable var viewModel = viewModel
        return VStack(spacing: 0) {
            HStack {
                Toggle(isOn: $viewModel.favorite) {
                    Text("Pinned", bundle: .module).font(VaultTokens.Typography.macBody)
                }
                .toggleStyle(.checkbox)
                Spacer()
                Toggle(isOn: $viewModel.reprompt) {
                    Text("Master Password Reprompt", bundle: .module).font(VaultTokens.Typography.macBody)
                }
                .toggleStyle(.checkbox)
            }
            .padding(.horizontal, 12)
            .frame(minHeight: 38)

            Divider().padding(.horizontal, 12)

            HStack(alignment: .top, spacing: 10) {
                Text(viewModel.type == .secureNote ? "Content" : "Notes", bundle: .module)
                    .font(VaultTokens.Typography.macBody)
                    .foregroundStyle(.secondary)
                    .frame(width: 96, alignment: .leading)
                    .padding(.top, 4)
                TextEditor(text: $viewModel.notes)
                    .scrollContentBackground(.hidden)
                    .font(VaultTokens.Typography.macBody)
                    .privacySensitive()
                    .frame(minHeight: viewModel.type == .secureNote ? 260 : 96)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
        }
        .background(VaultTokens.Colors.cardBackground, in: cardShape)
        .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))
    }

    private func macCustomFieldsCard(viewModel: ItemEditViewModel, cardShape: RoundedRectangle) -> some View {
        @Bindable var viewModel = viewModel
        return VStack(spacing: 0) {
            HStack {
                Text("Custom Fields", bundle: .module)
                    .font(VaultTokens.Typography.macBodySemibold)
                    .foregroundStyle(.secondary)
                Spacer()
                Button { viewModel.addCustomField() } label: {
                    Label { Text("Add Custom Field", bundle: .module) } icon: { Image(systemName: "plus") }
                        .font(.system(size: 12))
                }
                .buttonStyle(.plain)
                .foregroundStyle(Color.accentColor)
            }
            .padding(.horizontal, 12)
            .frame(minHeight: 38)

            ForEach($viewModel.fields) { $field in
                Divider().padding(.horizontal, 12)
                HStack(spacing: 8) {
                    CustomFieldTypeMenu(selection: $field.type)

                    TextField("", text: $field.name)
                        .labelsHidden()
                        .textFieldStyle(.plain)
                        .font(VaultTokens.Typography.macBody)
                        .macPlaceholder(when: field.name.isEmpty) {
                            Text("Field Name", bundle: .module).font(VaultTokens.Typography.macBody)
                        }
                        .frame(width: 120)

                    if field.type == .boolean {
                        Toggle(isOn: Binding(
                            get: { field.value.lowercased() == "true" },
                            set: { field.value = $0 ? "true" : "false" }
                        )) {
                            Text("Checked", bundle: .module)
                                .font(VaultTokens.Typography.macBody)
                                .foregroundStyle(.secondary)
                        }
                        .toggleStyle(.checkbox)
                        Spacer(minLength: 0)
                    } else if field.type == .hidden {
                        let isRevealed = revealedCustomFieldIDs.contains(field.id)
                        Group {
                            if isRevealed { TextField("", text: $field.value).labelsHidden() }
                            else { SecureField("", text: $field.value).labelsHidden() }
                        }
                        .textFieldStyle(.plain)
                        .font(.system(size: 13, design: .monospaced))
                        .macPlaceholder(when: field.value.isEmpty) {
                            Text("Value", bundle: .module).font(VaultTokens.Typography.macBody)
                        }
                        .disablePasswordAutoFill()
                        .autocorrectionDisabled()
                        .privacySensitive()

                        Button {
                            if isRevealed {
                                revealedCustomFieldIDs.remove(field.id)
                            } else {
                                revealedCustomFieldIDs.insert(field.id)
                            }
                        } label: {
                            Image(systemName: isRevealed ? "eye.slash" : "eye")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .help(isRevealed ? Text("Hide value", bundle: .module) : Text("Show value", bundle: .module))
                        .accessibilityLabel(isRevealed ? Text("Hide value", bundle: .module) : Text("Show value", bundle: .module))
                    } else {
                        TextField("", text: $field.value)
                            .labelsHidden()
                            .textFieldStyle(.plain)
                            .font(VaultTokens.Typography.macBody)
                            .macPlaceholder(when: field.value.isEmpty) {
                                Text("Value", bundle: .module).font(VaultTokens.Typography.macBody)
                            }
                    }

                    Button(role: .destructive) { viewModel.removeCustomField(id: field.id) } label: {
                        Image(systemName: "minus.circle")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .help(Text("Remove Custom Field", bundle: .module))
                    .accessibilityLabel(Text("Remove Custom Field", bundle: .module))
                }
                .padding(.horizontal, 12)
                .frame(minHeight: 38)
            }
        }
        .background(VaultTokens.Colors.cardBackground, in: cardShape)
        .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))
    }

    private func macFormRow<Content: View>(_ labelKey: LocalizedStringKey, @ViewBuilder content: () -> Content) -> some View {
        HStack(spacing: 10) {
            Text(labelKey, bundle: .module)
                .font(VaultTokens.Typography.macBody)
                .foregroundStyle(.secondary)
                .frame(width: 96, alignment: .leading)
                .lineLimit(1)
            content()
        }
        .padding(.horizontal, 12)
        .frame(minHeight: 38)
    }
    #endif

    // MARK: - Helpers

    private var hasExtraIdentityContent: Bool {
        let fields = [
            viewModel.identityTitle,
            viewModel.identityMiddleName,
            viewModel.identityUsername,
            viewModel.identityAddress1,
            viewModel.identityAddress2,
            viewModel.identityAddress3,
            viewModel.identityCity,
            viewModel.identityState,
            viewModel.identityPostalCode,
            viewModel.identityCountry,
            viewModel.identitySSN,
            viewModel.identityPassportNumber,
            viewModel.identityLicenseNumber,
        ]
        return fields.contains { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    }

    private var sheetTitle: Text {
        if viewModel.isEditing { return Text("Edit Item", bundle: .module) }
        return Text("New Item", bundle: .module)
    }

    private var activeBannerError: String? {
        viewModel.errorMessage ?? visibleValidationMessage ?? importErrorMessage
    }

    private var visibleValidationMessage: String? {
        guard let validation = viewModel.validationError else { return nil }
        switch validation {
        case .emptyName:
            return viewModel.hasUnsavedChanges ? validation.localizedDescription : nil
        case .invalidTOTPSeed, .invalidCardExpiration, .incompleteSSHKey:
            return validation.localizedDescription
        }
    }

    private var saveAccessibilityLabel: Text {
        if let validation = viewModel.validationError {
            switch validation {
            case .emptyName:
                return Text("Save (enter a name first)", bundle: .module)
            case .invalidTOTPSeed:
                return Text("Save (invalid authenticator key)", bundle: .module)
            case .invalidCardExpiration:
                return Text("Save (invalid expiration date)", bundle: .module)
            case .incompleteSSHKey:
                return Text("Save (enter both private and public keys)", bundle: .module)
            }
        }
        return Text("Save", bundle: .module)
    }

    private func alertTitle(_ alert: SheetAlert) -> Text {
        switch alert {
        case .discardChanges: Text("Discard Changes?", bundle: .module)
        case .replaceSSHKey: Text("Replace SSH Key?", bundle: .module)
        case .switchType: Text("Switch Item Type?", bundle: .module)
        }
    }

    private func requestTypeSwitch(_ newType: CipherType) {
        guard !viewModel.isEditing, newType != viewModel.type else { return }
        if viewModel.hasTypeSpecificContent {
            activeAlert = .switchType(newType)
        } else {
            applyTypeSwitch(newType)
        }
    }

    private func applyTypeSwitch(_ newType: CipherType) {
        importErrorMessage = nil
        viewModel.setType(newType)
        if newType == .login && viewModel.uris.isEmpty {
            viewModel.uris.append(.init(uri: ""))
        }
    }

    private func requestGenerateSSHKey() {
        let hasExisting = !viewModel.sshPrivateKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !viewModel.sshPublicKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        if hasExisting {
            activeAlert = .replaceSSHKey
        } else {
            viewModel.generateEd25519SSHKey()
        }
    }

    private func handleFileImport(_ result: Result<URL, Error>, kind: FileImportKind) {
        importErrorMessage = nil
        switch result {
        case .success(let url):
            switch kind {
            case .qrImage:
                Task {
                    do {
                        let maxBytes = Self.maxQRImageBytes
                        let uri = try await Task.detached(priority: .userInitiated) {
                            let data = try VaultBoundedFileReader.readRegularFile(at: url, maxBytes: maxBytes)
                            return try TOTPQRCodeDecoder.decodeOTPURI(from: data)
                        }.value
                        try viewModel.applyScannedTOTP(uri)
                    } catch {
                        importErrorMessage = VaultCoreError.map(error).localizedDescription
                    }
                }
            case .sshKey:
                Task {
                    do {
                        let maxBytes = Self.maxSSHKeyBytes
                        let text = try await Task.detached(priority: .userInitiated) {
                            let data = try VaultBoundedFileReader.readRegularFile(at: url, maxBytes: maxBytes)
                            guard let decoded = String(data: data, encoding: .utf8) else {
                                throw VaultCoreError.invalidInput(
                                    String(localized: "The selected file is not a valid UTF-8 SSH key.", bundle: .module)
                                )
                            }
                            return decoded
                        }.value
                        if isAuthorizedSSHPublicKey(text) {
                            viewModel.sshPublicKey = text.trimmingCharacters(in: .whitespacesAndNewlines)
                        } else {
                            viewModel.sshPrivateKey = text
                        }
                    } catch {
                        importErrorMessage = VaultCoreError.map(error).localizedDescription
                    }
                }
            }
        case .failure(let error):
            importErrorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    private func resetRevealedSecrets() {
        showLoginPassword = false
        showCardCode = false
        revealedCustomFieldIDs.removeAll()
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
