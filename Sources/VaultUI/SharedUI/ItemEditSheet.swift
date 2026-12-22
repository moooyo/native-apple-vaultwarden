import SwiftUI
import UniformTypeIdentifiers
import VaultBase
import VaultCore

/// Cross-platform New / Edit Item sheet aligned with `iPhone-NewItem`, `iPad-NewItem`, and `Mac-Edit`.
public struct ItemEditSheet: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    private let viewModel: ItemEditViewModel
    private let onSaved: (PlaintextCipher) -> Void
    private let onCancel: () -> Void

    @State private var showLoginPassword = false
    @State private var showCardCode = false
    @State private var isConfirmingDiscard = false
    #if !os(macOS)
    @State private var showMoreOptions = false
    @State private var revealedCustomFieldIDs: Set<UUID> = []
    @State private var isImportingQRImage = false
    @State private var isScanningQRCamera = false
    @State private var qrScanErrorMessage: String?
    private static let maxQRImageBytes = 16 * 1024 * 1024
    #endif
    @State private var saveSuccessTrigger = 0
    @State private var saveErrorTrigger = 0
    @FocusState private var isNameFocused: Bool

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
        .alert(Text("Discard Changes?", bundle: .module), isPresented: $isConfirmingDiscard) {
            Button(role: .cancel) {} label: { Text("Keep Editing", bundle: .module) }
            Button(role: .destructive, action: onCancel) { Text("Discard Changes", bundle: .module) }
        }
        #if !os(macOS)
        .fileImporter(isPresented: $isImportingQRImage, allowedContentTypes: [.image]) { result in
            qrScanErrorMessage = nil
            switch result {
            case .success(let url):
                Task {
                    do {
                        let maxBytes = Self.maxQRImageBytes
                        let uri = try await Task.detached(priority: .userInitiated) {
                            let data = try VaultBoundedFileReader.readRegularFile(at: url, maxBytes: maxBytes)
                            return try TOTPQRCodeDecoder.decodeOTPURI(from: data)
                        }.value
                        try viewModel.applyScannedTOTP(uri)
                    } catch {
                        qrScanErrorMessage = VaultCoreError.map(error).localizedDescription
                    }
                }
            case .failure(let error):
                qrScanErrorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
        #endif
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
        .onChange(of: scenePhase) { _, phase in
            if phase == .background {
                resetRevealedSecrets()
            }
        }
        .onAppear {
            if viewModel.type == .login && viewModel.uris.isEmpty {
                viewModel.uris.append(.init(uri: ""))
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
        @Bindable var viewModel = viewModel
        return NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if let error = viewModel.errorMessage {
                        ErrorBannerView(message: error)
                    } else if let validationMessage = visibleValidationMessage {
                        ErrorBannerView(message: validationMessage)
                    }

                    // 5-item horizontal icon-tile type picker strip
                    if !viewModel.isEditing {
                        HStack(spacing: 8) {
                            ForEach(Self.orderedTypes, id: \.self) { t in
                                let selected = viewModel.type == t
                                Button {
                                    viewModel.type = t
                                    if t == .login && viewModel.uris.isEmpty {
                                        viewModel.uris.append(.init(uri: ""))
                                    }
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

                    // Name & Folder group (no "General" header)
                    iosGroupCard {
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
                            let currentFolderName = viewModel.folderID.flatMap { id in
                                viewModel.store.folders.first(where: { $0.id == id })?.name
                            } ?? String(localized: "No Folder", bundle: .module)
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

                    // Type-specific fields
                    switch viewModel.type {
                    case .login:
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
                                            TextField("", text: $viewModel.password)
                                                .textInputAutocapitalization(.never)
                                        } else {
                                            SecureField("", text: $viewModel.password)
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
                                    }
                                    .buttonStyle(.plain)

                                    Button { viewModel.generateStrongPassword() } label: {
                                        Image(systemName: "sparkles")
                                            .foregroundStyle(Color.accentColor)
                                    }
                                    .buttonStyle(.borderless)
                                    .accessibilityLabel(Text("Generate password", bundle: .module))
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
                                TextField("", text: $viewModel.totp, prompt: Text("Authenticator key", bundle: .module))
                                    .labelsHidden()
                                    .textFieldStyle(.plain)
                                    .font(.system(.body, design: .monospaced))
                                    .textInputAutocapitalization(.never)
                                    .disablePasswordAutoFill()
                                    .autocorrectionDisabled()
                                    .privacySensitive()
                                Menu {
                                    Button { isScanningQRCamera = true } label: {
                                        Label { Text("Scan QR Code", bundle: .module) } icon: { Image(systemName: "qrcode.viewfinder") }
                                    }
                                    Button { isImportingQRImage = true } label: {
                                        Label { Text("Import QR Image…", bundle: .module) } icon: { Image(systemName: "photo") }
                                    }
                                } label: {
                                    Image(systemName: "qrcode")
                                        .foregroundStyle(Color.accentColor)
                                }
                            }
                        }

                        if let qrError = qrScanErrorMessage {
                            ErrorBannerView(message: qrError)
                        }

                        iosSectionTitle("Website")
                        iosGroupCard {
                            ForEach($viewModel.uris) { $uriRow in
                                if uriRow.id != viewModel.uris.first?.id { Divider().padding(.leading, 16) }
                                HStack(spacing: 12) {
                                    TextField("", text: $uriRow.uri, prompt: Text(verbatim: "https://example.com"))
                                        .labelsHidden()
                                        .textFieldStyle(.plain)
                                        .textInputAutocapitalization(.never)
                                        .keyboardType(.URL)
                                        .autocorrectionDisabled()
                                    if viewModel.uris.count > 1 {
                                        Button(role: .destructive) { viewModel.removeURI(id: uriRow.id) } label: {
                                            Image(systemName: "minus.circle.fill")
                                                .foregroundStyle(.red)
                                        }
                                        .buttonStyle(.borderless)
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

                    case .card:
                        iosSectionTitle("Card")
                        iosGroupCard {
                            iosFieldRow("Cardholder Name") {
                                TextField("", text: $viewModel.cardholderName).textFieldStyle(.plain)
                            }
                            Divider().padding(.leading, 16)
                            iosFieldRow("Card Number") {
                                TextField("", text: $viewModel.cardNumber)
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
                                    Text("/").foregroundStyle(.secondary)
                                    TextField("", text: $viewModel.cardExpYear, prompt: Text("YYYY", bundle: .module))
                                        .labelsHidden()
                                        .textFieldStyle(.plain)
                                        .keyboardType(.numberPad)
                                        .frame(width: 68)
                                    Spacer(minLength: 0)
                                }
                            }
                            Divider().padding(.leading, 16)
                            iosFieldRow("Security Code") {
                                Group {
                                    if showCardCode { TextField("", text: $viewModel.cardCode) }
                                    else { SecureField("", text: $viewModel.cardCode) }
                                }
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
                            }
                        }

                    case .identity:
                        iosSectionTitle("Name & Contact")
                        iosGroupCard {
                            iosFieldRow("First Name") { TextField("", text: $viewModel.identityFirstName).textFieldStyle(.plain) }
                            Divider().padding(.leading, 16)
                            iosFieldRow("Last Name") { TextField("", text: $viewModel.identityLastName).textFieldStyle(.plain) }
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
                        }

                    case .sshKey:
                        iosSectionTitle("SSH Key")
                        iosGroupCard {
                            HStack(alignment: .top, spacing: 12) {
                                Text("Private Key", bundle: .module)
                                    .font(.body)
                                    .frame(width: 108, alignment: .leading)
                                    .lineLimit(1)
                                    .minimumScaleFactor(0.85)
                                    .padding(.top, 2)
                                TextField("", text: $viewModel.sshPrivateKey, axis: .vertical)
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
                                TextField("", text: $viewModel.sshPublicKey)
                                    .textFieldStyle(.plain)
                                    .font(.system(.body, design: .monospaced))
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                            }
                            Divider().padding(.leading, 16)
                            iosFieldRow("Fingerprint") {
                                TextField("", text: $viewModel.sshKeyFingerprint)
                                    .textFieldStyle(.plain)
                                    .font(.system(.body, design: .monospaced))
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                            }
                        }

                    case .secureNote:
                        EmptyView()
                    }

                    // Bottom group: Pinned + Notes/Content
                    iosGroupCard {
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
                                .frame(minHeight: 80)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 10)
                    }

                    // Expandable More Options (preserves Reprompt, Custom Fields, extra Identity fields)
                    iosGroupCard {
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
                                    HStack(spacing: 8) {
                                        TextField("", text: $field.name, prompt: Text("Field Name", bundle: .module))
                                            .labelsHidden()
                                            .textFieldStyle(.plain)
                                            .frame(width: 100)
                                        if field.type == .hidden {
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
                                        Button(role: .destructive) { viewModel.removeCustomField(id: field.id) } label: {
                                            Image(systemName: "minus.circle.fill").foregroundStyle(.red)
                                        }
                                        .buttonStyle(.borderless)
                                    }
                                    .padding(.horizontal, 16)
                                    .frame(minHeight: 48)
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
                .padding(.horizontal, 16)
                .padding(.top, 12)
                .padding(.bottom, 32)
            }
            .background(VaultTokens.Colors.groupedBackground)
            .navigationTitle(sheetTitle)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        if viewModel.hasUnsavedChanges { isConfirmingDiscard = true } else { onCancel() }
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
        @Bindable var viewModel = viewModel
        let cardShape = RoundedRectangle(cornerRadius: 10, style: .continuous)

        return VStack(spacing: 0) {
            // Top bar: "New Item" + right-aligned Type popup
            HStack {
                Text(viewModel.isEditing ? "Edit Item" : "New Item", bundle: .module)
                    .font(.system(size: 16, weight: .bold))
                Spacer()
                if !viewModel.isEditing {
                    HStack(spacing: 8) {
                        Text("Type", bundle: .module)
                            .font(VaultTokens.Typography.macBody)
                            .foregroundStyle(.secondary)
                        Picker(String(localized: "Type", bundle: .module), selection: $viewModel.type) {
                            ForEach(Self.orderedTypes, id: \.self) { t in
                                t.labelText.tag(t)
                            }
                        }
                        .labelsHidden()
                        .frame(width: 130)
                        .onChange(of: viewModel.type) { _, newType in
                            if newType == .login && viewModel.uris.isEmpty {
                                viewModel.addURI()
                            }
                        }
                    }
                }
            }
            .padding(.horizontal, 20)
            .padding(.top, 18)
            .padding(.bottom, 14)

            ScrollView {
                VStack(spacing: 12) {
                    if let error = viewModel.errorMessage {
                        ErrorBannerView(message: error)
                    } else if let validationMessage = visibleValidationMessage {
                        ErrorBannerView(message: validationMessage)
                    }

                    // Primary card: Name, Folder, and type-specific fields in ONE grouped card (`Mac-Edit.dc.html:39-75`)
                    VStack(spacing: 0) {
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
                        Divider().padding(.leading, 12)
                        macFormRow("Folder") {
                            Spacer(minLength: 0)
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
                        }

                        if viewModel.type != .secureNote {
                            Divider().padding(.leading, 12)
                            switch viewModel.type {
                            case .login:
                                macFormRow("Username") {
                                    TextField("", text: $viewModel.username)
                                        .labelsHidden()
                                        .textFieldStyle(.plain)
                                        .macPlaceholder(when: viewModel.username.isEmpty) {
                                            Text("Username or email", bundle: .module).font(VaultTokens.Typography.macBody)
                                        }
                                        .accessibilityLabel(Text("Username", bundle: .module))
                                }
                                Divider().padding(.leading, 12)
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
                                        .disablePasswordAutoFill()
                                        .autocorrectionDisabled()
                                        .privacySensitive()
                                        Button { showLoginPassword.toggle() } label: {
                                            Image(systemName: showLoginPassword ? "eye.slash" : "eye")
                                                .foregroundStyle(.secondary)
                                        }
                                        .buttonStyle(.plain)
                                        Button { viewModel.generateStrongPassword() } label: {
                                            Label { Text("Generate", bundle: .module) } icon: { Image(systemName: "sparkles") }
                                                .font(.system(size: 12))
                                        }
                                        .buttonStyle(.bordered)
                                        .buttonBorderShape(.capsule)
                                        .controlSize(.small)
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
                                Divider().padding(.leading, 12)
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
                                }
                                Divider().padding(.leading, 12)
                                ForEach($viewModel.uris) { $uriRow in
                                    let isFirst = uriRow.id == viewModel.uris.first?.id
                                    if !isFirst { Divider().padding(.leading, 12) }
                                    macFormRow(isFirst ? "Website" : "Other Website") {
                                        TextField("", text: $uriRow.uri)
                                            .labelsHidden()
                                            .textFieldStyle(.plain)
                                            .macPlaceholder(when: uriRow.uri.isEmpty) {
                                                Text(verbatim: "https://").font(VaultTokens.Typography.macBody)
                                            }
                                            .accessibilityLabel(Text(isFirst ? "Website" : "Other Website", bundle: .module))
                                        if isFirst {
                                            Button { viewModel.addURI() } label: {
                                                Image(systemName: "plus")
                                            }
                                            .buttonStyle(.plain)
                                            .accessibilityLabel(Text("Add Website", bundle: .module))
                                        } else {
                                            Button(role: .destructive) { viewModel.removeURI(id: uriRow.id) } label: {
                                                Image(systemName: "minus.circle")
                                            }
                                            .buttonStyle(.plain)
                                        }
                                    }
                                }

                        case .card:
                            macFormRow("Cardholder Name") { TextField("", text: $viewModel.cardholderName).labelsHidden().textFieldStyle(.plain) }
                            Divider().padding(.leading, 12)
                            macFormRow("Brand") { TextField("", text: $viewModel.cardBrand).labelsHidden().textFieldStyle(.plain) }
                            Divider().padding(.leading, 12)
                            macFormRow("Card Number") {
                                TextField("", text: $viewModel.cardNumber)
                                    .labelsHidden()
                                    .textFieldStyle(.plain)
                                    .font(.system(size: 13, design: .monospaced))
                                    .disablePasswordAutoFill()
                                    .autocorrectionDisabled()
                                    .privacySensitive()
                            }
                            Divider().padding(.leading, 12)
                            macFormRow("Expiration") {
                                HStack(spacing: 6) {
                                    TextField("", text: $viewModel.cardExpMonth)
                                        .labelsHidden()
                                        .textFieldStyle(.plain)
                                        .macPlaceholder(when: viewModel.cardExpMonth.isEmpty) {
                                            Text("MM", bundle: .module).font(VaultTokens.Typography.macBody)
                                        }
                                        .frame(width: 28)
                                    Text("/").foregroundStyle(.secondary)
                                    TextField("", text: $viewModel.cardExpYear)
                                        .labelsHidden()
                                        .textFieldStyle(.plain)
                                        .macPlaceholder(when: viewModel.cardExpYear.isEmpty) {
                                            Text("YYYY", bundle: .module).font(VaultTokens.Typography.macBody)
                                        }
                                        .frame(width: 60)
                                    Spacer()
                                }
                            }
                            Divider().padding(.leading, 12)
                            macFormRow("Security Code") {
                                Group {
                                    if showCardCode { TextField("", text: $viewModel.cardCode).labelsHidden() }
                                    else { SecureField("", text: $viewModel.cardCode).labelsHidden() }
                                }
                                .textFieldStyle(.plain)
                                .font(.system(size: 13, design: .monospaced))
                                .disablePasswordAutoFill()
                                .autocorrectionDisabled()
                                .privacySensitive()
                                Button { showCardCode.toggle() } label: {
                                    Image(systemName: showCardCode ? "eye.slash" : "eye")
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                            }

                        case .identity:
                            macFormRow("First Name") { TextField("", text: $viewModel.identityFirstName).labelsHidden().textFieldStyle(.plain) }
                            Divider().padding(.leading, 12)
                            macFormRow("Last Name") { TextField("", text: $viewModel.identityLastName).labelsHidden().textFieldStyle(.plain) }
                            Divider().padding(.leading, 12)
                            macFormRow("Company") { TextField("", text: $viewModel.identityCompany).labelsHidden().textFieldStyle(.plain) }
                            Divider().padding(.leading, 12)
                            macFormRow("Passport Number") {
                                TextField("", text: $viewModel.identityPassportNumber)
                                    .labelsHidden()
                                    .textFieldStyle(.plain)
                                    .disablePasswordAutoFill()
                                    .autocorrectionDisabled()
                                    .privacySensitive()
                            }
                            Divider().padding(.leading, 12)
                            macFormRow("Email") { TextField("", text: $viewModel.identityEmail).labelsHidden().textFieldStyle(.plain) }
                            Divider().padding(.leading, 12)
                            macFormRow("Country") { TextField("", text: $viewModel.identityCountry).labelsHidden().textFieldStyle(.plain) }

                        case .sshKey:
                            HStack(alignment: .top, spacing: 10) {
                                Text("Private Key", bundle: .module)
                                    .font(VaultTokens.Typography.macBody)
                                    .foregroundStyle(.secondary)
                                    .frame(width: 96, alignment: .leading)
                                    .padding(.top, 4)
                                TextEditor(text: $viewModel.sshPrivateKey)
                                    .scrollContentBackground(.hidden)
                                    .font(.system(size: 13, design: .monospaced))
                                    .disablePasswordAutoFill()
                                    .autocorrectionDisabled()
                                    .privacySensitive()
                                    .frame(minHeight: 72)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                            Divider().padding(.leading, 12)
                            macFormRow("Public Key") {
                                TextField("", text: $viewModel.sshPublicKey)
                                    .labelsHidden()
                                    .textFieldStyle(.plain)
                                    .font(.system(size: 13, design: .monospaced))
                                    .autocorrectionDisabled()
                            }
                            Divider().padding(.leading, 12)
                            macFormRow("Fingerprint") {
                                TextField("", text: $viewModel.sshKeyFingerprint)
                                    .labelsHidden()
                                    .textFieldStyle(.plain)
                                    .font(.system(size: 13, design: .monospaced))
                                    .autocorrectionDisabled()
                            }

                        case .secureNote:
                            EmptyView()
                        }
                        }
                    }
                    .background(VaultTokens.Colors.cardBackground, in: cardShape)
                    .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))

                    // Pinned + Notes/Content
                    VStack(spacing: 0) {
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

                        Divider().padding(.leading, 12)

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
                                .frame(minHeight: 96)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                    }
                    .background(VaultTokens.Colors.cardBackground, in: cardShape)
                    .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))
                }
                .padding(.horizontal, 20)
                .padding(.bottom, 16)
            }

            Divider()

            HStack {
                Spacer()
                Button {
                    if viewModel.hasUnsavedChanges { isConfirmingDiscard = true } else { onCancel() }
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

    private var sheetTitle: Text {
        if viewModel.isEditing { return Text("Edit Item", bundle: .module) }
        return Text("New Item", bundle: .module)
    }

    private var visibleValidationMessage: String? {
        guard let validation = viewModel.validationError else { return nil }
        switch validation {
        case .emptyName:
            return viewModel.hasUnsavedChanges ? validation.localizedDescription : nil
        case .invalidTOTPSeed, .incompleteSSHKey:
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
            case .incompleteSSHKey:
                return Text("Save (enter both private and public keys)", bundle: .module)
            }
        }
        return Text("Save", bundle: .module)
    }

    private func resetRevealedSecrets() {
        showLoginPassword = false
        showCardCode = false
        #if !os(macOS)
        revealedCustomFieldIDs.removeAll()
        #endif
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
