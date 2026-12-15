import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// Unified cross-platform cipher editor supporting all 5 Bitwarden cipher types,
/// login URIs, TOTP seed validation, SSH key completeness validation, custom fields,
/// folder assignment, favorite, and master-password reprompt.
public struct ItemEditSheet: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.locale) private var locale
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.platformBridge) private var platformBridge
    #if os(macOS)
    @Environment(\.controlActiveState) private var controlActiveState
    #endif
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    private let viewModel: ItemEditViewModel
    private let accountID: String
    private let folders: [FolderSummary]
    private let organizations: [OrganizationSummary]
    private let collections: [CollectionSummary]
    private let onSaved: (CipherSummary) -> Void
    private let onCancel: () -> Void

    @State private var showLoginPassword = false
    @State private var showCardCode = false
    @State private var hasEditedName = false
    @State private var hasAttemptedSave = false
    @State private var isPresentingRepromptForSave = false
    @State private var isConfirmingDiscard = false
    @State private var isScanningTOTPQR = false
    @State private var qrScanErrorMessage: String?
    @State private var qrScanTask: Task<Void, Never>?
    @State private var initialFormSignature: String = ""
    @State private var typeChangeHapticTrigger = 0
    @State private var saveSuccessHapticTrigger = 0
    @State private var saveErrorHapticTrigger = 0
    @FocusState private var isNameFieldFocused: Bool
    @FocusState private var isLoginPasswordFocused: Bool
    @FocusState private var isCardCodeFocused: Bool

    private var currentFormSignature: String {
        let uris = viewModel.loginURIs.map { "\($0.uri)#\($0.match?.rawValue ?? -1)" }.joined(separator: ",")
        let fields = viewModel.fields.map { "\($0.type.rawValue):\($0.name):\($0.value)" }.joined(separator: ",")
        let card = [
            viewModel.cardholderName,
            viewModel.cardBrand,
            viewModel.cardNumber,
            viewModel.cardExpMonth,
            viewModel.cardExpYear,
            viewModel.cardCode,
        ].joined(separator: "|")
        let identity = [
            viewModel.identityTitle,
            viewModel.identityFirstName,
            viewModel.identityMiddleName,
            viewModel.identityLastName,
            viewModel.identityUsername,
            viewModel.identityCompany,
            viewModel.identitySSN,
            viewModel.identityPassportNumber,
            viewModel.identityLicenseNumber,
            viewModel.identityEmail,
            viewModel.identityPhone,
            viewModel.identityAddress1,
            viewModel.identityAddress2,
            viewModel.identityAddress3,
            viewModel.identityCity,
            viewModel.identityState,
            viewModel.identityPostalCode,
            viewModel.identityCountry,
        ].joined(separator: "|")
        let ssh = [
            viewModel.sshPrivateKey,
            viewModel.sshPublicKey,
            viewModel.sshKeyFingerprint,
        ].joined(separator: "|")
        let orgCollections = viewModel.selectedCollectionIDs.sorted().joined(separator: ",")
        return "\(viewModel.type.rawValue)|\(viewModel.name)|\(viewModel.folderID ?? "")|\(viewModel.organizationID ?? "")|\(orgCollections)|\(viewModel.favorite)|\(viewModel.reprompt)|\(viewModel.notes)|\(viewModel.loginUsername)|\(viewModel.loginPassword)|\(viewModel.loginTOTP)|\(uris)|\(card)|\(identity)|\(ssh)|\(fields)"
    }

    private var hasUnsavedChanges: Bool {
        !initialFormSignature.isEmpty && currentFormSignature != initialFormSignature
    }

    private var saveAccessibilityLabel: Text {
        switch viewModel.validationError {
        case .none:
            return Text("Save", bundle: .module)
        case .emptyName:
            return Text("Save (enter a name first)", bundle: .module)
        case .invalidTOTPSeed:
            return Text("Save (fix invalid authenticator key first)", bundle: .module)
        case .incompleteSSHKey:
            return Text("Save (complete SSH key fields first)", bundle: .module)
        case .missingOrganizationCollection:
            return Text("Save (select a collection first)", bundle: .module)
        }
    }

    public init(
        viewModel: ItemEditViewModel,
        accountID: String,
        folders: [FolderSummary],
        organizations: [OrganizationSummary] = [],
        collections: [CollectionSummary] = [],
        onSaved: @escaping (CipherSummary) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.folders = folders
        self.organizations = organizations
        self.collections = collections
        self.onSaved = onSaved
        self.onCancel = onCancel
    }

    public var body: some View {
        @Bindable var viewModel = viewModel

        NavigationStack {
            Form {
                if let error = viewModel.errorMessage {
                    Section {
                        ErrorBannerView(message: error)
                    }
                }

                generalSection(viewModel: viewModel)

                switch viewModel.type {
                case .login:
                    loginSection(viewModel: viewModel)
                    loginURIsSection(viewModel: viewModel)
                case .secureNote:
                    EmptyView()
                case .card:
                    cardSection(viewModel: viewModel)
                case .identity:
                    identitySection(viewModel: viewModel)
                case .sshKey:
                    sshKeySection(viewModel: viewModel)
                }

                notesSection(viewModel: viewModel)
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
                        if hasUnsavedChanges {
                            isConfirmingDiscard = true
                        } else {
                            onCancel()
                        }
                    } label: {
                        Text("Cancel", bundle: .module)
                    }
                    .keyboardShortcut(.cancelAction)
                    .disabled(viewModel.isSaving)
                }

                #if os(macOS)
                if !viewModel.isEditing {
                    ToolbarItem(placement: .primaryAction) {
                        Picker(selection: $viewModel.type) {
                            ForEach([CipherType.login, .card, .identity, .secureNote, .sshKey], id: \.self) { cipherType in
                                cipherType.labelText.tag(cipherType)
                            }
                        } label: {
                            Text("Type", bundle: .module)
                        }
                        .labelsHidden()
                        .frame(width: 140)
                    }
                }
                #endif

                ToolbarItem(placement: .confirmationAction) {
                    let isSaveEnabled = viewModel.isValid && !viewModel.isSaving
                    #if os(macOS)
                    let useDarkHCBlack = isSaveEnabled && controlActiveState == .key && colorScheme == .dark && contrast == .increased
                    Button {
                        hasAttemptedSave = true
                        saveItem()
                    } label: {
                        let saveLabel = Group {
                            if viewModel.isSaving {
                                ProgressView()
                                    .controlSize(.small)
                                    .tint(useDarkHCBlack ? Color.black : nil)
                            } else {
                                Text("Save", bundle: .module)
                                    .fontWeight(.semibold)
                            }
                        }
                        if useDarkHCBlack {
                            saveLabel.foregroundStyle(Color.black)
                        } else {
                            saveLabel
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!isSaveEnabled)
                    .accessibilityLabel(saveAccessibilityLabel)
                    #else
                    Button {
                        hasAttemptedSave = true
                        saveItem()
                    } label: {
                        if viewModel.isSaving {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Text("Save", bundle: .module)
                                .fontWeight(.semibold)
                        }
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!isSaveEnabled)
                    .accessibilityLabel(saveAccessibilityLabel)
                    #endif
                }
            }
            .onAppear {
                if !viewModel.isEditing {
                    // Pre-fill a strong editable password for new logins (§5.10, §7.5)
                    if viewModel.type == .login && viewModel.loginPassword.isEmpty {
                        _ = viewModel.generateLoginPassword()
                    }
                    Task { @MainActor in
                        isNameFieldFocused = true
                    }
                }
                if initialFormSignature.isEmpty {
                    initialFormSignature = currentFormSignature
                }
            }
            .onChange(of: scenePhase) { _, newPhase in
                if newPhase != .active {
                    showLoginPassword = false
                    showCardCode = false
                    isPresentingRepromptForSave = false
                }
            }
            .sheet(isPresented: $isPresentingRepromptForSave) {
                RepromptPasswordSheet(
                    onVerify: { password in
                        viewModel.setRepromptPassword(password)
                        do {
                            let summary = try await viewModel.save(accountID: accountID)
                            isPresentingRepromptForSave = false
                            onSaved(summary)
                        } catch {
                            viewModel.setRepromptPassword(nil)
                            throw error
                        }
                    },
                    onCancel: {
                        isPresentingRepromptForSave = false
                    }
                )
            }
            .onChange(of: viewModel.type) { _, newType in
                qrScanTask?.cancel()
                qrScanTask = nil
                isScanningTOTPQR = false
                qrScanErrorMessage = nil
                if !viewModel.isEditing && newType == .login {
                    if viewModel.loginPassword.isEmpty {
                        _ = viewModel.generateLoginPassword()
                    }
                    if viewModel.loginURIs.isEmpty {
                        viewModel.loginURIs.append(EditableLoginURI())
                    }
                }
            }
            .onChange(of: scenePhase) { _, newPhase in
                if newPhase != .active {
                    qrScanTask?.cancel()
                    qrScanTask = nil
                    isScanningTOTPQR = false
                    qrScanErrorMessage = nil
                }
            }
            .onDisappear {
                qrScanTask?.cancel()
                qrScanTask = nil
                isScanningTOTPQR = false
                qrScanErrorMessage = nil
            }
        }
        .interactiveDismissDisabled(viewModel.isSaving || hasUnsavedChanges)
        #if os(macOS)
        .macScreenCaptureProtected()
        #else
        .frame(minHeight: horizontalSizeClass == .regular ? 580 : nil)
        .presentationDragIndicator(.visible)
        .presentationSizing(.form)
        #endif
        .vaultHaptic(.selection, trigger: typeChangeHapticTrigger)
        .vaultHaptic(.success, trigger: saveSuccessHapticTrigger)
        .vaultHaptic(.error, trigger: saveErrorHapticTrigger)
        .confirmationDialog(
            Text("Discard Unsaved Changes?", bundle: .module),
            isPresented: $isConfirmingDiscard,
            titleVisibility: .visible
        ) {
            Button(role: .destructive) {
                onCancel()
            } label: {
                Text("Discard Changes", bundle: .module)
            }
            Button(role: .cancel) {
            } label: {
                Text("Keep Editing", bundle: .module)
            }
        }
    }

    private var sheetTitle: Text {
        if viewModel.isEditing {
            return Text("Edit Item", bundle: .module)
        }
        #if os(macOS)
        return Text("New Item", bundle: .module)
        #else
        switch viewModel.type {
        case .login: return Text("New Login", bundle: .module)
        case .card: return Text("New Card", bundle: .module)
        case .identity: return Text("New Identity", bundle: .module)
        case .secureNote: return Text("New Secure Note", bundle: .module)
        case .sshKey: return Text("New SSH Key", bundle: .module)
        }
        #endif
    }

    // MARK: - General

    @ViewBuilder
    private func generalSection(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel

        #if !os(macOS)
        if !viewModel.isEditing {
            Section {
                LazyVGrid(
                    columns: [GridItem(.adaptive(minimum: dynamicTypeSize.isAccessibilitySize ? 132 : 84), spacing: 8)],
                    spacing: 8
                ) {
                    ForEach([CipherType.login, .card, .identity, .secureNote, .sshKey], id: \.self) { cipherType in
                        let selected = viewModel.type == cipherType
                        Button {
                            viewModel.type = cipherType
                            typeChangeHapticTrigger &+= 1
                        } label: {
                            VStack(spacing: 6) {
                                Image(systemName: cipherType.symbolName)
                                    .font(.title3.weight(.semibold))
                                    .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                                    .foregroundStyle(selected ? Color.accentColor : cipherType.accentColor)
                                    .frame(height: 24)
                                cipherType.labelText
                                    .font(VaultTokens.Typography.caption.weight(.semibold))
                                    .foregroundStyle(selected ? Color.accentColor : .primary)
                                    .lineLimit(dynamicTypeSize.isAccessibilitySize ? 2 : 1)
                                    .minimumScaleFactor(0.8)
                                    .multilineTextAlignment(.center)
                            }
                            .frame(maxWidth: .infinity, minHeight: 60)
                            .padding(.vertical, 8)
                            .background(
                                selected
                                    ? Color.accentColor.opacity(contrast == .increased ? 0.24 : 0.14)
                                    : VaultTokens.Colors.subtleFill,
                                in: RoundedRectangle(cornerRadius: 12, style: .continuous)
                            )
                            .overlay {
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .strokeBorder(
                                        selected
                                            ? Color.accentColor
                                            : (contrast == .increased ? VaultTokens.Colors.highContrastBorder : Color.clear),
                                        lineWidth: selected ? 1.5 : (contrast == .increased ? 1 : 0)
                                    )
                            }
                        }
                        .buttonStyle(.plain)
                        .accessibilityAddTraits(selected ? .isSelected : [])
                    }
                }
                .padding(.vertical, 4)
            } header: {
                Text("Type", bundle: .module)
            }
        }
        #endif

        Section {
            if viewModel.isEditing {
                LabeledContent {
                    viewModel.type.labelText
                } label: {
                    Text("Type", bundle: .module)
                }
            }

            TextField(
                text: $viewModel.name,
                prompt: Text("Item name", bundle: .module)
            ) {
                Text("Name", bundle: .module)
            }
            .focused($isNameFieldFocused)
            .onChange(of: viewModel.name) { _, _ in
                hasEditedName = true
            }
            .onSubmit {
                hasAttemptedSave = true
                saveItem()
            }

            Picker(selection: $viewModel.folderID) {
                Text("No Folder", bundle: .module)
                    .tag(Optional<String>.none)
                ForEach(folders) { folder in
                    Text(folder.name)
                        .tag(Optional(folder.id))
                }
            } label: {
                Text("Folder", bundle: .module)
            }

            Toggle(isOn: $viewModel.favorite) {
                Text("Pinned", bundle: .module)
            }

            Toggle(isOn: $viewModel.reprompt) {
                Text("Master Password Reprompt", bundle: .module)
            }
        } header: {
            Text("Details", bundle: .module)
        } footer: {
            if (hasEditedName || hasAttemptedSave) && viewModel.validationError == .emptyName {
                Text("Item name is required.", bundle: .module)
                    .foregroundStyle(VaultTokens.Colors.weak)
            }
        }

        let enabledOrganizations = organizations.filter(\.enabled)
        let shouldShowOrgSection = (!viewModel.isEditing && !enabledOrganizations.isEmpty)
            || (viewModel.isEditing && viewModel.organizationID != nil)
        if shouldShowOrgSection {
            organizationSection(viewModel: viewModel, enabledOrganizations: enabledOrganizations)
        }
    }

    @ViewBuilder
    private func organizationSection(
        viewModel: ItemEditViewModel,
        enabledOrganizations: [OrganizationSummary]
    ) -> some View {
        @Bindable var viewModel = viewModel
        let activeOrgID = viewModel.organizationID
        let assignableCollections = activeOrgID.map { orgID in
            collections
                .filter { $0.organizationID == orgID && (!$0.readOnly || viewModel.selectedCollectionIDs.contains($0.id)) }
                .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        } ?? []

        Section {
            if viewModel.isEditing {
                if let orgID = activeOrgID {
                    let orgName = organizations.first(where: { $0.id == orgID })?.name ?? orgID
                    LabeledContent {
                        Text(orgName)
                    } label: {
                        Text("Organization", bundle: .module)
                    }
                }
            } else {
                Picker(selection: $viewModel.organizationID) {
                    Text("Personal Vault", bundle: .module)
                        .tag(Optional<String>.none)
                    ForEach(enabledOrganizations) { org in
                        Text(org.name)
                            .tag(Optional(org.id))
                    }
                } label: {
                    Text("Owner", bundle: .module)
                }
            }

            if activeOrgID != nil {
                if assignableCollections.isEmpty {
                    Text("No writable collections available in this organization.", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(assignableCollections) { collection in
                        let isSelected = viewModel.selectedCollectionIDs.contains(collection.id)
                        Button {
                            guard !collection.readOnly else { return }
                            if isSelected {
                                viewModel.selectedCollectionIDs.remove(collection.id)
                            } else {
                                viewModel.selectedCollectionIDs.insert(collection.id)
                            }
                        } label: {
                            HStack {
                                Label {
                                    Text(collection.name)
                                        .foregroundStyle(.primary)
                                } icon: {
                                    Image(systemName: "rectangle.stack")
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if isSelected {
                                    Image(systemName: "checkmark")
                                        .foregroundStyle(Color.accentColor)
                                        .fontWeight(.semibold)
                                }
                            }
                        }
                        .buttonStyle(.plain)
                        .disabled(collection.readOnly)
                        .accessibilityAddTraits(isSelected ? .isSelected : [])
                    }
                }
            }
        } header: {
            Text("Ownership & Collections", bundle: .module)
        } footer: {
            if viewModel.validationError == .missingOrganizationCollection {
                Text("Select at least one collection for an organization item.", bundle: .module)
                    .foregroundStyle(VaultTokens.Colors.weak)
            }
        }
    }

    // MARK: - Login

    @ViewBuilder
    private func loginSection(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel

        Section {
            TextField(
                text: $viewModel.loginUsername,
                prompt: Text("Username or email", bundle: .module)
            ) {
                Text("Username", bundle: .module)
            }
            .textContentType(.username)
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            #endif
            .onSubmit {
                if viewModel.isValid {
                    saveItem()
                }
            }

            HStack(spacing: VaultTokens.Spacing.xs) {
                Group {
                    if showLoginPassword && viewModel.canViewPassword {
                        TextField(
                            text: $viewModel.loginPassword,
                            prompt: Text("Password", bundle: .module)
                        ) {
                            Text("Password", bundle: .module)
                        }
                    } else {
                        SecureField(
                            text: $viewModel.loginPassword,
                            prompt: Text("Password", bundle: .module)
                        ) {
                            Text("Password", bundle: .module)
                        }
                    }
                }
                .font(VaultTokens.Typography.monospacedSecret)
                .privacySensitive()
                .autocorrectionDisabled()
                .disabled(!viewModel.canViewPassword)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .focused($isLoginPasswordFocused)
                .onSubmit {
                    if viewModel.isValid {
                        saveItem()
                    }
                }

                if viewModel.canViewPassword {
                    Button {
                        let wasFocused = isLoginPasswordFocused
                        showLoginPassword.toggle()
                        if wasFocused {
                            Task { @MainActor in
                                isLoginPasswordFocused = true
                            }
                        }
                    } label: {
                        Image(systemName: showLoginPassword ? "eye.slash" : "eye")
                            .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                            .foregroundStyle(.secondary)
                            #if os(macOS)
                            .frame(width: 24, height: 24)
                            .contentShape(Rectangle())
                            #else
                            .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                            #endif
                    }
                    .buttonStyle(.plain)
                    #if os(macOS)
                    .help(
                        showLoginPassword
                            ? Text("Hide password", bundle: .module)
                            : Text("Show password", bundle: .module)
                    )
                    #endif
                    .accessibilityLabel(
                        showLoginPassword
                            ? Text("Hide password", bundle: .module)
                            : Text("Show password", bundle: .module)
                    )

                    Button {
                        if viewModel.generateLoginPassword() != nil {
                            VaultAccessibility.announce("Generated new value", bundle: .module, locale: locale)
                        }
                    } label: {
                        Image(systemName: "wand.and.stars")
                            .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                            .foregroundStyle(Color.accentColor)
                            #if os(macOS)
                            .frame(width: 24, height: 24)
                            .contentShape(Rectangle())
                            #else
                            .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                            #endif
                    }
                    .buttonStyle(.plain)
                    #if os(macOS)
                    .help(Text("Generate password", bundle: .module))
                    #endif
                    .accessibilityLabel(Text("Generate password", bundle: .module))
                }
            }

            if !viewModel.loginPassword.isEmpty && viewModel.canViewPassword {
                let level = viewModel.loginPasswordStrength
                let style = PasswordStrengthStyle(score: level.rawValue)
                HStack(spacing: 4) {
                    ForEach(0..<4, id: \.self) { index in
                        Capsule()
                            .fill(index < style.segmentCount ? style.color : VaultTokens.Colors.subtleFill)
                            .frame(height: 4)
                    }
                    style.labelText
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                        .padding(.leading, 4)
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(style.accessibilityLabelText)
            }

            let totpLocked = viewModel.isTOTPRedacted || !viewModel.canViewPassword
            HStack(spacing: VaultTokens.Spacing.xs) {
                TextField(
                    text: $viewModel.loginTOTP,
                    prompt: totpLocked
                        ? Text("Hidden by organization policy", bundle: .module)
                        : Text("otpauth:// or Base32 secret", bundle: .module)
                ) {
                    Text("Authenticator Key (TOTP)", bundle: .module)
                }
                .font(VaultTokens.Typography.monospacedSecret)
                .privacySensitive()
                .autocorrectionDisabled()
                .disabled(totpLocked)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .onChange(of: viewModel.loginTOTP) { _, _ in
                    qrScanErrorMessage = nil
                }
                .onSubmit {
                    if viewModel.isValid {
                        saveItem()
                    }
                }

                if !totpLocked {
                    Menu {
                        if platformBridge.supportsCameraQRScanning {
                            Button {
                                scanTOTPQRFromCamera()
                            } label: {
                                Label {
                                    Text("Scan QR Code", bundle: .module)
                                } icon: {
                                    Image(systemName: "camera.viewfinder")
                                }
                            }
                        }

                        Button {
                            scanTOTPQRFromImageFile()
                        } label: {
                            Label {
                                Text("Scan from Image…", bundle: .module)
                            } icon: {
                                Image(systemName: "photo")
                            }
                        }

                        Button {
                            scanTOTPQRFromClipboard()
                        } label: {
                            Label {
                                Text("Scan from Clipboard", bundle: .module)
                            } icon: {
                                Image(systemName: "doc.on.clipboard")
                            }
                        }
                    } label: {
                        Group {
                            if isScanningTOTPQR {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Image(systemName: "qrcode.viewfinder")
                                    .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                                    .foregroundStyle(Color.accentColor)
                            }
                        }
                        #if os(macOS)
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                        #else
                        .frame(
                            minWidth: VaultTokens.Spacing.minTouchTarget,
                            minHeight: VaultTokens.Spacing.minTouchTarget
                        )
                        .contentShape(Rectangle())
                        #endif
                    }
                    #if os(macOS)
                    .menuStyle(.borderlessButton)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .help(Text("Scan Authenticator QR Code", bundle: .module))
                    #endif
                    .disabled(isScanningTOTPQR)
                    .accessibilityLabel(Text("Scan Authenticator QR Code", bundle: .module))
                    .accessibilityIdentifier("item-edit-scan-totp-qr-button")
                }
            }
        } header: {
            Text("Login Credentials", bundle: .module)
        } footer: {
            if let qrError = qrScanErrorMessage {
                Text(qrError)
                    .foregroundStyle(VaultTokens.Colors.weak)
            } else if case .invalidTOTPSeed(let detail) = viewModel.validationError {
                Text("Invalid authenticator key: \(detail)", bundle: .module)
                    .foregroundStyle(VaultTokens.Colors.weak)
            }
        }
    }

    private func scanTOTPQRFromCamera() {
        guard !isScanningTOTPQR else { return }
        qrScanErrorMessage = nil
        isScanningTOTPQR = true
        qrScanTask?.cancel()
        qrScanTask = Task {
            defer {
                isScanningTOTPQR = false
                qrScanTask = nil
            }
            do {
                guard let payload = try await platformBridge.scanTOTPQRCodeWithCamera(),
                      !Task.isCancelled else {
                    return
                }
                try viewModel.applyScannedTOTP(payload)
                saveSuccessHapticTrigger &+= 1
                VaultAccessibility.announce("Authenticator key scanned", bundle: .module, locale: locale)
            } catch is CancellationError {
                return
            } catch {
                guard !Task.isCancelled else { return }
                qrScanErrorMessage = error.localizedDescription
                saveErrorHapticTrigger &+= 1
            }
        }
    }

    private func scanTOTPQRFromImageFile() {
        guard !isScanningTOTPQR else { return }
        qrScanErrorMessage = nil
        isScanningTOTPQR = true
        qrScanTask?.cancel()
        qrScanTask = Task {
            defer {
                isScanningTOTPQR = false
                qrScanTask = nil
            }
            do {
                guard let imageData = try await platformBridge.pickTOTPQRCodeImageData(),
                      !Task.isCancelled else {
                    return
                }
                let uri = try await Task.detached(priority: .userInitiated) {
                    try TOTPQRCodeDecoder.decodeOTPURI(from: imageData)
                }.value
                guard !Task.isCancelled else { return }
                try viewModel.applyScannedTOTP(uri)
                saveSuccessHapticTrigger &+= 1
                VaultAccessibility.announce("Authenticator key scanned", bundle: .module, locale: locale)
            } catch is CancellationError {
                return
            } catch {
                guard !Task.isCancelled else { return }
                qrScanErrorMessage = error.localizedDescription
                saveErrorHapticTrigger &+= 1
            }
        }
    }

    private func scanTOTPQRFromClipboard() {
        guard !isScanningTOTPQR else { return }
        qrScanErrorMessage = nil
        guard let imageData = platformBridge.readClipboardImageData() else {
            qrScanErrorMessage = VaultSharedStrings.localized(
                "No image found in the clipboard.",
                locale: locale
            )
            saveErrorHapticTrigger &+= 1
            return
        }
        isScanningTOTPQR = true
        qrScanTask?.cancel()
        qrScanTask = Task {
            defer {
                isScanningTOTPQR = false
                qrScanTask = nil
            }
            do {
                let uri = try await Task.detached(priority: .userInitiated) {
                    try TOTPQRCodeDecoder.decodeOTPURI(from: imageData)
                }.value
                guard !Task.isCancelled else { return }
                try viewModel.applyScannedTOTP(uri)
                saveSuccessHapticTrigger &+= 1
                VaultAccessibility.announce("Authenticator key scanned", bundle: .module, locale: locale)
            } catch is CancellationError {
                return
            } catch {
                guard !Task.isCancelled else { return }
                qrScanErrorMessage = error.localizedDescription
                saveErrorHapticTrigger &+= 1
            }
        }
    }

    @ViewBuilder
    private func loginURIsSection(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel

        Section {
            ForEach($viewModel.loginURIs) { $entry in
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                    HStack {
                        TextField(
                            text: $entry.uri,
                            prompt: Text("https://example.com", bundle: .module)
                        ) {
                            Text("Website URI", bundle: .module)
                        }
                        .textContentType(.URL)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif

                        Button(role: .destructive) {
                            viewModel.removeURI(id: entry.id)
                        } label: {
                            Image(systemName: "minus.circle.fill")
                                .foregroundStyle(.red)
                                #if os(macOS)
                                .frame(width: 24, height: 24)
                                .contentShape(Rectangle())
                                #else
                                .frame(
                                    minWidth: VaultTokens.Spacing.minTouchTarget,
                                    minHeight: VaultTokens.Spacing.minTouchTarget
                                )
                                .contentShape(Rectangle())
                                #endif
                        }
                        .buttonStyle(.plain)
                        #if os(macOS)
                        .help(Text("Remove website", bundle: .module))
                        #endif
                        .accessibilityLabel(Text("Remove website", bundle: .module))
                    }

                    Picker(selection: $entry.match) {
                        Text("Default Match", bundle: .module)
                            .tag(Optional<UriMatchType>.none)
                        ForEach(UriMatchType.allCases, id: \.self) { matchType in
                            matchType.labelText
                                .tag(Optional(matchType))
                        }
                    } label: {
                        Text("Match Detection", bundle: .module)
                    }
                    .font(VaultTokens.Typography.caption)
                }
            }

            Button {
                viewModel.addURI()
            } label: {
                Label {
                    Text("Add Website", bundle: .module)
                } icon: {
                    Image(systemName: "plus.circle")
                }
            }
        } header: {
            Text("Websites", bundle: .module)
        }
    }

    // MARK: - Card

    @ViewBuilder
    private func cardSection(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel

        Section {
            TextField(
                text: $viewModel.cardholderName,
                prompt: Text("Cardholder name", bundle: .module)
            ) {
                Text("Cardholder Name", bundle: .module)
            }

            TextField(
                text: $viewModel.cardBrand,
                prompt: Text("Visa, Mastercard, Amex…", bundle: .module)
            ) {
                Text("Brand", bundle: .module)
            }

            TextField(
                text: $viewModel.cardNumber,
                prompt: Text("Card number", bundle: .module)
            ) {
                Text("Card Number", bundle: .module)
            }
            .font(VaultTokens.Typography.monospacedSecret)
            .privacySensitive()
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            .keyboardType(.numberPad)
            #endif

            TextField(
                text: $viewModel.cardExpMonth,
                prompt: Text("MM", bundle: .module)
            ) {
                Text("Expiration Month", bundle: .module)
            }
            .autocorrectionDisabled()
            #if os(iOS)
            .keyboardType(.numberPad)
            #endif

            TextField(
                text: $viewModel.cardExpYear,
                prompt: Text("YYYY", bundle: .module)
            ) {
                Text("Expiration Year", bundle: .module)
            }
            .autocorrectionDisabled()
            #if os(iOS)
            .keyboardType(.numberPad)
            #endif

            HStack {
                Group {
                    if showCardCode && viewModel.canViewPassword {
                        TextField(
                            text: $viewModel.cardCode,
                            prompt: Text("CVV", bundle: .module)
                        ) {
                            Text("Security Code", bundle: .module)
                        }
                    } else {
                        SecureField(
                            text: $viewModel.cardCode,
                            prompt: Text("CVV", bundle: .module)
                        ) {
                            Text("Security Code", bundle: .module)
                        }
                    }
                }
                .font(VaultTokens.Typography.monospacedSecret)
                .privacySensitive()
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .disabled(!viewModel.canViewPassword)
                .focused($isCardCodeFocused)

                if viewModel.canViewPassword {
                    Button {
                        let wasFocused = isCardCodeFocused
                        showCardCode.toggle()
                        if wasFocused {
                            Task { @MainActor in
                                isCardCodeFocused = true
                            }
                        }
                    } label: {
                        Image(systemName: showCardCode ? "eye.slash" : "eye")
                            .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                            .foregroundStyle(.secondary)
                            #if os(macOS)
                            .frame(width: 24, height: 24)
                            .contentShape(Rectangle())
                            #else
                            .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                            #endif
                    }
                    .buttonStyle(.plain)
                    #if os(macOS)
                    .help(
                        showCardCode
                            ? Text("Hide secret", bundle: .module)
                            : Text("Reveal secret", bundle: .module)
                    )
                    #endif
                    .accessibilityLabel(
                        showCardCode
                            ? Text("Hide secret", bundle: .module)
                            : Text("Reveal secret", bundle: .module)
                    )
                }
            }
        } header: {
            Text("Card Details", bundle: .module)
        }
    }

    // MARK: - Identity

    @ViewBuilder
    private func identitySection(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel

        Section {
            TextField(text: $viewModel.identityTitle, prompt: Text("Mr / Ms / Dr", bundle: .module)) {
                Text("Title", bundle: .module)
            }
            TextField(text: $viewModel.identityFirstName, prompt: Text("First name", bundle: .module)) {
                Text("First Name", bundle: .module)
            }
            TextField(text: $viewModel.identityMiddleName, prompt: Text("Middle name", bundle: .module)) {
                Text("Middle Name", bundle: .module)
            }
            TextField(text: $viewModel.identityLastName, prompt: Text("Last name", bundle: .module)) {
                Text("Last Name", bundle: .module)
            }
            TextField(text: $viewModel.identityUsername, prompt: Text("Username", bundle: .module)) {
                Text("Username", bundle: .module)
            }
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            #endif
            TextField(text: $viewModel.identityCompany, prompt: Text("Company", bundle: .module)) {
                Text("Company", bundle: .module)
            }
        } header: {
            Text("Personal Info", bundle: .module)
        }

        Section {
            TextField(text: $viewModel.identityEmail, prompt: Text("Email", bundle: .module)) {
                Text("Email", bundle: .module)
            }
            .textContentType(.emailAddress)
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            .keyboardType(.emailAddress)
            #endif
            TextField(text: $viewModel.identityPhone, prompt: Text("Phone", bundle: .module)) {
                Text("Phone", bundle: .module)
            }
            #if os(iOS)
            .keyboardType(.phonePad)
            #endif
            SecureField(text: $viewModel.identitySSN, prompt: Text("Social Security Number", bundle: .module)) {
                Text("Social Security Number", bundle: .module)
            }
            .font(VaultTokens.Typography.monospacedSecret)
            .privacySensitive()
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            #endif
            SecureField(text: $viewModel.identityPassportNumber, prompt: Text("Passport number", bundle: .module)) {
                Text("Passport Number", bundle: .module)
            }
            .font(VaultTokens.Typography.monospacedSecret)
            .privacySensitive()
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            #endif
            SecureField(text: $viewModel.identityLicenseNumber, prompt: Text("License number", bundle: .module)) {
                Text("License Number", bundle: .module)
            }
            .font(VaultTokens.Typography.monospacedSecret)
            .privacySensitive()
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            #endif
        } header: {
            Text("Contact & Identification", bundle: .module)
        }

        Section {
            TextField(text: $viewModel.identityAddress1, prompt: Text("Address line 1", bundle: .module)) {
                Text("Address 1", bundle: .module)
            }
            TextField(text: $viewModel.identityAddress2, prompt: Text("Address line 2", bundle: .module)) {
                Text("Address 2", bundle: .module)
            }
            TextField(text: $viewModel.identityAddress3, prompt: Text("Address line 3", bundle: .module)) {
                Text("Address 3", bundle: .module)
            }
            TextField(text: $viewModel.identityCity, prompt: Text("City", bundle: .module)) {
                Text("City", bundle: .module)
            }
            TextField(text: $viewModel.identityState, prompt: Text("State / Province", bundle: .module)) {
                Text("State / Province", bundle: .module)
            }
            TextField(text: $viewModel.identityPostalCode, prompt: Text("Postal code", bundle: .module)) {
                Text("Postal Code", bundle: .module)
            }
            TextField(text: $viewModel.identityCountry, prompt: Text("Country", bundle: .module)) {
                Text("Country", bundle: .module)
            }
        } header: {
            Text("Address", bundle: .module)
        }
    }

    // MARK: - SSH Key

    @ViewBuilder
    private func sshKeySection(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel

        Section {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                Text("Private Key", bundle: .module)
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                if viewModel.isSSHPrivateKeyRedacted || !viewModel.canViewPassword {
                    Text("Hidden by organization policy", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                        .padding(.vertical, VaultTokens.Spacing.xs)
                } else {
                    TextEditor(text: $viewModel.sshPrivateKey)
                        .font(VaultTokens.Typography.monospacedSecret)
                        .privacySensitive()
                        .frame(minHeight: 96)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .accessibilityLabel(Text("Private Key", bundle: .module))
                }
            }

            VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                Text("Public Key", bundle: .module)
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                TextEditor(text: $viewModel.sshPublicKey)
                    .font(VaultTokens.Typography.monospacedSecret)
                    .frame(minHeight: 64)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .accessibilityLabel(Text("Public Key", bundle: .module))
            }

            TextField(
                text: $viewModel.sshKeyFingerprint,
                prompt: Text("SHA256:…", bundle: .module)
            ) {
                Text("Key Fingerprint", bundle: .module)
            }
            .font(VaultTokens.Typography.monospacedSecret)
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            #endif
        } header: {
            Text("SSH Key", bundle: .module)
        } footer: {
            if viewModel.validationError == .incompleteSSHKey {
                Text(
                    "SSH keys require a private key, public key, and key fingerprint.",
                    bundle: .module
                )
                .foregroundStyle(VaultTokens.Colors.weak)
            }
        }
    }

    // MARK: - Notes

    @ViewBuilder
    private func notesSection(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel

        Section {
            TextEditor(text: $viewModel.notes)
                .privacySensitive()
                .autocorrectionDisabled()
                .frame(minHeight: viewModel.type == .secureNote ? 220 : 96)
                .accessibilityLabel(Text("Notes", bundle: .module))
        } header: {
            Text("Notes", bundle: .module)
        }
    }

    // MARK: - Custom Fields

    @ViewBuilder
    private func customFieldsSection(viewModel: ItemEditViewModel) -> some View {
        @Bindable var viewModel = viewModel

        Section {
            ForEach($viewModel.fields) { $field in
                let isLockedField = field.isRedacted || (!viewModel.canViewPassword && field.type == .hidden)
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                    HStack {
                        TextField(
                            text: $field.name,
                            prompt: Text("Field name", bundle: .module)
                        ) {
                            Text("Field Name", bundle: .module)
                        }
                        .disabled(isLockedField)

                        let availableTypes: [FieldType] = field.type == .linked
                            ? [.text, .hidden, .boolean, .linked]
                            : [.text, .hidden, .boolean]
                        Picker(selection: $field.type) {
                            ForEach(availableTypes, id: \.self) { kind in
                                kind.labelText.tag(kind)
                            }
                        } label: {
                            Text("Field Type", bundle: .module)
                        }
                        .labelsHidden()
                        .disabled(isLockedField)

                        if !isLockedField {
                            Button(role: .destructive) {
                                viewModel.removeCustomField(id: field.id)
                            } label: {
                                Image(systemName: "minus.circle.fill")
                                    .foregroundStyle(.red)
                                    #if !os(macOS)
                                    .frame(
                                        minWidth: VaultTokens.Spacing.minTouchTarget,
                                        minHeight: VaultTokens.Spacing.minTouchTarget
                                    )
                                    .contentShape(Rectangle())
                                    #endif
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel(Text("Remove custom field", bundle: .module))
                        }
                    }

                    switch field.type {
                    case .boolean:
                        Toggle(
                            isOn: Binding(
                                get: { field.value.lowercased() == "true" },
                                set: { field.value = $0 ? "true" : "false" }
                            )
                        ) {
                            Text("Value", bundle: .module)
                                .font(VaultTokens.Typography.caption)
                                .foregroundStyle(.secondary)
                        }
                        .disabled(isLockedField)
                    case .hidden:
                        SecureField(
                            text: $field.value,
                            prompt: isLockedField
                                ? Text("Hidden by organization policy", bundle: .module)
                                : Text("Hidden value", bundle: .module)
                        ) {
                            Text("Value", bundle: .module)
                        }
                        .font(VaultTokens.Typography.monospacedSecret)
                        .privacySensitive()
                        .autocorrectionDisabled()
                        .disabled(isLockedField)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                    case .text, .linked:
                        TextField(
                            text: $field.value,
                            prompt: Text("Field value", bundle: .module)
                        ) {
                            Text("Value", bundle: .module)
                        }
                    }
                }
            }

            Menu {
                Button {
                    viewModel.addCustomField(type: .text)
                } label: {
                    Text("Text", bundle: .module)
                }
                Button {
                    viewModel.addCustomField(type: .hidden)
                } label: {
                    Text("Hidden", bundle: .module)
                }
                Button {
                    viewModel.addCustomField(type: .boolean)
                } label: {
                    Text("Boolean", bundle: .module)
                }
            } label: {
                Label {
                    Text("Add Custom Field", bundle: .module)
                } icon: {
                    Image(systemName: "plus.circle")
                }
            }
        } header: {
            Text("Custom Fields", bundle: .module)
        }
    }

    // MARK: - Actions

    private func saveItem() {
        guard viewModel.isValid, !viewModel.isSaving else { return }
        if viewModel.requiresRepromptForSave {
            isPresentingRepromptForSave = true
            return
        }
        Task {
            do {
                let summary = try await viewModel.save(accountID: accountID)
                saveSuccessHapticTrigger &+= 1
                onSaved(summary)
            } catch {
                saveErrorHapticTrigger &+= 1
            }
        }
    }
}
