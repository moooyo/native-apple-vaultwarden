import SwiftUI
import VaultCore
import VaultPrimitives

/// Unified cross-platform cipher editor supporting all 5 Bitwarden cipher types,
/// login URIs, TOTP seed validation, SSH key completeness validation, custom fields,
/// folder assignment, favorite, and master-password reprompt.
public struct ItemEditSheet: View {
    @Environment(\.colorScheme) var colorScheme
    @Environment(\.colorSchemeContrast) var contrast
    @Environment(\.dynamicTypeSize) var dynamicTypeSize
    @Environment(\.locale) var locale
    @Environment(\.scenePhase) var scenePhase
    @Environment(\.platformBridge) var platformBridge
    #if os(macOS)
    @Environment(\.controlActiveState) var controlActiveState
    #endif
    #if os(iOS)
    @Environment(\.horizontalSizeClass) var horizontalSizeClass
    #endif

    let viewModel: ItemEditViewModel
    let accountID: String
    let folders: [FolderSummary]
    let onSaved: (CipherSummary) -> Void
    let onCancel: () -> Void

    @State var showLoginPassword = false
    @State var showCardCode = false
    @State var hasEditedName = false
    @State var hasAttemptedSave = false
    @State var isPresentingRepromptForSave = false
    @State var isConfirmingDiscard = false
    @State var isScanningTOTPQR = false
    @State var qrScanErrorMessage: String?
    @State var qrScanTask: Task<Void, Never>?
    @State var typeChangeHapticTrigger = 0
    @State var saveSuccessHapticTrigger = 0
    @State var saveErrorHapticTrigger = 0
    @FocusState var isNameFieldFocused: Bool
    @FocusState var isLoginPasswordFocused: Bool
    @FocusState var isCardCodeFocused: Bool

    private var hasUnsavedChanges: Bool {
        viewModel.hasUnsavedChanges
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
        }
    }

    public init(
        viewModel: ItemEditViewModel,
        accountID: String,
        folders: [FolderSummary],
        onSaved: @escaping (CipherSummary) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.folders = folders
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
                    if viewModel.type == .login && viewModel.loginPassword.isEmpty {
                        _ = viewModel.generateLoginPassword()
                    }
                    Task { @MainActor in
                        isNameFieldFocused = true
                    }
                }
            }
            .onChange(of: scenePhase) { _, newPhase in
                if newPhase != .active {
                    showLoginPassword = false
                    showCardCode = false
                    isPresentingRepromptForSave = false
                    cancelQRScan()
                }
            }
            .sheet(isPresented: $isPresentingRepromptForSave) {
                RepromptPasswordSheet(
                    onVerify: { password in
                        viewModel.setRepromptPassword(password)
                        do {
                            let summary = try await viewModel.save()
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
                cancelQRScan()
                if !viewModel.isEditing && newType == .login {
                    if viewModel.loginPassword.isEmpty {
                        _ = viewModel.generateLoginPassword()
                    }
                    if viewModel.loginURIs.isEmpty {
                        viewModel.loginURIs.append(EditableLoginURI())
                    }
                }
            }
            .onDisappear {
                cancelQRScan()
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

    // MARK: - QR Scanning

    private func cancelQRScan() {
        qrScanTask?.cancel()
        qrScanTask = nil
        isScanningTOTPQR = false
        qrScanErrorMessage = nil
    }

    private func runQRScanTask(_ resolvePayload: @escaping () async throws -> String?) {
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
                guard let payload = try await resolvePayload(), !Task.isCancelled else {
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

    func scanTOTPQRFromCamera() {
        runQRScanTask {
            try await platformBridge.scanTOTPQRCodeWithCamera()
        }
    }

    func scanTOTPQRFromImageFile() {
        runQRScanTask {
            guard let imageData = try await platformBridge.pickTOTPQRCodeImageData() else {
                return nil
            }
            return try await Task.detached(priority: .userInitiated) {
                try TOTPQRCodeDecoder.decodeOTPURI(from: imageData)
            }.value
        }
    }

    func scanTOTPQRFromClipboard() {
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
        runQRScanTask {
            try await Task.detached(priority: .userInitiated) {
                try TOTPQRCodeDecoder.decodeOTPURI(from: imageData)
            }.value
        }
    }

    // MARK: - Actions

    func saveItem() {
        guard viewModel.isValid, !viewModel.isSaving else { return }
        if viewModel.requiresRepromptForSave {
            isPresentingRepromptForSave = true
            return
        }
        Task {
            do {
                let summary = try await viewModel.save()
                saveSuccessHapticTrigger &+= 1
                onSaved(summary)
            } catch {
                saveErrorHapticTrigger &+= 1
            }
        }
    }
}
