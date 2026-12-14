import SwiftUI
import VaultCoreAPI
import VaultPrimitives

// MARK: - Send Editor Sheet

struct SendEditorSheet: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    #if os(macOS)
    @Environment(\.controlActiveState) private var controlActiveState
    #endif

    let viewModel: SendWorkspaceViewModel
    let accountID: String
    let serverBaseURL: String
    let clipboardLifetime: TimeInterval?
    let existing: PlaintextSend?
    let onDismiss: () -> Void

    @State private var sendType: SendType
    @State private var name: String
    @State private var hasManuallyEditedName: Bool
    @State private var textContent: String
    @State private var textHidden: Bool
    @State private var notes: String
    @State private var selectedFileURL: URL?
    @State private var deletionDate: Date
    @State private var hasExpirationDate: Bool
    @State private var expirationDate: Date
    @State private var hasMaxAccessCount: Bool
    @State private var maxAccessCount: Int
    @State private var maxAccessCountText: String
    @State private var password: String = ""
    @State private var disabled: Bool
    @State private var hideEmail: Bool
    @State private var pickerError: String?
    @State private var isConfirmingDiscard = false
    @FocusState private var isNameFieldFocused: Bool

    private var hasUnsavedChanges: Bool {
        if let existing {
            let expirationChanged = hasExpirationDate != (existing.expirationDate != nil)
                || (hasExpirationDate && existing.expirationDate != expirationDate)
            let maxAccessChanged = hasMaxAccessCount != (existing.maxAccessCount != nil)
                || (hasMaxAccessCount && existing.maxAccessCount != maxAccessCount)
            return name != existing.name
                || textContent != (existing.text ?? "")
                || textHidden != existing.textHidden
                || notes != (existing.notes ?? "")
                || deletionDate != existing.deletionDate
                || expirationChanged
                || maxAccessChanged
                || !password.isEmpty
                || disabled != existing.disabled
                || hideEmail != existing.hideEmail
        }
        return !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !textContent.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || selectedFileURL != nil
            || hasExpirationDate
            || hasMaxAccessCount
            || !password.isEmpty
            || !notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    init(
        viewModel: SendWorkspaceViewModel,
        accountID: String,
        serverBaseURL: String,
        clipboardLifetime: TimeInterval? = nil,
        existing: PlaintextSend?,
        onDismiss: @escaping () -> Void
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.serverBaseURL = serverBaseURL
        self.clipboardLifetime = clipboardLifetime
        self.existing = existing
        self.onDismiss = onDismiss

        let defaultDeletion = Date().addingTimeInterval(7 * 24 * 60 * 60)
        let initialMaxAccess = existing?.maxAccessCount ?? 5
        _sendType = State(initialValue: existing?.type ?? .text)
        _name = State(initialValue: existing?.name ?? "")
        _hasManuallyEditedName = State(initialValue: existing != nil)
        _textContent = State(initialValue: existing?.text ?? "")
        _textHidden = State(initialValue: existing?.textHidden ?? false)
        _notes = State(initialValue: existing?.notes ?? "")
        _deletionDate = State(initialValue: existing?.deletionDate ?? defaultDeletion)
        _hasExpirationDate = State(initialValue: existing?.expirationDate != nil)
        _expirationDate = State(initialValue: existing?.expirationDate ?? defaultDeletion)
        _hasMaxAccessCount = State(initialValue: existing?.maxAccessCount != nil)
        _maxAccessCount = State(initialValue: initialMaxAccess)
        _maxAccessCountText = State(initialValue: String(initialMaxAccess))
        _disabled = State(initialValue: existing?.disabled ?? false)
        _hideEmail = State(initialValue: existing?.hideEmail ?? false)
    }

    private var canSave: Bool {
        guard !viewModel.isSubmitting else { return false }
        if let existing,
           existing.publicationState == .revocationPending || existing.publicationState == .revocationFailed {
            return false
        }
        guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
        if hasMaxAccessCount {
            guard let parsed = Int(maxAccessCountText), parsed > 0 else { return false }
        }
        if existing == nil && sendType == .file && selectedFileURL == nil {
            return false
        }
        return true
    }

    var body: some View {
        NavigationStack {
            Form {
                if let error = pickerError ?? viewModel.errorMessage {
                    Section {
                        ErrorBannerView(message: error)
                    }
                }

                Section {
                    if existing == nil {
                        Picker(selection: $sendType) {
                            ForEach(SendType.allCases, id: \.self) { kind in
                                kind.labelText.tag(kind)
                            }
                        } label: {
                            Text("Send Type", bundle: .module)
                        }
                        .pickerStyle(.segmented)
                    }

                    TextField(
                        text: Binding(
                            get: { name },
                            set: { newValue in
                                name = newValue
                                hasManuallyEditedName = !newValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            }
                        ),
                        prompt: Text("Send name", bundle: .module)
                    ) {
                        Text("Name", bundle: .module)
                    }
                    .focused($isNameFieldFocused)
                } header: {
                    Text("Details", bundle: .module)
                }

                if sendType == .text {
                    Section {
                        TextEditor(text: $textContent)
                            .frame(minHeight: 110)
                            .privacySensitive()
                            .accessibilityLabel(Text("Text Content", bundle: .module))
                            .onChange(of: textContent) { _, newText in
                                guard !hasManuallyEditedName else { return }
                                let firstLine = newText
                                    .split(whereSeparator: \.isNewline)
                                    .first
                                    .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) } ?? ""
                                name = String(firstLine.prefix(40))
                            }

                        Toggle(isOn: $textHidden) {
                            Text("Hide text by default", bundle: .module)
                        }
                    } header: {
                        Text("Text", bundle: .module)
                    }
                } else {
                    Section {
                        if let existingFile = existing?.fileName, selectedFileURL == nil {
                            LabeledContent {
                                Text(existingFile)
                                    .foregroundStyle(.secondary)
                            } label: {
                                Text("Attached File", bundle: .module)
                            }
                        } else if let url = selectedFileURL {
                            LabeledContent {
                                Text(url.lastPathComponent)
                                    .foregroundStyle(.secondary)
                            } label: {
                                Text("Selected File", bundle: .module)
                            }
                        }

                        if existing == nil {
                            Button {
                                pickFile()
                            } label: {
                                Label {
                                    Text("Choose File…", bundle: .module)
                                } icon: {
                                    Image(systemName: "doc.badge.plus")
                                }
                            }
                        }
                    } header: {
                        Text("File", bundle: .module)
                    }
                }

                Section {
                    DatePicker(
                        selection: $deletionDate,
                        in: Date()...,
                        displayedComponents: [.date, .hourAndMinute]
                    ) {
                        Text("Deletion Date", bundle: .module)
                    }

                    Toggle(isOn: $hasExpirationDate) {
                        Text("Set Expiration Date", bundle: .module)
                    }
                    if hasExpirationDate {
                        DatePicker(
                            selection: $expirationDate,
                            in: Date()...,
                            displayedComponents: [.date, .hourAndMinute]
                        ) {
                            Text("Expiration Date", bundle: .module)
                        }
                    }

                    Toggle(isOn: $hasMaxAccessCount) {
                        Text("Limit Access Count", bundle: .module)
                    }
                    if hasMaxAccessCount {
                        HStack {
                            Text("Max Views", bundle: .module)
                                .accessibilityHidden(true)
                            Spacer()
                            TextField(
                                text: Binding(
                                    get: { maxAccessCountText },
                                    set: { raw in
                                        let digits = raw.filter { $0.isASCII && $0.isNumber }
                                        maxAccessCountText = digits
                                        if let parsed = Int(digits), parsed > 0 {
                                            maxAccessCount = min(parsed, 100_000)
                                        }
                                    }
                                ),
                                prompt: Text("5")
                            ) {
                                Text("Max Views", bundle: .module)
                            }
                            .accessibilityLabel(Text("Max Views", bundle: .module))
                            .multilineTextAlignment(.trailing)
                            .monospacedDigit()
                            .frame(width: 72)
                            #if os(iOS)
                            .keyboardType(.numberPad)
                            #endif

                            Stepper(
                                value: Binding(
                                    get: { maxAccessCount },
                                    set: { newValue in
                                        maxAccessCount = newValue
                                        maxAccessCountText = String(newValue)
                                    }
                                ),
                                in: 1...100_000
                            ) {
                                Text("Max Views", bundle: .module)
                            }
                            .labelsHidden()
                            .accessibilityLabel(Text("Max Views", bundle: .module))
                            .accessibilityValue(Text("\(maxAccessCount)"))
                        }
                    }

                    SecureField(
                        text: $password,
                        prompt: Text(
                            existing?.hasPassword == true
                                ? "New password (leave blank to keep)"
                                : "Optional access password",
                            bundle: .module
                        )
                    ) {
                        Text("Access Password", bundle: .module)
                    }
                    .privacySensitive()

                    Toggle(isOn: $hideEmail) {
                        Text("Hide my email address", bundle: .module)
                    }

                    Toggle(isOn: $disabled) {
                        Text("Disable Send", bundle: .module)
                    }
                } header: {
                    Text("Options", bundle: .module)
                }

                Section {
                    TextEditor(text: $notes)
                        .frame(minHeight: 72)
                        .privacySensitive()
                        .accessibilityLabel(Text("Private Notes", bundle: .module))
                } header: {
                    Text("Private Notes", bundle: .module)
                }
            }
            .formStyle(.grouped)
            .navigationTitle(
                existing == nil
                    ? Text("New Send", bundle: .module)
                    : Text("Edit Send", bundle: .module)
            )
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        if hasUnsavedChanges {
                            isConfirmingDiscard = true
                        } else {
                            onDismiss()
                        }
                    } label: {
                        Text("Cancel", bundle: .module)
                    }
                    .keyboardShortcut(.cancelAction)
                    .disabled(viewModel.isSubmitting)
                }
                ToolbarItem(placement: .confirmationAction) {
                    #if os(macOS)
                    let useDarkHCBlack = canSave && controlActiveState == .key && colorScheme == .dark && contrast == .increased
                    Button {
                        submit()
                    } label: {
                        let actionLabel = Group {
                            if viewModel.isSubmitting {
                                ProgressView()
                                    .controlSize(.small)
                                    .tint(useDarkHCBlack ? Color.black : nil)
                            } else if existing == nil {
                                Text("Create & Copy Link", bundle: .module)
                                    .fontWeight(.semibold)
                            } else {
                                Text("Save", bundle: .module)
                                    .fontWeight(.semibold)
                            }
                        }
                        if useDarkHCBlack {
                            actionLabel.foregroundStyle(Color.black)
                        } else {
                            actionLabel
                        }
                    }
                    .accessibilityLabel(
                        existing == nil
                            ? Text("Create & Copy Link", bundle: .module)
                            : Text("Save", bundle: .module)
                    )
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSave)
                    #else
                    Button {
                        submit()
                    } label: {
                        if viewModel.isSubmitting {
                            ProgressView()
                                .controlSize(.small)
                        } else if existing == nil {
                            Text("Create", bundle: .module)
                                .fontWeight(.semibold)
                        } else {
                            Text("Save", bundle: .module)
                                .fontWeight(.semibold)
                        }
                    }
                    .accessibilityLabel(
                        existing == nil
                            ? Text("Create & Copy Link", bundle: .module)
                            : Text("Save", bundle: .module)
                    )
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSave)
                    #endif
                }
            }
            .onAppear {
                viewModel.errorMessage = nil
                if existing == nil {
                    Task { @MainActor in
                        isNameFieldFocused = true
                    }
                }
            }
            .onDisappear {
                platformBridge.cleanupStagedSendFile(at: selectedFileURL)
                cleanupStagedSendFileFallback(selectedFileURL)
            }
        }
        .interactiveDismissDisabled(viewModel.isSubmitting || hasUnsavedChanges)
        #if os(macOS)
        .macScreenCaptureProtected()
        #else
        .presentationDragIndicator(.visible)
        #endif
        .confirmationDialog(
            Text("Discard Unsaved Changes?", bundle: .module),
            isPresented: $isConfirmingDiscard,
            titleVisibility: .visible
        ) {
            Button(role: .destructive) {
                onDismiss()
            } label: {
                Text("Discard Changes", bundle: .module)
            }
            Button(role: .cancel) {
            } label: {
                Text("Keep Editing", bundle: .module)
            }
        }
    }

    private func pickFile() {
        pickerError = nil
        Task {
            do {
                if let url = try await platformBridge.pickSendFileURL() {
                    if selectedFileURL != url {
                        platformBridge.cleanupStagedSendFile(at: selectedFileURL)
                        cleanupStagedSendFileFallback(selectedFileURL)
                    }
                    selectedFileURL = url
                    if !hasManuallyEditedName {
                        name = url.lastPathComponent
                    }
                }
            } catch {
                pickerError = error.localizedDescription
            }
        }
    }

    private func cleanupStagedSendFileFallback(_ fileURL: URL?) {
        guard let fileURL else { return }
        let stagingRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-send-staging", isDirectory: true)
            .standardizedFileURL
        let standardized = fileURL.standardizedFileURL
        guard standardized.path.hasPrefix(stagingRoot.path + "/") else { return }
        // Remove the per-upload UUID directory under `tmp/openvault-send-staging/`.
        let parentDir = standardized.deletingLastPathComponent()
        if parentDir.deletingLastPathComponent() == stagingRoot {
            try? FileManager.default.removeItem(at: parentDir)
        } else {
            try? FileManager.default.removeItem(at: standardized)
        }
    }

    private func submit() {
        let trimmedNotes = notes.trimmingCharacters(in: .whitespacesAndNewlines)
        let stagedFileURL = existing == nil ? selectedFileURL : nil
        let draft = SendDraftInput(
            type: sendType,
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            notes: trimmedNotes.isEmpty ? nil : trimmedNotes,
            text: sendType == .text ? textContent : nil,
            textHidden: textHidden,
            fileName: selectedFileURL?.lastPathComponent ?? existing?.fileName,
            deletionDate: deletionDate,
            expirationDate: hasExpirationDate ? expirationDate : nil,
            maxAccessCount: hasMaxAccessCount ? maxAccessCount : nil,
            password: password.isEmpty ? nil : password,
            disabled: disabled,
            hideEmail: hideEmail
        )

        Task {
            do {
                if let existing {
                    _ = try await viewModel.updateSend(
                        accountID: accountID,
                        sendID: existing.id,
                        draft: draft
                    )
                } else {
                    let created = try await viewModel.createSend(
                        accountID: accountID,
                        draft: draft,
                        fileURL: stagedFileURL
                    )
                    if created.publicationState.allowsSharing,
                       !created.disabled,
                       let shareLink = viewModel.shareURL(for: created, serverBaseURL: serverBaseURL) {
                        platformBridge.copySecret(shareLink, lifetime: clipboardLifetime)
                    }
                }
                // Only clean up the staged file after upload succeeds so failed uploads can be retried.
                // Cancellation cleanup still runs in `.onDisappear`.
                if let stagedFileURL {
                    platformBridge.cleanupStagedSendFile(at: stagedFileURL)
                    cleanupStagedSendFileFallback(stagedFileURL)
                    if selectedFileURL == stagedFileURL {
                        selectedFileURL = nil
                    }
                }
                onDismiss()
            } catch is FileUploadPendingError {
                // The encrypted file and upload job are durably saved on this device.
                // Clean up the temporary picker copy and dismiss the editor so the user
                // is directed to Sync Status instead of invited to submit a duplicate.
                if let stagedFileURL {
                    platformBridge.cleanupStagedSendFile(at: stagedFileURL)
                    cleanupStagedSendFileFallback(stagedFileURL)
                    if selectedFileURL == stagedFileURL {
                        selectedFileURL = nil
                    }
                }
                onDismiss()
            } catch {
                // Error surfaced via viewModel.errorMessage
            }
        }
    }
}
