import SwiftUI
import VaultCoreAPI
import VaultDesignSystem
import VaultProtocol
import VaultViewModels

/// Bitwarden Send workspace supporting All/Text/File filtering, search, creation/editing
/// of text and file Sends via `PlatformBridge`, real share link copying, password removal,
/// and confirmed deletion.
public struct SendWorkspaceScreen: View {
    @Environment(\.platformBridge) private var platformBridge

    private let viewModel: SendWorkspaceViewModel
    private let accountID: String
    private let serverBaseURL: String

    @State private var selectedSend: PlaintextSend?
    @State private var isPresentingCreateSheet = false
    @State private var editingSend: PlaintextSend?
    @State private var pendingDeleteSend: PlaintextSend?
    @State private var copiedSendID: String?

    public init(
        viewModel: SendWorkspaceViewModel,
        accountID: String,
        serverBaseURL: String
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.serverBaseURL = serverBaseURL
    }

    public var body: some View {
        @Bindable var viewModel = viewModel

        VStack(spacing: 0) {
            Picker(selection: $viewModel.filter) {
                ForEach(SendFilter.allCases, id: \.self) { filter in
                    filter.labelText.tag(filter)
                }
            } label: {
                Text("Filter Sends", bundle: .module)
            }
            .pickerStyle(.segmented)
            .padding(.horizontal, VaultTokens.Spacing.lg)
            .padding(.vertical, VaultTokens.Spacing.sm)

            Group {
                if viewModel.isLoading && viewModel.sends.isEmpty {
                    ProgressView()
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if viewModel.filteredSends.isEmpty {
                    emptyStateView
                } else {
                    List {
                        if let error = viewModel.errorMessage {
                            Section {
                                ErrorBannerView(message: error) {
                                    Task { await viewModel.load(accountID: accountID) }
                                }
                            }
                        }

                        ForEach(viewModel.filteredSends) { send in
                            sendRow(send)
                        }
                    }
                    #if os(iOS)
                    .listStyle(.insetGrouped)
                    #else
                    .listStyle(.inset)
                    #endif
                }
            }
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        .searchable(
            text: $viewModel.searchQuery,
            prompt: Text("Search Sends", bundle: .module)
        )
        .navigationTitle(Text("Send", bundle: .module))
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    isPresentingCreateSheet = true
                } label: {
                    Label {
                        Text("New Send", bundle: .module)
                    } icon: {
                        Image(systemName: "plus")
                    }
                }
            }
        }
        .task(id: accountID) {
            await viewModel.load(accountID: accountID)
        }
        .sheet(isPresented: $isPresentingCreateSheet) {
            SendEditorSheet(
                viewModel: viewModel,
                accountID: accountID,
                existing: nil,
                onDismiss: { isPresentingCreateSheet = false }
            )
        }
        .sheet(item: $editingSend) { send in
            SendEditorSheet(
                viewModel: viewModel,
                accountID: accountID,
                existing: send,
                onDismiss: { editingSend = nil }
            )
        }
        .sheet(item: $selectedSend) { send in
            SendDetailSheet(
                send: send,
                shareURL: viewModel.shareURL(for: send, serverBaseURL: serverBaseURL),
                isSubmitting: viewModel.isSubmitting,
                onCopyLink: { link in
                    platformBridge.copyPlaintext(link)
                },
                onEdit: {
                    selectedSend = nil
                    editingSend = send
                },
                onRemovePassword: {
                    Task {
                        if let updated = try? await viewModel.removePassword(
                            accountID: accountID,
                            sendID: send.id
                        ) {
                            selectedSend = updated
                        }
                    }
                },
                onDelete: {
                    selectedSend = nil
                    pendingDeleteSend = send
                },
                onClose: {
                    selectedSend = nil
                }
            )
        }
        .alert(
            Text("Delete Send?", bundle: .module),
            isPresented: Binding(
                get: { pendingDeleteSend != nil },
                set: { presented in
                    if !presented { pendingDeleteSend = nil }
                }
            )
        ) {
            Button(role: .cancel) {
                pendingDeleteSend = nil
            } label: {
                Text("Cancel", bundle: .module)
            }
            Button(role: .destructive) {
                if let send = pendingDeleteSend {
                    pendingDeleteSend = nil
                    Task {
                        _ = try? await viewModel.deleteSend(accountID: accountID, sendID: send.id)
                    }
                }
            } label: {
                Text("Delete", bundle: .module)
            }
        } message: {
            if let send = pendingDeleteSend {
                Text("Permanently delete \"\(send.name)\"? Anyone with the link will immediately lose access.", bundle: .module)
            }
        }
    }

    // MARK: - Subviews

    private var emptyStateView: some View {
        Group {
            if !viewModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                ContentUnavailableView {
                    Label {
                        Text("No Matching Sends", bundle: .module)
                    } icon: {
                        Image(systemName: "magnifyingglass")
                    }
                } description: {
                    Text("No Sends match your search or filter.", bundle: .module)
                }
            } else {
                ContentUnavailableView {
                    Label {
                        Text("No Sends Yet", bundle: .module)
                    } icon: {
                        Image(systemName: "paperplane")
                    }
                } description: {
                    Text("Share encrypted text or files with an expiration date and optional password.", bundle: .module)
                } actions: {
                    ProminentActionButton(
                        "Create Send",
                        bundle: .module,
                        systemImage: "plus",
                        fullWidth: false
                    ) {
                        isPresentingCreateSheet = true
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func sendRow(_ send: PlaintextSend) -> some View {
        let shareLink = viewModel.shareURL(for: send, serverBaseURL: serverBaseURL)
        let isExpired = send.expirationDate.map { $0 <= Date() } ?? false

        return HStack(spacing: VaultTokens.Spacing.md) {
            Button {
                selectedSend = send
            } label: {
                HStack(spacing: VaultTokens.Spacing.md) {
                    ItemTileBadge(
                        symbolName: send.type.symbolName,
                        monogram: send.name,
                        accentColor: send.type.accentColor,
                        size: 36
                    )

                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                        Text(send.name)
                            .font(VaultTokens.Typography.headline)
                            .foregroundStyle(.primary)
                            .lineLimit(1)

                        HStack(spacing: VaultTokens.Spacing.xs) {
                            if let maxAccess = send.maxAccessCount {
                                Text("Views: \(send.accessCount)/\(maxAccess)", bundle: .module)
                            } else {
                                Text("Views: \(send.accessCount)", bundle: .module)
                            }
                            Text("·")
                            Text("Deletes \(send.deletionDate, style: .relative)", bundle: .module)
                        }
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)

                        HStack(spacing: VaultTokens.Spacing.xs) {
                            if send.hasPassword {
                                StatusPillBadge(
                                    text: Text("Password", bundle: .module),
                                    systemImage: "lock.fill",
                                    tint: .blue
                                )
                            }
                            if send.disabled {
                                StatusPillBadge(
                                    text: Text("Disabled", bundle: .module),
                                    systemImage: "nosign",
                                    tint: .secondary
                                )
                            }
                            if isExpired {
                                StatusPillBadge(
                                    text: Text("Expired", bundle: .module),
                                    systemImage: "clock.badge.exclamationmark",
                                    tint: VaultTokens.Colors.fair
                                )
                            }
                        }
                    }

                    Spacer(minLength: VaultTokens.Spacing.xs)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            InlineCopyBadge(
                isPresented: Binding(
                    get: { copiedSendID == send.id },
                    set: { presented in
                        if !presented && copiedSendID == send.id {
                            copiedSendID = nil
                        }
                    }
                )
            )

            if let shareLink {
                Button {
                    platformBridge.copyPlaintext(shareLink)
                    copiedSendID = send.id
                } label: {
                    Image(systemName: "link")
                        .foregroundStyle(Color.accentColor)
                        .frame(
                            minWidth: VaultTokens.Spacing.minTouchTarget,
                            minHeight: VaultTokens.Spacing.minTouchTarget
                        )
                }
                .buttonStyle(.plain)
                .accessibilityLabel(Text("Copy share link", bundle: .module))
            }
        }
        .padding(.vertical, VaultTokens.Spacing.xxs)
        .contextMenu {
            if let shareLink {
                Button {
                    platformBridge.copyPlaintext(shareLink)
                    copiedSendID = send.id
                } label: {
                    Label {
                        Text("Copy Link", bundle: .module)
                    } icon: {
                        Image(systemName: "link")
                    }
                }
            }

            Button {
                editingSend = send
            } label: {
                Label {
                    Text("Edit", bundle: .module)
                } icon: {
                    Image(systemName: "pencil")
                }
            }

            if send.hasPassword {
                Button {
                    Task {
                        _ = try? await viewModel.removePassword(accountID: accountID, sendID: send.id)
                    }
                } label: {
                    Label {
                        Text("Remove Password", bundle: .module)
                    } icon: {
                        Image(systemName: "lock.open")
                    }
                }
            }

            Divider()

            Button(role: .destructive) {
                pendingDeleteSend = send
            } label: {
                Label {
                    Text("Delete", bundle: .module)
                } icon: {
                    Image(systemName: "trash")
                }
            }
        }
    }
}

// MARK: - Send Detail Sheet

private struct SendDetailSheet: View {
    let send: PlaintextSend
    let shareURL: String?
    let isSubmitting: Bool
    let onCopyLink: (String) -> Void
    let onEdit: () -> Void
    let onRemovePassword: () -> Void
    let onDelete: () -> Void
    let onClose: () -> Void

    @State private var copiedLink = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.lg) {
                    HStack(spacing: VaultTokens.Spacing.md) {
                        ItemTileBadge(
                            symbolName: send.type.symbolName,
                            monogram: send.name,
                            accentColor: send.type.accentColor,
                            size: 44
                        )
                        VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                            Text(send.name)
                                .font(VaultTokens.Typography.title)
                            send.type.labelText
                                .font(VaultTokens.Typography.footnote)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                    }

                    if let shareURL {
                        ConcentricRectangleCard {
                            VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                                HStack {
                                    Text("Share Link", bundle: .module)
                                        .font(VaultTokens.Typography.footnote.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                    InlineCopyBadge(isPresented: $copiedLink)
                                }

                                Text(shareURL)
                                    .font(VaultTokens.Typography.monospacedSecret)
                                    .textSelection(.enabled)

                                ProminentActionButton(
                                    "Copy Share Link",
                                    bundle: .module,
                                    systemImage: "link"
                                ) {
                                    onCopyLink(shareURL)
                                    copiedLink = true
                                }
                            }
                        }
                    }

                    if send.type == .text, let text = send.text, !text.isEmpty {
                        ConcentricRectangleCard {
                            VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                                Text("Text Content", bundle: .module)
                                    .font(VaultTokens.Typography.footnote.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                Text(text)
                                    .font(VaultTokens.Typography.body)
                                    .privacySensitive()
                                    .textSelection(.enabled)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    } else if send.type == .file, let fileName = send.fileName {
                        ConcentricRectangleCard {
                            LabeledContent {
                                Text(send.fileSizeName ?? "")
                                    .foregroundStyle(.secondary)
                            } label: {
                                Label(fileName, systemImage: "doc.fill")
                            }
                        }
                    }

                    ConcentricRectangleCard {
                        VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                            LabeledContent {
                                if let maxAccess = send.maxAccessCount {
                                    Text("\(send.accessCount) / \(maxAccess)")
                                } else {
                                    Text("\(send.accessCount)")
                                }
                            } label: {
                                Text("Access Count", bundle: .module)
                                    .foregroundStyle(.secondary)
                            }

                            LabeledContent {
                                Text(send.deletionDate, format: .dateTime.year().month().day().hour().minute())
                            } label: {
                                Text("Deletion Date", bundle: .module)
                                    .foregroundStyle(.secondary)
                            }

                            if let expiration = send.expirationDate {
                                LabeledContent {
                                    Text(expiration, format: .dateTime.year().month().day().hour().minute())
                                } label: {
                                    Text("Expiration Date", bundle: .module)
                                        .foregroundStyle(.secondary)
                                }
                            }

                            LabeledContent {
                                Text(send.hasPassword ? "Protected" : "None", bundle: .module)
                            } label: {
                                Text("Password", bundle: .module)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .font(VaultTokens.Typography.subheadline)
                    }

                    if send.hasPassword {
                        Button {
                            onRemovePassword()
                        } label: {
                            Label {
                                Text("Remove Password", bundle: .module)
                            } icon: {
                                Image(systemName: "lock.open")
                            }
                            .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .disabled(isSubmitting)
                    }

                    Button(role: .destructive) {
                        onDelete()
                    } label: {
                        Label {
                            Text("Delete Send", bundle: .module)
                        } icon: {
                            Image(systemName: "trash")
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .disabled(isSubmitting)
                }
                .padding(VaultTokens.Spacing.lg)
            }
            .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
            .navigationTitle(Text("Send Details", bundle: .module))
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        onClose()
                    } label: {
                        Text("Done", bundle: .module)
                    }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        onEdit()
                    } label: {
                        Text("Edit", bundle: .module)
                    }
                }
            }
        }
    }
}

// MARK: - Send Editor Sheet

private struct SendEditorSheet: View {
    @Environment(\.platformBridge) private var platformBridge

    let viewModel: SendWorkspaceViewModel
    let accountID: String
    let existing: PlaintextSend?
    let onDismiss: () -> Void

    @State private var sendType: SendType
    @State private var name: String
    @State private var textContent: String
    @State private var textHidden: Bool
    @State private var notes: String
    @State private var selectedFileURL: URL?
    @State private var deletionDate: Date
    @State private var hasExpirationDate: Bool
    @State private var expirationDate: Date
    @State private var hasMaxAccessCount: Bool
    @State private var maxAccessCount: Int
    @State private var password: String = ""
    @State private var disabled: Bool
    @State private var hideEmail: Bool
    @State private var pickerError: String?

    init(
        viewModel: SendWorkspaceViewModel,
        accountID: String,
        existing: PlaintextSend?,
        onDismiss: @escaping () -> Void
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.existing = existing
        self.onDismiss = onDismiss

        let defaultDeletion = Date().addingTimeInterval(7 * 24 * 60 * 60)
        _sendType = State(initialValue: existing?.type ?? .text)
        _name = State(initialValue: existing?.name ?? "")
        _textContent = State(initialValue: existing?.text ?? "")
        _textHidden = State(initialValue: existing?.textHidden ?? false)
        _notes = State(initialValue: existing?.notes ?? "")
        _deletionDate = State(initialValue: existing?.deletionDate ?? defaultDeletion)
        _hasExpirationDate = State(initialValue: existing?.expirationDate != nil)
        _expirationDate = State(initialValue: existing?.expirationDate ?? defaultDeletion)
        _hasMaxAccessCount = State(initialValue: existing?.maxAccessCount != nil)
        _maxAccessCount = State(initialValue: existing?.maxAccessCount ?? 5)
        _disabled = State(initialValue: existing?.disabled ?? false)
        _hideEmail = State(initialValue: existing?.hideEmail ?? false)
    }

    private var canSave: Bool {
        guard !viewModel.isSubmitting else { return false }
        guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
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
                        text: $name,
                        prompt: Text("Send name", bundle: .module)
                    ) {
                        Text("Name", bundle: .module)
                    }
                } header: {
                    Text("Details", bundle: .module)
                }

                if sendType == .text {
                    Section {
                        TextEditor(text: $textContent)
                            .frame(minHeight: 110)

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
                        Stepper(value: $maxAccessCount, in: 1...1000) {
                            Text("Max Views: \(maxAccessCount)", bundle: .module)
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
                        onDismiss()
                    } label: {
                        Text("Cancel", bundle: .module)
                    }
                    .disabled(viewModel.isSubmitting)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        submit()
                    } label: {
                        if viewModel.isSubmitting {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Text("Save", bundle: .module)
                                .fontWeight(.semibold)
                        }
                    }
                    .disabled(!canSave)
                }
            }
        }
    }

    private func pickFile() {
        pickerError = nil
        Task {
            do {
                if let url = try await platformBridge.pickSendFileURL() {
                    selectedFileURL = url
                    if name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        name = url.lastPathComponent
                    }
                }
            } catch {
                pickerError = error.localizedDescription
            }
        }
    }

    private func submit() {
        let trimmedNotes = notes.trimmingCharacters(in: .whitespacesAndNewlines)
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
                    _ = try await viewModel.createSend(
                        accountID: accountID,
                        draft: draft,
                        fileURL: selectedFileURL
                    )
                }
                onDismiss()
            } catch {
                // Error surfaced via viewModel.errorMessage
            }
        }
    }
}
