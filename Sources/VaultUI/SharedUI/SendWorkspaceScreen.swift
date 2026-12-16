import SwiftUI
import VaultCore
import VaultPrimitives

/// Unified cross-platform Bitwarden Send workspace (list, detail, text/file create & edit).
public struct SendWorkspaceScreen: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.locale) private var locale
    @Environment(\.vaultToastCoordinator) private var toastCoordinator

    private let viewModel: SendWorkspaceViewModel
    private let accountID: String
    private let serverBaseURL: String
    private let clipboardLifetime: TimeInterval?
    private let createTrigger: Int

    @State private var selectedSendID: String?
    @State private var isPresentingCreate = false
    @State private var editingDraft: PlaintextSend?
    @State private var pendingDeleteSend: SendSummary?
    @State private var lastCreateTrigger = 0

    public init(
        viewModel: SendWorkspaceViewModel,
        accountID: String,
        serverBaseURL: String,
        clipboardLifetime: TimeInterval? = nil,
        createTrigger: Int = 0
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.serverBaseURL = serverBaseURL
        self.clipboardLifetime = clipboardLifetime
        self.createTrigger = createTrigger
    }

    public var body: some View {
        @Bindable var viewModel = viewModel
        let sends = viewModel.filteredSends

        Group {
            if viewModel.isLoading && viewModel.sends.isEmpty {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let error = viewModel.errorMessage, sends.isEmpty {
                ErrorBannerView(message: error) { Task { await viewModel.load() } }
                    .frame(maxWidth: 440)
                    .padding(VaultTokens.Spacing.lg)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if sends.isEmpty {
                ContentUnavailableView {
                    Label { Text("No Sends", bundle: .module) } icon: { Image(systemName: "paperplane") }
                } description: {
                    Text("Share encrypted text or files with an expiration date and optional password.", bundle: .module)
                } actions: {
                    Button { isPresentingCreate = true } label: { Text("New Send", bundle: .module) }
                        .buttonStyle(.borderedProminent)
                }
            } else {
                #if os(macOS)
                HStack(spacing: 0) {
                    sendList(sends: sends, viewModel: viewModel)
                        .frame(minWidth: 260, idealWidth: 310, maxWidth: 360)
                    Divider()
                    if let selected = sends.first(where: { $0.id == selectedSendID }) ?? sends.first {
                        sendDetailPane(send: selected)
                    }
                }
                #else
                List(sends) { send in
                    NavigationLink {
                        sendDetailPane(send: send)
                    } label: {
                        sendRow(send: send)
                    }
                }
                .listStyle(.insetGrouped)
                #endif
            }
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        .navigationTitle(Text("Send", bundle: .module))
        .searchable(text: $viewModel.searchQuery, prompt: Text("Search Sends", bundle: .module))
        .toolbar {
            ToolbarItem(placement: .automatic) {
                Picker(selection: $viewModel.filter) {
                    ForEach(SendFilter.allCases, id: \.self) { f in f.labelText.tag(f) }
                } label: { Text("Filter", bundle: .module) }
                .pickerStyle(.segmented)
            }
            ToolbarItem(placement: .primaryAction) {
                Button { isPresentingCreate = true } label: {
                    Label { Text("New Send", bundle: .module) } icon: { Image(systemName: "plus") }
                }
            }
        }
        .task(id: accountID) {
            await viewModel.load()
            if selectedSendID == nil { selectedSendID = viewModel.sends.first?.id }
        }
        .onChange(of: createTrigger) { _, newValue in
            if newValue != lastCreateTrigger {
                lastCreateTrigger = newValue
                isPresentingCreate = true
            }
        }
        .onChange(of: scenePhase) { _, phase in if phase != .active { viewModel.hideAllSecrets() } }
        .sheet(isPresented: $isPresentingCreate) {
            SendEditorSheet(
                mode: .create,
                viewModel: viewModel,
                onDone: { created in
                    selectedSendID = created.id
                    isPresentingCreate = false
                },
                onCancel: { isPresentingCreate = false }
            )
        }
        .sheet(item: $editingDraft) { draft in
            SendEditorSheet(
                mode: .edit(draft),
                viewModel: viewModel,
                onDone: { updated in
                    selectedSendID = updated.id
                    editingDraft = nil
                },
                onCancel: { editingDraft = nil }
            )
        }
        .confirmationDialog(
            Text("Delete Send?", bundle: .module),
            isPresented: Binding(get: { pendingDeleteSend != nil }, set: { if !$0 { pendingDeleteSend = nil } }),
            titleVisibility: .visible
        ) {
            if let target = pendingDeleteSend {
                Button(role: .destructive) {
                    Task {
                        try? await viewModel.deleteSend(sendID: target.id)
                        if selectedSendID == target.id { selectedSendID = viewModel.sends.first?.id }
                    }
                } label: { Text("Delete", bundle: .module) }
            }
            Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
        }
    }

    private func sendList(sends: [SendSummary], viewModel: SendWorkspaceViewModel) -> some View {
        List(sends, selection: $selectedSendID) { send in
            sendRow(send: send)
                .tag(send.id)
                .contextMenu {
                    Button { copyShareLink(sendID: send.id) } label: {
                        Label { Text("Copy Share Link", bundle: .module) } icon: { Image(systemName: "link") }
                    }
                    Button { beginEdit(sendID: send.id) } label: {
                        Label { Text("Edit", bundle: .module) } icon: { Image(systemName: "pencil") }
                    }
                    Button(role: .destructive) { pendingDeleteSend = send } label: {
                        Label { Text("Delete", bundle: .module) } icon: { Image(systemName: "trash") }
                    }
                }
        }
        .listStyle(.inset)
    }

    private func sendRow(send: SendSummary) -> some View {
        HStack(spacing: VaultTokens.Spacing.md) {
            ItemTileBadge(symbolName: send.type.symbolName, accentColor: send.type.accentColor, size: 36)
            VStack(alignment: .leading, spacing: 2) {
                Text(send.name).font(VaultTokens.Typography.headline).lineLimit(1)
                HStack(spacing: 6) {
                    send.type.labelText.font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                    if send.disabled {
                        StatusPillBadge(text: Text("Disabled", bundle: .module), tint: .orange)
                    }
                    if send.hasPassword {
                        Image(systemName: "lock.fill").font(.caption2).foregroundStyle(.secondary)
                    }
                }
            }
            Spacer()
        }
    }

    private func sendDetailPane(send: SendSummary) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.lg) {
                HStack(spacing: VaultTokens.Spacing.md) {
                    ItemTileBadge(symbolName: send.type.symbolName, accentColor: send.type.accentColor, size: 48)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(send.name).font(.title2.weight(.bold))
                        HStack(spacing: 8) {
                            send.type.labelText.font(VaultTokens.Typography.footnote).foregroundStyle(.secondary)
                            Text("· Views: \(send.accessCount)", bundle: .module)
                                .font(VaultTokens.Typography.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    Button { beginEdit(sendID: send.id) } label: { Text("Edit", bundle: .module) }
                        .buttonStyle(.bordered)
                    Button(role: .destructive) { pendingDeleteSend = send } label: { Image(systemName: "trash") }
                        .buttonStyle(.bordered)
                }

                if let detail = viewModel.selectedDetail, detail.id == send.id {
                    if let url = detail.shareURL, !url.isEmpty {
                        ConcentricRectangleCard {
                            VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                                CopyableFieldRow(
                                    label: Text("Share Link", bundle: .module),
                                    value: url,
                                    monospaced: true,
                                    onCopy: {
                                        platformBridge.copyPlaintext(url)
                                        showToast(VaultSharedStrings.localized("Link copied", locale: locale))
                                    }
                                )
                                if let parsedShareURL = URL(string: url) {
                                    ShareLink(item: parsedShareURL) {
                                        Label { Text("Share Link", bundle: .module) } icon: { Image(systemName: "square.and.arrow.up") }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                            }
                        }
                    }
                    if detail.type == .text, let text = detail.text, !text.isEmpty {
                        ConcentricRectangleCard {
                            CopyableFieldRow(
                                label: Text("Text", bundle: .module),
                                value: text,
                                isSecret: detail.textHidden,
                                isRevealed: !detail.textHidden || viewModel.revealedFields.contains(.text),
                                onCopy: { platformBridge.copySecret(text, lifetime: clipboardLifetime) },
                                onToggleReveal: {
                                    if viewModel.revealedFields.contains(.text) {
                                        viewModel.hideSecret(field: .text)
                                    } else {
                                        Task { _ = try? await viewModel.revealSecret(sendID: send.id, field: .text) }
                                    }
                                }
                            )
                        }
                    }
                    if detail.type == .file, let fileName = detail.fileName {
                        ConcentricRectangleCard {
                            HStack {
                                Image(systemName: "doc.fill").foregroundStyle(.secondary)
                                Text(fileName).font(VaultTokens.Typography.body)
                                Spacer()
                                if let size = detail.fileSizeName {
                                    Text(size).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                    if let notes = detail.notes, !notes.isEmpty {
                        ConcentricRectangleCard {
                            CopyableFieldRow(
                                label: Text("Notes", bundle: .module),
                                value: notes,
                                onCopy: { platformBridge.copySecret(notes, lifetime: clipboardLifetime) }
                            )
                        }
                    }
                } else {
                    ProgressView().frame(maxWidth: .infinity, alignment: .center).padding()
                }

                ConcentricRectangleCard {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Deletion Date: \(send.deletionDate, format: .dateTime)", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                        if let exp = send.expirationDate {
                            Text("Expiration Date: \(exp, format: .dateTime)", bundle: .module)
                                .font(VaultTokens.Typography.footnote)
                        }
                        if send.hasPassword {
                            Button(role: .destructive) {
                                Task {
                                    _ = try? await viewModel.removePassword(sendID: send.id)
                                    await viewModel.loadDetail(sendID: send.id)
                                }
                            } label: { Text("Remove Password", bundle: .module) }
                            .buttonStyle(.bordered)
                        }
                    }
                }
            }
            .frame(maxWidth: 680, alignment: .leading)
            .padding(VaultTokens.Spacing.xl)
            .frame(maxWidth: .infinity)
        }
        .task(id: send.id) { await viewModel.loadDetail(sendID: send.id) }
    }

    private func copyShareLink(sendID: String) {
        Task {
            if let link = try? await viewModel.fetchSecretForCopy(sendID: sendID, field: .shareURL), !link.isEmpty {
                platformBridge.copyPlaintext(link)
                showToast(VaultSharedStrings.localized("Link copied", locale: locale))
            }
        }
    }

    private func beginEdit(sendID: String) {
        Task {
            if let draft = try? await viewModel.loadEditDraft(sendID: sendID) {
                editingDraft = draft
            }
        }
    }

    private func showToast(_ message: String) {
        toastCoordinator?.show(message: message, duration: VaultMotion.resultToastDuration)
    }
}

// MARK: - Concise Send Editor Sheet

private struct SendEditorSheet: View {
    enum Mode {
        case create
        case edit(PlaintextSend)
    }

    @Environment(\.platformBridge) private var platformBridge
    let mode: Mode
    let viewModel: SendWorkspaceViewModel
    let onDone: (SendSummary) -> Void
    let onCancel: () -> Void

    @State private var type: SendType = .text
    @State private var name = ""
    @State private var text = ""
    @State private var textHidden = false
    @State private var notes = ""
    @State private var password = ""
    @State private var maxAccessText = ""
    @State private var deletionDate = Date(timeIntervalSinceNow: 7 * 86_400)
    @State private var hideEmail = false
    @State private var disabled = false
    @State private var stagedFileURL: URL?
    @State private var fileName = ""
    @State private var errorMessage: String?

    private var isEditing: Bool { if case .edit = mode { true } else { false } }

    var body: some View {
        NavigationStack {
            Form {
                if let errorMessage { Section { ErrorBannerView(message: errorMessage) } }

                Section {
                    if !isEditing {
                        Picker(selection: $type) {
                            ForEach([SendType.text, .file], id: \.self) { t in t.labelText.tag(t) }
                        } label: { Text("Type", bundle: .module) }
                        .pickerStyle(.segmented)
                    }
                    TextField(text: $name, prompt: Text("Send name", bundle: .module)) { Text("Name", bundle: .module) }
                }

                if type == .text {
                    Section {
                        TextEditor(text: $text).frame(minHeight: 100)
                        Toggle(isOn: $textHidden) { Text("Hide text by default", bundle: .module) }
                    } header: { Text("Text", bundle: .module) }
                } else if !isEditing {
                    Section {
                        HStack {
                            Text(fileName.isEmpty ? "No file selected" : fileName)
                                .foregroundStyle(fileName.isEmpty ? .secondary : .primary)
                            Spacer()
                            Button { pickFile() } label: { Text("Choose File…", bundle: .module) }
                        }
                    } header: { Text("File", bundle: .module) }
                }

                Section {
                    DatePicker(selection: $deletionDate, in: Date()...) { Text("Deletion Date", bundle: .module) }
                    TextField(text: $maxAccessText, prompt: Text("Unlimited", bundle: .module)) {
                        Text("Maximum Views", bundle: .module)
                    }
                    SecureField(text: $password, prompt: Text("Optional password", bundle: .module)) {
                        Text("Password", bundle: .module)
                    }
                    Toggle(isOn: $hideEmail) { Text("Hide my email", bundle: .module) }
                    Toggle(isOn: $disabled) { Text("Disable Send", bundle: .module) }
                } header: { Text("Options", bundle: .module) }

                Section {
                    TextEditor(text: $notes).frame(minHeight: 64)
                } header: { Text("Private Notes", bundle: .module) }
            }
            .formStyle(.grouped)
            .navigationTitle(Text(isEditing ? "Edit Send" : "New Send", bundle: .module))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button { cleanup(); onCancel() } label: { Text("Cancel", bundle: .module) }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button { submit() } label: {
                        if viewModel.isSubmitting { ProgressView().controlSize(.small) } else { Text("Save", bundle: .module) }
                    }
                    .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || (type == .file && !isEditing && stagedFileURL == nil) || viewModel.isSubmitting)
                }
            }
            .onAppear { populateIfEditing() }
            .onDisappear { cleanup() }
        }
        #if os(macOS)
        .frame(minWidth: 460, idealWidth: 500, minHeight: 500, idealHeight: 600)
        #endif
    }

    private func populateIfEditing() {
        guard case .edit(let s) = mode else { return }
        type = s.type
        name = s.name
        text = s.text ?? ""
        textHidden = s.textHidden
        notes = s.notes ?? ""
        maxAccessText = s.maxAccessCount.map(String.init) ?? ""
        deletionDate = s.deletionDate
        hideEmail = s.hideEmail
        disabled = s.disabled
        fileName = s.fileName ?? ""
    }

    private func pickFile() {
        Task {
            do {
                if let url = try await platformBridge.pickSendFileURL() {
                    if let prev = stagedFileURL { platformBridge.cleanupStagedSendFile(at: prev) }
                    stagedFileURL = url
                    fileName = url.lastPathComponent
                }
            } catch { errorMessage = error.localizedDescription }
        }
    }

    private func submit() {
        let draft = SendDraftInput(
            type: type,
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            notes: notes.isEmpty ? nil : notes,
            text: type == .text ? text : nil,
            textHidden: textHidden,
            fileName: fileName.isEmpty ? nil : fileName,
            password: password.isEmpty ? nil : password,
            maxAccessCount: Int(maxAccessText.trimmingCharacters(in: .whitespacesAndNewlines)),
            expirationDate: nil,
            deletionDate: deletionDate,
            hideEmail: hideEmail,
            disabled: disabled
        )
        Task {
            do {
                let result: SendSummary
                switch mode {
                case .create:
                    result = try await viewModel.createSend(draft: draft, fileURL: stagedFileURL)
                case .edit(let existing):
                    result = try await viewModel.updateSend(sendID: existing.id, draft: draft)
                }
                cleanup()
                onDone(result)
            } catch { errorMessage = error.localizedDescription }
        }
    }

    private func cleanup() {
        if let url = stagedFileURL {
            stagedFileURL = nil
            platformBridge.cleanupStagedSendFile(at: url)
        }
    }
}
