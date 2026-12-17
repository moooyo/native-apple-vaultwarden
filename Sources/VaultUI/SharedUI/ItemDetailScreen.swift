import SwiftUI
import UniformTypeIdentifiers
import VaultBase
import VaultCore

/// Unified cross-platform just-in-time (JIT) single-item detail screen backed directly by `VaultStore`.
public struct ItemDetailScreen: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.dismiss) private var dismiss
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    private let store: VaultStore
    private let cipherID: String
    private let infoCommandTrigger: Int
    private let dismissOnDelete: Bool
    private let onEdit: (PlaintextCipher, String?) -> Void
    private let onCloned: (@MainActor (String) -> Void)?

    @State private var cipher: PlaintextCipher?
    @State private var currentTOTP: TOTPCodeSnapshot?
    @State private var pinnedRevealedFields: Set<DetailSecretFieldKind> = []
    @State private var hoveredRevealField: DetailSecretFieldKind?
    @State private var isLoading = false
    @State private var requiresReprompt = false
    @State private var verifiedRepromptPassword: String?
    @State private var errorMessage: String?

    @State private var showPasswordHistory = false
    @State private var showItemInfoPopover = false
    @State private var isUploadingAttachment = false
    @State private var activeAttachmentID: String?
    @State private var isDeletingPasskey = false
    @State private var attachmentPendingDeletion: PlaintextAttachment?
    @State private var passkeyPendingDeletion: PlaintextPasskey?
    @State private var isImportingAttachment = false
    @State private var exportDocument: ExportedFileDocument?
    @State private var exportStagingDir: URL?
    @State private var exportFilename = "attachment"
    @State private var isExportingAttachment = false
    @State private var totpCopied = false
    @State private var totpCopyTrigger = 0
    @State private var foregroundReloadTask: Task<Void, Never>?

    public init(
        store: VaultStore,
        cipherID: String,
        infoCommandTrigger: Int = 0,
        dismissOnDelete: Bool = false,
        onEdit: @escaping (PlaintextCipher, String?) -> Void,
        onCloned: (@MainActor (String) -> Void)? = nil
    ) {
        self.store = store
        self.cipherID = cipherID
        self.infoCommandTrigger = infoCommandTrigger
        self.dismissOnDelete = dismissOnDelete
        self.onEdit = onEdit
        self.onCloned = onCloned
    }

    public var body: some View {
        Group {
            if isLoading && cipher == nil {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let error = errorMessage, cipher == nil {
                ErrorBannerView(message: error) { Task { await load() } }
                    .frame(maxWidth: 440)
                    .padding(VaultTokens.Spacing.lg)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let cipher {
                detailScroll(cipher: cipher)
            } else if requiresReprompt {
                repromptLockedPlaceholder
            } else {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        #if os(iOS)
        .background(VaultTokens.Colors.groupedBackground)
        #endif
        .environment(\.vaultDetailResetToken, "\(cipherID):\(store.contentGeneration)")
        .toolbar { detailToolbar }
        .task(id: "\(cipherID):\(store.vaultRevision)") {
            clearTransientState()
            await load(repromptPassword: verifiedRepromptPassword)
            while !Task.isCancelled {
                guard let snap = currentTOTP else {
                    try? await Task.sleep(for: .seconds(2))
                    continue
                }
                let period = Double(max(1, snap.period))
                let rem = period - Date().timeIntervalSince1970.truncatingRemainder(dividingBy: period)
                try? await Task.sleep(for: .seconds(max(0.1, rem + 0.05)))
                guard !Task.isCancelled else { break }
                if let c = cipher, c.type == .login, c.login?.totp?.isEmpty == false {
                    currentTOTP = try? await store.engine.totpCode(cipherID: cipherID, at: Date(), repromptPassword: verifiedRepromptPassword)
                }
            }
        }
        .onChange(of: infoCommandTrigger) { _, _ in showItemInfoPopover.toggle() }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active {
                foregroundReloadTask?.cancel()
                foregroundReloadTask = nil
                clearSecretsOnBackground()
            } else if cipher == nil && !isLoading {
                foregroundReloadTask?.cancel()
                foregroundReloadTask = Task { await load() }
            }
        }
        .onChange(of: store.vaultRevision) { _, _ in
            if dismissOnDelete && store.item(for: cipherID) == nil { dismiss() }
        }
        .onDisappear {
            foregroundReloadTask?.cancel()
            foregroundReloadTask = nil
            clearTransientState()
            cleanupExportStaging()
        }
        .fileImporter(isPresented: $isImportingAttachment, allowedContentTypes: [.item]) { result in
            if case .success(let url) = result { uploadAttachment(fileURL: url) }
        }
        .fileExporter(
            isPresented: $isExportingAttachment,
            document: exportDocument,
            contentType: .data,
            defaultFilename: exportFilename
        ) { result in
            cleanupExportStaging()
            if case .success = result {
                store.toastCoordinator.show(message: String(localized: "Attachment saved", bundle: .module))
            }
        }
        .confirmationDialog(
            Text("Delete Attachment?", bundle: .module),
            isPresented: Binding(get: { attachmentPendingDeletion != nil }, set: { if !$0 { attachmentPendingDeletion = nil } }),
            titleVisibility: .visible
        ) {
            if let att = attachmentPendingDeletion {
                Button(role: .destructive) { deleteAttachment(att) } label: { Text("Delete", bundle: .module) }
            }
            Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
        }
        .confirmationDialog(
            Text("Remove Passkey?", bundle: .module),
            isPresented: Binding(get: { passkeyPendingDeletion != nil }, set: { if !$0 { passkeyPendingDeletion = nil } }),
            titleVisibility: .visible
        ) {
            if let pk = passkeyPendingDeletion {
                Button(role: .destructive) { deletePasskey(pk) } label: { Text("Remove Passkey", bundle: .module) }
            }
            Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
        }
    }

    // MARK: - Loading & Lifecycle

    private func load(repromptPassword: String? = nil) async {
        isLoading = true
        errorMessage = nil
        pinnedRevealedFields.removeAll()
        hoveredRevealField = nil
        defer { isLoading = false }
        do {
            let loaded = try await store.engine.cipherDetail(id: cipherID, repromptPassword: repromptPassword)
            guard !Task.isCancelled else { return }
            cipher = loaded
            requiresReprompt = loaded.reprompt != 0
            verifiedRepromptPassword = loaded.reprompt != 0 ? repromptPassword : nil
            if loaded.type == .login, loaded.login?.totp?.isEmpty == false {
                let snap = try? await store.engine.totpCode(cipherID: cipherID, at: Date(), repromptPassword: repromptPassword)
                guard !Task.isCancelled else { return }
                currentTOTP = snap
            } else {
                currentTOTP = nil
            }
        } catch VaultCoreError.repromptRequired {
            guard !Task.isCancelled else { return }
            cipher = nil
            currentTOTP = nil
            requiresReprompt = true
            verifiedRepromptPassword = nil
        } catch {
            guard !Task.isCancelled else { return }
            cipher = nil
            currentTOTP = nil
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    private func clearSecretsOnBackground() {
        pinnedRevealedFields.removeAll()
        hoveredRevealField = nil
        verifiedRepromptPassword = nil
        cipher = nil
        currentTOTP = nil
    }

    private func clearTransientState() {
        showPasswordHistory = false
        showItemInfoPopover = false
        hoveredRevealField = nil
    }

    private func cleanupExportStaging() {
        exportDocument = nil
        if let dir = exportStagingDir {
            try? FileManager.default.removeItem(at: dir)
            exportStagingDir = nil
        }
    }

    // MARK: - Main Detail Content

    private var rowActions: DetailRowActions {
        DetailRowActions(
            isRevealed: { field in pinnedRevealedFields.contains(field) || hoveredRevealField == field },
            copy: { value, label, isSensitive, showToast in
                store.copyPlaintext(value, label: label, cipherID: cipherID, isSensitive: isSensitive, showToast: showToast)
            },
            toggleReveal: { field in
                if pinnedRevealedFields.contains(field) {
                    pinnedRevealedFields.remove(field)
                    if hoveredRevealField == field { hoveredRevealField = nil }
                } else {
                    pinnedRevealedFields.insert(field)
                }
            },
            beginHoverReveal: { field in
                guard !requiresReprompt else { return }
                hoveredRevealField = field
            },
            endHoverReveal: { field in
                if hoveredRevealField == field { hoveredRevealField = nil }
            }
        )
    }

    private var detailPadding: CGFloat {
        #if os(iOS)
        horizontalSizeClass == .compact ? VaultTokens.Spacing.lg : VaultTokens.Spacing.xl
        #else
        VaultTokens.Spacing.xl
        #endif
    }

    private var inlineIconTarget: CGFloat {
        #if os(macOS)
        28
        #else
        VaultTokens.Spacing.minTouchTarget
        #endif
    }

    private func detailScroll(cipher: PlaintextCipher) -> some View {
        let actions = rowActions
        return ScrollView {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.lg) {
                headerView(cipher: cipher)
                if cipher.deletedDate != nil {
                    StatusNoticeBannerView(message: String(localized: "This item is in Trash.", bundle: .module))
                } else if cipher.archivedDate != nil {
                    StatusNoticeBannerView(message: String(localized: "This item is archived.", bundle: .module))
                }

                switch cipher.body {
                case .login(let login):
                    LoginDetailCards(
                        login: login,
                        cipher: cipher,
                        currentTOTP: currentTOTP,
                        actions: actions,
                        showPasswordHistory: $showPasswordHistory,
                        passkeyPendingDeletion: $passkeyPendingDeletion,
                        totpCopied: $totpCopied,
                        totpCopyTrigger: $totpCopyTrigger
                    )
                case .card(let card):
                    CardDetailCard(card: card, actions: actions)
                case .identity(let identity):
                    IdentityDetailCard(identity: identity, actions: actions)
                case .secureNote:
                    EmptyView()
                case .sshKey(let ssh):
                    SSHKeyDetailCard(ssh: ssh, actions: actions)
                }

                if let notes = cipher.notes, !notes.isEmpty { notesCard(notes: notes) }
                if !cipher.fields.isEmpty { customFieldsCard(fields: cipher.fields, actions: actions) }
                attachmentsCard(attachments: cipher.attachments, isTrashed: cipher.deletedDate != nil)
            }
            .frame(maxWidth: 720, alignment: .leading)
            .padding(detailPadding)
            .frame(maxWidth: .infinity)
        }
    }

    private func headerView(cipher: PlaintextCipher) -> some View {
        HStack(spacing: VaultTokens.Spacing.md) {
            ItemTileBadge(symbolName: cipher.type.symbolName, monogram: String(cipher.name.prefix(2)), accentColor: cipher.type.accentColor, size: 52)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(cipher.name).font(VaultTokens.Typography.title).lineLimit(2)
                    if cipher.favorite {
                        Image(systemName: "star.fill")
                            .foregroundStyle(VaultTokens.Colors.pinned)
                            .accessibilityLabel(Text("Pinned", bundle: .module))
                    }
                }
                HStack(spacing: 6) {
                    cipher.type.labelText.font(VaultTokens.Typography.footnote).foregroundStyle(.secondary)
                    if let fid = cipher.folderID, let folderName = store.folderNamesByID[fid] {
                        Text("· \(folderName)").font(VaultTokens.Typography.footnote).foregroundStyle(.secondary).lineLimit(1)
                    }
                    if cipher.reprompt != 0 {
                        StatusPillBadge(text: Text("Reprompt", bundle: .module), systemImage: "lock.fill", tint: VaultTokens.Colors.expiring)
                    }
                }
            }
            Spacer()
        }
    }

    private var repromptLockedPlaceholder: some View {
        ContentUnavailableView {
            Label { Text("Master Password Required", bundle: .module) } icon: { Image(systemName: "lock.shield.fill") }
        } description: {
            Text("Confirm your master password to view this protected item.", bundle: .module)
        } actions: {
            Button {
                store.runWithRepromptIfNeeded(
                    reprompt: 1,
                    reason: String(localized: "Confirm your master password to view this protected item.", bundle: .module)
                ) { pw in
                    await load(repromptPassword: pw)
                    if cipher == nil { throw VaultCoreError.invalidCredentials }
                }
            } label: { Text("Unlock Item", bundle: .module) }
            .buttonStyle(.glassProminent)
            .controlSize(.large)
        }
    }

    private func notesCard(notes: String) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                HStack {
                    Text("Notes", bundle: .module).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button {
                        store.copyPlaintext(notes, label: String(localized: "Notes", bundle: .module), cipherID: cipherID, isSensitive: true, showToast: true)
                    } label: {
                        Label { Text("Copy", bundle: .module) } icon: { Image(systemName: "doc.on.doc") }
                            .font(VaultTokens.Typography.caption)
                    }
                    .buttonStyle(.borderless)
                    .foregroundStyle(.secondary)
                }
                Text(notes).font(VaultTokens.Typography.body).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private func customFieldsCard(fields: [PlaintextField], actions: DetailRowActions) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: 4) {
                Text("Custom Fields", bundle: .module).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                ForEach(Array(fields.enumerated()), id: \.offset) { idx, field in
                    if idx > 0 { Divider() }
                    let labelString = field.name?.isEmpty == false ? field.name! : String(localized: "Field", bundle: .module)
                    let label = Text(labelString)
                    let val = field.value ?? ""
                    if field.type == .hidden {
                        actions.secretRow(label: label, copyLabel: labelString, value: val, field: .customField(index: idx))
                    } else {
                        actions.plainRow(label: label, copyLabel: labelString, value: val)
                    }
                }
            }
        }
    }

    private func attachmentsCard(attachments: [PlaintextAttachment], isTrashed: Bool) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                HStack {
                    Text("Attachments", bundle: .module).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                    Spacer()
                    if !isTrashed {
                        Button { isImportingAttachment = true } label: {
                            Label { Text("Add", bundle: .module) } icon: { Image(systemName: "paperclip") }
                                .font(VaultTokens.Typography.caption)
                        }
                        .buttonStyle(.borderless)
                        .disabled(isUploadingAttachment)
                    }
                }
                if attachments.isEmpty {
                    Text("No attachments", bundle: .module).font(VaultTokens.Typography.footnote).foregroundStyle(.secondary)
                } else {
                    ForEach(Array(attachments.enumerated()), id: \.element.id) { idx, att in
                        if idx > 0 { Divider() }
                        HStack {
                            Image(systemName: "doc.fill").foregroundStyle(.secondary).accessibilityHidden(true)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(att.fileName.isEmpty ? att.id : att.fileName).font(VaultTokens.Typography.body).lineLimit(1)
                                if let sizeName = att.sizeName { Text(sizeName).font(VaultTokens.Typography.caption).foregroundStyle(.secondary) }
                            }
                            Spacer()
                            Button { downloadAttachment(att) } label: {
                                Image(systemName: "arrow.down.circle")
                                    .frame(minWidth: inlineIconTarget, minHeight: inlineIconTarget)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.borderless)
                            .disabled(activeAttachmentID != nil)
                            .accessibilityLabel(Text("Download attachment", bundle: .module))
                            #if os(macOS)
                            .help(Text("Download attachment", bundle: .module))
                            #endif
                            if !isTrashed {
                                Button(role: .destructive) { attachmentPendingDeletion = att } label: {
                                    Image(systemName: "trash")
                                        .frame(minWidth: inlineIconTarget, minHeight: inlineIconTarget)
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.borderless)
                                .disabled(activeAttachmentID != nil)
                                .accessibilityLabel(Text("Delete attachment", bundle: .module))
                                #if os(macOS)
                                .help(Text("Delete attachment", bundle: .module))
                                #endif
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - Toolbar & Store-First Actions

    @ToolbarContentBuilder
    private var detailToolbar: some ToolbarContent {
        if let cipher {
            if cipher.deletedDate == nil {
                ToolbarItemGroup(placement: .primaryAction) {
                    Button { Task { await store.toggleFavorite(id: cipherID) } } label: {
                        Label {
                            Text(cipher.favorite ? "Unpin" : "Pin", bundle: .module)
                        } icon: {
                            Image(systemName: cipher.favorite ? "star.fill" : "star")
                                .foregroundStyle(cipher.favorite ? AnyShapeStyle(VaultTokens.Colors.pinned) : AnyShapeStyle(.primary))
                        }
                    }
                    Button { beginEditingFlow() } label: {
                        Label { Text("Edit", bundle: .module) } icon: { Image(systemName: "pencil") }
                    }
                }

                ToolbarSpacer(.fixed, placement: .primaryAction)
            }

            ToolbarItem(placement: .primaryAction) {
                Menu {
                    if cipher.deletedDate == nil {
                        if let item = store.item(for: cipherID) {
                            Button { store.clone(item: item, onCloned: onCloned) } label: {
                                Label { Text("Clone", bundle: .module) } icon: { Image(systemName: "plus.square.on.square") }
                            }
                        }
                        Button { showItemInfoPopover = true } label: {
                            Label { Text("Item Info", bundle: .module) } icon: { Image(systemName: "info.circle") }
                        }
                        Button {
                            Task {
                                if cipher.archivedDate == nil { await store.archive(id: cipherID) }
                                else { await store.unarchive(id: cipherID) }
                            }
                        } label: {
                            Label { Text(cipher.archivedDate == nil ? "Archive" : "Unarchive", bundle: .module) } icon: { Image(systemName: "archivebox") }
                        }
                        Divider()
                        if let item = store.item(for: cipherID) {
                            Button(role: .destructive) {
                                store.softDelete(item: item) {
                                    if dismissOnDelete { dismiss() }
                                }
                            } label: {
                                Label { Text("Move to Trash", bundle: .module) } icon: { Image(systemName: "trash") }
                            }
                        }
                    } else {
                        Button { Task { await store.restore(id: cipherID) } } label: {
                            Label { Text("Restore", bundle: .module) } icon: { Image(systemName: "arrow.uturn.backward") }
                        }
                        if let item = store.item(for: cipherID) {
                            Button(role: .destructive) { store.activeDialog = .permanentDelete(item) } label: {
                                Label { Text("Delete Permanently", bundle: .module) } icon: { Image(systemName: "trash.slash") }
                            }
                        }
                    }
                } label: {
                    Label { Text("More", bundle: .module) } icon: { Image(systemName: "ellipsis") }
                }
                .accessibilityIdentifier("item-detail-more-menu")
                .popover(isPresented: $showItemInfoPopover) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Item Info", bundle: .module).font(VaultTokens.Typography.headline)
                        if let created = cipher.creationDate {
                            LabeledContent {
                                Text(created, format: .dateTime).monospacedDigit()
                            } label: {
                                Text("Created", bundle: .module)
                            }
                            .font(VaultTokens.Typography.caption)
                        }
                        if let revised = cipher.revisionDate {
                            LabeledContent {
                                Text(revised, format: .dateTime).monospacedDigit()
                            } label: {
                                Text("Modified", bundle: .module)
                            }
                            .font(VaultTokens.Typography.caption)
                        }
                        if let id = cipher.id {
                            LabeledContent("ID") {
                                Text(id).textSelection(.enabled)
                            }
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                        }
                    }
                    .padding(VaultTokens.Spacing.lg)
                    .frame(minWidth: 260)
                }
            }
        }
    }

    private func beginEditingFlow() {
        if let cipher {
            onEdit(cipher, verifiedRepromptPassword)
            return
        }
        store.runWithRepromptIfNeeded(
            reprompt: requiresReprompt ? 1 : 0,
            reason: String(localized: "Confirm your master password to edit this protected item.", bundle: .module)
        ) { pw in
            await load(repromptPassword: pw)
            if let loaded = cipher { onEdit(loaded, pw) }
        }
    }

    private func deletePasskey(_ pk: PlaintextPasskey) {
        guard !isDeletingPasskey, let cid = pk.credentialID, !cid.isEmpty else { return }
        isDeletingPasskey = true
        Task {
            defer { isDeletingPasskey = false }
            do {
                cipher = try await store.deletePasskey(cipherID: cipherID, credentialID: cid, repromptPassword: verifiedRepromptPassword)
            } catch {
                store.errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
    }

    private func uploadAttachment(fileURL: URL) {
        guard !isUploadingAttachment else { return }
        isUploadingAttachment = true
        Task {
            defer { isUploadingAttachment = false }
            do {
                cipher = try await store.uploadAttachment(cipherID: cipherID, fileURL: fileURL, repromptPassword: verifiedRepromptPassword)
            } catch {
                store.errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
    }

    private func downloadAttachment(_ att: PlaintextAttachment) {
        guard activeAttachmentID == nil else { return }
        activeAttachmentID = att.id
        Task {
            defer { activeAttachmentID = nil }
            do {
                cleanupExportStaging()
                let staged = try await store.downloadAttachmentToTempFile(
                    cipherID: cipherID,
                    attachmentID: att.id,
                    repromptPassword: verifiedRepromptPassword
                )
                exportStagingDir = staged.fileURL.deletingLastPathComponent()
                exportFilename = staged.fileName
                exportDocument = ExportedFileDocument(fileURL: staged.fileURL)
                isExportingAttachment = true
            } catch {
                store.errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
    }

    private func deleteAttachment(_ att: PlaintextAttachment) {
        guard activeAttachmentID == nil else { return }
        activeAttachmentID = att.id
        Task {
            defer { activeAttachmentID = nil }
            do {
                cipher = try await store.deleteAttachment(cipherID: cipherID, attachmentID: att.id, repromptPassword: verifiedRepromptPassword)
            } catch {
                store.errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
    }
}
