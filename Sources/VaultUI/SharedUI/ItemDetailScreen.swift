import SwiftUI
import UniformTypeIdentifiers
import VaultBase
import VaultCore

#if os(macOS)
/// Optional macOS toolbar search configuration attached directly to `ItemDetailScreen`
/// so `.searchable(placement: .toolbar)` sits flush beside `.primaryAction` buttons without an extra flexible spacer.
public struct MacToolbarSearchConfig {
    public let text: Binding<String>
    public let isPresented: Binding<Bool>
    public let prompt: Text
    public let onSubmitOrArrowDown: (() -> Void)?

    public init(
        text: Binding<String>,
        isPresented: Binding<Bool>,
        prompt: Text,
        onSubmitOrArrowDown: (() -> Void)? = nil
    ) {
        self.text = text
        self.isPresented = isPresented
        self.prompt = prompt
        self.onSubmitOrArrowDown = onSubmitOrArrowDown
    }
}
#endif

/// Cross-platform just-in-time single-item detail screen with in-place editing, aligned with
/// `iPhone-Item`, `iPad-Vault`, `Mac-Vault`, and `Mac-Trash`.
public struct ItemDetailScreen: View {
    private enum DetailFileImportKind {
        case attachment
        case qrImage
        case sshKey
    }

    private enum DetailAlert: Identifiable {
        case deleteAttachment(PlaintextAttachment)
        case deletePasskey(PlaintextPasskey)
        case discardInlineEdit
        case replaceInlineSSHKey

        var id: String {
            switch self {
            case .deleteAttachment(let att): "deleteAttachment-\(att.id)"
            case .deletePasskey(let pk): "deletePasskey-\(pk.credentialID ?? "unknown")"
            case .discardInlineEdit: "discardInlineEdit"
            case .replaceInlineSSHKey: "replaceInlineSSHKey"
            }
        }
    }

    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.dismiss) private var dismiss
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    private let store: VaultStore
    private let cipherID: String
    private let infoCommandTrigger: Int
    private let editCommandTrigger: Int
    private let dismissOnDelete: Bool
    private let onEdit: ((PlaintextCipher, String?) -> Void)?
    private let onCloned: (@MainActor (String) -> Void)?
    private let autoOpenEdit: Bool
    private let onAutoOpenEditConsumed: (@MainActor () -> Void)?
    private let autoOpenInfo: Bool
    private let onAutoOpenInfoConsumed: (@MainActor () -> Void)?
    #if os(macOS)
    private let macToolbarSearch: MacToolbarSearchConfig?
    #endif

    @State private var cipher: PlaintextCipher?
    @State private var currentTOTP: TOTPCodeSnapshot?
    @State private var inlineEditor: ItemEditViewModel?
    @State private var needsReloadAfterInlineEdit = false
    @State private var pendingEditAfterLoad = false
    @State private var pinnedRevealedFields: Set<DetailSecretFieldKind> = []
    @State private var isLoading = false
    @State private var loadGeneration: UInt64 = 0
    @State private var requiresReprompt = false
    @State private var verifiedRepromptPassword: String?
    @State private var errorMessage: String?

    @State private var showInlinePassword = false
    @State private var showInlineCardCode = false
    @State private var showInlineIdentityDetails = false
    @State private var inlineRevealedCustomFieldIDs: Set<UUID> = []
    @State private var inlineImportError: String?

    @State private var showPasswordHistory = false
    @State private var showItemInfoPopover = false
    @State private var isUploadingAttachment = false
    @State private var activeAttachmentID: String?
    @State private var isDeletingPasskey = false
    @State private var activeAlert: DetailAlert?
    @State private var isFileImporterPresented = false
    @State private var activeFileImportKind: DetailFileImportKind = .attachment
    #if os(iOS)
    @State private var isScanningInlineQRCamera = false
    #endif
    @State private var exportDocument: ExportedFileDocument?
    @State private var exportStagingDir: URL?
    @State private var exportFilename = "attachment"
    @State private var isExportingAttachment = false
    @State private var totpCopied = false
    @State private var totpCopyTrigger = 0
    @State private var foregroundReloadTask: Task<Void, Never>?
    @State private var saveTask: Task<Void, Never>?
    @State private var passkeyTask: Task<Void, Never>?
    @State private var uploadTask: Task<Void, Never>?
    @State private var attachmentActionTask: Task<Void, Never>?

    private static let maxQRImageBytes = 16 * 1024 * 1024
    private static let maxSSHKeyBytes = 1 * 1024 * 1024

    #if os(macOS)
    public init(
        store: VaultStore,
        cipherID: String,
        infoCommandTrigger: Int = 0,
        editCommandTrigger: Int = 0,
        dismissOnDelete: Bool = false,
        macToolbarSearch: MacToolbarSearchConfig? = nil,
        onEdit: ((PlaintextCipher, String?) -> Void)? = nil,
        onCloned: (@MainActor (String) -> Void)? = nil,
        autoOpenEdit: Bool = false,
        onAutoOpenEditConsumed: (@MainActor () -> Void)? = nil,
        autoOpenInfo: Bool = false,
        onAutoOpenInfoConsumed: (@MainActor () -> Void)? = nil
    ) {
        self.store = store
        self.cipherID = cipherID
        self.infoCommandTrigger = infoCommandTrigger
        self.editCommandTrigger = editCommandTrigger
        self.dismissOnDelete = dismissOnDelete
        self.macToolbarSearch = macToolbarSearch
        self.onEdit = onEdit
        self.onCloned = onCloned
        self.autoOpenEdit = autoOpenEdit
        self.onAutoOpenEditConsumed = onAutoOpenEditConsumed
        self.autoOpenInfo = autoOpenInfo
        self.onAutoOpenInfoConsumed = onAutoOpenInfoConsumed
    }
    #else
    public init(
        store: VaultStore,
        cipherID: String,
        infoCommandTrigger: Int = 0,
        editCommandTrigger: Int = 0,
        dismissOnDelete: Bool = false,
        onEdit: ((PlaintextCipher, String?) -> Void)? = nil,
        onCloned: (@MainActor (String) -> Void)? = nil,
        autoOpenEdit: Bool = false,
        onAutoOpenEditConsumed: (@MainActor () -> Void)? = nil,
        autoOpenInfo: Bool = false,
        onAutoOpenInfoConsumed: (@MainActor () -> Void)? = nil
    ) {
        self.store = store
        self.cipherID = cipherID
        self.infoCommandTrigger = infoCommandTrigger
        self.editCommandTrigger = editCommandTrigger
        self.dismissOnDelete = dismissOnDelete
        self.onEdit = onEdit
        self.onCloned = onCloned
        self.autoOpenEdit = autoOpenEdit
        self.onAutoOpenEditConsumed = onAutoOpenEditConsumed
        self.autoOpenInfo = autoOpenInfo
        self.onAutoOpenInfoConsumed = onAutoOpenInfoConsumed
    }
    #endif

    private var isEditing: Bool { inlineEditor != nil }

    private var isPhoneCompact: Bool {
        #if os(iOS)
        horizontalSizeClass == .compact
        #else
        false
        #endif
    }

    private var maxDetailWidth: CGFloat {
        #if os(macOS)
        560
        #else
        isPhoneCompact ? .infinity : 540
        #endif
    }

    private var passkeyPendingDeletionBinding: Binding<PlaintextPasskey?> {
        Binding(
            get: {
                if case .deletePasskey(let pk) = activeAlert { return pk }
                return nil
            },
            set: { newValue in
                if let pk = newValue {
                    activeAlert = .deletePasskey(pk)
                } else if case .deletePasskey = activeAlert {
                    activeAlert = nil
                }
            }
        )
    }

    public var body: some View {
        Group {
            if let editor = inlineEditor {
                inlineEditScroll(cipher: cipher ?? editor.draft, editor: editor)
            } else if isLoading && cipher == nil {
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
        .background(VaultTokens.Colors.groupedBackground)
        #if os(iOS)
        .navigationBarBackButtonHidden(isEditing)
        #endif
        .environment(\.vaultDetailResetToken, "\(cipherID):\(store.contentGeneration)")
        .toolbar { detailToolbar }
        .task(id: "\(cipherID):\(store.vaultRevision)") {
            let switchedItem = (cipher?.id != cipherID)
            if switchedItem {
                cancelPendingTasks()
                needsReloadAfterInlineEdit = false
                dismissInlineEditor(reloadIfNeeded: false)
                let nextItem = store.item(for: cipherID)
                let nextRequiresReprompt = (nextItem?.reprompt ?? 1) != 0
                if nextRequiresReprompt || !store.isForegroundReady {
                    cipher = nil
                    currentTOTP = nil
                }
                pinnedRevealedFields.removeAll()
                clearTransientState()
                verifiedRepromptPassword = nil
            } else if inlineEditor != nil {
                // Preserve unsaved inline edits across periodic background syncs unless the item
                // was deleted, trashed, or archived remotely.
                let indexed = store.item(for: cipherID)
                if indexed == nil || indexed?.isTrashed == true || indexed?.isArchived == true {
                    cancelPendingTasks()
                    needsReloadAfterInlineEdit = false
                    dismissInlineEditor(reloadIfNeeded: false)
                    pinnedRevealedFields.removeAll()
                    clearTransientState()
                } else {
                    needsReloadAfterInlineEdit = true
                    return
                }
            }
            guard store.isForegroundReady else { return }
            await load(repromptPassword: verifiedRepromptPassword, preserveRevealedFields: !switchedItem)
            guard !Task.isCancelled else { return }
            consumePendingTriggersIfReady()
        }
        .task(id: totpRefreshLoopKey) {
            guard totpRefreshLoopKey != nil else { return }
            while !Task.isCancelled {
                guard scenePhase == .active, let snap = currentTOTP else { break }
                let period = Double(max(1, snap.period))
                let rem = period - Date().timeIntervalSince1970.truncatingRemainder(dividingBy: period)
                try? await Task.sleep(for: .seconds(max(0.1, rem + 0.05)))
                guard !Task.isCancelled, scenePhase == .active else { break }
                if let c = cipher, c.id == cipherID {
                    currentTOTP = makeLocalTOTPSnapshot(for: c, at: Date())
                } else {
                    break
                }
            }
        }
        .onAppear {
            consumePendingTriggersIfReady()
        }
        .onChange(of: autoOpenEdit) { _, requested in
            if requested {
                consumePendingTriggersIfReady()
            }
        }
        .onChange(of: autoOpenInfo) { _, requested in
            if requested {
                consumePendingTriggersIfReady()
            }
        }
        .onChange(of: infoCommandTrigger) { _, _ in
            guard inlineEditor == nil, cipher?.id == cipherID else { return }
            showItemInfoPopover.toggle()
        }
        .onChange(of: editCommandTrigger) { _, _ in
            if cipher?.id == cipherID {
                if inlineEditor == nil, cipher?.deletedDate == nil, cipher?.archivedDate == nil {
                    beginEditingFlow()
                }
            } else {
                pendingEditAfterLoad = true
            }
        }
        .onChange(of: scenePhase) { _, phase in
            switch phase {
            case .inactive:
                pinnedRevealedFields.removeAll()
                resetInlineEditorRevealedSecrets()
            case .background:
                cancelPendingTasks()
                clearSecretsOnBackground()
                clearTransientState()
            case .active:
                triggerForegroundReloadIfReady()
            @unknown default:
                pinnedRevealedFields.removeAll()
            }
        }
        .onChange(of: store.isForegroundReady) { _, ready in
            if ready && scenePhase == .active {
                triggerForegroundReloadIfReady()
            }
        }
        .onChange(of: store.contentGeneration) { _, _ in
            if !store.isUnlocked {
                cancelPendingTasks()
                needsReloadAfterInlineEdit = false
                dismissInlineEditor(reloadIfNeeded: false)
                verifiedRepromptPassword = nil
                cipher = nil
                currentTOTP = nil
                pinnedRevealedFields.removeAll()
                clearTransientState()
            }
        }
        .onChange(of: store.vaultRevision) { _, _ in
            if dismissOnDelete && store.item(for: cipherID) == nil { dismiss() }
        }
        .onDisappear {
            cancelPendingTasks()
            needsReloadAfterInlineEdit = false
            dismissInlineEditor(reloadIfNeeded: false)
            verifiedRepromptPassword = nil
            cipher = nil
            currentTOTP = nil
            pinnedRevealedFields.removeAll()
            clearTransientState()
        }
        .fileImporter(
            isPresented: $isFileImporterPresented,
            allowedContentTypes: activeFileImportKind == .qrImage ? [.image] : [.item]
        ) { result in
            handleFileImport(result, kind: activeFileImportKind)
        }
        #if os(iOS)
        .sheet(isPresented: $isScanningInlineQRCamera) {
            TOTPQRCodeScannerSheet(
                onScanned: { uri in
                    isScanningInlineQRCamera = false
                    inlineImportError = nil
                    do { try inlineEditor?.applyScannedTOTP(uri) }
                    catch { inlineImportError = error.localizedDescription }
                },
                onError: { msg in
                    isScanningInlineQRCamera = false
                    inlineImportError = msg
                },
                onCancel: { isScanningInlineQRCamera = false }
            )
        }
        #endif
        .fileExporter(
            isPresented: $isExportingAttachment,
            document: exportDocument,
            contentType: .data,
            defaultFilename: exportFilename
        ) { result in
            cleanupExportStaging()
            switch result {
            case .success:
                store.toastCoordinator.show(message: String(localized: "Attachment saved", bundle: .module))
            case .failure(let error):
                store.errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
        .alert(
            activeAlert.map(detailAlertTitle) ?? Text(""),
            isPresented: Binding(get: { activeAlert != nil }, set: { if !$0 { activeAlert = nil } }),
            presenting: activeAlert
        ) { alert in
            switch alert {
            case .deleteAttachment(let att):
                Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
                Button(role: .destructive) { deleteAttachment(att) } label: { Text("Delete", bundle: .module) }
            case .deletePasskey(let pk):
                Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
                Button(role: .destructive) { deletePasskey(pk) } label: { Text("Remove Passkey", bundle: .module) }
            case .discardInlineEdit:
                Button(role: .cancel) {} label: { Text("Keep Editing", bundle: .module) }
                Button(role: .destructive) {
                    withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                        dismissInlineEditor()
                    }
                } label: { Text("Discard Changes", bundle: .module) }
            case .replaceInlineSSHKey:
                Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
                Button(role: .destructive) {
                    inlineEditor?.generateEd25519SSHKey()
                } label: { Text("Replace Key", bundle: .module) }
            }
        } message: { alert in
            switch alert {
            case .deleteAttachment, .deletePasskey, .discardInlineEdit:
                EmptyView()
            case .replaceInlineSSHKey:
                Text("Generating a new Ed25519 key pair will replace the existing SSH key fields.", bundle: .module)
            }
        }
    }

    // MARK: - Loading & Lifecycle

    private var totpRefreshLoopKey: String? {
        guard scenePhase == .active, currentTOTP != nil else { return nil }
        return cipherID
    }

    private func triggerForegroundReloadIfReady() {
        guard store.isForegroundReady, store.isUnlocked else { return }
        if cipher == nil && !isLoading && inlineEditor == nil {
            foregroundReloadTask?.cancel()
            foregroundReloadTask = Task { await load(repromptPassword: verifiedRepromptPassword) }
        } else if let c = cipher, c.id == cipherID {
            currentTOTP = makeLocalTOTPSnapshot(for: c, at: Date())
        }
    }

    private func load(repromptPassword: String? = nil, preserveRevealedFields: Bool = false) async {
        guard store.isForegroundReady else { return }
        loadGeneration &+= 1
        let currentGen = loadGeneration
        let shouldShowInitialSpinner = (cipher == nil)
        if shouldShowInitialSpinner { isLoading = true }
        if errorMessage != nil { errorMessage = nil }
        if !preserveRevealedFields && !pinnedRevealedFields.isEmpty {
            pinnedRevealedFields.removeAll()
        }
        defer {
            if shouldShowInitialSpinner && loadGeneration == currentGen {
                isLoading = false
            }
        }
        do {
            let loaded = try await store.engine.cipherDetail(id: cipherID, repromptPassword: repromptPassword)
            guard !Task.isCancelled, loadGeneration == currentGen else { return }
            cipher = loaded
            requiresReprompt = loaded.reprompt != 0
            verifiedRepromptPassword = loaded.reprompt != 0 ? repromptPassword : nil
            currentTOTP = makeLocalTOTPSnapshot(for: loaded, at: Date())
        } catch VaultCoreError.repromptRequired {
            guard !Task.isCancelled, loadGeneration == currentGen else { return }
            cipher = nil
            currentTOTP = nil
            pinnedRevealedFields.removeAll()
            requiresReprompt = true
            verifiedRepromptPassword = nil
        } catch {
            guard !Task.isCancelled, loadGeneration == currentGen else { return }
            cipher = nil
            currentTOTP = nil
            pinnedRevealedFields.removeAll()
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    /// Loads a reprompt-protected cipher without mutating `ItemDetailScreen.errorMessage` on failure,
    /// allowing `RepromptPasswordSheet` to display the error inline while leaving the locked screen intact.
    private func loadWithReprompt(password: String) async throws -> PlaintextCipher {
        loadGeneration &+= 1
        let currentGen = loadGeneration
        do {
            let loaded = try await store.engine.cipherDetail(id: cipherID, repromptPassword: password)
            guard !Task.isCancelled, loadGeneration == currentGen else {
                throw VaultCoreError.cancelled
            }
            cipher = loaded
            requiresReprompt = loaded.reprompt != 0
            verifiedRepromptPassword = loaded.reprompt != 0 ? password : nil
            errorMessage = nil
            currentTOTP = makeLocalTOTPSnapshot(for: loaded, at: Date())
            return loaded
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    private func consumePendingTriggersIfReady() {
        if pendingEditAfterLoad || autoOpenEdit {
            if cipher?.id == cipherID {
                pendingEditAfterLoad = false
                if autoOpenEdit { onAutoOpenEditConsumed?() }
                if inlineEditor == nil, cipher?.deletedDate == nil, cipher?.archivedDate == nil {
                    beginEditingFlow()
                }
            } else if requiresReprompt && !isLoading {
                pendingEditAfterLoad = false
                if autoOpenEdit { onAutoOpenEditConsumed?() }
                if inlineEditor == nil {
                    beginEditingFlow()
                }
            }
        }
        if autoOpenInfo, cipher?.id == cipherID, inlineEditor == nil {
            onAutoOpenInfoConsumed?()
            showItemInfoPopover = true
        }
    }

    private func makeLocalTOTPSnapshot(for loaded: PlaintextCipher, at date: Date) -> TOTPCodeSnapshot? {
        guard loaded.type == .login,
              let secret = loaded.login?.totp,
              !secret.isEmpty,
              var cfg = try? TOTP.parse(secret) else {
            return nil
        }
        defer { cfg.eraseSecret() }
        let code = TOTP.code(for: cfg, at: date)
        let rem = TOTP.secondsRemaining(for: cfg, at: date)
        let exp = Date(timeIntervalSince1970: floor(date.timeIntervalSince1970) + TimeInterval(rem))
        let nextCode = TOTP.code(for: cfg, at: exp)
        let indexed = store.item(for: cipherID)
        return TOTPCodeSnapshot(
            cipherID: cipherID,
            name: loaded.name,
            subtitle: indexed?.subtitle ?? loaded.login?.username,
            primaryWebsiteHost: indexed?.uris.first?.host ?? indexed?.domains.first,
            primaryWebsiteURL: indexed?.uris.first?.rawURI ?? loaded.login?.uris.first?.uri,
            reprompt: loaded.reprompt,
            code: code,
            nextCode: nextCode,
            period: cfg.period,
            remainingSeconds: rem,
            expirationDate: exp,
            lastUsedDate: nil
        )
    }

    private func resetInlineEditorRevealedSecrets() {
        showInlinePassword = false
        showInlineCardCode = false
        inlineRevealedCustomFieldIDs.removeAll()
    }

    private func dismissInlineEditor(reloadIfNeeded: Bool = true) {
        inlineEditor?.clear()
        inlineEditor = nil
        showItemInfoPopover = false
        inlineImportError = nil
        resetInlineEditorRevealedSecrets()
        let shouldReload = reloadIfNeeded && needsReloadAfterInlineEdit
        needsReloadAfterInlineEdit = false
        if shouldReload && store.isForegroundReady && store.isUnlocked {
            foregroundReloadTask?.cancel()
            foregroundReloadTask = Task { await load(repromptPassword: verifiedRepromptPassword, preserveRevealedFields: true) }
        }
    }

    private func requestCancelInlineEdit() {
        guard let editor = inlineEditor, !editor.isSaving else { return }
        if editor.hasUnsavedChanges {
            activeAlert = .discardInlineEdit
        } else {
            withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                dismissInlineEditor()
            }
        }
    }

    private func cancelPendingTasks() {
        loadGeneration &+= 1
        isLoading = false
        foregroundReloadTask?.cancel()
        foregroundReloadTask = nil
        saveTask?.cancel()
        saveTask = nil
        passkeyTask?.cancel()
        passkeyTask = nil
        uploadTask?.cancel()
        uploadTask = nil
        attachmentActionTask?.cancel()
        attachmentActionTask = nil
    }

    private func clearSecretsOnBackground() {
        pinnedRevealedFields.removeAll()
        if !store.isUnlocked {
            verifiedRepromptPassword = nil
            needsReloadAfterInlineEdit = false
            dismissInlineEditor(reloadIfNeeded: false)
            cipher = nil
            currentTOTP = nil
        } else if inlineEditor == nil {
            verifiedRepromptPassword = nil
            cipher = nil
            currentTOTP = nil
        } else {
            // Preserve unsaved inline edits across brief app switches while the vault remains unlocked.
            resetInlineEditorRevealedSecrets()
            currentTOTP = nil
        }
    }

    private func clearTransientState() {
        showPasswordHistory = false
        showItemInfoPopover = false
        pendingEditAfterLoad = false
        totpCopied = false
        if case .discardInlineEdit = activeAlert {
            // Preserve discard confirmation if active during inline edit.
        } else {
            activeAlert = nil
        }
        isExportingAttachment = false
        cleanupExportStaging()
    }

    private func cleanupExportStaging() {
        exportDocument = nil
        if let dir = exportStagingDir {
            try? FileManager.default.removeItem(at: dir)
            exportStagingDir = nil
        }
    }

    // MARK: - Read-Only Detail View

    private var rowActions: DetailRowActions {
        DetailRowActions(
            isRevealed: { field in pinnedRevealedFields.contains(field) },
            copy: { value, label, isSensitive, showToast in
                store.copyPlaintext(value, label: label, cipherID: cipherID, isSensitive: isSensitive, showToast: showToast)
            },
            toggleReveal: { field in
                if pinnedRevealedFields.contains(field) {
                    pinnedRevealedFields.remove(field)
                } else {
                    pinnedRevealedFields.insert(field)
                }
            },
            defaultDisableMacHoverReveal: requiresReprompt
        )
    }

    private func detailScroll(cipher: PlaintextCipher) -> some View {
        let actions = rowActions
        return ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                headerView(cipher: cipher)

                #if os(macOS)
                if cipher.deletedDate != nil {
                    macHiddenActionBanner(isTrash: true)
                } else if cipher.archivedDate != nil {
                    macHiddenActionBanner(isTrash: false)
                }

                // Original folder row in Trash / Archive detail (`Mac-Trash.dc.html:223`)
                if (cipher.deletedDate != nil || cipher.archivedDate != nil),
                   let folderID = cipher.folderID,
                   let folderName = store.folders.first(where: { $0.id == folderID })?.name {
                    DividedDetailCard(rows: [
                        DetailCardRow(id: "origin-folder") {
                            HStack(spacing: 12) {
                                Text("Folder", bundle: .module)
                                    .font(VaultTokens.Typography.macBody)
                                    .foregroundStyle(.secondary)
                                    .frame(width: 88, alignment: .leading)
                                Text(folderName)
                                    .font(VaultTokens.Typography.macBody)
                                    .foregroundStyle(.primary)
                                Spacer(minLength: 0)
                            }
                            .padding(.horizontal, 16)
                            .frame(minHeight: 44)
                        }
                    ])
                }
                #endif

                switch cipher.body {
                case .login(let login):
                    LoginDetailCards(
                        login: login,
                        cipher: cipher,
                        currentTOTP: currentTOTP,
                        actions: actions,
                        showPasswordHistory: $showPasswordHistory,
                        passkeyPendingDeletion: passkeyPendingDeletionBinding,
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

                if let notes = cipher.notes, !notes.isEmpty {
                    notesCard(notes: notes, isSecureNote: cipher.type == .secureNote)
                }
                if !cipher.fields.isEmpty {
                    customFieldsCard(fields: cipher.fields, actions: actions)
                }
                if !cipher.attachments.isEmpty || isUploadingAttachment {
                    attachmentsCard(attachments: cipher.attachments, isTrashed: cipher.deletedDate != nil)
                }
            }
            .frame(maxWidth: maxDetailWidth, alignment: .leading)
            #if os(macOS)
            .padding(.top, 36)
            .padding(.horizontal, 48)
            .padding(.bottom, 32)
            #else
            .padding(.horizontal, isPhoneCompact ? 16 : 24)
            .padding(.top, isPhoneCompact ? 12 : 24)
            .padding(.bottom, 40)
            #endif
            .frame(maxWidth: .infinity)
        }
    }

    @ViewBuilder
    private func headerView(cipher: PlaintextCipher) -> some View {
        let indexTile = store.item(for: cipherID)?.tileBadge(
            size: headerTileSize,
            showWebsiteIcons: store.policy.showWebsiteIcons
        ) ?? ItemTileBadge(
            symbolName: cipher.type.symbolName,
            monogram: cipher.name,
            accentColor: ItemTileBadge.deterministicBrandColor(for: cipher.name, fallback: cipher.type.accentColor),
            size: headerTileSize
        )

        #if os(macOS)
        // Mac: 56pt tile + 22pt title + optional orange star; Trash/Archive adds `<Type> · <Date>` subtitle (`Mac-Trash.dc.html:21-26`)
        HStack(spacing: 16) {
            indexTile
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(cipher.name)
                        .font(VaultTokens.Typography.macDetailTitle)
                        .lineLimit(2)
                    if cipher.favorite {
                        Image(systemName: "star.fill")
                            .font(.system(size: 14))
                            .foregroundStyle(VaultTokens.Colors.pinned)
                            .accessibilityLabel(Text("Pinned", bundle: .module))
                    }
                }
                if cipher.deletedDate != nil || cipher.archivedDate != nil {
                    let typeKey: LocalizedStringKey = switch cipher.type {
                    case .login: "Login"
                    case .card: "Card"
                    case .identity: "Identity"
                    case .secureNote: "Secure Note"
                    case .sshKey: "SSH Key"
                    }
                    HStack(spacing: 4) {
                        Text(typeKey, bundle: .module)
                        if let del = cipher.deletedDate {
                            Text("·")
                            Text("\(del.formatted(.dateTime.month().day())) moved to Trash", bundle: .module)
                        } else if let arch = cipher.archivedDate {
                            Text("·")
                            Text("\(arch.formatted(.dateTime.month().day())) archived", bundle: .module)
                        }
                    }
                    .font(VaultTokens.Typography.macSubheadline)
                    .foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.bottom, 6)
        #else
        if isPhoneCompact {
            // iPhone: Centered vertical header (`iPhone-Item.dc.html:41-45`)
            VStack(spacing: 0) {
                indexTile
                Text(cipher.name)
                    .font(.title2.weight(.bold))
                    .multilineTextAlignment(.center)
                    .padding(.top, 12)
                Text(iosMetaSubtitle(for: cipher, includeFolder: false))
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .padding(.top, 2)
                if cipher.deletedDate != nil {
                    StatusPillBadge(
                        text: Text("In Trash", bundle: .module),
                        systemImage: "trash",
                        tint: VaultTokens.Colors.error
                    )
                    .padding(.top, 8)
                } else if cipher.archivedDate != nil {
                    StatusPillBadge(
                        text: Text("Archived", bundle: .module),
                        systemImage: "archivebox",
                        tint: .orange
                    )
                    .padding(.top, 8)
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
        } else {
            // iPad: Horizontal header with 64pt tile + .title + type·folder·modified (`iPad-Vault.dc.html:105-112`)
            HStack(spacing: 16) {
                indexTile
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(cipher.name)
                            .font(.title.weight(.bold))
                            .lineLimit(2)
                        if cipher.deletedDate != nil {
                            StatusPillBadge(
                                text: Text("In Trash", bundle: .module),
                                systemImage: "trash",
                                tint: VaultTokens.Colors.error
                            )
                        } else if cipher.archivedDate != nil {
                            StatusPillBadge(
                                text: Text("Archived", bundle: .module),
                                systemImage: "archivebox",
                                tint: .orange
                            )
                        }
                    }
                    Text(iosMetaSubtitle(for: cipher, includeFolder: true))
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 4)
            .padding(.bottom, 6)
        }
        #endif
    }

    private var headerTileSize: CGFloat {
        #if os(macOS)
        56
        #else
        64
        #endif
    }

    private func iosMetaSubtitle(for cipher: PlaintextCipher, includeFolder: Bool) -> String {
        let typeText: String = switch cipher.type {
        case .login: String(localized: "Login", bundle: .module)
        case .secureNote: String(localized: "Secure Note", bundle: .module)
        case .card: String(localized: "Card", bundle: .module)
        case .identity: String(localized: "Identity", bundle: .module)
        case .sshKey: String(localized: "SSH Key", bundle: .module)
        }
        var parts = [typeText]
        if includeFolder, let fid = cipher.folderID, let folder = store.folderNamesByID[fid], !folder.isEmpty {
            parts.append(folder)
        }
        if let revised = cipher.revisionDate {
            let dateStr = revised.formatted(Date.FormatStyle().month(.abbreviated).day())
            parts.append(String(localized: "Modified \(dateStr)", bundle: .module))
        }
        return parts.joined(separator: " · ")
    }

    #if os(macOS)
    /// Mac Trash & Archive inline action card (`Mac-Trash.dc.html:29-39`).
    private func macHiddenActionBanner(isTrash: Bool) -> some View {
        let shape = RoundedRectangle(cornerRadius: VaultTokens.detailCardCornerRadius, style: .continuous)
        let semanticTint = isTrash ? VaultTokens.Colors.error : VaultTokens.Colors.warning
        let iconTint = isTrash ? VaultTokens.Colors.error : VaultTokens.Colors.accessibleOrange(colorScheme: colorScheme)

        return HStack(spacing: 12) {
            Image(systemName: isTrash ? "trash" : "archivebox")
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(iconTint)
            Text(isTrash ? "This item is in Trash" : "This item is archived", bundle: .module)
                .font(VaultTokens.Typography.macBody)
                .foregroundStyle(.primary)
            Spacer()
            if isTrash {
                if let item = store.item(for: cipherID) {
                    Button(role: .destructive) {
                        store.activeDialog = .permanentDelete(item)
                    } label: {
                        Text("Delete Permanently…", bundle: .module)
                            .foregroundStyle(.red)
                    }
                    .buttonStyle(.bordered)
                    .buttonBorderShape(.capsule)
                }
                Button {
                    Task { await store.restore(id: cipherID) }
                } label: {
                    Text("Restore", bundle: .module)
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
            } else {
                Button {
                    Task { await store.unarchive(id: cipherID) }
                } label: {
                    Text("Unarchive", bundle: .module)
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .background(VaultTokens.Colors.cardBackground, in: shape)
        .overlay(shape.fill(semanticTint.opacity(contrast == .increased ? 0.14 : 0.08)).allowsHitTesting(false))
        .overlay(shape.strokeBorder(semanticTint.opacity(contrast == .increased ? 0.6 : 0.25), lineWidth: contrast == .increased ? 1 : 0.5))
    }
    #endif

    // MARK: - Full-Capability In-Place Editing (Decision D2-A)

    @ViewBuilder
    private func inlineEditScroll(cipher: PlaintextCipher, editor: ItemEditViewModel) -> some View {
        let cardShape = RoundedRectangle(cornerRadius: VaultTokens.detailCardCornerRadius, style: .continuous)
        let labelWidth: CGFloat = {
            #if os(macOS)
            88
            #else
            104
            #endif
        }()
        let bannerError = editor.errorMessage ?? inlineVisibleValidationMessage(for: editor) ?? inlineImportError

        VStack(spacing: 0) {
            if let bannerError {
                ErrorBannerView(message: bannerError)
                    .frame(maxWidth: maxDetailWidth, alignment: .leading)
                    #if os(macOS)
                    .padding(.horizontal, 48)
                    .padding(.top, 16)
                    .padding(.bottom, 4)
                    #else
                    .padding(.horizontal, isPhoneCompact ? 16 : 24)
                    .padding(.top, 10)
                    .padding(.bottom, 6)
                    #endif
                    .frame(maxWidth: .infinity)
            }

            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    inlineEditHeader(cipher: cipher, editor: editor)
                    if editor.type != .secureNote || isPhoneCompact {
                        inlinePrimaryFieldsCard(editor: editor, labelWidth: labelWidth, cardShape: cardShape)
                    }
                    if editor.type == .identity {
                        inlineIdentityDetailsCard(editor: editor, labelWidth: labelWidth, cardShape: cardShape)
                    }
                    if editor.type == .login {
                        inlineWebsitesCard(editor: editor, labelWidth: labelWidth, cardShape: cardShape)
                    }
                    inlineFolderAndOptionsCard(editor: editor, labelWidth: labelWidth, cardShape: cardShape)
                    inlineNotesCard(editor: editor, labelWidth: labelWidth, cardShape: cardShape)
                    inlineCustomFieldsCard(editor: editor, cardShape: cardShape)

                    #if !os(macOS)
                    if let item = store.item(for: cipherID), cipher.deletedDate == nil {
                        Button(role: .destructive) {
                            store.softDelete(item: item) {
                                dismissInlineEditor(reloadIfNeeded: false)
                                if dismissOnDelete { dismiss() }
                            }
                        } label: {
                            Text("Move to Trash", bundle: .module)
                                .font(.body.weight(.medium))
                                .frame(maxWidth: .infinity)
                                .frame(minHeight: 52)
                        }
                        .buttonStyle(.plain)
                        .foregroundStyle(.red)
                        .background(VaultTokens.Colors.cardBackground, in: cardShape)
                    }
                    #endif
                }
                .disabled(editor.isSaving)
                .frame(maxWidth: maxDetailWidth, alignment: .leading)
                #if os(macOS)
                .padding(.top, 28)
                .padding(.horizontal, 48)
                .padding(.bottom, 32)
                #else
                .padding(.horizontal, isPhoneCompact ? 16 : 24)
                .padding(.top, isPhoneCompact ? 12 : 24)
                .padding(.bottom, 40)
                #endif
                .frame(maxWidth: .infinity)
            }
        }
    }

    @ViewBuilder
    private func inlineEditHeader(cipher: PlaintextCipher, editor: ItemEditViewModel) -> some View {
        @Bindable var editor = editor
        #if os(macOS)
        HStack(spacing: 16) {
            (store.item(for: cipherID)?.tileBadge(size: 56, showWebsiteIcons: store.policy.showWebsiteIcons)
                ?? ItemTileBadge(symbolName: cipher.type.symbolName, monogram: editor.name, accentColor: cipher.type.accentColor, size: 56))
            TextField("", text: $editor.name)
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(.system(size: 20, weight: .bold))
                .macPlaceholder(when: editor.name.isEmpty) {
                    Text("Required", bundle: .module).font(.system(size: 20, weight: .bold))
                }
                .padding(.horizontal, 9)
                .frame(height: 34)
                .background(VaultTokens.Colors.subtleFill, in: RoundedRectangle(cornerRadius: 7))
                .accessibilityLabel(Text("Item name", bundle: .module))
        }
        #else
        if isPhoneCompact {
            headerView(cipher: cipher)
        } else {
            HStack(spacing: 16) {
                (store.item(for: cipherID)?.tileBadge(size: 64, showWebsiteIcons: store.policy.showWebsiteIcons)
                    ?? ItemTileBadge(symbolName: cipher.type.symbolName, monogram: editor.name, accentColor: cipher.type.accentColor, size: 64))
                VStack(alignment: .leading, spacing: 4) {
                    TextField(text: $editor.name, prompt: Text("Required", bundle: .module)) {
                        Text("Item name", bundle: .module)
                    }
                    .textFieldStyle(.plain)
                    .font(.title.weight(.bold))
                    .accessibilityLabel(Text("Item name", bundle: .module))
                    Divider()
                    Text(iosMetaSubtitle(for: cipher, includeFolder: true))
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 4)
        }
        #endif
    }

    private func inlinePrimaryFieldsCard(
        editor: ItemEditViewModel,
        labelWidth: CGFloat,
        cardShape: RoundedRectangle
    ) -> some View {
        @Bindable var editor = editor
        return VStack(spacing: 0) {
            #if !os(macOS)
            if isPhoneCompact {
                inlineFieldRow(label: Text("Name", bundle: .module), labelWidth: labelWidth) {
                    TextField(text: $editor.name, prompt: Text("Required", bundle: .module)) {
                        Text("Item name", bundle: .module)
                    }
                    .textFieldStyle(.plain)
                    .accessibilityLabel(Text("Item name", bundle: .module))
                }
                if editor.type != .secureNote { inlineDivider }
            }
            #endif

            switch editor.type {
            case .login:
                inlineLoginFields(editor: editor, labelWidth: labelWidth)
            case .card:
                inlineCardFields(editor: editor, labelWidth: labelWidth)
            case .identity:
                inlineIdentityPrimaryFields(editor: editor, labelWidth: labelWidth)
            case .sshKey:
                inlineSSHKeyFields(editor: editor, labelWidth: labelWidth)
            case .secureNote:
                EmptyView()
            }
        }
        .detailCardSurface(cardShape)
    }

    @ViewBuilder
    private func inlineLoginFields(editor: ItemEditViewModel, labelWidth: CGFloat) -> some View {
        @Bindable var editor = editor
        inlineFieldRow(label: Text("Username", bundle: .module), labelWidth: labelWidth) {
            TextField("", text: $editor.username)
                .labelsHidden()
                .textFieldStyle(.plain)
                .autocorrectionDisabled()
                #if os(macOS)
                .macPlaceholder(when: editor.username.isEmpty) {
                    Text("Username or email", bundle: .module).font(VaultTokens.Typography.macBody)
                }
                #else
                .textInputAutocapitalization(.never)
                #endif
        }
        inlineDivider
        VStack(alignment: .leading, spacing: 6) {
            inlineFieldRow(label: Text("Password", bundle: .module), labelWidth: labelWidth) {
                Group {
                    if showInlinePassword {
                        TextField("", text: $editor.password)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                    } else {
                        SecureField("", text: $editor.password)
                    }
                }
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(.system(.body, design: .monospaced))
                #if os(macOS)
                .macPlaceholder(when: editor.password.isEmpty) {
                    Text("Password", bundle: .module).font(VaultTokens.Typography.macBody)
                }
                #endif
                .autocorrectionDisabled()
                .disablePasswordAutoFill()
                .privacySensitive()

                Button { showInlinePassword.toggle() } label: {
                    Image(systemName: showInlinePassword ? "eye.slash" : "eye")
                        .foregroundStyle(.secondary)
                        #if !os(macOS)
                        .frame(minWidth: 32, minHeight: 36)
                        .contentShape(Rectangle())
                        #endif
                }
                .buttonStyle(.plain)
                #if os(macOS)
                .help(showInlinePassword ? Text("Hide password", bundle: .module) : Text("Show password", bundle: .module))
                #endif
                .accessibilityLabel(showInlinePassword ? Text("Hide password", bundle: .module) : Text("Show password", bundle: .module))

                InlinePasswordGeneratorButton(hasExistingPassword: !editor.password.isEmpty) { generated in
                    editor.password = generated
                    showInlinePassword = true
                }
            }

            if !editor.password.isEmpty {
                let bits = PasswordGenerator.entropyBits(for: editor.password)
                let level = PasswordGenerator.strengthLevel(forEntropyBits: bits)
                PasswordStrengthBar(
                    segmentsFilled: level.filledSegments,
                    tint: level.strengthColor,
                    labelText: Text(level.strengthLabelKey, bundle: .module)
                )
                .padding(.horizontal, 16)
                .padding(.bottom, 10)
            }
        }
        inlineDivider
        inlineFieldRow(label: Text("Codes", bundle: .module), labelWidth: labelWidth) {
            #if os(macOS)
            TextField("", text: $editor.totp)
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(.system(size: 13, design: .monospaced))
                .macPlaceholder(when: editor.totp.isEmpty) {
                    Text("Base32 or otpauth://", bundle: .module).font(.system(size: 13, design: .monospaced))
                }
                .disablePasswordAutoFill()
                .autocorrectionDisabled()
                .privacySensitive()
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
            #else
            TextField("", text: $editor.totp, prompt: Text("Base32 or otpauth://", bundle: .module))
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(.system(.body, design: .monospaced))
                .disablePasswordAutoFill()
                .autocorrectionDisabled()
                .privacySensitive()
                .textInputAutocapitalization(.never)
            if TOTPQRCodeDecoder.isCameraQRScanningSupported {
                Menu {
                    Button { isScanningInlineQRCamera = true } label: {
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
            #endif
        }
    }

    @ViewBuilder
    private func inlineCardFields(editor: ItemEditViewModel, labelWidth: CGFloat) -> some View {
        @Bindable var editor = editor
        inlineFieldRow(label: Text("Cardholder Name", bundle: .module), labelWidth: labelWidth) {
            TextField("", text: $editor.cardholderName)
                .labelsHidden()
                .textFieldStyle(.plain)
                #if os(macOS)
                .macPlaceholder(when: editor.cardholderName.isEmpty) {
                    Text("Name on card", bundle: .module).font(VaultTokens.Typography.macBody)
                }
                #endif
        }
        inlineDivider
        inlineFieldRow(label: Text("Brand", bundle: .module), labelWidth: labelWidth) {
            #if os(macOS)
            TextField("", text: $editor.cardBrand)
                .labelsHidden()
                .textFieldStyle(.plain)
                .macPlaceholder(when: editor.cardBrand.isEmpty) {
                    Text("Visa, Mastercard…", bundle: .module).font(VaultTokens.Typography.macBody)
                }
            #else
            TextField("", text: $editor.cardBrand, prompt: Text("Visa, Mastercard…", bundle: .module))
                .labelsHidden()
                .textFieldStyle(.plain)
            #endif
        }
        inlineDivider
        inlineFieldRow(label: Text("Card Number", bundle: .module), labelWidth: labelWidth) {
            TextField("", text: $editor.cardNumber)
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(.system(.body, design: .monospaced))
                #if os(iOS)
                .keyboardType(.numberPad)
                #endif
                .disablePasswordAutoFill()
                .autocorrectionDisabled()
                .privacySensitive()
        }
        inlineDivider
        inlineFieldRow(label: Text("Expiration", bundle: .module), labelWidth: labelWidth) {
            HStack(spacing: 6) {
                #if os(macOS)
                TextField("", text: $editor.cardExpMonth)
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .macPlaceholder(when: editor.cardExpMonth.isEmpty) {
                        Text("MM", bundle: .module).font(VaultTokens.Typography.macBody)
                    }
                    .frame(width: 44)
                    .onChange(of: editor.cardExpMonth) { _, newValue in
                        let clamped = clampedASCIIDigits(newValue, maxLength: 2)
                        if clamped != newValue { editor.cardExpMonth = clamped }
                    }
                Text("/").foregroundStyle(.secondary)
                TextField("", text: $editor.cardExpYear)
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .macPlaceholder(when: editor.cardExpYear.isEmpty) {
                        Text("YYYY", bundle: .module).font(VaultTokens.Typography.macBody)
                    }
                    .frame(width: 64)
                    .onChange(of: editor.cardExpYear) { _, newValue in
                        let clamped = clampedASCIIDigits(newValue, maxLength: 4)
                        if clamped != newValue { editor.cardExpYear = clamped }
                    }
                #else
                TextField("", text: $editor.cardExpMonth, prompt: Text("MM", bundle: .module))
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .keyboardType(.numberPad)
                    .frame(width: 44)
                    .onChange(of: editor.cardExpMonth) { _, newValue in
                        let clamped = clampedASCIIDigits(newValue, maxLength: 2)
                        if clamped != newValue { editor.cardExpMonth = clamped }
                    }
                Text("/").foregroundStyle(.secondary)
                TextField("", text: $editor.cardExpYear, prompt: Text("YYYY", bundle: .module))
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .keyboardType(.numberPad)
                    .frame(width: 64)
                    .onChange(of: editor.cardExpYear) { _, newValue in
                        let clamped = clampedASCIIDigits(newValue, maxLength: 4)
                        if clamped != newValue { editor.cardExpYear = clamped }
                    }
                #endif
                Spacer(minLength: 0)
            }
        }
        inlineDivider
        inlineFieldRow(label: Text("Security Code", bundle: .module), labelWidth: labelWidth) {
            Group {
                if showInlineCardCode { TextField("", text: $editor.cardCode) }
                else { SecureField("", text: $editor.cardCode) }
            }
            .labelsHidden()
            .textFieldStyle(.plain)
            .font(.system(.body, design: .monospaced))
            #if os(iOS)
            .keyboardType(.numberPad)
            #endif
            .disablePasswordAutoFill()
            .autocorrectionDisabled()
            .privacySensitive()

            Button { showInlineCardCode.toggle() } label: {
                Image(systemName: showInlineCardCode ? "eye.slash" : "eye")
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(showInlineCardCode ? Text("Hide security code", bundle: .module) : Text("Show security code", bundle: .module))
        }
    }

    @ViewBuilder
    private func inlineIdentityPrimaryFields(editor: ItemEditViewModel, labelWidth: CGFloat) -> some View {
        @Bindable var editor = editor
        inlineFieldRow(label: Text("First Name", bundle: .module), labelWidth: labelWidth) {
            TextField("", text: $editor.identityFirstName).labelsHidden().textFieldStyle(.plain)
        }
        inlineDivider
        inlineFieldRow(label: Text("Last Name", bundle: .module), labelWidth: labelWidth) {
            TextField("", text: $editor.identityLastName).labelsHidden().textFieldStyle(.plain)
        }
        inlineDivider
        inlineFieldRow(label: Text("Company", bundle: .module), labelWidth: labelWidth) {
            TextField("", text: $editor.identityCompany).labelsHidden().textFieldStyle(.plain)
        }
        inlineDivider
        inlineFieldRow(label: Text("Email", bundle: .module), labelWidth: labelWidth) {
            TextField("", text: $editor.identityEmail)
                .labelsHidden()
                .textFieldStyle(.plain)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .keyboardType(.emailAddress)
                #endif
        }
        inlineDivider
        inlineFieldRow(label: Text("Phone", bundle: .module), labelWidth: labelWidth) {
            TextField("", text: $editor.identityPhone)
                .labelsHidden()
                .textFieldStyle(.plain)
                #if os(iOS)
                .keyboardType(.phonePad)
                #endif
        }
    }

    private func inlineIdentityDetailsCard(
        editor: ItemEditViewModel,
        labelWidth: CGFloat,
        cardShape: RoundedRectangle
    ) -> some View {
        @Bindable var editor = editor
        return VStack(spacing: 0) {
            DisclosureGroup(isExpanded: $showInlineIdentityDetails) {
                VStack(spacing: 0) {
                    inlineDivider
                    inlineFieldRow(label: Text("Title", bundle: .module), labelWidth: labelWidth) {
                        TextField("", text: $editor.identityTitle).labelsHidden().textFieldStyle(.plain)
                    }
                    inlineDivider
                    inlineFieldRow(label: Text("Middle Name", bundle: .module), labelWidth: labelWidth) {
                        TextField("", text: $editor.identityMiddleName).labelsHidden().textFieldStyle(.plain)
                    }
                    inlineDivider
                    inlineFieldRow(label: Text("Username", bundle: .module), labelWidth: labelWidth) {
                        TextField("", text: $editor.identityUsername)
                            .labelsHidden()
                            .textFieldStyle(.plain)
                            .autocorrectionDisabled()
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                    }
                    inlineDivider
                    inlineFieldRow(label: Text("Address 1", bundle: .module), labelWidth: labelWidth) {
                        TextField("", text: $editor.identityAddress1).labelsHidden().textFieldStyle(.plain)
                    }
                    inlineDivider
                    inlineFieldRow(label: Text("Address 2", bundle: .module), labelWidth: labelWidth) {
                        TextField("", text: $editor.identityAddress2).labelsHidden().textFieldStyle(.plain)
                    }
                    inlineDivider
                    inlineFieldRow(label: Text("Address 3", bundle: .module), labelWidth: labelWidth) {
                        TextField("", text: $editor.identityAddress3).labelsHidden().textFieldStyle(.plain)
                    }
                    inlineDivider
                    inlineFieldRow(label: Text("City", bundle: .module), labelWidth: labelWidth) {
                        TextField("", text: $editor.identityCity).labelsHidden().textFieldStyle(.plain)
                    }
                    inlineDivider
                    inlineFieldRow(label: Text("State", bundle: .module), labelWidth: labelWidth) {
                        TextField("", text: $editor.identityState).labelsHidden().textFieldStyle(.plain)
                    }
                    inlineDivider
                    inlineFieldRow(label: Text("Postal Code", bundle: .module), labelWidth: labelWidth) {
                        TextField("", text: $editor.identityPostalCode).labelsHidden().textFieldStyle(.plain)
                    }
                    inlineDivider
                    inlineFieldRow(label: Text("Country", bundle: .module), labelWidth: labelWidth) {
                        TextField("", text: $editor.identityCountry).labelsHidden().textFieldStyle(.plain)
                    }
                    inlineDivider
                    inlineFieldRow(label: Text("SSN", bundle: .module), labelWidth: labelWidth) {
                        TextField("", text: $editor.identitySSN)
                            .labelsHidden()
                            .textFieldStyle(.plain)
                            .disablePasswordAutoFill()
                            .autocorrectionDisabled()
                            .privacySensitive()
                    }
                    inlineDivider
                    inlineFieldRow(label: Text("Passport Number", bundle: .module), labelWidth: labelWidth) {
                        TextField("", text: $editor.identityPassportNumber)
                            .labelsHidden()
                            .textFieldStyle(.plain)
                            .disablePasswordAutoFill()
                            .autocorrectionDisabled()
                            .privacySensitive()
                    }
                    inlineDivider
                    inlineFieldRow(label: Text("License Number", bundle: .module), labelWidth: labelWidth) {
                        TextField("", text: $editor.identityLicenseNumber)
                            .labelsHidden()
                            .textFieldStyle(.plain)
                            .disablePasswordAutoFill()
                            .autocorrectionDisabled()
                            .privacySensitive()
                    }
                }
            } label: {
                Text("Address & Identification", bundle: .module)
                    #if os(macOS)
                    .font(VaultTokens.Typography.macBody)
                    #else
                    .font(.body)
                    #endif
                    .foregroundStyle(.secondary)
                    .frame(minHeight: 44)
            }
            .padding(.horizontal, 16)
        }
        .detailCardSurface(cardShape)
    }

    @ViewBuilder
    private func inlineSSHKeyFields(editor: ItemEditViewModel, labelWidth: CGFloat) -> some View {
        @Bindable var editor = editor
        HStack(spacing: 8) {
            Button {
                requestGenerateInlineSSHKey(editor: editor)
            } label: {
                Label { Text("Generate Ed25519 Key", bundle: .module) } icon: { Image(systemName: "key.fill") }
                    #if os(macOS)
                    .font(.system(size: 12))
                    #else
                    .font(.subheadline.weight(.medium))
                    #endif
            }
            .buttonStyle(.bordered)
            .buttonBorderShape(.capsule)
            .controlSize(.small)

            Button {
                activeFileImportKind = .sshKey
                isFileImporterPresented = true
            } label: {
                Label { Text("Import Private Key…", bundle: .module) } icon: { Image(systemName: "square.and.arrow.down") }
                    #if os(macOS)
                    .font(.system(size: 12))
                    #else
                    .font(.subheadline.weight(.medium))
                    #endif
            }
            .buttonStyle(.bordered)
            .buttonBorderShape(.capsule)
            .controlSize(.small)

            Spacer(minLength: 0)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        inlineDivider
        inlineFieldRow(label: Text("Public Key", bundle: .module), labelWidth: labelWidth) {
            TextField("", text: $editor.sshPublicKey)
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(.system(.body, design: .monospaced))
                #if os(macOS)
                .macPlaceholder(when: editor.sshPublicKey.isEmpty) {
                    Text(verbatim: "ssh-ed25519 AAAA…").font(.system(size: 13, design: .monospaced))
                }
                #else
                .textInputAutocapitalization(.never)
                #endif
                .autocorrectionDisabled()
        }
        inlineDivider
        inlineFieldRow(label: Text("Fingerprint", bundle: .module), labelWidth: labelWidth) {
            TextField("", text: $editor.sshKeyFingerprint)
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(.system(.body, design: .monospaced))
                #if os(macOS)
                .macPlaceholder(when: editor.sshKeyFingerprint.isEmpty) {
                    Text(verbatim: "SHA256:…").font(.system(size: 13, design: .monospaced))
                }
                #else
                .textInputAutocapitalization(.never)
                #endif
                .autocorrectionDisabled()
        }
        inlineDivider
        #if os(macOS)
        HStack(alignment: .top, spacing: 12) {
            Text("Private Key", bundle: .module)
                .font(VaultTokens.Typography.macBody)
                .foregroundStyle(.secondary)
                .frame(width: labelWidth, alignment: .leading)
                .padding(.top, 4)
            TextEditor(text: $editor.sshPrivateKey)
                .scrollContentBackground(.hidden)
                .font(.system(size: 13, design: .monospaced))
                .macPlaceholder(when: editor.sshPrivateKey.isEmpty, alignment: .topLeading) {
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
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        #else
        inlineFieldRow(label: Text("Private Key", bundle: .module), labelWidth: labelWidth) {
            TextField("", text: $editor.sshPrivateKey, prompt: Text(verbatim: "-----BEGIN OPENSSH PRIVATE KEY-----"), axis: .vertical)
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(.system(.body, design: .monospaced))
                .lineLimit(3...8)
                .textInputAutocapitalization(.never)
                .disablePasswordAutoFill()
                .autocorrectionDisabled()
                .privacySensitive()
        }
        #endif
    }

    private func inlineWebsitesCard(
        editor: ItemEditViewModel,
        labelWidth: CGFloat,
        cardShape: RoundedRectangle
    ) -> some View {
        @Bindable var editor = editor
        return VStack(spacing: 0) {
            ForEach($editor.uris) { $uriRow in
                let isFirst = uriRow.id == editor.uris.first?.id
                if !isFirst { inlineDivider }
                inlineFieldRow(label: Text(isFirst ? "Website" : "Other Website", bundle: .module), labelWidth: labelWidth) {
                    TextField("", text: $uriRow.uri, prompt: Text(verbatim: "https://example.com"))
                        .labelsHidden()
                        .textFieldStyle(.plain)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif
                    URIMatchTypeMenu(selection: $uriRow.match)
                    Button(role: .destructive) { editor.removeURI(id: uriRow.id) } label: {
                        Image(systemName: "minus.circle")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    #if os(macOS)
                    .help(Text("Remove Website", bundle: .module))
                    #endif
                    .accessibilityLabel(Text("Remove Website", bundle: .module))
                }
            }
            if !editor.uris.isEmpty { inlineDivider }
            Button { editor.addURI() } label: {
                HStack(spacing: 8) {
                    Image(systemName: "plus")
                    Text("Add Website", bundle: .module)
                }
                #if os(macOS)
                .font(VaultTokens.Typography.macBody)
                #else
                .font(.body)
                #endif
                .foregroundStyle(Color.accentColor)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 16)
                .frame(minHeight: 44)
            }
            .buttonStyle(.plain)
        }
        .detailCardSurface(cardShape)
    }

    private func inlineFolderAndOptionsCard(
        editor: ItemEditViewModel,
        labelWidth: CGFloat,
        cardShape: RoundedRectangle
    ) -> some View {
        @Bindable var editor = editor
        let currentFolderName = editor.folderID.flatMap { store.folderNamesByID[$0] }
            ?? String(localized: "No Folder", bundle: .module)

        return VStack(spacing: 0) {
            inlineFieldRow(label: Text("Folder", bundle: .module), labelWidth: labelWidth) {
                Menu {
                    Button { editor.folderID = nil } label: {
                        if editor.folderID == nil {
                            Label(String(localized: "No Folder", bundle: .module), systemImage: "checkmark")
                        } else {
                            Text("No Folder", bundle: .module)
                        }
                    }
                    ForEach(store.folders) { folder in
                        Button { editor.folderID = folder.id } label: {
                            if editor.folderID == folder.id {
                                Label(folder.name, systemImage: "checkmark")
                            } else {
                                Text(folder.name)
                            }
                        }
                    }
                } label: {
                    HStack(spacing: 6) {
                        Text(currentFolderName)
                            #if os(macOS)
                            .font(VaultTokens.Typography.macBody)
                            #else
                            .font(.body)
                            #endif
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

            inlineDivider

            #if os(macOS)
            HStack {
                Toggle(isOn: $editor.favorite) {
                    Text("Pinned", bundle: .module).font(VaultTokens.Typography.macBody)
                }
                .toggleStyle(.checkbox)
                Spacer()
                Toggle(isOn: $editor.reprompt) {
                    Text("Master Password Reprompt", bundle: .module).font(VaultTokens.Typography.macBody)
                }
                .toggleStyle(.checkbox)
            }
            .padding(.horizontal, 16)
            .frame(minHeight: 44)
            #else
            Toggle(isOn: $editor.favorite) {
                Text("Pinned", bundle: .module).font(.body)
            }
            .padding(.horizontal, 16)
            .frame(minHeight: 52)
            inlineDivider
            Toggle(isOn: $editor.reprompt) {
                Text("Master Password Reprompt", bundle: .module).font(.body)
            }
            .padding(.horizontal, 16)
            .frame(minHeight: 52)
            #endif
        }
        .detailCardSurface(cardShape)
    }

    private func inlineNotesCard(
        editor: ItemEditViewModel,
        labelWidth: CGFloat,
        cardShape: RoundedRectangle
    ) -> some View {
        @Bindable var editor = editor
        return Group {
            #if !os(macOS)
            if !isPhoneCompact {
                VStack(alignment: .leading, spacing: 6) {
                    Text(editor.type == .secureNote ? "Content" : "Notes", bundle: .module)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    TextField("", text: $editor.notes, axis: .vertical)
                        .textFieldStyle(.plain)
                        .font(.body)
                        .lineLimit(editor.type == .secureNote ? 6...16 : 3...12)
                        .privacySensitive()
                }
            } else {
                HStack(alignment: .top, spacing: 12) {
                    Text(editor.type == .secureNote ? "Content" : "Notes", bundle: .module)
                        .font(.body)
                        .foregroundStyle(.primary)
                        .frame(width: labelWidth, alignment: .leading)
                    TextField("", text: $editor.notes, axis: .vertical)
                        .textFieldStyle(.plain)
                        .font(.body)
                        .lineLimit(editor.type == .secureNote ? 6...14 : 3...10)
                        .privacySensitive()
                }
            }
            #else
            HStack(alignment: .top, spacing: 12) {
                Text(editor.type == .secureNote ? "Content" : "Notes", bundle: .module)
                    .font(VaultTokens.Typography.macBody)
                    .foregroundStyle(.secondary)
                    .frame(width: labelWidth, alignment: .leading)
                    .padding(.top, 4)

                TextEditor(text: $editor.notes)
                    .scrollContentBackground(.hidden)
                    .frame(minHeight: editor.type == .secureNote ? 180 : 72)
                    .font(VaultTokens.Typography.macBody)
                    .privacySensitive()
            }
            #endif
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .detailCardSurface(cardShape)
    }

    private func inlineCustomFieldsCard(editor: ItemEditViewModel, cardShape: RoundedRectangle) -> some View {
        @Bindable var editor = editor
        return VStack(spacing: 0) {
            HStack {
                Text("Custom Fields", bundle: .module)
                    #if os(macOS)
                    .font(VaultTokens.Typography.macBodySemibold)
                    #else
                    .font(.subheadline.weight(.semibold))
                    #endif
                    .foregroundStyle(.secondary)
                Spacer()
                Button { editor.addCustomField() } label: {
                    Label { Text("Add Custom Field", bundle: .module) } icon: { Image(systemName: "plus") }
                        #if os(macOS)
                        .font(.system(size: 12))
                        #else
                        .font(.subheadline)
                        #endif
                }
                .buttonStyle(.plain)
                .foregroundStyle(Color.accentColor)
            }
            .padding(.horizontal, 16)
            .frame(minHeight: 44)

            ForEach($editor.fields) { $field in
                inlineDivider
                inlineCustomFieldRow(field: $field, editor: editor)
            }
        }
        .detailCardSurface(cardShape)
    }

    @ViewBuilder
    private func inlineCustomFieldRow(field: Binding<EditableCustomField>, editor: ItemEditViewModel) -> some View {
        #if os(macOS)
        HStack(spacing: 8) {
            CustomFieldTypeMenu(selection: field.type)
            TextField("", text: field.name)
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(VaultTokens.Typography.macBody)
                .macPlaceholder(when: field.wrappedValue.name.isEmpty) {
                    Text("Field Name", bundle: .module).font(VaultTokens.Typography.macBody)
                }
                .frame(width: 112)
            if field.wrappedValue.type == .boolean {
                Toggle(isOn: Binding(
                    get: { field.wrappedValue.value.lowercased() == "true" },
                    set: { field.wrappedValue.value = $0 ? "true" : "false" }
                )) {
                    Text("Checked", bundle: .module)
                        .font(VaultTokens.Typography.macBody)
                        .foregroundStyle(.secondary)
                }
                .toggleStyle(.checkbox)
                Spacer(minLength: 0)
            } else if field.wrappedValue.type == .hidden {
                let isRevealed = inlineRevealedCustomFieldIDs.contains(field.wrappedValue.id)
                Group {
                    if isRevealed { TextField("", text: field.value).labelsHidden() }
                    else { SecureField("", text: field.value).labelsHidden() }
                }
                .textFieldStyle(.plain)
                .font(.system(size: 13, design: .monospaced))
                .macPlaceholder(when: field.wrappedValue.value.isEmpty) {
                    Text("Value", bundle: .module).font(VaultTokens.Typography.macBody)
                }
                .disablePasswordAutoFill()
                .autocorrectionDisabled()
                .privacySensitive()

                Button {
                    if isRevealed {
                        inlineRevealedCustomFieldIDs.remove(field.wrappedValue.id)
                    } else {
                        inlineRevealedCustomFieldIDs.insert(field.wrappedValue.id)
                    }
                } label: {
                    Image(systemName: isRevealed ? "eye.slash" : "eye")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .help(isRevealed ? Text("Hide value", bundle: .module) : Text("Show value", bundle: .module))
                .accessibilityLabel(isRevealed ? Text("Hide value", bundle: .module) : Text("Show value", bundle: .module))
            } else {
                TextField("", text: field.value)
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .font(VaultTokens.Typography.macBody)
                    .macPlaceholder(when: field.wrappedValue.value.isEmpty) {
                        Text("Value", bundle: .module).font(VaultTokens.Typography.macBody)
                    }
            }
            Button(role: .destructive) { editor.removeCustomField(id: field.wrappedValue.id) } label: {
                Image(systemName: "minus.circle")
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .help(Text("Remove Custom Field", bundle: .module))
            .accessibilityLabel(Text("Remove Custom Field", bundle: .module))
        }
        .padding(.horizontal, 16)
        .frame(minHeight: 44)
        #else
        VStack(spacing: 8) {
            HStack(spacing: 8) {
                CustomFieldTypeMenu(selection: field.type)
                TextField("", text: field.name, prompt: Text("Field Name", bundle: .module))
                    .labelsHidden()
                    .textFieldStyle(.plain)
                Button(role: .destructive) { editor.removeCustomField(id: field.wrappedValue.id) } label: {
                    Image(systemName: "minus.circle.fill")
                        .foregroundStyle(.red)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(Text("Remove Custom Field", bundle: .module))
            }
            HStack(spacing: 8) {
                if field.wrappedValue.type == .boolean {
                    Toggle(isOn: Binding(
                        get: { field.wrappedValue.value.lowercased() == "true" },
                        set: { field.wrappedValue.value = $0 ? "true" : "false" }
                    )) {
                        Text("Checked", bundle: .module)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                } else if field.wrappedValue.type == .hidden {
                    let isRevealed = inlineRevealedCustomFieldIDs.contains(field.wrappedValue.id)
                    Group {
                        if isRevealed {
                            TextField("", text: field.value, prompt: Text("Value", bundle: .module))
                                .textInputAutocapitalization(.never)
                        } else {
                            SecureField("", text: field.value, prompt: Text("Value", bundle: .module))
                        }
                    }
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .disablePasswordAutoFill()
                    .autocorrectionDisabled()
                    .privacySensitive()

                    Button {
                        if isRevealed {
                            inlineRevealedCustomFieldIDs.remove(field.wrappedValue.id)
                        } else {
                            inlineRevealedCustomFieldIDs.insert(field.wrappedValue.id)
                        }
                    } label: {
                        Image(systemName: isRevealed ? "eye.slash" : "eye")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.borderless)
                    .accessibilityLabel(isRevealed ? Text("Hide value", bundle: .module) : Text("Show value", bundle: .module))
                } else {
                    TextField("", text: field.value, prompt: Text("Value", bundle: .module))
                        .labelsHidden()
                        .textFieldStyle(.plain)
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        #endif
    }

    private var inlineDivider: some View {
        Divider().padding(.horizontal, 16)
    }

    private func inlineVisibleValidationMessage(for editor: ItemEditViewModel) -> String? {
        guard let validation = editor.validationError else { return nil }
        switch validation {
        case .emptyName:
            return editor.hasUnsavedChanges ? validation.localizedDescription : nil
        case .invalidTOTPSeed, .invalidCardExpiration, .incompleteSSHKey:
            return validation.localizedDescription
        }
    }

    private func hasExtraIdentityContent(_ editor: ItemEditViewModel) -> Bool {
        let fields = [
            editor.identityTitle,
            editor.identityMiddleName,
            editor.identityUsername,
            editor.identityAddress1,
            editor.identityAddress2,
            editor.identityAddress3,
            editor.identityCity,
            editor.identityState,
            editor.identityPostalCode,
            editor.identityCountry,
            editor.identitySSN,
            editor.identityPassportNumber,
            editor.identityLicenseNumber,
        ]
        return fields.contains { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    }

    private func inlineFieldRow<Content: View>(
        label: Text,
        labelWidth: CGFloat,
        @ViewBuilder content: () -> Content
    ) -> some View {
        #if os(macOS)
        HStack(spacing: 12) {
            label
                .font(VaultTokens.Typography.macBody)
                .foregroundStyle(.secondary)
                .frame(width: labelWidth, alignment: .leading)
                .lineLimit(1)
            content()
        }
        .padding(.horizontal, 16)
        .frame(minHeight: 44)
        #else
        Group {
            if !isPhoneCompact {
                // iPad in-place edit uses stacked label-above-input rows (`iPad-Vault.dc.html:175-191`)
                VStack(alignment: .leading, spacing: 4) {
                    label
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    HStack(spacing: 8) {
                        content()
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .frame(minHeight: 64, alignment: .leading)
            } else {
                HStack(spacing: 12) {
                    label
                        .font(.body)
                        .foregroundStyle(.primary)
                        .frame(width: labelWidth, alignment: .leading)
                        .lineLimit(1)
                        .minimumScaleFactor(0.85)
                    content()
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)
            }
        }
        #endif
    }

    // MARK: - Reprompt, Notes, Custom Fields, Attachments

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
                    guard let pw else { throw VaultCoreError.invalidCredentials }
                    _ = try await loadWithReprompt(password: pw)
                }
            } label: { Text("Unlock Item", bundle: .module) }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.capsule)
            .controlSize(.large)
        }
    }

    private func notesCard(notes: String, isSecureNote: Bool) -> some View {
        let labelString = isSecureNote
            ? String(localized: "Content", bundle: .module)
            : String(localized: "Notes", bundle: .module)
        return NotesDetailCard(
            notes: notes,
            isSecureNote: isSecureNote,
            onCopy: {
                store.copyPlaintext(
                    notes,
                    label: labelString,
                    cipherID: cipherID,
                    isSensitive: true,
                    showToast: false
                )
            }
        )
    }

    private func customFieldsCard(fields: [PlaintextField], actions: DetailRowActions) -> some View {
        DividedDetailCard(rows: fields.enumerated().map { idx, field in
            let labelString = field.name?.isEmpty == false ? field.name! : String(localized: "Field", bundle: .module)
            let label = Text(labelString)
            let val = field.value ?? ""
            return DetailCardRow(id: "cf-\(idx)") {
                if field.type == .hidden {
                    actions.secretRow(label: label, copyLabel: labelString, value: val, field: .customField(index: idx))
                } else {
                    actions.plainRow(label: label, copyLabel: labelString, value: val)
                }
            }
        })
    }

    private var inlineIconTarget: CGFloat {
        #if os(macOS)
        28
        #else
        VaultTokens.Spacing.minTouchTarget
        #endif
    }

    private func attachmentsCard(attachments: [PlaintextAttachment], isTrashed: Bool) -> some View {
        ConcentricRectangleCard(cornerRadius: VaultTokens.detailCardCornerRadius) {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                HStack {
                    Text("Attachments", bundle: .module).font(VaultTokens.Typography.footnote).foregroundStyle(.secondary)
                    Spacer()
                    if !isTrashed {
                        Button {
                            activeFileImportKind = .attachment
                            isFileImporterPresented = true
                        } label: {
                            Label { Text("Add", bundle: .module) } icon: { Image(systemName: "paperclip") }
                                .font(VaultTokens.Typography.footnote)
                        }
                        .buttonStyle(.borderless)
                        .disabled(isUploadingAttachment)
                    }
                }
                if isUploadingAttachment {
                    HStack(spacing: 10) {
                        ProgressView()
                            .controlSize(.small)
                        Text("Uploading attachment…", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                        Spacer()
                    }
                    .padding(.vertical, 4)
                    if !attachments.isEmpty {
                        Divider()
                    }
                }
                ForEach(Array(attachments.enumerated()), id: \.element.id) { idx, att in
                    if idx > 0 { Divider() }
                    HStack {
                        Image(systemName: "doc.fill").foregroundStyle(.secondary).accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(att.fileName.isEmpty ? att.id : att.fileName).font(VaultTokens.Typography.body).lineLimit(1)
                            if let sizeName = att.sizeName { Text(sizeName).font(VaultTokens.Typography.caption).foregroundStyle(.secondary) }
                        }
                        Spacer()
                        if activeAttachmentID == att.id {
                            ProgressView()
                                .controlSize(.small)
                                .frame(minWidth: inlineIconTarget, minHeight: inlineIconTarget)
                        } else {
                            Button { downloadAttachment(att) } label: {
                                Image(systemName: "arrow.down.circle")
                                    .frame(minWidth: inlineIconTarget, minHeight: inlineIconTarget)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.borderless)
                            .disabled(activeAttachmentID != nil)
                            #if os(macOS)
                            .help(Text("Download attachment", bundle: .module))
                            #endif
                            .accessibilityLabel(Text("Download attachment", bundle: .module))
                            if !isTrashed {
                                Button(role: .destructive) { activeAlert = .deleteAttachment(att) } label: {
                                    Image(systemName: "trash")
                                        .frame(minWidth: inlineIconTarget, minHeight: inlineIconTarget)
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.borderless)
                                .disabled(activeAttachmentID != nil)
                                #if os(macOS)
                                .help(Text("Delete attachment", bundle: .module))
                                #endif
                                .accessibilityLabel(Text("Delete attachment", bundle: .module))
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - Platform-Aligned Toolbars (`iPhone-Item`, `iPad-Vault`, `Mac-Vault`)

    @ToolbarContentBuilder
    private var detailToolbar: some ToolbarContent {
        if let editor = inlineEditor {
            #if os(macOS)
            // Mac: right-aligned [Cancel] [Save] flush beside [Search] (`Mac-Vault.dc.html:32-34`)
            ToolbarSpacer(.flexible, placement: .primaryAction)
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    requestCancelInlineEdit()
                } label: {
                    Text("Cancel", bundle: .module)
                }
                .disabled(editor.isSaving)
                .keyboardShortcut(.cancelAction)

                Button {
                    saveInlineEdit(editor)
                } label: {
                    if editor.isSaving {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("Save", bundle: .module)
                    }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut("s", modifiers: .command)
                .disabled(!editor.canSave)
                .accessibilityLabel(Text("Save", bundle: .module))
            }
            if let search = macToolbarSearch {
                ToolbarSpacer(.fixed, placement: .primaryAction)
                ToolbarItem(placement: .primaryAction) {
                    MacToolbarSearchField(
                        text: search.text,
                        isPresented: search.isPresented,
                        prompt: search.prompt,
                        onSubmitOrArrowDown: search.onSubmitOrArrowDown
                    )
                }
            }
            #else
            if isPhoneCompact {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        requestCancelInlineEdit()
                    } label: {
                        Text("Cancel", bundle: .module)
                    }
                    .disabled(editor.isSaving)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        saveInlineEdit(editor)
                    } label: {
                        if editor.isSaving {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "checkmark")
                        }
                    }
                    .buttonStyle(.glassProminent)
                    .disabled(!editor.canSave)
                    .accessibilityLabel(Text("Save", bundle: .module))
                }
            } else {
                // iPad: keep Cancel and Save side-by-side at topBarTrailing so Cancel is never collapsed (`iPad-Vault.dc.html:72-75`)
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        requestCancelInlineEdit()
                    } label: {
                        Text("Cancel", bundle: .module)
                    }
                    .disabled(editor.isSaving)
                }
                ToolbarSpacer(.fixed, placement: .topBarTrailing)
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        saveInlineEdit(editor)
                    } label: {
                        if editor.isSaving {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "checkmark")
                        }
                    }
                    .buttonStyle(.glassProminent)
                    .disabled(!editor.canSave)
                    .accessibilityLabel(Text("Save", bundle: .module))
                }
            }
            #endif
        } else if let cipher {
            #if os(macOS)
            // Mac: right-aligned [Edit] | [Archive, Move to Trash, Item Info, More] | [Search]
            ToolbarSpacer(.flexible, placement: .primaryAction)
            if cipher.deletedDate == nil && cipher.archivedDate == nil {
                ToolbarItem(placement: .primaryAction) {
                    Button { beginEditingFlow() } label: {
                        Image(systemName: "pencil")
                    }
                    .help(Text("Edit (⌘E)", bundle: .module))
                    .accessibilityLabel(Text("Edit", bundle: .module))
                }
                ToolbarSpacer(.fixed, placement: .primaryAction)
                ToolbarItemGroup(placement: .primaryAction) {
                    Button {
                        Task { await store.archive(id: cipherID) }
                    } label: {
                        Image(systemName: "archivebox")
                    }
                    .help(Text("Archive", bundle: .module))
                    .accessibilityLabel(Text("Archive", bundle: .module))

                    if let item = store.item(for: cipherID) {
                        Button {
                            store.softDelete(item: item) {
                                if dismissOnDelete { dismiss() }
                            }
                        } label: {
                            Image(systemName: "trash")
                        }
                        .help(Text("Move to Trash (⌘⌫)", bundle: .module))
                        .accessibilityLabel(Text("Move to Trash", bundle: .module))
                    }

                    Button {
                        showItemInfoPopover.toggle()
                    } label: {
                        Image(systemName: "info.circle")
                    }
                    .help(Text("Item Info (⌘I)", bundle: .module))
                    .accessibilityLabel(Text("Item Info", bundle: .module))
                    .popover(isPresented: $showItemInfoPopover) {
                        itemInfoPopoverContent(cipher: cipher)
                    }
                }
                ToolbarItem(placement: .primaryAction) {
                    Menu {
                        Button {
                            Task { await store.toggleFavorite(id: cipherID) }
                        } label: {
                            Label {
                                Text(cipher.favorite ? "Unpin" : "Pin", bundle: .module)
                            } icon: {
                                Image(systemName: cipher.favorite ? "star.slash" : "star")
                            }
                        }
                        Button {
                            activeFileImportKind = .attachment
                            isFileImporterPresented = true
                        } label: {
                            Label { Text("Add Attachment", bundle: .module) } icon: { Image(systemName: "paperclip") }
                        }
                        .disabled(isUploadingAttachment)
                        if let item = store.item(for: cipherID) {
                            Button { store.clone(item: item, onCloned: onCloned) } label: {
                                Label { Text("Clone", bundle: .module) } icon: { Image(systemName: "plus.square.on.square") }
                            }
                        }
                        Menu {
                            Button {
                                Task { await store.bulkMove(ids: [cipherID], toFolderID: nil) }
                            } label: {
                                if cipher.folderID == nil {
                                    Label { Text("No Folder", bundle: .module) } icon: { Image(systemName: "checkmark") }
                                } else {
                                    Text("No Folder", bundle: .module)
                                }
                            }
                            ForEach(store.folders) { folder in
                                Button {
                                    Task { await store.bulkMove(ids: [cipherID], toFolderID: folder.id) }
                                } label: {
                                    if cipher.folderID == folder.id {
                                        Label(folder.name, systemImage: "checkmark")
                                    } else {
                                        Text(folder.name)
                                    }
                                }
                            }
                        } label: {
                            Label { Text("Move to Folder", bundle: .module) } icon: { Image(systemName: "folder") }
                        }
                    } label: {
                        Image(systemName: "ellipsis")
                    }
                    .help(Text("More Actions", bundle: .module))
                    .accessibilityLabel(Text("More Actions", bundle: .module))
                    .accessibilityIdentifier("item-detail-more-menu")
                }
                if macToolbarSearch != nil {
                    ToolbarSpacer(.fixed, placement: .primaryAction)
                }
            } else {
                // Keep Item Info available on Archived and Trashed items on macOS.
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        showItemInfoPopover.toggle()
                    } label: {
                        Image(systemName: "info.circle")
                    }
                    .help(Text("Item Info (⌘I)", bundle: .module))
                    .accessibilityLabel(Text("Item Info", bundle: .module))
                    .popover(isPresented: $showItemInfoPopover) {
                        itemInfoPopoverContent(cipher: cipher)
                    }
                }
                if macToolbarSearch != nil {
                    ToolbarSpacer(.fixed, placement: .primaryAction)
                }
            }
            if let search = macToolbarSearch {
                ToolbarItem(placement: .primaryAction) {
                    MacToolbarSearchField(
                        text: search.text,
                        isPresented: search.isPresented,
                        prompt: search.prompt,
                        onSubmitOrArrowDown: search.onSubmitOrArrowDown
                    )
                }
            }
            #else
            // iPhone & iPad contextual toolbars (`iPhone-Item.dc.html:24-39`, `iPad-Vault.dc.html:64-101`)
            if cipher.deletedDate != nil {
                ToolbarItemGroup(placement: .primaryAction) {
                    Button { Task { await store.restore(id: cipherID) } } label: {
                        Text("Restore", bundle: .module)
                    }
                    if let item = store.item(for: cipherID) {
                        Button(role: .destructive) { store.activeDialog = .permanentDelete(item) } label: {
                            Text("Delete Permanently", bundle: .module)
                        }
                    }
                }
            } else if cipher.archivedDate != nil {
                ToolbarItemGroup(placement: .primaryAction) {
                    Button { Task { await store.unarchive(id: cipherID) } } label: {
                        Text("Unarchive", bundle: .module)
                    }
                    if let item = store.item(for: cipherID) {
                        Button {
                            store.softDelete(item: item) {
                                if dismissOnDelete { dismiss() }
                            }
                        } label: {
                            Image(systemName: "trash")
                        }
                        .accessibilityLabel(Text("Move to Trash", bundle: .module))
                    }
                }
            } else {
                // Rule 5 & 6: standalone "Edit" text button, then single [monochrome Pin, More] capsule
                ToolbarItem(placement: .primaryAction) {
                    Button { beginEditingFlow() } label: {
                        Text("Edit", bundle: .module)
                    }
                }

                ToolbarSpacer(.fixed, placement: .primaryAction)

                ToolbarItemGroup(placement: .primaryAction) {
                    Button { Task { await store.toggleFavorite(id: cipherID) } } label: {
                        Image(systemName: cipher.favorite ? "star.fill" : "star")
                            .foregroundStyle(.primary)
                    }
                    .accessibilityLabel(Text(cipher.favorite ? "Unpin" : "Pin", bundle: .module))

                    Menu {
                        if let firstURI = cipher.login?.uris.first?.uri, !firstURI.isEmpty {
                            Button {
                                store.copyPlaintext(
                                    firstURI,
                                    label: String(localized: "Website", bundle: .module),
                                    cipherID: cipherID,
                                    isSensitive: false,
                                    showToast: true
                                )
                            } label: {
                                Label { Text("Copy Website", bundle: .module) } icon: { Image(systemName: "link") }
                            }
                        }
                        if let item = store.item(for: cipherID) {
                            Button { store.clone(item: item, onCloned: onCloned) } label: {
                                Label { Text("Clone", bundle: .module) } icon: { Image(systemName: "plus.square.on.square") }
                            }
                        }
                        Menu {
                            Button {
                                Task { await store.bulkMove(ids: [cipherID], toFolderID: nil) }
                            } label: {
                                if cipher.folderID == nil {
                                    Label { Text("No Folder", bundle: .module) } icon: { Image(systemName: "checkmark") }
                                } else {
                                    Text("No Folder", bundle: .module)
                                }
                            }
                            ForEach(store.folders) { folder in
                                Button {
                                    Task { await store.bulkMove(ids: [cipherID], toFolderID: folder.id) }
                                } label: {
                                    if cipher.folderID == folder.id {
                                        Label(folder.name, systemImage: "checkmark")
                                    } else {
                                        Text(folder.name)
                                    }
                                }
                            }
                        } label: {
                            Label { Text("Move to Folder", bundle: .module) } icon: { Image(systemName: "folder") }
                        }
                        Button {
                            activeFileImportKind = .attachment
                            isFileImporterPresented = true
                        } label: {
                            Label { Text("Add Attachment", bundle: .module) } icon: { Image(systemName: "paperclip") }
                        }
                        .disabled(isUploadingAttachment)
                        Button { showItemInfoPopover = true } label: {
                            Label { Text("Item Info", bundle: .module) } icon: { Image(systemName: "info.circle") }
                        }
                        Button {
                            Task { await store.archive(id: cipherID) }
                        } label: {
                            Label { Text("Archive", bundle: .module) } icon: { Image(systemName: "archivebox") }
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
                    } label: {
                        Image(systemName: "ellipsis")
                    }
                    .accessibilityLabel(Text("More Actions", bundle: .module))
                    .accessibilityIdentifier("item-detail-more-menu")
                    .popover(isPresented: $showItemInfoPopover) {
                        itemInfoPopoverContent(cipher: cipher)
                    }
                }
            }
            #endif
        } else {
            #if os(macOS)
            // Always preserve toolbar Search even while loading, errored, or reprompt-locked.
            ToolbarSpacer(.flexible, placement: .primaryAction)
            if let search = macToolbarSearch {
                ToolbarItem(placement: .primaryAction) {
                    MacToolbarSearchField(
                        text: search.text,
                        isPresented: search.isPresented,
                        prompt: search.prompt,
                        onSubmitOrArrowDown: search.onSubmitOrArrowDown
                    )
                }
            }
            #else
            ToolbarItemGroup {}
            #endif
        }
    }

    /// Item Info popover: Name + Type, Folder, Modified, Created — NO raw UUID (`Mac-Vault.dc.html:474`).
    private func itemInfoPopoverContent(cipher: PlaintextCipher) -> some View {
        let folderName = cipher.folderID.flatMap { store.folderNamesByID[$0] } ?? String(localized: "No Folder", bundle: .module)
        return VStack(alignment: .leading, spacing: 8) {
            Text(cipher.name)
                .font(VaultTokens.Typography.headline)
            LabeledContent {
                cipher.type.labelText
            } label: {
                Text("Type", bundle: .module).foregroundStyle(.secondary)
            }
            .font(VaultTokens.Typography.caption)
            LabeledContent {
                Text(folderName)
            } label: {
                Text("Folder", bundle: .module).foregroundStyle(.secondary)
            }
            .font(VaultTokens.Typography.caption)
            if let revised = cipher.revisionDate {
                LabeledContent {
                    Text(revised, format: .dateTime.year().month().day()).monospacedDigit()
                } label: {
                    Text("Last Modified", bundle: .module).foregroundStyle(.secondary)
                }
                .font(VaultTokens.Typography.caption)
            }
            if let created = cipher.creationDate {
                LabeledContent {
                    Text(created, format: .dateTime.year().month().day()).monospacedDigit()
                } label: {
                    Text("Created", bundle: .module).foregroundStyle(.secondary)
                }
                .font(VaultTokens.Typography.caption)
            }
        }
        .padding(14)
        .frame(minWidth: 240)
    }

    // MARK: - Actions

    private func detailAlertTitle(_ alert: DetailAlert) -> Text {
        switch alert {
        case .deleteAttachment: Text("Delete Attachment?", bundle: .module)
        case .deletePasskey: Text("Remove Passkey?", bundle: .module)
        case .discardInlineEdit: Text("Discard Changes?", bundle: .module)
        case .replaceInlineSSHKey: Text("Replace SSH Key?", bundle: .module)
        }
    }

    private func openInlineEditor(for loaded: PlaintextCipher, repromptPassword: String?) {
        let editor = ItemEditViewModel(store: store, existing: loaded, repromptPassword: repromptPassword)
        showItemInfoPopover = false
        inlineImportError = nil
        resetInlineEditorRevealedSecrets()
        showInlineIdentityDetails = hasExtraIdentityContent(editor)
        withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
            inlineEditor = editor
        }
    }

    private func beginEditingFlow() {
        if let cipher, cipher.id == cipherID {
            openInlineEditor(for: cipher, repromptPassword: verifiedRepromptPassword)
            return
        }
        store.runWithRepromptIfNeeded(
            reprompt: requiresReprompt ? 1 : 0,
            reason: String(localized: "Confirm your master password to edit this protected item.", bundle: .module)
        ) { pw in
            let loaded: PlaintextCipher
            if let pw {
                loaded = try await loadWithReprompt(password: pw)
            } else {
                await load(repromptPassword: nil)
                guard let c = cipher else { throw VaultCoreError.itemNotFound }
                loaded = c
            }
            openInlineEditor(for: loaded, repromptPassword: pw)
        }
    }

    private func requestGenerateInlineSSHKey(editor: ItemEditViewModel) {
        let hasExisting = !editor.sshPrivateKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !editor.sshPublicKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        if hasExisting {
            activeAlert = .replaceInlineSSHKey
        } else {
            editor.generateEd25519SSHKey()
        }
    }

    private func handleFileImport(_ result: Result<URL, Error>, kind: DetailFileImportKind) {
        switch kind {
        case .attachment:
            switch result {
            case .success(let url):
                uploadAttachment(fileURL: url)
            case .failure(let error):
                store.errorMessage = VaultCoreError.map(error).localizedDescription
            }
        case .qrImage:
            inlineImportError = nil
            switch result {
            case .success(let url):
                Task {
                    do {
                        let maxBytes = Self.maxQRImageBytes
                        let uri = try await Task.detached(priority: .userInitiated) {
                            let data = try VaultBoundedFileReader.readRegularFile(at: url, maxBytes: maxBytes)
                            return try TOTPQRCodeDecoder.decodeOTPURI(from: data)
                        }.value
                        try inlineEditor?.applyScannedTOTP(uri)
                    } catch {
                        inlineImportError = VaultCoreError.map(error).localizedDescription
                    }
                }
            case .failure(let error):
                inlineImportError = VaultCoreError.map(error).localizedDescription
            }
        case .sshKey:
            inlineImportError = nil
            switch result {
            case .success(let url):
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
                            inlineEditor?.sshPublicKey = text.trimmingCharacters(in: .whitespacesAndNewlines)
                        } else {
                            inlineEditor?.sshPrivateKey = text
                        }
                    } catch {
                        inlineImportError = VaultCoreError.map(error).localizedDescription
                    }
                }
            case .failure(let error):
                inlineImportError = VaultCoreError.map(error).localizedDescription
            }
        }
    }

    private func saveInlineEdit(_ editor: ItemEditViewModel) {
        let capturedCipherID = cipherID
        saveTask?.cancel()
        saveTask = Task {
            defer { saveTask = nil }
            do {
                let saved = try await editor.save()
                guard !Task.isCancelled, cipherID == capturedCipherID, scenePhase == .active else {
                    editor.clear()
                    return
                }
                needsReloadAfterInlineEdit = false
                cipher = saved
                requiresReprompt = saved.reprompt != 0
                currentTOTP = makeLocalTOTPSnapshot(for: saved, at: Date())
                withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                    dismissInlineEditor(reloadIfNeeded: false)
                }
                store.toastCoordinator.show(message: String(localized: "Saved", bundle: .module))
            } catch {
                // Error is displayed inline inside `editor.errorMessage`.
            }
        }
    }

    private func deletePasskey(_ pk: PlaintextPasskey) {
        guard !isDeletingPasskey, let cid = pk.credentialID, !cid.isEmpty else { return }
        let capturedCipherID = cipherID
        let repromptPassword = verifiedRepromptPassword
        isDeletingPasskey = true
        passkeyTask?.cancel()
        passkeyTask = Task {
            defer {
                isDeletingPasskey = false
                passkeyTask = nil
            }
            do {
                let updated = try await store.deletePasskey(
                    cipherID: capturedCipherID,
                    credentialID: cid,
                    repromptPassword: repromptPassword
                )
                guard !Task.isCancelled, cipherID == capturedCipherID, scenePhase == .active else { return }
                cipher = updated
                store.toastCoordinator.show(message: String(localized: "Passkey removed", bundle: .module))
            } catch {
                guard !Task.isCancelled else { return }
                store.errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
    }

    private func uploadAttachment(fileURL: URL) {
        guard !isUploadingAttachment else { return }
        let capturedCipherID = cipherID
        let repromptPassword = verifiedRepromptPassword
        isUploadingAttachment = true
        uploadTask?.cancel()
        uploadTask = Task {
            defer {
                isUploadingAttachment = false
                uploadTask = nil
            }
            do {
                let updated = try await store.uploadAttachment(
                    cipherID: capturedCipherID,
                    fileURL: fileURL,
                    repromptPassword: repromptPassword
                )
                guard !Task.isCancelled, cipherID == capturedCipherID, scenePhase == .active else { return }
                cipher = updated
                store.toastCoordinator.show(message: String(localized: "Attachment uploaded", bundle: .module))
            } catch {
                guard !Task.isCancelled else { return }
                store.errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
    }

    private func downloadAttachment(_ att: PlaintextAttachment) {
        guard activeAttachmentID == nil else { return }
        let capturedCipherID = cipherID
        let repromptPassword = verifiedRepromptPassword
        activeAttachmentID = att.id
        attachmentActionTask?.cancel()
        attachmentActionTask = Task {
            defer {
                activeAttachmentID = nil
                attachmentActionTask = nil
            }
            do {
                cleanupExportStaging()
                let staged = try await store.downloadAttachmentToTempFile(
                    cipherID: capturedCipherID,
                    attachmentID: att.id,
                    repromptPassword: repromptPassword
                )
                let stagedDir = staged.fileURL.deletingLastPathComponent()
                guard !Task.isCancelled, cipherID == capturedCipherID, scenePhase == .active else {
                    try? FileManager.default.removeItem(at: stagedDir)
                    return
                }
                exportStagingDir = stagedDir
                exportFilename = staged.fileName
                exportDocument = ExportedFileDocument(fileURL: staged.fileURL)
                isExportingAttachment = true
            } catch {
                guard !Task.isCancelled else { return }
                store.errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
    }

    private func deleteAttachment(_ att: PlaintextAttachment) {
        guard activeAttachmentID == nil else { return }
        let capturedCipherID = cipherID
        let repromptPassword = verifiedRepromptPassword
        activeAttachmentID = att.id
        attachmentActionTask?.cancel()
        attachmentActionTask = Task {
            defer {
                activeAttachmentID = nil
                attachmentActionTask = nil
            }
            do {
                let updated = try await store.deleteAttachment(
                    cipherID: capturedCipherID,
                    attachmentID: att.id,
                    repromptPassword: repromptPassword
                )
                guard !Task.isCancelled, cipherID == capturedCipherID, scenePhase == .active else { return }
                cipher = updated
                store.toastCoordinator.show(message: String(localized: "Attachment deleted", bundle: .module))
            } catch {
                guard !Task.isCancelled else { return }
                store.errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
    }
}

private struct NotesDetailCard: View {
    @Environment(\.vaultDetailResetToken) private var detailResetToken
    let notes: String
    let isSecureNote: Bool
    let onCopy: () -> Void

    @State private var isCopied = false
    @State private var copyTrigger = 0

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: VaultTokens.detailCardCornerRadius, style: .continuous)
        return Group {
            #if os(macOS)
            HStack(alignment: .top, spacing: 12) {
                Text(isSecureNote ? "Content" : "Notes", bundle: .module)
                    .font(VaultTokens.Typography.macBody)
                    .foregroundStyle(.secondary)
                    .frame(width: 88, alignment: .leading)
                Text(notes)
                    .font(VaultTokens.Typography.macBody)
                    .textSelection(.enabled)
                    .privacySensitive()
                    .frame(maxWidth: .infinity, alignment: .leading)
                copyButton
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            #else
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .center, spacing: 8) {
                    Text(isSecureNote ? "Content" : "Notes", bundle: .module)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    Spacer(minLength: 8)
                    copyButton
                }
                Text(notes)
                    .font(.body)
                    .textSelection(.enabled)
                    .privacySensitive()
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            #endif
        }
        .detailCardSurface(shape)
        .sensoryFeedback(.success, trigger: copyTrigger)
        .onChange(of: detailResetToken) { _, _ in
            isCopied = false
        }
    }

    @ViewBuilder
    private var copyButton: some View {
        if isCopied {
            InlineCopyBadge(isPresented: $isCopied, trigger: copyTrigger)
        } else {
            Button {
                onCopy()
                copyTrigger &+= 1
                isCopied = true
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "doc.on.doc")
                        .font(.system(size: 11))
                    Text("Copy", bundle: .module)
                        .font(.system(size: 12))
                }
                .foregroundStyle(.secondary)
                .fixedSize()
                #if !os(macOS)
                .padding(.vertical, 4)
                .padding(.leading, 8)
                .contentShape(Rectangle())
                #endif
            }
            .buttonStyle(.plain)
            .accessibilityLabel(Text("Copy", bundle: .module))
            .accessibilityHint(Text("Copies to clipboard", bundle: .module))
        }
    }
}

private struct DetailCardSurfaceModifier<S: InsettableShape>: ViewModifier {
    @Environment(\.colorSchemeContrast) private var contrast
    let shape: S

    func body(content: Content) -> some View {
        content
            .background(VaultTokens.Colors.cardBackground, in: shape)
            .overlay {
                if contrast == .increased {
                    shape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                }
                #if os(macOS)
                if contrast != .increased {
                    shape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5)
                }
                #endif
            }
    }
}

private extension View {
    func detailCardSurface<S: InsettableShape>(_ shape: S) -> some View {
        modifier(DetailCardSurfaceModifier(shape: shape))
    }
}
