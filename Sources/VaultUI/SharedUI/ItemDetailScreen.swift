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

    public init(text: Binding<String>, isPresented: Binding<Bool>, prompt: Text) {
        self.text = text
        self.isPresented = isPresented
        self.prompt = prompt
    }
}
#endif

/// Cross-platform just-in-time single-item detail screen with in-place editing, aligned with
/// `iPhone-Item`, `iPad-Vault`, `Mac-Vault`, and `Mac-Trash`.
public struct ItemDetailScreen: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.dismiss) private var dismiss
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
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
    @State private var pendingEditAfterLoad = false
    @State private var pinnedRevealedFields: Set<DetailSecretFieldKind> = []
    @State private var isLoading = false
    @State private var loadGeneration: UInt64 = 0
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
    @State private var saveTask: Task<Void, Never>?
    @State private var passkeyTask: Task<Void, Never>?
    @State private var attachmentTask: Task<Void, Never>?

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

    public var body: some View {
        Group {
            if isLoading && cipher == nil {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let error = errorMessage, cipher == nil {
                ErrorBannerView(message: error) { Task { await load() } }
                    .frame(maxWidth: 440)
                    .padding(VaultTokens.Spacing.lg)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let editor = inlineEditor, let cipher {
                inlineEditScroll(cipher: cipher, editor: editor)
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
                dismissInlineEditor()
                cipher = nil
                currentTOTP = nil
                clearTransientState()
                verifiedRepromptPassword = nil
            } else if inlineEditor != nil {
                // Preserve unsaved inline edits across periodic background syncs unless the item was deleted.
                if store.item(for: cipherID) == nil {
                    cancelPendingTasks()
                    dismissInlineEditor()
                    clearTransientState()
                } else {
                    return
                }
            } else {
                clearTransientState()
            }
            await load(repromptPassword: verifiedRepromptPassword)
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
        .onChange(of: infoCommandTrigger) { _, _ in showItemInfoPopover.toggle() }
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
            case .background:
                cancelPendingTasks()
                clearSecretsOnBackground()
                clearTransientState()
            case .active:
                if cipher == nil && !isLoading {
                    foregroundReloadTask?.cancel()
                    foregroundReloadTask = Task { await load(repromptPassword: verifiedRepromptPassword) }
                } else if let c = cipher, c.id == cipherID {
                    currentTOTP = makeLocalTOTPSnapshot(for: c, at: Date())
                }
            @unknown default:
                pinnedRevealedFields.removeAll()
            }
        }
        .onChange(of: store.vaultRevision) { _, _ in
            if dismissOnDelete && store.item(for: cipherID) == nil { dismiss() }
        }
        .onDisappear {
            cancelPendingTasks()
            dismissInlineEditor()
            verifiedRepromptPassword = nil
            cipher = nil
            currentTOTP = nil
            pinnedRevealedFields.removeAll()
            clearTransientState()
        }
        .fileImporter(isPresented: $isImportingAttachment, allowedContentTypes: [.item]) { result in
            switch result {
            case .success(let url):
                uploadAttachment(fileURL: url)
            case .failure(let error):
                store.errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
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
            Text("Delete Attachment?", bundle: .module),
            isPresented: Binding(get: { attachmentPendingDeletion != nil }, set: { if !$0 { attachmentPendingDeletion = nil } })
        ) {
            Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
            if let att = attachmentPendingDeletion {
                Button(role: .destructive) { deleteAttachment(att) } label: { Text("Delete", bundle: .module) }
            }
        }
        .alert(
            Text("Remove Passkey?", bundle: .module),
            isPresented: Binding(get: { passkeyPendingDeletion != nil }, set: { if !$0 { passkeyPendingDeletion = nil } })
        ) {
            Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
            if let pk = passkeyPendingDeletion {
                Button(role: .destructive) { deletePasskey(pk) } label: { Text("Remove Passkey", bundle: .module) }
            }
        }
    }

    // MARK: - Loading & Lifecycle

    private var totpRefreshLoopKey: String? {
        guard scenePhase == .active, currentTOTP != nil else { return nil }
        return cipherID
    }

    private func load(repromptPassword: String? = nil) async {
        loadGeneration &+= 1
        let currentGen = loadGeneration
        let shouldShowInitialSpinner = (cipher == nil)
        if shouldShowInitialSpinner { isLoading = true }
        if errorMessage != nil { errorMessage = nil }
        if !pinnedRevealedFields.isEmpty { pinnedRevealedFields.removeAll() }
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
            requiresReprompt = true
            verifiedRepromptPassword = nil
        } catch {
            guard !Task.isCancelled, loadGeneration == currentGen else { return }
            cipher = nil
            currentTOTP = nil
            errorMessage = VaultCoreError.map(error).localizedDescription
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
        if autoOpenInfo, cipher?.id == cipherID {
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

    private func dismissInlineEditor() {
        inlineEditor?.clear()
        inlineEditor = nil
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
        attachmentTask?.cancel()
        attachmentTask = nil
    }

    private func clearSecretsOnBackground() {
        pinnedRevealedFields.removeAll()
        verifiedRepromptPassword = nil
        dismissInlineEditor()
        cipher = nil
        currentTOTP = nil
    }

    private func clearTransientState() {
        showPasswordHistory = false
        showItemInfoPopover = false
        pendingEditAfterLoad = false
        totpCopied = false
        attachmentPendingDeletion = nil
        passkeyPendingDeletion = nil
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

                if let notes = cipher.notes, !notes.isEmpty {
                    notesCard(notes: notes, isSecureNote: cipher.type == .secureNote)
                }
                if !cipher.fields.isEmpty {
                    customFieldsCard(fields: cipher.fields, actions: actions)
                }
                if !cipher.attachments.isEmpty {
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
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
        } else {
            // iPad: Horizontal header with 64pt tile + .title + type·folder·modified (`iPad-Vault.dc.html:105-112`)
            HStack(spacing: 16) {
                indexTile
                VStack(alignment: .leading, spacing: 2) {
                    Text(cipher.name)
                        .font(.title.weight(.bold))
                        .lineLimit(2)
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
        return HStack(spacing: 12) {
            Image(systemName: isTrash ? "trash" : "archivebox")
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(.secondary)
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
        .detailCardSurface(shape)
    }
    #endif

    // MARK: - In-Place Editing (`iPhone-Item`, `iPad-Vault`, `Mac-Vault`)

    @ViewBuilder
    private func inlineEditScroll(cipher: PlaintextCipher, editor: ItemEditViewModel) -> some View {
        @Bindable var editor = editor
        let cardShape = RoundedRectangle(cornerRadius: VaultTokens.detailCardCornerRadius, style: .continuous)
        let labelWidth: CGFloat = {
            #if os(macOS)
            88
            #else
            104
            #endif
        }()

        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if let err = editor.errorMessage {
                    ErrorBannerView(message: err)
                }

                #if os(macOS)
                // Mac inline header with editable title (`Mac-Vault.dc.html:104-107`)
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

                // Primary editable fields card
                VStack(spacing: 0) {
                    #if !os(macOS)
                    if isPhoneCompact {
                        inlineFieldRow(label: Text("Name", bundle: .module), labelWidth: labelWidth) {
                            TextField(text: $editor.name, prompt: Text("Required", bundle: .module)) {
                                Text("Item name", bundle: .module)
                            }
                            .textFieldStyle(.plain)
                            .accessibilityLabel(Text("Item name", bundle: .module))
                        }
                        if editor.type != .secureNote { Divider().padding(.leading, 16) }
                    }
                    #endif

                    switch editor.type {
                    case .login:
                        inlineFieldRow(label: Text("Username", bundle: .module), labelWidth: labelWidth) {
                            TextField("", text: $editor.username)
                                .textFieldStyle(.plain)
                                .autocorrectionDisabled()
                                #if os(iOS)
                                .textInputAutocapitalization(.never)
                                #endif
                        }
                        Divider().padding(.leading, 16)
                        inlineFieldRow(label: Text("Password", bundle: .module), labelWidth: labelWidth) {
                            TextField("", text: $editor.password)
                                .textFieldStyle(.plain)
                                .font(.system(.body, design: .monospaced))
                                .autocorrectionDisabled()
                                .disablePasswordAutoFill()
                                .privacySensitive()
                                #if os(iOS)
                                .textInputAutocapitalization(.never)
                                #endif
                            Button { editor.generateStrongPassword() } label: {
                                #if os(macOS)
                                Label { Text("Generate", bundle: .module) } icon: { Image(systemName: "sparkles") }
                                    .font(.system(size: 12))
                                #else
                                Image(systemName: "arrow.clockwise")
                                    .foregroundStyle(Color.accentColor)
                                    .frame(width: 36, height: 36)
                                #endif
                            }
                            #if os(macOS)
                            .buttonStyle(.bordered)
                            .buttonBorderShape(.capsule)
                            .controlSize(.small)
                            #else
                            .buttonStyle(.borderless)
                            #endif
                            .accessibilityLabel(Text("Generate new password", bundle: .module))
                        }
                        Divider().padding(.leading, 16)
                        inlineFieldRow(label: Text("Codes", bundle: .module), labelWidth: labelWidth) {
                            TextField("", text: $editor.totp)
                                .textFieldStyle(.plain)
                                .font(.system(.body, design: .monospaced))
                                .disablePasswordAutoFill()
                                .autocorrectionDisabled()
                                .privacySensitive()
                                #if os(iOS)
                                .textInputAutocapitalization(.never)
                                #endif
                        }

                    case .card:
                        inlineFieldRow(label: Text("Cardholder Name", bundle: .module), labelWidth: labelWidth) {
                            TextField("", text: $editor.cardholderName).textFieldStyle(.plain)
                        }
                        Divider().padding(.leading, 16)
                        inlineFieldRow(label: Text("Card Number", bundle: .module), labelWidth: labelWidth) {
                            TextField("", text: $editor.cardNumber)
                                .textFieldStyle(.plain)
                                .font(.system(.body, design: .monospaced))
                                .disablePasswordAutoFill()
                                .autocorrectionDisabled()
                                .privacySensitive()
                        }
                        Divider().padding(.leading, 16)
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
                                Text("/").foregroundStyle(.secondary)
                                TextField("", text: $editor.cardExpYear)
                                    .labelsHidden()
                                    .textFieldStyle(.plain)
                                    .macPlaceholder(when: editor.cardExpYear.isEmpty) {
                                        Text("YYYY", bundle: .module).font(VaultTokens.Typography.macBody)
                                    }
                                    .frame(width: 64)
                                #else
                                TextField("", text: $editor.cardExpMonth, prompt: Text("MM", bundle: .module))
                                    .labelsHidden()
                                    .textFieldStyle(.plain)
                                    .frame(width: 44)
                                Text("/").foregroundStyle(.secondary)
                                TextField("", text: $editor.cardExpYear, prompt: Text("YYYY", bundle: .module))
                                    .labelsHidden()
                                    .textFieldStyle(.plain)
                                    .frame(width: 64)
                                #endif
                                Spacer(minLength: 0)
                            }
                        }
                        Divider().padding(.leading, 16)
                        inlineFieldRow(label: Text("Security Code", bundle: .module), labelWidth: labelWidth) {
                            TextField("", text: $editor.cardCode)
                                .textFieldStyle(.plain)
                                .font(.system(.body, design: .monospaced))
                                .disablePasswordAutoFill()
                                .autocorrectionDisabled()
                                .privacySensitive()
                        }

                    case .identity:
                        inlineFieldRow(label: Text("First Name", bundle: .module), labelWidth: labelWidth) {
                            TextField("", text: $editor.identityFirstName).textFieldStyle(.plain)
                        }
                        Divider().padding(.leading, 16)
                        inlineFieldRow(label: Text("Last Name", bundle: .module), labelWidth: labelWidth) {
                            TextField("", text: $editor.identityLastName).textFieldStyle(.plain)
                        }
                        Divider().padding(.leading, 16)
                        inlineFieldRow(label: Text("Email", bundle: .module), labelWidth: labelWidth) {
                            TextField("", text: $editor.identityEmail).textFieldStyle(.plain)
                        }
                        Divider().padding(.leading, 16)
                        inlineFieldRow(label: Text("Phone", bundle: .module), labelWidth: labelWidth) {
                            TextField("", text: $editor.identityPhone).textFieldStyle(.plain)
                        }
                        Divider().padding(.leading, 16)
                        inlineFieldRow(label: Text("Passport Number", bundle: .module), labelWidth: labelWidth) {
                            TextField("", text: $editor.identityPassportNumber)
                                .textFieldStyle(.plain)
                                .disablePasswordAutoFill()
                                .autocorrectionDisabled()
                                .privacySensitive()
                        }

                    case .sshKey:
                        inlineFieldRow(label: Text("Public Key", bundle: .module), labelWidth: labelWidth) {
                            TextField("", text: $editor.sshPublicKey)
                                .textFieldStyle(.plain)
                                .font(.system(.body, design: .monospaced))
                                .autocorrectionDisabled()
                        }
                        Divider().padding(.leading, 16)
                        inlineFieldRow(label: Text("Fingerprint", bundle: .module), labelWidth: labelWidth) {
                            TextField("", text: $editor.sshKeyFingerprint)
                                .textFieldStyle(.plain)
                                .font(.system(.body, design: .monospaced))
                                .autocorrectionDisabled()
                        }
                        Divider().padding(.leading, 16)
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
                                .disablePasswordAutoFill()
                                .autocorrectionDisabled()
                                .privacySensitive()
                                .frame(minHeight: 72)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 10)
                        #else
                        inlineFieldRow(label: Text("Private Key", bundle: .module), labelWidth: labelWidth) {
                            TextField("", text: $editor.sshPrivateKey, axis: .vertical)
                                .textFieldStyle(.plain)
                                .font(.system(.body, design: .monospaced))
                                .lineLimit(3...8)
                                .textInputAutocapitalization(.never)
                                .disablePasswordAutoFill()
                                .autocorrectionDisabled()
                                .privacySensitive()
                        }
                        #endif

                    case .secureNote:
                        EmptyView()
                    }
                }
                .detailCardSurface(cardShape)

                // Secondary group: Website (for Login) & Folder
                VStack(spacing: 0) {
                    if editor.type == .login {
                        inlineFieldRow(label: Text("Website", bundle: .module), labelWidth: labelWidth) {
                            TextField("", text: Binding(
                                get: { editor.uris.first?.uri ?? "" },
                                set: { newVal in
                                    if editor.uris.isEmpty {
                                        if !newVal.isEmpty { editor.uris.append(.init(uri: newVal)) }
                                    } else {
                                        editor.uris[0].uri = newVal
                                    }
                                }
                            ), prompt: Text(verbatim: "https://example.com"))
                            .labelsHidden()
                            .textFieldStyle(.plain)
                            .autocorrectionDisabled()
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            .keyboardType(.URL)
                            #endif
                        }
                        Divider().padding(.leading, 16)
                    }

                    inlineFieldRow(label: Text("Folder", bundle: .module), labelWidth: labelWidth) {
                        let currentFolderName = editor.folderID.flatMap { store.folderNamesByID[$0] }
                            ?? String(localized: "No Folder", bundle: .module)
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
                }
                .detailCardSurface(cardShape)

                // Notes / Content group
                Group {
                    #if !os(macOS)
                    if !isPhoneCompact {
                        VStack(alignment: .leading, spacing: 6) {
                            Text(editor.type == .secureNote ? "Content" : "Notes", bundle: .module)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                            TextField("", text: $editor.notes, axis: .vertical)
                                .textFieldStyle(.plain)
                                .font(.body)
                                .lineLimit(3...12)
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
                                .lineLimit(3...10)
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
                            .frame(minHeight: 72)
                            .font(VaultTokens.Typography.macBody)
                            .privacySensitive()
                    }
                    #endif
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
                .detailCardSurface(cardShape)

                #if !os(macOS)
                if let item = store.item(for: cipherID), cipher.deletedDate == nil {
                    Button(role: .destructive) {
                        dismissInlineEditor()
                        store.softDelete(item: item) {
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
                    await load(repromptPassword: pw)
                    if cipher == nil { throw VaultCoreError.invalidCredentials }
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
                        Button { isImportingAttachment = true } label: {
                            Label { Text("Add", bundle: .module) } icon: { Image(systemName: "paperclip") }
                                .font(VaultTokens.Typography.footnote)
                        }
                        .buttonStyle(.borderless)
                        .disabled(isUploadingAttachment)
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
                        Button { downloadAttachment(att) } label: {
                            Image(systemName: "arrow.down.circle")
                                .frame(minWidth: inlineIconTarget, minHeight: inlineIconTarget)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.borderless)
                        .disabled(activeAttachmentID != nil)
                        .accessibilityLabel(Text("Download attachment", bundle: .module))
                        if !isTrashed {
                            Button(role: .destructive) { attachmentPendingDeletion = att } label: {
                                Image(systemName: "trash")
                                    .frame(minWidth: inlineIconTarget, minHeight: inlineIconTarget)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.borderless)
                            .disabled(activeAttachmentID != nil)
                            .accessibilityLabel(Text("Delete attachment", bundle: .module))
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
                    withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                        dismissInlineEditor()
                    }
                } label: {
                    Text("Cancel", bundle: .module)
                }
                .disabled(editor.isSaving)
                .keyboardShortcut(.cancelAction)

                Button {
                    saveInlineEdit(editor)
                } label: {
                    Text("Save", bundle: .module)
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut("s", modifiers: .command)
                .disabled(!editor.canSave)
                .accessibilityLabel(Text("Save", bundle: .module))
            }
            if let search = macToolbarSearch {
                ToolbarSpacer(.fixed, placement: .primaryAction)
                ToolbarItem(placement: .primaryAction) {
                    MacToolbarSearchField(text: search.text, isPresented: search.isPresented, prompt: search.prompt)
                }
            }
            #else
            if isPhoneCompact {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                            dismissInlineEditor()
                        }
                    } label: {
                        Text("Cancel", bundle: .module)
                    }
                    .disabled(editor.isSaving)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        saveInlineEdit(editor)
                    } label: {
                        Image(systemName: "checkmark")
                    }
                    .buttonStyle(.glassProminent)
                    .disabled(!editor.canSave)
                    .accessibilityLabel(Text("Save", bundle: .module))
                }
            } else {
                // iPad: keep Cancel and Save side-by-side at topBarTrailing so Cancel is never collapsed (`iPad-Vault.dc.html:72-75`)
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                            dismissInlineEditor()
                        }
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
                        Image(systemName: "checkmark")
                    }
                    .buttonStyle(.glassProminent)
                    .disabled(!editor.canSave)
                    .accessibilityLabel(Text("Save", bundle: .module))
                }
            }
            #endif
        } else if let cipher {
            #if os(macOS)
            // Mac: right-aligned [Edit] | [Archive, Move to Trash, Item Info] | [Search] (`Mac-Vault.dc.html:19-38`)
            ToolbarSpacer(.flexible, placement: .primaryAction)
            if cipher.deletedDate == nil && cipher.archivedDate == nil {
                ToolbarItem(placement: .primaryAction) {
                    Button { beginEditingFlow() } label: {
                        Image(systemName: "pencil")
                    }
                    .accessibilityLabel(Text("Edit", bundle: .module))
                }
                ToolbarSpacer(.fixed, placement: .primaryAction)
                ToolbarItemGroup(placement: .primaryAction) {
                    Button {
                        Task { await store.archive(id: cipherID) }
                    } label: {
                        Image(systemName: "archivebox")
                    }
                    .accessibilityLabel(Text("Archive", bundle: .module))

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

                    Button {
                        showItemInfoPopover.toggle()
                    } label: {
                        Image(systemName: "info.circle")
                    }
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
                    MacToolbarSearchField(text: search.text, isPresented: search.isPresented, prompt: search.prompt)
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
                        Button { isImportingAttachment = true } label: {
                            Label { Text("Add Attachment", bundle: .module) } icon: { Image(systemName: "paperclip") }
                        }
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

    private func beginEditingFlow() {
        if let cipher {
            withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                inlineEditor = ItemEditViewModel(store: store, existing: cipher, repromptPassword: verifiedRepromptPassword)
            }
            return
        }
        store.runWithRepromptIfNeeded(
            reprompt: requiresReprompt ? 1 : 0,
            reason: String(localized: "Confirm your master password to edit this protected item.", bundle: .module)
        ) { pw in
            await load(repromptPassword: pw)
            guard let loaded = cipher else { throw VaultCoreError.invalidCredentials }
            withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                inlineEditor = ItemEditViewModel(store: store, existing: loaded, repromptPassword: pw)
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
                cipher = saved
                requiresReprompt = saved.reprompt != 0
                currentTOTP = makeLocalTOTPSnapshot(for: saved, at: Date())
                withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                    dismissInlineEditor()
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
        attachmentTask?.cancel()
        attachmentTask = Task {
            defer {
                isUploadingAttachment = false
                attachmentTask = nil
            }
            do {
                let updated = try await store.uploadAttachment(
                    cipherID: capturedCipherID,
                    fileURL: fileURL,
                    repromptPassword: repromptPassword
                )
                guard !Task.isCancelled, cipherID == capturedCipherID, scenePhase == .active else { return }
                cipher = updated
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
        attachmentTask?.cancel()
        attachmentTask = Task {
            defer {
                activeAttachmentID = nil
                attachmentTask = nil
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
        attachmentTask?.cancel()
        attachmentTask = Task {
            defer {
                activeAttachmentID = nil
                attachmentTask = nil
            }
            do {
                let updated = try await store.deleteAttachment(
                    cipherID: capturedCipherID,
                    attachmentID: att.id,
                    repromptPassword: repromptPassword
                )
                guard !Task.isCancelled, cipherID == capturedCipherID, scenePhase == .active else { return }
                cipher = updated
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
