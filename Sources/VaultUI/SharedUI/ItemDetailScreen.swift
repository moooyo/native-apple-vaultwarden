import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// Single-item just-in-time (JIT) detail view aligned with the 2026-12-09 handoff (§5.4, §6.3, §7.4):
/// - Constant 22pt gap from header to the first card (zero layout jump across items, §9.6 #1).
/// - Tap-to-copy rows with 1.6s `InlineCopyBadge` and light haptic on iPhone/iPad.
/// - Passkeys display creation timestamp ("Created yyyy/M/d HH:mm").
/// - On macOS: 56pt icon + 22pt bold title + orange pinned star (no subtitle), metadata inside
///   toolbar Item Info popover, hover-to-reveal single-line long passwords with 40pt trailing fade
///   + 0.45s hover/focus `LargeTypePasswordPopover` (zero row resizing, §9.6 #12), and canonical
///   `ItemEditSheet` editing with master-password reprompt verification.
public struct ItemDetailScreen: View {
    @Environment(\.platformBridge) var platformBridge
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.openURL) var openURL
    @Environment(\.locale) var locale
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) var reduceMotion
    @Environment(\.dynamicTypeSize) var dynamicTypeSize
    @Environment(\.vaultToastCoordinator) private var toastCoordinator
    #if !os(macOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    let viewModel: ItemDetailViewModel
    let accountID: String
    let cipherID: String
    private let clipboardLifetime: TimeInterval?
    let folders: [FolderSummary]
    private let reloadToken: Int
    private let editCommandTrigger: Int
    private let infoCommandTrigger: Int
    private let contextResetToken: String
    let onEdit: (CipherEditDraft) -> Void
    let onTrash: () -> Void
    private let onArchive: () -> Void
    private let onToggleFavorite: (() -> Void)?
    private let onRestore: (() -> Void)?
    private let onDeletePermanently: (() -> Void)?
    private let onCloned: ((CipherSummary) -> Void)?
    private let onPasskeyDeleted: (() -> Void)?

    private enum PendingRepromptAction: Identifiable {
        case reveal(SecretFieldKind)
        case copy(SecretFieldKind)
        case edit
        case uploadAttachment(URL)
        case downloadAttachment(PlaintextAttachment)
        case deleteAttachment(PlaintextAttachment)
        case checkBreach
        case cloneCipher
        case deletePasskey(PasskeyPublicView)

        var id: String {
            switch self {
            case .reveal(let field):
                return "reveal-\(field)"
            case .copy(let field):
                return "copy-\(field)"
            case .edit:
                return "edit"
            case .uploadAttachment(let url):
                return "upload-attachment-\(url.absoluteString)"
            case .downloadAttachment(let attachment):
                return "download-attachment-\(attachment.id)"
            case .deleteAttachment(let attachment):
                return "delete-attachment-\(attachment.id)"
            case .checkBreach:
                return "check-breach"
            case .cloneCipher:
                return "clone-cipher"
            case .deletePasskey(let passkey):
                return "delete-passkey-\(passkey.credentialID ?? "unknown")"
            }
        }
    }

    @State var showPasswordHistory = false
    @State var copiedNoteBadge = false
    @State var copiedNoteTrigger = 0
    @State private var urlCopyTrigger = 0
    @State private var pinHapticTrigger = 0
    @State var showItemInfoPopover = false
    @State private var isLoadingEditDraft = false
    @State private var pendingRepromptAction: PendingRepromptAction?
    @State private var stagedAttachmentUploadURL: URL?
    @State private var pendingExportAttachment: DownloadedAttachment?
    @State var attachmentPendingDeletion: PlaintextAttachment?
    @State var passkeyPendingDeletion: PasskeyPublicView?
    @State private var hoverRevealTasks: [SecretFieldKind: Task<Void, Never>] = [:]
    @State private var toastMessage: String?
    @State private var toastTask: Task<Void, Never>?

    public init(
        viewModel: ItemDetailViewModel,
        accountID: String,
        cipherID: String,
        clipboardLifetime: TimeInterval?,
        folders: [FolderSummary] = [],
        reloadToken: Int = 0,
        editCommandTrigger: Int = 0,
        infoCommandTrigger: Int = 0,
        contextResetToken: String = "",
        onEdit: @escaping (CipherEditDraft) -> Void,
        onTrash: @escaping () -> Void,
        onArchive: @escaping () -> Void,
        onToggleFavorite: (() -> Void)? = nil,
        onRestore: (() -> Void)? = nil,
        onDeletePermanently: (() -> Void)? = nil,
        onCloned: ((CipherSummary) -> Void)? = nil,
        onPasskeyDeleted: (() -> Void)? = nil
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.cipherID = cipherID
        self.clipboardLifetime = clipboardLifetime
        self.folders = folders
        self.reloadToken = reloadToken
        self.editCommandTrigger = editCommandTrigger
        self.infoCommandTrigger = infoCommandTrigger
        self.contextResetToken = contextResetToken
        self.onEdit = onEdit
        self.onTrash = onTrash
        self.onArchive = onArchive
        self.onToggleFavorite = onToggleFavorite
        self.onRestore = onRestore
        self.onDeletePermanently = onDeletePermanently
        self.onCloned = onCloned
        self.onPasskeyDeleted = onPasskeyDeleted
    }

    public var body: some View {
        Group {
            if viewModel.isLoading && viewModel.cipher == nil {
                VStack(spacing: VaultTokens.Spacing.md) {
                    ProgressView()
                    Text("Loading item…", bundle: .module)
                        .font(VaultTokens.Typography.subheadline)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let cipher = viewModel.cipher {
                detailScrollView(for: cipher)
                    .environment(\.vaultDetailResetToken, cipher.id)
                    .transition(.opacity)
            } else if let error = viewModel.errorMessage {
                VStack(spacing: VaultTokens.Spacing.lg) {
                    ErrorBannerView(message: error) {
                        Task {
                            await viewModel.load(accountID: accountID, cipherID: cipherID)
                        }
                    }
                    .frame(maxWidth: 440)
                }
                .padding(VaultTokens.Spacing.lg)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ContentUnavailableView {
                    Label {
                        Text("Item Unavailable", bundle: .module)
                    } icon: {
                        Image(systemName: "doc.questionmark")
                    }
                } description: {
                    Text("Select an item to view its details.", bundle: .module)
                }
            }
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if toastCoordinator == nil, let toastMessage {
                VaultToastBanner(message: toastMessage) {
                    dismissToast()
                }
                .id(toastMessage)
                .padding(.horizontal, VaultTokens.Spacing.lg)
                .padding(.bottom, VaultTokens.Spacing.sm)
                .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
            }
        }
        .animation(VaultMotion.feedback(reduceMotion: reduceMotion), value: toastMessage)
        .vaultHaptic(.lightImpact, trigger: copiedNoteTrigger)
        .vaultHaptic(.lightImpact, trigger: urlCopyTrigger)
        .vaultHaptic(.selection, trigger: pinHapticTrigger)
        .toolbar {
            detailToolbar
        }
        .sheet(item: $pendingRepromptAction, onDismiss: {
            // Clean up any staged upload file if the user dismissed the sheet (e.g. swipe-down)
            // without completing the upload.
            if let stagedURL = stagedAttachmentUploadURL {
                stagedAttachmentUploadURL = nil
                platformBridge.cleanupStagedSendFile(at: stagedURL)
            }
            // Present the OS save/export picker only after the reprompt sheet has fully dismissed
            // so UIKit never drops `UIDocumentPickerViewController` on top of a dismissing sheet.
            if let downloaded = pendingExportAttachment {
                pendingExportAttachment = nil
                let targetAccountID = viewModel.accountID
                let targetCipherID = viewModel.cipherID
                Task {
                    do {
                        let saved = try await platformBridge.saveExportFile(
                            downloaded.data,
                            suggestedName: downloaded.fileName
                        )
                        guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else {
                            return
                        }
                        if saved {
                            showToast(VaultSharedStrings.localized("Attachment saved", locale: locale))
                        }
                    } catch {
                        guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else {
                            return
                        }
                        showToast(error.localizedDescription)
                    }
                }
            }
        }) { action in
            RepromptPasswordSheet(
                onVerify: { password in
                    try await performRepromptAction(action, password: password)
                },
                onCancel: {
                    clearPendingRepromptAction()
                }
            )
        }
        .confirmationDialog(
            Text("Delete Attachment?", bundle: .module),
            isPresented: Binding(
                get: { attachmentPendingDeletion != nil },
                set: { if !$0 { attachmentPendingDeletion = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let attachment = attachmentPendingDeletion {
                Button(role: .destructive) {
                    attachmentPendingDeletion = nil
                    beginDeleteAttachment(attachment)
                } label: {
                    Text("Delete", bundle: .module)
                }
            }
            Button(role: .cancel) {
                attachmentPendingDeletion = nil
            } label: {
                Text("Cancel", bundle: .module)
            }
        } message: {
            if let attachment = attachmentPendingDeletion {
                Text("Remove \"\(attachment.fileName)\" from this item? This cannot be undone.", bundle: .module)
            }
        }
        .confirmationDialog(
            Text("Delete Passkey?", bundle: .module),
            isPresented: Binding(
                get: { passkeyPendingDeletion != nil },
                set: { if !$0 { passkeyPendingDeletion = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let passkey = passkeyPendingDeletion {
                Button(role: .destructive) {
                    passkeyPendingDeletion = nil
                    beginDeletePasskey(passkey)
                } label: {
                    Text("Remove Passkey", bundle: .module)
                }
            }
            Button(role: .cancel) {
                passkeyPendingDeletion = nil
            } label: {
                Text("Cancel", bundle: .module)
            }
        } message: {
            if let passkey = passkeyPendingDeletion {
                let target = passkey.rpName ?? passkey.rpID ?? passkey.userName ?? "this site"
                Text("Remove the passkey for \(target) from this item? You will no longer be able to sign in with it unless you register a new passkey.", bundle: .module)
            }
        }
        .task(id: "\(accountID)::\(cipherID)::\(reloadToken)") {
            clearPendingRepromptAction()
            attachmentPendingDeletion = nil
            passkeyPendingDeletion = nil
            showPasswordHistory = false
            showItemInfoPopover = false
            copiedNoteBadge = false
            cancelHoverRevealTasks()
            dismissToast()
            await viewModel.load(accountID: accountID, cipherID: cipherID)
        }
        .onChange(of: contextResetToken) { _, _ in
            clearPendingRepromptAction()
            attachmentPendingDeletion = nil
            passkeyPendingDeletion = nil
            showItemInfoPopover = false
        }
        .onChange(of: editCommandTrigger) { _, newValue in
            guard newValue > 0, let cipher = viewModel.cipher, cipher.edit, cipher.deletedDate == nil else {
                return
            }
            beginEditingFlow()
        }
        .onChange(of: infoCommandTrigger) { _, newValue in
            guard newValue > 0, viewModel.cipher != nil else { return }
            showItemInfoPopover.toggle()
        }
        .onDisappear {
            clearPendingRepromptAction()
            attachmentPendingDeletion = nil
            passkeyPendingDeletion = nil
            toastTask?.cancel()
            cancelHoverRevealTasks()
            viewModel.hideAllSecrets()
        }
        .onChange(of: scenePhase) { _, newPhase in
            if newPhase != .active {
                clearPendingRepromptAction()
                attachmentPendingDeletion = nil
                passkeyPendingDeletion = nil
                cancelHoverRevealTasks()
                viewModel.hideAllSecrets()
            }
        }
    }

    // MARK: - Toolbar (§5.4, §6.3, §7.4)

    @ToolbarContentBuilder
    private var detailToolbar: some ToolbarContent {
        if let cipher = viewModel.cipher {
            #if os(macOS)
            // Group 1: Edit text button in its own toolbar group (§1.1 #6 & §7.4)
            if cipher.edit && cipher.deletedDate == nil {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        beginEditingFlow()
                    } label: {
                        Text("Edit", bundle: .module)
                    }
                    .disabled(isLoadingEditDraft)
                    .help(Text("Edit Item", bundle: .module))
                }

                ToolbarSpacer(.fixed, placement: .primaryAction)
            }

            // Group 2: Pin, Archive, Move to Trash, Item Info popover
            ToolbarItemGroup(placement: .primaryAction) {
                if let onToggleFavorite, cipher.deletedDate == nil {
                    Button {
                        pinHapticTrigger &+= 1
                        onToggleFavorite()
                    } label: {
                        Label {
                            Text(cipher.favorite ? "Unpin" : "Pin", bundle: .module)
                        } icon: {
                            Image(systemName: cipher.favorite ? "star.fill" : "star")
                                .foregroundStyle(cipher.favorite ? VaultTokens.Colors.pinned : .primary)
                        }
                    }
                    .help(Text(cipher.favorite ? "Unpin" : "Pin", bundle: .module))
                }

                if cipher.deletedDate == nil {
                    if cipher.type == .login, cipher.viewPassword, cipher.login?.hasPassword == true {
                        Button {
                            beginCheckPasswordBreach()
                        } label: {
                            Label {
                                Text("Check Password Breach", bundle: .module)
                            } icon: {
                                Image(systemName: "shield.lefthalf.filled")
                            }
                        }
                        .disabled(viewModel.isCheckingBreach)
                        .help(Text("Check Password Breach (HIBP)", bundle: .module))
                    }

                    if cipher.viewPassword {
                        Button {
                            beginCloneCipher()
                        } label: {
                            Label {
                                Text("Clone Item", bundle: .module)
                            } icon: {
                                Image(systemName: "plus.square.on.square")
                            }
                        }
                        .disabled(viewModel.isCloning)
                        .help(Text("Clone Item", bundle: .module))
                    }

                    if cipher.edit {
                        Button {
                            beginAddAttachment()
                        } label: {
                            Label {
                                Text("Add Attachment", bundle: .module)
                            } icon: {
                                Image(systemName: "paperclip")
                            }
                        }
                        .disabled(viewModel.isUploadingAttachment)
                        .help(Text("Add Attachment", bundle: .module))
                    }

                    Button {
                        onArchive()
                    } label: {
                        Label {
                            Text(cipher.archivedDate == nil ? "Archive" : "Unarchive", bundle: .module)
                        } icon: {
                            Image(systemName: "archivebox")
                        }
                    }
                    .help(Text(cipher.archivedDate == nil ? "Archive" : "Unarchive", bundle: .module))

                    Button {
                        onTrash()
                    } label: {
                        Label {
                            Text("Move to Trash", bundle: .module)
                        } icon: {
                            Image(systemName: "trash")
                        }
                    }
                    .help(Text("Move to Trash", bundle: .module))
                }

                Button {
                    showItemInfoPopover.toggle()
                } label: {
                    Label {
                        Text("Item Info", bundle: .module)
                    } icon: {
                        Image(systemName: "info.circle")
                    }
                }
                .help(Text("Item Info", bundle: .module))
                .popover(isPresented: $showItemInfoPopover, arrowEdge: .bottom) {
                    macItemInfoPopover(cipher: cipher)
                        .macScreenCaptureProtected()
                }
            }
            #else
            // iOS / iPadOS Toolbar: Edit standalone group, then Pin + More (§1.1 #6, §5.4, §6.3)
            if cipher.edit && cipher.deletedDate == nil {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        beginEditingFlow()
                    } label: {
                        Text("Edit", bundle: .module)
                    }
                    .disabled(isLoadingEditDraft)
                }

                ToolbarSpacer(.fixed, placement: .primaryAction)
            }

            if cipher.deletedDate == nil {
                ToolbarItemGroup(placement: .primaryAction) {
                    if let onToggleFavorite {
                        Button {
                            pinHapticTrigger &+= 1
                            onToggleFavorite()
                        } label: {
                            Image(systemName: cipher.favorite ? "star.fill" : "star")
                                .foregroundStyle(cipher.favorite ? VaultTokens.Colors.pinned : .primary)
                        }
                        .accessibilityLabel(
                            cipher.favorite
                                ? Text("Unpin", bundle: .module)
                                : Text("Pin", bundle: .module)
                        )
                    }

                    Menu {
                        if let firstURL = cipher.login?.uris.first?.uri, !firstURL.isEmpty {
                            Button {
                                platformBridge.copyPlaintext(firstURL)
                                recordUse()
                                urlCopyTrigger &+= 1
                                showToast(VaultSharedStrings.localized("Copied URL", locale: locale))
                            } label: {
                                Label {
                                    Text("Copy Website", bundle: .module)
                                } icon: {
                                    Image(systemName: "link")
                                }
                            }
                        }

                        if cipher.type == .login, cipher.viewPassword, cipher.login?.hasPassword == true {
                            Button {
                                beginCheckPasswordBreach()
                            } label: {
                                Label {
                                    Text("Check Password Breach", bundle: .module)
                                } icon: {
                                    Image(systemName: "shield.lefthalf.filled")
                                }
                            }
                            .disabled(viewModel.isCheckingBreach)
                        }

                        if cipher.viewPassword {
                            Button {
                                beginCloneCipher()
                            } label: {
                                Label {
                                    Text("Clone Item", bundle: .module)
                                } icon: {
                                    Image(systemName: "plus.square.on.square")
                                }
                            }
                            .disabled(viewModel.isCloning)
                        }

                        if cipher.edit {
                            Button {
                                beginAddAttachment()
                            } label: {
                                Label {
                                    Text("Add Attachment…", bundle: .module)
                                } icon: {
                                    Image(systemName: "paperclip")
                                }
                            }
                            .disabled(viewModel.isUploadingAttachment)
                        }

                        Button {
                            onArchive()
                        } label: {
                            Label {
                                Text(cipher.archivedDate == nil ? "Archive" : "Unarchive", bundle: .module)
                            } icon: {
                                Image(systemName: "archivebox")
                            }
                        }

                        Button(role: .destructive) {
                            onTrash()
                        } label: {
                            Label {
                                Text("Move to Trash", bundle: .module)
                            } icon: {
                                Image(systemName: "trash")
                            }
                        }
                    } label: {
                        Label {
                            Text("Item Actions", bundle: .module)
                        } icon: {
                            Image(systemName: "ellipsis")
                        }
                    }
                }
            }
            #endif
        }
    }

    // MARK: - Main Detail Content

    @ViewBuilder
    private func detailScrollView(for cipher: CipherDetailView) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                if cipher.deletedDate != nil {
                    trashBanner
                        .padding(.bottom, VaultTokens.Spacing.lg)
                }

                headerView(for: cipher)

                // Invariant §9.6 #1 & #2: First card always sits exactly 22pt below the header (no error banners inserted above it)
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md + 2) {
                    switch cipher.type {
                    case .login:
                        if let login = cipher.login {
                            loginSections(login: login, canViewPassword: cipher.viewPassword)
                            if let breach = viewModel.breachCheckResult {
                                breachCheckBanner(breach)
                            }
                        }
                    case .card:
                        if let card = cipher.card {
                            cardSection(card: card, canViewPassword: cipher.viewPassword)
                        }
                    case .identity:
                        if let identity = cipher.identity {
                            identitySections(identity: identity)
                        }
                    case .sshKey:
                        if let sshKey = cipher.sshKey {
                            sshKeySection(sshKey: sshKey)
                        }
                    case .secureNote:
                        EmptyView()
                    }

                    if cipher.hasNotes {
                        notesSection()
                    }

                    if !cipher.fields.isEmpty {
                        customFieldsSection(fields: cipher.fields, canViewPassword: cipher.viewPassword)
                    }

                    if !cipher.attachments.isEmpty || viewModel.isUploadingAttachment {
                        attachmentsSection(
                            attachments: cipher.attachments,
                            canEdit: cipher.edit && cipher.deletedDate == nil
                        )
                    }

                    if let status = viewModel.statusMessage {
                        StatusNoticeBannerView(message: status) {
                            viewModel.statusMessage = nil
                        }
                    }

                    if !cipher.passwordHistoryDates.isEmpty && cipher.viewPassword {
                        passwordHistorySection(dates: cipher.passwordHistoryDates)
                    }
                }
                .padding(.top, 22)
            }
            .frame(maxWidth: 560, alignment: .leading)
            .frame(maxWidth: .infinity)
            #if os(macOS)
            .padding(.horizontal, 48)
            .padding(.top, 36)
            .padding(.bottom, 28)
            #else
            .padding(VaultTokens.Spacing.lg)
            #endif
        }
    }

    private var trashBanner: some View {
        let isAccessibility = dynamicTypeSize.isAccessibilitySize
        let bannerLayout = isAccessibility
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: VaultTokens.Spacing.sm))
            : AnyLayout(HStackLayout(spacing: VaultTokens.Spacing.md))
        let actionsLayout = isAccessibility
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: VaultTokens.Spacing.xs))
            : AnyLayout(HStackLayout(spacing: VaultTokens.Spacing.sm))

        return bannerLayout {
            HStack(spacing: VaultTokens.Spacing.sm) {
                Image(systemName: "trash.fill")
                    .foregroundStyle(.secondary)
                    .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                    .accessibilityHidden(true)
                Text("This item is in Trash", bundle: .module)
                    .font(VaultTokens.Typography.subheadline.weight(.medium))
                    .fixedSize(horizontal: false, vertical: true)
            }
            if !isAccessibility {
                Spacer()
            }
            actionsLayout {
                if let onDeletePermanently {
                    Button(role: .destructive, action: onDeletePermanently) {
                        Text("Delete Permanently…", bundle: .module)
                            .foregroundStyle(VaultTokens.Colors.weak)
                    }
                    .buttonStyle(.bordered)
                    .tint(VaultTokens.Colors.weak)
                    #if os(macOS)
                    .controlSize(.small)
                    #else
                    .controlSize(.regular)
                    .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                    #endif
                }
                if let onRestore {
                    #if os(macOS)
                    let useDarkHighContrast = colorScheme == .dark && contrast == .increased
                    Button(action: onRestore) {
                        if useDarkHighContrast {
                            Text("Restore", bundle: .module)
                                .foregroundStyle(Color.black)
                        } else {
                            Text("Restore", bundle: .module)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    #else
                    let onAccent = VaultTokens.Colors.onAccentForeground(
                        colorScheme: colorScheme,
                        contrast: contrast
                    )
                    Button(action: onRestore) {
                        Text("Restore", bundle: .module)
                            .foregroundStyle(onAccent)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.regular)
                    .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                    #endif
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, VaultTokens.Spacing.md)
        .padding(.vertical, VaultTokens.Spacing.sm)
        .background(
            VaultTokens.Colors.subtleFill,
            in: RoundedRectangle(cornerRadius: VaultTokens.compactRadius + 2, style: .continuous)
        )
    }

    // MARK: - Header (§5.4, §7.4)

    @ViewBuilder
    private func headerView(for cipher: CipherDetailView) -> some View {
        let primaryIconDomain = cipher.type == .login ? cipher.login?.uris.first?.uri : nil
        #if os(macOS)
        HStack(spacing: 16) {
            ItemTileBadge(
                symbolName: cipher.type.symbolName,
                monogram: cipher.name,
                iconDomain: primaryIconDomain,
                accentColor: cipher.type.accentColor,
                size: 56
            )

            HStack(spacing: 8) {
                Text(cipher.name)
                    .font(.system(size: 22, weight: .bold))
                    .foregroundStyle(.primary)
                    .lineLimit(2)
                    .accessibilityAddTraits(.isHeader)

                if cipher.favorite {
                    Image(systemName: "star.fill")
                        .font(.system(size: 15))
                        .foregroundStyle(VaultTokens.Colors.pinned)
                        .accessibilityLabel(Text("Pinned", bundle: .module))
                }

                if cipher.reprompt != 0 {
                    StatusPillBadge(
                        text: Text("Reprompt", bundle: .module),
                        systemImage: "lock.fill",
                        tint: .orange
                    )
                }
            }

            Spacer()
        }
        #else
        if dynamicTypeSize.isAccessibilitySize {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                HStack(alignment: .center, spacing: VaultTokens.Spacing.sm) {
                    ItemTileBadge(
                        symbolName: cipher.type.symbolName,
                        monogram: cipher.name,
                        iconDomain: primaryIconDomain,
                        accentColor: cipher.type.accentColor,
                        size: 38
                    )
                    Text(cipher.name)
                        .font(VaultTokens.Typography.title)
                        .foregroundStyle(.primary)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityAddTraits(.isHeader)

                    if cipher.favorite {
                        Image(systemName: "star.fill")
                            .font(.subheadline)
                            .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                            .foregroundStyle(VaultTokens.Colors.pinned)
                            .accessibilityLabel(Text("Pinned", bundle: .module))
                    }
                    Spacer(minLength: 0)
                }

                VStack(alignment: .leading, spacing: 2) {
                    cipher.type.labelText
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)

                    if let folderID = cipher.folderID,
                       let folder = folders.first(where: { $0.id == folderID }) {
                        Text(folder.name)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                    }

                    if let updated = cipher.revisionDate {
                        Text("Modified \(updated, format: .dateTime.month(.abbreviated).day())", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                .accessibilityElement(children: .combine)

                if cipher.reprompt != 0 {
                    StatusPillBadge(
                        text: Text("Reprompt", bundle: .module),
                        systemImage: "lock.fill",
                        tint: .orange
                    )
                }
            }
        } else {
            HStack(spacing: VaultTokens.Spacing.md) {
                ItemTileBadge(
                    symbolName: cipher.type.symbolName,
                    monogram: cipher.name,
                    iconDomain: primaryIconDomain,
                    accentColor: cipher.type.accentColor,
                    size: 48
                )

                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                    HStack(spacing: VaultTokens.Spacing.xs) {
                        Text(cipher.name)
                            .font(VaultTokens.Typography.title)
                            .foregroundStyle(.primary)
                            .accessibilityAddTraits(.isHeader)

                        if cipher.favorite {
                            Image(systemName: "star.fill")
                                .font(.subheadline)
                                .foregroundStyle(VaultTokens.Colors.pinned)
                                .accessibilityLabel(Text("Pinned", bundle: .module))
                        }
                    }

                    HStack(spacing: VaultTokens.Spacing.xs) {
                        cipher.type.labelText
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)

                        if let folderID = cipher.folderID,
                           let folder = folders.first(where: { $0.id == folderID }) {
                            Text("·")
                                .font(VaultTokens.Typography.footnote)
                                .foregroundStyle(.secondary)
                                .accessibilityHidden(true)
                            Text(folder.name)
                                .font(VaultTokens.Typography.footnote)
                                .foregroundStyle(.secondary)
                        }

                        if let updated = cipher.revisionDate {
                            Text("·")
                                .font(VaultTokens.Typography.footnote)
                                .foregroundStyle(.secondary)
                                .accessibilityHidden(true)
                            Text("Modified \(updated, format: .dateTime.month(.abbreviated).day())", bundle: .module)
                                .font(VaultTokens.Typography.footnote)
                                .foregroundStyle(.secondary)
                        }

                        if cipher.reprompt != 0 {
                            StatusPillBadge(
                                text: Text("Reprompt", bundle: .module),
                                systemImage: "lock.fill",
                                tint: .orange
                            )
                        }
                    }
                    .accessibilityElement(children: .combine)
                }

                Spacer()
            }
        }
        #endif
    }

    // MARK: - Helpers

    var isCompactPhoneLayout: Bool {
        #if os(macOS)
        return false
        #else
        return horizontalSizeClass == .compact
        #endif
    }

    func beginEditingFlow() {
        guard !isLoadingEditDraft else { return }
        if viewModel.requiresReprompt {
            pendingRepromptAction = .edit
            return
        }
        isLoadingEditDraft = true
        let targetAccountID = accountID
        let targetCipherID = cipherID
        Task {
            defer { isLoadingEditDraft = false }
            do {
                let draft = try await viewModel.loadEditDraft()
                guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
                onEdit(draft)
            } catch {
                guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
                showToast(error.localizedDescription)
            }
        }
    }

    func toggleReveal(_ field: SecretFieldKind) {
        if viewModel.isRevealed(field) {
            viewModel.toggleReveal(field)
        } else if viewModel.requiresReprompt {
            pendingRepromptAction = .reveal(field)
        } else {
            Task {
                do {
                    _ = try await viewModel.revealSecret(field)
                } catch {
                    showToast(error.localizedDescription)
                }
            }
        }
    }

    func beginHoverReveal(_ field: SecretFieldKind) {
        guard !viewModel.requiresReprompt, !viewModel.isRevealed(field) else { return }
        hoverRevealTasks[field]?.cancel()
        hoverRevealTasks[field] = Task {
            defer { hoverRevealTasks.removeValue(forKey: field) }
            guard !Task.isCancelled else { return }
            _ = try? await viewModel.revealSecret(field)
        }
    }

    func endHoverReveal(_ field: SecretFieldKind) {
        guard !viewModel.requiresReprompt else { return }
        hoverRevealTasks.removeValue(forKey: field)?.cancel()
        viewModel.hideSecret(field)
    }

    private func cancelHoverRevealTasks() {
        for task in hoverRevealTasks.values {
            task.cancel()
        }
        hoverRevealTasks.removeAll()
    }

    func copySecretField(_ field: SecretFieldKind) {
        Task {
            _ = await copySecretFieldAsync(field)
        }
    }

    @discardableResult
    func copySecretFieldAsync(_ field: SecretFieldKind) async -> Bool {
        if let cached = viewModel.revealedValues[field] {
            platformBridge.copySecret(cached, lifetime: clipboardLifetime)
            recordUse()
            return true
        }
        if viewModel.requiresReprompt {
            pendingRepromptAction = .copy(field)
            return false
        }
        do {
            let value = try await viewModel.fetchSecretForCopy(field)
            platformBridge.copySecret(value, lifetime: clipboardLifetime)
            recordUse()
            return true
        } catch {
            showToast(error.localizedDescription)
            return false
        }
    }

    private func performRepromptAction(
        _ action: PendingRepromptAction,
        password: String
    ) async throws {
        let targetAccountID = accountID
        let targetCipherID = cipherID
        switch action {
        case .reveal(let field):
            _ = try await viewModel.revealSecret(field, repromptPassword: password)
            guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
            pendingRepromptAction = nil
        case .copy(let field):
            let value = try await viewModel.fetchSecretForCopy(field, repromptPassword: password)
            guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
            platformBridge.copySecret(value, lifetime: clipboardLifetime)
            recordUse()
            pendingRepromptAction = nil
            showToast(VaultSharedStrings.localized("Copied", locale: locale))
        case .edit:
            let draft = try await viewModel.loadEditDraft(repromptPassword: password)
            guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
            pendingRepromptAction = nil
            onEdit(draft)
        case .uploadAttachment(let fileURL):
            // Keep `stagedAttachmentUploadURL` intact if reprompt password verification fails so
            // the user can retry inside the sheet without losing the staged file; clean up on
            // success, on FileUploadPendingError (already saved durably), or when the sheet dismisses.
            do {
                _ = try await viewModel.uploadAttachment(
                    fileURL: fileURL,
                    fileName: fileURL.lastPathComponent,
                    repromptPassword: password
                )
                if stagedAttachmentUploadURL == fileURL {
                    stagedAttachmentUploadURL = nil
                }
                platformBridge.cleanupStagedSendFile(at: fileURL)
                guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
                pendingRepromptAction = nil
                showToast(VaultSharedStrings.localized("Attachment added", locale: locale))
            } catch let pending as FileUploadPendingError {
                // Password verified and encrypted upload job is durable on this device. Dismiss
                // the reprompt sheet rather than shaking or inviting a duplicate submission.
                if stagedAttachmentUploadURL == fileURL {
                    stagedAttachmentUploadURL = nil
                }
                platformBridge.cleanupStagedSendFile(at: fileURL)
                guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
                pendingRepromptAction = nil
                showToast(VaultSharedStrings.localized(pending.localizedDescription, locale: locale))
            }
        case .downloadAttachment(let attachment):
            let downloaded = try await viewModel.downloadAttachment(
                id: attachment.id,
                repromptPassword: password
            )
            guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
            pendingExportAttachment = downloaded
            pendingRepromptAction = nil
        case .deleteAttachment(let attachment):
            _ = try await viewModel.deleteAttachment(
                id: attachment.id,
                repromptPassword: password
            )
            guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
            pendingRepromptAction = nil
            showToast(VaultSharedStrings.localized("Attachment deleted", locale: locale))
        case .checkBreach:
            _ = try await viewModel.checkPasswordBreach(repromptPassword: password)
            guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
            pendingRepromptAction = nil
        case .cloneCipher:
            let cloned = try await viewModel.cloneCurrentCipher(repromptPassword: password)
            guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
            pendingRepromptAction = nil
            showToast(VaultSharedStrings.localized("Item cloned", locale: locale))
            onCloned?(cloned)
        case .deletePasskey(let passkey):
            guard let credentialID = passkey.credentialID else {
                pendingRepromptAction = nil
                return
            }
            _ = try await viewModel.deletePasskey(credentialID: credentialID, repromptPassword: password)
            guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
            pendingRepromptAction = nil
            showToast(VaultSharedStrings.localized("Passkey removed", locale: locale))
            onPasskeyDeleted?()
        }
    }

    @ViewBuilder
    private func breachCheckBanner(_ result: PasswordBreachCheckResult) -> some View {
        ConcentricRectangleCard {
            HStack(spacing: VaultTokens.Spacing.sm) {
                Image(systemName: result.isBreached ? "exclamationmark.shield.fill" : "checkmark.shield.fill")
                    .foregroundStyle(result.isBreached ? VaultTokens.Colors.weak : VaultTokens.Colors.strong)
                    .accessibilityHidden(true)
                if result.isBreached {
                    Text(
                        "Found in \(result.exposureCount.formatted()) known data breaches. Consider updating this password.",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(VaultTokens.Colors.weak)
                } else {
                    Text(
                        "Not found in known data breaches (Have I Been Pwned).",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(VaultTokens.Colors.strong)
                }
                Spacer(minLength: 0)
            }
        }
    }

    func beginCheckPasswordBreach() {
        guard !viewModel.isCheckingBreach else { return }
        if viewModel.requiresReprompt {
            pendingRepromptAction = .checkBreach
            return
        }
        let targetAccountID = accountID
        let targetCipherID = cipherID
        Task {
            do {
                _ = try await viewModel.checkPasswordBreach()
            } catch is CancellationError {
                return
            } catch VaultCoreError.locked {
                // Suppress spurious "Vault is locked" toast when item switch or backgrounding
                // invalidated the in-flight breach check.
                return
            } catch {
                guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
                showToast(error.localizedDescription)
            }
        }
    }

    func beginCloneCipher() {
        guard !viewModel.isCloning else { return }
        if viewModel.requiresReprompt {
            pendingRepromptAction = .cloneCipher
            return
        }
        let targetAccountID = accountID
        let targetCipherID = cipherID
        Task {
            do {
                let cloned = try await viewModel.cloneCurrentCipher()
                guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
                showToast(VaultSharedStrings.localized("Item cloned", locale: locale))
                onCloned?(cloned)
            } catch is CancellationError {
                return
            } catch {
                guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
                showToast(error.localizedDescription)
            }
        }
    }

    func beginDeletePasskey(_ passkey: PasskeyPublicView) {
        guard !viewModel.isDeletingPasskey, let credentialID = passkey.credentialID, !credentialID.isEmpty else {
            return
        }
        if viewModel.requiresReprompt {
            pendingRepromptAction = .deletePasskey(passkey)
            return
        }
        let targetAccountID = accountID
        let targetCipherID = cipherID
        Task {
            do {
                _ = try await viewModel.deletePasskey(credentialID: credentialID)
                guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
                showToast(VaultSharedStrings.localized("Passkey removed", locale: locale))
                onPasskeyDeleted?()
            } catch is CancellationError {
                return
            } catch {
                guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
                showToast(error.localizedDescription)
            }
        }
    }

    private func clearPendingRepromptAction() {
        if let stagedURL = stagedAttachmentUploadURL {
            stagedAttachmentUploadURL = nil
            platformBridge.cleanupStagedSendFile(at: stagedURL)
        } else if case .uploadAttachment(let stagedURL) = pendingRepromptAction {
            platformBridge.cleanupStagedSendFile(at: stagedURL)
        }
        pendingExportAttachment = nil
        pendingRepromptAction = nil
    }

    func beginAddAttachment() {
        guard !viewModel.isUploadingAttachment else { return }
        let targetAccountID = accountID
        let targetCipherID = cipherID
        Task {
            do {
                guard let pickedURL = try await platformBridge.pickSendFileURL() else {
                    return
                }
                guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else {
                    platformBridge.cleanupStagedSendFile(at: pickedURL)
                    return
                }
                if viewModel.requiresReprompt {
                    if let previous = stagedAttachmentUploadURL {
                        platformBridge.cleanupStagedSendFile(at: previous)
                    }
                    stagedAttachmentUploadURL = pickedURL
                    pendingRepromptAction = .uploadAttachment(pickedURL)
                    return
                }
                defer { platformBridge.cleanupStagedSendFile(at: pickedURL) }
                _ = try await viewModel.uploadAttachment(
                    fileURL: pickedURL,
                    fileName: pickedURL.lastPathComponent
                )
                guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
                showToast(VaultSharedStrings.localized("Attachment added", locale: locale))
            } catch let pending as FileUploadPendingError {
                guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
                showToast(VaultSharedStrings.localized(pending.localizedDescription, locale: locale))
            } catch {
                guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
                showToast(VaultSharedStrings.localized(error.localizedDescription, locale: locale))
            }
        }
    }

    func beginDownloadAttachment(_ attachment: PlaintextAttachment) {
        guard viewModel.activeAttachmentID == nil, !viewModel.isUploadingAttachment else { return }
        if viewModel.requiresReprompt {
            pendingRepromptAction = .downloadAttachment(attachment)
            return
        }
        let targetAccountID = accountID
        let targetCipherID = cipherID
        Task {
            do {
                let downloaded = try await viewModel.downloadAttachment(id: attachment.id)
                guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
                let saved = try await platformBridge.saveExportFile(
                    downloaded.data,
                    suggestedName: downloaded.fileName
                )
                guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
                if saved {
                    showToast(VaultSharedStrings.localized("Attachment saved", locale: locale))
                }
            } catch {
                guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
                showToast(error.localizedDescription)
            }
        }
    }

    func beginDeleteAttachment(_ attachment: PlaintextAttachment) {
        guard viewModel.activeAttachmentID == nil, !viewModel.isUploadingAttachment else { return }
        if viewModel.requiresReprompt {
            pendingRepromptAction = .deleteAttachment(attachment)
            return
        }
        let targetAccountID = accountID
        let targetCipherID = cipherID
        Task {
            do {
                _ = try await viewModel.deleteAttachment(id: attachment.id)
                guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
                showToast(VaultSharedStrings.localized("Attachment deleted", locale: locale))
            } catch {
                guard viewModel.accountID == targetAccountID, viewModel.cipherID == targetCipherID else { return }
                showToast(error.localizedDescription)
            }
        }
    }

    func copySecret(_ value: String) {
        platformBridge.copySecret(value, lifetime: clipboardLifetime)
        recordUse()
    }

    func recordUse() {
        Task {
            await viewModel.recordUse(context: "detail")
        }
    }

    func showToast(_ message: String) {
        if let toastCoordinator {
            toastCoordinator.show(message: message, duration: VaultMotion.resultToastDuration)
            return
        }
        toastTask?.cancel()
        toastMessage = message
        toastTask = Task {
            try? await Task.sleep(for: VaultMotion.resultToastDuration)
            guard !Task.isCancelled else { return }
            toastMessage = nil
        }
    }

    private func dismissToast() {
        toastTask?.cancel()
        toastMessage = nil
    }

    func normalizedURL(from raw: String) -> URL? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("//") else { return nil }
        let candidate: URL?
        if let parsed = URL(string: trimmed), parsed.scheme != nil {
            candidate = parsed
        } else if trimmed.contains("://") {
            return nil
        } else {
            candidate = URL(string: "https://\(trimmed)")
        }
        guard let url = candidate,
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = url.host,
              !host.isEmpty else {
            return nil
        }
        return url
    }
}
