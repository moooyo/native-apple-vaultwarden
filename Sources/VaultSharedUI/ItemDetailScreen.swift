import SwiftUI
import VaultCoreAPI
import VaultDesignSystem
import VaultProtocol
import VaultViewModels

/// Single-item just-in-time (JIT) detail view aligned with the 2026-12-09 handoff (§5.4, §6.3, §7.4):
/// - Constant 22pt gap from header to the first card (zero layout jump across items, §9.6 #1).
/// - Tap-to-copy rows with 1.6s `InlineCopyBadge` and light haptic on iPhone/iPad.
/// - Passkeys display creation timestamp ("Created yyyy/M/d HH:mm").
/// - On macOS: 56pt icon + 22pt bold title + orange pinned star (no subtitle), metadata inside
///   toolbar Item Info popover, hover-to-reveal single-line long passwords with 40pt trailing fade
///   + 0.45s hover/focus `LargeTypePasswordPopover` (zero row resizing, §9.6 #12), and in-place editing!
public struct ItemDetailScreen: View {
    @Environment(\.platformBridge) var platformBridge
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.openURL) var openURL
    @Environment(\.locale) var locale
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) var reduceMotion
    @Environment(\.dynamicTypeSize) var dynamicTypeSize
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
    let onSaveInPlace: ((CipherPatch) async throws -> Void)?
    private let onRestore: (() -> Void)?
    private let onDeletePermanently: (() -> Void)?

    struct DraftURIEntry: Identifiable {
        let id: UUID
        var uri: String
        var match: UriMatchType?

        init(id: UUID = UUID(), uri: String = "", match: UriMatchType? = nil) {
            self.id = id
            self.uri = uri
            self.match = match
        }
    }

    @State var showPasswordHistory = false
    @State var copiedNoteBadge = false
    @State var copiedNoteTrigger = 0
    @State private var urlCopyTrigger = 0
    @State var showItemInfoPopover = false
    @State private var toastMessage: String?
    @State private var toastTask: Task<Void, Never>?

    // In-place draft editing state (§0, §5.4, §6.3, §7.4)
    @State var isEditingInPlace = false
    @State var isLoadingEditDraft = false
    @State var activeEditDraft: CipherEditDraft?
    @State var isSavingInPlace = false
    @State var inPlaceError: String?
    @State var draftName = ""
    @State var draftUsername = ""
    @State var draftPassword = ""
    @State var draftTOTP = ""
    @State var draftURIs: [DraftURIEntry] = []
    @State var draftNotes = ""
    @State var draftCardholder = ""
    @State var draftCardBrand = ""
    @State var draftCardNumber = ""
    @State var draftCardExpMonth = ""
    @State var draftCardExpYear = ""
    @State var draftCardCode = ""
    @State var draftIdentityTitle = ""
    @State var draftIdentityFirstName = ""
    @State var draftIdentityMiddleName = ""
    @State var draftIdentityLastName = ""
    @State var draftIdentityUsername = ""
    @State var draftIdentityEmail = ""
    @State var draftIdentityPhone = ""
    @State var draftIdentityCompany = ""
    @State var draftIdentityAddress1 = ""
    @State var draftIdentityAddress2 = ""
    @State var draftIdentityAddress3 = ""
    @State var draftIdentityCity = ""
    @State var draftIdentityState = ""
    @State var draftIdentityPostalCode = ""
    @State var draftIdentityCountry = ""
    @State var draftIdentitySSN = ""
    @State var draftIdentityPassport = ""
    @State var draftIdentityLicense = ""
    @State var draftSSHPublicKey = ""
    @State var draftSSHPrivateKey = ""
    @State var draftSSHFingerprint = ""
    @State var draftFolderID: String?
    @State var draftFavorite = false
    @FocusState var isInPlaceTitleFocused: Bool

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
        onSaveInPlace: ((CipherPatch) async throws -> Void)? = nil,
        onRestore: (() -> Void)? = nil,
        onDeletePermanently: (() -> Void)? = nil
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
        self.onSaveInPlace = onSaveInPlace
        self.onRestore = onRestore
        self.onDeletePermanently = onDeletePermanently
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
                if isEditingInPlace {
                    inPlaceEditScrollView(for: cipher)
                        .transition(reduceMotion ? .opacity : .opacity.combined(with: .offset(y: 6)))
                } else {
                    detailScrollView(for: cipher)
                        .environment(\.vaultDetailResetToken, cipher.id)
                        .transition(.opacity)
                }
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
        .overlay(alignment: .bottom) {
            if let toastMessage {
                VaultToastBanner(message: toastMessage) {
                    dismissToast()
                }
                .id(toastMessage)
                .padding(.horizontal, VaultTokens.Spacing.lg)
                .padding(.bottom, VaultTokens.Spacing.lg)
                .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
            }
        }
        .animation(VaultMotion.feedback(reduceMotion: reduceMotion), value: toastMessage)
        .animation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.28), value: isEditingInPlace)
        .vaultHaptic(.lightImpact, trigger: copiedNoteTrigger)
        .vaultHaptic(.lightImpact, trigger: urlCopyTrigger)
        .toolbar {
            detailToolbar
        }
        .task(id: "\(accountID)::\(cipherID)::\(reloadToken)") {
            showPasswordHistory = false
            cancelInPlaceEdit()
            showItemInfoPopover = false
            copiedNoteBadge = false
            dismissToast()
            await viewModel.load(accountID: accountID, cipherID: cipherID)
        }
        .onChange(of: contextResetToken) { _, _ in
            // Switching sidebar category discards unsaved in-place edits (§7.4)
            if isEditingInPlace {
                cancelInPlaceEdit()
            }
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
            cancelInPlaceEdit()
            toastTask?.cancel()
            viewModel.hideAllSecrets()
        }
        .onChange(of: scenePhase) { _, newPhase in
            if newPhase != .active {
                if isEditingInPlace {
                    cancelInPlaceEdit()
                }
                viewModel.hideAllSecrets()
            }
        }
    }

    // MARK: - Toolbar (§5.4, §6.3, §7.4)

    @ToolbarContentBuilder
    private var detailToolbar: some ToolbarContent {
        if let cipher = viewModel.cipher {
            if isEditingInPlace {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        cancelInPlaceEdit()
                    } label: {
                        Text("Cancel", bundle: .module)
                    }
                    .keyboardShortcut(.cancelAction)
                    .disabled(isSavingInPlace)
                }

                ToolbarItem(placement: .confirmationAction) {
                    let isSaveEnabled = !draftName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !isSavingInPlace
                    let onAccent = VaultTokens.Colors.onAccentForeground(
                        colorScheme: colorScheme,
                        contrast: contrast
                    )
                    Button {
                        saveInPlaceEdit(original: cipher)
                    } label: {
                        if isSavingInPlace {
                            ProgressView()
                                .controlSize(.small)
                                .tint(onAccent)
                        } else {
                            Text("Save", bundle: .module)
                                .fontWeight(.semibold)
                                .foregroundStyle(isSaveEnabled ? onAccent : Color.secondary)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!isSaveEnabled)
                    .accessibilityLabel(Text("Save", bundle: .module))
                }
            } else {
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

                // Group 2: Archive, Move to Trash, Item Info popover
                ToolbarItemGroup(placement: .primaryAction) {
                    if cipher.deletedDate == nil {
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

                ToolbarItemGroup(placement: .primaryAction) {
                    if let onToggleFavorite, cipher.deletedDate == nil {
                        Button(action: onToggleFavorite) {
                            Image(systemName: cipher.favorite ? "star.fill" : "star")
                                .foregroundStyle(cipher.favorite ? VaultTokens.Colors.pinned : .primary)
                        }
                        .accessibilityLabel(
                            cipher.favorite
                                ? Text("Unpin", bundle: .module)
                                : Text("Pin", bundle: .module)
                        )
                    }

                    if cipher.deletedDate == nil {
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
                        notesSection(isSecureNote: cipher.type == .secureNote)
                    }

                    if !cipher.fields.isEmpty {
                        customFieldsSection(fields: cipher.fields, canViewPassword: cipher.viewPassword)
                    }

                    if !cipher.attachments.isEmpty {
                        attachmentsSection(attachments: cipher.attachments)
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
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                if let onRestore {
                    let onAccent = VaultTokens.Colors.onAccentForeground(
                        colorScheme: colorScheme,
                        contrast: contrast
                    )
                    Button(action: onRestore) {
                        Text("Restore", bundle: .module)
                            .foregroundStyle(onAccent)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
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
        #if os(macOS)
        HStack(spacing: 16) {
            ItemTileBadge(
                symbolName: cipher.type.symbolName,
                monogram: cipher.name,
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

    func toggleReveal(_ field: SecretFieldKind) {
        if viewModel.isRevealed(field) {
            viewModel.toggleReveal(field)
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

    func copySecretField(_ field: SecretFieldKind) {
        Task {
            do {
                let value = try await viewModel.fetchSecretForCopy(field)
                platformBridge.copySecret(value, lifetime: clipboardLifetime)
                recordUse()
            } catch {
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

    func trimmedOrNil(_ value: String) -> String? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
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
