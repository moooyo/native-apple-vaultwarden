import SwiftUI
import VaultCoreAPI
import VaultDesignSystem
import VaultGenerators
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
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.openURL) private var openURL
    @Environment(\.locale) private var locale
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    #if !os(macOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    private let viewModel: ItemDetailViewModel
    private let accountID: String
    private let cipherID: String
    private let clipboardLifetime: TimeInterval?
    private let folders: [FolderSummary]
    private let reloadToken: Int
    private let editCommandTrigger: Int
    private let infoCommandTrigger: Int
    private let contextResetToken: String
    private let onEdit: (PlaintextCipher) -> Void
    private let onTrash: () -> Void
    private let onArchive: () -> Void
    private let onToggleFavorite: (() -> Void)?
    private let onSaveInPlace: ((PlaintextCipher) async throws -> Void)?
    private let onRestore: (() -> Void)?
    private let onDeletePermanently: (() -> Void)?

    private struct DraftURIEntry: Identifiable {
        let id: UUID
        var uri: String
        var match: UriMatchType?

        init(id: UUID = UUID(), uri: String = "", match: UriMatchType? = nil) {
            self.id = id
            self.uri = uri
            self.match = match
        }
    }

    @State private var isSSNRevealed = false
    @State private var showPasswordHistory = false
    @State private var copiedNoteBadge = false
    @State private var copiedNoteTrigger = 0
    @State private var urlCopyTrigger = 0
    @State private var showItemInfoPopover = false
    @State private var toastMessage: String?
    @State private var toastTask: Task<Void, Never>?

    // In-place draft editing state (§0, §5.4, §6.3, §7.4)
    @State private var isEditingInPlace = false
    @State private var isSavingInPlace = false
    @State private var inPlaceError: String?
    @State private var draftName = ""
    @State private var draftUsername = ""
    @State private var draftPassword = ""
    @State private var draftTOTP = ""
    @State private var draftURIs: [DraftURIEntry] = []
    @State private var draftNotes = ""
    @State private var draftCardholder = ""
    @State private var draftCardBrand = ""
    @State private var draftCardNumber = ""
    @State private var draftCardExpMonth = ""
    @State private var draftCardExpYear = ""
    @State private var draftCardCode = ""
    @State private var draftIdentityTitle = ""
    @State private var draftIdentityFirstName = ""
    @State private var draftIdentityMiddleName = ""
    @State private var draftIdentityLastName = ""
    @State private var draftIdentityUsername = ""
    @State private var draftIdentityEmail = ""
    @State private var draftIdentityPhone = ""
    @State private var draftIdentityCompany = ""
    @State private var draftIdentityAddress1 = ""
    @State private var draftIdentityAddress2 = ""
    @State private var draftIdentityAddress3 = ""
    @State private var draftIdentityCity = ""
    @State private var draftIdentityState = ""
    @State private var draftIdentityPostalCode = ""
    @State private var draftIdentityCountry = ""
    @State private var draftIdentitySSN = ""
    @State private var draftIdentityPassport = ""
    @State private var draftIdentityLicense = ""
    @State private var draftSSHPublicKey = ""
    @State private var draftSSHPrivateKey = ""
    @State private var draftSSHFingerprint = ""
    @State private var draftFolderID: String?
    @State private var draftFavorite = false
    @FocusState private var isInPlaceTitleFocused: Bool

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
        onEdit: @escaping (PlaintextCipher) -> Void,
        onTrash: @escaping () -> Void,
        onArchive: @escaping () -> Void,
        onToggleFavorite: (() -> Void)? = nil,
        onSaveInPlace: ((PlaintextCipher) async throws -> Void)? = nil,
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
                        .environment(\.vaultDetailResetToken, cipher.id ?? cipherID)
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
            isSSNRevealed = false
            showPasswordHistory = false
            isEditingInPlace = false
            showItemInfoPopover = false
            copiedNoteBadge = false
            dismissToast()
            inPlaceError = nil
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
            if onSaveInPlace != nil {
                startInPlaceEdit(from: cipher)
            } else {
                onEdit(cipher)
            }
        }
        .onChange(of: infoCommandTrigger) { _, newValue in
            guard newValue > 0, viewModel.cipher != nil else { return }
            showItemInfoPopover.toggle()
        }
        .onDisappear {
            isSSNRevealed = false
            isEditingInPlace = false
            toastTask?.cancel()
            viewModel.hideAllSecrets()
        }
        .onChange(of: scenePhase) { _, newPhase in
            if newPhase != .active {
                isSSNRevealed = false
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
                            if onSaveInPlace != nil {
                                startInPlaceEdit(from: cipher)
                            } else {
                                onEdit(cipher)
                            }
                        } label: {
                            Text("Edit", bundle: .module)
                        }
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
                            if onSaveInPlace != nil {
                                startInPlaceEdit(from: cipher)
                            } else {
                                onEdit(cipher)
                            }
                        } label: {
                            Text("Edit", bundle: .module)
                        }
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
    private func detailScrollView(for cipher: PlaintextCipher) -> some View {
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
                            cardSection(card: card)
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

                    if let notes = cipher.notes, !notes.isEmpty {
                        notesSection(notes: notes, isSecureNote: cipher.type == .secureNote)
                    }

                    if !cipher.fields.isEmpty {
                        customFieldsSection(fields: cipher.fields)
                    }

                    if !cipher.attachments.isEmpty {
                        attachmentsSection(attachments: cipher.attachments)
                    }

                    if !cipher.passwordHistory.isEmpty {
                        passwordHistorySection(history: cipher.passwordHistory)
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
    private func headerView(for cipher: PlaintextCipher) -> some View {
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

    // MARK: - Login Sections

    @ViewBuilder
    private func loginSections(login: PlaintextLogin, canViewPassword: Bool) -> some View {
        let hasUsername = !(login.username?.isEmpty ?? true)
        let hasPassword = !(login.password?.isEmpty ?? true) && canViewPassword
        let hasTOTP = !(login.totp?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let hasPasskeys = !login.passkeys.isEmpty
        let hasURIs = !login.uris.isEmpty
        let hasCredentials = hasUsername || hasPassword || hasTOTP
        let hasLinksOrPasskeys = hasURIs || hasPasskeys

        #if os(macOS)
        if hasCredentials || hasLinksOrPasskeys {
            ConcentricRectangleCard {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                    loginCredentialRows(
                        login: login,
                        hasUsername: hasUsername,
                        hasPassword: hasPassword,
                        hasTOTP: hasTOTP
                    )

                    if hasCredentials && hasLinksOrPasskeys {
                        Divider()
                    }

                    loginLinkAndPasskeyRows(
                        login: login,
                        hasURIs: hasURIs,
                        hasPasskeys: hasPasskeys
                    )
                }
            }
        }
        #else
        if isCompactPhoneLayout {
            // iPhone (§5.4): single unified card for Username, Password, TOTP, Website, Passkey
            if hasCredentials || hasLinksOrPasskeys {
                ConcentricRectangleCard {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                        loginCredentialRows(
                            login: login,
                            hasUsername: hasUsername,
                            hasPassword: hasPassword,
                            hasTOTP: hasTOTP
                        )

                        if hasCredentials && hasLinksOrPasskeys {
                            Divider()
                        }

                        loginLinkAndPasskeyRows(
                            login: login,
                            hasURIs: hasURIs,
                            hasPasskeys: hasPasskeys
                        )
                    }
                }
            }
        } else {
            // iPad (§6.3): Credentials card + Links & Passkeys card
            if hasCredentials {
                ConcentricRectangleCard {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                        loginCredentialRows(
                            login: login,
                            hasUsername: hasUsername,
                            hasPassword: hasPassword,
                            hasTOTP: hasTOTP
                        )
                    }
                }
            }

            if hasLinksOrPasskeys {
                ConcentricRectangleCard {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                        loginLinkAndPasskeyRows(
                            login: login,
                            hasURIs: hasURIs,
                            hasPasskeys: hasPasskeys
                        )
                    }
                }
            }
        }
        #endif
    }

    @ViewBuilder
    private func loginCredentialRows(
        login: PlaintextLogin,
        hasUsername: Bool,
        hasPassword: Bool,
        hasTOTP: Bool
    ) -> some View {
        if let username = login.username, !username.isEmpty {
            CopyableFieldRow(
                label: Text("Username", bundle: .module),
                value: username,
                isSecret: false,
                onCopy: { copySecret(username) }
            )
        }

        if let password = login.password, !password.isEmpty, hasPassword {
            if hasUsername {
                Divider()
            }
            let isRevealed = viewModel.isRevealed(.password)
            let displayed = viewModel.revealedValues[.password] ?? password
            CopyableFieldRow(
                label: Text("Password", bundle: .module),
                value: displayed,
                isSecret: true,
                isRevealed: isRevealed,
                onCopy: { copySecret(displayed) },
                onToggleReveal: { toggleReveal(.password) }
            )
        }

        if hasTOTP {
            if hasUsername || hasPassword {
                Divider()
            }
            DetailLiveTOTPRow(
                viewModel: viewModel,
                useCircularCountdown: isCompactPhoneLayout,
                onCopy: { code in copySecret(code) }
            )
        }
    }

    @ViewBuilder
    private func loginLinkAndPasskeyRows(
        login: PlaintextLogin,
        hasURIs: Bool,
        hasPasskeys: Bool
    ) -> some View {
        if hasURIs {
            ForEach(Array(login.uris.enumerated()), id: \.offset) { index, entry in
                if index > 0 {
                    Divider()
                }
                HStack(spacing: VaultTokens.Spacing.sm) {
                    CopyableFieldRow(
                        label: Text("Website", bundle: .module),
                        value: entry.uri,
                        isSecret: false,
                        onCopy: {
                            platformBridge.copyPlaintext(entry.uri)
                            recordUse()
                        }
                    )

                    if let url = normalizedURL(from: entry.uri) {
                        Button {
                            openURL(url)
                        } label: {
                            Image(systemName: "arrow.up.forward")
                                .font(.subheadline.weight(.semibold))
                                .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                                .foregroundStyle(Color.accentColor)
                                .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(Text("Open website", bundle: .module))
                    }
                }
            }
        }

        if hasPasskeys {
            if hasURIs {
                Divider()
            }
            ForEach(Array(login.passkeys.enumerated()), id: \.offset) { index, passkey in
                if index > 0 {
                    Divider()
                }
                passkeyRow(passkey)
            }
        }
    }

    private var isCompactPhoneLayout: Bool {
        #if os(macOS)
        return false
        #else
        return horizontalSizeClass == .compact
        #endif
    }

    private func passkeyRow(_ passkey: PlaintextPasskey) -> some View {
        let fallbackLabel = passkey.userName ?? passkey.rpName ?? passkey.rpID ?? ""

        return Group {
            #if os(macOS)
            HStack(alignment: .firstTextBaseline, spacing: VaultTokens.Spacing.md) {
                Text("Passkey", bundle: .module)
                    .font(VaultTokens.Typography.subheadline)
                    .foregroundStyle(.secondary)
                    .frame(width: 88, alignment: .leading)

                if let created = passkey.creationDate {
                    Text(
                        "Created \(created, format: .dateTime.year().month().day().hour().minute())",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.body)
                    .foregroundStyle(.primary)
                } else {
                    Text(fallbackLabel)
                        .font(VaultTokens.Typography.body)
                        .foregroundStyle(.primary)
                }

                Spacer()
            }
            .frame(minHeight: 36)
            .accessibilityElement(children: .combine)
            #else
            HStack(spacing: VaultTokens.Spacing.sm) {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                    Text("Passkey", bundle: .module)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)

                    if let created = passkey.creationDate {
                        Text(
                            "Created \(created, format: .dateTime.year().month().day().hour().minute())",
                            bundle: .module
                        )
                        .font(VaultTokens.Typography.body)
                        .foregroundStyle(.primary)
                    } else {
                        Text(passkey.rpName ?? passkey.rpID ?? "")
                            .font(VaultTokens.Typography.body)
                            .foregroundStyle(.primary)
                    }

                    if let userName = passkey.userName, !userName.isEmpty {
                        Text(userName)
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                Spacer()

                Image(systemName: "person.badge.key.fill")
                    .foregroundStyle(Color.accentColor)
                    .accessibilityHidden(true)
            }
            .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
            .accessibilityElement(children: .combine)
            #endif
        }
    }

    // MARK: - Card Section

    private func cardSection(card: PlaintextCard) -> some View {
        let holder = card.cardholderName?.isEmpty == false ? card.cardholderName : nil
        let brand = card.brand?.isEmpty == false ? card.brand : nil
        let number = card.number?.isEmpty == false ? card.number : nil
        let expiration = [card.expMonth, card.expYear]
            .compactMap { $0?.isEmpty == false ? $0 : nil }
            .joined(separator: " / ")
        let hasExpiration = !expiration.isEmpty
        let code = card.code?.isEmpty == false ? card.code : nil

        let hasAfterHolder = brand != nil || number != nil || hasExpiration || code != nil
        let hasAfterBrand = number != nil || hasExpiration || code != nil
        let hasAfterNumber = hasExpiration || code != nil

        return ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                if let holder {
                    CopyableFieldRow(
                        label: Text("Cardholder Name", bundle: .module),
                        value: holder,
                        onCopy: { copySecret(holder) }
                    )
                    if hasAfterHolder { Divider() }
                }

                if let brand {
                    #if os(macOS)
                    HStack(alignment: .center, spacing: VaultTokens.Spacing.md) {
                        Text("Brand", bundle: .module)
                            .font(VaultTokens.Typography.subheadline)
                            .foregroundStyle(.secondary)
                            .frame(width: 88, alignment: .leading)
                        Text(brand)
                            .font(VaultTokens.Typography.body)
                            .foregroundStyle(.primary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 6)
                    .frame(minHeight: 38)
                    #else
                    LabeledContent {
                        Text(brand)
                    } label: {
                        Text("Brand", bundle: .module)
                            .foregroundStyle(.secondary)
                    }
                    #endif
                    if hasAfterBrand { Divider() }
                }

                if let number {
                    let isRevealed = viewModel.isRevealed(.cardNumber)
                    let displayed = viewModel.revealedValues[.cardNumber] ?? number
                    CopyableFieldRow(
                        label: Text("Card Number", bundle: .module),
                        value: displayed,
                        isSecret: true,
                        isRevealed: isRevealed,
                        onCopy: { copySecret(displayed) },
                        onToggleReveal: { toggleReveal(.cardNumber) }
                    )
                    if hasAfterNumber { Divider() }
                }

                if hasExpiration {
                    CopyableFieldRow(
                        label: Text("Expiration", bundle: .module),
                        value: expiration,
                        monospaced: true,
                        onCopy: { copySecret(expiration) }
                    )
                    if code != nil { Divider() }
                }

                if let code {
                    let isRevealed = viewModel.isRevealed(.cardCode)
                    let displayed = viewModel.revealedValues[.cardCode] ?? code
                    CopyableFieldRow(
                        label: Text("Security Code", bundle: .module),
                        value: displayed,
                        isSecret: true,
                        isRevealed: isRevealed,
                        onCopy: { copySecret(displayed) },
                        onToggleReveal: { toggleReveal(.cardCode) }
                    )
                }
            }
        }
    }

    // MARK: - Identity Sections

    @ViewBuilder
    private func identitySections(identity: PlaintextIdentity) -> some View {
        let fullName = [identity.title, identity.firstName, identity.middleName, identity.lastName]
            .compactMap { $0?.isEmpty == false ? $0 : nil }
            .joined(separator: " ")

        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                if !fullName.isEmpty {
                    CopyableFieldRow(
                        label: Text("Full Name", bundle: .module),
                        value: fullName,
                        onCopy: { copySecret(fullName) }
                    )
                }
                if let username = identity.username, !username.isEmpty {
                    Divider()
                    CopyableFieldRow(
                        label: Text("Username", bundle: .module),
                        value: username,
                        onCopy: { copySecret(username) }
                    )
                }
                if let company = identity.company, !company.isEmpty {
                    Divider()
                    CopyableFieldRow(
                        label: Text("Company", bundle: .module),
                        value: company,
                        onCopy: { copySecret(company) }
                    )
                }
                if let email = identity.email, !email.isEmpty {
                    Divider()
                    CopyableFieldRow(
                        label: Text("Email", bundle: .module),
                        value: email,
                        onCopy: { copySecret(email) }
                    )
                }
                if let phone = identity.phone, !phone.isEmpty {
                    Divider()
                    CopyableFieldRow(
                        label: Text("Phone", bundle: .module),
                        value: phone,
                        onCopy: { copySecret(phone) }
                    )
                }
            }
        }

        let addressLines = [
            identity.address1,
            identity.address2,
            identity.address3,
            [identity.city, identity.state, identity.postalCode]
                .compactMap { $0?.isEmpty == false ? $0 : nil }
                .joined(separator: ", "),
            identity.country,
        ]
        .compactMap { $0?.isEmpty == false ? $0 : nil }
        .joined(separator: "\n")

        if !addressLines.isEmpty {
            ConcentricRectangleCard {
                CopyableFieldRow(
                    label: Text("Address", bundle: .module),
                    value: addressLines,
                    onCopy: { copySecret(addressLines) }
                )
            }
        }

        let hasIDFields = !(identity.ssn?.isEmpty ?? true)
            || !(identity.passportNumber?.isEmpty ?? true)
            || !(identity.licenseNumber?.isEmpty ?? true)

        if hasIDFields {
            ConcentricRectangleCard {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                    if let ssn = identity.ssn, !ssn.isEmpty {
                        CopyableFieldRow(
                            label: Text("Social Security Number", bundle: .module),
                            value: ssn,
                            isSecret: true,
                            isRevealed: isSSNRevealed,
                            onCopy: { copySecret(ssn) },
                            onToggleReveal: { isSSNRevealed.toggle() }
                        )
                    }
                    if let passport = identity.passportNumber, !passport.isEmpty {
                        if !(identity.ssn?.isEmpty ?? true) {
                            Divider()
                        }
                        CopyableFieldRow(
                            label: Text("Passport Number", bundle: .module),
                            value: passport,
                            monospaced: true,
                            onCopy: { copySecret(passport) }
                        )
                    }
                    if let license = identity.licenseNumber, !license.isEmpty {
                        if !(identity.ssn?.isEmpty ?? true) || !(identity.passportNumber?.isEmpty ?? true) {
                            Divider()
                        }
                        CopyableFieldRow(
                            label: Text("License Number", bundle: .module),
                            value: license,
                            monospaced: true,
                            onCopy: { copySecret(license) }
                        )
                    }
                }
            }
        }
    }

    // MARK: - SSH Key Section

    private func sshKeySection(sshKey: PlaintextSshKey) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                if let publicKey = sshKey.publicKey, !publicKey.isEmpty {
                    CopyableFieldRow(
                        label: Text("Public Key", bundle: .module),
                        value: publicKey,
                        monospaced: true,
                        onCopy: {
                            platformBridge.copyPlaintext(publicKey)
                            recordUse()
                        }
                    )
                }

                if let fingerprint = sshKey.keyFingerprint, !fingerprint.isEmpty {
                    Divider()
                    CopyableFieldRow(
                        label: Text("Key Fingerprint", bundle: .module),
                        value: fingerprint,
                        monospaced: true,
                        onCopy: {
                            platformBridge.copyPlaintext(fingerprint)
                            recordUse()
                        }
                    )
                }

                if let privateKey = sshKey.privateKey, !privateKey.isEmpty {
                    Divider()
                    let isRevealed = viewModel.isRevealed(.sshPrivateKey)
                    let displayed = viewModel.revealedValues[.sshPrivateKey] ?? privateKey
                    CopyableFieldRow(
                        label: Text("Private Key", bundle: .module),
                        value: displayed,
                        isSecret: true,
                        isRevealed: isRevealed,
                        onCopy: { copySecret(displayed) },
                        onToggleReveal: { toggleReveal(.sshPrivateKey) }
                    )
                }
            }
        }
    }

    // MARK: - Notes Section (§5.4, §6.3, §7.4 — always visible directly without gesture instructions)

    private func notesSection(notes: String, isSecureNote: Bool) -> some View {
        let displayed = viewModel.revealedValues[.notes] ?? notes

        return ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                HStack {
                    Text("Notes", bundle: .module)
                        .font(VaultTokens.Typography.footnote.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .accessibilityAddTraits(.isHeader)

                    Spacer()

                    InlineCopyBadge(isPresented: $copiedNoteBadge, trigger: copiedNoteTrigger)
                }

                Text(displayed)
                    .font(VaultTokens.Typography.body)
                    .textSelection(.enabled)
                    .privacySensitive()
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .contentShape(Rectangle())
            .onTapGesture {
                copySecret(displayed)
                copiedNoteTrigger &+= 1
                copiedNoteBadge = true
            }
            .accessibilityAddTraits(.isButton)
            .accessibilityHint(Text("Tap to copy", bundle: .module))
            .accessibilityAction(named: Text("Copy", bundle: .module)) {
                copySecret(displayed)
                copiedNoteTrigger &+= 1
                copiedNoteBadge = true
            }
        }
    }

    // MARK: - Custom Fields, Attachments, History, Metadata

    private func customFieldsSection(fields: [PlaintextField]) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                Text("Custom Fields", bundle: .module)
                    .font(VaultTokens.Typography.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityAddTraits(.isHeader)

                ForEach(Array(fields.enumerated()), id: \.offset) { index, field in
                    if index > 0 {
                        Divider()
                    }
                    let fieldName = field.name ?? ""
                    let fieldValue = field.value ?? ""

                    switch field.type {
                    case .hidden:
                        let kind = SecretFieldKind.customField(name: fieldName)
                        let isRevealed = viewModel.isRevealed(kind)
                        let displayed = viewModel.revealedValues[kind] ?? fieldValue
                        CopyableFieldRow(
                            label: fieldName.isEmpty ? Text("Hidden Field", bundle: .module) : Text(verbatim: fieldName),
                            value: displayed,
                            isSecret: true,
                            isRevealed: isRevealed,
                            onCopy: { copySecret(displayed) },
                            onToggleReveal: { toggleReveal(kind) }
                        )
                    case .boolean:
                        let isOn = fieldValue.lowercased() == "true"
                        LabeledContent {
                            Text(isOn ? "Yes" : "No", bundle: .module)
                                .foregroundStyle(.primary)
                        } label: {
                            Text(fieldName)
                                .foregroundStyle(.secondary)
                        }
                    case .text, .linked:
                        CopyableFieldRow(
                            label: Text(fieldName),
                            value: fieldValue,
                            onCopy: { copySecret(fieldValue) }
                        )
                    }
                }
            }
        }
    }

    private func attachmentsSection(attachments: [PlaintextAttachment]) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                Text("Attachments", bundle: .module)
                    .font(VaultTokens.Typography.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityAddTraits(.isHeader)

                ForEach(attachments) { attachment in
                    HStack {
                        Image(systemName: "paperclip")
                            .foregroundStyle(.secondary)
                            .accessibilityHidden(true)
                        Text(attachment.fileName)
                            .font(VaultTokens.Typography.body)
                        Spacer()
                        if let sizeName = attachment.sizeName {
                            Text(sizeName)
                                .font(VaultTokens.Typography.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .accessibilityElement(children: .combine)
                }
            }
        }
    }

    private func passwordHistorySection(history: [PlaintextPasswordHistory]) -> some View {
        ConcentricRectangleCard {
            DisclosureGroup(isExpanded: $showPasswordHistory) {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                    ForEach(Array(history.enumerated()), id: \.offset) { index, entry in
                        if index > 0 {
                            Divider()
                        }
                        VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                            Text(entry.lastUsedDate, style: .date)
                                .font(VaultTokens.Typography.caption)
                                .foregroundStyle(.secondary)
                            ColoredSecretText(entry.password, isRevealed: showPasswordHistory)
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
                .padding(.top, VaultTokens.Spacing.sm)
            } label: {
                Text("Password History (\(history.count))", bundle: .module)
                    .font(VaultTokens.Typography.subheadline.weight(.medium))
            }
        }
    }

    private func metadataSection(cipher: PlaintextCipher) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                Text("Item Info", bundle: .module)
                    .font(VaultTokens.Typography.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityAddTraits(.isHeader)

                itemInfoRows(cipher: cipher)
            }
        }
    }

    private func macItemInfoPopover(cipher: PlaintextCipher) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(cipher.name)
                .font(.system(size: 13, weight: .semibold))
                .lineLimit(1)

            Divider()

            itemInfoRows(cipher: cipher)
        }
        .padding(14)
        .frame(minWidth: 250)
    }

    @ViewBuilder
    private func itemInfoRows(cipher: PlaintextCipher) -> some View {
        LabeledContent {
            cipher.type.labelText
        } label: {
            Text("Type", bundle: .module)
                .foregroundStyle(.secondary)
        }
        .font(VaultTokens.Typography.footnote)

        LabeledContent {
            if let folderID = cipher.folderID,
               let folder = folders.first(where: { $0.id == folderID }) {
                Text(folder.name)
            } else {
                Text("No Folder", bundle: .module)
            }
        } label: {
            Text("Folder", bundle: .module)
                .foregroundStyle(.secondary)
        }
        .font(VaultTokens.Typography.footnote)

        if let updated = cipher.revisionDate {
            LabeledContent {
                Text(updated, format: .dateTime.year().month().day().hour().minute())
            } label: {
                Text("Updated", bundle: .module)
                    .foregroundStyle(.secondary)
            }
            .font(VaultTokens.Typography.footnote)
        }

        if let created = cipher.creationDate {
            LabeledContent {
                Text(created, format: .dateTime.year().month().day().hour().minute())
            } label: {
                Text("Created", bundle: .module)
                    .foregroundStyle(.secondary)
            }
            .font(VaultTokens.Typography.footnote)
        }
    }

    // MARK: - macOS In-Place Editing (§0, §7.4)

    private func inPlaceEditScrollView(for cipher: PlaintextCipher) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: isCompactPhoneLayout ? VaultTokens.Spacing.md : 16) {
                    ItemTileBadge(
                        symbolName: cipher.type.symbolName,
                        monogram: draftName.isEmpty ? cipher.name : draftName,
                        accentColor: cipher.type.accentColor,
                        size: {
                            #if os(macOS)
                            return 56
                            #else
                            return 48
                            #endif
                        }()
                    )

                    TextField(
                        text: $draftName,
                        prompt: Text("Item name", bundle: .module)
                    ) {
                        Text("Name", bundle: .module)
                    }
                    .textFieldStyle(.roundedBorder)
                    .font(VaultTokens.Typography.title)
                    .focused($isInPlaceTitleFocused)
                    .onSubmit {
                        saveInPlaceEdit(original: cipher)
                    }
                    .background {
                        // Preserve Cmd+S shortcut alongside Return (.defaultAction) per §7.4 & §9.3
                        Button("") {
                            saveInPlaceEdit(original: cipher)
                        }
                        .keyboardShortcut("s", modifiers: .command)
                        .disabled(draftName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isSavingInPlace)
                        .opacity(0)
                        .frame(width: 0, height: 0)
                        .accessibilityHidden(true)
                    }
                }

                if let inPlaceError {
                    ErrorBannerView(message: inPlaceError)
                        .padding(.top, VaultTokens.Spacing.md)
                }

                VStack(alignment: .leading, spacing: 14) {
                    if cipher.type == .login {
                        ConcentricRectangleCard {
                            VStack(alignment: .leading, spacing: 12) {
                                inPlaceRow(label: Text("Username", bundle: .module)) {
                                    TextField("", text: $draftUsername)
                                        .accessibilityLabel(Text("Username", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .modifier(InPlaceCredentialInputModifier())
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }

                                Divider()

                                inPlaceRow(label: Text("Password", bundle: .module)) {
                                    HStack(spacing: 8) {
                                        TextField("", text: $draftPassword)
                                            .accessibilityLabel(Text("Password", bundle: .module))
                                            .textFieldStyle(.roundedBorder)
                                            .font(VaultTokens.Typography.monospacedSecret)
                                            .modifier(InPlaceCredentialInputModifier())
                                            .onSubmit { saveInPlaceEdit(original: cipher) }

                                        Button {
                                            if let generated = try? PasswordGenerator.generate() {
                                                draftPassword = generated
                                            }
                                        } label: {
                                            Label {
                                                Text("Generate", bundle: .module)
                                            } icon: {
                                                Image(systemName: "wand.and.stars")
                                            }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                    }
                                }

                                Divider()

                                inPlaceRow(label: Text("Authenticator Key (TOTP)", bundle: .module)) {
                                    TextField("", text: $draftTOTP)
                                        .accessibilityLabel(Text("Authenticator Key (TOTP)", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .font(VaultTokens.Typography.monospacedSecret)
                                        .modifier(InPlaceCredentialInputModifier())
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }

                                Divider()

                                inPlaceRow(label: Text("Website", bundle: .module), alignment: .top) {
                                    VStack(alignment: .leading, spacing: 8) {
                                        ForEach($draftURIs) { $entry in
                                            HStack(spacing: 6) {
                                                TextField(
                                                    text: $entry.uri,
                                                    prompt: Text("https://example.com", bundle: .module)
                                                ) {
                                                    Text("Website", bundle: .module)
                                                }
                                                .labelsHidden()
                                                .accessibilityLabel(Text("Website", bundle: .module))
                                                .textFieldStyle(.roundedBorder)
                                                .environment(\.layoutDirection, .leftToRight)
                                                .modifier(InPlaceCredentialInputModifier())
                                                .onSubmit { saveInPlaceEdit(original: cipher) }

                                                if draftURIs.count > 1 {
                                                    Button(role: .destructive) {
                                                        draftURIs.removeAll { $0.id == entry.id }
                                                    } label: {
                                                        Image(systemName: "minus.circle.fill")
                                                            .foregroundStyle(.secondary)
                                                    }
                                                    .buttonStyle(.plain)
                                                    .accessibilityLabel(Text("Remove website", bundle: .module))
                                                }
                                            }
                                        }

                                        Button {
                                            draftURIs.append(DraftURIEntry())
                                        } label: {
                                            Label {
                                                Text("Add Website", bundle: .module)
                                            } icon: {
                                                Image(systemName: "plus.circle")
                                            }
                                            .font(VaultTokens.Typography.footnote.weight(.medium))
                                        }
                                        .buttonStyle(.plain)
                                        .foregroundStyle(Color.accentColor)
                                    }
                                }
                            }
                        }
                    } else if cipher.type == .card {
                        ConcentricRectangleCard {
                            VStack(alignment: .leading, spacing: 12) {
                                inPlaceRow(label: Text("Cardholder Name", bundle: .module)) {
                                    TextField("", text: $draftCardholder)
                                        .accessibilityLabel(Text("Cardholder Name", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("Brand", bundle: .module)) {
                                    TextField("", text: $draftCardBrand)
                                        .accessibilityLabel(Text("Brand", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("Card Number", bundle: .module)) {
                                    TextField("", text: $draftCardNumber)
                                        .accessibilityLabel(Text("Card Number", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .font(VaultTokens.Typography.monospacedSecret)
                                        .environment(\.layoutDirection, .leftToRight)
                                        .modifier(InPlaceCredentialInputModifier())
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("Expiration", bundle: .module)) {
                                    HStack(spacing: 8) {
                                        TextField(
                                            text: $draftCardExpMonth,
                                            prompt: Text("MM", bundle: .module)
                                        ) {
                                            Text("Expiration Month", bundle: .module)
                                        }
                                        .labelsHidden()
                                        .accessibilityLabel(Text("Expiration Month", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .modifier(InPlaceCredentialInputModifier())
                                        .frame(width: 64)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                        Text("/")
                                            .accessibilityHidden(true)
                                        TextField(
                                            text: $draftCardExpYear,
                                            prompt: Text("YYYY", bundle: .module)
                                        ) {
                                            Text("Expiration Year", bundle: .module)
                                        }
                                        .labelsHidden()
                                        .accessibilityLabel(Text("Expiration Year", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .modifier(InPlaceCredentialInputModifier())
                                        .frame(width: 84)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                    }
                                    .environment(\.layoutDirection, .leftToRight)
                                }
                                Divider()
                                inPlaceRow(label: Text("Security Code", bundle: .module)) {
                                    TextField("", text: $draftCardCode)
                                        .accessibilityLabel(Text("Security Code", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .font(VaultTokens.Typography.monospacedSecret)
                                        .modifier(InPlaceCredentialInputModifier())
                                        .frame(width: 100)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                            }
                        }
                    } else if cipher.type == .identity {
                        ConcentricRectangleCard {
                            VStack(alignment: .leading, spacing: 12) {
                                inPlaceRow(label: Text("Title", bundle: .module)) {
                                    TextField("", text: $draftIdentityTitle)
                                        .accessibilityLabel(Text("Title", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("First Name", bundle: .module)) {
                                    TextField("", text: $draftIdentityFirstName)
                                        .accessibilityLabel(Text("First Name", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("Middle Name", bundle: .module)) {
                                    TextField("", text: $draftIdentityMiddleName)
                                        .accessibilityLabel(Text("Middle Name", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("Last Name", bundle: .module)) {
                                    TextField("", text: $draftIdentityLastName)
                                        .accessibilityLabel(Text("Last Name", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("Username", bundle: .module)) {
                                    TextField("", text: $draftIdentityUsername)
                                        .accessibilityLabel(Text("Username", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .modifier(InPlaceCredentialInputModifier())
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("Company", bundle: .module)) {
                                    TextField("", text: $draftIdentityCompany)
                                        .accessibilityLabel(Text("Company", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("Email", bundle: .module)) {
                                    TextField("", text: $draftIdentityEmail)
                                        .accessibilityLabel(Text("Email", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .modifier(InPlaceCredentialInputModifier())
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("Phone", bundle: .module)) {
                                    TextField("", text: $draftIdentityPhone)
                                        .accessibilityLabel(Text("Phone", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                            }
                        }

                        ConcentricRectangleCard {
                            VStack(alignment: .leading, spacing: 12) {
                                inPlaceRow(label: Text("Address 1", bundle: .module)) {
                                    TextField("", text: $draftIdentityAddress1)
                                        .accessibilityLabel(Text("Address 1", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("Address 2", bundle: .module)) {
                                    TextField("", text: $draftIdentityAddress2)
                                        .accessibilityLabel(Text("Address 2", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("Address 3", bundle: .module)) {
                                    TextField("", text: $draftIdentityAddress3)
                                        .accessibilityLabel(Text("Address 3", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("City", bundle: .module)) {
                                    TextField("", text: $draftIdentityCity)
                                        .accessibilityLabel(Text("City", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("State", bundle: .module)) {
                                    TextField("", text: $draftIdentityState)
                                        .accessibilityLabel(Text("State", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("Postal Code", bundle: .module)) {
                                    TextField("", text: $draftIdentityPostalCode)
                                        .accessibilityLabel(Text("Postal Code", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("Country", bundle: .module)) {
                                    TextField("", text: $draftIdentityCountry)
                                        .accessibilityLabel(Text("Country", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                            }
                        }

                        ConcentricRectangleCard {
                            VStack(alignment: .leading, spacing: 12) {
                                inPlaceRow(label: Text("Social Security Number", bundle: .module)) {
                                    TextField("", text: $draftIdentitySSN)
                                        .accessibilityLabel(Text("Social Security Number", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .font(VaultTokens.Typography.monospacedSecret)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("Passport Number", bundle: .module)) {
                                    TextField("", text: $draftIdentityPassport)
                                        .accessibilityLabel(Text("Passport Number", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .font(VaultTokens.Typography.monospacedSecret)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("License Number", bundle: .module)) {
                                    TextField("", text: $draftIdentityLicense)
                                        .accessibilityLabel(Text("License Number", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .font(VaultTokens.Typography.monospacedSecret)
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                            }
                        }
                    } else if cipher.type == .sshKey {
                        ConcentricRectangleCard {
                            VStack(alignment: .leading, spacing: 12) {
                                inPlaceRow(label: Text("Public Key", bundle: .module)) {
                                    TextField("", text: $draftSSHPublicKey)
                                        .accessibilityLabel(Text("Public Key", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .font(VaultTokens.Typography.monospacedSecret)
                                        .modifier(InPlaceCredentialInputModifier())
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("Private Key", bundle: .module), alignment: .top) {
                                    TextEditor(text: $draftSSHPrivateKey)
                                        .accessibilityLabel(Text("Private Key", bundle: .module))
                                        .font(VaultTokens.Typography.monospacedSecret)
                                        .modifier(InPlaceCredentialInputModifier())
                                        .frame(minHeight: 72)
                                        .scrollContentBackground(.hidden)
                                        .padding(6)
                                        .background(
                                            VaultTokens.Colors.subtleFill.opacity(0.6),
                                            in: RoundedRectangle(cornerRadius: 7, style: .continuous)
                                        )
                                }
                                Divider()
                                inPlaceRow(label: Text("Fingerprint", bundle: .module)) {
                                    TextField("", text: $draftSSHFingerprint)
                                        .accessibilityLabel(Text("Fingerprint", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .font(VaultTokens.Typography.monospacedSecret)
                                        .environment(\.layoutDirection, .leftToRight)
                                        .modifier(InPlaceCredentialInputModifier())
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                            }
                        }
                    }

                    ConcentricRectangleCard {
                        VStack(alignment: .leading, spacing: 12) {
                            inPlaceRow(label: Text("Folder", bundle: .module)) {
                                Picker(selection: $draftFolderID) {
                                    Text("No Folder", bundle: .module).tag(Optional<String>.none)
                                    ForEach(folders) { folder in
                                        Text(folder.name).tag(Optional(folder.id))
                                    }
                                } label: {
                                    Text("Folder", bundle: .module)
                                }
                                .labelsHidden()
                                .accessibilityLabel(Text("Folder", bundle: .module))
                            }

                            Divider()

                            inPlaceRow(label: Text("Pinned", bundle: .module)) {
                                Toggle(isOn: $draftFavorite) {
                                    Text("Pinned", bundle: .module)
                                }
                                .labelsHidden()
                                .accessibilityLabel(Text("Pinned", bundle: .module))
                            }
                        }
                    }

                    ConcentricRectangleCard {
                        inPlaceRow(label: Text("Notes", bundle: .module), alignment: .top) {
                            TextEditor(text: $draftNotes)
                                .accessibilityLabel(Text("Notes", bundle: .module))
                                .font(VaultTokens.Typography.body)
                                .frame(minHeight: 84)
                                .scrollContentBackground(.hidden)
                                .padding(6)
                                .background(
                                    VaultTokens.Colors.subtleFill.opacity(0.6),
                                    in: RoundedRectangle(cornerRadius: 7, style: .continuous)
                                )
                        }
                    }

                    #if !os(macOS)
                    if cipher.deletedDate == nil {
                        Button(role: .destructive) {
                            isEditingInPlace = false
                            onTrash()
                        } label: {
                            Label {
                                Text("Move to Trash", bundle: .module)
                            } icon: {
                                Image(systemName: "trash")
                            }
                            .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.large)
                        .padding(.top, VaultTokens.Spacing.xs)
                    }
                    #endif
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

    @ViewBuilder
    private func inPlaceRow<Field: View>(
        label: Text,
        alignment: VerticalAlignment = .center,
        @ViewBuilder field: () -> Field
    ) -> some View {
        if isCompactPhoneLayout || dynamicTypeSize.isAccessibilitySize {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                label
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                field()
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        } else {
            HStack(alignment: alignment, spacing: VaultTokens.Spacing.md) {
                label
                    .font(VaultTokens.Typography.subheadline)
                    .foregroundStyle(.secondary)
                    .frame(width: 88, alignment: .leading)
                    .accessibilityHidden(true)
                field()
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private func startInPlaceEdit(from cipher: PlaintextCipher) {
        showItemInfoPopover = false
        inPlaceError = nil
        draftName = cipher.name
        draftUsername = cipher.login?.username ?? ""
        draftPassword = viewModel.revealedValues[.password] ?? cipher.login?.password ?? ""
        draftTOTP = cipher.login?.totp ?? ""
        let existingURIs = cipher.login?.uris.map { DraftURIEntry(uri: $0.uri, match: $0.match) } ?? []
        draftURIs = existingURIs.isEmpty ? [DraftURIEntry()] : existingURIs
        draftNotes = viewModel.revealedValues[.notes] ?? cipher.notes ?? ""
        draftCardholder = cipher.card?.cardholderName ?? ""
        draftCardBrand = cipher.card?.brand ?? ""
        draftCardNumber = viewModel.revealedValues[.cardNumber] ?? cipher.card?.number ?? ""
        draftCardExpMonth = cipher.card?.expMonth ?? ""
        draftCardExpYear = cipher.card?.expYear ?? ""
        draftCardCode = viewModel.revealedValues[.cardCode] ?? cipher.card?.code ?? ""
        draftIdentityTitle = cipher.identity?.title ?? ""
        draftIdentityFirstName = cipher.identity?.firstName ?? ""
        draftIdentityMiddleName = cipher.identity?.middleName ?? ""
        draftIdentityLastName = cipher.identity?.lastName ?? ""
        draftIdentityUsername = cipher.identity?.username ?? ""
        draftIdentityEmail = cipher.identity?.email ?? ""
        draftIdentityPhone = cipher.identity?.phone ?? ""
        draftIdentityCompany = cipher.identity?.company ?? ""
        draftIdentityAddress1 = cipher.identity?.address1 ?? ""
        draftIdentityAddress2 = cipher.identity?.address2 ?? ""
        draftIdentityAddress3 = cipher.identity?.address3 ?? ""
        draftIdentityCity = cipher.identity?.city ?? ""
        draftIdentityState = cipher.identity?.state ?? ""
        draftIdentityPostalCode = cipher.identity?.postalCode ?? ""
        draftIdentityCountry = cipher.identity?.country ?? ""
        draftIdentitySSN = cipher.identity?.ssn ?? ""
        draftIdentityPassport = cipher.identity?.passportNumber ?? ""
        draftIdentityLicense = cipher.identity?.licenseNumber ?? ""
        draftSSHPublicKey = cipher.sshKey?.publicKey ?? ""
        draftSSHPrivateKey = viewModel.revealedValues[.sshPrivateKey] ?? cipher.sshKey?.privateKey ?? ""
        draftSSHFingerprint = cipher.sshKey?.keyFingerprint ?? ""
        draftFolderID = cipher.folderID
        draftFavorite = cipher.favorite

        withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.28)) {
            isEditingInPlace = true
        }
        Task { @MainActor in
            isInPlaceTitleFocused = true
            #if os(macOS)
            try? await Task.sleep(for: .milliseconds(30))
            NSApp.sendAction(#selector(NSText.selectAll(_:)), to: nil, from: nil)
            #endif
        }
    }

    private func cancelInPlaceEdit() {
        inPlaceError = nil
        withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.24)) {
            isEditingInPlace = false
        }
    }

    private func saveInPlaceEdit(original: PlaintextCipher) {
        guard let onSaveInPlace, !isSavingInPlace else { return }
        let trimmedName = draftName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else {
            inPlaceError = VaultSharedStrings.localized("Item name is required.", locale: locale)
            return
        }

        var updated = original
        updated.name = trimmedName
        updated.notes = draftNotes.isEmpty ? nil : draftNotes
        updated.folderID = draftFolderID
        updated.favorite = draftFavorite

        switch original.type {
        case .login:
            var login = original.login ?? PlaintextLogin()
            let trimmedUser = draftUsername.trimmingCharacters(in: .whitespacesAndNewlines)
            login.username = trimmedUser.isEmpty ? nil : trimmedUser
            login.password = draftPassword.isEmpty ? nil : draftPassword
            let trimmedTOTP = draftTOTP.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedTOTP.isEmpty {
                do {
                    _ = try TOTP.parse(trimmedTOTP)
                } catch {
                    inPlaceError = error.localizedDescription
                    return
                }
            }
            login.totp = trimmedTOTP.isEmpty ? nil : trimmedTOTP
            login.uris = draftURIs.compactMap { entry -> PlaintextUri? in
                let trimmed = entry.uri.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else { return nil }
                return PlaintextUri(uri: trimmed, match: entry.match)
            }
            updated.login = login

        case .card:
            var card = original.card ?? PlaintextCard()
            card.cardholderName = trimmedOrNil(draftCardholder)
            card.brand = trimmedOrNil(draftCardBrand)
            card.number = trimmedOrNil(draftCardNumber)
            card.expMonth = trimmedOrNil(draftCardExpMonth)
            card.expYear = trimmedOrNil(draftCardExpYear)
            card.code = trimmedOrNil(draftCardCode)
            updated.card = card

        case .identity:
            var identity = original.identity ?? PlaintextIdentity()
            identity.title = trimmedOrNil(draftIdentityTitle)
            identity.firstName = trimmedOrNil(draftIdentityFirstName)
            identity.middleName = trimmedOrNil(draftIdentityMiddleName)
            identity.lastName = trimmedOrNil(draftIdentityLastName)
            identity.username = trimmedOrNil(draftIdentityUsername)
            identity.email = trimmedOrNil(draftIdentityEmail)
            identity.phone = trimmedOrNil(draftIdentityPhone)
            identity.company = trimmedOrNil(draftIdentityCompany)
            identity.address1 = trimmedOrNil(draftIdentityAddress1)
            identity.address2 = trimmedOrNil(draftIdentityAddress2)
            identity.address3 = trimmedOrNil(draftIdentityAddress3)
            identity.city = trimmedOrNil(draftIdentityCity)
            identity.state = trimmedOrNil(draftIdentityState)
            identity.postalCode = trimmedOrNil(draftIdentityPostalCode)
            identity.country = trimmedOrNil(draftIdentityCountry)
            identity.ssn = trimmedOrNil(draftIdentitySSN)
            identity.passportNumber = trimmedOrNil(draftIdentityPassport)
            identity.licenseNumber = trimmedOrNil(draftIdentityLicense)
            updated.identity = identity

        case .sshKey:
            var ssh = original.sshKey ?? PlaintextSshKey()
            ssh.publicKey = trimmedOrNil(draftSSHPublicKey)
            ssh.privateKey = trimmedOrNil(draftSSHPrivateKey)
            ssh.keyFingerprint = trimmedOrNil(draftSSHFingerprint)
            guard ssh.isComplete else {
                inPlaceError = VaultSharedStrings.localized("Public key, private key, and fingerprint are required.", locale: locale)
                return
            }
            updated.sshKey = ssh

        case .secureNote:
            break
        }

        isSavingInPlace = true
        inPlaceError = nil
        let targetAccountID = accountID
        let targetCipherID = original.id ?? cipherID
        Task {
            defer { isSavingInPlace = false }
            do {
                try await onSaveInPlace(updated)
                guard accountID == targetAccountID, cipherID == targetCipherID else {
                    return
                }
                await viewModel.load(accountID: targetAccountID, cipherID: targetCipherID)
                withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.24)) {
                    isEditingInPlace = false
                }
            } catch {
                guard accountID == targetAccountID, cipherID == targetCipherID else {
                    return
                }
                inPlaceError = error.localizedDescription
            }
        }
    }

    // MARK: - Helpers

    private func toggleReveal(_ field: SecretFieldKind) {
        if viewModel.isRevealed(field) {
            viewModel.toggleReveal(field)
        } else {
            Task {
                do {
                    _ = try await viewModel.revealSecret(field)
                } catch {
                    viewModel.toggleReveal(field)
                }
            }
        }
    }

    private func copySecret(_ value: String) {
        platformBridge.copySecret(value, lifetime: clipboardLifetime)
        recordUse()
    }

    private func recordUse() {
        Task {
            await viewModel.recordUse(context: "detail")
        }
    }

    private func showToast(_ message: String) {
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

    private func trimmedOrNil(_ value: String) -> String? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private func normalizedURL(from raw: String) -> URL? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let url = URL(string: trimmed), url.scheme != nil {
            return url
        }
        return URL(string: "https://\(trimmed)")
    }
}

/// Disables autocorrection and auto-capitalization for in-place credential/technical inputs.
private struct InPlaceCredentialInputModifier: ViewModifier {
    func body(content: Content) -> some View {
        #if os(iOS)
        content
            .autocorrectionDisabled()
            .textInputAutocapitalization(.never)
        #else
        content
            .autocorrectionDisabled()
        #endif
    }
}

/// Live TOTP row driven by epoch-aligned `TimelineView` so countdowns stay clock-synchronized
/// with `CodesScreen` (§0, §5.8, §9.4).
private struct DetailLiveTOTPRow: View {
    let viewModel: ItemDetailViewModel
    var useCircularCountdown: Bool = false
    let onCopy: (String) -> Void

    #if os(macOS)
    @State private var isHovering = false
    @FocusState private var isRowFocused: Bool
    #endif

    private func synchronizedRemaining(period: Int, at date: Date) -> TimeInterval {
        let periodSeconds = TimeInterval(max(1, period))
        let elapsed = date.timeIntervalSince1970.truncatingRemainder(dividingBy: periodSeconds)
        let normalizedElapsed = elapsed < 0 ? elapsed + periodSeconds : elapsed
        let remaining = periodSeconds - normalizedElapsed
        return max(0.01, min(periodSeconds, remaining))
    }

    var body: some View {
        TimelineView(.periodic(from: Date(timeIntervalSince1970: 0), by: 1)) { context in
            let period = Int64(max(1, viewModel.currentTOTP?.period ?? 30))
            let stepBucket = Int64(floor(context.date.timeIntervalSince1970)) / period
            Group {
                #if os(macOS)
                let isHighlighted = isHovering || isRowFocused
                HStack(alignment: .center, spacing: VaultTokens.Spacing.md) {
                    Text("Verification Code", bundle: .module)
                        .font(VaultTokens.Typography.subheadline)
                        .foregroundStyle(.secondary)
                        .frame(width: 88, alignment: .leading)
                        .accessibilityHidden(true)

                    if let snapshot = viewModel.currentTOTP {
                        VerificationCodeField(
                            code: snapshot.code,
                            secondsRemaining: synchronizedRemaining(period: snapshot.period, at: context.date),
                            period: TimeInterval(snapshot.period),
                            onCopy: { onCopy(snapshot.code) }
                        )
                    } else {
                        Text("Generating verification code…", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 6)
                .frame(minHeight: 38)
                .background(
                    isHighlighted ? VaultTokens.Colors.subtleFill.opacity(0.65) : Color.clear,
                    in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                )
                .contentShape(Rectangle())
                .focusable()
                .focused($isRowFocused)
                .onHover { hovering in
                    isHovering = hovering
                }
                .onKeyPress(.return) {
                    if let snapshot = viewModel.currentTOTP {
                        onCopy(snapshot.code)
                        return .handled
                    }
                    return .ignored
                }
                #else
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                    Text("Verification Code", bundle: .module)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                        .accessibilityHidden(true)

                    if let snapshot = viewModel.currentTOTP {
                        VerificationCodeField(
                            code: snapshot.code,
                            secondsRemaining: synchronizedRemaining(period: snapshot.period, at: context.date),
                            period: TimeInterval(snapshot.period),
                            useCircularCountdown: useCircularCountdown,
                            onCopy: { onCopy(snapshot.code) }
                        )
                    } else {
                        Text("Generating verification code…", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                #endif
            }
            .task(id: "\(viewModel.cipherID ?? "")::\(stepBucket)") {
                await viewModel.refreshTOTPIfNeeded(at: context.date)
            }
        }
    }
}
