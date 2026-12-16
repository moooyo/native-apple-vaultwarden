import SwiftUI
import VaultCore
import VaultPrimitives

/// Unified cross-platform just-in-time (JIT) single-item detail screen covering all 5 Bitwarden
/// cipher types, live TOTP, passkeys, custom fields, attachments, and master-password reprompt.
public struct ItemDetailScreen: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.openURL) private var openURL
    @Environment(\.locale) private var locale
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.vaultToastCoordinator) private var toastCoordinator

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
    private let onRestore: (() -> Void)?
    private let onDeletePermanently: (() -> Void)?
    private let onCloned: ((CipherSummary) -> Void)?
    private let onPasskeyDeleted: (() -> Void)?

    private enum PendingRepromptAction: Identifiable {
        case unlockDetail, edit, cloneCipher
        case reveal(SecretFieldKind), copy(SecretFieldKind)
        case uploadAttachment(URL), downloadAttachment(PlaintextAttachment), deleteAttachment(PlaintextAttachment)
        case deletePasskey(PlaintextPasskey)

        var id: String {
            switch self {
            case .unlockDetail: "unlock"
            case .edit: "edit"
            case .cloneCipher: "clone"
            case .reveal(let f): "reveal-\(f)"
            case .copy(let f): "copy-\(f)"
            case .uploadAttachment(let u): "up-\(u.absoluteString)"
            case .downloadAttachment(let a): "dl-\(a.id)"
            case .deleteAttachment(let a): "del-att-\(a.id)"
            case .deletePasskey(let p): "del-pk-\(p.credentialID ?? "x")"
            }
        }
    }

    @State private var showPasswordHistory = false
    @State private var showItemInfoPopover = false
    @State private var isLoadingEditDraft = false
    @State private var pendingRepromptAction: PendingRepromptAction?
    @State private var stagedAttachmentUploadURL: URL?
    @State private var attachmentPendingDeletion: PlaintextAttachment?
    @State private var passkeyPendingDeletion: PlaintextPasskey?
    @State private var hoverRevealTasks: [SecretFieldKind: Task<Void, Never>] = [:]
    @State private var totpCopied = false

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
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let error = viewModel.errorMessage, viewModel.cipher == nil {
                ErrorBannerView(message: error) { Task { await viewModel.load(cipherID: cipherID) } }
                    .frame(maxWidth: 440)
                    .padding(VaultTokens.Spacing.lg)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let cipher = viewModel.cipher {
                detailScroll(cipher: cipher)
            } else if viewModel.requiresReprompt {
                repromptLockedPlaceholder
            } else {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        .environment(\.vaultDetailResetToken, "\(cipherID):\(contextResetToken)")
        .toolbar { detailToolbar }
        .task(id: "\(accountID):\(cipherID):\(reloadToken)") {
            clearTransientState()
            await viewModel.load(cipherID: cipherID)
            while !Task.isCancelled {
                guard let snap = viewModel.currentTOTP else {
                    try? await Task.sleep(for: .seconds(2))
                    continue
                }
                let period = Double(max(1, snap.period))
                let now = Date()
                let rem = period - now.timeIntervalSince1970.truncatingRemainder(dividingBy: period)
                try? await Task.sleep(for: .seconds(max(0.1, rem + 0.05)))
                guard !Task.isCancelled else { break }
                await viewModel.refreshTOTPIfNeeded(at: Date())
            }
        }
        .onChange(of: editCommandTrigger) { _, _ in beginEditingFlow() }
        .onChange(of: infoCommandTrigger) { _, _ in showItemInfoPopover.toggle() }
        .onChange(of: scenePhase) { _, phase in if phase != .active { viewModel.hideAllSecrets() } }
        .onDisappear { clearTransientState() }
        .sheet(item: $pendingRepromptAction) { action in
            RepromptPasswordSheet(
                onVerify: { pw in try await performRepromptAction(action, password: pw) },
                onCancel: { clearPendingRepromptAction() }
            )
        }
        .confirmationDialog(
            Text("Delete Attachment?", bundle: .module),
            isPresented: Binding(get: { attachmentPendingDeletion != nil }, set: { if !$0 { attachmentPendingDeletion = nil } }),
            titleVisibility: .visible
        ) {
            if let att = attachmentPendingDeletion {
                Button(role: .destructive) { beginDeleteAttachment(att) } label: { Text("Delete", bundle: .module) }
            }
            Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
        }
        .confirmationDialog(
            Text("Remove Passkey?", bundle: .module),
            isPresented: Binding(get: { passkeyPendingDeletion != nil }, set: { if !$0 { passkeyPendingDeletion = nil } }),
            titleVisibility: .visible
        ) {
            if let pk = passkeyPendingDeletion {
                Button(role: .destructive) { beginDeletePasskey(pk) } label: { Text("Remove Passkey", bundle: .module) }
            }
            Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
        }
    }

    // MARK: - Main Detail Content

    private func detailScroll(cipher: PlaintextCipher) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.lg) {
                headerView(cipher: cipher)

                if cipher.deletedDate != nil {
                    StatusNoticeBannerView(message: "This item is in Trash.")
                } else if cipher.archivedDate != nil {
                    StatusNoticeBannerView(message: "This item is archived.")
                }

                switch cipher.type {
                case .login:
                    if let login = cipher.login { loginSections(login: login, cipher: cipher) }
                case .card:
                    if let card = cipher.card { cardSection(card: card) }
                case .identity:
                    if let id = cipher.identity { identitySection(identity: id) }
                case .secureNote:
                    EmptyView()
                case .sshKey:
                    if let ssh = cipher.sshKey { sshKeySection(ssh: ssh) }
                }

                if let notes = cipher.notes, !notes.isEmpty {
                    notesCard(notes: notes)
                }

                if !cipher.fields.isEmpty {
                    customFieldsCard(fields: cipher.fields)
                }

                attachmentsCard(attachments: cipher.attachments, isTrashed: cipher.deletedDate != nil)
            }
            .frame(maxWidth: 720, alignment: .leading)
            .padding(VaultTokens.Spacing.xl)
            .frame(maxWidth: .infinity)
        }
    }

    private func headerView(cipher: PlaintextCipher) -> some View {
        HStack(spacing: VaultTokens.Spacing.md) {
            ItemTileBadge(
                symbolName: cipher.type.symbolName,
                monogram: String(cipher.name.prefix(2)),
                accentColor: cipher.type.accentColor,
                size: 52
            )
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(cipher.name)
                        .font(.title2.weight(.bold))
                        .lineLimit(2)
                    if cipher.favorite {
                        Image(systemName: "star.fill").foregroundStyle(VaultTokens.Colors.pinned)
                    }
                }
                HStack(spacing: 6) {
                    cipher.type.labelText
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                    if let folderName = folders.first(where: { $0.id == cipher.folderID })?.name {
                        Text("· \(folderName)")
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                    }
                    if cipher.reprompt != 0 {
                        StatusPillBadge(text: Text("Reprompt", bundle: .module), systemImage: "lock.fill", tint: .orange)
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
            Button { pendingRepromptAction = .unlockDetail } label: {
                Text("Unlock Item", bundle: .module)
            }
            .buttonStyle(.borderedProminent)
        }
    }

    // MARK: - Type Sections

    @ViewBuilder
    private func loginSections(login: PlaintextLogin, cipher: PlaintextCipher) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: 4) {
                if let username = login.username, !username.isEmpty {
                    CopyableFieldRow(
                        label: Text("Username", bundle: .module),
                        value: username,
                        onCopy: { copySecret(username) }
                    )
                }
                if let password = login.password, !password.isEmpty {
                    Divider()
                    secretRow(label: Text("Password", bundle: .module), value: password, field: .password)
                }
                if let totp = viewModel.currentTOTP {
                    Divider()
                    totpRow(snapshot: totp)
                }
            }
        }

        if !login.uris.isEmpty {
            ConcentricRectangleCard {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                    Text("Websites", bundle: .module)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                    ForEach(Array(login.uris.enumerated()), id: \.offset) { idx, entry in
                        if idx > 0 { Divider() }
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(entry.uri).font(VaultTokens.Typography.body).lineLimit(1)
                                if let match = entry.match {
                                    match.labelText.font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            if let url = normalizedURL(from: entry.uri) {
                                Button { openURL(url) } label: { Image(systemName: "arrow.up.right.square") }
                                    .buttonStyle(.plain)
                                    .foregroundStyle(.secondary)
                            }
                            Button {
                                platformBridge.copyPlaintext(entry.uri)
                                showToast(VaultSharedStrings.localized("Copied", locale: locale))
                            } label: { Image(systemName: "doc.on.doc") }
                                .buttonStyle(.plain)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }

        if !login.passkeys.isEmpty {
            ConcentricRectangleCard {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                    Text("Passkeys", bundle: .module)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                    ForEach(Array(login.passkeys.enumerated()), id: \.offset) { idx, pk in
                        if idx > 0 { Divider() }
                        HStack {
                            Image(systemName: "person.badge.key.fill").foregroundStyle(Color.accentColor)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(pk.rpName ?? pk.rpID ?? "Passkey").font(VaultTokens.Typography.headline)
                                if let user = pk.userName, !user.isEmpty {
                                    Text(user).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                                }
                                if let created = pk.creationDate {
                                    Text("Created \(created, format: .dateTime.year().month().day().hour().minute())", bundle: .module)
                                        .font(VaultTokens.Typography.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            if cipher.deletedDate == nil {
                                Button(role: .destructive) { passkeyPendingDeletion = pk } label: {
                                    Image(systemName: "trash").foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                }
            }
        }

        if !cipher.passwordHistory.isEmpty {
            ConcentricRectangleCard {
                DisclosureGroup(isExpanded: $showPasswordHistory) {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(Array(cipher.passwordHistory.enumerated()), id: \.offset) { idx, entry in
                            Divider()
                            secretRow(
                                label: Text(entry.lastUsedDate, format: .dateTime.year().month().day()),
                                value: entry.password,
                                field: .passwordHistory(index: idx)
                            )
                        }
                    }
                    .padding(.top, 6)
                } label: {
                    Text("Password History (\(cipher.passwordHistory.count))", bundle: .module)
                        .font(VaultTokens.Typography.subheadline.weight(.medium))
                }
            }
        }
    }

    private func cardSection(card: PlaintextCard) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: 4) {
                if let holder = card.cardholderName, !holder.isEmpty {
                    CopyableFieldRow(label: Text("Cardholder Name", bundle: .module), value: holder, onCopy: { copySecret(holder) })
                }
                if let brand = card.brand, !brand.isEmpty {
                    Divider()
                    CopyableFieldRow(label: Text("Brand", bundle: .module), value: brand, onCopy: { copySecret(brand) })
                }
                if let number = card.number, !number.isEmpty {
                    Divider()
                    secretRow(label: Text("Number", bundle: .module), value: number, field: .cardNumber)
                }
                let exp = [card.expMonth, card.expYear].compactMap { $0?.isEmpty == false ? $0 : nil }.joined(separator: " / ")
                if !exp.isEmpty {
                    Divider()
                    CopyableFieldRow(label: Text("Expiration", bundle: .module), value: exp, monospaced: true, onCopy: { copySecret(exp) })
                }
                if let code = card.code, !code.isEmpty {
                    Divider()
                    secretRow(label: Text("Security Code", bundle: .module), value: code, field: .cardCode)
                }
            }
        }
    }

    private func identitySection(identity: PlaintextIdentity) -> some View {
        let fullName = [identity.title, identity.firstName, identity.middleName, identity.lastName]
            .compactMap { $0?.isEmpty == false ? $0 : nil }
            .joined(separator: " ")
        let address = [identity.address1, identity.address2, identity.address3, identity.city, identity.state, identity.postalCode, identity.country]
            .compactMap { $0?.isEmpty == false ? $0 : nil }
            .joined(separator: ", ")

        let plainRows: [(String, String?)] = [
            ("Name", fullName.isEmpty ? nil : fullName),
            ("Username", identity.username),
            ("Company", identity.company),
            ("Email", identity.email),
            ("Phone", identity.phone),
            ("Address", address.isEmpty ? nil : address),
        ]

        return ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: 4) {
                ForEach(Array(plainRows.enumerated()), id: \.offset) { idx, pair in
                    if let val = pair.1, !val.isEmpty {
                        if idx > 0 { Divider() }
                        CopyableFieldRow(label: Text(LocalizedStringKey(pair.0), bundle: .module), value: val, onCopy: { copySecret(val) })
                    }
                }
                if let ssn = identity.ssn, !ssn.isEmpty {
                    Divider()
                    secretRow(label: Text("SSN", bundle: .module), value: ssn, field: .identitySSN)
                }
                if let passport = identity.passportNumber, !passport.isEmpty {
                    Divider()
                    secretRow(label: Text("Passport Number", bundle: .module), value: passport, field: .identityPassportNumber)
                }
                if let license = identity.licenseNumber, !license.isEmpty {
                    Divider()
                    secretRow(label: Text("License Number", bundle: .module), value: license, field: .identityLicenseNumber)
                }
            }
        }
    }

    private func sshKeySection(ssh: PlaintextSshKey) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: 4) {
                if let fp = ssh.keyFingerprint, !fp.isEmpty {
                    CopyableFieldRow(label: Text("Fingerprint", bundle: .module), value: fp, monospaced: true, onCopy: { copySecret(fp) })
                }
                if let pub = ssh.publicKey, !pub.isEmpty {
                    Divider()
                    CopyableFieldRow(label: Text("Public Key", bundle: .module), value: pub, monospaced: true, onCopy: { copySecret(pub) })
                }
                if let priv = ssh.privateKey, !priv.isEmpty {
                    Divider()
                    secretRow(label: Text("Private Key", bundle: .module), value: priv, field: .sshPrivateKey)
                }
            }
        }
    }

    private func notesCard(notes: String) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                HStack {
                    Text("Notes", bundle: .module)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button {
                        copySecret(notes)
                        showToast(VaultSharedStrings.localized("Copied", locale: locale))
                    } label: {
                        Label { Text("Copy", bundle: .module) } icon: { Image(systemName: "doc.on.doc") }
                            .font(VaultTokens.Typography.caption)
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(.secondary)
                }
                Text(notes)
                    .font(VaultTokens.Typography.body)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private func customFieldsCard(fields: [PlaintextField]) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: 4) {
                Text("Custom Fields", bundle: .module)
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)
                ForEach(Array(fields.enumerated()), id: \.offset) { idx, field in
                    if idx > 0 { Divider() }
                    let label = Text(field.name?.isEmpty == false ? field.name! : "Field")
                    let val = field.value ?? ""
                    if field.type == .hidden {
                        secretRow(label: label, value: val, field: .customField(index: idx))
                    } else {
                        CopyableFieldRow(label: label, value: val, onCopy: { copySecret(val) })
                    }
                }
            }
        }
    }

    private func attachmentsCard(attachments: [PlaintextAttachment], isTrashed: Bool) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                HStack {
                    Text("Attachments", bundle: .module)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    if !isTrashed {
                        Button { beginAddAttachment() } label: {
                            Label { Text("Add", bundle: .module) } icon: { Image(systemName: "paperclip") }
                                .font(VaultTokens.Typography.caption)
                        }
                        .buttonStyle(.plain)
                        .disabled(viewModel.isUploadingAttachment)
                    }
                }
                if attachments.isEmpty {
                    Text("No attachments", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(attachments, id: \.id) { att in
                        Divider()
                        HStack {
                            Image(systemName: "doc.fill").foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(att.fileName.isEmpty ? att.id : att.fileName).font(VaultTokens.Typography.body).lineLimit(1)
                                if let sizeName = att.sizeName {
                                    Text(sizeName).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            Button { beginDownloadAttachment(att) } label: { Image(systemName: "arrow.down.circle") }
                                .buttonStyle(.plain)
                                .disabled(viewModel.activeAttachmentID != nil)
                            if !isTrashed {
                                Button(role: .destructive) { attachmentPendingDeletion = att } label: { Image(systemName: "trash") }
                                    .buttonStyle(.plain)
                                    .foregroundStyle(.secondary)
                                    .disabled(viewModel.activeAttachmentID != nil)
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - Reusable Secret & TOTP Rows

    private func secretRow(label: Text, value: String, field: SecretFieldKind) -> some View {
        CopyableFieldRow(
            label: label,
            value: value,
            isSecret: true,
            isRevealed: viewModel.isRevealed(field),
            requiresReprompt: viewModel.requiresReprompt,
            monospaced: true,
            onCopyAsync: { await copySecretFieldAsync(field) },
            onToggleReveal: { toggleReveal(field) },
            onBeginHoverReveal: { beginHoverReveal(field) },
            onEndHoverReveal: { endHoverReveal(field) }
        )
    }

    private func totpRow(snapshot: TOTPCodeSnapshot) -> some View {
        TimelineView(.periodic(from: .now, by: reduceMotion ? 1.0 : 0.5)) { ctx in
            let period = Double(max(1, snapshot.period))
            let elapsed = ctx.date.timeIntervalSince1970.truncatingRemainder(dividingBy: period)
            let remaining = max(0, period - (elapsed < 0 ? elapsed + period : elapsed))
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Verification Code", bundle: .module)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                    Text(OTPRingMath.formattedCode(snapshot.code))
                        .font(VaultTokens.Typography.monospacedCode)
                        .monospacedDigit()
                        .foregroundStyle(OTPRingMath.isExpiring(secondsRemaining: remaining) ? .orange : .primary)
                }
                Spacer()
                InlineCopyBadge(isPresented: $totpCopied, trigger: 0)
                OTPRingCountdown(secondsRemaining: remaining, period: period, size: 24)
            }
            .padding(.vertical, 6)
            .padding(.horizontal, 8)
            .contentShape(Rectangle())
            .onTapGesture {
                copySecret(snapshot.code)
                totpCopied = true
                Task {
                    try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
                    totpCopied = false
                }
            }
        }
    }

    // MARK: - Toolbar

    @ToolbarContentBuilder
    private var detailToolbar: some ToolbarContent {
        if let cipher = viewModel.cipher {
            ToolbarItemGroup(placement: .primaryAction) {
                if let onToggleFavorite, cipher.deletedDate == nil {
                    Button(action: onToggleFavorite) {
                        Image(systemName: cipher.favorite ? "star.fill" : "star")
                            .foregroundStyle(cipher.favorite ? VaultTokens.Colors.pinned : .secondary)
                    }
                }
                if cipher.deletedDate == nil {
                    Button { beginEditingFlow() } label: {
                        Label { Text("Edit", bundle: .module) } icon: { Image(systemName: "pencil") }
                    }
                }
                Menu {
                    if cipher.deletedDate == nil {
                        Button { beginCloneCipher() } label: {
                            Label { Text("Clone", bundle: .module) } icon: { Image(systemName: "plus.square.on.square") }
                        }
                        Button { showItemInfoPopover = true } label: {
                            Label { Text("Item Info", bundle: .module) } icon: { Image(systemName: "info.circle") }
                        }
                        Button(action: onArchive) {
                            Label { Text(cipher.archivedDate == nil ? "Archive" : "Unarchive", bundle: .module) } icon: { Image(systemName: "archivebox") }
                        }
                        Divider()
                        Button(role: .destructive, action: onTrash) {
                            Label { Text("Move to Trash", bundle: .module) } icon: { Image(systemName: "trash") }
                        }
                    } else {
                        if let onRestore {
                            Button(action: onRestore) {
                                Label { Text("Restore", bundle: .module) } icon: { Image(systemName: "arrow.uturn.backward") }
                            }
                        }
                        if let onDeletePermanently {
                            Button(role: .destructive, action: onDeletePermanently) {
                                Label { Text("Delete Permanently", bundle: .module) } icon: { Image(systemName: "trash.slash") }
                            }
                        }
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .popover(isPresented: $showItemInfoPopover) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Item Info", bundle: .module).font(VaultTokens.Typography.headline)
                        if let created = cipher.creationDate {
                            Text("Created: \(created, format: .dateTime)", bundle: .module).font(VaultTokens.Typography.caption)
                        }
                        if let revised = cipher.revisionDate {
                            Text("Modified: \(revised, format: .dateTime)", bundle: .module).font(VaultTokens.Typography.caption)
                        }
                        if let id = cipher.id {
                            Text("ID: \(id)").font(VaultTokens.Typography.caption).foregroundStyle(.secondary).textSelection(.enabled)
                        }
                    }
                    .padding(VaultTokens.Spacing.lg)
                    .frame(minWidth: 240)
                }
            }
        }
    }

    // MARK: - Actions

    private func beginEditingFlow() {
        guard !isLoadingEditDraft else { return }
        if viewModel.requiresReprompt { pendingRepromptAction = .edit; return }
        isLoadingEditDraft = true
        let targetID = cipherID
        Task {
            defer { isLoadingEditDraft = false }
            do {
                let draft = try await viewModel.loadEditDraft()
                if viewModel.cipherID == targetID { onEdit(draft) }
            } catch { showToast(error.localizedDescription) }
        }
    }

    private func toggleReveal(_ field: SecretFieldKind) {
        if viewModel.isRevealed(field) {
            viewModel.toggleReveal(field)
        } else if viewModel.requiresReprompt {
            pendingRepromptAction = .reveal(field)
        } else {
            Task {
                do { _ = try await viewModel.revealSecret(field) }
                catch { showToast(error.localizedDescription) }
            }
        }
    }

    private func beginHoverReveal(_ field: SecretFieldKind) {
        guard !viewModel.requiresReprompt, !viewModel.isRevealed(field) else { return }
        hoverRevealTasks[field]?.cancel()
        hoverRevealTasks[field] = Task {
            defer { hoverRevealTasks.removeValue(forKey: field) }
            guard !Task.isCancelled else { return }
            _ = try? await viewModel.revealSecret(field)
        }
    }

    private func endHoverReveal(_ field: SecretFieldKind) {
        guard !viewModel.requiresReprompt else { return }
        hoverRevealTasks.removeValue(forKey: field)?.cancel()
        viewModel.hideSecret(field)
    }

    private func copySecretFieldAsync(_ field: SecretFieldKind) async -> Bool {
        if let cached = viewModel.revealedValues[field] { copySecret(cached); return true }
        if viewModel.requiresReprompt { pendingRepromptAction = .copy(field); return false }
        do {
            guard let val = try await viewModel.fetchSecretForCopy(field), !val.isEmpty else { return false }
            copySecret(val)
            return true
        } catch {
            showToast(error.localizedDescription)
            return false
        }
    }

    private func performRepromptAction(_ action: PendingRepromptAction, password: String) async throws {
        let targetID = cipherID
        switch action {
        case .unlockDetail:
            await viewModel.load(cipherID: targetID, repromptPassword: password)
            guard viewModel.cipher != nil else { throw VaultCoreError.invalidMasterPassword }
        case .reveal(let f):
            _ = try await viewModel.revealSecret(f, repromptPassword: password)
        case .copy(let f):
            if let v = try await viewModel.fetchSecretForCopy(f, repromptPassword: password), !v.isEmpty {
                copySecret(v)
                showToast(VaultSharedStrings.localized("Copied", locale: locale))
            }
        case .edit:
            let draft = try await viewModel.loadEditDraft(repromptPassword: password)
            if viewModel.cipherID == targetID { onEdit(draft) }
        case .uploadAttachment(let url):
            try await viewModel.uploadAttachment(fileURL: url, fileName: url.lastPathComponent, repromptPassword: password)
            stagedAttachmentUploadURL = nil
            platformBridge.cleanupStagedAttachmentFile(at: url)
            showToast(VaultSharedStrings.localized("Attachment added", locale: locale))
        case .downloadAttachment(let att):
            let dl = try await viewModel.downloadAttachment(id: att.id, repromptPassword: password)
            if try await platformBridge.saveExportFile(dl.data, suggestedName: dl.fileName) {
                showToast(VaultSharedStrings.localized("Attachment saved", locale: locale))
            }
        case .deleteAttachment(let att):
            try await viewModel.deleteAttachment(id: att.id, repromptPassword: password)
            showToast(VaultSharedStrings.localized("Attachment deleted", locale: locale))
        case .cloneCipher:
            let cloned = try await viewModel.cloneCurrentCipher(repromptPassword: password)
            showToast(VaultSharedStrings.localized("Item cloned", locale: locale))
            onCloned?(cloned)
        case .deletePasskey(let pk):
            if let cid = pk.credentialID {
                try await viewModel.deletePasskey(credentialID: cid, repromptPassword: password)
                showToast(VaultSharedStrings.localized("Passkey removed", locale: locale))
                onPasskeyDeleted?()
            }
        }
        pendingRepromptAction = nil
    }

    private func beginCloneCipher() {
        guard !viewModel.isCloning else { return }
        if viewModel.requiresReprompt { pendingRepromptAction = .cloneCipher; return }
        Task {
            do {
                let cloned = try await viewModel.cloneCurrentCipher()
                showToast(VaultSharedStrings.localized("Item cloned", locale: locale))
                onCloned?(cloned)
            } catch { showToast(error.localizedDescription) }
        }
    }

    private func beginDeletePasskey(_ pk: PlaintextPasskey) {
        guard !viewModel.isDeletingPasskey, let cid = pk.credentialID, !cid.isEmpty else { return }
        if viewModel.requiresReprompt { pendingRepromptAction = .deletePasskey(pk); return }
        Task {
            do {
                try await viewModel.deletePasskey(credentialID: cid)
                showToast(VaultSharedStrings.localized("Passkey removed", locale: locale))
                onPasskeyDeleted?()
            } catch { showToast(error.localizedDescription) }
        }
    }

    private func beginAddAttachment() {
        guard !viewModel.isUploadingAttachment else { return }
        Task {
            do {
                guard let url = try await platformBridge.pickAttachmentFileURL() else { return }
                if viewModel.requiresReprompt {
                    stagedAttachmentUploadURL = url
                    pendingRepromptAction = .uploadAttachment(url)
                    return
                }
                defer { platformBridge.cleanupStagedAttachmentFile(at: url) }
                try await viewModel.uploadAttachment(fileURL: url, fileName: url.lastPathComponent)
                showToast(VaultSharedStrings.localized("Attachment added", locale: locale))
            } catch { showToast(error.localizedDescription) }
        }
    }

    private func beginDownloadAttachment(_ att: PlaintextAttachment) {
        guard viewModel.activeAttachmentID == nil else { return }
        if viewModel.requiresReprompt { pendingRepromptAction = .downloadAttachment(att); return }
        Task {
            do {
                let dl = try await viewModel.downloadAttachment(id: att.id)
                if try await platformBridge.saveExportFile(dl.data, suggestedName: dl.fileName) {
                    showToast(VaultSharedStrings.localized("Attachment saved", locale: locale))
                }
            } catch { showToast(error.localizedDescription) }
        }
    }

    private func beginDeleteAttachment(_ att: PlaintextAttachment) {
        guard viewModel.activeAttachmentID == nil else { return }
        if viewModel.requiresReprompt { pendingRepromptAction = .deleteAttachment(att); return }
        Task {
            do {
                try await viewModel.deleteAttachment(id: att.id)
                showToast(VaultSharedStrings.localized("Attachment deleted", locale: locale))
            } catch { showToast(error.localizedDescription) }
        }
    }

    private func clearPendingRepromptAction() {
        if let url = stagedAttachmentUploadURL {
            stagedAttachmentUploadURL = nil
            platformBridge.cleanupStagedAttachmentFile(at: url)
        }
        pendingRepromptAction = nil
    }

    private func clearTransientState() {
        for task in hoverRevealTasks.values { task.cancel() }
        hoverRevealTasks.removeAll()
        clearPendingRepromptAction()
        showPasswordHistory = false
        showItemInfoPopover = false
    }

    private func copySecret(_ value: String) {
        platformBridge.copySecret(value, lifetime: clipboardLifetime)
        Task { await viewModel.recordUse() }
    }

    private func showToast(_ message: String) {
        toastCoordinator?.show(message: message, duration: VaultMotion.resultToastDuration)
    }

    private func normalizedURL(from raw: String) -> URL? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("//") else { return nil }
        let candidate = (URL(string: trimmed)?.scheme != nil) ? URL(string: trimmed) : URL(string: "https://\(trimmed)")
        guard let url = candidate, let scheme = url.scheme?.lowercased(),
              (scheme == "http" || scheme == "https"), let host = url.host, !host.isEmpty else { return nil }
        return url
    }
}
