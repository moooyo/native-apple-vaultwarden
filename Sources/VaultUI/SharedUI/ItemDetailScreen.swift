import SwiftUI
import UniformTypeIdentifiers
import VaultBase
import VaultCore

/// Unified cross-platform just-in-time (JIT) single-item detail screen backed directly by `VaultStore`.
public struct ItemDetailScreen: View {
    private enum SecretFieldKind: Hashable {
        case password
        case cardNumber
        case cardCode
        case identitySSN
        case identityPassportNumber
        case identityLicenseNumber
        case sshPrivateKey
        case customField(index: Int)
        case passwordHistory(index: Int)
    }

    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.openURL) private var openURL
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.dismiss) private var dismiss

    private let store: VaultStore
    private let cipherID: String
    private let reloadToken: Int
    private let editCommandTrigger: Int
    private let infoCommandTrigger: Int
    private let dismissOnDelete: Bool
    private let onEdit: (PlaintextCipher, String?) -> Void
    private let onCloned: (@MainActor (String) -> Void)?

    @State private var cipher: PlaintextCipher?
    @State private var currentTOTP: TOTPCodeSnapshot?
    @State private var revealedFields: Set<SecretFieldKind> = []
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
    @State private var exportDocument: ExportedBinaryDocument?
    @State private var exportFilename = "attachment"
    @State private var isExportingAttachment = false
    @State private var totpCopied = false
    @State private var totpCopyTrigger = 0

    public init(
        store: VaultStore,
        cipherID: String,
        reloadToken: Int = 0,
        editCommandTrigger: Int = 0,
        infoCommandTrigger: Int = 0,
        dismissOnDelete: Bool = false,
        onEdit: @escaping (PlaintextCipher, String?) -> Void,
        onCloned: (@MainActor (String) -> Void)? = nil
    ) {
        self.store = store
        self.cipherID = cipherID
        self.reloadToken = reloadToken
        self.editCommandTrigger = editCommandTrigger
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
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        .environment(\.vaultDetailResetToken, "\(cipherID):\(store.contentGeneration)")
        .toolbar { detailToolbar }
        .task(id: "\(cipherID):\(reloadToken):\(store.vaultRevision)") {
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
        .onChange(of: editCommandTrigger) { _, _ in beginEditingFlow() }
        .onChange(of: infoCommandTrigger) { _, _ in showItemInfoPopover.toggle() }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active {
                clearSecretsOnBackground()
            } else if cipher == nil && !isLoading {
                Task { await load() }
            }
        }
        .onChange(of: store.vaultRevision) { _, _ in
            if dismissOnDelete && store.item(for: cipherID) == nil { dismiss() }
        }
        .onDisappear { clearTransientState() }
        .fileImporter(isPresented: $isImportingAttachment, allowedContentTypes: [.item]) { result in
            if case .success(let url) = result { uploadAttachment(fileURL: url) }
        }
        .fileExporter(
            isPresented: $isExportingAttachment,
            document: exportDocument ?? ExportedBinaryDocument(),
            contentType: .data,
            defaultFilename: exportFilename
        ) { result in
            exportDocument = nil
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
        revealedFields.removeAll()
        defer { isLoading = false }
        do {
            let loaded = try await store.engine.cipherDetail(id: cipherID, repromptPassword: repromptPassword)
            cipher = loaded
            requiresReprompt = loaded.reprompt != 0
            verifiedRepromptPassword = loaded.reprompt != 0 ? repromptPassword : nil
            if loaded.type == .login, loaded.login?.totp?.isEmpty == false {
                currentTOTP = try? await store.engine.totpCode(cipherID: cipherID, at: Date(), repromptPassword: repromptPassword)
            } else {
                currentTOTP = nil
            }
        } catch VaultCoreError.repromptRequired {
            cipher = nil
            currentTOTP = nil
            requiresReprompt = true
            verifiedRepromptPassword = nil
        } catch {
            cipher = nil
            currentTOTP = nil
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    private func clearSecretsOnBackground() {
        revealedFields.removeAll()
        verifiedRepromptPassword = nil
        cipher = nil
        currentTOTP = nil
    }

    private func clearTransientState() {
        showPasswordHistory = false
        showItemInfoPopover = false
    }

    // MARK: - Main Detail Content

    private func detailScroll(cipher: PlaintextCipher) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.lg) {
                headerView(cipher: cipher)
                if cipher.deletedDate != nil {
                    StatusNoticeBannerView(message: String(localized: "This item is in Trash.", bundle: .module))
                } else if cipher.archivedDate != nil {
                    StatusNoticeBannerView(message: String(localized: "This item is archived.", bundle: .module))
                }

                switch cipher.type {
                case .login: if let login = cipher.login { loginSections(login: login, cipher: cipher) }
                case .card: if let card = cipher.card { cardSection(card: card) }
                case .identity: if let id = cipher.identity { identitySection(identity: id) }
                case .secureNote: EmptyView()
                case .sshKey: if let ssh = cipher.sshKey { sshKeySection(ssh: ssh) }
                }

                if let notes = cipher.notes, !notes.isEmpty { notesCard(notes: notes) }
                if !cipher.fields.isEmpty { customFieldsCard(fields: cipher.fields) }
                attachmentsCard(attachments: cipher.attachments, isTrashed: cipher.deletedDate != nil)
            }
            .frame(maxWidth: 720, alignment: .leading)
            .padding(VaultTokens.Spacing.xl)
            .frame(maxWidth: .infinity)
        }
    }

    private func headerView(cipher: PlaintextCipher) -> some View {
        HStack(spacing: VaultTokens.Spacing.md) {
            ItemTileBadge(symbolName: cipher.type.symbolName, monogram: String(cipher.name.prefix(2)), accentColor: cipher.type.accentColor, size: 52)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(cipher.name).font(.title2.weight(.bold)).lineLimit(2)
                    if cipher.favorite { Image(systemName: "star.fill").foregroundStyle(VaultTokens.Colors.pinned) }
                }
                HStack(spacing: 6) {
                    cipher.type.labelText.font(VaultTokens.Typography.footnote).foregroundStyle(.secondary)
                    if let fid = cipher.folderID, let folderName = store.folderNamesByID[fid] {
                        Text("· \(folderName)").font(VaultTokens.Typography.footnote).foregroundStyle(.secondary)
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
        }
    }

    // MARK: - Sections

    @ViewBuilder
    private func loginSections(login: PlaintextLogin, cipher: PlaintextCipher) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: 4) {
                if let username = login.username, !username.isEmpty {
                    CopyableFieldRow(label: Text("Username", bundle: .module), value: username, onCopy: { copySecret(username) })
                }
                if let password = login.password, !password.isEmpty {
                    Divider()
                    secretRow(label: Text("Password", bundle: .module), value: password, field: .password)
                }
                if let totp = currentTOTP {
                    Divider()
                    totpRow(snapshot: totp)
                }
            }
        }

        if !login.uris.isEmpty {
            ConcentricRectangleCard {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                    Text("Websites", bundle: .module).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                    ForEach(Array(login.uris.enumerated()), id: \.offset) { idx, entry in
                        if idx > 0 { Divider() }
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(entry.uri).font(VaultTokens.Typography.body).lineLimit(1)
                                if let match = entry.match { match.labelText.font(VaultTokens.Typography.caption).foregroundStyle(.secondary) }
                            }
                            Spacer()
                            if let url = normalizedURL(from: entry.uri) {
                                Button { openURL(url) } label: { Image(systemName: "arrow.up.right.square") }
                                    .buttonStyle(.plain).foregroundStyle(.secondary)
                            }
                            Button {
                                VaultClipboard.shared.copyPlaintext(entry.uri)
                                store.toastCoordinator.show(message: String(localized: "Copied", bundle: .module))
                            } label: { Image(systemName: "doc.on.doc") }
                            .buttonStyle(.plain).foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }

        if !login.passkeys.isEmpty {
            ConcentricRectangleCard {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                    Text("Passkeys", bundle: .module).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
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
                                        .font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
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
                            secretRow(label: Text(entry.lastUsedDate, format: .dateTime.year().month().day()), value: entry.password, field: .passwordHistory(index: idx))
                        }
                    }
                    .padding(.top, 6)
                } label: {
                    Text("Password History (\(cipher.passwordHistory.count))", bundle: .module).font(VaultTokens.Typography.subheadline.weight(.medium))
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
        let fullName = [identity.title, identity.firstName, identity.middleName, identity.lastName].compactMap { $0?.isEmpty == false ? $0 : nil }.joined(separator: " ")
        let address = [identity.address1, identity.address2, identity.address3, identity.city, identity.state, identity.postalCode, identity.country].compactMap { $0?.isEmpty == false ? $0 : nil }.joined(separator: ", ")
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
                if let ssn = identity.ssn, !ssn.isEmpty { Divider(); secretRow(label: Text("SSN", bundle: .module), value: ssn, field: .identitySSN) }
                if let passport = identity.passportNumber, !passport.isEmpty { Divider(); secretRow(label: Text("Passport Number", bundle: .module), value: passport, field: .identityPassportNumber) }
                if let license = identity.licenseNumber, !license.isEmpty { Divider(); secretRow(label: Text("License Number", bundle: .module), value: license, field: .identityLicenseNumber) }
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
                    Text("Notes", bundle: .module).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button {
                        copySecret(notes)
                        store.toastCoordinator.show(message: String(localized: "Copied", bundle: .module))
                    } label: {
                        Label { Text("Copy", bundle: .module) } icon: { Image(systemName: "doc.on.doc") }.font(VaultTokens.Typography.caption)
                    }
                    .buttonStyle(.plain).foregroundStyle(.secondary)
                }
                Text(notes).font(VaultTokens.Typography.body).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private func customFieldsCard(fields: [PlaintextField]) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: 4) {
                Text("Custom Fields", bundle: .module).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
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
                    Text("Attachments", bundle: .module).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                    Spacer()
                    if !isTrashed {
                        Button { isImportingAttachment = true } label: {
                            Label { Text("Add", bundle: .module) } icon: { Image(systemName: "paperclip") }.font(VaultTokens.Typography.caption)
                        }
                        .buttonStyle(.plain).disabled(isUploadingAttachment)
                    }
                }
                if attachments.isEmpty {
                    Text("No attachments", bundle: .module).font(VaultTokens.Typography.footnote).foregroundStyle(.secondary)
                } else {
                    ForEach(attachments, id: \.id) { att in
                        Divider()
                        HStack {
                            Image(systemName: "doc.fill").foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(att.fileName.isEmpty ? att.id : att.fileName).font(VaultTokens.Typography.body).lineLimit(1)
                                if let sizeName = att.sizeName { Text(sizeName).font(VaultTokens.Typography.caption).foregroundStyle(.secondary) }
                            }
                            Spacer()
                            Button { downloadAttachment(att) } label: { Image(systemName: "arrow.down.circle") }
                                .buttonStyle(.plain).disabled(activeAttachmentID != nil)
                            if !isTrashed {
                                Button(role: .destructive) { attachmentPendingDeletion = att } label: { Image(systemName: "trash") }
                                    .buttonStyle(.plain).foregroundStyle(.secondary).disabled(activeAttachmentID != nil)
                            }
                        }
                    }
                }
            }
        }
    }

    private func secretRow(label: Text, value: String, field: SecretFieldKind) -> some View {
        CopyableFieldRow(
            label: label,
            value: value,
            isSecret: true,
            isRevealed: revealedFields.contains(field),
            monospaced: true,
            onCopy: { copySecret(value) },
            onToggleReveal: {
                if revealedFields.contains(field) { revealedFields.remove(field) } else { revealedFields.insert(field) }
            },
            onBeginHoverReveal: { guard !requiresReprompt else { return }; revealedFields.insert(field) },
            onEndHoverReveal: { guard !requiresReprompt else { return }; revealedFields.remove(field) }
        )
    }

    private func totpRow(snapshot: TOTPCodeSnapshot) -> some View {
        TimelineView(.periodic(from: .now, by: reduceMotion ? 1.0 : 0.5)) { ctx in
            let period = Double(max(1, snapshot.period))
            let elapsed = ctx.date.timeIntervalSince1970.truncatingRemainder(dividingBy: period)
            let remaining = max(0, period - (elapsed < 0 ? elapsed + period : elapsed))
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Verification Code", bundle: .module).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
                    Text(OTPRingMath.formattedCode(snapshot.code ?? "------"))
                        .font(VaultTokens.Typography.monospacedCode)
                        .monospacedDigit()
                        .foregroundStyle(OTPRingMath.isExpiring(secondsRemaining: remaining) ? .orange : .primary)
                }
                Spacer()
                InlineCopyBadge(isPresented: $totpCopied, trigger: totpCopyTrigger)
                OTPRingCountdown(secondsRemaining: remaining, period: period, size: 24)
            }
            .padding(.vertical, 6)
            .padding(.horizontal, 8)
            .contentShape(Rectangle())
            .onTapGesture {
                guard let code = snapshot.code else { return }
                copySecret(code)
                totpCopyTrigger &+= 1
                totpCopied = true
            }
        }
    }

    // MARK: - Toolbar & Store-First Actions

    @ToolbarContentBuilder
    private var detailToolbar: some ToolbarContent {
        if let cipher {
            ToolbarItemGroup(placement: .primaryAction) {
                if cipher.deletedDate == nil {
                    Button { Task { await store.toggleFavorite(id: cipherID) } } label: {
                        Image(systemName: cipher.favorite ? "star.fill" : "star")
                            .foregroundStyle(cipher.favorite ? VaultTokens.Colors.pinned : .secondary)
                    }
                    Button { beginEditingFlow() } label: {
                        Label { Text("Edit", bundle: .module) } icon: { Image(systemName: "pencil") }
                    }
                }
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
                                store.softDelete(item: item)
                                if dismissOnDelete { dismiss() }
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
                } label: { Image(systemName: "ellipsis.circle") }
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
                cipher = try await store.engine.deletePasskey(cipherID: cipherID, credentialID: cid, repromptPassword: verifiedRepromptPassword)
                await store.refreshProjections()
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
                cipher = try await store.engine.uploadAttachment(
                    cipherID: cipherID,
                    fileURL: fileURL,
                    fileName: fileURL.lastPathComponent,
                    repromptPassword: verifiedRepromptPassword
                )
                await store.refreshProjections()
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
                let dl = try await store.engine.downloadAttachment(cipherID: cipherID, attachmentID: att.id, repromptPassword: verifiedRepromptPassword)
                exportFilename = dl.fileName
                exportDocument = ExportedBinaryDocument(data: dl.data)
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
                cipher = try await store.engine.deleteAttachment(cipherID: cipherID, attachmentID: att.id, repromptPassword: verifiedRepromptPassword)
                await store.refreshProjections()
            } catch {
                store.errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
    }

    private func copySecret(_ value: String) {
        VaultClipboard.shared.copySecret(value, lifetime: store.clipboardLifetime)
        Task { await store.engine.recordItemUse(cipherID: cipherID) }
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
