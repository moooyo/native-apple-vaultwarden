import SwiftUI
import VaultCoreAPI
import VaultDesignSystem
import VaultProtocol
import VaultViewModels

/// Single-item just-in-time (JIT) detail view displaying type-specific grouped cards,
/// tap-to-copy rows with 1.6s `InlineCopyBadge`, JIT reveal toggles with `ColoredSecretText`
/// and `.privacySensitive()`, and live `OTPCountdownBar` for login TOTP.
public struct ItemDetailScreen: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.openURL) private var openURL

    private let viewModel: ItemDetailViewModel
    private let accountID: String
    private let cipherID: String
    private let clipboardLifetime: TimeInterval?
    private let onEdit: (PlaintextCipher) -> Void
    private let onTrash: () -> Void
    private let onArchive: () -> Void

    @State private var isSSNRevealed = false
    @State private var showPasswordHistory = false
    @State private var copiedNoteBadge = false

    public init(
        viewModel: ItemDetailViewModel,
        accountID: String,
        cipherID: String,
        clipboardLifetime: TimeInterval?,
        onEdit: @escaping (PlaintextCipher) -> Void,
        onTrash: @escaping () -> Void,
        onArchive: @escaping () -> Void
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.cipherID = cipherID
        self.clipboardLifetime = clipboardLifetime
        self.onEdit = onEdit
        self.onTrash = onTrash
        self.onArchive = onArchive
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
        .toolbar {
            if let cipher = viewModel.cipher {
                ToolbarItemGroup(placement: .primaryAction) {
                    if cipher.edit {
                        Button {
                            onEdit(cipher)
                        } label: {
                            Label {
                                Text("Edit", bundle: .module)
                            } icon: {
                                Image(systemName: "pencil")
                            }
                        }
                    }

                    Menu {
                        Button {
                            onArchive()
                        } label: {
                            Label {
                                Text("Archive", bundle: .module)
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
                            Image(systemName: "ellipsis.circle")
                        }
                    }
                }
            }
        }
        .task(id: "\(accountID)::\(cipherID)") {
            isSSNRevealed = false
            showPasswordHistory = false
            await viewModel.load(accountID: accountID, cipherID: cipherID)
        }
        .onDisappear {
            isSSNRevealed = false
            viewModel.hideAllSecrets()
        }
        .onChange(of: scenePhase) { _, newPhase in
            if newPhase != .active {
                isSSNRevealed = false
                viewModel.hideAllSecrets()
            }
        }
    }

    // MARK: - Main Content

    @ViewBuilder
    private func detailScrollView(for cipher: PlaintextCipher) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.lg) {
                headerView(for: cipher)

                if let error = viewModel.errorMessage {
                    ErrorBannerView(message: error)
                }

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
                    notesSection(notes: notes)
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

                metadataSection(cipher: cipher)
            }
            .frame(maxWidth: 560, alignment: .leading)
            .frame(maxWidth: .infinity)
            .padding(VaultTokens.Spacing.lg)
        }
    }

    // MARK: - Header

    private func headerView(for cipher: PlaintextCipher) -> some View {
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

                    if cipher.favorite {
                        Image(systemName: "star.fill")
                            .font(.subheadline)
                            .foregroundStyle(.yellow)
                            .accessibilityLabel(Text("Favorite", bundle: .module))
                    }
                }

                HStack(spacing: VaultTokens.Spacing.xs) {
                    cipher.type.labelText
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)

                    if cipher.reprompt != 0 {
                        StatusPillBadge(
                            text: Text("Reprompt", bundle: .module),
                            systemImage: "lock.fill",
                            tint: .orange
                        )
                    }
                }
            }

            Spacer()
        }
    }

    // MARK: - Login Sections

    @ViewBuilder
    private func loginSections(login: PlaintextLogin, canViewPassword: Bool) -> some View {
        let hasUsername = !(login.username?.isEmpty ?? true)
        let hasPassword = !(login.password?.isEmpty ?? true)
        let hasTOTP = !(login.totp?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)

        if hasUsername || hasPassword || hasTOTP {
            ConcentricRectangleCard {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                    if let username = login.username, !username.isEmpty {
                        CopyableFieldRow(
                            label: Text("Username", bundle: .module),
                            value: username,
                            isSecret: false,
                            onCopy: { copySecret(username) }
                        )
                    }

                    if let password = login.password, !password.isEmpty, canViewPassword {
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
                        if hasUsername || (hasPassword && canViewPassword) {
                            Divider()
                        }
                        DetailLiveTOTPRow(
                            viewModel: viewModel,
                            onCopy: { code in copySecret(code) }
                        )
                    }
                }
            }
        }

        if !login.uris.isEmpty {
            ConcentricRectangleCard {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                    Text("Websites", bundle: .module)
                        .font(VaultTokens.Typography.footnote.weight(.semibold))
                        .foregroundStyle(.secondary)

                    ForEach(Array(login.uris.enumerated()), id: \.offset) { index, entry in
                        if index > 0 {
                            Divider()
                        }
                        HStack(spacing: VaultTokens.Spacing.sm) {
                            CopyableFieldRow(
                                label: entry.match?.labelText ?? Text("Website", bundle: .module),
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
                                    Image(systemName: "safari")
                                        .font(.body)
                                        .foregroundStyle(Color.accentColor)
                                        .frame(
                                            minWidth: VaultTokens.Spacing.minTouchTarget,
                                            minHeight: VaultTokens.Spacing.minTouchTarget
                                        )
                                }
                                .buttonStyle(.plain)
                                .accessibilityLabel(Text("Open website", bundle: .module))
                            }
                        }
                    }
                }
            }
        }

        if !login.passkeys.isEmpty {
            ConcentricRectangleCard {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                    Text("Passkeys", bundle: .module)
                        .font(VaultTokens.Typography.footnote.weight(.semibold))
                        .foregroundStyle(.secondary)

                    ForEach(Array(login.passkeys.enumerated()), id: \.offset) { index, passkey in
                        if index > 0 {
                            Divider()
                        }
                        HStack(spacing: VaultTokens.Spacing.sm) {
                            Image(systemName: "person.badge.key.fill")
                                .foregroundStyle(Color.accentColor)
                                .accessibilityHidden(true)

                            VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                                Text(passkey.rpName ?? passkey.rpID ?? "")
                                    .font(VaultTokens.Typography.body.weight(.medium))
                                if let userName = passkey.userName, !userName.isEmpty {
                                    Text(userName)
                                        .font(VaultTokens.Typography.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }

                            Spacer()

                            if let created = passkey.creationDate {
                                Text(created, style: .date)
                                    .font(VaultTokens.Typography.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - Card Section

    private func cardSection(card: PlaintextCard) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                if let holder = card.cardholderName, !holder.isEmpty {
                    CopyableFieldRow(
                        label: Text("Cardholder Name", bundle: .module),
                        value: holder,
                        onCopy: { copySecret(holder) }
                    )
                    Divider()
                }

                if let brand = card.brand, !brand.isEmpty {
                    LabeledContent {
                        Text(brand)
                    } label: {
                        Text("Brand", bundle: .module)
                            .foregroundStyle(.secondary)
                    }
                    Divider()
                }

                if let number = card.number, !number.isEmpty {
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
                    Divider()
                }

                let expiration = [card.expMonth, card.expYear]
                    .compactMap { $0?.isEmpty == false ? $0 : nil }
                    .joined(separator: " / ")
                if !expiration.isEmpty {
                    CopyableFieldRow(
                        label: Text("Expiration", bundle: .module),
                        value: expiration,
                        monospaced: true,
                        onCopy: { copySecret(expiration) }
                    )
                }

                if let code = card.code, !code.isEmpty {
                    Divider()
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

    // MARK: - Notes Section

    private func notesSection(notes: String) -> some View {
        let isRevealed = viewModel.isRevealed(.notes)
        let displayed = viewModel.revealedValues[.notes] ?? notes

        return ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                HStack {
                    Text("Notes", bundle: .module)
                        .font(VaultTokens.Typography.footnote.weight(.semibold))
                        .foregroundStyle(.secondary)

                    Spacer()

                    InlineCopyBadge(isPresented: $copiedNoteBadge)

                    Button {
                        toggleReveal(.notes)
                    } label: {
                        Image(systemName: isRevealed ? "eye.slash" : "eye")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(
                        isRevealed
                            ? Text("Hide secret", bundle: .module)
                            : Text("Reveal secret", bundle: .module)
                    )

                    Button {
                        copySecret(displayed)
                        copiedNoteBadge = true
                    } label: {
                        Image(systemName: "doc.on.doc")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(Text("Copy", bundle: .module))
                }

                if isRevealed {
                    Text(displayed)
                        .font(VaultTokens.Typography.body)
                        .textSelection(.enabled)
                        .privacySensitive()
                        .frame(maxWidth: .infinity, alignment: .leading)
                } else {
                    Text("Hidden note — tap the eye icon to reveal.", bundle: .module)
                        .font(VaultTokens.Typography.subheadline)
                        .foregroundStyle(.secondary)
                        .privacySensitive()
                }
            }
        }
    }

    // MARK: - Custom Fields Section

    private func customFieldsSection(fields: [PlaintextField]) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                Text("Custom Fields", bundle: .module)
                    .font(VaultTokens.Typography.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)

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

    // MARK: - Attachments Section

    private func attachmentsSection(attachments: [PlaintextAttachment]) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                Text("Attachments", bundle: .module)
                    .font(VaultTokens.Typography.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)

                ForEach(attachments) { attachment in
                    HStack {
                        Image(systemName: "paperclip")
                            .foregroundStyle(.secondary)
                        Text(attachment.fileName)
                            .font(VaultTokens.Typography.body)
                        Spacer()
                        if let sizeName = attachment.sizeName {
                            Text(sizeName)
                                .font(VaultTokens.Typography.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
    }

    // MARK: - Password History Section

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
                    }
                }
                .padding(.top, VaultTokens.Spacing.sm)
            } label: {
                Text("Password History (\(history.count))", bundle: .module)
                    .font(VaultTokens.Typography.subheadline.weight(.medium))
            }
        }
    }

    // MARK: - Metadata Section

    private func metadataSection(cipher: PlaintextCipher) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                Text("Item Info", bundle: .module)
                    .font(VaultTokens.Typography.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)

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

                LabeledContent {
                    if cipher.usesPerItemKey {
                        StatusPillBadge(
                            text: Text("Per-Item Key", bundle: .module),
                            systemImage: "checkmark.shield.fill",
                            tint: VaultTokens.Colors.strong
                        )
                    } else {
                        StatusPillBadge(
                            text: Text("Legacy User Key", bundle: .module),
                            systemImage: "exclamationmark.triangle.fill",
                            tint: VaultTokens.Colors.fair
                        )
                    }
                } label: {
                    Text("Encryption", bundle: .module)
                        .foregroundStyle(.secondary)
                }
                .font(VaultTokens.Typography.footnote)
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

    private func normalizedURL(from raw: String) -> URL? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let url = URL(string: trimmed), url.scheme != nil {
            return url
        }
        return URL(string: "https://\(trimmed)")
    }
}

/// Live TOTP row driven by `TimelineView` ticking once per second.
private struct DetailLiveTOTPRow: View {
    let viewModel: ItemDetailViewModel
    let onCopy: (String) -> Void

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let tickSecond = Int(context.date.timeIntervalSince1970)
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                Text("Verification Code", bundle: .module)
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)

                if let snapshot = viewModel.currentTOTP {
                    VerificationCodeField(
                        code: snapshot.code,
                        secondsRemaining: TimeInterval(snapshot.secondsRemaining),
                        period: TimeInterval(snapshot.period),
                        onCopy: { onCopy(snapshot.code) }
                    )
                } else {
                    Text("Generating verification code…", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            .task(id: tickSecond) {
                await viewModel.refreshTOTP(at: context.date)
            }
        }
    }
}
