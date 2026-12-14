import SwiftUI
import VaultCoreAPI
import VaultPrimitives

extension ItemDetailScreen {
    // MARK: - Login Sections

    @ViewBuilder
    func loginSections(login: LoginDetailView, canViewPassword: Bool) -> some View {
        let hasUsername = !(login.username?.isEmpty ?? true)
        let hasPassword = login.hasPassword && canViewPassword
        let hasTOTP = login.hasTOTP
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
        login: LoginDetailView,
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

        if hasPassword {
            if hasUsername {
                Divider()
            }
            secretRow(
                label: Text("Password", bundle: .module),
                placeholder: String(repeating: "•", count: max(8, min(login.passwordLength ?? 12, 24))),
                field: .password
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
        login: LoginDetailView,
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
                                #if os(macOS)
                                .frame(width: 24, height: 24)
                                .contentShape(Rectangle())
                                #else
                                .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                                #endif
                        }
                        .buttonStyle(.plain)
                        #if os(macOS)
                        .help(Text("Open website", bundle: .module))
                        #endif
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

    private func passkeyRow(_ passkey: PasskeyPublicView) -> some View {
        let fallbackLabel = passkey.userName ?? passkey.rpName ?? passkey.rpID ?? ""
        let canDelete = (viewModel.cipher?.edit ?? false)
            && (viewModel.cipher?.viewPassword ?? false)
            && viewModel.cipher?.deletedDate == nil
            && !(passkey.credentialID?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)

        return Group {
            #if os(macOS)
            HStack(alignment: .center, spacing: VaultTokens.Spacing.md) {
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

                if canDelete {
                    Button(role: .destructive) {
                        passkeyPendingDeletion = passkey
                    } label: {
                        Image(systemName: "trash")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.borderless)
                    .disabled(viewModel.isDeletingPasskey)
                    .help(Text("Remove Passkey", bundle: .module))
                    .accessibilityLabel(Text("Remove Passkey", bundle: .module))
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
            .frame(minHeight: 38)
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
                        Text(fallbackLabel)
                            .font(VaultTokens.Typography.body)
                            .foregroundStyle(.primary)
                    }

                    if let userName = passkey.userName, !userName.isEmpty {
                        Text(userName)
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .accessibilityElement(children: .combine)

                Spacer()

                if canDelete {
                    Button(role: .destructive) {
                        passkeyPendingDeletion = passkey
                    } label: {
                        Image(systemName: "trash")
                            .font(.subheadline)
                            .foregroundStyle(VaultTokens.Colors.weak)
                            .frame(
                                minWidth: VaultTokens.Spacing.minTouchTarget,
                                minHeight: VaultTokens.Spacing.minTouchTarget
                            )
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(viewModel.isDeletingPasskey)
                    .accessibilityLabel(Text("Remove Passkey", bundle: .module))
                } else {
                    Image(systemName: "person.badge.key.fill")
                        .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                        .foregroundStyle(Color.accentColor)
                        .accessibilityHidden(true)
                }
            }
            .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
            #endif
        }
    }

    // MARK: - Card Section

    func cardSection(card: CardDetailView, canViewPassword: Bool) -> some View {
        let holder = card.cardholderName?.isEmpty == false ? card.cardholderName : nil
        let brand = card.brand?.isEmpty == false ? card.brand : nil
        let hasNumber = card.hasNumber
        let expiration = [card.expMonth, card.expYear]
            .compactMap { $0?.isEmpty == false ? $0 : nil }
            .joined(separator: " / ")
        let hasExpiration = !expiration.isEmpty
        let hasCode = card.hasCode && canViewPassword

        let hasAfterHolder = brand != nil || hasNumber || hasExpiration || hasCode
        let hasAfterBrand = hasNumber || hasExpiration || hasCode
        let hasAfterNumber = hasExpiration || hasCode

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

                if hasNumber {
                    secretRow(
                        label: Text("Card Number", bundle: .module),
                        placeholder: card.maskedNumber ?? "••••",
                        field: .cardNumber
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
                    if hasCode { Divider() }
                }

                if hasCode {
                    secretRow(
                        label: Text("Security Code", bundle: .module),
                        placeholder: "•••",
                        field: .cardCode
                    )
                }
            }
        }
    }

    // MARK: - Identity Sections

    @ViewBuilder
    func identitySections(identity: IdentityDetailView) -> some View {
        let fullName = [identity.title, identity.firstName, identity.middleName, identity.lastName]
            .compactMap { $0?.isEmpty == false ? $0 : nil }
            .joined(separator: " ")

        let hasName = !fullName.isEmpty
        let hasUsername = identity.username?.isEmpty == false
        let hasCompany = identity.company?.isEmpty == false
        let hasEmail = identity.email?.isEmpty == false
        let hasPhone = identity.phone?.isEmpty == false

        if hasName || hasUsername || hasCompany || hasEmail || hasPhone {
            ConcentricRectangleCard {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                    if hasName {
                        CopyableFieldRow(
                            label: Text("Full Name", bundle: .module),
                            value: fullName,
                            onCopy: { copySecret(fullName) }
                        )
                    }
                    if let username = identity.username, !username.isEmpty {
                        if hasName { Divider() }
                        CopyableFieldRow(
                            label: Text("Username", bundle: .module),
                            value: username,
                            onCopy: { copySecret(username) }
                        )
                    }
                    if let company = identity.company, !company.isEmpty {
                        if hasName || hasUsername { Divider() }
                        CopyableFieldRow(
                            label: Text("Company", bundle: .module),
                            value: company,
                            onCopy: { copySecret(company) }
                        )
                    }
                    if let email = identity.email, !email.isEmpty {
                        if hasName || hasUsername || hasCompany { Divider() }
                        CopyableFieldRow(
                            label: Text("Email", bundle: .module),
                            value: email,
                            onCopy: { copySecret(email) }
                        )
                    }
                    if let phone = identity.phone, !phone.isEmpty {
                        if hasName || hasUsername || hasCompany || hasEmail { Divider() }
                        CopyableFieldRow(
                            label: Text("Phone", bundle: .module),
                            value: phone,
                            onCopy: { copySecret(phone) }
                        )
                    }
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

        let hasIDFields = identity.hasSSN || identity.hasPassportNumber || identity.hasLicenseNumber

        if hasIDFields {
            ConcentricRectangleCard {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                    if identity.hasSSN {
                        secretRow(
                            label: Text("Social Security Number", bundle: .module),
                            placeholder: "•••-••-••••",
                            field: .identitySSN
                        )
                    }
                    if identity.hasPassportNumber {
                        if identity.hasSSN {
                            Divider()
                        }
                        secretRow(
                            label: Text("Passport Number", bundle: .module),
                            placeholder: "••••••••",
                            field: .identityPassportNumber
                        )
                    }
                    if identity.hasLicenseNumber {
                        if identity.hasSSN || identity.hasPassportNumber {
                            Divider()
                        }
                        secretRow(
                            label: Text("License Number", bundle: .module),
                            placeholder: "••••••••",
                            field: .identityLicenseNumber
                        )
                    }
                }
            }
        }
    }

    // MARK: - SSH Key Section

    func sshKeySection(sshKey: SSHKeyDetailView) -> some View {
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
                    if sshKey.publicKey?.isEmpty == false { Divider() }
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

                if sshKey.hasPrivateKey {
                    if sshKey.publicKey?.isEmpty == false || sshKey.keyFingerprint?.isEmpty == false { Divider() }
                    secretRow(
                        label: Text("Private Key", bundle: .module),
                        placeholder: "••••••••••••••••",
                        field: .sshPrivateKey
                    )
                }
            }
        }
    }

    // MARK: - Notes Section (redacted until revealed or copied JIT)

    func notesSection() -> some View {
        let isRevealed = viewModel.isRevealed(.notes)
        let revealedText = viewModel.revealedValues[.notes]

        return ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                HStack {
                    Text("Notes", bundle: .module)
                        .font(VaultTokens.Typography.footnote.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .accessibilityAddTraits(.isHeader)

                    Spacer()

                    InlineCopyBadge(isPresented: $copiedNoteBadge, trigger: copiedNoteTrigger)

                    Button {
                        toggleReveal(.notes)
                    } label: {
                        Image(systemName: isRevealed ? "eye.slash" : "eye")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            #if os(macOS)
                            .frame(width: 24, height: 24)
                            .contentShape(Rectangle())
                            #else
                            .frame(
                                minWidth: VaultTokens.Spacing.minTouchTarget,
                                minHeight: VaultTokens.Spacing.minTouchTarget
                            )
                            .contentShape(Rectangle())
                            #endif
                    }
                    .buttonStyle(.plain)
                    #if os(macOS)
                    .help(
                        isRevealed
                            ? Text("Hide", bundle: .module)
                            : Text("Reveal", bundle: .module)
                    )
                    #endif
                    .accessibilityLabel(
                        isRevealed
                            ? Text("Hide", bundle: .module)
                            : Text("Reveal", bundle: .module)
                    )
                }

                if isRevealed, let revealedText {
                    Text(revealedText)
                        .font(VaultTokens.Typography.body)
                        .textSelection(.enabled)
                        .privacySensitive()
                        .frame(maxWidth: .infinity, alignment: .leading)
                } else {
                    Text("••••••••••••••••")
                        .font(VaultTokens.Typography.monospacedSecret)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .accessibilityLabel(Text("Hidden", bundle: .module))
                }
            }
            .contentShape(Rectangle())
            .onTapGesture {
                if isRevealed, let revealedText {
                    copySecret(revealedText)
                    copiedNoteTrigger &+= 1
                    copiedNoteBadge = true
                } else {
                    toggleReveal(.notes)
                }
            }
            .accessibilityAddTraits(.isButton)
            .accessibilityAction(named: Text("Copy", bundle: .module)) {
                Task { @MainActor in
                    if await copySecretFieldAsync(.notes) {
                        copiedNoteTrigger &+= 1
                        copiedNoteBadge = true
                    }
                }
            }
        }
    }

    // MARK: - Custom Fields, Attachments, History, Metadata

    func customFieldsSection(fields: [FieldDetailView], canViewPassword: Bool) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                Text("Custom Fields", bundle: .module)
                    .font(VaultTokens.Typography.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityAddTraits(.isHeader)

                ForEach(Array(fields.enumerated()), id: \.element.index) { offset, field in
                    if offset > 0 {
                        Divider()
                    }
                    let fieldName = field.name ?? ""

                    switch field.type {
                    case .hidden:
                        if field.hasHiddenValue && canViewPassword {
                            let kind = SecretFieldKind.customField(index: field.index)
                            secretRow(
                                label: fieldName.isEmpty ? Text("Hidden Field", bundle: .module) : Text(verbatim: fieldName),
                                placeholder: "••••••••",
                                field: kind
                            )
                        } else {
                            LabeledContent {
                                Text("••••••••")
                                    .font(VaultTokens.Typography.monospacedSecret)
                                    .foregroundStyle(.secondary)
                            } label: {
                                fieldName.isEmpty ? Text("Hidden Field", bundle: .module) : Text(verbatim: fieldName)
                            }
                        }
                    case .boolean:
                        let fieldValue = field.plainValue ?? ""
                        let isOn = fieldValue.lowercased() == "true"
                        LabeledContent {
                            Text(isOn ? "Yes" : "No", bundle: .module)
                                .foregroundStyle(.primary)
                        } label: {
                            Text(fieldName)
                                .foregroundStyle(.secondary)
                        }
                    case .text, .linked:
                        let fieldValue = field.plainValue ?? ""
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

    func attachmentsSection(
        attachments: [PlaintextAttachment],
        canEdit: Bool
    ) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                HStack(spacing: VaultTokens.Spacing.sm) {
                    Text("Attachments", bundle: .module)
                        .font(VaultTokens.Typography.footnote.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .accessibilityAddTraits(.isHeader)

                    Spacer()

                    if viewModel.isUploadingAttachment {
                        ProgressView()
                            .controlSize(.small)
                    } else if canEdit {
                        Button {
                            beginAddAttachment()
                        } label: {
                            Label {
                                Text("Add", bundle: .module)
                            } icon: {
                                Image(systemName: "plus")
                            }
                            .font(VaultTokens.Typography.footnote.weight(.medium))
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel(Text("Add Attachment", bundle: .module))
                    }
                }

                ForEach(Array(attachments.enumerated()), id: \.element.id) { index, attachment in
                    if index > 0 {
                        Divider()
                    }
                    HStack(spacing: VaultTokens.Spacing.sm) {
                        Image(systemName: "paperclip")
                            .foregroundStyle(.secondary)
                            .accessibilityHidden(true)

                        VStack(alignment: .leading, spacing: 2) {
                            Text(attachment.fileName)
                                .font(VaultTokens.Typography.body)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            if let sizeName = attachment.sizeName {
                                Text(sizeName)
                                    .font(VaultTokens.Typography.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }

                        Spacer(minLength: VaultTokens.Spacing.sm)

                        if viewModel.activeAttachmentID == attachment.id {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Button {
                                beginDownloadAttachment(attachment)
                            } label: {
                                Image(systemName: "arrow.down.circle")
                                    .foregroundStyle(Color.accentColor)
                            }
                            .buttonStyle(.borderless)
                            .disabled(viewModel.activeAttachmentID != nil || viewModel.isUploadingAttachment)
                            .help(Text("Download Attachment", bundle: .module))
                            .accessibilityLabel(Text("Download \(attachment.fileName)", bundle: .module))

                            if canEdit {
                                Button(role: .destructive) {
                                    attachmentPendingDeletion = attachment
                                } label: {
                                    Image(systemName: "trash")
                                        .foregroundStyle(VaultTokens.Colors.weak)
                                }
                                .buttonStyle(.borderless)
                                .disabled(viewModel.activeAttachmentID != nil || viewModel.isUploadingAttachment)
                                .help(Text("Delete Attachment", bundle: .module))
                                .accessibilityLabel(Text("Delete \(attachment.fileName)", bundle: .module))
                            }
                        }
                    }
                }
            }
        }
    }

    func passwordHistorySection(dates: [Date]) -> some View {
        ConcentricRectangleCard {
            DisclosureGroup(isExpanded: $showPasswordHistory) {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                    ForEach(Array(dates.enumerated()), id: \.offset) { index, date in
                        if index > 0 {
                            Divider()
                        }
                        let kind = SecretFieldKind.passwordHistory(index: index)
                        secretRow(
                            label: Text(date, style: .date),
                            placeholder: "••••••••••••",
                            field: kind
                        )
                    }
                }
                .padding(.top, VaultTokens.Spacing.sm)
            } label: {
                Text("Password History (\(dates.count))", bundle: .module)
                    .font(VaultTokens.Typography.subheadline.weight(.medium))
            }
        }
    }

    private func secretRow(
        label: Text,
        placeholder: String,
        field: SecretFieldKind
    ) -> some View {
        let isRevealed = viewModel.isRevealed(field)
        let displayed = viewModel.revealedValues[field] ?? placeholder
        return CopyableFieldRow(
            label: label,
            value: displayed,
            isSecret: true,
            isRevealed: isRevealed,
            requiresReprompt: viewModel.requiresReprompt,
            onCopyAsync: { await copySecretFieldAsync(field) },
            onToggleReveal: { toggleReveal(field) },
            onBeginHoverReveal: { beginHoverReveal(field) },
            onEndHoverReveal: { endHoverReveal(field) }
        )
    }

    func macItemInfoPopover(cipher: CipherDetailView) -> some View {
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
    private func itemInfoRows(cipher: CipherDetailView) -> some View {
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
}

/// Live TOTP row driven by epoch-aligned `TimelineView` so countdowns stay clock-synchronized
/// with `CodesScreen` (§0, §5.8, §9.4).
struct DetailLiveTOTPRow: View {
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
                    isHovering ? VaultTokens.Colors.subtleFill.opacity(0.65) : Color.clear,
                    in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                )
                .contentShape(Rectangle())
                .onHover { hovering in
                    isHovering = hovering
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
