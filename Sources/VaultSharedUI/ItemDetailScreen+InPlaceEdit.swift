import SwiftUI
import VaultCoreAPI
import VaultDesignSystem
import VaultGenerators
import VaultProtocol
import VaultViewModels

extension ItemDetailScreen {
    // MARK: - macOS In-Place Editing (§0, §7.4)

    func inPlaceEditScrollView(for cipher: CipherDetailView) -> some View {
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
                                            .privacySensitive()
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
                                        .privacySensitive()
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
                                        .privacySensitive()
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
                                        .privacySensitive()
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
                                        .privacySensitive()
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("Passport Number", bundle: .module)) {
                                    TextField("", text: $draftIdentityPassport)
                                        .accessibilityLabel(Text("Passport Number", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .font(VaultTokens.Typography.monospacedSecret)
                                        .privacySensitive()
                                        .onSubmit { saveInPlaceEdit(original: cipher) }
                                }
                                Divider()
                                inPlaceRow(label: Text("License Number", bundle: .module)) {
                                    TextField("", text: $draftIdentityLicense)
                                        .accessibilityLabel(Text("License Number", bundle: .module))
                                        .textFieldStyle(.roundedBorder)
                                        .font(VaultTokens.Typography.monospacedSecret)
                                        .privacySensitive()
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
                                        .privacySensitive()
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
                                .privacySensitive()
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
                            cancelInPlaceEdit()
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

    func beginEditingFlow() {
        guard !isLoadingEditDraft else { return }
        isLoadingEditDraft = true
        let targetAccountID = accountID
        let targetCipherID = cipherID
        Task {
            defer { isLoadingEditDraft = false }
            do {
                let draft = try await viewModel.loadEditDraft()
                guard accountID == targetAccountID, cipherID == targetCipherID else { return }
                if onSaveInPlace != nil {
                    startInPlaceEdit(from: draft)
                } else {
                    onEdit(draft)
                }
            } catch {
                guard accountID == targetAccountID, cipherID == targetCipherID else { return }
                showToast(error.localizedDescription)
            }
        }
    }

    private func startInPlaceEdit(from draft: CipherEditDraft) {
        showItemInfoPopover = false
        inPlaceError = nil
        activeEditDraft = draft
        draftName = draft.name
        draftUsername = draft.login?.username ?? ""
        draftPassword = draft.login?.password.stringValue ?? ""
        draftTOTP = draft.login?.totp.stringValue ?? ""
        let existingURIs = draft.login?.uris.map { DraftURIEntry(uri: $0.uri, match: $0.match) } ?? []
        draftURIs = existingURIs.isEmpty ? [DraftURIEntry()] : existingURIs
        draftNotes = draft.notes.stringValue
        draftCardholder = draft.card?.cardholderName ?? ""
        draftCardBrand = draft.card?.brand ?? ""
        draftCardNumber = draft.card?.number ?? ""
        draftCardExpMonth = draft.card?.expMonth ?? ""
        draftCardExpYear = draft.card?.expYear ?? ""
        draftCardCode = draft.card?.code.stringValue ?? ""
        draftIdentityTitle = draft.identity?.title ?? ""
        draftIdentityFirstName = draft.identity?.firstName ?? ""
        draftIdentityMiddleName = draft.identity?.middleName ?? ""
        draftIdentityLastName = draft.identity?.lastName ?? ""
        draftIdentityUsername = draft.identity?.username ?? ""
        draftIdentityEmail = draft.identity?.email ?? ""
        draftIdentityPhone = draft.identity?.phone ?? ""
        draftIdentityCompany = draft.identity?.company ?? ""
        draftIdentityAddress1 = draft.identity?.address1 ?? ""
        draftIdentityAddress2 = draft.identity?.address2 ?? ""
        draftIdentityAddress3 = draft.identity?.address3 ?? ""
        draftIdentityCity = draft.identity?.city ?? ""
        draftIdentityState = draft.identity?.state ?? ""
        draftIdentityPostalCode = draft.identity?.postalCode ?? ""
        draftIdentityCountry = draft.identity?.country ?? ""
        draftIdentitySSN = draft.identity?.ssn ?? ""
        draftIdentityPassport = draft.identity?.passportNumber ?? ""
        draftIdentityLicense = draft.identity?.licenseNumber ?? ""
        draftSSHPublicKey = draft.sshKey?.publicKey ?? ""
        draftSSHPrivateKey = draft.sshKey?.privateKey.stringValue ?? ""
        draftSSHFingerprint = draft.sshKey?.keyFingerprint ?? ""
        draftFolderID = draft.folderID
        draftFavorite = draft.favorite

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

    func cancelInPlaceEdit() {
        inPlaceError = nil
        activeEditDraft = nil
        draftPassword = ""
        draftTOTP = ""
        draftNotes = ""
        draftCardNumber = ""
        draftCardCode = ""
        draftIdentitySSN = ""
        draftIdentityPassport = ""
        draftIdentityLicense = ""
        draftSSHPrivateKey = ""
        if isEditingInPlace {
            withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.24)) {
                isEditingInPlace = false
            }
        }
    }

    func saveInPlaceEdit(original: CipherDetailView) {
        guard let onSaveInPlace, !isSavingInPlace else { return }
        let trimmedName = draftName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else {
            inPlaceError = VaultSharedStrings.localized("Item name is required.", locale: locale)
            return
        }

        let sourceDraft = activeEditDraft
        let canView = sourceDraft?.viewPassword ?? original.viewPassword
        func patchOf(_ raw: String?) -> SecretPatch<String> {
            guard let raw, !raw.isEmpty else { return .clear }
            return .replace(raw)
        }

        var patch = CipherPatch(
            cipherID: original.id,
            name: trimmedName,
            folderID: patchOf(draftFolderID),
            favorite: draftFavorite,
            notes: patchOf(draftNotes.isEmpty ? nil : draftNotes)
        )

        switch original.type {
        case .login:
            let passwordRedacted = (sourceDraft?.login?.password.isRedacted ?? false) || !canView
            let totpRedacted = (sourceDraft?.login?.totp.isRedacted ?? false) || !canView
            let trimmedTOTP = draftTOTP.trimmingCharacters(in: .whitespacesAndNewlines)
            if !totpRedacted && !trimmedTOTP.isEmpty {
                do {
                    _ = try TOTP.parse(trimmedTOTP)
                } catch {
                    inPlaceError = error.localizedDescription
                    return
                }
            }
            patch.login = LoginPatch(
                username: patchOf(trimmedOrNil(draftUsername)),
                password: passwordRedacted ? .unchanged : patchOf(draftPassword.isEmpty ? nil : draftPassword),
                totp: totpRedacted ? .unchanged : patchOf(trimmedTOTP.isEmpty ? nil : trimmedTOTP),
                uris: draftURIs.compactMap { entry -> PlaintextUri? in
                    let trimmed = entry.uri.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !trimmed.isEmpty else { return nil }
                    return PlaintextUri(uri: trimmed, match: entry.match)
                }
            )

        case .card:
            let codeRedacted = (sourceDraft?.card?.code.isRedacted ?? false) || !canView
            patch.card = CardPatch(
                cardholderName: patchOf(trimmedOrNil(draftCardholder)),
                brand: patchOf(trimmedOrNil(draftCardBrand)),
                number: patchOf(trimmedOrNil(draftCardNumber)),
                expMonth: patchOf(trimmedOrNil(draftCardExpMonth)),
                expYear: patchOf(trimmedOrNil(draftCardExpYear)),
                code: codeRedacted ? .unchanged : patchOf(trimmedOrNil(draftCardCode))
            )

        case .identity:
            patch.identity = IdentityPatch(
                title: patchOf(trimmedOrNil(draftIdentityTitle)),
                firstName: patchOf(trimmedOrNil(draftIdentityFirstName)),
                middleName: patchOf(trimmedOrNil(draftIdentityMiddleName)),
                lastName: patchOf(trimmedOrNil(draftIdentityLastName)),
                address1: patchOf(trimmedOrNil(draftIdentityAddress1)),
                address2: patchOf(trimmedOrNil(draftIdentityAddress2)),
                address3: patchOf(trimmedOrNil(draftIdentityAddress3)),
                city: patchOf(trimmedOrNil(draftIdentityCity)),
                state: patchOf(trimmedOrNil(draftIdentityState)),
                postalCode: patchOf(trimmedOrNil(draftIdentityPostalCode)),
                country: patchOf(trimmedOrNil(draftIdentityCountry)),
                company: patchOf(trimmedOrNil(draftIdentityCompany)),
                email: patchOf(trimmedOrNil(draftIdentityEmail)),
                phone: patchOf(trimmedOrNil(draftIdentityPhone)),
                ssn: patchOf(trimmedOrNil(draftIdentitySSN)),
                username: patchOf(trimmedOrNil(draftIdentityUsername)),
                passportNumber: patchOf(trimmedOrNil(draftIdentityPassport)),
                licenseNumber: patchOf(trimmedOrNil(draftIdentityLicense))
            )

        case .sshKey:
            let ssh = PlaintextSshKey(
                privateKey: trimmedOrNil(draftSSHPrivateKey),
                publicKey: trimmedOrNil(draftSSHPublicKey),
                keyFingerprint: trimmedOrNil(draftSSHFingerprint)
            )
            guard ssh.isComplete else {
                inPlaceError = VaultSharedStrings.localized("Public key, private key, and fingerprint are required.", locale: locale)
                return
            }
            patch.sshKey = SSHKeyPatch(
                privateKey: patchOf(ssh.privateKey),
                publicKey: patchOf(ssh.publicKey),
                keyFingerprint: patchOf(ssh.keyFingerprint)
            )

        case .secureNote:
            break
        }

        isSavingInPlace = true
        inPlaceError = nil
        let targetAccountID = accountID
        let targetCipherID = original.id
        Task {
            defer { isSavingInPlace = false }
            do {
                try await onSaveInPlace(patch)
                guard accountID == targetAccountID, cipherID == targetCipherID else {
                    return
                }
                await viewModel.load(accountID: targetAccountID, cipherID: targetCipherID)
                cancelInPlaceEdit()
            } catch {
                guard accountID == targetAccountID, cipherID == targetCipherID else {
                    return
                }
                inPlaceError = error.localizedDescription
            }
        }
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
