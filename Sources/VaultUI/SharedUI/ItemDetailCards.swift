import SwiftUI
import VaultBase
import VaultCore

enum DetailSecretFieldKind: Hashable {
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

/// Reusable field entry rendered inside a `DividedDetailCard` with automatic inset inter-row dividers.
@MainActor
struct DetailCardRow: Identifiable {
    let id: String
    let dividerInset: CGFloat
    let content: AnyView

    init<V: View>(id: String, dividerInset: CGFloat = 16, @ViewBuilder content: () -> V) {
        self.id = id
        self.dividerInset = dividerInset
        self.content = AnyView(content())
    }
}

struct DividedDetailCard: View {
    @Environment(\.colorSchemeContrast) private var contrast
    let rows: [DetailCardRow]

    var body: some View {
        if !rows.isEmpty {
            let shape = RoundedRectangle(cornerRadius: VaultTokens.detailCardCornerRadius, style: .continuous)
            VStack(alignment: .leading, spacing: 0) {
                ForEach(Array(rows.enumerated()), id: \.element.id) { idx, row in
                    if idx > 0 {
                        #if os(macOS)
                        Divider().padding(.horizontal, row.dividerInset)
                        #else
                        Divider().padding(.leading, row.dividerInset).padding(.trailing, 16)
                        #endif
                    }
                    row.content
                }
            }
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
            .clipShape(shape)
        }
    }
}

@MainActor
struct DetailRowActions {
    let isRevealed: (DetailSecretFieldKind) -> Bool
    let copy: (_ value: String, _ label: String, _ isSensitive: Bool, _ showToast: Bool) -> Void
    let toggleReveal: (DetailSecretFieldKind) -> Void
    var defaultDisableMacHoverReveal: Bool = false

    func secretRow(
        label: Text,
        copyLabel: String,
        value: String,
        field: DetailSecretFieldKind,
        maskedDisplayOverride: String? = nil,
        maskedDisplayText: Text? = nil,
        disableMacHoverReveal: Bool = false,
        allowsMultiline: Bool = false
    ) -> some View {
        CopyableFieldRow(
            label: label,
            value: value,
            isSecret: true,
            isRevealed: isRevealed(field),
            monospaced: true,
            allowsMultiline: allowsMultiline,
            maskedDisplayOverride: maskedDisplayOverride,
            maskedDisplayText: maskedDisplayText,
            disableMacHoverReveal: disableMacHoverReveal || defaultDisableMacHoverReveal,
            onCopy: { copy(value, copyLabel, true, false) },
            onToggleReveal: { toggleReveal(field) }
        )
    }

    func plainRow(
        label: Text,
        copyLabel: String,
        value: String,
        monospaced: Bool = false,
        allowsMultiline: Bool = false
    ) -> some View {
        CopyableFieldRow(
            label: label,
            value: value,
            monospaced: monospaced,
            allowsMultiline: allowsMultiline,
            onCopy: { copy(value, copyLabel, false, false) }
        )
    }
}

// MARK: - Per-Type Detail Cards

struct LoginDetailCards: View {
    @Environment(\.openURL) private var openURL
    @Environment(\.scenePhase) private var scenePhase
    @State private var isHoveringTOTP = false

    let login: PlaintextLogin
    let cipher: PlaintextCipher
    let currentTOTP: TOTPCodeSnapshot?
    let actions: DetailRowActions
    @Binding var showPasswordHistory: Bool
    @Binding var passkeyPendingDeletion: PlaintextPasskey?
    @Binding var totpCopied: Bool
    @Binding var totpCopyTrigger: Int

    var body: some View {
        DividedDetailCard(rows: primaryRows)

        #if !os(macOS)
        if !iosLinksAndPasskeyRows.isEmpty {
            DividedDetailCard(rows: iosLinksAndPasskeyRows)
        }
        #endif

        if !cipher.passwordHistory.isEmpty {
            passwordHistoryCard
        }
    }

    private var primaryRows: [DetailCardRow] {
        var rows: [DetailCardRow] = []
        if let username = login.username, !username.isEmpty {
            rows.append(DetailCardRow(id: "username") {
                actions.plainRow(
                    label: Text("Username", bundle: .module),
                    copyLabel: String(localized: "Username", bundle: .module),
                    value: username
                )
            })
        }
        if let password = login.password, !password.isEmpty {
            rows.append(DetailCardRow(id: "password") {
                actions.secretRow(
                    label: Text("Password", bundle: .module),
                    copyLabel: String(localized: "Password", bundle: .module),
                    value: password,
                    field: .password
                )
            })
        }
        if let totp = currentTOTP, totp.code != nil {
            rows.append(DetailCardRow(id: "totp") { totpRow(snapshot: totp) })
        }

        #if os(macOS)
        // On macOS, Passkeys and Websites sit inside the SAME primary card (`Mac-Vault.dc.html:52-82`).
        for (idx, pk) in login.passkeys.enumerated() {
            let primaryTitle = Self.passkeyPrimaryTitle(pk)
            rows.append(DetailCardRow(id: "pk-\(idx)") {
                HStack(spacing: 12) {
                    Text("Passkey", bundle: .module)
                        .font(VaultTokens.Typography.macBody)
                        .foregroundStyle(.secondary)
                        .frame(width: 88, alignment: .leading)
                    VStack(alignment: .leading, spacing: 2) {
                        if let primaryTitle {
                            Text(primaryTitle)
                                .font(VaultTokens.Typography.macBody)
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            Self.passkeyCreatedText(pk.creationDate)
                                .font(VaultTokens.Typography.macFootnote)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        } else {
                            Self.passkeyCreatedText(pk.creationDate)
                                .font(VaultTokens.Typography.macBody)
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                        }
                    }
                    Spacer(minLength: 0)
                    if cipher.deletedDate == nil {
                        Button(role: .destructive) {
                            passkeyPendingDeletion = pk
                        } label: {
                            Image(systemName: "trash")
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                                .frame(width: 28, height: 28)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .help(Text("Remove Passkey", bundle: .module))
                        .accessibilityLabel(Text("Remove Passkey", bundle: .module))
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, primaryTitle == nil ? 0 : 6)
                .frame(minHeight: 44)
                .contextMenu {
                    if cipher.deletedDate == nil {
                        Button(role: .destructive) { passkeyPendingDeletion = pk } label: {
                            Label { Text("Remove Passkey", bundle: .module) } icon: { Image(systemName: "trash") }
                        }
                    }
                }
            })
        }
        for (idx, entry) in login.uris.enumerated() {
            let host = Self.displayHost(from: entry.uri)
            rows.append(DetailCardRow(id: "uri-\(idx)") {
                HStack(spacing: 12) {
                    Text("Website", bundle: .module)
                        .font(VaultTokens.Typography.macBody)
                        .foregroundStyle(.secondary)
                        .frame(width: 88, alignment: .leading)
                    if let url = Self.normalizedURL(from: entry.uri) {
                        Link(destination: url) {
                            HStack(spacing: 4) {
                                Text(host)
                                    .font(VaultTokens.Typography.macBody)
                                    .lineLimit(1)
                                Image(systemName: "arrow.up.right")
                                    .font(.system(size: 10, weight: .semibold))
                            }
                        }
                    } else {
                        Text(host)
                            .font(VaultTokens.Typography.macBody)
                            .lineLimit(1)
                    }
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 44)
                .contextMenu {
                    Button {
                        actions.copy(entry.uri, String(localized: "Website", bundle: .module), false, true)
                    } label: {
                        Label { Text("Copy Website", bundle: .module) } icon: { Image(systemName: "doc.on.doc") }
                    }
                }
            })
        }
        #endif

        return rows
    }

    #if !os(macOS)
    /// On iPhone & iPad, Websites and Passkeys share ONE grouped card (`iPhone-Item.dc.html:69-79`, `iPad-Vault.dc.html:145-160`).
    private var iosLinksAndPasskeyRows: [DetailCardRow] {
        var rows: [DetailCardRow] = []
        for (idx, entry) in login.uris.enumerated() {
            let host = Self.displayHost(from: entry.uri)
            rows.append(DetailCardRow(id: "uri-\(idx)", dividerInset: 58) {
                Button {
                    if let url = Self.normalizedURL(from: entry.uri) {
                        openURL(url)
                    } else {
                        actions.copy(entry.uri, String(localized: "Website", bundle: .module), false, true)
                    }
                } label: {
                    HStack(spacing: 12) {
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(VaultTokens.Colors.subtleFill)
                            .frame(width: 30, height: 30)
                            .overlay {
                                Image(systemName: "globe")
                                    .font(.system(size: 15, weight: .medium))
                                    .foregroundStyle(Color.accentColor)
                            }
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Website", bundle: .module)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                            Text(host)
                                .font(.body)
                                .foregroundStyle(Color.accentColor)
                                .lineLimit(1)
                                .truncationMode(.tail)
                        }
                        Spacer(minLength: 0)
                        Image(systemName: "arrow.up.right.square")
                            .font(.subheadline)
                            .foregroundStyle(.tertiary)
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .frame(minHeight: 60)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .contextMenu {
                    Button {
                        actions.copy(entry.uri, String(localized: "Website", bundle: .module), false, true)
                    } label: {
                        Label { Text("Copy Website", bundle: .module) } icon: { Image(systemName: "doc.on.doc") }
                    }
                }
            })
        }

        for (idx, pk) in login.passkeys.enumerated() {
            let primaryTitle = Self.passkeyPrimaryTitle(pk)
            rows.append(DetailCardRow(id: "pk-\(idx)", dividerInset: 58) {
                HStack(spacing: 12) {
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(VaultTokens.Colors.subtleFill)
                        .frame(width: 30, height: 30)
                        .overlay {
                            Image(systemName: "person.badge.key.fill")
                                .font(.system(size: 15, weight: .medium))
                                .foregroundStyle(Color.accentColor)
                        }
                    VStack(alignment: .leading, spacing: 2) {
                        if let primaryTitle {
                            Text(primaryTitle)
                                .font(.body)
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                        } else {
                            Text("Passkey", bundle: .module)
                                .font(.body)
                                .foregroundStyle(.primary)
                        }
                        Self.passkeyCreatedText(pk.creationDate)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    Spacer(minLength: 0)
                    if cipher.deletedDate == nil {
                        Button(role: .destructive) {
                            passkeyPendingDeletion = pk
                        } label: {
                            Image(systemName: "trash")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                                .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(Text("Remove Passkey", bundle: .module))
                    }
                }
                .padding(.leading, 16)
                .padding(.trailing, cipher.deletedDate == nil ? 6 : 16)
                .padding(.vertical, 8)
                .frame(minHeight: 60)
                .contextMenu {
                    if cipher.deletedDate == nil {
                        Button(role: .destructive) { passkeyPendingDeletion = pk } label: {
                            Label { Text("Remove Passkey", bundle: .module) } icon: { Image(systemName: "trash") }
                        }
                    }
                }
            })
        }
        return rows
    }
    #endif

    private var passwordHistoryCard: some View {
        ConcentricRectangleCard(cornerRadius: VaultTokens.detailCardCornerRadius, padding: 14) {
            DisclosureGroup(isExpanded: $showPasswordHistory) {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(cipher.passwordHistory.enumerated()), id: \.offset) { idx, entry in
                        if idx > 0 { Divider().padding(.horizontal, 16) }
                        actions.secretRow(
                            label: Text(entry.lastUsedDate, format: .dateTime.year().month().day()),
                            copyLabel: String(localized: "Previous Password", bundle: .module),
                            value: entry.password,
                            field: .passwordHistory(index: idx)
                        )
                    }
                }
                .padding(.top, 6)
            } label: {
                Text("Password History (\(cipher.passwordHistory.count))", bundle: .module)
                    #if os(macOS)
                    .font(VaultTokens.Typography.macBody)
                    #else
                    .font(.subheadline)
                    #endif
                    .foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private func totpRow(snapshot: TOTPCodeSnapshot) -> some View {
        if scenePhase == .active {
            TimelineView(.periodic(from: TOTPRemainingTime.wholeSecondAnchor(), by: 1.0)) { ctx in
                totpRowContent(snapshot: snapshot, at: ctx.date)
            }
        } else {
            totpRowContent(snapshot: snapshot, at: Date())
        }
    }

    private func totpRowContent(snapshot: TOTPCodeSnapshot, at date: Date) -> some View {
        let period = Double(max(1, snapshot.period))
        let remaining = TOTPRemainingTime.secondsRemaining(for: snapshot, at: date)
        let wholeSeconds = TOTPRemainingTime.wholeSecondsRemaining(for: snapshot, at: date)

        return Button {
            guard let code = snapshot.code else { return }
            actions.copy(code, String(localized: "Verification Code", bundle: .module), true, false)
            totpCopyTrigger &+= 1
            totpCopied = true
        } label: {
            #if os(macOS)
            HStack(spacing: 12) {
                Text("Verification Code", bundle: .module)
                    .font(VaultTokens.Typography.macBody)
                    .foregroundStyle(.secondary)
                    .frame(width: 88, alignment: .leading)

                TOTPLiveCodeDisplay(
                    code: snapshot.code ?? "------",
                    remainingSeconds: remaining,
                    period: period,
                    font: .system(size: 18, weight: .semibold, design: .monospaced),
                    showsRing: false
                )

                Spacer(minLength: 0)

                if totpCopied {
                    InlineCopyBadge(isPresented: $totpCopied, trigger: totpCopyTrigger)
                } else if isHoveringTOTP {
                    HStack(spacing: 4) {
                        Image(systemName: "doc.on.doc").font(.system(size: 11))
                        Text("Copy", bundle: .module).font(.system(size: 12))
                    }
                    .foregroundStyle(.secondary)
                    .fixedSize()
                }
            }
            .padding(.horizontal, 16)
            .frame(minHeight: 46)
            .overlay(alignment: .bottom) {
                OTPProgressBar(secondsRemaining: remaining, period: period)
                    .padding(.horizontal, 16)
            }
            .background(isHoveringTOTP ? Color.primary.opacity(0.045) : Color.clear)
            .contentShape(Rectangle())
            #else
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Verification Code", bundle: .module)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    TOTPLiveCodeDisplay(
                        code: snapshot.code ?? "------",
                        remainingSeconds: remaining,
                        period: period,
                        font: .system(size: 26, weight: .semibold, design: .monospaced),
                        showsRing: false
                    )
                }
                Spacer(minLength: 0)
                InlineCopyBadge(isPresented: $totpCopied, trigger: totpCopyTrigger)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .frame(minHeight: 76)
            .overlay(alignment: .bottom) {
                OTPProgressBar(secondsRemaining: remaining, period: period)
            }
            .contentShape(Rectangle())
            #endif
        }
        .buttonStyle(.plain)
        .accessibilityLabel(
            Text("Copy verification code \(snapshot.code ?? ""), \(wholeSeconds) seconds remaining", bundle: .module)
        )
        #if os(macOS)
        .onHover { hovering in
            withAnimation(.easeInOut(duration: 0.12)) { isHoveringTOTP = hovering }
        }
        #endif
        .sensoryFeedback(.impact(weight: .light), trigger: totpCopyTrigger)
    }

    static func displayHost(from raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return raw }
        return trimmed
            .replacingOccurrences(of: "https://", with: "")
            .replacingOccurrences(of: "http://", with: "")
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    }

    static func normalizedURL(from raw: String) -> URL? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("//") else { return nil }
        let candidate = (URL(string: trimmed)?.scheme != nil) ? URL(string: trimmed) : URL(string: "https://\(trimmed)")
        guard let url = candidate, let scheme = url.scheme?.lowercased(),
              (scheme == "http" || scheme == "https"), let host = url.host, !host.isEmpty else { return nil }
        return url
    }

    static func passkeyPrimaryTitle(_ pk: PlaintextPasskey) -> String? {
        let user = [pk.userName, pk.userDisplayName]
            .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
            .first { !$0.isEmpty }
        let rp = [pk.rpName, pk.rpID]
            .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
            .first { !$0.isEmpty }
        switch (user, rp) {
        case let (u?, r?): return "\(u) · \(r)"
        case let (u?, nil): return u
        case let (nil, r?): return r
        case (nil, nil): return nil
        }
    }

    static func passkeyCreatedText(_ date: Date?) -> Text {
        guard let date else { return Text("Passkey", bundle: .module) }
        let formatted = date.formatted(date: .abbreviated, time: .shortened)
        return Text("Created \(formatted)", bundle: .module)
    }
}

struct CardDetailCard: View {
    let card: PlaintextCard
    let actions: DetailRowActions

    var body: some View {
        DividedDetailCard(rows: rows)
    }

    private var rows: [DetailCardRow] {
        var list: [DetailCardRow] = []
        if let holder = card.cardholderName, !holder.isEmpty {
            list.append(DetailCardRow(id: "holder") {
                actions.plainRow(label: Text("Cardholder Name", bundle: .module), copyLabel: String(localized: "Cardholder Name", bundle: .module), value: holder)
            })
        }
        if let number = card.number, !number.isEmpty {
            let digits = number.filter(\.isNumber)
            let tail = digits.count >= 4 ? "•••• •••• •••• \(digits.suffix(4))" : nil
            list.append(DetailCardRow(id: "number") {
                actions.secretRow(
                    label: Text("Card Number", bundle: .module),
                    copyLabel: String(localized: "Card Number", bundle: .module),
                    value: number,
                    field: .cardNumber,
                    maskedDisplayOverride: tail
                )
            })
        }
        let exp = [card.expMonth, card.expYear].compactMap { $0?.isEmpty == false ? $0 : nil }.joined(separator: " / ")
        if !exp.isEmpty {
            list.append(DetailCardRow(id: "exp") {
                actions.plainRow(label: Text("Expiration", bundle: .module), copyLabel: String(localized: "Expiration", bundle: .module), value: exp, monospaced: true)
            })
        }
        if let code = card.code, !code.isEmpty {
            list.append(DetailCardRow(id: "code") {
                actions.secretRow(
                    label: Text("Security Code", bundle: .module),
                    copyLabel: String(localized: "Security Code", bundle: .module),
                    value: code,
                    field: .cardCode,
                    maskedDisplayOverride: String(repeating: "•", count: max(3, min(4, code.count)))
                )
            })
        }
        if let brand = card.brand, !brand.isEmpty {
            list.append(DetailCardRow(id: "brand") {
                actions.plainRow(label: Text("Brand", bundle: .module), copyLabel: String(localized: "Brand", bundle: .module), value: brand)
            })
        }
        return list
    }
}

struct IdentityDetailCard: View {
    let identity: PlaintextIdentity
    let actions: DetailRowActions

    var body: some View {
        DividedDetailCard(rows: rows)
    }

    private var rows: [DetailCardRow] {
        let fullName = [identity.title, identity.firstName, identity.middleName, identity.lastName]
            .compactMap { $0?.isEmpty == false ? $0 : nil }.joined(separator: " ")
        let address = [identity.address1, identity.address2, identity.address3, identity.city, identity.state, identity.postalCode]
            .compactMap { $0?.isEmpty == false ? $0 : nil }.joined(separator: ", ")

        let plainSpecs: [(String, String, String?)] = [
            ("name", "Name", fullName.isEmpty ? nil : fullName),
            ("username", "Username", identity.username),
            ("company", "Company", identity.company),
            ("email", "Email", identity.email),
            ("phone", "Phone", identity.phone),
            ("address", "Address", address.isEmpty ? nil : address),
            ("country", "Country", identity.country),
        ]

        var list: [DetailCardRow] = []
        for (id, key, val) in plainSpecs {
            if let val, !val.isEmpty {
                list.append(DetailCardRow(id: id) {
                    actions.plainRow(
                        label: Text(LocalizedStringKey(key), bundle: .module),
                        copyLabel: Bundle.module.localizedString(forKey: key, value: key, table: nil),
                        value: val,
                        allowsMultiline: id == "address"
                    )
                })
            }
        }
        if let ssn = identity.ssn, !ssn.isEmpty {
            let masked = ssn.count > 2 ? String(repeating: "•", count: max(4, ssn.count - 2)) + ssn.suffix(2) : nil
            list.append(DetailCardRow(id: "ssn") {
                actions.secretRow(label: Text("SSN", bundle: .module), copyLabel: String(localized: "SSN", bundle: .module), value: ssn, field: .identitySSN, maskedDisplayOverride: masked)
            })
        }
        if let passport = identity.passportNumber, !passport.isEmpty {
            let masked = passport.count > 2 ? String(repeating: "•", count: max(4, passport.count - 2)) + passport.suffix(2) : nil
            list.append(DetailCardRow(id: "passport") {
                actions.secretRow(label: Text("Passport Number", bundle: .module), copyLabel: String(localized: "Passport Number", bundle: .module), value: passport, field: .identityPassportNumber, maskedDisplayOverride: masked)
            })
        }
        if let license = identity.licenseNumber, !license.isEmpty {
            let masked = license.count > 2 ? String(repeating: "•", count: max(4, license.count - 2)) + license.suffix(2) : nil
            list.append(DetailCardRow(id: "license") {
                actions.secretRow(label: Text("License Number", bundle: .module), copyLabel: String(localized: "License Number", bundle: .module), value: license, field: .identityLicenseNumber, maskedDisplayOverride: masked)
            })
        }
        return list
    }
}

struct SSHKeyDetailCard: View {
    let ssh: PlaintextSshKey
    let actions: DetailRowActions

    var body: some View {
        DividedDetailCard(rows: rows)
    }

    private var rows: [DetailCardRow] {
        var list: [DetailCardRow] = []
        if let pub = ssh.publicKey, !pub.isEmpty {
            list.append(DetailCardRow(id: "pub") {
                actions.plainRow(
                    label: Text("Public Key", bundle: .module),
                    copyLabel: String(localized: "Public Key", bundle: .module),
                    value: pub,
                    monospaced: true,
                    allowsMultiline: true
                )
            })
        }
        if let fp = ssh.keyFingerprint, !fp.isEmpty {
            list.append(DetailCardRow(id: "fp") {
                actions.plainRow(
                    label: Text("Fingerprint", bundle: .module),
                    copyLabel: String(localized: "Fingerprint", bundle: .module),
                    value: fp,
                    monospaced: true,
                    allowsMultiline: true
                )
            })
        }
        if let priv = ssh.privateKey, !priv.isEmpty {
            list.append(DetailCardRow(id: "priv") {
                #if os(macOS)
                actions.secretRow(
                    label: Text("Private Key", bundle: .module),
                    copyLabel: String(localized: "Private Key", bundle: .module),
                    value: priv,
                    field: .sshPrivateKey,
                    maskedDisplayText: Text("Hidden — click to view or copy", bundle: .module),
                    disableMacHoverReveal: true,
                    allowsMultiline: true
                )
                #else
                actions.secretRow(
                    label: Text("Private Key", bundle: .module),
                    copyLabel: String(localized: "Private Key", bundle: .module),
                    value: priv,
                    field: .sshPrivateKey,
                    allowsMultiline: true
                )
                #endif
            })
        }
        return list
    }
}
