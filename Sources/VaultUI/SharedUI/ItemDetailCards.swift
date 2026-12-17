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

/// Reusable field entry rendered inside a `ConcentricRectangleCard` with automatic inter-row dividers
/// (guaranteeing no orphan leading divider when optional fields are absent).
@MainActor
struct DetailCardRow: Identifiable {
    let id: String
    let content: AnyView

    init<V: View>(id: String, @ViewBuilder content: () -> V) {
        self.id = id
        self.content = AnyView(content())
    }
}

struct DividedDetailCard: View {
    let rows: [DetailCardRow]

    var body: some View {
        if !rows.isEmpty {
            ConcentricRectangleCard {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(Array(rows.enumerated()), id: \.element.id) { idx, row in
                        if idx > 0 { Divider() }
                        row.content
                    }
                }
            }
        }
    }
}

@MainActor
struct DetailRowActions {
    let isRevealed: (DetailSecretFieldKind) -> Bool
    let copy: (_ value: String, _ label: String, _ isSensitive: Bool, _ showToast: Bool) -> Void
    let toggleReveal: (DetailSecretFieldKind) -> Void
    let beginHoverReveal: (DetailSecretFieldKind) -> Void
    let endHoverReveal: (DetailSecretFieldKind) -> Void

    func secretRow(label: Text, copyLabel: String, value: String, field: DetailSecretFieldKind) -> some View {
        CopyableFieldRow(
            label: label,
            value: value,
            isSecret: true,
            isRevealed: isRevealed(field),
            monospaced: true,
            onCopy: { copy(value, copyLabel, true, false) },
            onToggleReveal: { toggleReveal(field) },
            onBeginHoverReveal: { beginHoverReveal(field) },
            onEndHoverReveal: { endHoverReveal(field) }
        )
    }

    func plainRow(label: Text, copyLabel: String, value: String, monospaced: Bool = false) -> some View {
        CopyableFieldRow(
            label: label,
            value: value,
            monospaced: monospaced,
            onCopy: { copy(value, copyLabel, false, false) }
        )
    }
}

// MARK: - Per-Type Detail Cards

struct LoginDetailCards: View {
    @Environment(\.openURL) private var openURL
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var isHoveringTOTP = false

    let login: PlaintextLogin
    let cipher: PlaintextCipher
    let currentTOTP: TOTPCodeSnapshot?
    let actions: DetailRowActions
    @Binding var showPasswordHistory: Bool
    @Binding var passkeyPendingDeletion: PlaintextPasskey?
    @Binding var totpCopied: Bool
    @Binding var totpCopyTrigger: Int

    private var iconTarget: CGFloat {
        #if os(macOS)
        28
        #else
        VaultTokens.Spacing.minTouchTarget
        #endif
    }

    var body: some View {
        DividedDetailCard(rows: primaryRows)

        if !login.uris.isEmpty {
            ConcentricRectangleCard {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                    Text("Websites", bundle: .module).font(VaultTokens.Typography.caption).foregroundStyle(.secondary)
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
                            if let url = Self.normalizedURL(from: entry.uri) {
                                Button { openURL(url) } label: {
                                    Image(systemName: "arrow.up.right.square")
                                        .frame(minWidth: iconTarget, minHeight: iconTarget)
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.borderless)
                                .foregroundStyle(.secondary)
                                .accessibilityLabel(Text("Open website", bundle: .module))
                                #if os(macOS)
                                .help(Text("Open website", bundle: .module))
                                #endif
                            }
                            Button {
                                actions.copy(entry.uri, String(localized: "Website", bundle: .module), false, true)
                            } label: {
                                Image(systemName: "doc.on.doc")
                                    .frame(minWidth: iconTarget, minHeight: iconTarget)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.borderless)
                            .foregroundStyle(.secondary)
                            .accessibilityLabel(Text("Copy website", bundle: .module))
                            #if os(macOS)
                            .help(Text("Copy website", bundle: .module))
                            #endif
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
                            Image(systemName: "person.badge.key.fill").foregroundStyle(Color.accentColor).accessibilityHidden(true)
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
                                    Image(systemName: "trash")
                                        .frame(minWidth: iconTarget, minHeight: iconTarget)
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.borderless)
                                .accessibilityLabel(Text("Remove Passkey", bundle: .module))
                                #if os(macOS)
                                .help(Text("Remove Passkey", bundle: .module))
                                #endif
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
                            actions.secretRow(
                                label: Text(entry.lastUsedDate, format: .dateTime.year().month().day()),
                                copyLabel: String(localized: "Password", bundle: .module),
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
        if let totp = currentTOTP {
            rows.append(DetailCardRow(id: "totp") {
                totpRow(snapshot: totp)
            })
        }
        return rows
    }

    private func totpRow(snapshot: TOTPCodeSnapshot) -> some View {
        let shape = ConcentricRectangle(corners: .concentric(minimum: .fixed(VaultTokens.compactRadius)), isUniform: true)
        return TimelineView(.periodic(from: .now, by: reduceMotion ? 1.0 : 0.5)) { ctx in
            let period = Double(max(1, snapshot.period))
            let elapsed = ctx.date.timeIntervalSince1970.truncatingRemainder(dividingBy: period)
            let remaining = max(0, period - (elapsed < 0 ? elapsed + period : elapsed))
            Button {
                guard let code = snapshot.code else { return }
                actions.copy(code, String(localized: "Verification Code", bundle: .module), true, false)
                totpCopyTrigger &+= 1
                totpCopied = true
            } label: {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Verification Code", bundle: .module)
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                        TOTPLiveCodeDisplay(
                            code: snapshot.code ?? "------",
                            remainingSeconds: remaining,
                            period: period,
                            showsRing: false
                        )
                    }
                    Spacer()
                    InlineCopyBadge(isPresented: $totpCopied, trigger: totpCopyTrigger)
                    OTPRingCountdown(secondsRemaining: remaining, period: period, size: 30)
                }
                .padding(.vertical, 6)
                .padding(.horizontal, 8)
                .background(isHoveringTOTP ? VaultTokens.Colors.subtleFill : Color.clear, in: shape)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint(Text("Copies to clipboard", bundle: .module))
            #if os(macOS)
            .onHover { hovering in
                withAnimation(VaultMotion.snappy(reduceMotion: reduceMotion)) {
                    isHoveringTOTP = hovering
                }
            }
            #endif
            .sensoryFeedback(.impact(weight: .light), trigger: totpCopyTrigger)
        }
    }

    private static func normalizedURL(from raw: String) -> URL? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("//") else { return nil }
        let candidate = (URL(string: trimmed)?.scheme != nil) ? URL(string: trimmed) : URL(string: "https://\(trimmed)")
        guard let url = candidate, let scheme = url.scheme?.lowercased(),
              (scheme == "http" || scheme == "https"), let host = url.host, !host.isEmpty else { return nil }
        return url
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
        if let brand = card.brand, !brand.isEmpty {
            list.append(DetailCardRow(id: "brand") {
                actions.plainRow(label: Text("Brand", bundle: .module), copyLabel: String(localized: "Brand", bundle: .module), value: brand)
            })
        }
        if let number = card.number, !number.isEmpty {
            list.append(DetailCardRow(id: "number") {
                actions.secretRow(label: Text("Number", bundle: .module), copyLabel: String(localized: "Number", bundle: .module), value: number, field: .cardNumber)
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
                actions.secretRow(label: Text("Security Code", bundle: .module), copyLabel: String(localized: "Security Code", bundle: .module), value: code, field: .cardCode)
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
        let address = [identity.address1, identity.address2, identity.address3, identity.city, identity.state, identity.postalCode, identity.country]
            .compactMap { $0?.isEmpty == false ? $0 : nil }.joined(separator: ", ")

        let plainSpecs: [(String, String, String?)] = [
            ("name", "Name", fullName.isEmpty ? nil : fullName),
            ("username", "Username", identity.username),
            ("company", "Company", identity.company),
            ("email", "Email", identity.email),
            ("phone", "Phone", identity.phone),
            ("address", "Address", address.isEmpty ? nil : address),
        ]

        var list: [DetailCardRow] = []
        for (id, key, val) in plainSpecs {
            if let val, !val.isEmpty {
                list.append(DetailCardRow(id: id) {
                    actions.plainRow(
                        label: Text(LocalizedStringKey(key), bundle: .module),
                        copyLabel: Bundle.module.localizedString(forKey: key, value: key, table: nil),
                        value: val
                    )
                })
            }
        }
        if let ssn = identity.ssn, !ssn.isEmpty {
            list.append(DetailCardRow(id: "ssn") {
                actions.secretRow(label: Text("SSN", bundle: .module), copyLabel: String(localized: "SSN", bundle: .module), value: ssn, field: .identitySSN)
            })
        }
        if let passport = identity.passportNumber, !passport.isEmpty {
            list.append(DetailCardRow(id: "passport") {
                actions.secretRow(label: Text("Passport Number", bundle: .module), copyLabel: String(localized: "Passport Number", bundle: .module), value: passport, field: .identityPassportNumber)
            })
        }
        if let license = identity.licenseNumber, !license.isEmpty {
            list.append(DetailCardRow(id: "license") {
                actions.secretRow(label: Text("License Number", bundle: .module), copyLabel: String(localized: "License Number", bundle: .module), value: license, field: .identityLicenseNumber)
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
        if let fp = ssh.keyFingerprint, !fp.isEmpty {
            list.append(DetailCardRow(id: "fp") {
                actions.plainRow(label: Text("Fingerprint", bundle: .module), copyLabel: String(localized: "Fingerprint", bundle: .module), value: fp, monospaced: true)
            })
        }
        if let pub = ssh.publicKey, !pub.isEmpty {
            list.append(DetailCardRow(id: "pub") {
                actions.plainRow(label: Text("Public Key", bundle: .module), copyLabel: String(localized: "Public Key", bundle: .module), value: pub, monospaced: true)
            })
        }
        if let priv = ssh.privateKey, !priv.isEmpty {
            list.append(DetailCardRow(id: "priv") {
                actions.secretRow(label: Text("Private Key", bundle: .module), copyLabel: String(localized: "Private Key", bundle: .module), value: priv, field: .sshPrivateKey)
            })
        }
        return list
    }
}
