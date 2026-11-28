import SwiftUI
import Accessibility
import DesignSystem
import Generators
import UIShared
import VaultModels
import VaultRepository

struct MacItemDetailView: View {
    let cipher: PlaintextCipher
    let vault: VaultService
    let folderName: String?
    let allowsChanges: Bool
    let allowsInteraction: Bool
    let onMoveToTrash: (() -> Void)?
    let onArchive: (() -> Void)?
    private let writeCopy: @MainActor (String) -> Bool
    let onEdit: () -> Void
    let onChanged: () -> Void

    @State private var showingInfo = false
    @State private var updatingFavorite = false
    @State private var favoriteError = false
    @State private var copyReceipt: MacCopyReceipt?
    @Environment(\.locale) private var locale
    @Environment(\.appearsActive) private var active

    init(cipher: PlaintextCipher, vault: VaultService, folderName: String? = nil,
         allowsChanges: Bool = true, allowsInteraction: Bool = true,
         onMoveToTrash: (() -> Void)? = nil, onArchive: (() -> Void)? = nil,
         writeCopy: @escaping @MainActor (String) -> Bool = MacClipboard.copyItem,
         onEdit: @escaping () -> Void, onChanged: @escaping () -> Void) {
        self.cipher = cipher
        self.vault = vault
        self.folderName = folderName
        self.allowsChanges = allowsChanges
        self.allowsInteraction = allowsInteraction
        self.onMoveToTrash = onMoveToTrash
        self.onArchive = onArchive
        self.writeCopy = writeCopy
        self.onEdit = onEdit
        self.onChanged = onChanged
    }

    private var isActiveItem: Bool { cipher.deletedDate == nil && cipher.archivedDate == nil }
    private var canEdit: Bool { allowsInteraction && allowsChanges && isActiveItem && cipher.id != nil && !updatingFavorite }
    private var canCopy: Bool { allowsInteraction && active && !showingInfo && !favoriteError }
    private var configuration: TOTPConfiguration? {
        cipher.login?.totp.flatMap { try? TOTP.configuration(from: $0) }
    }

    var body: some View {
        installedDetail
            .focusedSceneValue(\.macItemCommands, commands)
            .alert("无法更改置顶状态", isPresented: $favoriteError) { Button("好", role: .cancel) {} }
            .task(id: copyReceipt?.token) { [receipt = $copyReceipt] in
                guard let token = receipt.wrappedValue?.token else { return }
                do { try await Task.sleep(for: .milliseconds(1600)) } catch { return }
                if !Task.isCancelled, receipt.wrappedValue?.token == token { receipt.wrappedValue = nil }
            }
            .onChange(of: allowsInteraction) { _, allowed in
                if !allowed { showingInfo = false; copyReceipt = nil }
            }
    }

    private var installedDetail: some View {
        detail
            .scrollEdgeEffectStyle(.soft, for: .top)
            .toolbar { detailToolbar }
            .contextMenu {
                if isActiveItem {
                    Button(cipher.favorite ? "取消置顶" : "置顶", systemImage: cipher.favorite ? "star.slash" : "star", action: toggleFavorite)
                        .disabled(!canEdit)
                }
                if let address = cipher.login?.uris.first?.uri, let url = macWebsiteURL(address) {
                    ShareLink(item: url) { Label("共享网站…", systemImage: "square.and.arrow.up") }
                }
            }
    }

    private var detail: some View {
        MacDetailColumn(layout: .item) { detailContents }
            .overlayPreferenceValue(MacPasswordAnchorKey.self, alignment: .topLeading) { anchor in
                passwordOverlay(anchor: anchor)
            }
    }

    @ViewBuilder private func passwordOverlay(anchor: MacPasswordAnchor?) -> some View {
        if let anchor, let password = cipher.login?.password, canCopy {
            MacPasswordLargeType(password: password, anchor: anchor, isAllowed: true)
        }
    }

    private var detailContents: some View {
        VStack(alignment: .leading, spacing: 22) {
            MacItemDetailHeader(cipher: cipher, removeFavorite: canEdit ? { toggleFavorite() } : nil)
            VStack(alignment: .leading, spacing: 14) {
                credentialFields
                if let note = cipher.notes?.nilIfBlank { notes(note) }
                if !cipher.fields.isEmpty { customFields }
            }
        }
        .accessibilityElement(children: .contain)
    }

    @ToolbarContentBuilder private var detailToolbar: some ToolbarContent {
        ToolbarSpacer(.flexible, placement: .primaryAction)
        if isActiveItem {
            ToolbarItem(placement: .primaryAction) {
                Button("编辑条目", systemImage: "pencil", action: onEdit)
                    .help("编辑条目")
                    .disabled(!canEdit)
            }
            ToolbarSpacer(.fixed, placement: .primaryAction)
        }
        ToolbarItemGroup(placement: .primaryAction) {
            if isActiveItem {
                if let onArchive {
                    Button("归档", systemImage: "archivebox", action: onArchive).help("归档").disabled(!canEdit)
                }
                if let onMoveToTrash {
                    Button("移到回收站", systemImage: "trash", action: onMoveToTrash).help("移到回收站").disabled(!canEdit)
                }
            }
            MacItemInfoButton(cipher: cipher, folderName: folderName, showingInfo: $showingInfo)
        }
    }

    private var customFields: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("自定义字段").font(.headline)
            MacDetailCard {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(cipher.fields.enumerated()), id: \.offset) { index, field in
                        let label = field.name?.nilIfBlank ?? MacLocalization.format("Field %lld", index + 1, locale: locale)
                        if index > 0 { divider }
                        if let value = field.value, !value.isEmpty {
                            fieldRow(MacItemField("custom-\(index)", label: label, value, secret: field.type == FieldType.hidden.rawValue))
                        } else {
                            MacDetailRow(verbatim: label) { Text(field.type == FieldType.linked.rawValue ? "关联字段" : "—") }
                        }
                    }
                }
            }
        }
    }

    private func notes(_ note: String) -> some View {
        MacDetailCard {
            MacDetailRow(cipher.type == CipherType.secureNote.rawValue ? "内容" : "备注", alignment: .top) {
                Text(note).textSelection(.enabled).privacySensitive()
            }
        }
    }

    @ViewBuilder private var credentialFields: some View {
        switch CipherType(rawValue: cipher.type) {
        case .login:
            let fields = loginFields
            if !fields.isEmpty {
                MacDetailCard {
                    VStack(alignment: .leading, spacing: 0) {
                        ForEach(fields) { field in
                            if field.id != fields.first?.id { divider }
                            loginRow(field)
                        }
                    }
                }
            }
        case .card:
            if let card = cipher.card {
                fieldCard(for: [MacItemField("holder", "持卡人", card.cardholderName), MacItemField("brand", "品牌", card.brand),
                                MacItemField("number", "卡号", card.number, secret: true),
                                MacItemField("expiry", "有效期", [card.expMonth, card.expYear].compactMap { $0?.nilIfBlank }.joined(separator: "/")),
                                MacItemField("cvv", "安全码", card.code, secret: true)])
            }
        case .identity:
            if let identity = cipher.identity {
                fieldCard(for: [MacItemField("title", "称谓", identity.title), MacItemField("first", "名字", identity.firstName),
                                MacItemField("middle", "中间名", identity.middleName), MacItemField("last", "姓氏", identity.lastName),
                                MacItemField("company", "公司", identity.company), MacItemField("account", "用户名", identity.username),
                                MacItemField("email", "邮箱", identity.email), MacItemField("phone", "电话", identity.phone)])
                fieldCard(for: [MacItemField("address1", "地址 1", identity.address1), MacItemField("address2", "地址 2", identity.address2),
                                MacItemField("address3", "地址 3", identity.address3), MacItemField("city", "城市", identity.city),
                                MacItemField("state", "省/州", identity.state), MacItemField("zip", "邮编", identity.postalCode),
                                MacItemField("country", "国家/地区", identity.country)])
                fieldCard(for: [MacItemField("ssn", "社会安全号", identity.ssn, secret: true),
                                MacItemField("passport", "护照号码", identity.passportNumber, secret: true),
                                MacItemField("license", "驾照号码", identity.licenseNumber, secret: true)])
            }
        case .sshKey:
            if let ssh = cipher.sshKey {
                fieldCard(for: [MacItemField("privateKey", "私钥", ssh.privateKey, secret: true),
                                MacItemField("publicKey", "公钥", ssh.publicKey), MacItemField("fingerprint", "指纹", ssh.keyFingerprint)])
            }
        case .secureNote: EmptyView()
        case .unknown: ContentUnavailableView("无法显示此类型", systemImage: "questionmark.square.dashed")
        }
    }

    private var loginFields: [MacLoginDetailField] {
        guard let login = cipher.login else { return [] }
        var fields = [MacItemField("username", "用户名", login.username),
                      MacItemField("password", "密码", login.password, secret: true)]
            .filter { $0.value != nil }.map(MacLoginDetailField.copy)
        if let configuration { fields.append(.code(configuration)) }
        if !login.fido2Credentials.isEmpty { fields.append(.passkey) }
        fields += login.uris.enumerated().compactMap { index, uri in
            uri.uri.nilIfBlank.map { .website(index, $0) }
        }
        return fields
    }

    @ViewBuilder private func loginRow(_ field: MacLoginDetailField) -> some View {
        switch field {
        case .copy(let value):
            fieldRow(value)
        case .code(let configuration):
            TimelineView(.periodic(from: .now, by: 1)) { context in
                MacCodeCopyRow(configuration: configuration, date: context.date,
                               copied: copyReceipt?.field == field.id, allowsInteraction: canCopy) { copyCode(configuration) }
            }
        case .passkey:
            MacDetailRow("通行密钥", minimumHeight: MacDetailCopyRowMetrics.height) {
                Text("已保存")
            }
        case .website(_, let address):
            let url = macWebsiteURL(address)
            MacFieldCopyRow(field: MacItemField(field.id, "网站", url?.host ?? address),
                            copied: copyReceipt?.field == field.id, allowsInteraction: canCopy) { copy(address, field: field.id) }
                .contextMenu {
                    Button("拷贝网址") { copy(address, field: field.id) }.disabled(!canCopy)
                    if let url {
                        Link("Open website", destination: url)
                        ShareLink(item: url)
                    }
                }
        }
    }

    @ViewBuilder private func fieldCard(for fields: [MacItemField]) -> some View {
        if fields.contains(where: { $0.value != nil }) {
            MacDetailCard {
                VStack(alignment: .leading, spacing: 0) { rows(fields) }
            }
        }
    }

    private func rows(_ fields: [MacItemField]) -> some View {
        let visible = fields.filter { $0.value != nil }
        return ForEach(visible) { field in
            if visible.first?.id != field.id { divider }
            fieldRow(field)
        }
    }

    private func fieldRow(_ field: MacItemField) -> some View {
        MacFieldCopyRow(field: field, copied: copyReceipt?.field == field.id, allowsInteraction: canCopy) {
            if let value = field.value { copy(value, field: field.id) }
        }
    }

    private var divider: some View { Divider().padding(.leading, 16) }

    private var commands: MacItemCommandActions {
        MacItemCommandActions(edit: canEdit ? onEdit : nil,
                              info: { showingInfo.toggle() },
                              username: copyAction(cipher.login?.username, field: "username"),
                              password: copyAction(cipher.login?.password, field: "password"),
                              code: configuration.map { config in { copyCode(config) } })
    }

    private func copyAction(_ value: String?, field: String) -> (() -> Void)? {
        guard let value, !value.isEmpty else { return nil }
        return { copy(value, field: field) }
    }

    private func copyCode(_ configuration: TOTPConfiguration) { copy(TOTP.code(for: configuration, at: .now), field: "totp") }

    private func copy(_ value: String, field: String) {
        guard canCopy, writeCopy(value) else { copyReceipt = nil; return }
        if let id = cipher.id, isActiveItem { Task { [vault] in await vault.recordUse(id: id) } }
        copyReceipt = MacCopyReceipt(field: field)
        AccessibilityNotification.Announcement(MacLocalization.text("Copied", locale: locale)).post()
    }

    private func toggleFavorite() {
        guard canEdit, let id = cipher.id else { return }
        updatingFavorite = true
        Task {
            defer { updatingFavorite = false }
            do {
                var updated = try await vault.cipher(id: id)
                updated.favorite.toggle()
                try await vault.updateCipher(id: id, updated)
                onChanged()
            } catch { favoriteError = true }
        }
    }
}

private struct MacCopyReceipt { let field: String; let token = UUID() }

private enum MacLoginDetailField: Identifiable {
    case copy(MacItemField)
    case code(TOTPConfiguration)
    case passkey
    case website(Int, String)

    var id: String {
        switch self {
        case .copy(let field): field.id
        case .code: "totp"
        case .passkey: "passkey"
        case .website(let index, _): "uri-\(index)"
        }
    }
}

struct MacItemDetailHeader: View {
    let cipher: PlaintextCipher
    var removeFavorite: (() -> Void)? = nil
    @Environment(\.locale) private var locale

    var body: some View {
        HStack(spacing: 16) {
            MacVaultItemBadge(cipher, diameter: 56)
            Text(verbatim: cipher.name.nilIfBlank ?? MacLocalization.text("Untitled item", locale: locale))
                .font(.system(size: 22, weight: .bold))
                .accessibilityAddTraits(.isHeader)
                .accessibilityIdentifier("mac.detail.title")
            if cipher.favorite {
                if let removeFavorite {
                    Button("取消置顶", systemImage: "star.fill", action: removeFavorite)
                        .labelStyle(.iconOnly)
                        .buttonStyle(.borderless)
                        .foregroundStyle(.orange)
                        .help("取消置顶")
                } else {
                    Image(systemName: "star.fill").foregroundStyle(.orange).accessibilityLabel("已置顶")
                }
            }
        }
    }
}

struct MacItemInfoButton: View {
    let cipher: PlaintextCipher
    let folderName: String?
    @Binding var showingInfo: Bool
    @Environment(\.locale) private var locale

    var body: some View {
        Button("条目信息", systemImage: "info.circle") { showingInfo.toggle() }
            .help("条目信息")
            .accessibilityIdentifier("mac.detail.info")
            .popover(isPresented: $showingInfo) {
                VStack(alignment: .leading, spacing: 8) {
                    Text(verbatim: cipher.name.nilIfBlank ?? MacLocalization.text("Untitled item", locale: locale))
                        .font(.headline)
                    LabeledContent("类型", value: cipher.macTypeLabel(in: locale))
                    LabeledContent("Folder", value: folderName ?? (cipher.folderID == nil ? MacLocalization.text("No folder", locale: locale) : "—"))
                    LabeledContent("Last modified", value: date(cipher.revisionDate))
                    LabeledContent("创建时间", value: date(cipher.creationDate))
                }
                .padding(16)
                .frame(minWidth: 260, maxWidth: 360)
                .accessibilityIdentifier("mac.detail.metadata")
            }
    }

    private func date(_ date: Date?) -> String {
        date.map { MacLocalization.formattedDate($0, dateStyle: .numeric, timeStyle: .shortened, locale: locale) } ?? "—"
    }
}

private struct MacItemField: Identifiable {
    let id: String
    let value: String?
    let secret: Bool
    private let title: String
    private let isLocalized: Bool

    init(_ id: String, _ key: String, _ value: String?, secret: Bool = false) {
        self.init(id, title: key, value, secret: secret, isLocalized: true)
    }

    init(_ id: String, label: String, _ value: String?, secret: Bool = false) {
        self.init(id, title: label, value, secret: secret, isLocalized: false)
    }

    private init(_ id: String, title: String, _ value: String?, secret: Bool, isLocalized: Bool) {
        self.id = id
        self.title = title
        self.isLocalized = isLocalized
        self.value = value?.isEmpty == false ? value : nil
        self.secret = secret
    }

    func label(in locale: Locale) -> String {
        isLocalized ? MacLocalization.text(title, locale: locale) : title
    }
}

enum MacDetailColumnLayout {
    case workspace, item

    var maximumWidth: CGFloat { self == .item ? 560 : 760 }
    var spacing: CGFloat { self == .item ? 22 : 12 }
    var topInset: CGFloat { self == .item ? 36 : 24 }

    func sideInset(for width: CGFloat) -> CGFloat {
        switch self {
        case .workspace: width >= 520 ? 40 : 16
        case .item: width >= 480 ? 48 : 16
        }
    }
}

struct MacDetailColumn<Content: View>: View {
    var layout: MacDetailColumnLayout = .workspace
    @ViewBuilder let content: () -> Content

    var body: some View {
        GeometryReader { geometry in
            ScrollView {
                VStack(alignment: .leading, spacing: layout.spacing, content: content)
                    .frame(maxWidth: layout.maximumWidth, alignment: .leading)
                    .padding(.horizontal, layout.sideInset(for: geometry.size.width))
                    .padding(.top, layout.topInset)
                    .padding(.bottom, 24)
                    .frame(maxWidth: .infinity, alignment: .top)
            }
        }
    }
}

struct MacDetailCard<Content: View>: View {
    @Environment(\.colorSchemeContrast) private var contrast
    @ViewBuilder let content: () -> Content

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: CornerRadius.macCard, style: .continuous)
        content()
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Palette.contentBackground, in: shape)
            .clipShape(shape)
            .overlay { shape.strokeBorder(Palette.separator, lineWidth: contrast == .increased ? 1 : 0.5).allowsHitTesting(false) }
    }
}

struct MacDetailRow<Content: View>: View {
    let label: Text
    let alignment: VerticalAlignment
    let minimumHeight: CGFloat
    @ViewBuilder let content: () -> Content

    init(verbatim label: String, alignment: VerticalAlignment = .center, minimumHeight: CGFloat = 40,
         @ViewBuilder content: @escaping () -> Content) {
        self.init(Text(label), alignment: alignment, minimumHeight: minimumHeight, content: content)
    }

    init(_ label: LocalizedStringKey, alignment: VerticalAlignment = .center, minimumHeight: CGFloat = 40,
         @ViewBuilder content: @escaping () -> Content) {
        self.init(Text(label), alignment: alignment, minimumHeight: minimumHeight, content: content)
    }

    private init(_ label: Text, alignment: VerticalAlignment, minimumHeight: CGFloat, @ViewBuilder content: @escaping () -> Content) {
        self.label = label
        self.alignment = alignment
        self.minimumHeight = minimumHeight
        self.content = content
    }

    var body: some View {
        HStack(alignment: alignment, spacing: 12) {
            label.foregroundStyle(.secondary).frame(width: 88, alignment: .leading)
            content().frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.leading, 16).padding(.trailing, 12).padding(.vertical, 6)
        .frame(maxWidth: .infinity, minHeight: minimumHeight, alignment: .leading)
        .contentShape(Rectangle())
    }
}

enum MacDetailCopyRowMetrics {
    static let height: CGFloat = 44
}

struct MacDetailCopyRow<Value: View>: View {
    let label: String
    var copyLabel: String? = nil
    let copied: Bool
    var allowsInteraction = true
    let action: () -> Void
    @ViewBuilder let value: (MacPasswordPresence) -> Value
    @State private var hovered = false
    @FocusState private var focused: Bool
    @Environment(\.appearsActive) private var active
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.locale) private var locale

    private var canShowValue: Bool { active && allowsInteraction }
    private var presence: MacPasswordPresence {
        canShowValue ? MacPasswordPresence(hovered: hovered, focused: focused) : MacPasswordPresence()
    }

    var body: some View {
        Button(action: action) {
            MacDetailRow(verbatim: label, minimumHeight: MacDetailCopyRowMetrics.height) {
                HStack(spacing: 8) {
                    value(presence).frame(maxWidth: .infinity, alignment: .leading)
                    copyStatus
                }
            }
            .animation(.easeOut(duration: reduceMotion ? 0.2 : 0.12)) { row in
                row.background {
                    RoundedRectangle(cornerRadius: 8).fill(Palette.controlFill)
                        .opacity(presence.isEngaged ? 0.5 : 0)
                }
            }
        }
        .buttonStyle(.plain)
        .focusable(interactions: .activate)
        .focused($focused)
        .onHover { hovered = $0 && canShowValue }
        .disabled(!allowsInteraction)
        .onChange(of: canShowValue) { _, allowed in
            if !allowed { hovered = false; focused = false }
        }
        .accessibilityLabel(Text(verbatim: copyLabel ?? MacLocalization.format("Copy %@", label, locale: locale)))
    }

    private var copyStatus: some View {
        // Both copy states reserve the same space so feedback cannot change the measured password width.
        InlineCopyIndicator()
            .fixedSize()
            .animation(VaultMotion.receiptAnimation(reduceMotion: reduceMotion)) { receipt in
                receipt.opacity(copied ? 1 : 0)
                    .offset(x: copied || reduceMotion ? 0 : 8)
            }
            .overlay(alignment: .trailing) {
                if !copied && presence.isEngaged {
                    Image(systemName: "document.on.document").foregroundStyle(.secondary)
                }
            }
            .accessibilityHidden(true)
    }
}

private struct MacFieldCopyRow: View {
    let field: MacItemField
    let copied: Bool
    let allowsInteraction: Bool
    let action: () -> Void
    @Environment(\.locale) private var locale

    var body: some View {
        MacDetailCopyRow(label: field.label(in: locale), copied: copied, allowsInteraction: allowsInteraction, action: action) { presence in
            if field.id == "password", let password = field.value {
                MacPasswordValue(password: password, presence: presence)
            } else if field.secret {
                if presence.isEngaged {
                    ColoredSecretText(field.value ?? "").font(.body.monospaced()).lineLimit(8)
                } else {
                    Text("••••••••••••").font(.body.monospaced())
                }
            } else {
                Text(field.value ?? "").lineLimit(4).truncationMode(.middle).privacySensitive()
            }
        }
        .accessibilityValue(copied ? MacLocalization.text("Copied", locale: locale) : field.secret ? "" : field.value ?? "")
        .accessibilityIdentifier("mac.detail.copy.\(field.id)")
    }
}

struct MacCodeCopyRow: View {
    let configuration: TOTPConfiguration
    let date: Date
    let copied: Bool
    var allowsInteraction = true
    let action: () -> Void
    @Environment(\.locale) private var locale

    var body: some View {
        let seconds = TOTP.secondsRemaining(for: configuration, at: date)
        MacDetailCopyRow(label: MacLocalization.text("Verification code", locale: locale),
                         copyLabel: MacLocalization.text("Copy verification code", locale: locale), copied: copied,
                         allowsInteraction: allowsInteraction, action: action) { _ in
            VStack(alignment: .leading, spacing: Spacing.xxs) {
                Text(OTPRingMath.formatCode(TOTP.code(for: configuration, at: date)))
                    .font(.title2.monospaced().weight(.semibold)).privacySensitive()
                if seconds <= 5 { OTPRowStatus(seconds: seconds, copied: false, font: .caption) }
            }
        }
        .overlay(alignment: .bottom) {
            OTPCountdownBar(secondsRemaining: seconds, period: configuration.period).allowsHitTesting(false)
        }
        .accessibilityValue(copied ? MacLocalization.text("Copied", locale: locale) : MacLocalization.format("Updates in %lld seconds", seconds, locale: locale))
        .accessibilityHint(Text("剩余 \(seconds) 秒"), isEnabled: copied && seconds <= 5)
    }
}

func macWebsiteURL(_ value: String) -> URL? {
    guard let input = value.nilIfBlank else { return nil }
    let address = URLComponents(string: input)?.scheme == nil ? "https://\(input)" : input
    guard let url = URL(string: address), let scheme = url.scheme?.lowercased(),
          ["https", "http"].contains(scheme), url.host?.isEmpty == false else { return nil }
    return url
}

struct MacItemCommandActions {
    let edit: (() -> Void)?
    let info: (() -> Void)?
    let username: (() -> Void)?
    let password: (() -> Void)?
    let code: (() -> Void)?
}

extension FocusedValues { @Entry var macItemCommands: MacItemCommandActions? }

struct MacItemCommands: Commands {
    @FocusedValue(\.macItemCommands) private var actions
    @FocusedValue(\.macWorkspaceActions) private var workspace
    @FocusedValue(\.macSendActions) private var send

    var body: some Commands {
        CommandGroup(after: .pasteboard) {
            Divider()
            Button(MacLocalization.text("Copy username")) { actions?.username?() }.keyboardShortcut("u", modifiers: [.shift, .command]).disabled(workspace == nil || actions?.username == nil)
            Button(MacLocalization.text("Copy password")) { actions?.password?() }.keyboardShortcut("c", modifiers: [.shift, .command]).disabled(workspace == nil || actions?.password == nil)
            Button(MacLocalization.text("Copy verification code")) { actions?.code?() }.keyboardShortcut("c", modifiers: [.option, .command]).disabled(workspace == nil || actions?.code == nil)
            Divider()
            Button(MacLocalization.text(send == nil ? "Edit item…" : "Edit Send…")) {
                if let send { send.edit() } else { actions?.edit?() }
            }.keyboardShortcut("e").disabled(workspace == nil || (actions?.edit == nil && send == nil))
            Button(MacLocalization.text("Item info")) { actions?.info?() }.keyboardShortcut("i", modifiers: [.command]).disabled(workspace == nil || actions?.info == nil)
        }
    }
}
