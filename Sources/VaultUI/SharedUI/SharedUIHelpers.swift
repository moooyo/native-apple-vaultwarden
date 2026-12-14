import Foundation
import SwiftUI
import VaultCoreAPI
import VaultPrimitives

// MARK: - Localization Helpers

/// Localization helper backed by `VaultSharedUI`'s `Bundle.module`.
enum VaultSharedStrings: Sendable {
    static func localized(_ key: String, locale: Locale? = nil) -> String {
        if let locale {
            var resource = LocalizedStringResource(
                String.LocalizationValue(key),
                bundle: .atURL(Bundle.module.bundleURL)
            )
            resource.locale = locale
            return String(localized: resource)
        }
        return String(localized: String.LocalizationValue(key), bundle: .module)
    }
}

// MARK: - Domain Presentation Extensions

public extension CipherType {
    var symbolName: String {
        switch self {
        case .login:
            return "key.fill"
        case .secureNote:
            return "note.text"
        case .card:
            return "creditcard.fill"
        case .identity:
            return "person.text.rectangle.fill"
        case .sshKey:
            return "terminal.fill"
        }
    }

    var accentColor: Color {
        switch self {
        case .login:
            return .blue
        case .secureNote:
            return .orange
        case .card:
            return .green
        case .identity:
            return .purple
        case .sshKey:
            return .teal
        }
    }

    var localizationKey: LocalizedStringKey {
        switch self {
        case .login:
            return "Login"
        case .secureNote:
            return "Secure Note"
        case .card:
            return "Card"
        case .identity:
            return "Identity"
        case .sshKey:
            return "SSH Key"
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }

    var pluralLocalizationKey: LocalizedStringKey {
        switch self {
        case .login:
            return "Logins"
        case .secureNote:
            return "Secure Notes"
        case .card:
            return "Cards"
        case .identity:
            return "Identities"
        case .sshKey:
            return "SSH Keys"
        }
    }

    var pluralLabelText: Text {
        Text(pluralLocalizationKey, bundle: .module)
    }
}

extension TwoFactorProvider {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .authenticator:
            return "Authenticator App"
        case .email:
            return "Email"
        case .duo:
            return "Duo"
        case .yubikey:
            return "YubiKey"
        case .u2f:
            return "FIDO U2F"
        case .remember:
            return "Remembered Device"
        case .organizationDuo:
            return "Organization Duo"
        case .webAuthn:
            return "WebAuthn Security Key"
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension UriMatchType {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .domain:
            return "Base Domain"
        case .host:
            return "Host"
        case .startsWith:
            return "Starts With"
        case .exact:
            return "Exact"
        case .regex:
            return "Regular Expression"
        case .never:
            return "Never"
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension FieldType {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .text:
            return "Text"
        case .hidden:
            return "Hidden"
        case .boolean:
            return "Boolean"
        case .linked:
            return "Linked"
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension SendFilter {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .all:
            return "All"
        case .text:
            return "Text"
        case .file:
            return "File"
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension SendType {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .text:
            return "Text"
        case .file:
            return "File"
        }
    }

    var symbolName: String {
        switch self {
        case .text:
            return "doc.text.fill"
        case .file:
            return "doc.fill"
        }
    }

    var accentColor: Color {
        switch self {
        case .text:
            return .blue
        case .file:
            return .indigo
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension GeneratorMode {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .password:
            return "Password"
        case .passphrase:
            return "Passphrase"
        case .username:
            return "Username"
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension UsernameStrategy {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .randomWord:
            return "Random Word"
        case .plusAddressedEmail:
            return "Plus-Addressed Email"
        case .catchAllEmail:
            return "Catch-All Email"
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension TransferImportFormat {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .bitwardenJSON:
            return "Bitwarden JSON"
        case .bitwardenEncryptedJSON:
            return "Encrypted JSON"
        case .bitwardenCSV:
            return "Bitwarden CSV"
        case .applePasswordsCSV:
            return "Apple Passwords CSV"
        case .browserCSV:
            return "Browser CSV"
        case .onePassword1PUX:
            return "1Password 1PUX"
        case .credentialExchangeJSON:
            return "Credential Exchange (CXF)"
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension TransferExportFormat {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .bitwardenJSON:
            return "Bitwarden JSON"
        case .bitwardenEncryptedJSON:
            return "Encrypted JSON"
        case .bitwardenCSV:
            return "Bitwarden CSV"
        }
    }

    var isUnencrypted: Bool {
        self != .bitwardenEncryptedJSON
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension PasswordHealthSeverity {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .critical:
            return "Critical"
        case .warning:
            return "Warning"
        case .good:
            return "Healthy"
        }
    }

    var color: Color {
        switch self {
        case .critical:
            return VaultTokens.Colors.weak
        case .warning:
            return VaultTokens.Colors.fair
        case .good:
            return VaultTokens.Colors.strong
        }
    }

    var symbolName: String {
        switch self {
        case .critical:
            return "exclamationmark.shield.fill"
        case .warning:
            return "exclamationmark.triangle.fill"
        case .good:
            return "checkmark.shield.fill"
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension WeaknessReason {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .tooShort:
            return "Too short"
        case .lowEntropy:
            return "Low entropy"
        case .commonPattern:
            return "Common pattern"
        case .containsUsernameOrEmail:
            return "Contains username or email"
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension OutboxOpType {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .create:
            return "Create"
        case .update:
            return "Update"
        case .delete:
            return "Delete"
        case .trash:
            return "Move to Trash"
        case .restore:
            return "Restore"
        case .archive:
            return "Archive"
        case .unarchive:
            return "Unarchive"
        case .updateCollections:
            return "Update Collections"
        case .removePassword:
            return "Remove Password"
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension OutboxEntityType {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .cipher:
            return "Item"
        case .folder:
            return "Folder"
        case .send:
            return "Send"
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension PendingFileUpload.Kind {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .attachment:
            return "Attachment"
        case .fileSend:
            return "File Send"
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension OutboxIssue {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .updateConflict:
            return "The item was modified on another device."
        case .deleteConflict:
            return "The item was deleted or changed on the server."
        case .unconfirmedCreate:
            return "Creation could not be confirmed with the server."
        case .accountKeyChanged:
            return "Your account encryption key changed on the server."
        case .validationRejected:
            return "The server rejected this change."
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension ClipboardLifetime {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .tenSeconds:
            return "10 seconds"
        case .twentySeconds:
            return "20 seconds"
        case .thirtySeconds:
            return "30 seconds"
        case .oneMinute:
            return "1 minute"
        case .twoMinutes:
            return "2 minutes"
        case .fiveMinutes:
            return "5 minutes"
        case .never:
            return "Never"
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension TimeoutAction {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .lock:
            return "Lock Vault"
        case .signOut:
            return "Sign Out"
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension AppAppearance {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .system:
            return "System"
        case .light:
            return "Light"
        case .dark:
            return "Dark"
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension AppLanguage {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .system:
            return "System"
        case .english:
            return "English"
        case .simplifiedChinese:
            return "简体中文"
        }
    }

    var labelText: Text {
        Text(localizationKey, bundle: .module)
    }
}

extension AutoLockPolicy {
    static let standardPresets: [AutoLockPolicy] = [
        .immediately,
        .minutes(1),
        .minutes(5),
        .minutes(15),
        .minutes(30),
        .minutes(60),
        .onSystemIdle(15),
        .onSleep,
        .onScreenLock,
        .onRestart,
        .never,
    ]

    var labelText: Text {
        switch self {
        case .immediately:
            return Text("Immediately", bundle: .module)
        case .minutes(let mins):
            if mins == 1 {
                return Text("1 minute", bundle: .module)
            } else if mins == 60 {
                return Text("1 hour", bundle: .module)
            } else {
                return Text("\(mins) minutes", bundle: .module)
            }
        case .onSystemIdle(let mins):
            return Text("On system idle (\(mins) min)", bundle: .module)
        case .onSleep:
            return Text("On System Sleep", bundle: .module)
        case .onScreenLock:
            return Text("On Screen Lock", bundle: .module)
        case .onRestart:
            return Text("On App Restart", bundle: .module)
        case .never:
            return Text("Never", bundle: .module)
        }
    }
}

extension KdfType {
    var displayName: String {
        switch self {
        case .pbkdf2:
            return "PBKDF2-SHA256"
        case .argon2id:
            return "Argon2id"
        }
    }
}

// MARK: - Reusable Internal Views

/// Inline error callout with optional retry action.
public struct ErrorBannerView: View {
    @Environment(\.locale) private var locale
    public let message: String
    public var onRetry: (() -> Void)?

    public init(message: String, onRetry: (() -> Void)? = nil) {
        self.message = message
        self.onRetry = onRetry
    }

    public var body: some View {
        let localizedMessage = VaultSharedStrings.localized(message, locale: locale)

        HStack(alignment: .top, spacing: VaultTokens.Spacing.sm) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(VaultTokens.Colors.weak)
                .accessibilityHidden(true)

            Text(localizedMessage)
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)

            Spacer(minLength: VaultTokens.Spacing.xs)

            if let onRetry {
                Button {
                    onRetry()
                } label: {
                    Text("Retry", bundle: .module)
                        .font(VaultTokens.Typography.footnote.weight(.semibold))
                        #if !os(macOS)
                        .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                        .contentShape(Rectangle())
                        #endif
                }
                .buttonStyle(.borderless)
            }
        }
        .padding(VaultTokens.Spacing.md)
        .background(
            VaultTokens.Colors.weak.opacity(0.10),
            in: RoundedRectangle(cornerRadius: VaultTokens.compactRadius, style: .continuous)
        )
        .accessibilityElement(children: .contain)
        .onAppear {
            VaultAccessibility.announce(localizedMessage)
        }
        .onChange(of: message) { _, newValue in
            VaultAccessibility.announce(VaultSharedStrings.localized(newValue, locale: locale))
        }
    }
}

/// Non-error informational notice banner (e.g., locally saved pending file upload or Sync Status guidance).
public struct StatusNoticeBannerView: View {
    @Environment(\.locale) private var locale
    public let message: String
    public var onDismiss: (() -> Void)?

    public init(message: String, onDismiss: (() -> Void)? = nil) {
        self.message = message
        self.onDismiss = onDismiss
    }

    public var body: some View {
        let localizedMessage = VaultSharedStrings.localized(message, locale: locale)

        HStack(alignment: .top, spacing: VaultTokens.Spacing.sm) {
            Image(systemName: "icloud.and.arrow.up")
                .foregroundStyle(VaultTokens.Colors.fair)
                .accessibilityHidden(true)

            Text(localizedMessage)
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)

            Spacer(minLength: VaultTokens.Spacing.xs)

            if let onDismiss {
                Button {
                    onDismiss()
                } label: {
                    Image(systemName: "xmark")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        #if !os(macOS)
                        .frame(
                            minWidth: VaultTokens.Spacing.minTouchTarget,
                            minHeight: VaultTokens.Spacing.minTouchTarget
                        )
                        .contentShape(Rectangle())
                        #endif
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(Text("Dismiss", bundle: .module))
            }
        }
        .padding(VaultTokens.Spacing.md)
        .background(
            VaultTokens.Colors.fair.opacity(0.12),
            in: RoundedRectangle(cornerRadius: VaultTokens.compactRadius, style: .continuous)
        )
        .accessibilityElement(children: .contain)
        .onAppear {
            VaultAccessibility.announce(localizedMessage)
        }
        .onChange(of: message) { _, newValue in
            VaultAccessibility.announce(VaultSharedStrings.localized(newValue, locale: locale))
        }
    }
}

/// Compact pill badge used for metadata tags and status flags.
struct StatusPillBadge: View {
    @Environment(\.colorSchemeContrast) private var contrast
    let text: Text
    var systemImage: String? = nil
    var tint: Color = .secondary

    var body: some View {
        HStack(spacing: VaultTokens.Spacing.xxs) {
            if let systemImage {
                Image(systemName: systemImage)
                    .font(.caption2.weight(.semibold))
                    .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                    .accessibilityHidden(true)
            }
            text
                .font(.caption2.weight(.semibold))
                .lineLimit(1)
                .minimumScaleFactor(0.75)
        }
        .foregroundStyle(tint)
        .padding(.horizontal, VaultTokens.Spacing.xs)
        .padding(.vertical, 3)
        .fixedSize(horizontal: false, vertical: true)
        .background(tint.opacity(contrast == .increased ? 0.22 : 0.14), in: Capsule())
        .overlay {
            if contrast == .increased {
                Capsule()
                    .strokeBorder(tint.opacity(0.65), lineWidth: 1)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

extension EnvironmentValues {
    @Entry var vaultDetailResetToken: String = ""
}

/// Tap-to-copy row displaying a labeled value, optional secret reveal toggle, and 1.6s `InlineCopyBadge`.
/// On macOS: hover/focus highlights the row, reveals secrets in-place with a 40pt trailing fade for
/// clipped long passwords, and presents `LargeTypePasswordPopover` after 0.45s without resizing the row.
struct CopyableFieldRow: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.vaultDetailResetToken) private var detailResetToken
    @State private var isCopied = false
    @State private var copyTrigger = 0
    @State private var isHovering = false
    @State private var isTruncated = false
    @State private var showLargeType = false
    @State private var hoverDelayTask: Task<Void, Never>?

    #if os(macOS)
    @FocusState private var isRowFocused: Bool
    @State private var macAccessibilityRevealed = false
    #endif

    let label: Text
    let value: String
    let isSecret: Bool
    let isRevealed: Bool
    let requiresReprompt: Bool
    let monospaced: Bool
    let onCopy: () -> Void
    let onCopyAsync: (() async -> Bool)?
    let onToggleReveal: (() -> Void)?
    let onBeginHoverReveal: (() -> Void)?
    let onEndHoverReveal: (() -> Void)?

    init(
        label: Text,
        value: String,
        isSecret: Bool = false,
        isRevealed: Bool = true,
        requiresReprompt: Bool = false,
        monospaced: Bool = false,
        onCopy: @escaping () -> Void = {},
        onCopyAsync: (() async -> Bool)? = nil,
        onToggleReveal: (() -> Void)? = nil,
        onBeginHoverReveal: (() -> Void)? = nil,
        onEndHoverReveal: (() -> Void)? = nil
    ) {
        self.label = label
        self.value = value
        self.isSecret = isSecret
        self.isRevealed = isRevealed
        self.requiresReprompt = requiresReprompt
        self.monospaced = monospaced
        self.onCopy = onCopy
        self.onCopyAsync = onCopyAsync
        self.onToggleReveal = onToggleReveal
        self.onBeginHoverReveal = onBeginHoverReveal
        self.onEndHoverReveal = onEndHoverReveal
    }

    private var isActiveHighlight: Bool {
        #if os(macOS)
        return isHovering || isRowFocused
        #else
        return false
        #endif
    }

    private var effectiveRevealed: Bool {
        #if os(macOS)
        if VaultAccessibility.isVoiceOverRunning {
            return isRevealed || macAccessibilityRevealed
        }
        return isRevealed
        #else
        return isRevealed
        #endif
    }

    var body: some View {
        #if os(macOS)
        macRowBody
        #else
        iosRowBody
        #endif
    }

    #if os(macOS)
    private var macRowBody: some View {
        HStack(alignment: .center, spacing: VaultTokens.Spacing.md) {
            label
                .font(VaultTokens.Typography.subheadline)
                .foregroundStyle(.secondary)
                .frame(width: 88, alignment: .leading)

            Group {
                if isSecret {
                    FadingLongSecretText(
                        value,
                        font: VaultTokens.Typography.monospacedSecret,
                        isRevealed: effectiveRevealed,
                        onTruncationChanged: { truncated in
                            isTruncated = truncated
                            if !truncated {
                                hoverDelayTask?.cancel()
                                showLargeType = false
                            } else {
                                scheduleLargeTypeIfEligible(immediate: isRowFocused)
                            }
                        }
                    )
                    .animation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.20), value: effectiveRevealed)
                } else {
                    Text(value)
                        .font(monospaced ? VaultTokens.Typography.monospacedSecret : VaultTokens.Typography.body)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }

            if isSecret, requiresReprompt, let onToggleReveal {
                Button(action: onToggleReveal) {
                    Image(systemName: effectiveRevealed ? "eye.slash" : "eye")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.secondary)
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(effectiveRevealed ? Text("Hide secret", bundle: .module) : Text("Reveal secret", bundle: .module))
                .accessibilityLabel(
                    effectiveRevealed
                        ? Text("Hide secret", bundle: .module)
                        : Text("Reveal secret", bundle: .module)
                )
            }

            InlineCopyBadge(isPresented: $isCopied, trigger: copyTrigger)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
        .frame(minHeight: 38)
        .background(
            isActiveHighlight ? VaultTokens.Colors.subtleFill.opacity(0.65) : Color.clear,
            in: RoundedRectangle(cornerRadius: 8, style: .continuous)
        )
        .overlay {
            if isRowFocused {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(Color.accentColor.opacity(0.85), lineWidth: 1.5)
            }
        }
        .popover(
            isPresented: Binding(
                get: { isSecret && effectiveRevealed && showLargeType },
                set: { newValue in
                    if !newValue {
                        showLargeType = false
                        if !isHovering && !isRowFocused && isSecret && !requiresReprompt {
                            onEndHoverReveal?()
                        }
                    }
                }
            ),
            attachmentAnchor: .rect(.bounds),
            arrowEdge: .bottom
        ) {
            LargeTypePasswordPopover(secret: value)
                .fixedSize()
        }
        .contentShape(Rectangle())
        .focusable()
        .focused($isRowFocused)
        .onKeyPress(.return) {
            triggerCopy()
            return .handled
        }
        .onKeyPress(.space) {
            triggerCopy()
            return .handled
        }
        .onTapGesture {
            triggerCopy()
        }
        .onHover { hovering in
            withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.16)) {
                isHovering = hovering
            }
            hoverDelayTask?.cancel()
            if hovering && isSecret && !requiresReprompt && !VaultAccessibility.isVoiceOverRunning {
                onBeginHoverReveal?()
                scheduleLargeTypeIfEligible(immediate: false)
            } else if !isRowFocused && !showLargeType {
                showLargeType = false
                if isSecret && !requiresReprompt {
                    onEndHoverReveal?()
                }
            }
        }
        .onChange(of: isRowFocused) { _, focused in
            hoverDelayTask?.cancel()
            if focused && isSecret && !requiresReprompt && !VaultAccessibility.isVoiceOverRunning {
                onBeginHoverReveal?()
                scheduleLargeTypeIfEligible(immediate: true)
            } else if !isHovering && !showLargeType {
                showLargeType = false
                if isSecret && !requiresReprompt {
                    onEndHoverReveal?()
                }
            }
        }
        .onChange(of: effectiveRevealed) { _, revealed in
            if revealed {
                scheduleLargeTypeIfEligible(immediate: isRowFocused)
            } else {
                hoverDelayTask?.cancel()
                showLargeType = false
            }
        }
        .onDisappear {
            hoverDelayTask?.cancel()
            showLargeType = false
            isCopied = false
            macAccessibilityRevealed = false
            if isSecret && !requiresReprompt {
                onEndHoverReveal?()
            }
        }
        .onChange(of: detailResetToken) { _, _ in
            hoverDelayTask?.cancel()
            showLargeType = false
            isCopied = false
            macAccessibilityRevealed = false
        }
        .onChange(of: value) { _, _ in
            if isSecret && effectiveRevealed && isActiveHighlight {
                if isTruncated {
                    scheduleLargeTypeIfEligible(immediate: isRowFocused)
                }
            } else {
                hoverDelayTask?.cancel()
                showLargeType = false
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(label)
        .accessibilityValue(
            isSecret && !effectiveRevealed
                ? Text("Hidden", bundle: .module)
                : Text(value)
        )
        .accessibilityAddTraits(.isButton)
        .accessibilityHint(Text("Click to copy", bundle: .module))
        .accessibilityAction {
            triggerCopy()
        }
        .accessibilityAction(
            named: effectiveRevealed
                ? Text("Hide secret", bundle: .module)
                : Text("Reveal secret", bundle: .module)
        ) {
            guard isSecret else { return }
            if let onToggleReveal {
                onToggleReveal()
            } else {
                macAccessibilityRevealed.toggle()
            }
        }
    }

    private func scheduleLargeTypeIfEligible(immediate: Bool) {
        guard isSecret,
              !requiresReprompt,
              !VaultAccessibility.isVoiceOverRunning,
              isActiveHighlight,
              effectiveRevealed,
              isTruncated else {
            return
        }
        guard !showLargeType else { return }
        hoverDelayTask?.cancel()
        if immediate {
            showLargeType = true
            return
        }
        hoverDelayTask = Task { @MainActor in
            try? await Task.sleep(for: VaultMotion.largeTypeHoverDelay)
            guard !Task.isCancelled else { return }
            if isActiveHighlight && effectiveRevealed && isTruncated {
                showLargeType = true
            }
        }
    }

    private func triggerCopy() {
        if let onCopyAsync {
            Task { @MainActor in
                let copied = await onCopyAsync()
                if copied {
                    copyTrigger &+= 1
                    isCopied = true
                }
            }
            return
        }
        onCopy()
        if !requiresReprompt || isRevealed {
            copyTrigger &+= 1
            isCopied = true
        }
    }
    #endif

    private var iosRowBody: some View {
        HStack(alignment: .center, spacing: VaultTokens.Spacing.sm) {
            Button {
                if let onCopyAsync {
                    Task { @MainActor in
                        let copied = await onCopyAsync()
                        if copied {
                            copyTrigger &+= 1
                            isCopied = true
                        }
                    }
                } else {
                    onCopy()
                    if !requiresReprompt || isRevealed {
                        copyTrigger &+= 1
                        isCopied = true
                    }
                }
            } label: {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                    label
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)

                    if isSecret {
                        ColoredSecretText(
                            value,
                            font: VaultTokens.Typography.monospacedSecret,
                            isRevealed: isRevealed
                        )
                        .frame(maxWidth: .infinity, alignment: .leading)
                    } else {
                        Text(value)
                            .font(monospaced ? VaultTokens.Typography.monospacedSecret : VaultTokens.Typography.body)
                            .foregroundStyle(.primary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
            .accessibilityHint(Text("Tap to copy", bundle: .module))

            InlineCopyBadge(isPresented: $isCopied, trigger: copyTrigger)

            if isSecret, let onToggleReveal {
                Button(action: onToggleReveal) {
                    Image(systemName: isRevealed ? "eye.slash" : "eye")
                        .font(.body)
                        .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                        .foregroundStyle(.secondary)
                        .frame(
                            minWidth: VaultTokens.Spacing.minTouchTarget,
                            minHeight: VaultTokens.Spacing.minTouchTarget
                        )
                }
                .buttonStyle(.plain)
                .accessibilityLabel(
                    isRevealed
                        ? Text("Hide secret", bundle: .module)
                        : Text("Reveal secret", bundle: .module)
                )
            }
        }
        .vaultHaptic(.lightImpact, trigger: copyTrigger)
        .onChange(of: detailResetToken) { _, _ in
            isCopied = false
        }
        .onChange(of: value) { _, _ in
            isCopied = false
        }
    }
}
