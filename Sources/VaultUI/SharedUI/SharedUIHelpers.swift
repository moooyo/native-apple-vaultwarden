import Foundation
import SwiftUI
import VaultCore
import VaultPrimitives

// MARK: - Localization Helpers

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
        case .login: "key.fill"
        case .secureNote: "note.text"
        case .card: "creditcard.fill"
        case .identity: "person.text.rectangle.fill"
        case .sshKey: "terminal.fill"
        }
    }

    var accentColor: Color {
        switch self {
        case .login: .blue
        case .secureNote: .orange
        case .card: .green
        case .identity: .purple
        case .sshKey: .teal
        }
    }

    var localizationKey: LocalizedStringKey {
        switch self {
        case .login: "Login"
        case .secureNote: "Secure Note"
        case .card: "Card"
        case .identity: "Identity"
        case .sshKey: "SSH Key"
        }
    }

    var labelText: Text { Text(localizationKey, bundle: .module) }

    var pluralLocalizationKey: LocalizedStringKey {
        switch self {
        case .login: "Logins"
        case .secureNote: "Secure Notes"
        case .card: "Cards"
        case .identity: "Identities"
        case .sshKey: "SSH Keys"
        }
    }

    var pluralLabelText: Text { Text(pluralLocalizationKey, bundle: .module) }
}

extension TwoFactorProvider {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .authenticator: "Authenticator App"
        case .email: "Email"
        case .duo: "Duo"
        case .yubikey: "YubiKey"
        case .u2f: "FIDO U2F"
        case .remember: "Remembered Device"
        case .webAuthn: "WebAuthn Security Key"
        }
    }
    var labelText: Text { Text(localizationKey, bundle: .module) }
}

public extension VaultSortOrder {
    var displayTitleKey: LocalizedStringKey {
        switch self {
        case .nameAscending: "Name (A–Z)"
        case .nameDescending: "Name (Z–A)"
        case .recentlyUsed: "Recently Used"
        case .recentlyModified: "Modified Date"
        case .recentlyCreated: "Created Date"
        }
    }
}

/// Shared signed-out custom server endpoints form section used by macOS and iOS host shells.
public struct CustomServerEndpointsSection: View {
    @Binding var identityURL: String
    @Binding var apiURL: String

    public init(identityURL: Binding<String>, apiURL: Binding<String>) {
        self._identityURL = identityURL
        self._apiURL = apiURL
    }

    public var body: some View {
        Section {
            endpointField("Identity URL", text: $identityURL, prompt: "Identity URL (Optional)")
            endpointField("API URL", text: $apiURL, prompt: "API URL (Optional)")
        } header: {
            Text("Custom Server Endpoints", bundle: .module)
        } footer: {
            Text(
                "Optional overrides for split-host Bitwarden or self-hosted deployments. Leave blank to derive endpoints from the server URL.",
                bundle: .module
            )
        }
    }

    @ViewBuilder
    private func endpointField(_ label: LocalizedStringKey, text: Binding<String>, prompt: LocalizedStringKey) -> some View {
        let base = TextField(label, text: text, prompt: Text(prompt, bundle: .module))
            .textContentType(.URL)
            .autocorrectionDisabled()
        #if os(iOS)
        base
            .textInputAutocapitalization(.never)
            .keyboardType(.URL)
        #else
        base
        #endif
    }
}

extension UriMatchType {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .domain: "Base Domain"
        case .host: "Host"
        case .startsWith: "Starts With"
        case .exact: "Exact"
        case .regex: "Regular Expression"
        case .never: "Never"
        }
    }
    var labelText: Text { Text(localizationKey, bundle: .module) }
}

extension FieldType {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .text: "Text"
        case .hidden: "Hidden"
        case .boolean: "Boolean"
        case .linked: "Linked"
        }
    }
    var labelText: Text { Text(localizationKey, bundle: .module) }
}

extension GeneratorMode {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .password: "Password"
        case .passphrase: "Passphrase"
        case .username: "Username"
        }
    }
    var labelText: Text { Text(localizationKey, bundle: .module) }
}

extension UsernameStrategy {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .randomWord: "Random Word"
        case .plusAddressedEmail: "Plus-Addressed Email"
        case .catchAllEmail: "Catch-All Email"
        }
    }
    var labelText: Text { Text(localizationKey, bundle: .module) }
}

extension ClipboardLifetime {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .tenSeconds: "10 seconds"
        case .twentySeconds: "20 seconds"
        case .thirtySeconds: "30 seconds"
        case .oneMinute: "1 minute"
        case .twoMinutes: "2 minutes"
        case .fiveMinutes: "5 minutes"
        case .never: "Never"
        }
    }
    var labelText: Text { Text(localizationKey, bundle: .module) }
}

extension TimeoutAction {
    var localizationKey: LocalizedStringKey { self == .lock ? "Lock Vault" : "Sign Out" }
    var labelText: Text { Text(localizationKey, bundle: .module) }
}

extension AppAppearance {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .system: "System"
        case .light: "Light"
        case .dark: "Dark"
        }
    }
    var labelText: Text { Text(localizationKey, bundle: .module) }
}

extension AppLanguage {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .system: "System"
        case .english: "English"
        case .simplifiedChinese: "简体中文"
        }
    }
    var labelText: Text { Text(localizationKey, bundle: .module) }
}

extension AutoLockPolicy {
    static let standardPresets: [AutoLockPolicy] = [
        .immediately, .minutes(1), .minutes(5), .minutes(15), .minutes(30), .minutes(60),
        .onSystemIdle(15), .onSleep, .onScreenLock, .onRestart, .never,
    ]

    var labelText: Text {
        switch self {
        case .immediately: Text("Immediately", bundle: .module)
        case .minutes(1): Text("1 minute", bundle: .module)
        case .minutes(60): Text("1 hour", bundle: .module)
        case .minutes(let m): Text("\(m) minutes", bundle: .module)
        case .onSystemIdle(let m): Text("On system idle (\(m) min)", bundle: .module)
        case .onSleep: Text("On System Sleep", bundle: .module)
        case .onScreenLock: Text("On Screen Lock", bundle: .module)
        case .onRestart: Text("On App Restart", bundle: .module)
        case .never: Text("Never", bundle: .module)
        }
    }
}

extension KdfParameters {
    var displayName: String {
        switch self {
        case .pbkdf2: return "PBKDF2-SHA256"
        case .argon2id: return "Argon2id"
        }
    }
}

// MARK: - Banners & Badges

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
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: VaultTokens.Spacing.xs)
            if let onRetry {
                Button(action: onRetry) {
                    Text("Retry", bundle: .module).font(VaultTokens.Typography.footnote.weight(.semibold))
                }
                .buttonStyle(.borderless)
            }
        }
        .padding(VaultTokens.Spacing.md)
        .background(VaultTokens.Colors.weak.opacity(0.10), in: RoundedRectangle(cornerRadius: VaultTokens.compactRadius, style: .continuous))
        .onAppear { VaultAccessibility.announce(localizedMessage) }
    }
}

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
            Image(systemName: "info.circle.fill")
                .foregroundStyle(VaultTokens.Colors.fair)
                .accessibilityHidden(true)
            Text(localizedMessage)
                .font(VaultTokens.Typography.footnote)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: VaultTokens.Spacing.xs)
            if let onDismiss {
                Button(action: onDismiss) {
                    Image(systemName: "xmark").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(Text("Dismiss", bundle: .module))
            }
        }
        .padding(VaultTokens.Spacing.md)
        .background(VaultTokens.Colors.fair.opacity(0.12), in: RoundedRectangle(cornerRadius: VaultTokens.compactRadius, style: .continuous))
        .onAppear { VaultAccessibility.announce(localizedMessage) }
    }
}

struct StatusPillBadge: View {
    let text: Text
    var systemImage: String? = nil
    var tint: Color = .secondary

    var body: some View {
        HStack(spacing: VaultTokens.Spacing.xxs) {
            if let systemImage {
                Image(systemName: systemImage).font(.caption2.weight(.semibold)).accessibilityHidden(true)
            }
            text.font(.caption2.weight(.semibold)).lineLimit(1)
        }
        .foregroundStyle(tint)
        .padding(.horizontal, VaultTokens.Spacing.xs)
        .padding(.vertical, 3)
        .background(tint.opacity(0.14), in: Capsule())
        .accessibilityElement(children: .combine)
    }
}

extension EnvironmentValues {
    @Entry var vaultDetailResetToken: String = ""
}

// MARK: - Unified CopyableFieldRow

/// Tap-to-copy row displaying a labeled value, optional secret reveal, hover reveal on macOS,
/// and 1.6s `InlineCopyBadge`.
struct CopyableFieldRow: View {
    @Environment(\.vaultDetailResetToken) private var detailResetToken
    @State private var isCopied = false
    @State private var copyTrigger = 0
    @State private var isHovering = false
    @State private var isTruncated = false
    @State private var showLargeType = false
    @State private var hoverDelayTask: Task<Void, Never>?
    @State private var copyResetTask: Task<Void, Never>?

    let label: Text
    let value: String
    var isSecret: Bool = false
    var isRevealed: Bool = true
    var requiresReprompt: Bool = false
    var monospaced: Bool = false
    var onCopy: () -> Void = {}
    var onCopyAsync: (() async -> Bool)? = nil
    var onToggleReveal: (() -> Void)? = nil
    var onBeginHoverReveal: (() -> Void)? = nil
    var onEndHoverReveal: (() -> Void)? = nil

    var body: some View {
        HStack(alignment: .center, spacing: VaultTokens.Spacing.md) {
            VStack(alignment: .leading, spacing: 2) {
                label
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)
                if isSecret {
                    FadingLongSecretText(
                        value,
                        font: VaultTokens.Typography.monospacedSecret,
                        isRevealed: isRevealed,
                        onTruncationChanged: { truncated in
                            isTruncated = truncated
                            if !truncated {
                                hoverDelayTask?.cancel()
                                showLargeType = false
                            }
                        }
                    )
                } else {
                    Text(value)
                        .font(monospaced ? VaultTokens.Typography.monospacedSecret : VaultTokens.Typography.body)
                        .foregroundStyle(.primary)
                        .lineLimit(2)
                        .textSelection(.enabled)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            if isSecret, let onToggleReveal {
                Button(action: onToggleReveal) {
                    Image(systemName: isRevealed ? "eye.slash" : "eye")
                        .foregroundStyle(.secondary)
                        .frame(minWidth: 28, minHeight: 28)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(isRevealed ? Text("Hide secret", bundle: .module) : Text("Reveal secret", bundle: .module))
            }

            InlineCopyBadge(isPresented: $isCopied, trigger: copyTrigger)
        }
        .padding(.vertical, 6)
        .padding(.horizontal, 8)
        .background(isHovering ? VaultTokens.Colors.subtleFill : Color.clear, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .contentShape(Rectangle())
        .onTapGesture { performCopy() }
        #if os(macOS)
        .onHover { hovering in
            isHovering = hovering
            hoverDelayTask?.cancel()
            if hovering {
                onBeginHoverReveal?()
                if isSecret && isTruncated && !requiresReprompt {
                    hoverDelayTask = Task {
                        try? await Task.sleep(for: VaultMotion.largeTypeHoverDelay)
                        if !Task.isCancelled && isHovering && isRevealed { showLargeType = true }
                    }
                }
            } else {
                showLargeType = false
                onEndHoverReveal?()
            }
        }
        .popover(isPresented: $showLargeType, arrowEdge: .bottom) {
            LargeTypePasswordPopover(secret: value)
        }
        #endif
        .vaultHaptic(.lightImpact, trigger: copyTrigger)
        .onChange(of: detailResetToken) { _, _ in
            copyResetTask?.cancel()
            isCopied = false
            showLargeType = false
        }
        .onChange(of: value) { _, _ in
            copyResetTask?.cancel()
            isCopied = false
        }
        .onDisappear {
            hoverDelayTask?.cancel()
            copyResetTask?.cancel()
        }
    }

    private func performCopy() {
        if let onCopyAsync {
            Task {
                if await onCopyAsync() { triggerCopiedFeedback() }
            }
        } else {
            onCopy()
            triggerCopiedFeedback()
        }
    }

    private func triggerCopiedFeedback() {
        copyResetTask?.cancel()
        isCopied = true
        copyTrigger &+= 1
        copyResetTask = Task {
            try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
            guard !Task.isCancelled else { return }
            isCopied = false
        }
    }
}

// MARK: - Shared View Modifiers

private struct OptionalLocaleModifier: ViewModifier {
    @Environment(\.locale) private var systemLocale
    let locale: Locale?
    func body(content: Content) -> some View {
        content.environment(\.locale, locale ?? systemLocale)
    }
}

private struct VaultUndoBannerToastModifier: ViewModifier {
    @Environment(\.locale) private var locale
    let vaultListModel: VaultListViewModel
    let toastCoordinator: VaultToastCoordinator
    let accountID: String
    let onAfterUndo: (@MainActor @Sendable () async -> Void)?

    func body(content: Content) -> some View {
        content.onChange(of: vaultListModel.undoBanner?.id) { _, _ in
            guard let banner = vaultListModel.undoBanner else { return }
            let bannerID = banner.id
            toastCoordinator.show(
                message: VaultFeedbackFormatter.undoBannerMessage(banner.kind, locale: locale),
                id: bannerID,
                undoTitle: VaultFeedbackFormatter.localized("Undo", locale: locale),
                onUndo: {
                    Task {
                        try? await vaultListModel.performUndo()
                        await onAfterUndo?()
                    }
                },
                onDismiss: {
                    if vaultListModel.undoBanner?.id == bannerID {
                        vaultListModel.dismissUndoBanner()
                    }
                }
            )
        }
    }
}

public extension AppAppearance {
    var preferredColorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }
}

public extension View {
    func optionalLocale(_ locale: Locale?) -> some View {
        modifier(OptionalLocaleModifier(locale: locale))
    }

    func vaultUndoBannerToast(
        vaultListModel: VaultListViewModel,
        toastCoordinator: VaultToastCoordinator,
        accountID: String,
        onAfterUndo: (@MainActor @Sendable () async -> Void)? = nil
    ) -> some View {
        modifier(VaultUndoBannerToastModifier(
            vaultListModel: vaultListModel,
            toastCoordinator: toastCoordinator,
            accountID: accountID,
            onAfterUndo: onAfterUndo
        ))
    }
}
