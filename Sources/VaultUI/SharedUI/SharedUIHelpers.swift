import Foundation
import LocalAuthentication
import SwiftUI
import VaultBase
import VaultCore

// MARK: - Biometry Display Helper

/// Detects the active device biometry type so iPads with Touch ID and Macs never display Face ID copy.
struct VaultBiometryDisplay {
    private let type: LABiometryType

    init() {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        type = context.biometryType
    }

    var symbolName: String {
        switch type {
        case .faceID: "faceid"
        case .touchID: "touchid"
        default: "person.badge.key"
        }
    }

    var unlockTitle: Text {
        switch type {
        case .faceID: Text("Unlock with Face ID", bundle: .module)
        case .touchID: Text("Unlock with Touch ID", bundle: .module)
        default: Text("Unlock with Biometrics", bundle: .module)
        }
    }
}

// MARK: - Unified Localization Bundle

public extension Bundle {
    /// Single shared localization catalog for all OpenVault app & extension targets.
    static var vaultUI: Bundle { .module }
}

// MARK: - Custom Header Parser (Single Source of Truth via ServerEnvironment)

func parseCustomHeadersText(_ text: String) throws -> [String: String] {
    var result: [String: String] = [:]
    var seenLower = Set<String>()
    for rawLine in text.split(whereSeparator: \.isNewline) {
        let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !line.isEmpty else { continue }
        guard let colon = line.firstIndex(of: ":") else {
            throw VaultCoreError.invalidInput("Each custom header must use \"Name: Value\" format.")
        }
        let name = String(line[..<colon]).trimmingCharacters(in: .whitespacesAndNewlines)
        let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, ServerEnvironment.isValidHeaderName(name), ServerEnvironment.isValidHeaderValue(value) else {
            throw VaultCoreError.invalidInput("Invalid HTTP header name or value.")
        }
        let lower = name.lowercased()
        guard !ServerEnvironment.forbiddenCustomHeaderNames.contains(lower) else {
            throw VaultCoreError.invalidInput("Header \"\(name)\" is reserved and cannot be overridden.")
        }
        guard seenLower.insert(lower).inserted else {
            throw VaultCoreError.invalidInput("Duplicate custom header \"\(name)\".")
        }
        result[name] = value
    }
    return result
}

public extension VaultItemIndex {
    func hiddenSubtitle(folderNamesByID: [String: String]) -> String {
        var parts: [String] = []
        if isTrashed {
            parts.append(String(localized: "Trash", bundle: .module))
        } else if isArchived {
            parts.append(String(localized: "Archive", bundle: .module))
        }
        if let folderID, let folderName = folderNamesByID[folderID], !folderName.isEmpty {
            parts.append(folderName)
        }
        if let subtitle, !subtitle.isEmpty {
            parts.append(subtitle)
        }
        return parts.joined(separator: " · ")
    }
}

public extension PasswordStrengthLevel {
    var strengthColor: Color {
        switch self {
        case .veryWeak, .weak: VaultTokens.Colors.weak
        case .fair: VaultTokens.Colors.fair
        case .strong: VaultTokens.Colors.good
        case .veryStrong: VaultTokens.Colors.strong
        }
    }

    var filledSegments: Int {
        switch self {
        case .veryWeak, .weak: 1
        case .fair: 2
        case .strong: 3
        case .veryStrong: 4
        }
    }

    var strengthLabelKey: LocalizedStringKey {
        switch self {
        case .veryWeak, .weak: "Weak"
        case .fair: "Fair"
        case .strong: "Good"
        case .veryStrong: "Strong"
        }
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

extension TimeoutAction {
    var localizationKey: LocalizedStringKey { self == .lock ? "Lock Vault" : "Sign Out" }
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
    @Environment(\.colorSchemeContrast) private var contrast
    public let message: String
    public var onRetry: (() -> Void)?
    private let isInline: Bool

    public init(message: String, isInline: Bool = false, onRetry: (() -> Void)? = nil) {
        self.message = message
        self.isInline = isInline
        self.onRetry = onRetry
    }

    public var body: some View {
        let localizedMessage = Bundle.module.localizedString(forKey: message, value: message, table: nil)
        let shape = ConcentricRectangle(corners: .concentric(minimum: .fixed(VaultTokens.compactRadius)), isUniform: true)
        HStack(alignment: .center, spacing: VaultTokens.Spacing.sm) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(VaultTokens.Colors.weak)
                .accessibilityHidden(true)
            Text(localizedMessage)
                .font(VaultTokens.Typography.footnote)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: VaultTokens.Spacing.xs)
            if let onRetry {
                Button(action: onRetry) {
                    Text("Retry", bundle: .module)
                        .font(VaultTokens.Typography.footnote.weight(.semibold))
                        #if !os(macOS)
                        .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                        #endif
                }
                .buttonStyle(.borderless)
            }
        }
        .padding(isInline ? 0 : VaultTokens.Spacing.md)
        .background(isInline ? Color.clear : VaultTokens.Colors.weak.opacity(contrast == .increased ? 0.16 : 0.10), in: shape)
        .overlay {
            if !isInline && contrast == .increased {
                shape.stroke(VaultTokens.Colors.weak.opacity(0.6), lineWidth: 1)
            }
        }
        .onAppear { VaultAccessibility.announce(localizedMessage) }
    }
}

public struct StatusNoticeBannerView: View {
    @Environment(\.colorSchemeContrast) private var contrast
    public let message: String
    public var onDismiss: (() -> Void)?

    public init(message: String, onDismiss: (() -> Void)? = nil) {
        self.message = message
        self.onDismiss = onDismiss
    }

    public var body: some View {
        let localizedMessage = Bundle.module.localizedString(forKey: message, value: message, table: nil)
        let shape = ConcentricRectangle(corners: .concentric(minimum: .fixed(VaultTokens.compactRadius)), isUniform: true)
        HStack(alignment: .center, spacing: VaultTokens.Spacing.sm) {
            Image(systemName: "info.circle.fill")
                .foregroundStyle(VaultTokens.Colors.fair)
                .accessibilityHidden(true)
            Text(localizedMessage)
                .font(VaultTokens.Typography.footnote)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: VaultTokens.Spacing.xs)
            if let onDismiss {
                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        #if !os(macOS)
                        .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                        .contentShape(Rectangle())
                        #endif
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(Text("Dismiss", bundle: .module))
            }
        }
        .padding(VaultTokens.Spacing.md)
        .background(VaultTokens.Colors.fair.opacity(contrast == .increased ? 0.18 : 0.12), in: shape)
        .overlay {
            if contrast == .increased {
                shape.stroke(VaultTokens.Colors.fair.opacity(0.6), lineWidth: 1)
            }
        }
        .onAppear { VaultAccessibility.announce(localizedMessage) }
    }
}

struct StatusPillBadge: View {
    @Environment(\.colorSchemeContrast) private var contrast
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
        .background(tint.opacity(contrast == .increased ? 0.22 : 0.14), in: Capsule())
        .overlay {
            if contrast == .increased {
                Capsule().strokeBorder(tint.opacity(0.6), lineWidth: 1)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

extension EnvironmentValues {
    @Entry var vaultDetailResetToken: String = ""
}

// MARK: - Unified CopyableFieldRow

/// Tap-to-copy row displaying a labeled value, optional secret reveal, and 1.6s `InlineCopyBadge`.
struct CopyableFieldRow: View {
    @Environment(\.vaultDetailResetToken) private var detailResetToken
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var isCopied = false
    @State private var copyTrigger = 0
    @State private var isHovering = false

    let label: Text
    let value: String
    var isSecret: Bool = false
    var isRevealed: Bool = true
    var monospaced: Bool = false
    var onCopy: () -> Void = {}
    var onToggleReveal: (() -> Void)? = nil
    var onBeginHoverReveal: (() -> Void)? = nil
    var onEndHoverReveal: (() -> Void)? = nil

    private var revealTargetDimension: CGFloat {
        #if os(macOS)
        28
        #else
        VaultTokens.Spacing.minTouchTarget
        #endif
    }

    var body: some View {
        let shape = ConcentricRectangle(corners: .concentric(minimum: .fixed(VaultTokens.compactRadius)), isUniform: true)
        HStack(alignment: .center, spacing: VaultTokens.Spacing.md) {
            Button(action: triggerCopy) {
                VStack(alignment: .leading, spacing: 2) {
                    label
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                    if isSecret {
                        ColoredSecretText(
                            value.replacingOccurrences(of: "\n", with: " "),
                            font: VaultTokens.Typography.monospacedSecret,
                            isRevealed: isRevealed,
                            lineLimit: 1
                        )
                        .truncationMode(.tail)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .environment(\.layoutDirection, .leftToRight)
                    } else {
                        Text(value)
                            .font(monospaced ? VaultTokens.Typography.monospacedSecret : VaultTokens.Typography.body)
                            .foregroundStyle(.primary)
                            .lineLimit(2)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
                .accessibilityElement(children: .combine)
            }
            .buttonStyle(.plain)
            .accessibilityHint(Text("Copies to clipboard", bundle: .module))

            if isSecret, let onToggleReveal {
                Button(action: onToggleReveal) {
                    Image(systemName: isRevealed ? "eye.slash" : "eye")
                        .foregroundStyle(.secondary)
                        .frame(minWidth: revealTargetDimension, minHeight: revealTargetDimension)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(isRevealed ? Text("Hide secret", bundle: .module) : Text("Reveal secret", bundle: .module))
                #if os(macOS)
                .help(isRevealed ? Text("Hide secret", bundle: .module) : Text("Reveal secret", bundle: .module))
                #endif
            }

            InlineCopyBadge(isPresented: $isCopied, trigger: copyTrigger)
        }
        .padding(.vertical, 6)
        .padding(.horizontal, 8)
        .background(isHovering ? VaultTokens.Colors.subtleFill : Color.clear, in: shape)
        #if os(macOS)
        .onHover { hovering in
            withAnimation(VaultMotion.snappy(reduceMotion: reduceMotion)) {
                isHovering = hovering
            }
            if hovering { onBeginHoverReveal?() } else { onEndHoverReveal?() }
        }
        #endif
        .sensoryFeedback(.impact(weight: .light), trigger: copyTrigger)
        .onChange(of: detailResetToken) { _, _ in isCopied = false }
        .onChange(of: value) { _, _ in isCopied = false }
    }

    private func triggerCopy() {
        onCopy()
        copyTrigger &+= 1
        isCopied = true
    }
}
