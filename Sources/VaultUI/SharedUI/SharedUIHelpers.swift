import Foundation
import LocalAuthentication
import SwiftUI
import Synchronization
import VaultBase
import VaultCore

// MARK: - Biometry Display Helper

/// Detects the active device biometry type so iPads with Touch ID and Macs never display Face ID copy.
/// Caches the `LAContext.canEvaluatePolicy` result with a 30-second TTL so SwiftUI `body` passes
/// and password keystrokes never perform synchronous `coreauthd` XPC round-trips on the MainActor.
public struct VaultBiometryDisplay: Sendable {
    private static let cacheTTL: Duration = .seconds(30)
    private static let cache = Mutex<(type: LABiometryType, fetchedAt: ContinuousClock.Instant)?>(nil)

    public let biometryType: LABiometryType

    public static var current: VaultBiometryDisplay { VaultBiometryDisplay() }

    public init() {
        biometryType = Self.cachedBiometryType()
    }

    private static func cachedBiometryType() -> LABiometryType {
        let now = ContinuousClock.now
        if let cached = cache.withLock({ $0 }), now - cached.fetchedAt < cacheTTL {
            return cached.type
        }
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        let resolved = context.biometryType
        cache.withLock { $0 = (resolved, now) }
        return resolved
    }

    public var symbolName: String {
        switch biometryType {
        case .faceID: "faceid"
        case .touchID: "touchid"
        default: "person.badge.key"
        }
    }

    public var unlockTitle: Text {
        switch biometryType {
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

@MainActor
func vaultSignOutConsequenceMessage() -> String {
    #if os(macOS)
    String(localized: "The cached vault on this Mac will be removed. Any unsynced changes will be lost.", bundle: .module)
    #else
    if UIDevice.current.userInterfaceIdiom == .pad {
        return String(localized: "The cached vault on this iPad will be removed. Any unsynced changes will be lost.", bundle: .module)
    }
    return String(localized: "The cached vault on this iPhone will be removed. Any unsynced changes will be lost.", bundle: .module)
    #endif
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
        let dateFormatter = Date.FormatStyle().month(.abbreviated).day()
        let folderName = folderID.flatMap { folderNamesByID[$0] }.flatMap { $0.isEmpty ? nil : $0 }

        #if os(macOS)
        if isTrashed {
            let dateStr = (deletedDate ?? revisionDate).formatted(dateFormatter)
            return String(localized: "\(dateStr) moved to Trash", bundle: .module)
        } else if isArchived {
            let dateStr = (archivedDate ?? revisionDate).formatted(dateFormatter)
            return String(localized: "\(dateStr) archived", bundle: .module)
        }
        #else
        if isTrashed {
            let dateStr = (deletedDate ?? revisionDate).formatted(dateFormatter)
            let deletedPart = String(localized: "Deleted \(dateStr)", bundle: .module)
            if let folderName {
                return "\(deletedPart) · " + String(localized: "Was in \"\(folderName)\"", bundle: .module)
            }
            return deletedPart
        } else if isArchived {
            let dateStr = (archivedDate ?? revisionDate).formatted(dateFormatter)
            let archivedPart = String(localized: "Archived \(dateStr)", bundle: .module)
            if let folderName {
                return "\(archivedPart) · " + String(localized: "Was in \"\(folderName)\"", bundle: .module)
            }
            return archivedPart
        }
        #endif

        var parts: [String] = []
        if let folderName { parts.append(folderName) }
        if let subtitle, !subtitle.isEmpty { parts.append(subtitle) }
        return parts.joined(separator: " · ")
    }

    /// Resolves the brand monogram tile for an item, honoring the "Show Website Icons" preference.
    @MainActor
    func tileBadge(size: CGFloat, showWebsiteIcons: Bool = true) -> ItemTileBadge {
        let lower = name.lowercased()
        if lower.contains("wi"),
           lower.contains("wifi") || lower.contains("wi-fi") || lower.contains("wi\u{2011}fi") {
            return ItemTileBadge(
                symbolName: "wifi",
                monogram: nil,
                accentColor: .cyan,
                size: size,
                preferSymbol: true
            )
        }
        if !showWebsiteIcons {
            return ItemTileBadge(
                symbolName: type.symbolName,
                monogram: nil,
                accentColor: type.accentColor,
                size: size,
                preferSymbol: true
            )
        }
        let tileColor: Color
        let fgOverride: Color?
        switch type {
        case .login:
            if lower.contains("netflix") {
                tileColor = Color(red: 0.08, green: 0.08, blue: 0.08)
                fgOverride = Color(red: 1.0, green: 0.30, blue: 0.33)
            } else {
                tileColor = ItemTileBadge.deterministicBrandColor(for: lower, fallback: type.accentColor)
                fgOverride = nil
            }
        case .card:
            tileColor = .green
            fgOverride = nil
        case .identity:
            tileColor = .purple
            fgOverride = nil
        case .secureNote:
            tileColor = .orange
            fgOverride = nil
        case .sshKey:
            tileColor = .teal
            fgOverride = nil
        }
        return ItemTileBadge(
            symbolName: type.symbolName,
            monogram: type == .sshKey ? nil : name,
            accentColor: tileColor,
            foregroundColor: fgOverride,
            size: size,
            preferSymbol: type == .sshKey
        )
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
        case .organizationDuo: "Duo (Organization)"
        case .webAuthn: "WebAuthn Security Key"
        case .recoveryCode: "Recovery Code"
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

extension SSHApprovalPolicyPreference {
    var localizationKey: LocalizedStringKey {
        switch self {
        case .askEveryTime: "Once"
        case .cache15Minutes: "15 Minutes"
        case .cache30Minutes: "30 Minutes"
        case .cache1Hour: "1 Hour"
        case .cache6Hours: "6 Hours"
        case .untilVaultLocks: "Until Vault Locks"
        }
    }
    var labelText: Text { Text(localizationKey, bundle: .module) }
}

extension AutoLockPolicy {
    static let iosPresets: [AutoLockPolicy] = [
        .immediately, .minutes(1), .minutes(5), .minutes(15), .minutes(60), .never,
    ]

    static let macPresets: [AutoLockPolicy] = [
        .immediately, .minutes(1), .minutes(5), .minutes(15), .minutes(60), .onSleep,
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
        case .pbkdf2: return "PBKDF2"
        case .argon2id: return "Argon2id"
        }
    }

    var detailedDisplayName: String {
        switch self {
        case .pbkdf2(let iterations):
            let formatted = iterations.formatted(.number)
            return String(localized: "PBKDF2 · \(formatted) iterations", bundle: .module)
        case .argon2id(let iterations, let memoryMiB, _):
            return String(localized: "Argon2id · \(iterations) iterations · \(memoryMiB) MiB", bundle: .module)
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
        let shape = ConcentricRectangle(corners: .concentric(minimum: .fixed(VaultTokens.compactRadius)), isUniform: true)
        HStack(alignment: .center, spacing: VaultTokens.Spacing.sm) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(VaultTokens.Colors.weak)
                .accessibilityHidden(true)
            Text(verbatim: message)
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
        .onAppear { VaultAccessibility.announce(message) }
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
        let shape = ConcentricRectangle(corners: .concentric(minimum: .fixed(VaultTokens.compactRadius)), isUniform: true)
        HStack(alignment: .center, spacing: VaultTokens.Spacing.sm) {
            Image(systemName: "info.circle.fill")
                .foregroundStyle(VaultTokens.Colors.fair)
                .accessibilityHidden(true)
            Text(verbatim: message)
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
        .onAppear { VaultAccessibility.announce(message) }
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
/// On macOS, uses a horizontal `label (88pt) | value` layout with in-place hover reveal (no eye button)
/// and a 0.45s Large Type popover for long secrets.
struct CopyableFieldRow: View {
    @Environment(\.vaultDetailResetToken) private var detailResetToken
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var isCopied = false
    @State private var copyTrigger = 0
    @State private var isHovering = false
    @State private var showLargeTypePopover = false
    @State private var hoverPopoverTask: Task<Void, Never>?

    let label: Text
    let value: String
    var isSecret: Bool = false
    var isRevealed: Bool = true
    var monospaced: Bool = false
    var maskedDisplayOverride: String? = nil
    var maskedDisplayText: Text? = nil
    var disableMacHoverReveal: Bool = false
    var onCopy: () -> Void = {}
    var onToggleReveal: (() -> Void)? = nil
    var onBeginHoverReveal: (() -> Void)? = nil
    var onEndHoverReveal: (() -> Void)? = nil

    private var singleLineSecret: String {
        value.replacingOccurrences(of: "\n", with: " ")
    }

    private var isLongSecret: Bool {
        isSecret && !disableMacHoverReveal && singleLineSecret.count > 26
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
        let effectiveRevealed = isSecret ? (isRevealed || (!disableMacHoverReveal && isHovering)) : true
        let showMacRevealButton = isSecret && disableMacHoverReveal && onToggleReveal != nil
        return HStack(alignment: .center, spacing: 8) {
            Button(action: triggerCopy) {
                HStack(alignment: .center, spacing: 12) {
                    label
                        .font(VaultTokens.Typography.macBody)
                        .foregroundStyle(.secondary)
                        .frame(width: 88, alignment: .leading)
                        .lineLimit(1)

                    Group {
                        if isSecret {
                            if effectiveRevealed {
                                ColoredSecretText(
                                    singleLineSecret,
                                    font: VaultTokens.Typography.macMonospacedSecret,
                                    isRevealed: true,
                                    lineLimit: 1
                                )
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .mask {
                                    if isLongSecret {
                                        LinearGradient(
                                            stops: [
                                                .init(color: .black, location: 0),
                                                .init(color: .black, location: 0.82),
                                                .init(color: .clear, location: 1.0),
                                            ],
                                            startPoint: .leading,
                                            endPoint: .trailing
                                        )
                                    } else {
                                        Rectangle()
                                    }
                                }
                            } else if let maskedDisplayText {
                                maskedDisplayText
                                    .font(VaultTokens.Typography.macBody)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            } else if let maskedDisplayOverride {
                                Text(maskedDisplayOverride)
                                    .font(monospaced ? VaultTokens.Typography.macMonospacedSecret : VaultTokens.Typography.macBody)
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            } else {
                                Text("••••••••••••••")
                                    .font(VaultTokens.Typography.macMonospacedSecret)
                                    .tracking(1.5)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                        } else {
                            Text(value)
                                .font(monospaced ? VaultTokens.Typography.macMonospacedSecret : .system(size: 14))
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    .animation(VaultMotion.snappy(reduceMotion: reduceMotion), value: effectiveRevealed)

                    if isCopied {
                        InlineCopyBadge(isPresented: $isCopied, trigger: copyTrigger)
                    } else if isHovering {
                        HStack(spacing: 4) {
                            Image(systemName: "doc.on.doc")
                                .font(.system(size: 11))
                            Text("Copy", bundle: .module)
                                .font(.system(size: 12))
                        }
                        .foregroundStyle(.secondary)
                        .fixedSize()
                        .accessibilityHidden(true)
                    }
                }
                .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint(Text("Copies to clipboard", bundle: .module))

            if showMacRevealButton, let onToggleReveal {
                Button(action: onToggleReveal) {
                    Image(systemName: isRevealed ? "eye.slash" : "eye")
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                        .frame(width: 28, height: 28)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel(isRevealed ? Text("Hide secret", bundle: .module) : Text("Reveal secret", bundle: .module))
            }
        }
        .padding(.leading, 16)
        .padding(.trailing, showMacRevealButton ? 10 : 16)
        .background(isHovering ? Color.primary.opacity(0.045) : Color.clear)
        .onHover { hovering in
            withAnimation(VaultMotion.snappy(reduceMotion: reduceMotion)) { isHovering = hovering }
            if hovering {
                onBeginHoverReveal?()
                if isLongSecret {
                    hoverPopoverTask?.cancel()
                    hoverPopoverTask = Task {
                        try? await Task.sleep(for: .milliseconds(450))
                        guard !Task.isCancelled else { return }
                        showLargeTypePopover = true
                    }
                }
            } else {
                hoverPopoverTask?.cancel()
                hoverPopoverTask = nil
                showLargeTypePopover = false
                onEndHoverReveal?()
            }
        }
        .popover(isPresented: $showLargeTypePopover, arrowEdge: .bottom) {
            LargeTypeSecretPopoverView(secret: singleLineSecret)
        }
        .onChange(of: detailResetToken) { _, _ in
            isCopied = false
            showLargeTypePopover = false
            hoverPopoverTask?.cancel()
            hoverPopoverTask = nil
            if isHovering {
                isHovering = false
                onEndHoverReveal?()
            }
        }
        .onChange(of: value) { _, _ in
            isCopied = false
            showLargeTypePopover = false
            hoverPopoverTask?.cancel()
            hoverPopoverTask = nil
        }
        .onDisappear {
            hoverPopoverTask?.cancel()
            hoverPopoverTask = nil
            showLargeTypePopover = false
            if isHovering {
                isHovering = false
                onEndHoverReveal?()
            }
        }
    }
    #endif

    private var iosRowBody: some View {
        HStack(alignment: .center, spacing: VaultTokens.Spacing.md) {
            Button(action: triggerCopy) {
                VStack(alignment: .leading, spacing: 2) {
                    label
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                    if isSecret {
                        if !isRevealed, let maskedDisplayText {
                            maskedDisplayText
                                .font(VaultTokens.Typography.body)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        } else if !isRevealed, let maskedDisplayOverride {
                            Text(maskedDisplayOverride)
                                .font(VaultTokens.Typography.monospacedSecret)
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        } else {
                            ColoredSecretText(
                                singleLineSecret,
                                font: VaultTokens.Typography.monospacedSecret,
                                isRevealed: isRevealed,
                                lineLimit: 1
                            )
                            .truncationMode(.tail)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .environment(\.layoutDirection, .leftToRight)
                        }
                    } else {
                        Text(value)
                            .font(monospaced ? VaultTokens.Typography.monospacedSecret : VaultTokens.Typography.body)
                            .foregroundStyle(.primary)
                            .lineLimit(2)
                    }
                }
                .frame(maxWidth: .infinity, minHeight: 48, alignment: .leading)
                .contentShape(Rectangle())
                .accessibilityElement(children: .combine)
            }
            .buttonStyle(.plain)
            .accessibilityHint(Text("Copies to clipboard", bundle: .module))

            InlineCopyBadge(isPresented: $isCopied, trigger: copyTrigger)

            if isSecret, let onToggleReveal {
                Button(action: onToggleReveal) {
                    Image(systemName: isRevealed ? "eye.slash" : "eye")
                        .foregroundStyle(Color.secondary)
                        .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel(isRevealed ? Text("Hide secret", bundle: .module) : Text("Reveal secret", bundle: .module))
            }
        }
        .padding(.vertical, 8)
        .padding(.horizontal, 16)
        .frame(minHeight: 64)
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

public extension View {
    /// Prevents macOS/iOS system Password AutoFill ("Passwords…" / Keychain bar) from popping up
    /// on OpenVault's own master-password and vault-secret inputs.
    func disablePasswordAutoFill() -> some View {
        #if os(macOS)
        self
            .textContentType(NSTextContentType(rawValue: "none"))
            .autocorrectionDisabled(true)
        #elseif canImport(UIKit)
        self
            .textContentType(UITextContentType(rawValue: "none"))
            .autocorrectionDisabled(true)
        #else
        self.autocorrectionDisabled(true)
        #endif
    }
}

#if os(macOS)
extension View {
    /// Renders a consistent muted placeholder behind macOS `.plain` text/secure fields,
    /// avoiding AppKit's bright unfocused placeholder tint on inactive windows.
    func macPlaceholder<P: View>(
        when isEmpty: Bool,
        alignment: Alignment = .leading,
        singleLine: Bool = true,
        @ViewBuilder _ prompt: () -> P
    ) -> some View {
        ZStack(alignment: alignment) {
            if isEmpty {
                prompt()
                    .foregroundStyle(VaultTokens.Colors.placeholderText)
                    .lineLimit(singleLine ? 1 : nil)
                    .truncationMode(.tail)
                    .allowsHitTesting(false)
                    .accessibilityHidden(true)
            }
            self
        }
    }
}

/// Native macOS toolbar search field placed directly in `.primaryAction` so detail action buttons
/// (`[Edit] | [Archive, Trash, Info]`) sit flush right beside Search in a 3-column `NavigationSplitView`.
public struct MacToolbarSearchField: View {
    @Binding private var text: String
    @Binding private var isPresented: Bool
    private let prompt: Text
    @FocusState private var isFocused: Bool

    public init(text: Binding<String>, isPresented: Binding<Bool>, prompt: Text) {
        self._text = text
        self._isPresented = isPresented
        self.prompt = prompt
    }

    public var body: some View {
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)

            TextField("", text: $text)
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(.system(size: 13))
                .focused($isFocused)
                .macPlaceholder(when: text.isEmpty) {
                    prompt.font(.system(size: 13))
                }
                .onExitCommand {
                    if !text.isEmpty {
                        text = ""
                    } else {
                        isFocused = false
                        isPresented = false
                    }
                }
                .accessibilityLabel(prompt)

            if !text.isEmpty {
                Button { text = "" } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(Text("Clear search", bundle: .module))
            }
        }
        .padding(.horizontal, 10)
        .frame(width: 210, height: 28)
        .onAppear {
            if isPresented { isFocused = true }
        }
        .onChange(of: isPresented) { _, presented in
            if presented { isFocused = true }
        }
        .onChange(of: isFocused) { _, focused in
            if !focused && isPresented { isPresented = false }
        }
    }
}

/// Large Type secret popover displaying characters in groups of 4 with 1-based position indices.
struct LargeTypeSecretPopoverView: View {
    let secret: String

    private var groups: [[(index: Int, char: Character)]] {
        let indexed = Array(secret.enumerated()).map { (index: $0.offset + 1, char: $0.element) }
        var result: [[(index: Int, char: Character)]] = []
        var i = 0
        while i < indexed.count {
            result.append(Array(indexed[i..<min(i + 4, indexed.count)]))
            i += 4
        }
        return result
    }

    var body: some View {
        let cols = [GridItem(.adaptive(minimum: 94), spacing: 12, alignment: .leading)]
        LazyVGrid(columns: cols, alignment: .leading, spacing: 10) {
            ForEach(Array(groups.enumerated()), id: \.offset) { _, group in
                HStack(spacing: 2) {
                    ForEach(group, id: \.index) { cell in
                        VStack(spacing: 0) {
                            Text(String(cell.char))
                                .font(.system(size: 20, weight: .semibold, design: .monospaced))
                                .foregroundStyle(color(for: cell.char))
                            Text("\(cell.index)")
                                .font(.system(size: 10))
                                .monospacedDigit()
                                .foregroundStyle(.secondary)
                        }
                        .frame(width: 22)
                    }
                }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .frame(minWidth: 260, maxWidth: 440)
        .privacySensitive()
    }

    private func color(for ch: Character) -> Color {
        switch ColoredSecretText.classify(ch) {
        case .digit: VaultTokens.Colors.secretDigit
        case .symbol: VaultTokens.Colors.secretSymbol
        case .letter: VaultTokens.Colors.secretLetter
        }
    }
}
#endif
