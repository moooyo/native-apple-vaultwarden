import SwiftUI
#if os(macOS)
import AppKit
#elseif canImport(UIKit)
import UIKit
#endif

// MARK: - VaultAccessibility

/// Cross-platform VoiceOver announcement and runtime detection helpers.
public enum VaultAccessibility {
    @MainActor
    public static var isVoiceOverRunning: Bool {
        #if os(macOS)
        return NSWorkspace.shared.isVoiceOverEnabled
        #elseif canImport(UIKit)
        return UIAccessibility.isVoiceOverRunning
        #else
        return false
        #endif
    }

    @MainActor
    public static func announce(_ message: String) {
        let trimmed = message.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        AccessibilityNotification.Announcement(trimmed).post()
    }

    @MainActor
    public static func announce(
        _ key: String.LocalizationValue,
        bundle: Bundle,
        locale: Locale? = nil
    ) {
        let localized = String(localized: key, bundle: bundle, locale: locale ?? .current)
        announce(localized)
    }
}

// MARK: - ConcentricRectangleCard

/// Content-layer card surface with continuous concentric corners and contrast-aware border.
public struct ConcentricRectangleCard<Content: View>: View {
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast

    private let cornerRadius: CGFloat
    private let padding: CGFloat
    private let content: Content

    public init(
        cornerRadius: CGFloat = VaultTokens.cardCornerRadius,
        padding: CGFloat = VaultTokens.Spacing.lg,
        @ViewBuilder content: () -> Content
    ) {
        self.cornerRadius = cornerRadius
        self.padding = padding
        self.content = content()
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        let isHighContrast = colorSchemeContrast == .increased

        content
            .padding(padding)
            .background(VaultTokens.Colors.cardBackground, in: shape)
            .overlay {
                if isHighContrast {
                    shape.strokeBorder(VaultTokens.Colors.highContrastBorder, lineWidth: 1)
                } else {
                    #if os(macOS)
                    shape.strokeBorder(VaultTokens.Colors.separator.opacity(0.45), lineWidth: 0.5)
                    #endif
                }
            }
            .clipShape(shape)
    }
}

// MARK: - GlassScrim

/// Navigation and chrome-layer Liquid Glass container with automatic accessibility fallbacks.
public struct GlassScrim<S: InsettableShape, Content: View>: View {
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast

    private let shape: S
    private let interactive: Bool
    private let content: Content

    public init(
        in shape: S,
        interactive: Bool = false,
        @ViewBuilder content: () -> Content
    ) {
        self.shape = shape
        self.interactive = interactive
        self.content = content()
    }

    public var body: some View {
        let style = GlassResolution.resolve(
            reduceTransparency: reduceTransparency,
            colorSchemeContrast: colorSchemeContrast
        )

        switch style {
        case .glass:
            content
                .glassEffect(interactive ? .regular.interactive() : .regular, in: shape)
        case .opaqueMaterial:
            content
                .background(VaultTokens.Colors.cardBackground, in: shape)
                .overlay {
                    shape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                }
                .clipShape(shape)
                .shadow(color: Color.black.opacity(0.10), radius: 12, y: 4)
        case .highContrastOpaque:
            content
                .background(VaultTokens.Colors.cardBackground, in: shape)
                .overlay {
                    shape.strokeBorder(VaultTokens.Colors.highContrastBorder, lineWidth: 1)
                }
                .clipShape(shape)
        }
    }
}

public extension GlassScrim where S == RoundedRectangle {
    /// Creates a `GlassScrim` using a continuous rounded rectangle.
    init(
        cornerRadius: CGFloat = VaultTokens.cardCornerRadius,
        interactive: Bool = false,
        @ViewBuilder content: () -> Content
    ) {
        self.init(
            in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous),
            interactive: interactive,
            content: content
        )
    }
}

// MARK: - ProminentActionButton

/// Opaque, high-contrast primary action button for content-layer workflows.
public struct ProminentActionButton: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast
    @Environment(\.isEnabled) private var isEnabled
    #if os(macOS)
    @Environment(\.controlActiveState) private var controlActiveState
    #endif

    private let title: Text
    private let systemImage: String?
    private let isLoading: Bool
    private let fullWidth: Bool
    private let action: () -> Void

    public init(
        _ titleKey: LocalizedStringKey,
        bundle: Bundle? = nil,
        systemImage: String? = nil,
        isLoading: Bool = false,
        fullWidth: Bool = true,
        action: @escaping () -> Void
    ) {
        self.title = Text(titleKey, bundle: bundle)
        self.systemImage = systemImage
        self.isLoading = isLoading
        self.fullWidth = fullWidth
        self.action = action
    }

    public init(
        title: String,
        systemImage: String? = nil,
        isLoading: Bool = false,
        fullWidth: Bool = true,
        action: @escaping () -> Void
    ) {
        self.title = Text(title)
        self.systemImage = systemImage
        self.isLoading = isLoading
        self.fullWidth = fullWidth
        self.action = action
    }

    public var body: some View {
        let fg = VaultTokens.Colors.onAccentForeground(
            colorScheme: colorScheme,
            contrast: colorSchemeContrast
        )
        let activeButton = isEnabled && !isLoading

        Button(action: action) {
            let label = HStack(spacing: VaultTokens.Spacing.sm) {
                if isLoading {
                    ProgressView()
                        .controlSize(.small)
                        .tint(activeButton ? fg : nil)
                } else if let systemImage {
                    Image(systemName: systemImage)
                }
                title
                    .fontWeight(.semibold)
            }
            .frame(maxWidth: fullWidth ? .infinity : nil)

            #if os(macOS)
            if activeButton && controlActiveState == .key && colorScheme == .dark && colorSchemeContrast == .increased {
                label.foregroundStyle(Color.black)
            } else {
                label
            }
            #else
            if activeButton {
                label
                    .foregroundStyle(fg)
                    .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
            } else {
                label
                    .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
            }
            #endif
        }
        .buttonStyle(.borderedProminent)
        .controlSize(.large)
        .disabled(isLoading)
    }
}

// MARK: - OTPCountdownBar

/// 3 pt linear OTP countdown bar that shrinks smoothly, turns orange at `<= 5s`,
/// and steps once per second under Reduce Motion.
public struct OTPCountdownBar: View {
    /// Fixed visual height of the countdown bar (3 pt).
    nonisolated public static let barHeight: CGFloat = 3

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private enum Mode {
        case fixed(secondsRemaining: TimeInterval)
        case live(expirationDate: Date)
    }

    private let mode: Mode
    private let period: TimeInterval
    private let normalColor: Color

    /// Creates a countdown bar driven by an explicit `secondsRemaining` value.
    public init(
        secondsRemaining: TimeInterval,
        period: TimeInterval = 30,
        normalColor: Color = .accentColor
    ) {
        self.mode = .fixed(secondsRemaining: secondsRemaining)
        self.period = period
        self.normalColor = normalColor
    }

    /// Creates a self-updating countdown bar targeting `expirationDate`.
    public init(
        expirationDate: Date,
        period: TimeInterval = 30,
        normalColor: Color = .accentColor
    ) {
        self.mode = .live(expirationDate: expirationDate)
        self.period = period
        self.normalColor = normalColor
    }

    public var body: some View {
        switch mode {
        case .fixed(let secondsRemaining):
            bar(for: secondsRemaining, stepDuration: 0.95)
        case .live(let expirationDate):
            TimelineView(.periodic(from: .now, by: reduceMotion ? 1.0 : 0.1)) { context in
                bar(for: expirationDate.timeIntervalSince(context.date), stepDuration: 0.12)
            }
        }
    }

    private func bar(for rawRemaining: TimeInterval, stepDuration: TimeInterval) -> some View {
        let effective = OTPRingMath.effectiveSecondsRemaining(rawRemaining, reduceMotion: reduceMotion)
        let fraction = OTPRingMath.fraction(secondsRemaining: effective, period: period)
        let expiring = OTPRingMath.isExpiring(secondsRemaining: effective)
        let fillColor = expiring ? VaultTokens.Colors.expiring : normalColor
        let wholeSeconds = Int(ceil(max(0, effective)))

        return OTPAnimatedBarTrack(
            fraction: fraction,
            fillColor: fillColor,
            reduceMotion: reduceMotion,
            stepDuration: stepDuration
        )
        .frame(height: Self.barHeight)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("Time remaining", bundle: .module))
        .accessibilityValue(Text("\(wholeSeconds) seconds remaining", bundle: .module))
    }
}

/// Internal progress track that animates smoothly downward and snaps instantaneously on period reset.
private struct OTPAnimatedBarTrack: View {
    let fraction: Double
    let fillColor: Color
    let reduceMotion: Bool
    let stepDuration: TimeInterval

    @State private var lastFraction: Double?

    var body: some View {
        let isResetting = lastFraction.map { fraction > $0 + 0.1 } ?? false
        GeometryReader { proxy in
            let width = max(0, proxy.size.width * fraction)
            ZStack(alignment: .leading) {
                Capsule()
                    .fill(VaultTokens.Colors.subtleFill)
                Capsule()
                    .fill(fillColor)
                    .frame(width: width)
                    .animation(
                        isResetting ? nil : VaultMotion.countdownStep(reduceMotion: reduceMotion, duration: stepDuration),
                        value: fraction
                    )
            }
        }
        .onChange(of: fraction, initial: true) { _, newValue in
            lastFraction = newValue
        }
    }
}

// MARK: - ColoredSecretText

/// Character classification for visual syntax highlighting of secrets.
public enum SecretCharacterKind: Sendable, Equatable, Hashable {
    case letter
    case digit
    case symbol
}

/// Monospaced secret display that visually distinguishes digits and symbols
/// and marks the content `.privacySensitive()`.
public struct ColoredSecretText: View {
    private let secret: String
    private let font: Font
    private let isRevealed: Bool
    private let lineLimit: Int?

    public init(
        _ secret: String,
        font: Font = VaultTokens.Typography.monospacedSecret,
        isRevealed: Bool = true,
        lineLimit: Int? = nil
    ) {
        self.secret = secret
        self.font = font
        self.isRevealed = isRevealed
        self.lineLimit = lineLimit
    }

    /// Classifies an individual character for visual styling.
    nonisolated public static func classify(_ character: Character) -> SecretCharacterKind {
        if character.isNumber {
            return .digit
        }
        if character.isLetter || character.isWhitespace {
            return .letter
        }
        return .symbol
    }

    /// Builds a color-coded `AttributedString` distinguishing digits and symbols,
    /// batching consecutive characters of the same class into runs to avoid per-character allocations.
    nonisolated public static func attributedSecret(_ secret: String) -> AttributedString {
        var result = AttributedString()
        var currentKind: SecretCharacterKind?
        var runStart = secret.startIndex
        var index = secret.startIndex

        func flushRun(end: String.Index, kind: SecretCharacterKind) {
            guard runStart < end else { return }
            var segment = AttributedString(secret[runStart..<end])
            switch kind {
            case .digit:
                segment.foregroundColor = VaultTokens.Colors.secretDigit
            case .symbol:
                segment.foregroundColor = VaultTokens.Colors.secretSymbol
            case .letter:
                segment.foregroundColor = VaultTokens.Colors.secretLetter
            }
            result.append(segment)
        }

        while index < secret.endIndex {
            let kind = classify(secret[index])
            if let activeKind = currentKind, activeKind != kind {
                flushRun(end: index, kind: activeKind)
                runStart = index
                currentKind = kind
            } else if currentKind == nil {
                runStart = index
                currentKind = kind
            }
            index = secret.index(after: index)
        }

        if let activeKind = currentKind {
            flushRun(end: secret.endIndex, kind: activeKind)
        }
        return result
    }

    public var body: some View {
        Group {
            if isRevealed {
                Text(Self.attributedSecret(secret))
                    .environment(\.layoutDirection, .leftToRight)
            } else {
                Text(String(repeating: "•", count: max(8, min(secret.count, 16))))
                    .foregroundStyle(.secondary)
                    .accessibilityLabel(Text("Hidden", bundle: .module))
            }
        }
        .font(font)
        .monospacedDigit()
        .lineLimit(lineLimit)
        .privacySensitive()
    }
}

// MARK: - InlineCopyBadge

/// Inline `"Copied"` receipt that automatically dismisses after 1.6 seconds.
public struct InlineCopyBadge: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.layoutDirection) private var layoutDirection
    @Environment(\.locale) private var locale

    @Binding private var isPresented: Bool
    private let duration: Duration
    private let trigger: Int

    public init(
        isPresented: Binding<Bool>,
        duration: Duration = VaultMotion.copyBadgeDuration,
        trigger: Int = 0
    ) {
        self._isPresented = isPresented
        self.duration = duration
        self.trigger = trigger
    }

    public var body: some View {
        Group {
            if isPresented {
                HStack(spacing: VaultTokens.Spacing.xxs) {
                    Image(systemName: "checkmark")
                        .font(.caption.weight(.bold))
                        .accessibilityHidden(true)
                        .transition(
                            reduceMotion
                                ? .opacity
                                : .scale(scale: 0.35).combined(with: .opacity)
                        )
                    Text("Copied", bundle: .module)
                        .font(.caption.weight(.semibold))
                }
                .foregroundStyle(.secondary)
                .padding(.horizontal, VaultTokens.Spacing.sm)
                .padding(.vertical, VaultTokens.Spacing.xxs)
                .background(VaultTokens.Colors.subtleFill, in: Capsule())
                .transition(
                    VaultMotion.receiptTransition(
                        reduceMotion: reduceMotion,
                        layoutDirection: layoutDirection
                    )
                )
                .accessibilityElement(children: .combine)
            }
        }
        .animation(
            isPresented
                ? VaultMotion.snappy(reduceMotion: reduceMotion)
                : VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.24),
            value: isPresented
        )
        .task(id: "\(isPresented)-\(trigger)") {
            guard isPresented else { return }
            VaultAccessibility.announce("Copied", bundle: .module, locale: locale)
            try? await Task.sleep(for: duration)
            guard !Task.isCancelled else { return }
            withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.24)) {
                isPresented = false
            }
        }
    }
}

// MARK: - VerificationCodeField

/// Interactive verification code field with grouped monospaced digits,
/// 3 pt countdown bar, and inline 1.6s copy receipt.
public struct VerificationCodeField: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.locale) private var locale
    @State private var isCopied = false
    @State private var copyCount = 0

    private let code: String
    private let secondsRemaining: TimeInterval
    private let period: TimeInterval
    private let font: Font
    private let useCircularCountdown: Bool
    private let onCopy: (() -> Void)?

    public init(
        code: String,
        secondsRemaining: TimeInterval,
        period: TimeInterval = 30,
        font: Font = VaultTokens.Typography.monospacedCode,
        useCircularCountdown: Bool = false,
        onCopy: (() -> Void)? = nil
    ) {
        self.code = code
        self.secondsRemaining = secondsRemaining
        self.period = period
        self.font = font
        self.useCircularCountdown = useCircularCountdown
        self.onCopy = onCopy
    }

    public var body: some View {
        let formatted = OTPRingMath.formattedCode(code)
        let expiring = OTPRingMath.isExpiring(secondsRemaining: secondsRemaining)
        let wholeSeconds = max(0, Int(ceil(secondsRemaining)))

        let fieldContent = VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
            HStack(alignment: .center, spacing: VaultTokens.Spacing.sm) {
                Text(formatted)
                    .font(font)
                    .monospacedDigit()
                    .lineLimit(1)
                    .minimumScaleFactor(0.65)
                    .foregroundStyle(expiring ? VaultTokens.Colors.expiring : .primary)
                    .environment(\.layoutDirection, .leftToRight)
                    .privacySensitive()
                    .accessibilityLabel(Text("Verification code", bundle: .module))
                    .accessibilityValue(Text(formatted))

                Spacer(minLength: VaultTokens.Spacing.sm)

                InlineCopyBadge(isPresented: $isCopied, trigger: copyCount)

                if useCircularCountdown {
                    OTPRingCountdown(
                        secondsRemaining: secondsRemaining,
                        period: period,
                        size: 28
                    )
                } else if expiring {
                    Text("\(wholeSeconds)s", bundle: .module)
                        .font(.caption.weight(.semibold))
                        .monospacedDigit()
                        .foregroundStyle(VaultTokens.Colors.expiring)
                        .contentTransition(reduceMotion ? .identity : .numericText(countsDown: true))
                        .accessibilityHidden(true)
                }

                #if !os(macOS)
                if onCopy != nil {
                    Image(systemName: "doc.on.doc")
                        .font(.subheadline)
                        .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                        .foregroundStyle(.secondary)
                        .accessibilityHidden(true)
                }
                #endif
            }

            if !useCircularCountdown {
                OTPCountdownBar(secondsRemaining: secondsRemaining, period: period)
            }
        }
        .contentShape(Rectangle())
        .vaultHaptic(.lightImpact, trigger: copyCount)

        if onCopy != nil {
            let remainingText = String(
                localized: "\(wholeSeconds) seconds remaining",
                bundle: .module,
                locale: locale
            )
            let combinedValue: String = isCopied
                ? "\(String(localized: "Copied", bundle: .module, locale: locale)), \(formatted), \(remainingText)"
                : "\(formatted), \(remainingText)"

            Button(action: triggerCopy) {
                fieldContent
                    .accessibilityHidden(true)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(Text("Verification code", bundle: .module))
            .accessibilityValue(Text(verbatim: combinedValue))
            .accessibilityHint(Text("Copy", bundle: .module))
        } else {
            fieldContent
        }
    }

    private func triggerCopy() {
        guard let onCopy else { return }
        onCopy()
        copyCount &+= 1
        isCopied = true
    }
}

// MARK: - ItemTileBadge

/// Purely visual rounded-square icon, website favicon, or monogram tile.
public struct ItemTileBadge: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast
    @Environment(\.websiteIconCache) private var websiteIconCache

    private let symbolName: String?
    private let monogram: String?
    private let iconDomain: String?
    private let accentColor: Color
    private let size: CGFloat

    public init(
        symbolName: String? = nil,
        monogram: String? = nil,
        iconDomain: String? = nil,
        accentColor: Color = .accentColor,
        size: CGFloat = 36
    ) {
        self.symbolName = symbolName
        self.monogram = monogram
        self.iconDomain = iconDomain
        self.accentColor = accentColor
        self.size = size
    }

    /// Normalizes a monogram string to at most two uppercased characters, or `nil` if blank.
    nonisolated public static func normalizedMonogram(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return String(trimmed.prefix(2)).uppercased()
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: VaultTokens.tileCornerRadius, style: .continuous)
        let isHighContrast = colorSchemeContrast == .increased
        let loadedIcon = websiteIconCache?.cachedImage(for: iconDomain)

        ZStack {
            if let loadedIcon {
                shape.fill(VaultTokens.Colors.cardBackground)
                loadedIcon
                    .resizable()
                    .interpolation(.high)
                    .aspectRatio(contentMode: .fit)
                    .padding(max(4, size * 0.14))
                    .clipShape(shape)
            } else {
                shape.fill(accentColor.opacity(isHighContrast ? 0.24 : 0.14))

                if let symbolName, !symbolName.isEmpty {
                    Image(systemName: symbolName)
                        .font(.system(size: size * 0.45, weight: .semibold))
                        .foregroundStyle(accentColor)
                } else if let text = Self.normalizedMonogram(monogram) {
                    Text(text)
                        .font(.system(size: size * 0.42, weight: .bold, design: .rounded))
                        .foregroundStyle(accentColor)
                        .minimumScaleFactor(0.6)
                        .lineLimit(1)
                } else {
                    Image(systemName: "key.fill")
                        .font(.system(size: size * 0.45, weight: .semibold))
                        .foregroundStyle(accentColor)
                }
            }
        }
        .frame(width: size, height: size)
        .overlay {
            if isHighContrast {
                shape.strokeBorder(accentColor.opacity(0.75), lineWidth: 1)
            } else if colorScheme == .dark {
                shape.strokeBorder(accentColor.opacity(0.28), lineWidth: 0.5)
            }
        }
        .task(id: iconTaskID) {
            guard let iconDomain, !iconDomain.isEmpty,
                  let cache = websiteIconCache, cache.isEnabled else {
                return
            }
            await cache.loadIcon(for: iconDomain)
        }
        .accessibilityHidden(true)
    }

    private var iconTaskID: String {
        guard let iconDomain, !iconDomain.isEmpty, let cache = websiteIconCache else { return "" }
        return "\(iconDomain)::\(cache.scopeToken)"
    }
}

#if os(macOS)
/// Attaches `window.sharingType = .none` to the hosting macOS `NSWindow` (including
/// sheets, Settings windows, and `MenuBarExtra` popovers) so secrets and live TOTP codes
/// are excluded from screen capture and screen sharing.
public extension View {
    func macScreenCaptureProtected() -> some View {
        background(
            MacWindowPrivacyConfigurator()
                .allowsHitTesting(false)
        )
    }
}

private struct MacWindowPrivacyConfigurator: NSViewRepresentable {
    func makeNSView(context: Context) -> PrivacyObserverNSView {
        PrivacyObserverNSView()
    }

    func updateNSView(_ nsView: PrivacyObserverNSView, context: Context) {
        nsView.applyWindowPrivacy()
    }

    final class PrivacyObserverNSView: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            applyWindowPrivacy()
        }

        @MainActor
        func applyWindowPrivacy() {
            guard let window else { return }
            if window.sharingType != .none {
                window.sharingType = .none
            }
        }
    }
}
#endif
