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
        let shape = ConcentricRectangle(corners: .concentric(minimum: .fixed(cornerRadius)), isUniform: true)
        let isHighContrast = colorSchemeContrast == .increased

        content
            .padding(padding)
            .background(VaultTokens.Colors.cardBackground, in: shape)
            .overlay {
                if isHighContrast {
                    shape.stroke(VaultTokens.Colors.highContrastBorder, lineWidth: 2)
                } else {
                    #if os(macOS)
                    shape.stroke(VaultTokens.Colors.separator.opacity(0.45), lineWidth: 1)
                    #endif
                }
            }
            .clipShape(shape)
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
                .transition(VaultMotion.receiptTransition(reduceMotion: reduceMotion))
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

// MARK: - ItemTileBadge

/// Purely visual rounded-square icon or monogram tile.
public struct ItemTileBadge: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast

    private let symbolName: String?
    private let monogram: String?
    private let accentColor: Color
    private let size: CGFloat

    public init(
        symbolName: String? = nil,
        monogram: String? = nil,
        accentColor: Color = .accentColor,
        size: CGFloat = 36
    ) {
        self.symbolName = symbolName
        self.monogram = monogram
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

        ZStack {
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
        .frame(width: size, height: size)
        .overlay {
            if isHighContrast {
                shape.strokeBorder(accentColor.opacity(0.75), lineWidth: 1)
            } else if colorScheme == .dark {
                shape.strokeBorder(accentColor.opacity(0.28), lineWidth: 0.5)
            }
        }
        .accessibilityHidden(true)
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
