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
                    shape.stroke(VaultTokens.Colors.separator, lineWidth: 1)
                }
                #if os(macOS)
                if !isHighContrast {
                    shape.stroke(VaultTokens.Colors.separator.opacity(0.6), lineWidth: 0.5)
                }
                #endif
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
    @Environment(\.colorScheme) private var colorScheme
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
    nonisolated public static func attributedSecret(_ secret: String, colorScheme: ColorScheme = .light) -> AttributedString {
        var result = AttributedString()
        var currentKind: SecretCharacterKind?
        var runStart = secret.startIndex
        var index = secret.startIndex

        func flushRun(end: String.Index, kind: SecretCharacterKind) {
            guard runStart < end else { return }
            var segment = AttributedString(secret[runStart..<end])
            switch kind {
            case .digit:
                segment.foregroundColor = VaultTokens.Colors.accessibleSecretDigit(colorScheme: colorScheme)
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
                Text(Self.attributedSecret(secret, colorScheme: colorScheme))
                    .environment(\.layoutDirection, .leftToRight)
            } else {
                Text(String(repeating: "•", count: max(8, min(secret.count, 14))))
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

/// Unboxed inline `"Copied"` receipt with green checkmark that automatically dismisses after 1.6 seconds.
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
                        #if os(macOS)
                        .font(.system(size: 12, weight: .bold))
                        #else
                        .font(.system(size: 14, weight: .bold))
                        #endif
                        .foregroundStyle(.green)
                        .transition(reduceMotion ? .opacity : .scale(scale: 0.4).combined(with: .opacity))
                        .accessibilityHidden(true)
                    Text("Copied", bundle: .module)
                        #if os(macOS)
                        .font(.system(size: 12, weight: .medium))
                        #else
                        .font(.subheadline)
                        #endif
                        .foregroundStyle(.primary)
                }
                .fixedSize()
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
            isPresented = false
        }
    }
}

// MARK: - ItemTileBadge

/// Solid-fill rounded-square brand monogram or icon tile matching the Liquid Glass design system (`.bt`).
public struct ItemTileBadge: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast
    @Environment(\.self) private var environment
    @ScaledMetric(relativeTo: .body) private var scaleFactor: CGFloat = 1

    private let symbolName: String?
    private let monogram: String?
    private let accentColor: Color
    private let foregroundOverride: Color?
    private let size: CGFloat
    private let preferSymbol: Bool

    public init(
        symbolName: String? = nil,
        monogram: String? = nil,
        accentColor: Color = .accentColor,
        foregroundColor: Color? = nil,
        size: CGFloat = 36,
        preferSymbol: Bool = false
    ) {
        self.symbolName = symbolName
        self.monogram = monogram
        self.accentColor = accentColor
        self.foregroundOverride = foregroundColor
        self.size = size
        self.preferSymbol = preferSymbol
    }

    /// Normalizes a monogram string to a single uppercase glyph (matching `.bt` brand tiles).
    nonisolated public static func normalizedMonogram(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let first = trimmed.first else { return nil }
        return String(first).uppercased()
    }

    nonisolated private static let brandPalette: [Color] = [
        .blue,
        .indigo,
        Color(red: 0.05, green: 0.52, blue: 0.52),
        Color(red: 0.0, green: 0.50, blue: 0.68),
        .orange,
        .pink,
        .purple,
        Color(red: 0.14, green: 0.58, blue: 0.28),
    ]

    /// Deterministic system-color palette for brand monogram tiles when an item has no fixed brand color.
    nonisolated public static func deterministicBrandColor(for name: String, fallback: Color) -> Color {
        let lower = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower.contains("github") { return Color(red: 0.106, green: 0.122, blue: 0.137) }
        if lower.contains("google") || lower.contains("gmail") { return Color(red: 0.227, green: 0.471, blue: 0.878) }
        if lower.contains("dropbox") { return Color(red: 0.0, green: 0.380, blue: 1.0) }
        if lower.contains("gitlab") { return Color(red: 0.761, green: 0.255, blue: 0.047) }
        if lower.contains("microsoft") || lower.contains("outlook") { return Color(red: 0.0, green: 0.404, blue: 0.722) }
        if lower.contains("apple") || lower.contains("icloud") { return Color(red: 0.18, green: 0.19, blue: 0.22) }
        if lower.contains("netflix") { return Color(red: 0.08, green: 0.08, blue: 0.08) }
        if lower.contains("alipay") || lower.contains("支付宝") { return Color(red: 0.086, green: 0.408, blue: 0.890) }
        if lower.contains("wechat") || lower.contains("微信") { return .green }
        if lower.contains("wi-fi") || lower.contains("wi‑fi") || lower.contains("wifi") { return Color(red: 0.0, green: 0.54, blue: 0.72) }
        if lower.isEmpty { return fallback }
        var hash: UInt64 = 2_166_136_261
        for byte in lower.utf8 {
            hash ^= UInt64(byte)
            hash = hash &* 16_777_619
        }
        return brandPalette[Int(hash % UInt64(brandPalette.count))]
    }

    public var body: some View {
        let resolvedSize = size * min(scaleFactor, 1.35)
        let cornerRadius = max(7, round(resolvedSize * VaultTokens.tileCornerFraction))
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        let resolvedFill = accentColor.resolve(in: environment)
        let fillLuminance = 0.2126 * Double(resolvedFill.linearRed)
            + 0.7152 * Double(resolvedFill.linearGreen)
            + 0.0722 * Double(resolvedFill.linearBlue)
        let defaultForeground: Color = if fillLuminance < 0.28 {
            .white
        } else {
            VaultTokens.Colors.onFill(colorScheme: colorScheme, contrast: colorSchemeContrast)
        }
        let fgColor = foregroundOverride ?? defaultForeground
        let resolvedSymbol: String? = (symbolName?.isEmpty == false) ? symbolName : nil

        ZStack {
            shape.fill(accentColor)

            if !(preferSymbol && resolvedSymbol != nil), let text = Self.normalizedMonogram(monogram) {
                Text(text)
                    .font(.system(size: resolvedSize * 0.47, weight: .semibold))
                    .foregroundStyle(fgColor)
                    .minimumScaleFactor(0.65)
                    .lineLimit(1)
            } else {
                Image(systemName: resolvedSymbol ?? "key.fill")
                    .font(.system(size: resolvedSize * 0.46, weight: .semibold))
                    .foregroundStyle(fgColor)
            }
        }
        .frame(width: resolvedSize, height: resolvedSize)
        .overlay {
            shape.strokeBorder(
                Color.white.opacity(colorScheme == .dark ? 0.20 : 0.14),
                lineWidth: colorScheme == .dark ? 1 : 0.5
            )
        }
        .accessibilityHidden(true)
    }
}

// MARK: - PasswordStrengthBar

/// Reusable 4-segment password strength indicator bar aligned with Generator and New Item screens.
public struct PasswordStrengthBar: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    public let segmentsFilled: Int
    public let tint: Color
    private let labelText: Text

    public init(segmentsFilled: Int, tint: Color, label: String) {
        self.segmentsFilled = max(0, min(4, segmentsFilled))
        self.tint = tint
        self.labelText = Text(label)
    }

    public init(segmentsFilled: Int, tint: Color, labelText: Text) {
        self.segmentsFilled = max(0, min(4, segmentsFilled))
        self.tint = tint
        self.labelText = labelText
    }

    private var segmentsRow: some View {
        HStack(spacing: 4) {
            ForEach(0..<4, id: \.self) { idx in
                Capsule()
                    .fill(idx < segmentsFilled ? tint : VaultTokens.Colors.secondaryFill)
                    .frame(height: 4)
            }
        }
        .frame(minWidth: 72)
        .accessibilityHidden(true)
    }

    public var body: some View {
        if dynamicTypeSize.isAccessibilitySize {
            VStack(alignment: .leading, spacing: 6) {
                segmentsRow
                labelText
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        } else {
            HStack(spacing: 10) {
                segmentsRow
                labelText
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .layoutPriority(1)
            }
        }
    }
}

