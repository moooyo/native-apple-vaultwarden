import SwiftUI
#if canImport(AppKit)
import AppKit
#elseif canImport(UIKit)
import UIKit
#endif

/// Central design tokens for OpenVault surfaces across iOS and macOS.
public enum VaultTokens: Sendable {
    /// Layout spacing scale aligned with Apple HIG and OpenVault platform rhythm.
    public enum Spacing: Sendable {
        /// 4 pt — hairline gaps between tightly paired elements.
        public static let xxs: CGFloat = 4
        /// 6 pt — compact inline gaps.
        public static let xs: CGFloat = 6
        /// 8 pt — standard inter-control spacing.
        public static let sm: CGFloat = 8
        /// 12 pt — intra-card content spacing.
        public static let md: CGFloat = 12
        /// 16 pt — group margins and card padding.
        public static let lg: CGFloat = 16
        /// 24 pt — section separation.
        public static let xl: CGFloat = 24
        /// 32 pt — top-level hero rhythm.
        public static let xxl: CGFloat = 32

        /// Minimum interactive hit target dimension (44 pt).
        public static let minTouchTarget: CGFloat = 44
    }

    /// Primary content card corner radius: 12 pt on macOS, 26 pt on iOS/iPadOS.
    public static var cardCornerRadius: CGFloat {
        #if os(macOS)
        12
        #else
        26
        #endif
    }

    /// Rounded-square item tile corner radius (10 pt).
    public static let tileCornerRadius: CGFloat = 10

    /// Compact badge, field, and nested control corner radius (8 pt).
    public static let compactRadius: CGFloat = 8

    /// Computes a concentric inner radius for a nested shape inset within an outer container.
    public static func concentricRadius(
        outer: CGFloat = cardCornerRadius,
        inset: CGFloat
    ) -> CGFloat {
        max(compactRadius, outer - max(0, inset))
    }

    /// Typography roles aligned with platform HIG scales: iOS/iPadOS roles scale with Dynamic Type,
    /// while macOS uses fixed desktop-density sizes for display/chrome roles (22pt title, 15pt
    /// section title, 13pt subheadline, 11pt footnote/caption) alongside semantic text styles for
    /// `largeTitle`, `headline`, `body`, and monospaced roles.
    public enum Typography: Sendable {
        public static let largeTitle: Font = .largeTitle.weight(.bold)
        public static var title: Font {
            #if os(macOS)
            .system(size: 22, weight: .bold)
            #else
            .title2.weight(.bold)
            #endif
        }
        public static var sectionTitle: Font {
            #if os(macOS)
            .system(size: 15, weight: .semibold)
            #else
            .title3.weight(.semibold)
            #endif
        }
        public static let headline: Font = .headline
        public static let body: Font = .body
        public static var subheadline: Font {
            #if os(macOS)
            .system(size: 13)
            #else
            .subheadline
            #endif
        }
        public static var footnote: Font {
            #if os(macOS)
            .system(size: 11)
            #else
            .footnote
            #endif
        }
        public static var caption: Font {
            #if os(macOS)
            .system(size: 11)
            #else
            .caption
            #endif
        }
        public static let monospacedCode: Font = .system(.title3, design: .monospaced).weight(.semibold)
        public static let monospacedCodeLarge: Font = .system(.largeTitle, design: .monospaced).weight(.bold)
        public static let monospacedSecret: Font = .system(.body, design: .monospaced)
    }

    /// Semantic status, secret syntax, and adaptive surface colors.
    public enum Colors: Sendable {
        // MARK: Semantic status
        public static let weak: Color = .red
        public static let fair: Color = .orange
        public static let good: Color = .blue
        public static let strong: Color = .green
        public static let expiring: Color = .orange
        /// Fixed system orange for Pinned stars and Pinned sidebar item.
        public static let pinned: Color = .orange

        // MARK: Secret character classes
        public static let secretLetter: Color = .primary
        public static let secretDigit: Color = .indigo
        public static let secretSymbol: Color = .pink

        // MARK: High-contrast foreground on accent fill
        /// Returns black text over accent fills in dark high-contrast mode (9.76:1),
        /// and white otherwise.
        public static func onAccentForeground(
            colorScheme: ColorScheme,
            contrast: ColorSchemeContrast
        ) -> Color {
            (colorScheme == .dark && contrast == .increased) ? .black : .white
        }

        // MARK: Adaptive surfaces
        public static var cardBackground: Color {
            #if os(macOS)
            Color(nsColor: NSColor(name: nil) { appearance in
                let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
                return isDark
                    ? NSColor(calibratedWhite: 0.165, alpha: 1.0)
                    : NSColor.white
            })
            #else
            Color(uiColor: .secondarySystemGroupedBackground)
            #endif
        }

        public static var groupedBackground: Color {
            #if os(macOS)
            Color(nsColor: NSColor(name: nil) { appearance in
                let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
                return isDark
                    ? NSColor(calibratedWhite: 0.11, alpha: 1.0)
                    : NSColor(calibratedWhite: 0.955, alpha: 1.0)
            })
            #else
            Color(uiColor: .systemGroupedBackground)
            #endif
        }

        public static var subtleFill: Color {
            #if os(macOS)
            Color(nsColor: .tertiarySystemFill)
            #else
            Color(uiColor: .tertiarySystemFill)
            #endif
        }

        public static var separator: Color {
            #if os(macOS)
            Color(nsColor: .separatorColor)
            #else
            Color(uiColor: .separator)
            #endif
        }

        public static var placeholderText: Color {
            #if os(macOS)
            Color(nsColor: .placeholderTextColor)
            #else
            Color(uiColor: .placeholderText)
            #endif
        }

        #if os(macOS)
        public static var selectedContentBackground: Color {
            Color(nsColor: .selectedContentBackgroundColor)
        }
        #endif

        public static var highContrastBorder: Color {
            Color.primary.opacity(0.45)
        }
    }

    /// Resource bundle containing design-system assets and localization catalogs.
    public static var resourceBundle: Bundle { .module }
}

/// Localization lookup helpers backed by `VaultDesignSystem`'s `Bundle.module`.
public enum VaultDesignStrings: Sendable {
    public static let copiedKey = "Copied"
    public static let copyKey = "Copy"
    public static let revealSecretKey = "Reveal secret"
    public static let hideSecretKey = "Hide secret"
    public static let verificationCodeKey = "Verification code"
    public static let timeRemainingKey = "Time remaining"
    public static let undoKey = "Undo"
    public static let dismissKey = "Dismiss"

    /// Resolves a design-system localization key from `Bundle.module`.
    public static func localized(
        _ key: String,
        locale: Locale? = nil
    ) -> String {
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

    /// Resolves a formatted countdown accessibility value from `Bundle.module`.
    public static func secondsRemaining(
        _ seconds: Int,
        locale: Locale? = nil
    ) -> String {
        let clamped = max(0, seconds)
        if let locale {
            var resource = LocalizedStringResource(
                "\(clamped) seconds remaining",
                bundle: .atURL(Bundle.module.bundleURL)
            )
            resource.locale = locale
            return String(localized: resource)
        }
        return String(localized: "\(clamped) seconds remaining", bundle: .module)
    }
}

/// Brand mark image helper loading `"OpenVaultMark"` from `Bundle.module`.
public struct OpenVaultMark: View {
    nonisolated public static let assetName = "OpenVaultMark"

    /// Raw SwiftUI `Image` loaded from `VaultDesignSystem`'s asset catalog.
    nonisolated public static var image: Image {
        Image(assetName, bundle: .module)
    }

    public let size: CGFloat

    public init(size: CGFloat = 48) {
        self.size = size
    }

    public var body: some View {
        Self.image
            .resizable()
            .scaledToFit()
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}
