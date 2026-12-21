import SwiftUI
#if canImport(AppKit)
import AppKit
#elseif canImport(UIKit)
import UIKit
#endif

/// Central design tokens for OpenVault surfaces across iOS, iPadOS, and macOS.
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
        /// 28 pt — iPad two-column spacing and wide margins.
        public static let xxl: CGFloat = 28

        /// Minimum interactive hit target dimension (44 pt).
        public static let minTouchTarget: CGFloat = 44
    }

    /// Corner radius for grouped content cards: 10 pt on macOS, 26 pt on iOS/iPadOS.
    public static var cardCornerRadius: CGFloat {
        #if os(macOS)
        10
        #else
        26
        #endif
    }

    /// Corner radius for macOS detail cards (12 pt) and iOS/iPadOS detail cards (26 pt).
    public static var detailCardCornerRadius: CGFloat {
        #if os(macOS)
        12
        #else
        26
        #endif
    }

    /// Unified verification code wall card corner radius (16 pt for concentric alignment with 30 pt tiles).
    public static let codeCardCornerRadius: CGFloat = 16
    /// Verification code wall card height on macOS and iPadOS (104 pt).
    public static let codeCardHeightRegular: CGFloat = 104
    /// Verification code wall card minimum height on iPhone (88 pt).
    public static let codeCardHeightCompact: CGFloat = 88

    /// Rounded-square item tile corner radius fraction (28% per design spec).
    public static let tileCornerFraction: CGFloat = 0.28

    /// Compact badge, field, and nested control corner radius (8 pt).
    public static let compactRadius: CGFloat = 8

    /// Semantic typography roles aligned with iOS 27 / iPadOS 27 Dynamic Type and macOS 27 scale.
    public enum Typography: Sendable {
        public static let largeTitle: Font = .largeTitle.weight(.bold)
        public static let title: Font = .title2.weight(.bold)
        public static let headline: Font = .headline
        public static let body: Font = .body
        public static let callout: Font = .callout
        public static let subheadline: Font = .subheadline
        public static let footnote: Font = .footnote
        public static let caption: Font = .caption
        public static let caption2: Font = .caption2

        // macOS-specific scale (13pt body/sidebar, 11pt section header/footnote, 15pt window title, 22-26pt detail)
        public static let macWindowTitle: Font = .system(size: 15, weight: .semibold)
        public static let macDetailTitle: Font = .system(size: 22, weight: .bold)
        public static let macCodesDetailTitle: Font = .system(size: 26, weight: .bold)
        public static let macBody: Font = .system(size: 13, weight: .regular)
        public static let macBodySemibold: Font = .system(size: 13, weight: .semibold)
        public static let macSidebar: Font = .system(size: 13, weight: .regular)
        public static let macSubheadline: Font = .system(size: 12, weight: .regular)
        public static let macSectionHeader: Font = .system(size: 11, weight: .semibold)
        public static let macFootnote: Font = .system(size: 11, weight: .regular)

        public static let monospacedCode: Font = .system(.title3, design: .monospaced).weight(.semibold)
        public static let monospacedSecret: Font = .system(.body, design: .monospaced)
        public static let macMonospacedSecret: Font = .system(size: 14, weight: .regular, design: .monospaced)
    }

    /// Semantic status, secret syntax, and adaptive system colors (zero custom AccentColor).
    public enum Colors: Sendable {
        // MARK: Semantic status (Weak/Fair = system orange, Good/Strong = system green)
        public static let weak: Color = .orange
        public static let fair: Color = .orange
        public static let good: Color = .green
        public static let strong: Color = .green
        public static let expiring: Color = .orange
        /// Fixed system orange for Pinned stars and Pinned sidebar item.
        public static let pinned: Color = .orange

        // MARK: Secret character classes
        public static let secretLetter: Color = .primary
        public static let secretDigit: Color = .indigo
        public static let secretSymbol: Color = .pink

        /// Foreground on accent / colored solid fills: switches to black in Dark + Increased Contrast (9.76:1).
        public static func onFill(colorScheme: ColorScheme, contrast: ColorSchemeContrast) -> Color {
            (colorScheme == .dark && contrast == .increased) ? .black : .white
        }

        // MARK: Adaptive surfaces (semantic system materials & colors)
        public static var cardBackground: Color {
            #if os(macOS)
            Color(nsColor: .controlBackgroundColor)
            #else
            Color(uiColor: .secondarySystemGroupedBackground)
            #endif
        }

        public static var groupedBackground: Color {
            #if os(macOS)
            Color(nsColor: .windowBackgroundColor)
            #else
            Color(uiColor: .systemGroupedBackground)
            #endif
        }

        /// Semantic canvas surface for the verification code card wall so solid cards stay cleanly
        /// separated from the page background in both Light and Dark appearances on macOS 27+.
        public static func codeWallCanvasBackground(colorScheme: ColorScheme) -> Color {
            #if os(macOS)
            colorScheme == .dark
                ? Color(nsColor: .windowBackgroundColor)
                : Color(nsColor: .underPageBackgroundColor)
            #else
            groupedBackground
            #endif
        }

        /// Semantic opaque card surface for verification code cards (content layer — never glass).
        public static func codeWallCardBackground(colorScheme: ColorScheme) -> Color {
            #if os(macOS)
            colorScheme == .dark
                ? Color(nsColor: .underPageBackgroundColor)
                : Color(nsColor: .controlBackgroundColor)
            #else
            cardBackground
            #endif
        }

        public static var subtleFill: Color {
            #if os(macOS)
            Color(nsColor: .tertiarySystemFill)
            #else
            Color(uiColor: .tertiarySystemFill)
            #endif
        }

        public static var secondaryFill: Color {
            #if os(macOS)
            Color(nsColor: .quaternarySystemFill)
            #else
            Color(uiColor: .secondarySystemFill)
            #endif
        }

        public static var systemGray: Color {
            #if os(macOS)
            Color(nsColor: .systemGray)
            #else
            Color(uiColor: .systemGray)
            #endif
        }

        #if os(macOS)
        public static var macSelectedContentBackground: Color {
            Color(nsColor: .selectedContentBackgroundColor)
        }
        #endif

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

        public static var highContrastBorder: Color {
            Color.primary.opacity(0.45)
        }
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
