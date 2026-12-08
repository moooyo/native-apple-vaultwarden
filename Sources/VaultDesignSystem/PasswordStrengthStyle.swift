import SwiftUI

/// Discrete password strength tiers represented in the 4-segment strength meter.
public enum PasswordStrengthLevel: Int, Sendable, Equatable, Hashable, CaseIterable {
    case weak = 1
    case fair = 2
    case good = 3
    case strong = 4
}

/// Pure presentation mapping from a `0...4` strength score to semantic color,
/// localized label keys, and filled segment count.
public struct PasswordStrengthStyle: Sendable, Equatable {
    /// Total segments displayed in the strength scale.
    public static let totalSegments: Int = 4

    /// Clamped score in `0...4`.
    public let score: Int
    /// Semantic strength level.
    public let level: PasswordStrengthLevel
    /// Semantic status color for segments and label.
    public let color: Color
    /// Localization key for the compact tier label (e.g. `"Weak"`).
    public let labelKey: String
    /// Localization key for the full accessibility description (e.g. `"Password strength: Weak"`).
    public let accessibilityLabelKey: String
    /// Number of active segments (`1...4`).
    public let segmentCount: Int

    /// Maps an arbitrary integer score (clamped to `0...4`) to its `PasswordStrengthStyle`.
    public init(score: Int) {
        let clamped = min(4, max(0, score))
        self.score = clamped

        switch clamped {
        case 0, 1:
            self.level = .weak
            self.color = VaultTokens.Colors.weak
            self.labelKey = "Weak"
            self.accessibilityLabelKey = "Password strength: Weak"
            self.segmentCount = 1
        case 2:
            self.level = .fair
            self.color = VaultTokens.Colors.fair
            self.labelKey = "Fair"
            self.accessibilityLabelKey = "Password strength: Fair"
            self.segmentCount = 2
        case 3:
            self.level = .good
            self.color = VaultTokens.Colors.good
            self.labelKey = "Good"
            self.accessibilityLabelKey = "Password strength: Good"
            self.segmentCount = 3
        default:
            self.level = .strong
            self.color = VaultTokens.Colors.strong
            self.labelKey = "Strong"
            self.accessibilityLabelKey = "Password strength: Strong"
            self.segmentCount = 4
        }
    }

    /// Convenience factory mirroring `init(score:)`.
    public static func resolve(score: Int) -> PasswordStrengthStyle {
        PasswordStrengthStyle(score: score)
    }

    /// SwiftUI `Text` resolved against `Bundle.module` so `.environment(\.locale, ...)` updates dynamically.
    public var labelText: Text {
        Text(LocalizedStringKey(labelKey), bundle: .module)
    }

    /// SwiftUI accessibility `Text` resolved against `Bundle.module`.
    public var accessibilityLabelText: Text {
        Text(LocalizedStringKey(accessibilityLabelKey), bundle: .module)
    }

    /// Localized tier label resolved from `Bundle.module`.
    public func localizedLabel(locale: Locale? = nil) -> String {
        VaultDesignStrings.localized(labelKey, locale: locale)
    }

    /// Localized accessibility label resolved from `Bundle.module`.
    public func localizedAccessibilityLabel(locale: Locale? = nil) -> String {
        VaultDesignStrings.localized(accessibilityLabelKey, locale: locale)
    }
}
