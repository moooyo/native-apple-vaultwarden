import SwiftUI

/// Resolved rendering strategy for Liquid Glass navigation and chrome surfaces.
public enum GlassStyle: String, Sendable, Equatable, Hashable, CaseIterable {
    /// Native Liquid Glass translucency.
    case glass
    /// Opaque adaptive material used when Reduce Transparency is enabled.
    case opaqueMaterial
    /// High-contrast opaque surface with an explicit hairline border used when Increase Contrast is enabled.
    case highContrastOpaque

    /// Whether the resolved style uses native Liquid Glass translucency.
    public var isTranslucent: Bool {
        self == .glass
    }

    /// Whether the resolved style requires an explicit contrast stroke border.
    public var requiresContrastBorder: Bool {
        self == .highContrastOpaque
    }
}

/// Pure accessibility-driven resolver for Liquid Glass surfaces.
public enum GlassResolution: Sendable {
    /// Resolves the rendering style from system accessibility preferences.
    ///
    /// Increase Contrast takes precedence over Reduce Transparency so surfaces always
    /// maintain high-contrast legibility and explicit edge separation.
    public static func resolve(
        reduceTransparency: Bool,
        increasedContrast: Bool
    ) -> GlassStyle {
        if increasedContrast {
            return .highContrastOpaque
        }
        if reduceTransparency {
            return .opaqueMaterial
        }
        return .glass
    }

    /// Convenience overload bridging SwiftUI's `ColorSchemeContrast`.
    public static func resolve(
        reduceTransparency: Bool,
        colorSchemeContrast: ColorSchemeContrast
    ) -> GlassStyle {
        resolve(
            reduceTransparency: reduceTransparency,
            increasedContrast: colorSchemeContrast == .increased
        )
    }
}
