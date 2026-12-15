import SwiftUI

/// Reduced-motion strategy resolved from accessibility preferences.
public enum VaultMotionMode: Sendable, Equatable, Hashable {
    case standard
    case reducedOpacity
}

/// Lightweight, reduced-motion-aware native SwiftUI animation and transition helpers.
public enum VaultMotion: Sendable {
    public static let copyBadgeDuration: Duration = .milliseconds(1600)
    public static let undoToastDuration: Duration = .milliseconds(4000)
    public static let resultToastDuration: Duration = .milliseconds(2400)
    public static let unlockExitDelay: Duration = .milliseconds(140)
    public static let unlockExitDuration: TimeInterval = 0.30
    public static let reducedFadeDuration: TimeInterval = 0.20
    public static let macColumnEnterDuration: TimeInterval = 0.28
    public static let macColumnStaggerStep: TimeInterval = 0.04
    public static let largeTypeHoverDelay: Duration = .milliseconds(450)
    public static let sshApprovalDwellDuration: Duration = .milliseconds(700)
    public static let sshApprovalCloseDuration: TimeInterval = 0.24

    public static func mode(reduceMotion: Bool) -> VaultMotionMode {
        reduceMotion ? .reducedOpacity : .standard
    }

    public static func standard(reduceMotion: Bool) -> Animation {
        reduceMotion ? .easeInOut(duration: reducedFadeDuration) : .smooth(duration: 0.30)
    }

    public static func smooth(reduceMotion: Bool, duration: TimeInterval = 0.30) -> Animation {
        reduceMotion ? .easeInOut(duration: reducedFadeDuration) : .smooth(duration: duration)
    }

    public static func snappy(reduceMotion: Bool) -> Animation {
        reduceMotion ? .easeInOut(duration: reducedFadeDuration) : .snappy
    }

    public static func feedback(reduceMotion: Bool) -> Animation {
        reduceMotion ? .easeInOut(duration: reducedFadeDuration) : .snappy
    }

    public static func unlockExit(reduceMotion: Bool) -> Animation {
        reduceMotion ? .easeInOut(duration: reducedFadeDuration) : .smooth(duration: unlockExitDuration)
    }

    public static func macFrost(isLocked: Bool, reduceMotion: Bool) -> Animation {
        if reduceMotion { return .easeInOut(duration: reducedFadeDuration) }
        return .smooth(duration: isLocked ? 0.22 : unlockExitDuration)
    }

    public static func passwordFieldReveal(reduceMotion: Bool) -> Animation {
        reduceMotion ? .easeInOut(duration: reducedFadeDuration) : .snappy
    }

    public static func countdownStep(
        reduceMotion: Bool,
        duration: TimeInterval = 0.95
    ) -> Animation? {
        reduceMotion ? nil : .linear(duration: duration)
    }

    public static func receiptTransition(
        reduceMotion: Bool,
        layoutDirection: LayoutDirection = .leftToRight
    ) -> AnyTransition {
        _ = layoutDirection
        return reduceMotion ? .opacity : .opacity.combined(with: .scale(scale: 0.95))
    }

    public static func toastTransition(reduceMotion: Bool) -> AnyTransition {
        reduceMotion ? .opacity : .move(edge: .bottom).combined(with: .opacity)
    }

    public static func unlockExitTransition(reduceMotion: Bool) -> AnyTransition {
        reduceMotion ? .opacity : .scale(scale: 1.04).combined(with: .opacity)
    }

    public static func macLockOverlayTransition(reduceMotion: Bool) -> AnyTransition {
        reduceMotion ? .opacity : .scale(scale: 0.96).combined(with: .opacity)
    }
}

// MARK: - Lightweight Button Style, Shake & Haptics

public struct VaultPressButtonStyle: ButtonStyle {
    private let pressedScale: CGFloat

    public init(pressedScale: CGFloat = 0.97) {
        self.pressedScale = pressedScale
    }

    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .vaultPressFeedback(configuration.isPressed, scale: pressedScale)
    }
}

private struct VaultPressFeedbackModifier: ViewModifier {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let isPressed: Bool
    let pressedScale: CGFloat

    func body(content: Content) -> some View {
        #if os(macOS)
        content
            .opacity(isPressed ? 0.82 : 1.0)
            .animation(.easeOut(duration: 0.10), value: isPressed)
        #else
        content
            .scaleEffect(reduceMotion ? 1.0 : (isPressed ? pressedScale : 1.0))
            .opacity(reduceMotion && isPressed ? 0.78 : 1.0)
            .animation(.easeOut(duration: 0.12), value: isPressed)
        #endif
    }
}

private struct VaultShakeModifier<T: Equatable & Sendable>: ViewModifier {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let trigger: T

    func body(content: Content) -> some View {
        if reduceMotion {
            content
        } else {
            content
                .keyframeAnimator(initialValue: 0.0, trigger: trigger) { view, offsetX in
                    view.offset(x: offsetX)
                } keyframes: { _ in
                    KeyframeTrack {
                        CubicKeyframe(-9, duration: 0.08)
                        CubicKeyframe(8, duration: 0.08)
                        CubicKeyframe(-4, duration: 0.08)
                        CubicKeyframe(0, duration: 0.08)
                    }
                }
        }
    }
}

/// Cross-platform haptic feedback categories (active on iPhone/iPad, silent on macOS).
public enum VaultHapticKind: Sendable, Equatable {
    case success
    case error
    case warning
    case selection
    case lightImpact
    case mediumImpact
}

private struct VaultHapticModifier<T: Equatable & Sendable>: ViewModifier {
    let kind: VaultHapticKind
    let trigger: T

    func body(content: Content) -> some View {
        #if os(iOS)
        switch kind {
        case .success: content.sensoryFeedback(.success, trigger: trigger)
        case .error: content.sensoryFeedback(.error, trigger: trigger)
        case .warning: content.sensoryFeedback(.warning, trigger: trigger)
        case .selection: content.sensoryFeedback(.selection, trigger: trigger)
        case .lightImpact: content.sensoryFeedback(.impact(weight: .light), trigger: trigger)
        case .mediumImpact: content.sensoryFeedback(.impact(weight: .medium), trigger: trigger)
        }
        #else
        content
        #endif
    }
}

public extension View {
    func vaultPressFeedback(_ isPressed: Bool, scale: CGFloat = 0.97) -> some View {
        modifier(VaultPressFeedbackModifier(isPressed: isPressed, pressedScale: scale))
    }

    func vaultShake<T: Equatable & Sendable>(trigger: T) -> some View {
        modifier(VaultShakeModifier(trigger: trigger))
    }

    func vaultHaptic<T: Equatable & Sendable>(_ kind: VaultHapticKind, trigger: T) -> some View {
        modifier(VaultHapticModifier(kind: kind, trigger: trigger))
    }
}
