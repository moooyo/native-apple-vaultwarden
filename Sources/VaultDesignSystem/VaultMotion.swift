import SwiftUI

/// Reduced-motion strategy resolved from accessibility preferences.
public enum VaultMotionMode: Sendable, Equatable, Hashable {
    /// Standard spring and spatial transitions.
    case standard
    /// Opacity-only transitions without translation, scale, or bounce.
    case reducedOpacity
}

/// Reduced-motion-aware animation, timing, and transition helpers for OpenVault.
public enum VaultMotion: Sendable {
    /// Duration for inline `"Copied"` receipts (1.6 seconds).
    public static let copyBadgeDuration: Duration = .milliseconds(1600)
    /// Press-down response duration (0.10 seconds).
    public static let pressDuration: TimeInterval = 0.10
    /// Spring release duration (0.42 seconds).
    public static let releaseDuration: TimeInterval = 0.42
    /// Feedback spring response duration (0.48 seconds).
    public static let feedbackResponse: TimeInterval = 0.48
    /// Feedback spring bounce factor (0.30).
    public static let feedbackBounce: Double = 0.30
    /// Cross-fade duration used under Reduce Motion (0.18 seconds).
    public static let reducedFadeDuration: TimeInterval = 0.18

    /// Resolves the active motion mode from the system Reduce Motion preference.
    public static func mode(reduceMotion: Bool) -> VaultMotionMode {
        reduceMotion ? .reducedOpacity : .standard
    }

    /// Standard UI state-change animation.
    public static func standard(reduceMotion: Bool) -> Animation {
        reduceMotion
            ? .easeInOut(duration: reducedFadeDuration)
            : .spring(duration: 0.35, bounce: 0.15)
    }

    /// Inline receipt and confirmation feedback animation.
    public static func feedback(reduceMotion: Bool) -> Animation {
        reduceMotion
            ? .easeInOut(duration: reducedFadeDuration)
            : .spring(duration: feedbackResponse, bounce: feedbackBounce)
    }

    /// Interactive press-down animation.
    public static func press(reduceMotion: Bool) -> Animation {
        reduceMotion
            ? .easeInOut(duration: pressDuration)
            : .easeOut(duration: pressDuration)
    }

    /// Interactive release animation.
    public static func release(reduceMotion: Bool) -> Animation {
        reduceMotion
            ? .easeInOut(duration: reducedFadeDuration)
            : .spring(duration: releaseDuration, bounce: 0.25)
    }

    /// OTP countdown bar animation: smooth linear normally, discrete step (`nil`) under Reduce Motion.
    public static func countdownStep(reduceMotion: Bool) -> Animation? {
        reduceMotion ? nil : .linear(duration: 0.2)
    }

    /// Transition for inline copy badges and receipts; uses pure opacity under Reduce Motion.
    public static func receiptTransition(reduceMotion: Bool) -> AnyTransition {
        if reduceMotion {
            return .opacity
        }
        return .asymmetric(
            insertion: .opacity.combined(with: .scale(scale: 0.88)),
            removal: .opacity
        )
    }

    /// Transition for floating operation feedback; uses pure opacity under Reduce Motion.
    public static func toastTransition(reduceMotion: Bool) -> AnyTransition {
        if reduceMotion {
            return .opacity
        }
        return .asymmetric(
            insertion: .opacity
                .combined(with: .move(edge: .bottom))
                .combined(with: .scale(scale: 0.92)),
            removal: .opacity
        )
    }
}

private struct VaultPressFeedbackModifier: ViewModifier {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let isPressed: Bool
    let pressedScale: CGFloat

    func body(content: Content) -> some View {
        content
            .scaleEffect(reduceMotion ? 1.0 : (isPressed ? pressedScale : 1.0))
            .opacity(reduceMotion && isPressed ? 0.78 : 1.0)
            .animation(
                isPressed
                    ? VaultMotion.press(reduceMotion: reduceMotion)
                    : VaultMotion.release(reduceMotion: reduceMotion),
                value: isPressed
            )
    }
}

public extension View {
    /// Applies press feedback that scales subtly under standard motion and falls back
    /// to an opacity shift under Reduce Motion.
    func vaultPressFeedback(_ isPressed: Bool, scale: CGFloat = 0.97) -> some View {
        modifier(VaultPressFeedbackModifier(isPressed: isPressed, pressedScale: scale))
    }
}
