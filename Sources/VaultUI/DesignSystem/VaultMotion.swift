import SwiftUI

/// Reduced-motion-aware native SwiftUI animation, spring, shake, and unlock-transition helpers.
public enum VaultMotion: Sendable {
    public static let copyBadgeDuration: Duration = .milliseconds(1600)
    public static let undoToastDuration: Duration = .milliseconds(4000)
    public static let resultToastDuration: Duration = .milliseconds(2400)
    public static let unlockExitDelay: Duration = .milliseconds(140)
    public static let reducedFadeDuration: TimeInterval = 0.20

    public static func smooth(reduceMotion: Bool, duration: TimeInterval = 0.34) -> Animation {
        reduceMotion ? .easeInOut(duration: reducedFadeDuration) : .smooth(duration: duration)
    }

    public static func snappy(reduceMotion: Bool) -> Animation {
        reduceMotion ? .easeInOut(duration: reducedFadeDuration) : .snappy
    }

    public static func popoverSpring(reduceMotion: Bool) -> Animation {
        reduceMotion ? .easeInOut(duration: reducedFadeDuration) : .spring(duration: 0.44, bounce: 0.3)
    }

    public static func toastSpring(reduceMotion: Bool) -> Animation {
        reduceMotion ? .easeInOut(duration: reducedFadeDuration) : .spring(duration: 0.48, bounce: 0.3)
    }

    public static func feedback(reduceMotion: Bool) -> Animation {
        snappy(reduceMotion: reduceMotion)
    }

    public static func countdownStep(reduceMotion: Bool, duration: TimeInterval = 1.0) -> Animation? {
        reduceMotion ? nil : .linear(duration: duration)
    }

    public static func receiptTransition(reduceMotion: Bool) -> AnyTransition {
        reduceMotion ? .opacity : .opacity.combined(with: .move(edge: .trailing))
    }

    public static func toastTransition(reduceMotion: Bool) -> AnyTransition {
        reduceMotion ? .opacity : .scale(scale: 0.8).combined(with: .opacity)
    }

    public static func lockScreenRemovalTransition(reduceMotion: Bool) -> AnyTransition {
        if reduceMotion {
            return .opacity
        }
        return .asymmetric(
            insertion: .opacity,
            removal: .modifier(
                active: ZoomBlurTransitionModifier(scale: 1.05, blurRadius: 8, opacity: 0),
                identity: ZoomBlurTransitionModifier(scale: 1.0, blurRadius: 0, opacity: 1)
            )
        )
    }
}

private struct ZoomBlurTransitionModifier: ViewModifier {
    let scale: CGFloat
    let blurRadius: CGFloat
    let opacity: Double

    func body(content: Content) -> some View {
        content
            .scaleEffect(scale)
            .blur(radius: blurRadius)
            .opacity(opacity)
    }
}

/// 0.5-second 6-oscillation decaying horizontal shake (max 11pt) for failed biometric or master password attempts.
public struct VaultShakeModifier: ViewModifier {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let trigger: Int

    public func body(content: Content) -> some View {
        if reduceMotion {
            content
        } else {
            content.keyframeAnimator(initialValue: CGFloat.zero, trigger: trigger) { view, offset in
                view.offset(x: offset)
            } keyframes: { _ in
                KeyframeTrack {
                    CubicKeyframe(-11, duration: 0.07)
                    CubicKeyframe(10, duration: 0.07)
                    CubicKeyframe(-7, duration: 0.07)
                    CubicKeyframe(5, duration: 0.07)
                    CubicKeyframe(-3, duration: 0.07)
                    CubicKeyframe(1, duration: 0.07)
                    CubicKeyframe(0, duration: 0.08)
                }
            }
        }
    }
}

public extension View {
    func vaultShake(trigger: Int) -> some View {
        modifier(VaultShakeModifier(trigger: trigger))
    }
}
