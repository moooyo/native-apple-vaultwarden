import SwiftUI

/// Reduced-motion strategy resolved from accessibility preferences.
public enum VaultMotionMode: Sendable, Equatable, Hashable {
    /// Standard spring and spatial transitions.
    case standard
    /// Opacity-only transitions without translation, scale, or bounce.
    case reducedOpacity
}

/// Reduced-motion-aware animation, timing, and transition helpers for OpenVault.
///
/// Curves and timings align with the OpenVault 2026-12-09 Liquid Glass motion spec:
/// - Inline copy receipt: `1.6s`
/// - Result toast: `2.4s`; undoable toast: `4.0s`
/// - Unlock exit: begins within `0.14s` of auth callback, `0.30s` interruptible zoom `1.05` + blur `8` + fade
/// - Failure shake: `0.50s`, 6 damped oscillations, max offset `11 pt`
/// - Reduce Motion: swaps scale/translation/rotation for `0.20s` cross-fades and steps OTP bars once per second
public enum VaultMotion: Sendable {
    /// Duration for inline `"Copied"` receipts (1.6 seconds).
    public static let copyBadgeDuration: Duration = .milliseconds(1600)
    /// Duration for undoable bottom operation toasts (4.0 seconds).
    public static let undoToastDuration: Duration = .milliseconds(4000)
    /// Duration for result-only bottom operation toasts (2.4 seconds).
    public static let resultToastDuration: Duration = .milliseconds(2400)
    /// Brief settle delay before exiting the lock screen after auth callback (0.14 seconds).
    public static let unlockExitDelay: Duration = .milliseconds(140)
    /// Lock screen exit duration (0.30 seconds, interruptible).
    public static let unlockExitDuration: TimeInterval = 0.30
    /// Lock screen exit scale factor (`1.05`).
    public static let unlockExitScale: CGFloat = 1.05
    /// Lock screen exit blur radius (`8 pt`).
    public static let unlockExitBlurRadius: CGFloat = 8
    /// Damped error shake duration (`0.50 seconds`).
    public static let shakeDuration: TimeInterval = 0.50
    /// Maximum horizontal offset for error shake (`11 pt`).
    public static let shakeMaxOffset: CGFloat = 11
    /// Press-down response duration (0.10 seconds).
    public static let pressDuration: TimeInterval = 0.10
    /// Spring release duration (0.42 seconds).
    public static let releaseDuration: TimeInterval = 0.42
    /// Feedback spring response duration (0.48 seconds).
    public static let feedbackResponse: TimeInterval = 0.48
    /// Feedback spring bounce factor (0.30).
    public static let feedbackBounce: Double = 0.30
    /// Cross-fade duration used under Reduce Motion (0.20 seconds).
    public static let reducedFadeDuration: TimeInterval = 0.20
    /// macOS frost-in duration when locking (`0.22 seconds`).
    public static let macFrostLockDuration: TimeInterval = 0.22
    /// macOS frost-out duration when unlocking (`0.30 seconds`).
    public static let macFrostUnlockDuration: TimeInterval = 0.30
    /// macOS three-column entrance duration (`0.32 seconds`).
    public static let macColumnEnterDuration: TimeInterval = 0.32
    /// macOS three-column stagger increment (`0.04 seconds`).
    public static let macColumnStaggerStep: TimeInterval = 0.04
    /// macOS hover delay before showing the large-type long password popover (`0.45 seconds`).
    public static let largeTypeHoverDelay: Duration = .milliseconds(450)
    /// macOS large-type popover appear duration (`0.26 seconds`).
    public static let largeTypeAppearDuration: TimeInterval = 0.26
    /// macOS SSH approval dwell after success checkmark before closing (`0.70 seconds`).
    public static let sshApprovalDwellDuration: Duration = .milliseconds(700)
    /// macOS SSH approval close animation duration (`0.28 seconds`).
    public static let sshApprovalCloseDuration: TimeInterval = 0.28

    /// Resolves the active motion mode from the system Reduce Motion preference.
    public static func mode(reduceMotion: Bool) -> VaultMotionMode {
        reduceMotion ? .reducedOpacity : .standard
    }

    /// Standard UI state-change animation.
    public static func standard(reduceMotion: Bool) -> Animation {
        reduceMotion
            ? .easeInOut(duration: reducedFadeDuration)
            : .smooth(duration: 0.34)
    }

    /// Smooth non-bouncing transition for state swaps, text updates, and pane switches.
    public static func smooth(reduceMotion: Bool, duration: TimeInterval = 0.34) -> Animation {
        reduceMotion
            ? .easeInOut(duration: reducedFadeDuration)
            : .smooth(duration: duration)
    }

    /// Snappy micro-interaction spring for inline copy checkmarks and chip toggles.
    public static func snappy(reduceMotion: Bool) -> Animation {
        reduceMotion
            ? .easeInOut(duration: reducedFadeDuration)
            : .snappy
    }

    /// Spring animation for menus, popovers, and floating prompts (`0.44s`, bounce `0.30`).
    public static func popup(reduceMotion: Bool) -> Animation {
        reduceMotion
            ? .easeInOut(duration: reducedFadeDuration)
            : .spring(duration: 0.44, bounce: 0.30)
    }

    /// Inline receipt and floating toast confirmation feedback animation.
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
            : .spring(duration: releaseDuration, bounce: 0.30)
    }

    /// Interruptible lock screen exit animation (`0.30s`).
    public static func unlockExit(reduceMotion: Bool) -> Animation {
        reduceMotion
            ? .easeInOut(duration: reducedFadeDuration)
            : .smooth(duration: unlockExitDuration)
    }

    /// macOS frost blur transition for locking (`0.22s easeOut`) and unlocking (`0.30s smooth`).
    public static func macFrost(isLocked: Bool, reduceMotion: Bool) -> Animation {
        if reduceMotion {
            return .easeInOut(duration: reducedFadeDuration)
        }
        return isLocked
            ? .easeOut(duration: macFrostLockDuration)
            : .smooth(duration: macFrostUnlockDuration)
    }

    /// macOS password field spring-in animation when typing on the lock screen or SSH panel.
    public static func passwordFieldReveal(reduceMotion: Bool) -> Animation {
        reduceMotion
            ? .easeInOut(duration: reducedFadeDuration)
            : .spring(duration: 0.46, bounce: 0.30).delay(0.06)
    }

    /// OTP countdown bar animation: smooth linear matching the tick cadence normally,
    /// discrete step (`nil`) under Reduce Motion.
    public static func countdownStep(
        reduceMotion: Bool,
        duration: TimeInterval = 0.95
    ) -> Animation? {
        reduceMotion ? nil : .linear(duration: duration)
    }

    /// Transition for inline copy badges and receipts; slides in from the trailing edge normally
    /// and uses pure opacity under Reduce Motion.
    public static func receiptTransition(
        reduceMotion: Bool,
        layoutDirection: LayoutDirection = .leftToRight
    ) -> AnyTransition {
        if reduceMotion {
            return .opacity
        }
        let horizontalOffset: CGFloat = layoutDirection == .rightToLeft ? -8 : 8
        return .asymmetric(
            insertion: .opacity.combined(with: .offset(x: horizontalOffset)),
            removal: .opacity
        )
    }

    /// Transition for floating operation feedback (`0.8 -> 1` + fade); uses pure opacity under Reduce Motion.
    public static func toastTransition(reduceMotion: Bool) -> AnyTransition {
        if reduceMotion {
            return .opacity
        }
        return .asymmetric(
            insertion: .opacity
                .combined(with: .scale(scale: 0.80))
                .combined(with: .offset(y: 16)),
            removal: .opacity
        )
    }

    /// Interruptible lock screen exit transition (`scale 1.05`, `blur 8`, `opacity 0`);
    /// degrades to pure opacity under Reduce Motion.
    public static func unlockExitTransition(reduceMotion: Bool) -> AnyTransition {
        if reduceMotion {
            return .opacity
        }
        return .asymmetric(
            insertion: .opacity,
            removal: .modifier(
                active: VaultZoomBlurModifier(
                    scale: unlockExitScale,
                    blur: unlockExitBlurRadius,
                    opacity: 0
                ),
                identity: VaultZoomBlurModifier(
                    scale: 1,
                    blur: 0,
                    opacity: 1
                )
            )
        )
    }

    /// macOS lock overlay exit transition (`scale 0.96`, fade out); pure opacity under Reduce Motion.
    public static func macLockOverlayTransition(reduceMotion: Bool) -> AnyTransition {
        if reduceMotion {
            return .opacity
        }
        return .asymmetric(
            insertion: .opacity,
            removal: .scale(scale: 0.96).combined(with: .opacity)
        )
    }
}

// MARK: - View Modifiers & Button Styles

/// Applies zoom, Gaussian blur, and opacity used for interruptible lock-screen dismissal.
public struct VaultZoomBlurModifier: ViewModifier {
    public let scale: CGFloat
    public let blur: CGFloat
    public let opacity: Double

    nonisolated public init(scale: CGFloat, blur: CGFloat, opacity: Double) {
        self.scale = scale
        self.blur = blur
        self.opacity = opacity
    }

    public func body(content: Content) -> some View {
        content
            .scaleEffect(scale)
            .blur(radius: blur)
            .opacity(opacity)
    }
}

private struct VaultPressFeedbackModifier: ViewModifier {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let isPressed: Bool
    let pressedScale: CGFloat

    func body(content: Content) -> some View {
        #if os(macOS)
        content
            .brightness(isPressed ? -0.12 : 0)
            .animation(
                isPressed
                    ? VaultMotion.press(reduceMotion: reduceMotion)
                    : VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.12),
                value: isPressed
            )
        #else
        content
            .scaleEffect(reduceMotion ? 1.0 : (isPressed ? pressedScale : 1.0))
            .opacity(reduceMotion && isPressed ? 0.78 : 1.0)
            .animation(
                isPressed
                    ? VaultMotion.press(reduceMotion: reduceMotion)
                    : VaultMotion.release(reduceMotion: reduceMotion),
                value: isPressed
            )
        #endif
    }
}

/// Content-layer button style matching the handoff press physics:
/// - iOS / iPadOS: scales to `pressedScale` (`0.97` default, `0.93` for compact chips) with spring release
/// - macOS: subtle darkening (`~12%`) without scaling
/// - Reduce Motion: opacity shift without scale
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

/// 6-step damped horizontal shake (`0.50s`, max offset `11 pt`) for auth/password failures.
/// Automatically suppressed when `accessibilityReduceMotion` is enabled.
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

/// Cross-platform haptic feedback categories (active on iPhone/iPad, intentionally silent on macOS).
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
        case .success:
            content.sensoryFeedback(.success, trigger: trigger)
        case .error:
            content.sensoryFeedback(.error, trigger: trigger)
        case .warning:
            content.sensoryFeedback(.warning, trigger: trigger)
        case .selection:
            content.sensoryFeedback(.selection, trigger: trigger)
        case .lightImpact:
            content.sensoryFeedback(.impact(weight: .light), trigger: trigger)
        case .mediumImpact:
            content.sensoryFeedback(.impact(weight: .medium), trigger: trigger)
        }
        #else
        content
        #endif
    }
}

public extension View {
    /// Applies press feedback that scales subtly under standard motion on iOS/iPadOS,
    /// darkens subtly on macOS, and falls back to an opacity shift under Reduce Motion.
    func vaultPressFeedback(_ isPressed: Bool, scale: CGFloat = 0.97) -> some View {
        modifier(VaultPressFeedbackModifier(isPressed: isPressed, pressedScale: scale))
    }

    /// Triggers a 0.50s 6-oscillation damped horizontal shake when `trigger` changes.
    /// Suppressed cleanly under Reduce Motion.
    func vaultShake<T: Equatable & Sendable>(trigger: T) -> some View {
        modifier(VaultShakeModifier(trigger: trigger))
    }

    /// Triggers platform-appropriate haptic feedback on iPhone/iPad (no-op on macOS).
    func vaultHaptic<T: Equatable & Sendable>(_ kind: VaultHapticKind, trigger: T) -> some View {
        modifier(VaultHapticModifier(kind: kind, trigger: trigger))
    }
}
