import SwiftUI

/// Lightweight, reduced-motion-aware native SwiftUI animation and transition helpers.
public enum VaultMotion: Sendable {
    public static let copyBadgeDuration: Duration = .milliseconds(1600)
    public static let undoToastDuration: Duration = .milliseconds(4000)
    public static let resultToastDuration: Duration = .milliseconds(2400)
    public static let reducedFadeDuration: TimeInterval = 0.20

    public static func smooth(reduceMotion: Bool, duration: TimeInterval = 0.30) -> Animation {
        reduceMotion ? .easeInOut(duration: reducedFadeDuration) : .smooth(duration: duration)
    }

    public static func snappy(reduceMotion: Bool) -> Animation {
        reduceMotion ? .easeInOut(duration: reducedFadeDuration) : .snappy
    }

    public static func feedback(reduceMotion: Bool) -> Animation {
        snappy(reduceMotion: reduceMotion)
    }

    public static func countdownStep(reduceMotion: Bool, duration: TimeInterval = 0.50) -> Animation? {
        reduceMotion ? nil : .linear(duration: duration)
    }

    public static func receiptTransition(reduceMotion: Bool) -> AnyTransition {
        reduceMotion ? .opacity : .opacity.combined(with: .scale(scale: 0.95))
    }

    public static func toastTransition(reduceMotion: Bool) -> AnyTransition {
        #if os(macOS)
        reduceMotion ? .opacity : .move(edge: .bottom).combined(with: .opacity)
        #else
        reduceMotion ? .opacity : .move(edge: .top).combined(with: .opacity)
        #endif
    }
}
