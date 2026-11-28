import SwiftUI

/// Motion for custom feedback only. Native controls keep their system transitions.
public enum VaultMotion {
    public static func toastAnimation(reduceMotion: Bool) -> Animation {
        reduceMotion ? .easeOut(duration: 0.2) : .spring(duration: 0.48, bounce: 0.3)
    }

    public static func toastTransition(reduceMotion: Bool) -> AnyTransition {
        reduceMotion ? .opacity : .scale(scale: 0.8).combined(with: .offset(y: 16)).combined(with: .opacity)
    }

    public static func receiptAnimation(reduceMotion: Bool) -> Animation {
        reduceMotion ? .easeOut(duration: 0.2) : .snappy
    }

    public static func receiptTransition(reduceMotion: Bool) -> AnyTransition {
        reduceMotion ? .opacity : .offset(x: 8).combined(with: .opacity)
    }
}

#if os(iOS)
/// Use for drawn chips and tiles, not for native bordered or glass controls.
public struct VaultCardPressStyle: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    private let pressedScale: CGFloat

    public init(small: Bool = false) { pressedScale = small ? 0.93 : 0.97 }

    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed && !reduceMotion ? pressedScale : 1)
            .opacity(configuration.isPressed && reduceMotion ? 0.82 : 1)
            .animation(animation(pressing: configuration.isPressed), value: configuration.isPressed)
    }

    private func animation(pressing: Bool) -> Animation {
        if reduceMotion { return .easeOut(duration: 0.2) }
        return pressing ? .easeOut(duration: 0.1) : .spring(duration: 0.42, bounce: 0.3)
    }
}
#endif
