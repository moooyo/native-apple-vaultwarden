import SwiftUI
import DesignSystem

@available(iOS 27.0, *)
struct UnlockShield: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let unlocked: Bool

    private let topColor = Color(red: 76 / 255, green: 94 / 255, blue: 130 / 255)
    private let bottomColor = Color(red: 46 / 255, green: 59 / 255, blue: 85 / 255)
    private let tile = RoundedRectangle(cornerRadius: 22)

    var body: some View {
        let mark = emblem
            .frame(width: 96, height: 96)
            .background {
                tile.fill(LinearGradient(colors: [topColor, bottomColor], startPoint: .top, endPoint: .bottom))
                    .shadow(color: bottomColor.opacity(0.35), radius: 17, y: 12)
            }
        Group {
            if reduceMotion { mark }
            else {
                mark.keyframeAnimator(initialValue: 1.0, trigger: unlocked) { content, scale in
                    content.scaleEffect(scale)
                } keyframes: { _ in
                    KeyframeTrack {
                        CubicKeyframe(unlocked ? 1.08 : 1, duration: 0.18)
                        SpringKeyframe(1, duration: 0.37, spring: .smooth)
                    }
                }
                .background {
                    RoundedRectangle(cornerRadius: unlocked ? 50 : 22)
                        .strokeBorder(Palette.accent, lineWidth: 1)
                        .padding(unlocked ? -28 : 0)
                        .opacity(unlocked ? 0 : 0.5)
                        .animation(unlocked ? .smooth(duration: 0.8) : nil, value: unlocked)
                }
            }
        }
        .accessibilityHidden(true)
    }

    private var emblem: some View {
        ZStack {
            Glyph.shield.fill(.white.opacity(0.92))
            Glyph.keyhole.fill(bottomColor)
                .scaleEffect(!reduceMotion && unlocked ? 0.3 : 1, anchor: UnitPoint(x: 0.5, y: 0.52))
                .opacity(unlocked ? 0 : 1)
                .animation(unlocked ? .easeOut(duration: reduceMotion ? 0.2 : 0.18) : nil, value: unlocked)
            Glyph.checkmark.trim(from: 0, to: unlocked || reduceMotion ? 1 : 0)
                .stroke(bottomColor, style: StrokeStyle(lineWidth: 74 * 62 / 1024, lineCap: .round, lineJoin: .round))
                .opacity(reduceMotion && !unlocked ? 0 : 1)
                .animation(unlocked ? (reduceMotion ? .easeInOut(duration: 0.2) : .smooth(duration: 0.36).delay(0.06)) : nil,
                           value: unlocked)
        }
        .frame(width: 74, height: 74)
    }

    // Paths use the design's 1024-unit view box, independent of the tile's point size.
    private enum Glyph: Shape {
        case shield, keyhole, checkmark

        func path(in rect: CGRect) -> Path {
            var path = Path()
            switch self {
            case .shield:
                path.move(to: CGPoint(x: 504, y: 219))
                path.addQuadCurve(to: CGPoint(x: 520, y: 219), control: CGPoint(x: 512, y: 216))
                path.addLine(to: CGPoint(x: 726, y: 298))
                path.addQuadCurve(to: CGPoint(x: 741, y: 319), control: CGPoint(x: 741, y: 304))
                path.addLine(to: CGPoint(x: 741, y: 473))
                path.addCurve(to: CGPoint(x: 521, y: 817), control1: CGPoint(x: 741, y: 642), control2: CGPoint(x: 651, y: 763))
                path.addQuadCurve(to: CGPoint(x: 503, y: 817), control: CGPoint(x: 512, y: 821))
                path.addCurve(to: CGPoint(x: 283, y: 473), control1: CGPoint(x: 373, y: 763), control2: CGPoint(x: 283, y: 642))
                path.addLine(to: CGPoint(x: 283, y: 319))
                path.addQuadCurve(to: CGPoint(x: 298, y: 298), control: CGPoint(x: 283, y: 304))
                path.closeSubpath()
            case .keyhole:
                path.addRoundedRect(in: CGRect(x: 490, y: 477, width: 44, height: 141), cornerSize: CGSize(width: 22, height: 22))
                path.addEllipse(in: CGRect(x: 463, y: 422, width: 98, height: 98))
            case .checkmark:
                path.move(to: CGPoint(x: 414, y: 522))
                path.addLines([CGPoint(x: 486, y: 594), CGPoint(x: 614, y: 454)])
            }
            return path.applying(CGAffineTransform(scaleX: rect.width / 1024, y: rect.height / 1024))
                .offsetBy(dx: rect.minX, dy: rect.minY)
        }
    }
}

@available(iOS 27.0, *)
struct UnlockShake: ViewModifier {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let trigger: Int

    func body(content: Content) -> some View {
        if reduceMotion { content }
        else {
            content.keyframeAnimator(initialValue: 0.0, trigger: trigger) { content, x in
                content.offset(x: x)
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

@available(iOS 27.0, *)
struct UnlockExitEffect: ViewModifier {
    let scale: CGFloat
    let blur: CGFloat
    let opacity: Double

    func body(content: Content) -> some View {
        content.scaleEffect(scale).blur(radius: blur).opacity(opacity)
    }
}
