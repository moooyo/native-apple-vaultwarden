import SwiftUI
import VaultBase

public enum OTPRingMath: Sendable {
    public static let expiringThreshold: TimeInterval = 5

    public static func effectiveSecondsRemaining(_ raw: TimeInterval, reduceMotion: Bool) -> TimeInterval {
        guard raw.isFinite, raw > 0 else { return 0 }
        return reduceMotion ? ceil(raw) : raw
    }

    public static func fraction(secondsRemaining: TimeInterval, period: TimeInterval) -> Double {
        guard secondsRemaining.isFinite, period.isFinite, period > 0 else { return 0 }
        return min(max(secondsRemaining / period, 0), 1)
    }

    public static func isExpiring(secondsRemaining: TimeInterval) -> Bool {
        secondsRemaining.isFinite && secondsRemaining <= expiringThreshold
    }

    public static func formattedCode(_ raw: String) -> String {
        let compact = raw.filter { !$0.isWhitespace }
        guard compact.count >= 6, compact.allSatisfy(\.isASCII) else { return raw }
        let mid = compact.count / 2
        return "\(compact.prefix(mid)) \(compact.dropFirst(mid))"
    }
}

/// Compact circular OTP countdown ring that turns orange at `<= 5s`.
public struct OTPRingCountdown: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var lastFraction: Double?

    private let secondsRemaining: TimeInterval
    private let period: TimeInterval
    private let size: CGFloat

    public init(
        secondsRemaining: TimeInterval,
        period: TimeInterval = 30,
        size: CGFloat = 28
    ) {
        self.secondsRemaining = secondsRemaining
        self.period = period
        self.size = size
    }

    public var body: some View {
        let effective = OTPRingMath.effectiveSecondsRemaining(secondsRemaining, reduceMotion: reduceMotion)
        let fraction = OTPRingMath.fraction(secondsRemaining: effective, period: period)
        let expiring = OTPRingMath.isExpiring(secondsRemaining: effective)
        let wholeSeconds = max(0, Int(ceil(effective)))
        let ringColor: Color = expiring ? VaultTokens.Colors.expiring : .accentColor
        let isResetting = lastFraction.map { fraction > $0 + 0.1 } ?? false

        ZStack {
            Circle()
                .stroke(VaultTokens.Colors.subtleFill, lineWidth: 2.5)

            Circle()
                .trim(from: 0, to: fraction)
                .stroke(ringColor, style: StrokeStyle(lineWidth: 2.5, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .animation(
                    isResetting ? nil : VaultMotion.countdownStep(reduceMotion: reduceMotion),
                    value: fraction
                )

            Text("\(wholeSeconds)")
                .font(.system(size: size * 0.36, weight: .semibold, design: .rounded))
                .monospacedDigit()
                .foregroundStyle(expiring ? VaultTokens.Colors.expiring : .secondary)
                .contentTransition(reduceMotion ? .identity : .numericText(countsDown: true))
        }
        .frame(width: size, height: size)
        .onChange(of: fraction, initial: true) { _, newValue in
            lastFraction = newValue
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("Time remaining", bundle: .module))
        .accessibilityValue(Text("\(wholeSeconds) seconds remaining", bundle: .module))
    }
}

/// Shared live-updating TOTP code + countdown display used across Detail, Codes, and Menu Bar.
public struct TOTPLiveCodeDisplay: View {
    public let code: String
    public let remainingSeconds: TimeInterval
    public let period: TimeInterval
    public var font: Font = VaultTokens.Typography.monospacedCode
    public var ringSize: CGFloat = 28
    public var showsRing: Bool = true

    public init(
        code: String,
        remainingSeconds: TimeInterval,
        period: TimeInterval = 30,
        font: Font = VaultTokens.Typography.monospacedCode,
        ringSize: CGFloat = 28,
        showsRing: Bool = true
    ) {
        self.code = code
        self.remainingSeconds = remainingSeconds
        self.period = period
        self.font = font
        self.ringSize = ringSize
        self.showsRing = showsRing
    }

    public var body: some View {
        let expiring = OTPRingMath.isExpiring(secondsRemaining: remainingSeconds)
        HStack(spacing: VaultTokens.Spacing.sm) {
            Text(OTPRingMath.formattedCode(code))
                .font(font)
                .monospacedDigit()
                .foregroundStyle(expiring ? VaultTokens.Colors.expiring : .primary)
                .environment(\.layoutDirection, .leftToRight)

            if showsRing {
                OTPRingCountdown(
                    secondsRemaining: remainingSeconds,
                    period: period,
                    size: ringSize
                )
            }
        }
    }
}
