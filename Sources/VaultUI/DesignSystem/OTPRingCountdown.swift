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

/// Full-width 3pt bottom-edge linear TOTP countdown progress bar (`.tline`) turning orange at `<= 5s`.
public struct OTPProgressBar: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var lastFraction: Double?

    public let secondsRemaining: TimeInterval
    public let period: TimeInterval
    public let height: CGFloat

    #if os(macOS)
    public static let defaultHeight: CGFloat = 2
    #else
    public static let defaultHeight: CGFloat = 3
    #endif

    public init(secondsRemaining: TimeInterval, period: TimeInterval = 30, height: CGFloat = OTPProgressBar.defaultHeight) {
        self.secondsRemaining = secondsRemaining
        self.period = period
        self.height = height
    }

    public var body: some View {
        let effective = OTPRingMath.effectiveSecondsRemaining(secondsRemaining, reduceMotion: reduceMotion)
        let fraction = OTPRingMath.fraction(secondsRemaining: effective, period: period)
        let expiring = OTPRingMath.isExpiring(secondsRemaining: effective)
        let wholeSeconds = max(0, Int(ceil(effective)))
        let isResetting = lastFraction.map { fraction > $0 + 0.1 } ?? false

        GeometryReader { proxy in
            ZStack(alignment: .leading) {
                Rectangle()
                    .fill(VaultTokens.Colors.subtleFill)
                Rectangle()
                    .fill(expiring ? VaultTokens.Colors.expiring : Color.accentColor)
                    .frame(width: max(0, proxy.size.width * fraction))
                    .animation(
                        isResetting ? nil : VaultMotion.countdownStep(reduceMotion: reduceMotion, duration: 1.0),
                        value: fraction
                    )
            }
        }
        .frame(height: height)
        .onChange(of: fraction, initial: true) { _, newValue in
            lastFraction = newValue
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("Time remaining", bundle: .module))
        .accessibilityValue(Text("\(wholeSeconds) seconds remaining", bundle: .module))
    }
}

/// Compact circular OTP countdown ring that turns orange at `<= 5s`.
public struct OTPRingCountdown: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @ScaledMetric(relativeTo: .caption) private var scaleFactor: CGFloat = 1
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
        let resolvedSize = max(size, size * min(scaleFactor, 1.35))
        let lineWidth = max(2.2, resolvedSize * 0.085)

        ZStack {
            Circle()
                .inset(by: lineWidth / 2)
                .stroke(VaultTokens.Colors.subtleFill, lineWidth: lineWidth)

            Circle()
                .inset(by: lineWidth / 2)
                .trim(from: 0, to: fraction)
                .stroke(ringColor, style: StrokeStyle(lineWidth: lineWidth, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .animation(
                    isResetting ? nil : VaultMotion.countdownStep(reduceMotion: reduceMotion),
                    value: fraction
                )

            Text("\(wholeSeconds)")
                .font(.system(size: max(10, resolvedSize * 0.36), weight: .semibold, design: .rounded))
                .monospacedDigit()
                .foregroundStyle(expiring ? VaultTokens.Colors.expiring : .secondary)
                .contentTransition(reduceMotion ? .identity : .numericText(countsDown: true))
        }
        .frame(width: resolvedSize, height: resolvedSize)
        .onChange(of: fraction, initial: true) { _, newValue in
            lastFraction = newValue
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("Time remaining", bundle: .module))
        .accessibilityValue(Text("\(wholeSeconds) seconds remaining", bundle: .module))
    }
}

/// Shared live-updating TOTP code + optional countdown display.
public struct TOTPLiveCodeDisplay: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    public let code: String
    public let remainingSeconds: TimeInterval
    public let period: TimeInterval
    public var font: Font = VaultTokens.Typography.monospacedCode
    public var ringSize: CGFloat = 28
    public var showsRing: Bool = false
    public var tintOnExpiring: Bool = false

    public init(
        code: String,
        remainingSeconds: TimeInterval,
        period: TimeInterval = 30,
        font: Font = VaultTokens.Typography.monospacedCode,
        ringSize: CGFloat = 28,
        showsRing: Bool = false,
        tintOnExpiring: Bool = false
    ) {
        self.code = code
        self.remainingSeconds = remainingSeconds
        self.period = period
        self.font = font
        self.ringSize = ringSize
        self.showsRing = showsRing
        self.tintOnExpiring = tintOnExpiring
    }

    public var body: some View {
        let expiring = OTPRingMath.isExpiring(secondsRemaining: remainingSeconds)
        HStack(spacing: VaultTokens.Spacing.sm) {
            Text(OTPRingMath.formattedCode(code))
                .font(font)
                .monospacedDigit()
                .foregroundStyle((tintOnExpiring && expiring) ? VaultTokens.Colors.expiring : .primary)
                .contentTransition(reduceMotion ? .identity : .numericText())
                .environment(\.layoutDirection, .leftToRight)
                .privacySensitive()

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
