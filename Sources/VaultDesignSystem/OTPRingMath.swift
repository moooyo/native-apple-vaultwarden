import Foundation

/// Pure mathematical helpers for one-time password countdowns and formatting.
public enum OTPRingMath: Sendable {
    /// Threshold in seconds at or below which a verification code is considered expiring.
    public static let expiringThreshold: TimeInterval = 5

    /// Computes the remaining fraction of an OTP period, clamped strictly to `0...1`.
    ///
    /// Non-finite inputs or non-positive periods safely return `0`.
    public static func fraction(
        secondsRemaining: TimeInterval,
        period: TimeInterval
    ) -> Double {
        guard secondsRemaining.isFinite, period.isFinite, period > 0 else {
            return 0
        }
        if secondsRemaining <= 0 {
            return 0
        }
        if secondsRemaining >= period {
            return 1
        }
        return min(1, max(0, secondsRemaining / period))
    }

    /// Returns `true` when the remaining time is at or below the 5-second expiring threshold.
    public static func isExpiring(secondsRemaining: TimeInterval) -> Bool {
        guard secondsRemaining.isFinite else {
            return false
        }
        return secondsRemaining <= expiringThreshold
    }

    /// Quantizes remaining seconds to whole-second steps when Reduce Motion is enabled.
    public static func effectiveSecondsRemaining(
        _ secondsRemaining: TimeInterval,
        reduceMotion: Bool
    ) -> TimeInterval {
        guard secondsRemaining.isFinite, secondsRemaining > 0 else {
            return 0
        }
        return reduceMotion ? ceil(secondsRemaining) : secondsRemaining
    }

    /// Formats a verification code into readable groups of three characters (e.g. `"123 456"`).
    public static func formattedCode(_ rawCode: String) -> String {
        let compact = rawCode.filter { !$0.isWhitespace }
        guard compact.count > 3 else {
            return compact
        }
        var result = ""
        result.reserveCapacity(compact.count + compact.count / 3)
        for (index, character) in compact.enumerated() {
            if index > 0 && index.isMultiple(of: 3) {
                result.append(" ")
            }
            result.append(character)
        }
        return result
    }
}
