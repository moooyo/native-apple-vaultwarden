import Foundation
import VaultPrimitives

/// Offline password strength evaluation result (never retains the evaluated password).
public struct PasswordStrengthEvaluation: Sendable, Equatable {
    /// Strength score in the inclusive range `0...4`.
    public let score: Int
    public let reasons: [WeaknessReason]
    public let estimatedEntropyBits: Double

    public var severity: PasswordHealthSeverity {
        switch score {
        case ...1:
            return .critical
        case 2:
            return .warning
        default:
            return .good
        }
    }

    /// Returns `true` when the password falls below recommended strength or exhibits any weakness reason.
    public var isWeak: Bool {
        score <= 2 || !reasons.isEmpty
    }

    public init(score: Int, reasons: [WeaknessReason], estimatedEntropyBits: Double) {
        self.score = min(max(score, 0), 4)
        self.reasons = reasons
        self.estimatedEntropyBits = estimatedEntropyBits
    }
}

/// Pure local offline password strength evaluator.
///
/// Inspects length, character-pool entropy, common dictionary/pattern heuristics,
/// and username/email overlap without storing or caching any password input.
public enum PasswordStrengthEvaluator {
    /// Minimum recommended password length.
    public static let minimumRecommendedLength = 12
    /// Minimum effective entropy threshold (in bits) below which `.lowEntropy` is flagged.
    public static let minimumRecommendedEntropyBits: Double = 50.0

    /// Evaluates a UTF-8 encoded password buffer transiently without retaining it.
    /// Returns `nil` if `passwordBytes` is empty or cannot be decoded as UTF-8.
    public static func evaluate(
        passwordBytes: Data,
        username: String? = nil
    ) -> PasswordStrengthEvaluation? {
        guard !passwordBytes.isEmpty,
              let password = String(data: passwordBytes, encoding: .utf8) else {
            return nil
        }
        return evaluate(password: password, username: username)
    }

    /// Evaluates `password` offline against length, entropy, pattern, and username/email overlap rules.
    public static func evaluate(
        password: String,
        username: String? = nil
    ) -> PasswordStrengthEvaluation {
        let chars = Array(password)
        let length = chars.count
        guard length > 0 else {
            return PasswordStrengthEvaluation(
                score: 0,
                reasons: [.tooShort, .lowEntropy],
                estimatedEntropyBits: 0
            )
        }

        let lowered = password.lowercased()
        let leetNormalized = normalizeLeetspeak(lowered)

        var reasons: [WeaknessReason] = []

        // 1. Length check.
        let isTooShort = length < minimumRecommendedLength
        if isTooShort {
            reasons.append(.tooShort)
        }

        // 2. Pattern & dictionary checks.
        let patternResult = analyzePatterns(
            chars: chars,
            lowered: lowered,
            leetNormalized: leetNormalized
        )

        // 3. Effective entropy estimation.
        let effectiveBits = estimateEffectiveEntropyBits(
            chars: chars,
            sequentialCount: patternResult.sequentialCharCount
        )
        let isLowEntropy = effectiveBits < minimumRecommendedEntropyBits
        if isLowEntropy {
            reasons.append(.lowEntropy)
        }

        if patternResult.hasCommonPattern {
            reasons.append(.commonPattern)
        }

        // 4. Username / email overlap check.
        let overlapFraction = usernameOverlapFraction(
            loweredPassword: lowered,
            leetNormalizedPassword: leetNormalized,
            username: username
        )
        let overlapsUsername = overlapFraction > 0
        if overlapsUsername {
            reasons.append(.containsUsernameOrEmail)
        }

        // 5. Score computation (0...4).
        var score: Int
        switch effectiveBits {
        case ..<28:
            score = 0
        case 28..<40:
            score = 1
        case 40..<55:
            score = 2
        case 55..<75:
            score = 3
        default:
            score = 4
        }

        if length < 6 {
            score = 0
        } else if length < 8 {
            score = min(score, 1)
        } else if isTooShort {
            score = min(score, 2)
        }

        if isLowEntropy {
            score = min(score, 2)
        }

        if patternResult.isExactCommonPassword {
            score = 0
        } else if patternResult.hasCommonPattern {
            score = min(score, 1)
        }

        if overlapsUsername {
            score = max(0, score - 1)
            score = min(score, overlapFraction >= 0.5 ? 1 : 2)
        }

        score = min(max(score, 0), 4)

        return PasswordStrengthEvaluation(
            score: score,
            reasons: reasons,
            estimatedEntropyBits: effectiveBits
        )
    }

    // MARK: - Entropy Estimation

    private static func estimateEffectiveEntropyBits(
        chars: [Character],
        sequentialCount: Int
    ) -> Double {
        let length = chars.count
        guard length > 0 else { return 0 }

        var hasLower = false
        var hasUpper = false
        var hasDigit = false
        var hasSymbol = false
        var hasNonASCII = false

        var seen = Set<Character>()
        var effectiveLength = 0.0

        for index in chars.indices {
            let ch = chars[index]
            if let ascii = ch.asciiValue {
                switch ascii {
                case 97...122:
                    hasLower = true
                case 65...90:
                    hasUpper = true
                case 48...57:
                    hasDigit = true
                default:
                    hasSymbol = true
                }
            } else {
                hasNonASCII = true
            }

            if index > 0 && chars[index - 1] == ch {
                effectiveLength += 0.2
            } else if seen.contains(ch) {
                effectiveLength += 0.5
            } else {
                effectiveLength += 1.0
            }
            seen.insert(ch)
        }

        // Discount characters that belong to long sequential or keyboard-walk runs.
        if sequentialCount > 0 {
            let discounted = Double(sequentialCount) * 0.75
            effectiveLength = max(1.0, effectiveLength - discounted)
        }

        var poolSize = 0
        if hasLower { poolSize += 26 }
        if hasUpper { poolSize += 26 }
        if hasDigit { poolSize += 10 }
        if hasSymbol { poolSize += 33 }
        if hasNonASCII { poolSize += 64 }
        poolSize = max(poolSize, 1)

        let uniqueCount = seen.count
        let diversityTarget = Double(min(length, 6))
        let diversityFactor = min(1.0, Double(uniqueCount) / max(1.0, diversityTarget))

        return effectiveLength * diversityFactor * log2(Double(poolSize))
    }

    // MARK: - Pattern Detection

    private struct PatternAnalysis {
        let hasCommonPattern: Bool
        let isExactCommonPassword: Bool
        let sequentialCharCount: Int
    }

    private static func analyzePatterns(
        chars: [Character],
        lowered: String,
        leetNormalized: String
    ) -> PatternAnalysis {
        let length = chars.count
        let uniqueCount = Set(chars).count

        // Exact match against common breached passwords (raw or leetspeak-normalized).
        if commonPasswords.contains(lowered) || commonPasswords.contains(leetNormalized) {
            return PatternAnalysis(
                hasCommonPattern: true,
                isExactCommonPassword: true,
                sequentialCharCount: max(0, length - 2)
            )
        }

        // Core alphabetic/leetspeak word + trivial digit/symbol suffix/prefix
        // (e.g. "Password123!", "P@ssw0rd123!", "W3lc0me2025!").
        // Strip digit/symbol affixes BEFORE leetspeak normalization as well so trailing
        // digits/punctuation like "123!" or "2025!" do not turn into letters ("i2ei").
        let strippedRaw = stripAffixDigitsAndSymbols(lowered)
        let strippedRawLeet = normalizeLeetspeak(strippedRaw)
        let strippedLeet = stripAffixDigitsAndSymbols(leetNormalized)
        if (!strippedRaw.isEmpty && commonPasswords.contains(strippedRaw) && length < 16)
            || (!strippedRawLeet.isEmpty && commonPasswords.contains(strippedRawLeet) && length < 16)
            || (!strippedLeet.isEmpty && commonPasswords.contains(strippedLeet) && length < 16)
        {
            return PatternAnalysis(
                hasCommonPattern: true,
                isExactCommonPassword: false,
                sequentialCharCount: max(0, length - strippedRaw.count)
            )
        }

        // Repeated identical character run (4+ in a row) or severely collapsed character set.
        if hasRepeatedRun(chars, minimumRunLength: 4) || (length >= 6 && uniqueCount <= 2) {
            return PatternAnalysis(
                hasCommonPattern: true,
                isExactCommonPassword: uniqueCount == 1,
                sequentialCharCount: max(0, length - uniqueCount)
            )
        }

        // Entire password consists of a short repeating chunk (e.g. "abcabcabc", "12121212").
        if isRepeatedSubstring(lowered) {
            return PatternAnalysis(
                hasCommonPattern: true,
                isExactCommonPassword: false,
                sequentialCharCount: length / 2
            )
        }

        // Date / year-like numeric pattern (e.g. "19900101", "2024-05-01").
        if isDateLikePattern(lowered) {
            return PatternAnalysis(
                hasCommonPattern: true,
                isExactCommonPassword: false,
                sequentialCharCount: length / 2
            )
        }

        // Ascending/descending alphanumeric sequences or QWERTY keyboard walks.
        let sequentialCount = countSequentialAndKeyboardRunChars(lowered)
        let hasSequentialPattern = sequentialCount >= 4
            && (Double(sequentialCount) / Double(length) >= 0.4 || length < 14)

        return PatternAnalysis(
            hasCommonPattern: hasSequentialPattern,
            isExactCommonPassword: false,
            sequentialCharCount: sequentialCount
        )
    }

    private static func hasRepeatedRun(_ chars: [Character], minimumRunLength: Int) -> Bool {
        guard chars.count >= minimumRunLength else { return false }
        var runLength = 1
        for index in 1..<chars.count {
            if chars[index] == chars[index - 1] {
                runLength += 1
                if runLength >= minimumRunLength {
                    return true
                }
            } else {
                runLength = 1
            }
        }
        return false
    }

    private static func isRepeatedSubstring(_ text: String) -> Bool {
        let chars = Array(text)
        let count = chars.count
        guard count >= 6 else { return false }
        let maxPeriod = min(count / 2, 6)
        guard maxPeriod >= 1 else { return false }

        for period in 1...maxPeriod where count.isMultiple(of: period) {
            var matches = true
            for index in period..<count {
                if chars[index] != chars[index % period] {
                    matches = false
                    break
                }
            }
            if matches {
                return true
            }
        }
        return false
    }

    private static func isDateLikePattern(_ lowered: String) -> Bool {
        let digitsOnly = lowered.filter { $0 >= "0" && $0 <= "9" }
        let separatorsOnly = lowered.filter { $0 == "-" || $0 == "/" || $0 == "." }
        guard digitsOnly.count + separatorsOnly.count == lowered.count,
              digitsOnly.count == 8 else {
            return false
        }
        let prefix4 = String(digitsOnly.prefix(4))
        let suffix4 = String(digitsOnly.suffix(4))
        if let year = Int(prefix4), (1900...2099).contains(year) {
            return true
        }
        if let year = Int(suffix4), (1900...2099).contains(year) {
            return true
        }
        return false
    }

    private static func countSequentialAndKeyboardRunChars(_ lowered: String) -> Int {
        let scalars = Array(lowered.unicodeScalars)
        guard scalars.count >= 4 else { return 0 }

        var marked = Array(repeating: false, count: scalars.count)

        // Ascending / descending ASCII alphanumeric sequences of length >= 4.
        var runStart = 0
        var runDirection = 0
        for index in 1..<scalars.count {
            let prev = scalars[index - 1].value
            let curr = scalars[index].value
            let bothDigits = (48...57).contains(prev) && (48...57).contains(curr)
            let bothLetters = (97...122).contains(prev) && (97...122).contains(curr)
            let step = Int(curr) - Int(prev)

            if (bothDigits || bothLetters) && (step == 1 || step == -1) {
                if runDirection == 0 || runDirection == step {
                    runDirection = step
                } else {
                    if index - runStart >= 4 {
                        for m in runStart..<index { marked[m] = true }
                    }
                    runStart = index - 1
                    runDirection = step
                }
            } else {
                if index - runStart >= 4 {
                    for m in runStart..<index { marked[m] = true }
                }
                runStart = index
                runDirection = 0
            }
        }
        if scalars.count - runStart >= 4 {
            for m in runStart..<scalars.count { marked[m] = true }
        }

        // QWERTY keyboard walks of length >= 4 (forward and reverse).
        let text = String(scalars.map(Character.init))
        for row in keyboardRows {
            let reversedRow = String(row.reversed())
            markSubstrings(of: text, foundIn: row, minimumLength: 4, marked: &marked)
            markSubstrings(of: text, foundIn: reversedRow, minimumLength: 4, marked: &marked)
        }

        return marked.filter { $0 }.count
    }

    private static func markSubstrings(
        of text: String,
        foundIn sequence: String,
        minimumLength: Int,
        marked: inout [Bool]
    ) {
        let chars = Array(text)
        guard chars.count >= minimumLength else { return }

        var index = 0
        while index <= chars.count - minimumLength {
            var matchedLength = 0
            var candidateEnd = index + minimumLength
            while candidateEnd <= chars.count {
                let slice = String(chars[index..<candidateEnd])
                if sequence.contains(slice) {
                    matchedLength = candidateEnd - index
                    candidateEnd += 1
                } else {
                    break
                }
            }
            if matchedLength >= minimumLength {
                for m in index..<(index + matchedLength) where m < marked.count {
                    marked[m] = true
                }
                index += matchedLength
            } else {
                index += 1
            }
        }
    }

    private static func stripAffixDigitsAndSymbols(_ text: String) -> String {
        let chars = Array(text)
        var start = 0
        var end = chars.count
        while start < end && !chars[start].isLetter {
            start += 1
        }
        while end > start && !chars[end - 1].isLetter {
            end -= 1
        }
        guard start < end else { return "" }
        return String(chars[start..<end])
    }

    private static func normalizeLeetspeak(_ lowered: String) -> String {
        var result = String()
        result.reserveCapacity(lowered.count)
        for ch in lowered {
            switch ch {
            case "@", "4":
                result.append("a")
            case "0":
                result.append("o")
            case "1", "!":
                result.append("i")
            case "3":
                result.append("e")
            case "$", "5":
                result.append("s")
            case "7":
                result.append("t")
            case "8":
                result.append("b")
            default:
                result.append(ch)
            }
        }
        return result
    }

    // MARK: - Username / Email Overlap

    private static func usernameOverlapFraction(
        loweredPassword: String,
        leetNormalizedPassword: String,
        username: String?
    ) -> Double {
        guard let username else { return 0 }
        let trimmed = username.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty, !loweredPassword.isEmpty else { return 0 }

        var tokens = Set<String>()
        if trimmed.count >= 3 {
            tokens.insert(trimmed)
        }

        if let atIndex = trimmed.firstIndex(of: "@") {
            let localPart = String(trimmed[..<atIndex])
            let domainPart = String(trimmed[trimmed.index(after: atIndex)...])

            if localPart.count >= 3 {
                tokens.insert(localPart)
            }
            for segment in splitIdentifierSegments(localPart) where segment.count >= 3 {
                tokens.insert(segment)
            }

            let domainLabels = domainPart.split(separator: ".").map(String.init)
            if let primaryDomain = domainLabels.first, primaryDomain.count >= 4 {
                tokens.insert(primaryDomain)
            }
        } else {
            for segment in splitIdentifierSegments(trimmed) where segment.count >= 3 {
                tokens.insert(segment)
            }
        }

        var maxMatchedLength = 0
        for token in tokens {
            if loweredPassword.contains(token) || leetNormalizedPassword.contains(token) {
                maxMatchedLength = max(maxMatchedLength, token.count)
            }
        }

        guard maxMatchedLength > 0 else { return 0 }
        return Double(maxMatchedLength) / Double(loweredPassword.count)
    }

    private static func splitIdentifierSegments(_ identifier: String) -> [String] {
        identifier
            .split(whereSeparator: { $0 == "." || $0 == "_" || $0 == "-" || $0 == "+" || $0.isWhitespace })
            .map(String.init)
    }

    // MARK: - Static Pattern Dictionaries

    private static let keyboardRows: [String] = [
        "1234567890-=",
        "qwertyuiop[]",
        "asdfghjkl;'",
        "zxcvbnm,./",
        "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/",
        "qazwsxedcrfvtgbyhnujmikolp",
    ]

    private static let commonPasswords: Set<String> = [
        "password", "passw0rd", "password1", "password123", "password1234", "passwd",
        "123456", "1234567", "12345678", "123456789", "1234567890", "12345", "1234",
        "000000", "111111", "654321", "987654321", "0123456789",
        "qwerty", "qwerty123", "qwertyuiop", "qwertz", "azerty",
        "asdfgh", "asdfghjkl", "zxcvbn", "zxcvbnm",
        "1q2w3e", "1q2w3e4r", "1q2w3e4r5t", "1qaz2wsx", "qazwsx", "zaq12wsx",
        "abc123", "abcdef", "abcdefgh", "abcdefg",
        "letmein", "welcome", "welcome1", "admin", "admin123", "administrator",
        "root", "toor", "guest", "default", "changeme", "login", "access", "secret",
        "test", "test123", "test1234", "testing", "demo", "sample", "temp",
        "iloveyou", "monkey", "dragon", "master", "sunshine", "princess", "football",
        "baseball", "shadow", "superman", "batman", "trustno1", "starwars", "pokemon",
        "freedom", "whatever", "michael", "charlie", "andrew", "matthew", "jessica",
        "ashley", "daniel", "nicole", "joshua", "jordan", "thomas", "robert", "amanda",
        "summer", "winter", "spring", "autumn", "january", "february", "december",
        "hunter2", "correcthorsebatterystaple", "bitwarden", "vaultwarden", "openvault",
    ]
}
