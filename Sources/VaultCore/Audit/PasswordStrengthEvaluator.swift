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
            password: password,
            chars: chars,
            lowered: lowered,
            leetNormalized: leetNormalized
        )

        // 3. Effective entropy estimation.
        var effectiveBits = estimateEffectiveEntropyBits(
            chars: chars,
            sequentialCount: patternResult.sequentialCharCount
        )
        if let capBits = patternResult.entropyCapBits {
            effectiveBits = min(effectiveBits, capBits)
        }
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
        let entropyCapBits: Double?
    }

    private static func analyzePatterns(
        password: String,
        chars: [Character],
        lowered: String,
        leetNormalized: String
    ) -> PatternAnalysis {
        let length = chars.count
        let uniqueCount = Set(chars).count
        let leetAltNormalized = normalizeLeetspeak(lowered, mapOneToL: true)

        // 1. Exact match against common breached passwords (raw or leetspeak-normalized).
        if commonPasswords.contains(lowered)
            || commonPasswords.contains(leetNormalized)
            || commonPasswords.contains(leetAltNormalized)
        {
            return PatternAnalysis(
                hasCommonPattern: true,
                isExactCommonPassword: true,
                sequentialCharCount: max(0, length - 2),
                entropyCapBits: 12.0
            )
        }

        // 2. Core dictionary word(s) + trivial digit/year/symbol affixes
        //    (e.g. "Password123!", "P@ssw0rd2025!", "Liverpool2026!", "Summer2025!",
        //    "CorrectHorse99!", "L1v3rp00l_2026!").
        if let dictMatch = analyzeDictionaryCombinatoric(
            original: password,
            lowered: lowered
        ) {
            return dictMatch
        }

        // 3. Repeated identical character run (4+ in a row) or severely collapsed character set.
        if hasRepeatedRun(chars, minimumRunLength: 4) || (length >= 6 && uniqueCount <= 2) {
            return PatternAnalysis(
                hasCommonPattern: true,
                isExactCommonPassword: uniqueCount == 1,
                sequentialCharCount: max(0, length - uniqueCount),
                entropyCapBits: uniqueCount == 1 ? 8.0 : 20.0
            )
        }

        // 4. Repeating substring pattern (entire password or >= 50% covered by a repeated chunk).
        if isRepeatedSubstring(lowered) || hasSignificantRepeatedChunk(lowered) {
            return PatternAnalysis(
                hasCommonPattern: true,
                isExactCommonPassword: false,
                sequentialCharCount: length / 2,
                entropyCapBits: 28.0
            )
        }

        // 5. Date / year-like numeric pattern (e.g. "19900101", "2024-05-01").
        if isDateLikePattern(lowered) {
            return PatternAnalysis(
                hasCommonPattern: true,
                isExactCommonPassword: false,
                sequentialCharCount: length / 2,
                entropyCapBits: 22.0
            )
        }

        // 6. Ascending/descending alphanumeric sequences or QWERTY/AZERTY/QWERTZ/numpad walks.
        let sequentialCount = countSequentialAndKeyboardRunChars(lowered)
        let hasSequentialPattern = sequentialCount >= 4
            && (Double(sequentialCount) / Double(length) >= 0.4 || length < 14)

        let walkCap: Double? = hasSequentialPattern ? max(16.0, Double(length - sequentialCount) * 5.0 + 14.0) : nil
        return PatternAnalysis(
            hasCommonPattern: hasSequentialPattern,
            isExactCommonPassword: false,
            sequentialCharCount: sequentialCount,
            entropyCapBits: walkCap
        )
    }

    /// Detects 1-word or 2-word dictionary/common-password combinations decorated with
    /// years (`1950...2035`), short digit runs, separators, leetspeak, or symbols.
    ///
    /// Leaves genuine multi-word random passphrases (e.g. 4-word diceware like
    /// `"cobalt-river-lantern-velvet"`) untouched.
    private static func analyzeDictionaryCombinatoric(
        original: String,
        lowered: String
    ) -> PatternAnalysis? {
        let length = lowered.count
        let strippedRaw = stripAffixDigitsAndSymbols(lowered)
        guard !strippedRaw.isEmpty else { return nil }

        let affixCharsCount = max(0, length - strippedRaw.count)
        let hasYear = containsRecentYear(lowered)
        let affixPenaltyBits = estimateAffixEntropyBits(
            fullLowered: lowered,
            coreLength: strippedRaw.count,
            hasYear: hasYear
        )

        // Allow realistic affixes (e.g. "2026!", "_99#", "123!@", etc.) without falsely
        // capping a short dictionary word embedded inside 12+ random characters.
        let isTrivialAffix = affixCharsCount <= 6 || (hasYear && affixCharsCount <= 8)

        var candidateCores = uniqueNormalizedVariants(of: strippedRaw)
        if !strippedRaw.isEmpty, let range = lowered.range(of: strippedRaw), range.upperBound < lowered.endIndex {
            let nextChar = lowered[range.upperBound]
            if "013457".contains(nextChar) {
                for variant in uniqueNormalizedVariants(of: strippedRaw + String(nextChar)) where !candidateCores.contains(variant) {
                    candidateCores.append(variant)
                }
            }
        }

        // (a) Single common password or dictionary word + trivial affix.
        if isTrivialAffix {
            for candidate in candidateCores {
                if allDictionaryWords.contains(candidate) {
                    // Single common word (~11-13 bits) + capitalization (~1-2 bits) + affix.
                    let isExactCommon = (affixCharsCount == 0 && commonPasswords.contains(candidate))
                    let cap = min(38.0, (isExactCommon ? 12.0 : 14.0) + affixPenaltyBits)
                    return PatternAnalysis(
                        hasCommonPattern: true,
                        isExactCommonPassword: isExactCommon,
                        sequentialCharCount: max(0, length - 2),
                        entropyCapBits: cap
                    )
                }
            }
        }

        // (b) Separator- or camelCase-split tokens (1 or 2 dictionary words + digits/year/symbols).
        let rawTokens = splitWordTokens(original)
        let wordTokens = rawTokens.filter { token in
            let loweredToken = token.lowercased()
            if isPureDigitsOrYear(loweredToken) { return false }
            return loweredToken.contains(where: \.isLetter)
        }
        let nonWordCharCount = rawTokens.reduce(0) { acc, token in
            let loweredToken = token.lowercased()
            if isPureDigitsOrYear(loweredToken) {
                return acc + loweredToken.count
            }
            return acc
        }

        if (1...2).contains(wordTokens.count) && nonWordCharCount <= 8 {
            let allWordsAreDictionary = wordTokens.allSatisfy { token in
                uniqueNormalizedVariants(of: token.lowercased()).contains { allDictionaryWords.contains($0) }
            }
            if allWordsAreDictionary {
                let wordCount = wordTokens.count
                let baseBits = wordCount == 1 ? 14.0 : 25.0
                let cap = min(42.0, baseBits + affixPenaltyBits)
                return PatternAnalysis(
                    hasCommonPattern: true,
                    isExactCommonPassword: false,
                    sequentialCharCount: max(0, length - wordCount * 2),
                    entropyCapBits: cap
                )
            }
        }

        // (c) Concatenated two-word dictionary compound without camelCase or separators
        //     (e.g. "correcthorse99!", "summerlondon2026!", "c0rr3cth0rs3!").
        if isTrivialAffix {
            for candidate in candidateCores where candidate.count >= 6 && candidate.count <= 28 {
                if matchesTwoDictionaryWords(candidate) {
                    let cap = min(42.0, 25.0 + affixPenaltyBits)
                    return PatternAnalysis(
                        hasCommonPattern: true,
                        isExactCommonPassword: false,
                        sequentialCharCount: max(0, length - 4),
                        entropyCapBits: cap
                    )
                }
            }
        }

        return nil
    }

    private static func uniqueNormalizedVariants(of text: String) -> [String] {
        var variants: [String] = [text]
        let leetI = normalizeLeetspeak(text, mapOneToL: false)
        if !variants.contains(leetI) {
            variants.append(leetI)
        }
        let leetL = normalizeLeetspeak(text, mapOneToL: true)
        if !variants.contains(leetL) {
            variants.append(leetL)
        }
        let lettersOnly = String(leetI.filter(\.isLetter))
        if !lettersOnly.isEmpty && !variants.contains(lettersOnly) {
            variants.append(lettersOnly)
        }
        return variants
    }

    private static func matchesTwoDictionaryWords(_ candidate: String) -> Bool {
        let chars = Array(candidate)
        let count = chars.count
        guard count >= 6 else { return false }
        for split in 3...(count - 3) {
            let left = String(chars[0..<split])
            guard allDictionaryWords.contains(left) else { continue }
            let right = String(chars[split..<count])
            if allDictionaryWords.contains(right) {
                return true
            }
        }
        return false
    }

    private static func splitWordTokens(_ text: String) -> [String] {
        var tokens: [String] = []
        var current: [Character] = []

        func flush() {
            if !current.isEmpty {
                tokens.append(String(current))
                current.removeAll(keepingCapacity: true)
            }
        }

        let chars = Array(text)
        for index in chars.indices {
            let ch = chars[index]
            if !ch.isLetter && !ch.isNumber {
                // Keep internal leetspeak symbols (`@`, `$`, `!`) attached when surrounded by letters
                // so "P@ssw0rd" stays one token, while separating on `_`, `-`, `.`, ` `, etc.
                let isInlineLeet = (ch == "@" || ch == "$")
                    && index > 0 && index + 1 < chars.count
                    && chars[index - 1].isLetter && chars[index + 1].isLetter
                if isInlineLeet {
                    current.append(ch)
                } else {
                    flush()
                }
                continue
            }

            if let prev = current.last {
                // Split on camelCase transition: lowercase -> uppercase
                if prev.isLowercase && ch.isUppercase {
                    flush()
                }
                // Split between pure letter token and trailing year/number run (e.g. "Liverpool" + "2026")
                else if prev.isLetter && ch.isNumber {
                    // Only split if the remaining run of digits is purely trailing digits/symbols
                    // (not inline leetspeak like "W3lc0me" where letters follow immediately).
                    let nextIsLetter = (index + 1 < chars.count) && chars[index + 1].isLetter
                    if !nextIsLetter {
                        flush()
                    }
                } else if prev.isNumber && ch.isLetter {
                    let prevTokenIsAllDigits = current.allSatisfy(\.isNumber)
                    if prevTokenIsAllDigits {
                        flush()
                    }
                }
            }
            current.append(ch)
        }
        flush()
        return tokens
    }

    private static func isPureDigitsOrYear(_ text: String) -> Bool {
        !text.isEmpty && text.allSatisfy { $0 >= "0" && $0 <= "9" }
    }

    private static func containsRecentYear(_ lowered: String) -> Bool {
        let chars = Array(lowered)
        guard chars.count >= 4 else { return false }
        for index in 0...(chars.count - 4) {
            let slice = chars[index..<(index + 4)]
            guard slice.allSatisfy({ $0 >= "0" && $0 <= "9" }) else { continue }
            if let year = Int(String(slice)), (1950...2035).contains(year) {
                return true
            }
        }
        return false
    }

    private static func estimateAffixEntropyBits(
        fullLowered: String,
        coreLength: Int,
        hasYear: Bool
    ) -> Double {
        let extraChars = max(0, fullLowered.count - coreLength)
        if extraChars == 0 {
            return 2.0 // Capitalization / leetspeak variation
        }
        if hasYear {
            // A year in 1950...2035 has ~6.4 bits of entropy; each extra non-year affix char adds ~3 bits.
            let nonYearExtras = max(0, extraChars - 4)
            return 7.0 + Double(nonYearExtras) * 3.0
        }
        return Double(extraChars) * 3.3
    }

    private static func hasSignificantRepeatedChunk(_ text: String) -> Bool {
        let chars = Array(text)
        let count = chars.count
        guard count >= 6 else { return false }

        let maxChunkLen = min(count / 2, 8)
        guard maxChunkLen >= 3 else { return false }

        for chunkLen in (3...maxChunkLen).reversed() {
            var counts: [String: Int] = [:]
            var index = 0
            while index + chunkLen <= count {
                let chunk = String(chars[index..<(index + chunkLen)])
                counts[chunk, default: 0] += 1
                if let seen = counts[chunk], seen >= 2 {
                    let covered = seen * chunkLen
                    if Double(covered) / Double(count) >= 0.5 {
                        return true
                    }
                }
                index += chunkLen
            }
        }
        return false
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

    private static func normalizeLeetspeak(_ lowered: String, mapOneToL: Bool = false) -> String {
        var result = String()
        result.reserveCapacity(lowered.count)
        for ch in lowered {
            switch ch {
            case "@", "4":
                result.append("a")
            case "0":
                result.append("o")
            case "1", "!":
                result.append(mapOneToL ? "l" : "i")
            case "3":
                result.append("e")
            case "$", "5":
                result.append("s")
            case "7":
                result.append("t")
            case "8":
                result.append("b")
            case "9":
                result.append("g")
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
        // QWERTY
        "1234567890-=",
        "!@#$%^&*()_+",
        "qwertyuiop[]",
        "asdfghjkl;'",
        "zxcvbnm,./",
        "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/",
        "qazwsxedcrfvtgbyhnujmikolp",
        // AZERTY
        "azertyuiop^$",
        "qsdfghjklm",
        "wxcvbn,;:",
        "aqwzsxedcrfvtgbyhnujikolpm",
        // QWERTZ
        "qwertzuiop",
        "yxcvbnm",
        // Numpad rows, columns, and diagonals
        "7894561230",
        "147258369",
        "741852963",
        "159357",
        "951753",
        "12369874",
        "78963214",
    ]

    private static let commonPasswords: Set<String> = [
        "password", "passw0rd", "password1", "password123", "password1234", "passwd", "passphrase",
        "123456", "1234567", "12345678", "123456789", "1234567890", "12345", "1234",
        "000000", "111111", "654321", "987654321", "0123456789", "112233", "121212",
        "qwerty", "qwerty123", "qwertyuiop", "qwertz", "azerty", "azertyuiop",
        "asdfgh", "asdfghjkl", "zxcvbn", "zxcvbnm", "qsdfgh", "qsdfghjklm",
        "1q2w3e", "1q2w3e4r", "1q2w3e4r5t", "1qaz2wsx", "qazwsx", "zaq12wsx", "zaq1xsw2",
        "abc123", "abcdef", "abcdefgh", "abcdefg",
        "letmein", "welcome", "welcome1", "admin", "admin123", "administrator",
        "root", "toor", "guest", "default", "changeme", "login", "access", "secret",
        "test", "test123", "test1234", "testing", "demo", "sample", "temp",
        "iloveyou", "monkey", "dragon", "master", "sunshine", "princess", "football",
        "baseball", "shadow", "superman", "batman", "trustno1", "starwars", "pokemon",
        "freedom", "whatever", "michael", "charlie", "andrew", "matthew", "jessica",
        "ashley", "daniel", "nicole", "joshua", "jordan", "thomas", "robert", "amanda",
        "summer", "winter", "spring", "autumn", "january", "february", "december",
        "hunter2", "correcthorse", "batterystaple", "correcthorsebatterystaple",
        "bitwarden", "vaultwarden", "openvault", "1password", "lastpass", "dashlane",
        "icloud", "apple", "google", "amazon", "microsoft", "facebook", "netflix",
        "spotify", "github", "linkedin", "instagram", "twitter", "discord", "steam",
    ]

    private static let dictionaryWords: Set<String> = [
        // Months, seasons, days, and holidays
        "january", "february", "march", "april", "may", "june",
        "july", "august", "september", "october", "november", "december",
        "spring", "summer", "autumn", "fall", "winter",
        "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
        "holiday", "weekend", "christmas", "halloween", "thanksgiving", "birthday", "newyear",

        // Sports teams & clubs
        "liverpool", "arsenal", "chelsea", "manchester", "united", "tottenham", "everton",
        "newcastle", "barcelona", "madrid", "bayern", "juventus", "milan", "dortmund",
        "celtic", "rangers", "yankees", "dodgers", "redsox", "cubs", "lakers", "celtics",
        "warriors", "bulls", "knicks", "cowboys", "patriots", "packers", "steelers",
        "chiefs", "eagles", "niners", "giants", "mets", "braves", "astros", "raptors",
        "bruins", "canadiens", "penguins", "blackhawks", "ferrari", "mercedes", "mclaren",

        // Major cities & countries
        "london", "paris", "tokyo", "newyork", "chicago", "boston", "seattle", "miami",
        "dallas", "austin", "denver", "atlanta", "houston", "phoenix", "vegas", "berlin",
        "munich", "rome", "lisbon", "dublin", "amsterdam", "vienna", "prague", "zurich",
        "sydney", "melbourne", "toronto", "vancouver", "montreal", "singapore", "hongkong",
        "seoul", "beijing", "shanghai", "dubai", "mumbai", "delhi", "bangkok",
        "america", "england", "france", "germany", "italy", "spain", "japan", "china",
        "canada", "brazil", "india", "australia",

        // Common first names
        "david", "james", "john", "william", "richard", "joseph", "charles", "christopher",
        "anthony", "mark", "steven", "paul", "kevin", "brian", "george", "edward", "ronald",
        "timothy", "jason", "jeffrey", "ryan", "jacob", "gary", "nicholas", "eric", "stephen",
        "jonathan", "larry", "justin", "scott", "brandon", "benjamin", "samuel", "patrick",
        "alexander", "jennifer", "elizabeth", "linda", "barbara", "susan", "sarah", "karen",
        "nancy", "lisa", "betty", "margaret", "sandra", "kimberly", "emily", "donna",
        "michelle", "carol", "melissa", "deborah", "stephanie", "rebecca", "sharon", "laura",
        "cynthia", "kathleen", "angela", "shirley", "anna", "rachel", "hannah", "olivia",
        "sophia", "emma", "chloe", "grace", "victoria", "sophie", "harry", "oliver", "jack",
        "noah", "liam", "lucas", "ethan", "mason", "logan",

        // Common password vocabulary & famous passphrase words
        "correct", "horse", "battery", "staple", "pass", "user", "account", "vault",
        "secure", "security", "system", "server", "network", "office", "company", "service",
        "portal", "cloud", "email", "mail", "work", "home", "house", "family", "friend",
        "love", "heart", "angel", "baby", "sweet", "happy", "lucky", "magic", "power",
        "super", "mega", "ultra", "alpha", "omega", "delta", "sigma", "tiger", "lion",
        "eagle", "wolf", "bear", "shark", "panda", "puppy", "kitty", "coffee", "pizza",
        "chocolate", "cookie", "butter", "sugar", "honey", "orange", "banana", "cherry",
        "silver", "golden", "diamond", "crystal", "purple", "yellow", "green", "black",
        "white", "blue", "flower", "garden", "mountain", "ocean", "forest", "sunset",
        "rainbow", "thunder", "storm", "galaxy", "planet", "rocket", "music", "guitar",
        "soccer", "hockey", "tennis", "gaming", "player", "winner", "champion", "legend",
        "knight", "king", "queen", "prince", "ninja", "pirate", "viking", "matrix",
        "cyber", "crypto", "python", "swift", "docker", "linux", "ubuntu", "macbook", "iphone",
    ]

    private static let allDictionaryWords: Set<String> = commonPasswords.union(dictionaryWords)
}
