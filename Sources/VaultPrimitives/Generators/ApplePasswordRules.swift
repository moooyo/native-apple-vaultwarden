import Foundation

/// Parsed and merged Apple Password Rules specification (`passwordrules` HTML attribute and
/// `ASGeneratePasswordsRequest` fields: `passwordFieldPasswordRules`,
/// `confirmPasswordFieldPasswordRules`, and `passwordRulesFromQuirks`).
///
/// Reference grammar:
/// `minlength: N; maxlength: N; max-consecutive: N; required: <classes>; allowed: <classes>;`
public struct ApplePasswordRules: Sendable, Equatable {
    public var minLength: Int?
    public var maxLength: Int?
    public var maxConsecutive: Int?
    /// Allowed character pool (nil = default ASCII printable set).
    public var allowedCharacters: [Character]?
    /// Each inner array is a character class from which at least one character must appear.
    public var requiredCharacterClasses: [[Character]]

    public init(
        minLength: Int? = nil,
        maxLength: Int? = nil,
        maxConsecutive: Int? = nil,
        allowedCharacters: [Character]? = nil,
        requiredCharacterClasses: [[Character]] = []
    ) {
        self.minLength = minLength
        self.maxLength = maxLength
        self.maxConsecutive = maxConsecutive
        self.allowedCharacters = allowedCharacters
        self.requiredCharacterClasses = requiredCharacterClasses
    }

    public static let lowerCharacters: [Character] = Array("abcdefghijklmnopqrstuvwxyz")
    public static let upperCharacters: [Character] = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    public static let digitCharacters: [Character] = Array("0123456789")
    public static let specialCharacters: [Character] = Array("-~!@#$%^&*_+=`|(){}[:;\"'<>,.? ]")
    public static let defaultSpecialCharacters: [Character] = Array("!@#$%^&*-_+=?")
    public static let asciiPrintableCharacters: [Character] = {
        (32...126).compactMap { UnicodeScalar($0).map(Character.init) }
    }()

    /// Parses a single Apple Password Rules string. Malformed directives are ignored gracefully.
    public static func parse(_ raw: String) -> ApplePasswordRules {
        var result = ApplePasswordRules()
        var accumulatedAllowed: [Character] = []
        var sawAllowed = false

        let statements = splitStatements(raw)
        for statement in statements {
            guard let colonIndex = statement.firstIndex(of: ":") else { continue }
            let key = statement[..<colonIndex]
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            let value = String(statement[statement.index(after: colonIndex)...])
                .trimmingCharacters(in: .whitespacesAndNewlines)
            guard !value.isEmpty else { continue }

            switch key {
            case "minlength":
                if let n = Int(value), n > 0 {
                    result.minLength = max(result.minLength ?? 0, min(n, 128))
                }
            case "maxlength":
                if let n = Int(value), n > 0 {
                    if let current = result.maxLength {
                        result.maxLength = min(current, min(n, 128))
                    } else {
                        result.maxLength = min(n, 128)
                    }
                }
            case "max-consecutive":
                if let n = Int(value), n > 0 {
                    if let current = result.maxConsecutive {
                        result.maxConsecutive = min(current, n)
                    } else {
                        result.maxConsecutive = n
                    }
                }
            case "allowed":
                let chars = parseCharacterClassList(value)
                if !chars.isEmpty {
                    sawAllowed = true
                    accumulatedAllowed = deduplicatedUnion(accumulatedAllowed, chars)
                }
            case "required":
                let chars = parseCharacterClassList(value)
                if !chars.isEmpty {
                    result.requiredCharacterClasses.append(chars)
                }
            default:
                continue
            }
        }

        if sawAllowed {
            result.allowedCharacters = accumulatedAllowed
        }
        return result
    }

    /// Merges multiple optional rule strings (e.g., password field, confirm field, quirks)
    /// into one combined constraint set.
    public static func merging(_ rawRules: [String?]) -> ApplePasswordRules {
        let parsed = rawRules
            .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .map(Self.parse)

        guard !parsed.isEmpty else { return ApplePasswordRules() }

        var merged = ApplePasswordRules()
        for rule in parsed {
            if let minLen = rule.minLength {
                merged.minLength = max(merged.minLength ?? 0, minLen)
            }
            if let maxLen = rule.maxLength {
                merged.maxLength = merged.maxLength.map { min($0, maxLen) } ?? maxLen
            }
            if let maxConsec = rule.maxConsecutive {
                merged.maxConsecutive = merged.maxConsecutive.map { min($0, maxConsec) } ?? maxConsec
            }
            if let allowed = rule.allowedCharacters {
                if let existing = merged.allowedCharacters {
                    let allowedSet = Set(allowed)
                    let intersection = existing.filter { allowedSet.contains($0) }
                    if !intersection.isEmpty {
                        merged.allowedCharacters = intersection
                    }
                } else {
                    merged.allowedCharacters = allowed
                }
            }
            merged.requiredCharacterClasses.append(contentsOf: rule.requiredCharacterClasses)
        }

        // Resolve impossible length bounds safely by honoring maxLength when min > max.
        if let minLen = merged.minLength, let maxLen = merged.maxLength, minLen > maxLen {
            merged.minLength = maxLen
        }
        return merged
    }

    /// Whether any explicit site constraint was present.
    public var hasConstraints: Bool {
        minLength != nil || maxLength != nil || maxConsecutive != nil
            || allowedCharacters != nil || !requiredCharacterClasses.isEmpty
    }

    /// Resolves a target password length satisfying `[minLength, maxLength]`.
    public func resolvedLength(preferred: Int = 20) -> Int {
        let lower = max(minLength ?? 1, 5)
        let upper = maxLength.map { max(1, min($0, 128)) } ?? 128
        if lower > upper {
            return upper
        }
        return min(max(preferred, lower), upper)
    }

    /// Effective allowed character pool after applying defaults (never empty).
    public func effectiveAllowedPool(alphanumericOnly: Bool = false) -> [Character] {
        let base: [Character]
        if let allowedCharacters, !allowedCharacters.isEmpty {
            // Avoid space in random passwords unless it is the only character available.
            let nonSpace = allowedCharacters.filter { $0 != " " }
            base = nonSpace.isEmpty ? allowedCharacters : nonSpace
        } else {
            var pool: [Character] = []
            pool.append(contentsOf: Self.lowerCharacters)
            pool.append(contentsOf: Self.upperCharacters)
            pool.append(contentsOf: Self.digitCharacters)
            if !alphanumericOnly {
                pool.append(contentsOf: Self.defaultSpecialCharacters)
            }
            base = pool
        }

        if alphanumericOnly {
            let alphaSet = Set(Self.lowerCharacters + Self.upperCharacters + Self.digitCharacters)
            let filtered = base.filter { alphaSet.contains($0) }
            return filtered
        }
        return base
    }

    /// Returns `true` when `candidate` satisfies all length, consecutive, allowed, and required constraints.
    public func satisfies(_ candidate: String) -> Bool {
        let chars = Array(candidate)
        guard !chars.isEmpty else { return false }

        if let minLength, chars.count < minLength { return false }
        if let maxLength, chars.count > maxLength { return false }

        if let maxConsecutive, maxConsecutive > 0 {
            var run = 1
            for i in 1..<chars.count {
                if chars[i] == chars[i - 1] {
                    run += 1
                    if run > maxConsecutive { return false }
                } else {
                    run = 1
                }
            }
        }

        let allowedSet = allowedCharacters.map(Set.init)
        if let allowedSet {
            for ch in chars where !allowedSet.contains(ch) {
                return false
            }
        }

        for reqClass in requiredCharacterClasses {
            let effectiveReq: [Character]
            if let allowedSet {
                effectiveReq = reqClass.filter { allowedSet.contains($0) }
            } else {
                effectiveReq = reqClass
            }
            guard !effectiveReq.isEmpty else { continue }
            let reqSet = Set(effectiveReq)
            if !chars.contains(where: { reqSet.contains($0) }) {
                return false
            }
        }
        return true
    }

    // MARK: - Password Generation

    /// Candidate output kind corresponding to `ASGeneratedPassword.Kind`.
    public enum CandidateKind: String, Sendable, Equatable, CaseIterable {
        case strong
        case alphanumeric
        case passphrase
    }

    /// Generated candidate ready to wrap in `ASGeneratedPassword`.
    public struct GeneratedCandidate: Sendable, Equatable {
        public let kind: CandidateKind
        public let value: String

        public init(kind: CandidateKind, value: String) {
            self.kind = kind
            self.value = value
        }
    }

    /// Generates prioritized password candidates (`.strong`, `.alphanumeric`, `.passphrase`)
    /// conforming to this rule set.
    public func generateCandidates(
        preferredLength: Int = 20,
        random: any RandomSource = SystemRandomSource()
    ) -> [GeneratedCandidate] {
        var results: [GeneratedCandidate] = []
        var seen = Set<String>()

        if let strong = try? generateStrong(preferredLength: preferredLength, random: random),
           seen.insert(strong).inserted {
            results.append(GeneratedCandidate(kind: .strong, value: strong))
        }

        if let alnum = try? generateAlphanumeric(preferredLength: preferredLength, random: random),
           seen.insert(alnum).inserted {
            results.append(GeneratedCandidate(kind: .alphanumeric, value: alnum))
        }

        if let phrase = try? generatePassphrase(random: random),
           seen.insert(phrase).inserted {
            results.append(GeneratedCandidate(kind: .passphrase, value: phrase))
        }

        if results.isEmpty,
           let fallback = try? PasswordGenerator.generate(
                options: PasswordOptions(length: resolvedLength(preferred: preferredLength)),
                random: random
           ) {
            results.append(GeneratedCandidate(kind: .strong, value: fallback))
        }

        return results
    }

    /// Generates a strong random password satisfying all rules.
    public func generateStrong(
        preferredLength: Int = 20,
        random: any RandomSource = SystemRandomSource()
    ) throws -> String {
        let pool = effectiveAllowedPool(alphanumericOnly: false)
        guard !pool.isEmpty else {
            throw PasswordGeneratorError.noCharacterSetsSelected
        }
        let targetLength = resolvedLength(preferred: preferredLength)
        let rawAllowedSet: Set<Character>? = allowedCharacters.map(Set.init)
        let poolSet = Set(pool)

        var requiredPools: [[Character]] = []
        if requiredCharacterClasses.isEmpty {
            // Default strong policy: include each standard class that intersects the allowed pool.
            for standard in [Self.lowerCharacters, Self.upperCharacters, Self.digitCharacters, Self.defaultSpecialCharacters] {
                let filtered = standard.filter { poolSet.contains($0) }
                if !filtered.isEmpty {
                    requiredPools.append(filtered)
                }
            }
        } else {
            for req in requiredCharacterClasses {
                // When `allowed:` is omitted, allow all characters in `req` (not narrowed to defaultSpecialCharacters).
                // When `allowed:` is specified, intersect with the raw allowed set (preserving explicitly required spaces).
                let filtered: [Character]
                if let rawAllowedSet {
                    filtered = req.filter { rawAllowedSet.contains($0) }
                } else {
                    filtered = req
                }
                if !filtered.isEmpty {
                    requiredPools.append(filtered)
                }
            }
        }

        return try generateFromPools(
            length: targetLength,
            allowedPool: pool,
            requiredPools: requiredPools,
            random: random
        )
    }

    /// Generates an alphanumeric-only password if alphanumeric characters can satisfy the rules.
    public func generateAlphanumeric(
        preferredLength: Int = 20,
        random: any RandomSource = SystemRandomSource()
    ) throws -> String? {
        let pool = effectiveAllowedPool(alphanumericOnly: true)
        guard !pool.isEmpty else { return nil }
        let alphaSet = Set(pool)

        // If any required class has NO alphanumeric characters (e.g., `required: special`),
        // an alphanumeric-only password cannot satisfy the site's rules.
        var requiredPools: [[Character]] = []
        for req in requiredCharacterClasses {
            let intersection = req.filter { alphaSet.contains($0) }
            if intersection.isEmpty {
                return nil
            }
            requiredPools.append(intersection)
        }
        if requiredPools.isEmpty {
            for standard in [Self.lowerCharacters, Self.upperCharacters, Self.digitCharacters] {
                let filtered = standard.filter { alphaSet.contains($0) }
                if !filtered.isEmpty {
                    requiredPools.append(filtered)
                }
            }
        }

        let targetLength = resolvedLength(preferred: preferredLength)
        guard let candidate = try? generateFromPools(
            length: targetLength,
            allowedPool: pool,
            requiredPools: requiredPools,
            random: random
        ) else {
            return nil
        }
        return satisfies(candidate) ? candidate : nil
    }

    /// Generates a Diceware passphrase if one can satisfy the site's rules.
    public func generatePassphrase(
        wordCount: Int = 4,
        random: any RandomSource = SystemRandomSource()
    ) throws -> String? {
        // Choose a separator that is allowed by the rule set.
        let candidateSeparators: [String] = ["-", "_", ".", ""]
        let allowedSet = allowedCharacters.map(Set.init)
        let chosenSeparator: String
        if let allowedSet {
            guard let match = candidateSeparators.first(where: { sep in
                sep.isEmpty || sep.allSatisfy { allowedSet.contains($0) }
            }) else {
                return nil
            }
            chosenSeparator = match
        } else {
            chosenSeparator = "-"
        }

        let boundedWords = min(max(wordCount, 3), 8)
        for words in [boundedWords, 3, 5] {
            for _ in 0..<8 {
                let candidate = try PassphraseGenerator.generate(
                    options: PassphraseOptions(
                        wordCount: words,
                        separator: chosenSeparator,
                        capitalize: true,
                        includeNumber: true
                    ),
                    random: random
                )
                if satisfies(candidate) {
                    return candidate
                }
            }
        }
        return nil
    }

    // MARK: - Private Generation & Parsing Helpers

    private func generateFromPools(
        length: Int,
        allowedPool: [Character],
        requiredPools: [[Character]],
        random: any RandomSource
    ) throws -> String {
        let effectiveMaxConsec = maxConsecutive ?? Int.max

        for _ in 0..<32 {
            var chars: [Character] = []
            chars.reserveCapacity(length)

            for reqPool in requiredPools where chars.count < length {
                let idx = try random.nextInt(upperBound: reqPool.count)
                chars.append(reqPool[idx])
            }
            while chars.count < length {
                let idx = try random.nextInt(upperBound: allowedPool.count)
                chars.append(allowedPool[idx])
            }
            try random.shuffle(&chars)

            // Repair consecutive violations deterministically when pool has >1 distinct character.
            if effectiveMaxConsec < chars.count, allowedPool.count > 1 {
                repairConsecutive(&chars, maxConsecutive: effectiveMaxConsec, pool: allowedPool, random: random)
            }

            let candidate = String(chars)
            if satisfies(candidate) {
                return candidate
            }
        }

        // Fallback: if random sampling could not satisfy over-specified constraints, try one
        // last deterministic repair pass and refuse to emit a rule-violating candidate.
        var chars: [Character] = []
        chars.reserveCapacity(length)
        for reqPool in requiredPools where chars.count < length {
            let idx = try random.nextInt(upperBound: reqPool.count)
            chars.append(reqPool[idx])
        }
        while chars.count < length {
            let idx = try random.nextInt(upperBound: allowedPool.count)
            chars.append(allowedPool[idx])
        }
        try random.shuffle(&chars)
        if let maxConsecutive {
            repairConsecutive(&chars, maxConsecutive: maxConsecutive, pool: allowedPool, random: random)
        }
        let candidate = String(chars)
        guard satisfies(candidate) else {
            throw PasswordGeneratorError.invalidMinimumCount
        }
        return candidate
    }

    private func repairConsecutive(
        _ chars: inout [Character],
        maxConsecutive: Int,
        pool: [Character],
        random: any RandomSource
    ) {
        guard maxConsecutive > 0 else { return }
        var run = 1
        for i in 1..<chars.count {
            if chars[i] == chars[i - 1] {
                run += 1
                if run > maxConsecutive {
                    // Try swapping with a non-matching index first to preserve required classes.
                    if let swapIndex = chars.indices.first(where: { j in
                        j != i && chars[j] != chars[i]
                            && (j == 0 || chars[j - 1] != chars[i])
                            && (j + 1 == chars.count || chars[j + 1] != chars[i])
                            && (i + 1 == chars.count || chars[i + 1] != chars[j])
                    }) {
                        chars.swapAt(i, swapIndex)
                        run = 1
                    } else {
                        let alternatives = pool.filter { $0 != chars[i] }
                        if !alternatives.isEmpty,
                           let idx = try? random.nextInt(upperBound: alternatives.count) {
                            chars[i] = alternatives[idx]
                            run = 1
                        }
                    }
                }
            } else {
                run = 1
            }
        }
    }

    /// Splits a rules string on `;` while ignoring `;` inside `[...]` custom character classes.
    private static func splitStatements(_ raw: String) -> [String] {
        var parts: [String] = []
        var current = ""
        var inBrackets = false
        var escaped = false

        for ch in raw {
            if escaped {
                current.append(ch)
                escaped = false
                continue
            }
            if ch == "\\" && inBrackets {
                current.append(ch)
                escaped = true
                continue
            }
            if ch == "[" {
                inBrackets = true
                current.append(ch)
            } else if ch == "]" {
                inBrackets = false
                current.append(ch)
            } else if ch == ";" && !inBrackets {
                let trimmed = current.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty { parts.append(trimmed) }
                current = ""
            } else {
                current.append(ch)
            }
        }
        let trailing = current.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trailing.isEmpty { parts.append(trailing) }
        return parts
    }

    /// Parses comma-separated built-in class names and `[...]` custom classes.
    private static func parseCharacterClassList(_ value: String) -> [Character] {
        var result: [Character] = []
        var index = value.startIndex

        while index < value.endIndex {
            let ch = value[index]
            if ch.isWhitespace || ch == "," {
                index = value.index(after: index)
                continue
            }

            if ch == "[" {
                index = value.index(after: index)
                var custom: [Character] = []
                var escaped = false
                while index < value.endIndex {
                    let c = value[index]
                    index = value.index(after: index)
                    if escaped {
                        custom.append(c)
                        escaped = false
                    } else if c == "\\" {
                        escaped = true
                    } else if c == "]" {
                        break
                    } else {
                        custom.append(c)
                    }
                }
                result = deduplicatedUnion(result, custom)
                continue
            }

            var end = index
            while end < value.endIndex, value[end] != ",", !value[end].isWhitespace, value[end] != "[" {
                end = value.index(after: end)
            }
            let token = value[index..<end].lowercased()
            index = end

            switch token {
            case "lower":
                result = deduplicatedUnion(result, lowerCharacters)
            case "upper":
                result = deduplicatedUnion(result, upperCharacters)
            case "digit":
                result = deduplicatedUnion(result, digitCharacters)
            case "special":
                result = deduplicatedUnion(result, specialCharacters)
            case "ascii-printable", "unicode":
                result = deduplicatedUnion(result, asciiPrintableCharacters)
            default:
                continue
            }
        }
        return result
    }

    private static func deduplicatedUnion(_ lhs: [Character], _ rhs: [Character]) -> [Character] {
        var seen = Set(lhs)
        var out = lhs
        for ch in rhs where seen.insert(ch).inserted {
            out.append(ch)
        }
        return out
    }
}
