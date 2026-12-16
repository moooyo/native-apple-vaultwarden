import Foundation
import Testing
@testable import VaultPrimitives

@Suite("Apple Password Rules Parser & Generator")
struct ApplePasswordRulesTests {
    @Test("Parses minlength, maxlength, max-consecutive, required, allowed, and escaped custom brackets")
    func parseStandardAndCustomBracketRules() {
        let raw = "minlength: 14; maxlength: 24; max-consecutive: 2; required: upper; required: lower; required: digit; required: [\\-_!@\\];]; allowed: upper, lower, digit, [\\-_!@\\];];"
        let rules = ApplePasswordRules.parse(raw)

        #expect(rules.minLength == 14)
        #expect(rules.maxLength == 24)
        #expect(rules.maxConsecutive == 2)
        #expect(rules.requiredCharacterClasses.count == 4)
        #expect(rules.requiredCharacterClasses[3].contains(";"))
        #expect(rules.requiredCharacterClasses[3].contains("]"))
        #expect(rules.requiredCharacterClasses[3].contains("-"))
        #expect(rules.allowedCharacters?.contains(";") == true)
        #expect(rules.hasConstraints == true)
    }

    @Test("Merges password field, confirm field, and quirks constraints into strictest intersection")
    func mergeMultipleRuleStrings() {
        let merged = ApplePasswordRules.merging([
            "minlength: 10; maxlength: 32; required: upper; allowed: upper, lower, digit, [-_!@];",
            "minlength: 16; maxlength: 20; max-consecutive: 1; required: digit;",
            "maxlength: 18; required: [-_]; allowed: upper, lower, digit, [-_];",
        ])

        #expect(merged.minLength == 16)
        #expect(merged.maxLength == 18)
        #expect(merged.maxConsecutive == 1)
        #expect(merged.allowedCharacters?.contains("!") == false)
        #expect(merged.allowedCharacters?.contains("-") == true)

        for _ in 0..<25 {
            let candidates = merged.generateCandidates()
            #expect(!candidates.isEmpty)
            for candidate in candidates {
                #expect(merged.satisfies(candidate.value), "Candidate failed rules: \(candidate.value)")
                #expect(candidate.value.count >= 16 && candidate.value.count <= 18)
            }
            // Required `[-_]` prevents alphanumeric-only candidate from being emitted.
            #expect(!candidates.contains { $0.kind == .alphanumeric })
        }
    }

    @Test("Generates strong, alphanumeric, and passphrase candidates when unconstrained")
    func unconstrainedGeneratesAllThreeKinds() {
        let rules = ApplePasswordRules()
        #expect(rules.hasConstraints == false)
        let candidates = rules.generateCandidates()
        let kinds = Set(candidates.map(\.kind))
        #expect(kinds.contains(.strong))
        #expect(kinds.contains(.alphanumeric))
        #expect(kinds.contains(.passphrase))
        for candidate in candidates {
            #expect(rules.satisfies(candidate.value))
        }
    }

    @Test("Enforces max-consecutive strictly even with small character sets")
    func maxConsecutiveEnforcement() throws {
        let rules = ApplePasswordRules.parse("minlength: 16; maxlength: 16; max-consecutive: 1; allowed: [ab12]; required: [ab]; required: [12];")
        for _ in 0..<20 {
            let pw = try rules.generateStrong()
            #expect(pw.count == 16)
            #expect(rules.satisfies(pw))
        }
    }

    @Test("Preserves custom required character classes when allowed is omitted and when space is explicitly required")
    func customRequiredClassesWithoutAllowedAndExplicitSpace() throws {
        let noAllowed = ApplePasswordRules.parse(
            "minlength: 14; required: lower; required: upper; required: digit; required: [.~/];"
        )
        for _ in 0..<20 {
            let pw = try noAllowed.generateStrong()
            #expect(noAllowed.satisfies(pw), "Failed custom required class: \(pw)")
            #expect(pw.contains { $0 == "." || $0 == "~" || $0 == "/" })
        }

        let explicitSpace = ApplePasswordRules.parse(
            "minlength: 12; allowed: lower, [ ]; required: lower; required: [ ];"
        )
        for _ in 0..<10 {
            let pw = try explicitSpace.generateStrong()
            #expect(explicitSpace.satisfies(pw), "Failed explicit required space: \(pw)")
            #expect(pw.contains(" "))
        }
    }

    @Test("Refuses to emit rule-violating fallback password when constraints are impossible")
    func impossibleConstraintsThrowInsteadOfViolatingRules() {
        let impossible = ApplePasswordRules.parse(
            "minlength: 8; maxlength: 8; max-consecutive: 1; allowed: [a]; required: [a];"
        )
        #expect(throws: PasswordGeneratorError.invalidMinimumCount) {
            _ = try impossible.generateStrong()
        }
        #expect((try? impossible.generateAlphanumeric()) == nil)
    }
}
