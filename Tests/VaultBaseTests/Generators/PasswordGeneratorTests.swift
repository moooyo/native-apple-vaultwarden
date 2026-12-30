import Foundation
import Testing
@testable import VaultBase

struct SeededTestRNG: RandomNumberGenerator {
    private var state: UInt64
    init(seed: UInt64 = 0x1234_5678_9ABC_DEF0) { self.state = seed }
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

@Suite("PasswordGenerator")
struct PasswordGeneratorTests {
    @Test("Deterministic generation with seeded RNG satisfies all minimums and reproduces identically")
    func deterministicGeneration() throws {
        let options = PasswordOptions(
            length: 12,
            includeLowercase: true,
            includeUppercase: true,
            includeDigits: true,
            includeSymbols: true,
            minDigits: 2,
            minSymbols: 1,
            avoidAmbiguous: false
        )

        var rng1 = SeededTestRNG(seed: 777)
        var rng2 = SeededTestRNG(seed: 777)
        let first = try PasswordGenerator.generate(options: options, using: &rng1)
        let second = try PasswordGenerator.generate(options: options, using: &rng2)
        #expect(first == second)
        #expect(first.count == 12)
        #expect(first.filter { $0.isNumber }.count >= 2)
        #expect(first.filter { "!@#$%^&*".contains($0) }.count >= 1)
        #expect(first.contains { $0.isLowercase })
        #expect(first.contains { $0.isUppercase })
    }

    @Test("avoidAmbiguous excludes l, I, O, 0, 1")
    func avoidAmbiguousCharacters() throws {
        let ambiguous = Set("lIO01")
        let options = PasswordOptions(
            length: 128,
            includeLowercase: true,
            includeUppercase: true,
            includeDigits: true,
            includeSymbols: true,
            minDigits: 20,
            minSymbols: 10,
            avoidAmbiguous: true
        )

        for _ in 0..<20 {
            let password = try PasswordGenerator.generate(options: options)
            #expect(password.count == 128)
            #expect(password.allSatisfy { !ambiguous.contains($0) })
            #expect(password.filter(\.isNumber).count >= 20)
            #expect(password.filter { "!@#$%^&*".contains($0) }.count >= 10)
        }
    }

    @Test("Validation errors for out-of-range length, empty sets, and impossible minimums")
    func validationErrors() {
        #expect(throws: PasswordGeneratorError.invalidLength(4)) {
            _ = try PasswordGenerator.generate(options: PasswordOptions(length: 4))
        }
        #expect(throws: PasswordGeneratorError.invalidLength(129)) {
            _ = try PasswordGenerator.generate(options: PasswordOptions(length: 129))
        }
        #expect(throws: PasswordGeneratorError.noCharacterSetsSelected) {
            _ = try PasswordGenerator.generate(
                options: PasswordOptions(
                    length: 16,
                    includeLowercase: false,
                    includeUppercase: false,
                    includeDigits: false,
                    includeSymbols: false
                )
            )
        }
        #expect(throws: PasswordGeneratorError.invalidMinimumCount) {
            _ = try PasswordGenerator.generate(
                options: PasswordOptions(length: 5, minDigits: 3, minSymbols: 3)
            )
        }
        #expect(throws: PasswordGeneratorError.invalidMinimumCount) {
            _ = try PasswordGenerator.generate(
                options: PasswordOptions(length: 12, minDigits: -1, minSymbols: 0)
            )
        }
    }

    @Test("Disabled digits/symbols ignore stale minimum counts")
    func disabledClassIgnoresMinimum() throws {
        let options = PasswordOptions(
            length: 10,
            includeLowercase: true,
            includeUppercase: false,
            includeDigits: false,
            includeSymbols: false,
            minDigits: 5,
            minSymbols: 5
        )
        let password = try PasswordGenerator.generate(options: options)
        #expect(password.count == 10)
        #expect(password.allSatisfy { $0 >= "a" && $0 <= "z" })
    }

    @Test("entropyBits and PasswordStrengthLevel span tiers 0...4")
    func entropyAndStrengthLevels() {
        #expect(PasswordGenerator.entropyBits(for: "") == 0.0)
        #expect(PasswordGenerator.strengthLevel(for: "") == .veryWeak)
        #expect(PasswordGenerator.strengthLevel(for: "").rawValue == 0)

        // 5 digits: 5 * log2(10) ~= 16.61 bits -> veryWeak (0)
        let digitsEntropy = PasswordGenerator.entropyBits(for: "12345")
        #expect(abs(digitsEntropy - 5.0 * log2(10.0)) < 1e-9)
        #expect(PasswordGenerator.strengthLevel(for: "12345") == .veryWeak)

        // 8 lowercase: 8 * log2(26) ~= 37.60 bits -> weak (1)
        #expect(PasswordGenerator.strengthLevel(for: "abcdefgh") == .weak)

        // 8 mixed alnum: 8 * log2(62) ~= 47.63 bits -> fair (2)
        #expect(PasswordGenerator.strengthLevel(for: "Abcd1234") == .fair)

        // 12 mixed with symbols: 12 * log2(70) ~= 73.55 bits -> strong (3)
        #expect(PasswordGenerator.strengthLevel(for: "Abcd1234!@#$") == .strong)

        // 16 mixed with symbols: 16 * log2(70) ~= 98.07 bits -> veryStrong (4)
        let strongPassword = "Abcd1234!@#$Efgh"
        let strongEntropy = PasswordGenerator.entropyBits(for: strongPassword)
        #expect(abs(strongEntropy - 16.0 * log2(70.0)) < 1e-9)
        #expect(PasswordGenerator.strengthLevel(for: strongPassword) == .veryStrong)
        #expect(PasswordGenerator.strengthLevel(for: strongPassword).rawValue == 4)
    }

    @Test("Requested minDigits and minSymbols are honored verbatim even when sum equals length")
    func honorsRequestedMinimumsVerbatim() throws {
        let options = PasswordOptions(
            length: 6,
            includeLowercase: true,
            includeUppercase: true,
            includeDigits: true,
            includeSymbols: true,
            minDigits: 4,
            minSymbols: 2
        )
        for _ in 0..<10 {
            let pw = try PasswordGenerator.generate(options: options)
            #expect(pw.count == 6)
            #expect(pw.filter(\.isNumber).count == 4)
            #expect(pw.filter { "!@#$%^&*".contains($0) }.count == 2)
        }
    }

    @Test("Overflowing minDigits + minSymbols throws invalidMinimumCount instead of trapping")
    func overflowingMinimumCountsThrows() {
        let options = PasswordOptions(
            length: 16,
            includeLowercase: true,
            includeUppercase: true,
            includeDigits: true,
            includeSymbols: true,
            minDigits: Int.max,
            minSymbols: 1
        )
        #expect(throws: PasswordGeneratorError.invalidMinimumCount) {
            _ = try PasswordGenerator.generate(options: options)
        }
    }
}
