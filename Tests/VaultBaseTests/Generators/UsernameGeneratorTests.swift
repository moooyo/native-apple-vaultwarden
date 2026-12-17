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

@Suite("UsernameGenerator")
struct UsernameGeneratorTests {
    @Test("Deterministic plus-addressed email generation")
    func deterministicPlusAddressedEmail() throws {
        var rng1 = SeededTestRNG(seed: 42)
        var rng2 = SeededTestRNG(seed: 42)
        let a = try UsernameGenerator.generate(
            .plusAddressedEmail(baseEmail: "alice@example.com", randomLength: 6),
            using: &rng1
        )
        let b = try UsernameGenerator.generate(
            .plusAddressedEmail(baseEmail: "alice@example.com", randomLength: 6),
            using: &rng2
        )
        #expect(a == b)
        #expect(a.hasPrefix("alice+"))
        #expect(a.hasSuffix("@example.com"))
        let tag = a.dropFirst("alice+".count).dropLast("@example.com".count)
        #expect(tag.count == 6)
        #expect(tag.allSatisfy { $0.isASCII && ($0.isLowercase || $0.isNumber) })
    }

    @Test("Deterministic catch-all email generation")
    func deterministicCatchAllEmail() throws {
        var rng1 = SeededTestRNG(seed: 7)
        let plain = try UsernameGenerator.generate(
            .catchAllEmail(domain: "example.com"),
            using: &rng1
        )
        #expect(plain.hasSuffix("@example.com"))
        let plainLocal = String(plain.dropLast("@example.com".count))
        #expect(!plainLocal.isEmpty && plainLocal == plainLocal.lowercased())

        var rng2 = SeededTestRNG(seed: 99)
        let decorated = try UsernameGenerator.generate(
            .catchAllEmail(domain: "@example.org", capitalize: true, includeNumber: true),
            using: &rng2
        )
        #expect(decorated.hasSuffix("@example.org"))
        let local = String(decorated.dropLast("@example.org".count))
        #expect(local.first?.isUppercase == true)
        #expect(local.suffix(4).allSatisfy { $0.isNumber })
    }

    @Test("Deterministic random word + digits username generation")
    func deterministicRandomWordUsername() throws {
        var rng1 = SeededTestRNG(seed: 101)
        let withDigits = try UsernameGenerator.generate(
            .randomWord(capitalize: true, includeNumber: true, digitCount: 4),
            using: &rng1
        )
        #expect(withDigits.first?.isUppercase == true)
        #expect(withDigits.suffix(4).allSatisfy { $0.isNumber })

        var rng2 = SeededTestRNG(seed: 202)
        let withoutDigits = try UsernameGenerator.generate(
            .randomWord(capitalize: false, includeNumber: false),
            using: &rng2
        )
        #expect(!withoutDigits.isEmpty)
        #expect(withoutDigits == withoutDigits.lowercased())
        #expect(!withoutDigits.contains { $0.isNumber })
    }

    @Test("Validation rejects invalid emails, domains, and lengths")
    func validationErrors() {
        for badEmail in ["", "notanemail", "@example.com", "user@", "a@b@c.com", "user name@example.com", "user@.example.com"] {
            #expect(throws: UsernameGeneratorError.invalidEmail(badEmail)) {
                _ = try UsernameGenerator.plusAddressedEmail(baseEmail: badEmail)
            }
        }

        #expect(throws: UsernameGeneratorError.invalidLength(0)) {
            _ = try UsernameGenerator.plusAddressedEmail(baseEmail: "alice@example.com", randomLength: 0)
        }
        #expect(throws: UsernameGeneratorError.invalidLength(33)) {
            _ = try UsernameGenerator.plusAddressedEmail(baseEmail: "alice@example.com", randomLength: 33)
        }

        for badDomain in ["", "   ", "@", "bad domain.com", "a@b.com", ".example.com", "example.com.", "a..b.com"] {
            #expect(throws: UsernameGeneratorError.invalidDomain(badDomain)) {
                _ = try UsernameGenerator.catchAllEmail(domain: badDomain)
            }
        }

        #expect(throws: UsernameGeneratorError.invalidDigitCount(0)) {
            _ = try UsernameGenerator.randomWord(includeNumber: true, digitCount: 0)
        }
        #expect(throws: UsernameGeneratorError.invalidDigitCount(13)) {
            _ = try UsernameGenerator.randomWord(includeNumber: true, digitCount: 13)
        }
    }
}
