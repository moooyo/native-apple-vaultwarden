import Foundation
import Testing
@testable import VaultGenerators

@Suite("UsernameGenerator")
struct UsernameGeneratorTests {
    @Test("Deterministic plus-addressed email generation")
    func deterministicPlusAddressedEmail() throws {
        // Alphabet: "abcdefghijklmnopqrstuvwxyz0123456789"
        // Indices: 0='a', 1='b', 25='z', 26='0', 35='9', 10='k'
        let mock = MockRandomSource(uint64Values: [0, 1, 25, 26, 35, 10])
        let generated = try UsernameGenerator.generate(
            .plusAddressedEmail(baseEmail: "alice@example.com", randomLength: 6),
            random: mock
        )
        #expect(generated == "alice+abz09k@example.com")
        #expect(mock.remainingByteCount == 0)
    }

    @Test("Deterministic catch-all email generation")
    func deterministicCatchAllEmail() throws {
        let mock1 = MockRandomSource(uint64Values: [0])
        let plain = try UsernameGenerator.generate(
            .catchAllEmail(domain: "example.com"),
            random: mock1
        )
        #expect(plain == "abacus@example.com")
        #expect(mock1.remainingByteCount == 0)

        // Leading '@' is stripped; capitalize + 4 digits
        let mock2 = MockRandomSource(uint64Values: [7_775, 0, 4, 2, 9])
        let decorated = try UsernameGenerator.generate(
            .catchAllEmail(domain: "@example.org", capitalize: true, includeNumber: true),
            random: mock2
        )
        #expect(decorated == "Zoom0429@example.org")
        #expect(mock2.remainingByteCount == 0)
    }

    @Test("Deterministic random word + digits username generation")
    func deterministicRandomWordUsername() throws {
        let mockWithDigits = MockRandomSource(uint64Values: [1, 0, 0, 7, 3])
        let withDigits = try UsernameGenerator.generate(
            .randomWord(capitalize: true, includeNumber: true, digitCount: 4),
            random: mockWithDigits
        )
        #expect(withDigits == "Abdomen0073")
        #expect(mockWithDigits.remainingByteCount == 0)

        let mockPlain = MockRandomSource(uint64Values: [7_775])
        let withoutDigits = try UsernameGenerator.generate(
            .randomWord(capitalize: false, includeNumber: false),
            random: mockPlain
        )
        #expect(withoutDigits == "zoom")
        #expect(mockPlain.remainingByteCount == 0)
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
