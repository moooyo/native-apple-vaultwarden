import Foundation
import Testing
@testable import VaultPrimitives

@Suite("PassphraseGenerator")
struct PassphraseGeneratorTests {
    @Test("EFF large wordlist loads all 7,776 unique words from Bundle.module")
    func wordlistLoading() throws {
        let words = try PassphraseGenerator.wordlist()
        #expect(words.count == 7_776)
        #expect(words.first == "abacus")
        #expect(words.last == "zoom")
        #expect(words.allSatisfy { !$0.isEmpty && !$0.contains("\t") && !$0.contains(" ") && !$0.contains(".") })
        #expect(Set(words).count == 7_776)

        // Cached instance returns identical list
        let secondCall = try PassphraseGenerator.wordlist()
        #expect(secondCall == words)
    }

    @Test("Deterministic passphrase generation with MockRandomSource")
    func deterministicPassphrase() throws {
        // Indices 0 ("abacus"), 1 ("abdomen"), 7775 ("zoom")
        let mock = MockRandomSource(uint64Values: [0, 1, 7_775])
        let options = PassphraseOptions(
            wordCount: 3,
            separator: "-",
            capitalize: false,
            includeNumber: false
        )
        let passphrase = try PassphraseGenerator.generate(options: options, random: mock)
        #expect(passphrase == "abacus-abdomen-zoom")
        #expect(mock.remainingByteCount == 0)
    }

    @Test("Deterministic passphrase with capitalization, custom separator, and number")
    func capitalizedNumberedPassphrase() throws {
        // Words: 0 ("abacus"), 7 ("able"), 7775 ("zoom"), 2 ("abdominal")
        // Number placement: wordIndex = 1 ("Able"), digit = 7 -> "Able7"
        let mock = MockRandomSource(uint64Values: [0, 7, 7_775, 2, 1, 7])
        let options = PassphraseOptions(
            wordCount: 4,
            separator: ".",
            capitalize: true,
            includeNumber: true
        )
        let passphrase = try PassphraseGenerator.generate(options: options, random: mock)
        #expect(passphrase == "Abacus.Able7.Zoom.Abdominal")
        #expect(mock.remainingByteCount == 0)
    }

    @Test("Validation rejects wordCount outside 3...20")
    func wordCountBounds() throws {
        #expect(throws: PassphraseGeneratorError.invalidWordCount(2)) {
            _ = try PassphraseGenerator.generate(options: PassphraseOptions(wordCount: 2))
        }
        #expect(throws: PassphraseGeneratorError.invalidWordCount(21)) {
            _ = try PassphraseGenerator.generate(options: PassphraseOptions(wordCount: 21))
        }

        // Use "." as separator when counting words because 4 official EFF large-wordlist entries
        // (`drop-down`, `felt-tip`, `t-shirt`, `yo-yo`) contain an internal hyphen.
        let minPhrase = try PassphraseGenerator.generate(options: PassphraseOptions(wordCount: 3, separator: "."))
        #expect(minPhrase.split(separator: ".").count == 3)

        let maxPhrase = try PassphraseGenerator.generate(options: PassphraseOptions(wordCount: 20, separator: "."))
        #expect(maxPhrase.split(separator: ".").count == 20)
    }

    @Test("Passphrase entropy calculation")
    func passphraseEntropy() throws {
        let baseBits = try PassphraseGenerator.entropyBits(for: PassphraseOptions(wordCount: 5, includeNumber: false))
        #expect(abs(baseBits - 5.0 * log2(7_776.0)) < 1e-9)

        let numberedBits = try PassphraseGenerator.entropyBits(for: PassphraseOptions(wordCount: 5, includeNumber: true))
        #expect(abs(numberedBits - (5.0 * log2(7_776.0) + log2(50.0))) < 1e-9)
    }
}
