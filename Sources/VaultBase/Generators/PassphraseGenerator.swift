import Foundation
import Synchronization

/// Errors thrown during Diceware passphrase generation.
public enum PassphraseGeneratorError: Error, Equatable, Sendable {
    case invalidWordCount(Int)
    case wordlistUnavailable
}

/// Configuration for EFF large wordlist passphrase generation.
public struct PassphraseOptions: Sendable, Equatable, Hashable {
    public var wordCount: Int
    public var separator: String
    public var capitalize: Bool
    public var includeNumber: Bool

    public init(
        wordCount: Int = 5,
        separator: String = "-",
        capitalize: Bool = false,
        includeNumber: Bool = false
    ) {
        self.wordCount = wordCount
        self.separator = separator
        self.capitalize = capitalize
        self.includeNumber = includeNumber
    }
}

/// Generates Diceware passphrases from the bundled 7,776-word EFF large wordlist.
public enum PassphraseGenerator: Sendable {
    public static let validWordCountRange: ClosedRange<Int> = 3...20

    private static let cache = Mutex<Result<[String], PassphraseGeneratorError>?>(nil)

    public static func wordlist() throws -> [String] {
        if let existing = cache.withLock({ $0 }) {
            return try existing.get()
        }
        let loaded = loadBundledWordlist()
        let result = cache.withLock { slot -> Result<[String], PassphraseGeneratorError> in
            if let existing = slot { return existing }
            slot = loaded
            return loaded
        }
        return try result.get()
    }

    public static func evictCache() {
        cache.withLock { $0 = nil }
    }

    public static func generate(options: PassphraseOptions = PassphraseOptions()) throws -> String {
        var rng = SystemRandomNumberGenerator()
        return try generate(options: options, using: &rng)
    }

    public static func generate<G: RandomNumberGenerator>(
        options: PassphraseOptions = PassphraseOptions(),
        using rng: inout G
    ) throws -> String {
        guard validWordCountRange.contains(options.wordCount) else {
            throw PassphraseGeneratorError.invalidWordCount(options.wordCount)
        }

        let words = try wordlist()
        var chosen: [String] = []
        chosen.reserveCapacity(options.wordCount)

        for _ in 0..<options.wordCount {
            var word = words[Int.random(in: 0..<words.count, using: &rng)]
            if options.capitalize {
                word = capitalizeFirstLetter(word)
            }
            chosen.append(word)
        }

        if options.includeNumber {
            let wordIndex = Int.random(in: 0..<chosen.count, using: &rng)
            let digit = Int.random(in: 0..<10, using: &rng)
            chosen[wordIndex].append(String(digit))
        }

        return chosen.joined(separator: options.separator)
    }

    public static func entropyBits(for options: PassphraseOptions) throws -> Double {
        guard validWordCountRange.contains(options.wordCount) else {
            throw PassphraseGeneratorError.invalidWordCount(options.wordCount)
        }
        let words = try wordlist()
        var bits = Double(options.wordCount) * log2(Double(words.count))
        if options.includeNumber {
            bits += log2(Double(options.wordCount * 10))
        }
        return bits
    }

    internal static func capitalizeFirstLetter(_ word: String) -> String {
        guard let first = word.first else { return word }
        return first.uppercased() + word.dropFirst()
    }

    private static func loadBundledWordlist() -> Result<[String], PassphraseGeneratorError> {
        guard let url = Bundle.module.url(forResource: "eff_large_wordlist", withExtension: "txt"),
              let contents = try? String(contentsOf: url, encoding: .utf8) else {
            return .failure(.wordlistUnavailable)
        }

        var words: [String] = []
        words.reserveCapacity(7_776)
        for line in contents.split(whereSeparator: \.isNewline) {
            let trimmedLine = line.trimmingCharacters(in: .whitespaces)
            guard !trimmedLine.isEmpty else { continue }
            let columns = trimmedLine.split(separator: "\t", omittingEmptySubsequences: true)
            let word = (columns.count >= 2 ? columns[1] : columns[0]).trimmingCharacters(in: .whitespaces)
            if !word.isEmpty { words.append(word) }
        }
        guard !words.isEmpty else { return .failure(.wordlistUnavailable) }
        return .success(words)
    }
}
