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

    /// Returns the cached EFF large wordlist loaded lazily from `Bundle.module`.
    public static func wordlist() throws -> [String] {
        if let existing = cache.withLock({ $0 }) {
            return try existing.get()
        }
        let loaded = loadBundledWordlist()
        let result = cache.withLock { slot -> Result<[String], PassphraseGeneratorError> in
            if let existing = slot {
                return existing
            }
            slot = loaded
            return loaded
        }
        return try result.get()
    }

    /// Releases the cached wordlist to reclaim memory under pressure (e.g. AutoFill extension).
    public static func evictCache() {
        cache.withLock { $0 = nil }
    }

    /// Generates a passphrase according to `options`.
    public static func generate(
        options: PassphraseOptions = PassphraseOptions(),
        random: any RandomSource = SystemRandomSource()
    ) throws -> String {
        guard validWordCountRange.contains(options.wordCount) else {
            throw PassphraseGeneratorError.invalidWordCount(options.wordCount)
        }

        let words = try wordlist()
        var chosen: [String] = []
        chosen.reserveCapacity(options.wordCount)

        for _ in 0..<options.wordCount {
            let index = try random.nextInt(upperBound: words.count)
            var word = words[index]
            if options.capitalize {
                word = capitalizeFirstLetter(word)
            }
            chosen.append(word)
        }

        if options.includeNumber {
            let wordIndex = try random.nextInt(upperBound: chosen.count)
            let digit = try random.nextInt(upperBound: 10)
            chosen[wordIndex].append(String(digit))
        }

        return chosen.joined(separator: options.separator)
    }

    /// Computes exact combinatorial entropy in bits for the given passphrase options.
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

    // MARK: - Private Helpers

    internal static func capitalizeFirstLetter(_ word: String) -> String {
        guard let first = word.first else { return word }
        return first.uppercased() + word.dropFirst()
    }

    private static func loadBundledWordlist() -> Result<[String], PassphraseGeneratorError> {
        guard let url = Bundle.module.url(forResource: "eff_large_wordlist", withExtension: "txt"),
              let contents = try? String(contentsOf: url, encoding: .utf8)
        else {
            return .failure(.wordlistUnavailable)
        }

        var words: [String] = []
        words.reserveCapacity(7_776)

        for line in contents.split(whereSeparator: \.isNewline) {
            let trimmedLine = line.trimmingCharacters(in: .whitespaces)
            guard !trimmedLine.isEmpty else { continue }

            let columns = trimmedLine.split(separator: "\t", omittingEmptySubsequences: true)
            let wordSubstring: Substring
            if columns.count >= 2 {
                wordSubstring = columns[1]
            } else {
                wordSubstring = columns[0]
            }
            let word = wordSubstring.trimmingCharacters(in: .whitespaces)
            if !word.isEmpty {
                words.append(word)
            }
        }

        guard !words.isEmpty else {
            return .failure(.wordlistUnavailable)
        }
        return .success(words)
    }
}
