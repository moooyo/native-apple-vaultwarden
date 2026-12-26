import Foundation
import Synchronization

/// Errors thrown during Diceware passphrase generation.
public enum PassphraseGeneratorError: Error, LocalizedError, Equatable, Sendable {
    case invalidWordCount(Int)
    case wordlistUnavailable

    public var errorDescription: String? {
        switch self {
        case .invalidWordCount(let count):
            return "Word count (\(count)) is out of range."
        case .wordlistUnavailable:
            return "Passphrase wordlist is unavailable."
        }
    }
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
              let data = try? Data(contentsOf: url),
              !data.isEmpty else {
            return .failure(.wordlistUnavailable)
        }

        var words: [String] = []
        words.reserveCapacity(7_776)
        data.withUnsafeBytes { raw in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return }
            let total = raw.count
            var pos = 0

            while pos < total {
                var lineEnd = pos
                while lineEnd < total && base[lineEnd] != 0x0A && base[lineEnd] != 0x0D {
                    lineEnd += 1
                }

                var start = pos
                var end = lineEnd
                while start < end && (base[start] == 0x20 || base[start] == 0x09) {
                    start += 1
                }
                while end > start && (base[end - 1] == 0x20 || base[end - 1] == 0x09) {
                    end -= 1
                }

                if start < end {
                    // EFF format: `<dice-roll>\t<word>`; if a tab is present, extract the second column.
                    var tabPos = start
                    while tabPos < end && base[tabPos] != 0x09 {
                        tabPos += 1
                    }
                    var wordStart = start
                    if tabPos < end {
                        wordStart = tabPos + 1
                        while wordStart < end && (base[wordStart] == 0x20 || base[wordStart] == 0x09) {
                            wordStart += 1
                        }
                    }
                    if wordStart < end {
                        let slice = UnsafeBufferPointer(start: base.advanced(by: wordStart), count: end - wordStart)
                        words.append(String(decoding: slice, as: UTF8.self))
                    }
                }

                pos = lineEnd + 1
                if lineEnd < total && base[lineEnd] == 0x0D && pos < total && base[pos] == 0x0A {
                    pos += 1
                }
            }
        }
        guard !words.isEmpty else { return .failure(.wordlistUnavailable) }
        return .success(words)
    }
}
