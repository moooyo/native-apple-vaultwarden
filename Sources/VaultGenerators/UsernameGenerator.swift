import Foundation

/// Errors thrown during username generation.
public enum UsernameGeneratorError: Error, Equatable, Sendable {
    case invalidEmail(String)
    case invalidDomain(String)
    case invalidLength(Int)
    case invalidDigitCount(Int)
}

/// Supported username generation strategies.
public enum UsernameMode: Sendable, Equatable, Hashable {
    /// Generates `<local>+<random>@<domain>` from an existing base email address.
    case plusAddressedEmail(baseEmail: String, randomLength: Int = 8)

    /// Generates `<word>@<domain>` (optionally capitalized and suffixed with random digits).
    case catchAllEmail(domain: String, capitalize: Bool = false, includeNumber: Bool = false)

    /// Generates `<word><digits>` using a random word from the EFF large wordlist.
    case randomWord(capitalize: Bool = false, includeNumber: Bool = true, digitCount: Int = 4)
}

/// Generates plus-addressed emails, catch-all emails, and random word-based usernames.
public enum UsernameGenerator: Sendable {
    public static let validRandomLengthRange: ClosedRange<Int> = 1...32
    public static let validDigitCountRange: ClosedRange<Int> = 1...12

    private static let plusTagAlphabet: [Character] = Array("abcdefghijklmnopqrstuvwxyz0123456789")
    private static let catchAllDigitCount = 4

    /// Generates a username for the requested `mode`.
    public static func generate(
        _ mode: UsernameMode,
        random: any RandomSource = SystemRandomSource()
    ) throws -> String {
        switch mode {
        case let .plusAddressedEmail(baseEmail, randomLength):
            return try plusAddressedEmail(
                baseEmail: baseEmail,
                randomLength: randomLength,
                random: random
            )
        case let .catchAllEmail(domain, capitalize, includeNumber):
            return try catchAllEmail(
                domain: domain,
                capitalize: capitalize,
                includeNumber: includeNumber,
                random: random
            )
        case let .randomWord(capitalize, includeNumber, digitCount):
            return try randomWord(
                capitalize: capitalize,
                includeNumber: includeNumber,
                digitCount: digitCount,
                random: random
            )
        }
    }

    /// Generates a plus-addressed email of the form `user+<random>@domain`.
    public static func plusAddressedEmail(
        baseEmail: String,
        randomLength: Int = 8,
        random: any RandomSource = SystemRandomSource()
    ) throws -> String {
        guard validRandomLengthRange.contains(randomLength) else {
            throw UsernameGeneratorError.invalidLength(randomLength)
        }

        let trimmed = baseEmail.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(separator: "@", omittingEmptySubsequences: false)
        guard parts.count == 2 else {
            throw UsernameGeneratorError.invalidEmail(baseEmail)
        }

        let localPart = String(parts[0])
        let domainPart = String(parts[1])
        guard !localPart.isEmpty,
              !localPart.contains(where: \.isWhitespace),
              isValidDomain(domainPart)
        else {
            throw UsernameGeneratorError.invalidEmail(baseEmail)
        }

        var tag = ""
        tag.reserveCapacity(randomLength)
        for _ in 0..<randomLength {
            let index = try random.nextInt(upperBound: plusTagAlphabet.count)
            tag.append(plusTagAlphabet[index])
        }

        return "\(localPart)+\(tag)@\(domainPart)"
    }

    /// Generates a catch-all email of the form `<word>@domain`.
    public static func catchAllEmail(
        domain: String,
        capitalize: Bool = false,
        includeNumber: Bool = false,
        random: any RandomSource = SystemRandomSource()
    ) throws -> String {
        var cleanedDomain = domain.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleanedDomain.hasPrefix("@") {
            cleanedDomain.removeFirst()
        }
        guard isValidDomain(cleanedDomain) else {
            throw UsernameGeneratorError.invalidDomain(domain)
        }

        let localPart = try randomWord(
            capitalize: capitalize,
            includeNumber: includeNumber,
            digitCount: catchAllDigitCount,
            random: random
        )
        return "\(localPart)@\(cleanedDomain)"
    }

    /// Generates a random word username with optional trailing random digits.
    public static func randomWord(
        capitalize: Bool = false,
        includeNumber: Bool = true,
        digitCount: Int = 4,
        random: any RandomSource = SystemRandomSource()
    ) throws -> String {
        if includeNumber {
            guard validDigitCountRange.contains(digitCount) else {
                throw UsernameGeneratorError.invalidDigitCount(digitCount)
            }
        }

        let words = try PassphraseGenerator.wordlist()
        let wordIndex = try random.nextInt(upperBound: words.count)
        var word = words[wordIndex]
        if capitalize {
            word = PassphraseGenerator.capitalizeFirstLetter(word)
        }

        if includeNumber {
            for _ in 0..<digitCount {
                let digit = try random.nextInt(upperBound: 10)
                word.append(String(digit))
            }
        }

        return word
    }

    // MARK: - Private Helpers

    private static func isValidDomain(_ domain: String) -> Bool {
        guard !domain.isEmpty,
              !domain.contains(where: \.isWhitespace),
              !domain.contains("@"),
              !domain.hasPrefix("."),
              !domain.hasSuffix("."),
              !domain.contains("..")
        else {
            return false
        }
        return true
    }
}
