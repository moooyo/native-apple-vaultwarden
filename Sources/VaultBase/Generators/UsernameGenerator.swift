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
    case plusAddressedEmail(baseEmail: String, randomLength: Int = 8)
    case catchAllEmail(domain: String, capitalize: Bool = false, includeNumber: Bool = false)
    case randomWord(capitalize: Bool = false, includeNumber: Bool = true, digitCount: Int = 4)
}

/// Generates plus-addressed emails, catch-all emails, and random word-based usernames.
public enum UsernameGenerator: Sendable {
    public static let validRandomLengthRange: ClosedRange<Int> = 1...32
    public static let validDigitCountRange: ClosedRange<Int> = 1...12

    private static let plusTagAlphabet: [Character] = Array("abcdefghijklmnopqrstuvwxyz0123456789")
    private static let catchAllDigitCount = 4

    public static func generate(_ mode: UsernameMode) throws -> String {
        var rng = SystemRandomNumberGenerator()
        return try generate(mode, using: &rng)
    }

    public static func generate<G: RandomNumberGenerator>(
        _ mode: UsernameMode,
        using rng: inout G
    ) throws -> String {
        switch mode {
        case let .plusAddressedEmail(baseEmail, randomLength):
            return try plusAddressedEmail(baseEmail: baseEmail, randomLength: randomLength, using: &rng)
        case let .catchAllEmail(domain, capitalize, includeNumber):
            return try catchAllEmail(domain: domain, capitalize: capitalize, includeNumber: includeNumber, using: &rng)
        case let .randomWord(capitalize, includeNumber, digitCount):
            return try randomWord(capitalize: capitalize, includeNumber: includeNumber, digitCount: digitCount, using: &rng)
        }
    }

    public static func plusAddressedEmail(baseEmail: String, randomLength: Int = 8) throws -> String {
        var rng = SystemRandomNumberGenerator()
        return try plusAddressedEmail(baseEmail: baseEmail, randomLength: randomLength, using: &rng)
    }

    public static func plusAddressedEmail<G: RandomNumberGenerator>(
        baseEmail: String,
        randomLength: Int = 8,
        using rng: inout G
    ) throws -> String {
        guard validRandomLengthRange.contains(randomLength) else {
            throw UsernameGeneratorError.invalidLength(randomLength)
        }
        let trimmed = baseEmail.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(separator: "@", omittingEmptySubsequences: false)
        guard parts.count == 2 else { throw UsernameGeneratorError.invalidEmail(baseEmail) }

        let localPart = String(parts[0])
        let domainPart = String(parts[1])
        guard !localPart.isEmpty, !localPart.contains(where: \.isWhitespace), isValidDomain(domainPart) else {
            throw UsernameGeneratorError.invalidEmail(baseEmail)
        }

        var tag = ""
        tag.reserveCapacity(randomLength)
        for _ in 0..<randomLength {
            tag.append(plusTagAlphabet[Int.random(in: 0..<plusTagAlphabet.count, using: &rng)])
        }
        return "\(localPart)+\(tag)@\(domainPart)"
    }

    public static func catchAllEmail(
        domain: String,
        capitalize: Bool = false,
        includeNumber: Bool = false
    ) throws -> String {
        var rng = SystemRandomNumberGenerator()
        return try catchAllEmail(domain: domain, capitalize: capitalize, includeNumber: includeNumber, using: &rng)
    }

    public static func catchAllEmail<G: RandomNumberGenerator>(
        domain: String,
        capitalize: Bool = false,
        includeNumber: Bool = false,
        using rng: inout G
    ) throws -> String {
        var cleanedDomain = domain.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleanedDomain.hasPrefix("@") { cleanedDomain.removeFirst() }
        guard isValidDomain(cleanedDomain) else {
            throw UsernameGeneratorError.invalidDomain(domain)
        }
        let localPart = try randomWord(
            capitalize: capitalize,
            includeNumber: includeNumber,
            digitCount: catchAllDigitCount,
            using: &rng
        )
        return "\(localPart)@\(cleanedDomain)"
    }

    public static func randomWord(
        capitalize: Bool = false,
        includeNumber: Bool = true,
        digitCount: Int = 4
    ) throws -> String {
        var rng = SystemRandomNumberGenerator()
        return try randomWord(capitalize: capitalize, includeNumber: includeNumber, digitCount: digitCount, using: &rng)
    }

    public static func randomWord<G: RandomNumberGenerator>(
        capitalize: Bool = false,
        includeNumber: Bool = true,
        digitCount: Int = 4,
        using rng: inout G
    ) throws -> String {
        if includeNumber {
            guard validDigitCountRange.contains(digitCount) else {
                throw UsernameGeneratorError.invalidDigitCount(digitCount)
            }
        }
        let words = try PassphraseGenerator.wordlist()
        var word = words[Int.random(in: 0..<words.count, using: &rng)]
        if capitalize { word = PassphraseGenerator.capitalizeFirstLetter(word) }
        if includeNumber {
            for _ in 0..<digitCount {
                word.append(String(Int.random(in: 0..<10, using: &rng)))
            }
        }
        return word
    }

    private static func isValidDomain(_ domain: String) -> Bool {
        guard !domain.isEmpty,
              !domain.contains(where: \.isWhitespace),
              !domain.contains("@"),
              !domain.contains("/"),
              !domain.contains("\\"),
              !domain.contains(":"),
              !domain.hasPrefix("."),
              !domain.hasSuffix("."),
              !domain.contains("..") else {
            return false
        }
        for byte in domain.utf8 {
            if byte <= 0x1F || byte == 0x7F {
                return false
            }
        }
        return true
    }
}
