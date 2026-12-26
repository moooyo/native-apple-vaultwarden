import Foundation

/// Errors thrown during password generation.
public enum PasswordGeneratorError: Error, LocalizedError, Equatable, Sendable {
    case invalidLength(Int)
    case noCharacterSetsSelected
    case invalidMinimumCount

    public var errorDescription: String? {
        switch self {
        case .invalidLength(let length):
            return "Password length (\(length)) is out of range."
        case .noCharacterSetsSelected:
            return "Select at least one character type."
        case .invalidMinimumCount:
            return "Minimum character requirements exceed the password length."
        }
    }
}

/// Configuration for random password generation.
public struct PasswordOptions: Sendable, Equatable, Hashable {
    public var length: Int
    public var includeLowercase: Bool
    public var includeUppercase: Bool
    public var includeDigits: Bool
    public var includeSymbols: Bool
    public var minDigits: Int
    public var minSymbols: Int
    public var avoidAmbiguous: Bool

    public init(
        length: Int = 16,
        includeLowercase: Bool = true,
        includeUppercase: Bool = true,
        includeDigits: Bool = true,
        includeSymbols: Bool = true,
        minDigits: Int = 1,
        minSymbols: Int = 1,
        avoidAmbiguous: Bool = false
    ) {
        self.length = length
        self.includeLowercase = includeLowercase
        self.includeUppercase = includeUppercase
        self.includeDigits = includeDigits
        self.includeSymbols = includeSymbols
        self.minDigits = minDigits
        self.minSymbols = minSymbols
        self.avoidAmbiguous = avoidAmbiguous
    }
}

/// Coarse 5-tier password strength classification (0...4).
public enum PasswordStrengthLevel: Int, Sendable, Equatable, Hashable, Comparable, CaseIterable {
    case veryWeak = 0
    case weak = 1
    case fair = 2
    case strong = 3
    case veryStrong = 4

    public static func < (lhs: Self, rhs: Self) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

/// Generates uniformly shuffled random passwords and estimates password entropy.
public enum PasswordGenerator: Sendable {
    public static let validLengthRange: ClosedRange<Int> = 5...128

    private static let lowercaseAll: [Character] = Array("abcdefghijklmnopqrstuvwxyz")
    private static let lowercaseUnambiguous: [Character] = Array("abcdefghijkmnopqrstuvwxyz")
    private static let uppercaseAll: [Character] = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    private static let uppercaseUnambiguous: [Character] = Array("ABCDEFGHJKLMNPQRSTUVWXYZ")
    private static let digitsAll: [Character] = Array("0123456789")
    private static let digitsUnambiguous: [Character] = Array("23456789")

    /// Symbols used by the generator (`8` characters).
    public static let symbolCharacters: [Character] = Array("!@#$%^&*")

    public static func generate(options: PasswordOptions = PasswordOptions()) throws -> String {
        var rng = SystemRandomNumberGenerator()
        return try generate(options: options, using: &rng)
    }

    /// Generates a uniformly shuffled password meeting all enabled character sets and minimums.
    public static func generate<G: RandomNumberGenerator>(
        options: PasswordOptions = PasswordOptions(),
        using rng: inout G
    ) throws -> String {
        guard validLengthRange.contains(options.length) else {
            throw PasswordGeneratorError.invalidLength(options.length)
        }
        guard options.minDigits >= 0, options.minSymbols >= 0 else {
            throw PasswordGeneratorError.invalidMinimumCount
        }

        let lowercasePool = options.includeLowercase
            ? (options.avoidAmbiguous ? lowercaseUnambiguous : lowercaseAll) : []
        let uppercasePool = options.includeUppercase
            ? (options.avoidAmbiguous ? uppercaseUnambiguous : uppercaseAll) : []
        let digitsPool = options.includeDigits
            ? (options.avoidAmbiguous ? digitsUnambiguous : digitsAll) : []
        let symbolsPool = options.includeSymbols ? symbolCharacters : []

        var combinedPool: [Character] = []
        combinedPool.reserveCapacity(
            lowercasePool.count + uppercasePool.count + digitsPool.count + symbolsPool.count
        )
        combinedPool.append(contentsOf: lowercasePool)
        combinedPool.append(contentsOf: uppercasePool)
        combinedPool.append(contentsOf: digitsPool)
        combinedPool.append(contentsOf: symbolsPool)

        guard !combinedPool.isEmpty else {
            throw PasswordGeneratorError.noCharacterSetsSelected
        }

        let requiredDigits = options.includeDigits ? options.minDigits : 0
        let requiredSymbols = options.includeSymbols ? options.minSymbols : 0
        guard requiredDigits <= options.length,
              requiredSymbols <= options.length - requiredDigits else {
            throw PasswordGeneratorError.invalidMinimumCount
        }

        var result: [Character] = []
        result.reserveCapacity(options.length)

        for _ in 0..<requiredDigits {
            result.append(digitsPool[Int.random(in: 0..<digitsPool.count, using: &rng)])
        }
        for _ in 0..<requiredSymbols {
            result.append(symbolsPool[Int.random(in: 0..<symbolsPool.count, using: &rng)])
        }
        if !lowercasePool.isEmpty, result.count < options.length {
            result.append(lowercasePool[Int.random(in: 0..<lowercasePool.count, using: &rng)])
        }
        if !uppercasePool.isEmpty, result.count < options.length {
            result.append(uppercasePool[Int.random(in: 0..<uppercasePool.count, using: &rng)])
        }
        while result.count < options.length {
            result.append(combinedPool[Int.random(in: 0..<combinedPool.count, using: &rng)])
        }

        result.shuffle(using: &rng)
        return String(result)
    }

    public static func entropyBits(for password: String) -> Double {
        guard !password.isEmpty else { return 0.0 }
        var hasLowercase = false
        var hasUppercase = false
        var hasDigits = false
        var hasASCIISymbols = false
        var hasNonASCII = false

        for scalar in password.unicodeScalars {
            let value = scalar.value
            if value >= 0x61 && value <= 0x7A { hasLowercase = true }
            else if value >= 0x41 && value <= 0x5A { hasUppercase = true }
            else if value >= 0x30 && value <= 0x39 { hasDigits = true }
            else if value < 0x80 { hasASCIISymbols = true }
            else { hasNonASCII = true }
        }

        var poolSize = 0
        if hasLowercase { poolSize += lowercaseAll.count }
        if hasUppercase { poolSize += uppercaseAll.count }
        if hasDigits { poolSize += digitsAll.count }
        if hasASCIISymbols { poolSize += symbolCharacters.count }
        if hasNonASCII { poolSize += 64 }

        guard poolSize > 0 else { return 0.0 }
        return Double(password.count) * log2(Double(poolSize))
    }

    public static func strengthLevel(for password: String) -> PasswordStrengthLevel {
        strengthLevel(forEntropyBits: entropyBits(for: password))
    }

    public static func strengthLevel(forEntropyBits bits: Double) -> PasswordStrengthLevel {
        guard bits.isFinite else { return .veryWeak }
        switch bits {
        case ..<28.0: return .veryWeak
        case 28.0..<40.0: return .weak
        case 40.0..<55.0: return .fair
        case 55.0..<75.0: return .strong
        default: return .veryStrong
        }
    }
}
