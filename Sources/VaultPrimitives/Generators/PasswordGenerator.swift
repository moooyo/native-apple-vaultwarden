import Foundation

/// Errors thrown during password generation.
public enum PasswordGeneratorError: Error, Equatable, Sendable {
    case invalidLength(Int)
    case noCharacterSetsSelected
    case invalidMinimumCount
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

    /// Generates a uniformly shuffled password meeting all enabled character sets and minimums.
    public static func generate(
        options: PasswordOptions = PasswordOptions(),
        random: any RandomSource = SystemRandomSource()
    ) throws -> String {
        guard validLengthRange.contains(options.length) else {
            throw PasswordGeneratorError.invalidLength(options.length)
        }
        guard options.minDigits >= 0, options.minSymbols >= 0 else {
            throw PasswordGeneratorError.invalidMinimumCount
        }

        let lowercasePool = options.includeLowercase
            ? (options.avoidAmbiguous ? lowercaseUnambiguous : lowercaseAll)
            : []
        let uppercasePool = options.includeUppercase
            ? (options.avoidAmbiguous ? uppercaseUnambiguous : uppercaseAll)
            : []
        let digitsPool = options.includeDigits
            ? (options.avoidAmbiguous ? digitsUnambiguous : digitsAll)
            : []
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

        let requestedDigits = options.includeDigits ? options.minDigits : 0
        let requestedSymbols = options.includeSymbols ? options.minSymbols : 0
        guard requestedDigits <= options.length,
              requestedSymbols <= options.length - requestedDigits else {
            throw PasswordGeneratorError.invalidMinimumCount
        }

        // Reserve slots for enabled letter categories when length can accommodate all enabled
        // categories so `minDigits + minSymbols == length` does not silently drop letters.
        let requiredLowercase = lowercasePool.isEmpty ? 0 : 1
        let requiredUppercase = uppercasePool.isEmpty ? 0 : 1
        let requiredLetters = requiredLowercase + requiredUppercase
        let requiredCategories =
            requiredLetters
            + (requestedDigits > 0 ? 1 : 0)
            + (requestedSymbols > 0 ? 1 : 0)

        var requiredDigits = requestedDigits
        var requiredSymbols = requestedSymbols
        if options.length >= requiredCategories, requiredLetters > 0 {
            let nonLetterBudget = max(0, options.length - requiredLetters)
            var overflow = (requiredDigits + requiredSymbols) - nonLetterBudget
            let minDigitsFloor = (requestedDigits > 0 && !digitsPool.isEmpty) ? 1 : 0
            let minSymbolsFloor = (requestedSymbols > 0 && !symbolsPool.isEmpty) ? 1 : 0

            while overflow > 0 {
                let canTrimDigits = requiredDigits > minDigitsFloor
                let canTrimSymbols = requiredSymbols > minSymbolsFloor
                if !canTrimDigits && !canTrimSymbols {
                    break
                }
                if canTrimDigits && (!canTrimSymbols || requiredDigits >= requiredSymbols) {
                    requiredDigits -= 1
                    overflow -= 1
                } else if canTrimSymbols {
                    requiredSymbols -= 1
                    overflow -= 1
                }
            }
        }

        var result: [Character] = []
        result.reserveCapacity(options.length)

        for _ in 0..<requiredDigits {
            let index = try random.nextInt(upperBound: digitsPool.count)
            result.append(digitsPool[index])
        }

        for _ in 0..<requiredSymbols {
            let index = try random.nextInt(upperBound: symbolsPool.count)
            result.append(symbolsPool[index])
        }

        if !lowercasePool.isEmpty, result.count < options.length {
            let index = try random.nextInt(upperBound: lowercasePool.count)
            result.append(lowercasePool[index])
        }

        if !uppercasePool.isEmpty, result.count < options.length {
            let index = try random.nextInt(upperBound: uppercasePool.count)
            result.append(uppercasePool[index])
        }

        while result.count < options.length {
            let index = try random.nextInt(upperBound: combinedPool.count)
            result.append(combinedPool[index])
        }

        try random.shuffle(&result)
        return String(result)
    }

    /// Estimates pool-based Shannon entropy in bits for `password`.
    ///
    /// Uses `symbolCharacters.count` (`8`) for ASCII symbols so entropy accurately reflects
    /// the generator's actual symbol alphabet rather than an inflated 32-symbol pool.
    public static func entropyBits(for password: String) -> Double {
        guard !password.isEmpty else {
            return 0.0
        }

        var hasLowercase = false
        var hasUppercase = false
        var hasDigits = false
        var hasASCIISymbols = false
        var hasNonASCII = false

        for scalar in password.unicodeScalars {
            let value = scalar.value
            if value >= 0x61 && value <= 0x7A {
                hasLowercase = true
            } else if value >= 0x41 && value <= 0x5A {
                hasUppercase = true
            } else if value >= 0x30 && value <= 0x39 {
                hasDigits = true
            } else if value < 0x80 {
                hasASCIISymbols = true
            } else {
                hasNonASCII = true
            }
        }

        var poolSize = 0
        if hasLowercase { poolSize += lowercaseAll.count }
        if hasUppercase { poolSize += uppercaseAll.count }
        if hasDigits { poolSize += digitsAll.count }
        if hasASCIISymbols { poolSize += symbolCharacters.count }
        if hasNonASCII { poolSize += 64 }

        guard poolSize > 0 else {
            return 0.0
        }
        return Double(password.count) * log2(Double(poolSize))
    }

    /// Classifies `password` into a 5-tier strength level (`0...4`).
    public static func strengthLevel(for password: String) -> PasswordStrengthLevel {
        strengthLevel(forEntropyBits: entropyBits(for: password))
    }

    /// Maps an entropy estimate in bits to a 5-tier strength level (`0...4`),
    /// unified with `PasswordStrengthEvaluator` thresholds (`28 / 40 / 55 / 75`).
    public static func strengthLevel(forEntropyBits bits: Double) -> PasswordStrengthLevel {
        switch bits {
        case ..<28.0:
            return .veryWeak
        case 28.0..<40.0:
            return .weak
        case 40.0..<55.0:
            return .fair
        case 55.0..<75.0:
            return .strong
        default:
            return .veryStrong
        }
    }
}
