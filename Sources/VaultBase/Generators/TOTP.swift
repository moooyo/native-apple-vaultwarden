import CryptoKit
import Foundation

/// Hash algorithms supported by RFC 6238 TOTP.
public enum TOTPAlgorithm: String, Sendable, Equatable, Hashable, CaseIterable, Codable {
    case sha1 = "SHA1"
    case sha256 = "SHA256"
    case sha512 = "SHA512"

    /// Parses an `otpauth://` algorithm parameter value case-insensitively.
    public init?(uriValue: String) {
        switch uriValue.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() {
        case "SHA1", "SHA-1":
            self = .sha1
        case "SHA256", "SHA-256":
            self = .sha256
        case "SHA512", "SHA-512":
            self = .sha512
        default:
            return nil
        }
    }
}

/// Errors thrown when parsing a TOTP secret or URI.
public enum TOTPError: Error, LocalizedError, Equatable, Sendable {
    case emptyInput
    case invalidURI
    case unsupportedScheme(String)
    case missingSecret
    case emptySecret
    case invalidSecret
    case unsupportedAlgorithm(String)
    case invalidDigits(Int)
    case invalidPeriod(Int)
    case invalidParameter(String)

    public var errorDescription: String? {
        switch self {
        case .emptyInput:
            return "Authenticator key is empty."
        case .invalidURI:
            return "Invalid otpauth:// URI format."
        case .unsupportedScheme(let scheme):
            return "Unsupported URI scheme \"\(scheme)\". Expected otpauth:// or steam://."
        case .missingSecret, .emptySecret:
            return "Authenticator URI is missing a secret key."
        case .invalidSecret:
            return "Secret must contain valid Base32 characters (A–Z, 2–7)."
        case .unsupportedAlgorithm(let algorithm):
            return "Unsupported TOTP algorithm \"\(algorithm)\"."
        case .invalidDigits(let digits):
            return "Unsupported code length (\(digits) digits)."
        case .invalidPeriod(let period):
            return "Unsupported refresh period (\(period) seconds)."
        case .invalidParameter(let name):
            return "Invalid TOTP parameter \"\(name)\"."
        }
    }
}

/// Parsed configuration for generating time-based (TOTP) or Steam Guard one-time passwords.
public struct TOTPConfiguration: Sendable, Equatable, Hashable {
    public private(set) var secret: Data
    public let algorithm: TOTPAlgorithm
    public let digits: Int
    public let period: Int
    public let isSteam: Bool
    public let issuer: String?
    public let accountName: String?

    public mutating func eraseSecret() {
        secret.withUnsafeMutableBytes(SecureBytes.erase)
    }

    public init(
        secret: Data,
        algorithm: TOTPAlgorithm = .sha1,
        digits: Int = 6,
        period: Int = 30,
        isSteam: Bool = false,
        issuer: String? = nil,
        accountName: String? = nil
    ) {
        self.secret = secret
        self.algorithm = algorithm
        self.digits = digits
        self.period = period
        self.isSteam = isSteam
        self.issuer = issuer
        self.accountName = accountName
    }
}

/// RFC 6238 TOTP and Steam Guard code generator.
public enum TOTP: Sendable {
    /// Valid digit count bounds for parsed OTP configurations.
    public static let validDigitsRange: ClosedRange<Int> = 1...9

    private static let steamAlphabet: [Character] = Array("23456789BCDFGHJKMNPQRTVWXY")
    private static let powersOfTen: [UInt32] = [
        1,
        10,
        100,
        1_000,
        10_000,
        100_000,
        1_000_000,
        10_000_000,
        100_000_000,
        1_000_000_000,
    ]

    /// Validates a raw Base32 secret, `otpauth://totp/...` URI, or `steam://<base32>` URI
    /// from UTF-8 bytes by delegating to `parse(_:)`, erasing the decoded secret buffer before returning.
    public static func isValidConfiguration(utf8Bytes: UnsafeRawBufferPointer) -> Bool {
        guard !utf8Bytes.isEmpty,
              let input = String(bytes: utf8Bytes, encoding: .utf8),
              var secret = (try? parse(input))?.secret else {
            return false
        }
        secret.withUnsafeMutableBytes(SecureBytes.erase)
        return true
    }

    /// Parses a raw Base32 secret, `otpauth://totp/...` URI, or `steam://<base32>` URI.
    public static func parse(_ input: String) throws -> TOTPConfiguration {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw TOTPError.emptyInput
        }

        let lowercased = trimmed.lowercased()
        if lowercased.hasPrefix("steam://") {
            return try parseSteamURI(trimmed)
        }
        if lowercased.hasPrefix("otpauth://") {
            return try parseOtpauthURI(trimmed)
        }
        if let schemeRange = trimmed.range(of: "://") {
            let scheme = String(trimmed[..<schemeRange.lowerBound])
            throw TOTPError.unsupportedScheme(scheme)
        }

        let secret = try decodeSecret(trimmed)
        return TOTPConfiguration(
            secret: secret,
            algorithm: .sha1,
            digits: 6,
            period: 30,
            isSteam: false
        )
    }

    /// Generates a TOTP or Steam Guard code for the given configuration and timestamp.
    ///
    /// Total by construction: invalid `digits` or `period` values on manually constructed
    /// configurations are safely clamped to `1...9` and `>= 1` respectively.
    public static func code(for configuration: TOTPConfiguration, at date: Date = Date()) -> String {
        let safeDigits = clampDigits(configuration.digits)
        let safePeriod = clampPeriod(configuration.period)
        let counter = timeStepCounter(at: date, period: safePeriod)
        let binaryCode = dynamicTruncatedHMAC(
            secret: configuration.secret,
            counter: counter,
            algorithm: configuration.algorithm
        )

        if configuration.isSteam {
            var remaining = binaryCode
            var characters: [Character] = []
            characters.reserveCapacity(safeDigits)
            let base = UInt32(steamAlphabet.count)
            for _ in 0..<safeDigits {
                let index = Int(remaining % base)
                characters.append(steamAlphabet[index])
                remaining /= base
            }
            return String(characters)
        }

        return formatNumericCode(binaryCode, digits: safeDigits)
    }

    /// Parses `input` and generates a TOTP or Steam Guard code at `date`, erasing the decoded secret buffer before returning.
    public static func code(for input: String, at date: Date = Date()) throws -> String {
        var configuration = try parse(input)
        defer { configuration.eraseSecret() }
        return code(for: configuration, at: date)
    }

    /// Returns the number of whole seconds remaining in the current time window (`1...period`).
    ///
    /// Total by construction: non-positive `period` values are clamped to `1`.
    public static func secondsRemaining(for configuration: TOTPConfiguration, at date: Date = Date()) -> Int {
        let safePeriod = clampPeriod(configuration.period)
        let seconds = date.timeIntervalSince1970
        guard seconds.isFinite else { return safePeriod }
        let flooredSec = floor(seconds)
        if abs(flooredSec) < Double(Int.max) {
            let whole = Int(flooredSec)
            var rem = whole % safePeriod
            if rem < 0 { rem += safePeriod }
            return safePeriod - rem
        }
        let periodDouble = Double(safePeriod)
        let rem = seconds.truncatingRemainder(dividingBy: periodDouble)
        let floored = floor(rem < 0 ? rem + periodDouble : rem)
        guard floored >= 0, floored < periodDouble else { return safePeriod }
        return safePeriod - Int(floored)
    }

    // MARK: - Private Helpers

    private static func truncateDigest(_ raw: UnsafeRawBufferPointer) -> UInt32 {
        let offset = Int(raw[raw.count - 1] & 0x0F)
        return (UInt32(raw[offset] & 0x7F) << 24)
            | (UInt32(raw[offset + 1]) << 16)
            | (UInt32(raw[offset + 2]) << 8)
            | UInt32(raw[offset + 3])
    }

    private static func dynamicTruncatedHMAC(
        secret: Data,
        counter: UInt64,
        algorithm: TOTPAlgorithm
    ) -> UInt32 {
        var bigEndianCounter = counter.bigEndian
        let key = SymmetricKey(data: secret)
        return withUnsafeBytes(of: &bigEndianCounter) { counterBytes in
            switch algorithm {
            case .sha1:
                let mac = HMAC<Insecure.SHA1>.authenticationCode(for: counterBytes, using: key)
                return mac.withUnsafeBytes(truncateDigest)
            case .sha256:
                let mac = HMAC<SHA256>.authenticationCode(for: counterBytes, using: key)
                return mac.withUnsafeBytes(truncateDigest)
            case .sha512:
                let mac = HMAC<SHA512>.authenticationCode(for: counterBytes, using: key)
                return mac.withUnsafeBytes(truncateDigest)
            }
        }
    }

    private static func formatNumericCode(_ binaryCode: UInt32, digits: Int) -> String {
        let modulus = powersOfTen[digits]
        let numericCode = binaryCode % modulus
        let rendered = String(numericCode)
        if rendered.count >= digits {
            return rendered
        }
        return String(repeating: "0", count: digits - rendered.count) + rendered
    }

    private static func clampDigits(_ digits: Int) -> Int {
        min(max(digits, validDigitsRange.lowerBound), validDigitsRange.upperBound)
    }

    private static func clampPeriod(_ period: Int) -> Int {
        max(period, 1)
    }

    private static func timeStepCounter(at date: Date, period: Int) -> UInt64 {
        let seconds = date.timeIntervalSince1970
        guard seconds.isFinite, seconds > 0 else {
            return 0
        }
        let step = floor(seconds / Double(period))
        if step >= Double(UInt64.max) {
            return UInt64.max
        }
        return UInt64(step)
    }

    private static func decodeSecret(_ encoded: String) throws -> Data {
        let secret: Data
        do {
            secret = try Base32.decode(encoded)
        } catch {
            throw TOTPError.invalidSecret
        }
        guard !secret.isEmpty else {
            throw TOTPError.emptySecret
        }
        return secret
    }

    private static func parseSteamURI(_ uri: String) throws -> TOTPConfiguration {
        let payload = String(uri.dropFirst("steam://".count))
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !payload.isEmpty else {
            throw TOTPError.missingSecret
        }
        let secret = try decodeSecret(payload)
        return TOTPConfiguration(
            secret: secret,
            algorithm: .sha1,
            digits: 5,
            period: 30,
            isSteam: true
        )
    }

    private static func parseOtpauthURI(_ uri: String) throws -> TOTPConfiguration {
        guard let components = URLComponents(string: uri),
              components.scheme?.lowercased() == "otpauth"
        else {
            throw TOTPError.invalidURI
        }

        guard let host = components.host?.lowercased(), !host.isEmpty else {
            throw TOTPError.invalidURI
        }
        guard host == "totp" else {
            throw TOTPError.unsupportedScheme("otpauth://\(host)")
        }

        // Extract optional label issuer and account name from path.
        var labelIssuer: String?
        var accountName: String?
        let rawLabel = components.path.hasPrefix("/")
            ? String(components.path.dropFirst())
            : components.path
        let trimmedLabel = rawLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedLabel.isEmpty {
            if let colonIndex = trimmedLabel.firstIndex(of: ":") {
                let prefix = String(trimmedLabel[..<colonIndex]).trimmingCharacters(in: .whitespacesAndNewlines)
                let suffix = String(trimmedLabel[trimmedLabel.index(after: colonIndex)...])
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                if !prefix.isEmpty {
                    labelIssuer = prefix
                }
                if !suffix.isEmpty {
                    accountName = suffix
                }
            } else {
                accountName = trimmedLabel
            }
        }

        var rawSecret: String?
        var algorithm: TOTPAlgorithm = .sha1
        var explicitDigits: Int?
        var period = 30
        var queryIssuer: String?
        var isSteam = false

        for item in components.queryItems ?? [] {
            let name = item.name.lowercased()
            let value = item.value ?? ""

            switch name {
            case "secret":
                rawSecret = value
            case "algorithm":
                if !value.isEmpty {
                    guard let parsed = TOTPAlgorithm(uriValue: value) else {
                        throw TOTPError.unsupportedAlgorithm(value)
                    }
                    algorithm = parsed
                }
            case "digits":
                let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    guard let parsed = Int(trimmed) else {
                        throw TOTPError.invalidParameter("digits")
                    }
                    guard validDigitsRange.contains(parsed) else {
                        throw TOTPError.invalidDigits(parsed)
                    }
                    explicitDigits = parsed
                }
            case "period":
                let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    guard let parsed = Int(trimmed) else {
                        throw TOTPError.invalidParameter("period")
                    }
                    guard parsed > 0 else {
                        throw TOTPError.invalidPeriod(parsed)
                    }
                    period = parsed
                }
            case "issuer":
                let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    queryIssuer = trimmed
                }
            case "encoder":
                if value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "steam" {
                    isSteam = true
                }
            default:
                continue
            }
        }

        guard let rawSecret, !rawSecret.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw TOTPError.missingSecret
        }
        let secret = try decodeSecret(rawSecret)
        let digits = explicitDigits ?? (isSteam ? 5 : 6)

        return TOTPConfiguration(
            secret: secret,
            algorithm: algorithm,
            digits: digits,
            period: period,
            isSteam: isSteam,
            issuer: queryIssuer ?? labelIssuer,
            accountName: accountName
        )
    }
}
