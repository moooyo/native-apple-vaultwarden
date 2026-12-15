import CryptoKit
import Foundation

/// One-time password mode supported by `otpauth://` URIs.
public enum OTPType: String, Sendable, Equatable, Hashable, CaseIterable, Codable {
    case totp
    case hotp
}

/// Hash algorithms supported by RFC 4226 HOTP and RFC 6238 TOTP.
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

/// Errors thrown when parsing a TOTP/HOTP secret or URI.
public enum TOTPError: Error, Equatable, Sendable {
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
}

/// Parsed configuration for generating time-based (TOTP) or counter-based (HOTP) one-time passwords.
public struct TOTPConfiguration: Sendable, Equatable, Hashable {
    public let type: OTPType
    public let secret: Data
    public let algorithm: TOTPAlgorithm
    public let digits: Int
    public let period: Int
    public let counter: UInt64?
    public let isSteam: Bool
    public let issuer: String?
    public let accountName: String?

    /// Returns `true` when this configuration represents an RFC 4226 counter-based HOTP secret.
    public var isHOTP: Bool {
        type == .hotp
    }

    public init(
        secret: Data,
        algorithm: TOTPAlgorithm = .sha1,
        digits: Int = 6,
        period: Int = 30,
        isSteam: Bool = false,
        issuer: String? = nil,
        accountName: String? = nil,
        type: OTPType = .totp,
        counter: UInt64? = nil
    ) {
        self.type = type
        self.secret = secret
        self.algorithm = algorithm
        self.digits = digits
        self.period = period
        self.counter = counter
        self.isSteam = isSteam
        self.issuer = issuer
        self.accountName = accountName
    }
}

/// RFC 6238 TOTP, RFC 4226 HOTP, and Steam Guard code generator.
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

    /// Validates a raw Base32 secret, `otpauth://totp/...` URI, `otpauth://hotp/...` URI,
    /// or `steam://<base32>` URI from UTF-8 bytes by delegating to `parse(_:)`,
    /// erasing the decoded secret buffer before returning.
    public static func isValidConfiguration(utf8Bytes: UnsafeRawBufferPointer) -> Bool {
        guard !utf8Bytes.isEmpty,
              let input = String(bytes: utf8Bytes, encoding: .utf8),
              var secret = (try? parse(input))?.secret else {
            return false
        }
        secret.withUnsafeMutableBytes(SecureBytes.erase)
        return true
    }

    /// Parses a raw Base32 secret, `otpauth://totp/...` URI, `otpauth://hotp/...` URI,
    /// or `steam://<base32>` URI.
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
            isSteam: false,
            type: .totp
        )
    }

    /// Generates an RFC 4226 HMAC-based One-Time Password (HOTP) for the given secret and counter.
    ///
    /// Total by construction: invalid `digits` values are safely clamped to `1...9`.
    public static func generateHOTP(
        secret: Data,
        counter: UInt64,
        digits: Int = 6,
        algorithm: TOTPAlgorithm = .sha1
    ) -> String {
        let safeDigits = clampDigits(digits)
        let binaryCode = dynamicTruncatedHMAC(
            secret: secret,
            counter: counter,
            algorithm: algorithm
        )
        return formatNumericCode(binaryCode, digits: safeDigits)
    }

    /// Generates an RFC 4226 HOTP code for `configuration` using `counter` (or `configuration.counter ?? 0`).
    public static func generateHOTP(
        for configuration: TOTPConfiguration,
        counter: UInt64? = nil
    ) -> String {
        generateHOTP(
            secret: configuration.secret,
            counter: counter ?? configuration.counter ?? 0,
            digits: configuration.digits,
            algorithm: configuration.algorithm
        )
    }

    /// Generates a TOTP, HOTP, or Steam Guard code for the given configuration and timestamp.
    ///
    /// Total by construction: invalid `digits` or `period` values on manually constructed
    /// configurations are safely clamped to `1...9` and `>= 1` respectively.
    public static func code(for configuration: TOTPConfiguration, at date: Date = Date()) -> String {
        if configuration.type == .hotp {
            return generateHOTP(for: configuration)
        }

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

    /// Parses `input` and generates a TOTP or Steam Guard code at `date`.
    public static func code(for input: String, at date: Date = Date()) throws -> String {
        let configuration = try parse(input)
        return code(for: configuration, at: date)
    }

    /// Returns the number of whole seconds remaining in the current time window (`1...period`).
    ///
    /// Total by construction: non-positive `period` values are clamped to `1`.
    public static func secondsRemaining(for configuration: TOTPConfiguration, at date: Date = Date()) -> Int {
        let safePeriod = clampPeriod(configuration.period)
        let seconds = date.timeIntervalSince1970
        guard seconds.isFinite else {
            return safePeriod
        }

        let periodDouble = Double(safePeriod)
        let remainder = seconds.truncatingRemainder(dividingBy: periodDouble)
        let normalizedRemainder = remainder < 0 ? remainder + periodDouble : remainder
        let floored = floor(normalizedRemainder)
        let elapsed: Int
        if floored <= 0 {
            elapsed = 0
        } else if floored >= periodDouble || floored >= Double(Int.max) {
            elapsed = safePeriod - 1
        } else {
            elapsed = Int(floored)
        }
        let remaining = safePeriod - elapsed
        return min(max(remaining, 1), safePeriod)
    }

    // MARK: - Private Helpers

    private static func dynamicTruncatedHMAC(
        secret: Data,
        counter: UInt64,
        algorithm: TOTPAlgorithm
    ) -> UInt32 {
        var bigEndianCounter = counter.bigEndian
        let counterData = withUnsafeBytes(of: &bigEndianCounter) { Data($0) }

        let key = SymmetricKey(data: secret)
        let digest: Data
        switch algorithm {
        case .sha1:
            digest = Data(HMAC<Insecure.SHA1>.authenticationCode(for: counterData, using: key))
        case .sha256:
            digest = Data(HMAC<SHA256>.authenticationCode(for: counterData, using: key))
        case .sha512:
            digest = Data(HMAC<SHA512>.authenticationCode(for: counterData, using: key))
        }

        let offset = Int(digest[digest.count - 1] & 0x0F)
        return (UInt32(digest[offset] & 0x7F) << 24)
            | (UInt32(digest[offset + 1]) << 16)
            | (UInt32(digest[offset + 2]) << 8)
            | UInt32(digest[offset + 3])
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
        let otpType: OTPType
        switch host {
        case "totp":
            otpType = .totp
        case "hotp":
            otpType = .hotp
        default:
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
        var counter: UInt64?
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
                if !value.isEmpty {
                    guard let parsed = Int(value) else {
                        throw TOTPError.invalidParameter("digits")
                    }
                    guard validDigitsRange.contains(parsed) else {
                        throw TOTPError.invalidDigits(parsed)
                    }
                    explicitDigits = parsed
                }
            case "period":
                if !value.isEmpty {
                    guard let parsed = Int(value) else {
                        throw TOTPError.invalidParameter("period")
                    }
                    guard parsed > 0 else {
                        throw TOTPError.invalidPeriod(parsed)
                    }
                    period = parsed
                }
            case "counter":
                if !value.isEmpty {
                    guard let parsed = UInt64(value) else {
                        throw TOTPError.invalidParameter("counter")
                    }
                    counter = parsed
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
        let effectiveSteam = (otpType == .totp) && isSteam
        let digits = explicitDigits ?? (effectiveSteam ? 5 : 6)
        let resolvedCounter: UInt64? = (otpType == .hotp) ? (counter ?? 0) : nil

        return TOTPConfiguration(
            secret: secret,
            algorithm: algorithm,
            digits: digits,
            period: period,
            isSteam: effectiveSteam,
            issuer: queryIssuer ?? labelIssuer,
            accountName: accountName,
            type: otpType,
            counter: resolvedCounter
        )
    }
}
