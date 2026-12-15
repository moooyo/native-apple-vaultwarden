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
    /// or `steam://<base32>` URI directly over UTF-8 bytes without allocating a `Swift.String`
    /// or leaving unzeroized secret material on the heap.
    public static func isValidConfiguration(utf8Bytes: UnsafeRawBufferPointer) -> Bool {
        guard !utf8Bytes.isEmpty else { return false }
        let bytes = utf8Bytes.bindMemory(to: UInt8.self)
        let trimmed = trimASCIIWhitespace(bytes[bytes.startIndex..<bytes.endIndex])
        guard !trimmed.isEmpty else { return false }

        if hasASCIICaseInsensitivePrefix(trimmed, "steam://") {
            let afterScheme = trimmed.dropFirst(8)
            let strippedWhitespace = trimASCIIWhitespace(afterScheme)
            let payload = trimByte(strippedWhitespace, 0x2F) // '/'
            guard !payload.isEmpty else { return false }
            return isValidNonEmptyBase32(payload)
        }

        if hasASCIICaseInsensitivePrefix(trimmed, "otpauth://") {
            return isValidOtpauthURIBytes(trimmed.dropFirst(10))
        }

        if containsSchemeSeparator(trimmed) {
            return false
        }

        return isValidNonEmptyBase32(trimmed)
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

    // MARK: - Zero-String Byte-Level Validation Helpers

    private static func isASCIIWhitespace(_ byte: UInt8) -> Bool {
        byte == 0x20 || (byte >= 0x09 && byte <= 0x0D)
    }

    private static func trimASCIIWhitespace(
        _ slice: Slice<UnsafeBufferPointer<UInt8>>
    ) -> Slice<UnsafeBufferPointer<UInt8>> {
        var start = slice.startIndex
        var end = slice.endIndex
        while start < end && isASCIIWhitespace(slice[start]) {
            start += 1
        }
        while end > start && isASCIIWhitespace(slice[end - 1]) {
            end -= 1
        }
        return slice[start..<end]
    }

    private static func trimASCIIWhitespace(_ bytes: [UInt8]) -> ArraySlice<UInt8> {
        var start = bytes.startIndex
        var end = bytes.endIndex
        while start < end && isASCIIWhitespace(bytes[start]) {
            start += 1
        }
        while end > start && isASCIIWhitespace(bytes[end - 1]) {
            end -= 1
        }
        return bytes[start..<end]
    }

    private static func trimByte(
        _ slice: Slice<UnsafeBufferPointer<UInt8>>,
        _ target: UInt8
    ) -> Slice<UnsafeBufferPointer<UInt8>> {
        var start = slice.startIndex
        var end = slice.endIndex
        while start < end && slice[start] == target {
            start += 1
        }
        while end > start && slice[end - 1] == target {
            end -= 1
        }
        return slice[start..<end]
    }

    private static func asciiLowercased(_ byte: UInt8) -> UInt8 {
        (byte >= 0x41 && byte <= 0x5A) ? (byte + 0x20) : byte
    }

    private static func hasASCIICaseInsensitivePrefix(
        _ slice: Slice<UnsafeBufferPointer<UInt8>>,
        _ asciiLowerPrefix: StaticString
    ) -> Bool {
        asciiLowerPrefix.withUTF8Buffer { prefix in
            guard slice.count >= prefix.count else { return false }
            var idx = slice.startIndex
            for expected in prefix {
                if asciiLowercased(slice[idx]) != expected {
                    return false
                }
                idx += 1
            }
            return true
        }
    }

    private static func asciiEqualsCaseInsensitive<C: Collection>(
        _ bytes: C,
        _ asciiLowerTarget: StaticString
    ) -> Bool where C.Element == UInt8 {
        asciiLowerTarget.withUTF8Buffer { target in
            guard bytes.count == target.count else { return false }
            var idx = bytes.startIndex
            for expected in target {
                if asciiLowercased(bytes[idx]) != expected {
                    return false
                }
                idx = bytes.index(after: idx)
            }
            return true
        }
    }

    private static func containsSchemeSeparator(_ slice: Slice<UnsafeBufferPointer<UInt8>>) -> Bool {
        guard slice.count >= 3 else { return false }
        var idx = slice.startIndex
        let limit = slice.endIndex - 2
        while idx < limit {
            if slice[idx] == 0x3A && slice[idx + 1] == 0x2F && slice[idx + 2] == 0x2F {
                return true
            }
            idx += 1
        }
        return false
    }

    private static func hexNibble(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 0x30...0x39: return byte - 0x30
        case 0x41...0x46: return byte - 0x41 + 10
        case 0x61...0x66: return byte - 0x61 + 10
        default: return nil
        }
    }

    private static func percentDecode(
        _ slice: Slice<UnsafeBufferPointer<UInt8>>,
        into output: inout [UInt8]
    ) -> Bool {
        output.removeAll(keepingCapacity: true)
        output.reserveCapacity(slice.count)
        var idx = slice.startIndex
        while idx < slice.endIndex {
            let byte = slice[idx]
            if byte == 0x25 { // '%'
                guard idx + 2 < slice.endIndex,
                      let hi = hexNibble(slice[idx + 1]),
                      let lo = hexNibble(slice[idx + 2]) else {
                    return false
                }
                output.append((hi << 4) | lo)
                idx += 3
            } else {
                output.append(byte)
                idx += 1
            }
        }
        return true
    }

    private static func hasValidPercentEncoding(_ slice: Slice<UnsafeBufferPointer<UInt8>>) -> Bool {
        var idx = slice.startIndex
        while idx < slice.endIndex {
            if slice[idx] == 0x25 {
                guard idx + 2 < slice.endIndex,
                      hexNibble(slice[idx + 1]) != nil,
                      hexNibble(slice[idx + 2]) != nil else {
                    return false
                }
                idx += 3
            } else {
                idx += 1
            }
        }
        return true
    }

    private static func parseASCIIInt(_ bytes: [UInt8]) -> Int? {
        guard !bytes.isEmpty else { return nil }
        var idx = 0
        var negative = false
        if bytes[0] == 0x2D { // '-'
            negative = true
            idx = 1
        } else if bytes[0] == 0x2B { // '+'
            idx = 1
        }
        guard idx < bytes.count else { return nil }
        var value = 0
        while idx < bytes.count {
            let b = bytes[idx]
            guard b >= 0x30 && b <= 0x39 else { return nil }
            let digit = Int(b - 0x30)
            let (mul, overflow1) = value.multipliedReportingOverflow(by: 10)
            if overflow1 { return nil }
            let (next, overflow2) = negative
                ? mul.subtractingReportingOverflow(digit)
                : mul.addingReportingOverflow(digit)
            if overflow2 { return nil }
            value = next
            idx += 1
        }
        return value
    }

    private static func parseASCIIUInt64(_ bytes: [UInt8]) -> UInt64? {
        guard !bytes.isEmpty else { return nil }
        var idx = 0
        if bytes[0] == 0x2B { // '+'
            idx = 1
        }
        guard idx < bytes.count else { return nil }
        var value: UInt64 = 0
        while idx < bytes.count {
            let b = bytes[idx]
            guard b >= 0x30 && b <= 0x39 else { return nil }
            let digit = UInt64(b - 0x30)
            let (mul, overflow1) = value.multipliedReportingOverflow(by: 10)
            if overflow1 { return nil }
            let (next, overflow2) = mul.addingReportingOverflow(digit)
            if overflow2 { return nil }
            value = next
            idx += 1
        }
        return value
    }

    private static func isValidNonEmptyBase32<S: Sequence>(_ bytes: S) -> Bool where S.Element == UInt8 {
        var valueCount = 0
        for byte in bytes {
            switch byte {
            case 0x20, 0x09, 0x0A, 0x0D, 0x2D, 0x3D:
                continue
            case 0x41...0x5A, 0x61...0x7A, 0x32...0x37:
                valueCount += 1
            default:
                return false
            }
        }
        let remainder = valueCount % 8
        if remainder == 1 || remainder == 3 || remainder == 6 {
            return false
        }
        return (valueCount * 5) / 8 > 0
    }

    private static func isValidOtpauthURIBytes(_ afterScheme: Slice<UnsafeBufferPointer<UInt8>>) -> Bool {
        guard !afterScheme.isEmpty else { return false }

        // Reject ASCII control characters and unescaped spaces (matching URLComponents).
        for byte in afterScheme {
            if byte <= 0x20 || byte == 0x7F {
                return false
            }
        }

        // Locate authority boundary ('/', '?', or '#').
        var authorityEnd = afterScheme.startIndex
        while authorityEnd < afterScheme.endIndex {
            let b = afterScheme[authorityEnd]
            if b == 0x2F || b == 0x3F || b == 0x23 {
                break
            }
            authorityEnd += 1
        }
        let hostSlice = afterScheme[afterScheme.startIndex..<authorityEnd]
        guard asciiEqualsCaseInsensitive(hostSlice, "totp")
                || asciiEqualsCaseInsensitive(hostSlice, "hotp") else {
            return false
        }

        // Locate '?' (query start) and '#' (fragment start).
        var questionIndex: Int?
        var hashIndex: Int?
        var scan = authorityEnd
        while scan < afterScheme.endIndex {
            let b = afterScheme[scan]
            if b == 0x23 {
                hashIndex = scan
                break
            }
            if b == 0x3F && questionIndex == nil {
                questionIndex = scan
            }
            scan += 1
        }

        let pathEnd = questionIndex ?? hashIndex ?? afterScheme.endIndex
        guard hasValidPercentEncoding(afterScheme[authorityEnd..<pathEnd]) else {
            return false
        }

        guard let qIdx = questionIndex else {
            return false
        }
        let queryEnd = hashIndex ?? afterScheme.endIndex
        let querySlice = afterScheme[(qIdx + 1)..<queryEnd]
        guard !querySlice.isEmpty else { return false }

        var lastSecretSlice: Slice<UnsafeBufferPointer<UInt8>>?
        var decodedName: [UInt8] = []
        var decodedValue: [UInt8] = []
        defer {
            decodedName.withUnsafeMutableBytes(SecureBytes.erase)
            decodedValue.withUnsafeMutableBytes(SecureBytes.erase)
        }

        var itemStart = querySlice.startIndex
        while itemStart <= querySlice.endIndex {
            var itemEnd = itemStart
            while itemEnd < querySlice.endIndex && querySlice[itemEnd] != 0x26 { // '&'
                itemEnd += 1
            }
            let item = querySlice[itemStart..<itemEnd]
            if !item.isEmpty {
                var eqIndex: Int?
                var idx = item.startIndex
                while idx < item.endIndex {
                    if item[idx] == 0x3D { // '='
                        eqIndex = idx
                        break
                    }
                    idx += 1
                }
                let nameSlice = eqIndex.map { item[item.startIndex..<$0] } ?? item
                let valueSlice = eqIndex.map { item[($0 + 1)..<item.endIndex] } ?? item[item.endIndex..<item.endIndex]

                guard percentDecode(nameSlice, into: &decodedName) else {
                    return false
                }

                if asciiEqualsCaseInsensitive(decodedName, "secret") {
                    guard hasValidPercentEncoding(valueSlice) else { return false }
                    lastSecretSlice = valueSlice
                } else if asciiEqualsCaseInsensitive(decodedName, "algorithm") {
                    if !valueSlice.isEmpty {
                        guard percentDecode(valueSlice, into: &decodedValue) else { return false }
                        let alg = trimASCIIWhitespace(decodedValue)
                        guard asciiEqualsCaseInsensitive(alg, "sha1")
                                || asciiEqualsCaseInsensitive(alg, "sha-1")
                                || asciiEqualsCaseInsensitive(alg, "sha256")
                                || asciiEqualsCaseInsensitive(alg, "sha-256")
                                || asciiEqualsCaseInsensitive(alg, "sha512")
                                || asciiEqualsCaseInsensitive(alg, "sha-512") else {
                            return false
                        }
                    }
                } else if asciiEqualsCaseInsensitive(decodedName, "digits") {
                    if !valueSlice.isEmpty {
                        guard percentDecode(valueSlice, into: &decodedValue),
                              let parsed = parseASCIIInt(decodedValue),
                              validDigitsRange.contains(parsed) else {
                            return false
                        }
                    }
                } else if asciiEqualsCaseInsensitive(decodedName, "period") {
                    if !valueSlice.isEmpty {
                        guard percentDecode(valueSlice, into: &decodedValue),
                              let parsed = parseASCIIInt(decodedValue),
                              parsed > 0 else {
                            return false
                        }
                    }
                } else if asciiEqualsCaseInsensitive(decodedName, "counter") {
                    if !valueSlice.isEmpty {
                        guard percentDecode(valueSlice, into: &decodedValue),
                              parseASCIIUInt64(decodedValue) != nil else {
                            return false
                        }
                    }
                } else {
                    guard hasValidPercentEncoding(valueSlice) else { return false }
                }
            }

            if itemEnd == querySlice.endIndex {
                break
            }
            itemStart = itemEnd + 1
        }

        guard let secretSlice = lastSecretSlice,
              percentDecode(secretSlice, into: &decodedValue) else {
            return false
        }
        let trimmedSecret = trimASCIIWhitespace(decodedValue)
        guard !trimmedSecret.isEmpty else { return false }
        return isValidNonEmptyBase32(trimmedSecret)
    }
}
