import Foundation

/// Canonical JSON coding utilities for Bitwarden (PascalCase) and Vaultwarden (camelCase) wire payloads.
public enum BitwardenJSON {
    public static func decoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .custom { codingPath in
            guard let last = codingPath.last else {
                return AnyCodingKey(stringValue: "")
            }
            return AnyCodingKey(stringValue: foldPascalToCamel(last.stringValue))
        }
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            let raw = try container.decode(String.self)
            guard let date = parseISO8601Date(raw) else {
                throw DecodingError.dataCorruptedError(
                    in: container,
                    debugDescription: "Invalid ISO-8601 date: \(raw)"
                )
            }
            return date
        }
        return decoder
    }

    public static func encoder(sortedKeys: Bool = false) -> JSONEncoder {
        let encoder = JSONEncoder()
        if sortedKeys {
            encoder.outputFormatting = [.sortedKeys]
        }
        encoder.dateEncodingStrategy = .custom { date, encoder in
            var container = encoder.singleValueContainer()
            try container.encode(formatISO8601Date(date))
        }
        return encoder
    }

    /// Formats a `Date` as an ISO-8601 UTC timestamp with millisecond precision.
    public static func formatISO8601Date(_ date: Date) -> String {
        let epoch = date.timeIntervalSince1970
        let whole = epoch.rounded(.down)
        let fraction = (epoch - whole) * 1000
        let nearest = fraction.rounded()
        let error = max(epoch.ulp, date.timeIntervalSinceReferenceDate.ulp) * 1000
        let milliseconds = Int(abs(fraction - nearest) <= error ? nearest : fraction)
        let second = Date(timeIntervalSince1970: whole + (milliseconds == 1000 ? 1 : 0))
        let prefix = Date.ISO8601FormatStyle(includingFractionalSeconds: false).format(second).dropLast()
        return prefix + String(format: ".%03dZ", milliseconds % 1000)
    }

    /// Parses an ISO-8601 timestamp with or without fractional seconds, including
    /// .NET 7-digit and Chrono 6-digit fractional second suffixes.
    public static func parseISO8601Date(_ raw: String) -> Date? {
        if let date = try? Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse(raw) {
            return date
        }
        if let date = try? Date.ISO8601FormatStyle(includingFractionalSeconds: false).parse(raw) {
            return date
        }
        if let normalized = normalizeFractionalSeconds(raw),
           let date = try? Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse(normalized) {
            return date
        }
        return nil
    }

    /// Converts leading PascalCase prefixes to camelCase while leaving snake_case and
    /// already-camelCase keys untouched.
    static func foldPascalToCamel(_ key: String) -> String {
        guard let first = key.first, first.isASCII, first.isUppercase else {
            return key
        }
        switch key {
        case "URIs": return "uris"
        case "RPID": return "rpId"
        default: break
        }
        let scalars = Array(key.unicodeScalars)
        var upperRunEnd = 0
        while upperRunEnd < scalars.count,
              scalars[upperRunEnd].isASCII,
              Character(scalars[upperRunEnd]).isUppercase {
            upperRunEnd += 1
        }
        if upperRunEnd == scalars.count {
            return key.lowercased()
        }
        if upperRunEnd == 1 {
            return key.prefix(1).lowercased() + key.dropFirst()
        }
        if upperRunEnd == scalars.count - 1, scalars[upperRunEnd] == "s" {
            return key.lowercased()
        }
        let nextScalar = scalars[upperRunEnd]
        let lowerCount = (nextScalar.isASCII && Character(nextScalar).isLowercase) ? (upperRunEnd - 1) : upperRunEnd
        let prefix = String(String.UnicodeScalarView(scalars[..<lowerCount])).lowercased()
        let suffix = String(String.UnicodeScalarView(scalars[lowerCount...]))
        return prefix + suffix
    }

    private static func normalizeFractionalSeconds(_ raw: String) -> String? {
        guard let dotIndex = raw.firstIndex(of: ".") else { return nil }
        let afterDot = raw.index(after: dotIndex)
        var digitEnd = afterDot
        while digitEnd < raw.endIndex, raw[digitEnd].isASCII, raw[digitEnd].isNumber {
            digitEnd = raw.index(after: digitEnd)
        }
        let fraction = raw[afterDot..<digitEnd]
        guard !fraction.isEmpty else { return nil }
        let normalizedFraction: String
        if fraction.count > 3 {
            normalizedFraction = String(fraction.prefix(3))
        } else if fraction.count < 3 {
            normalizedFraction = String(fraction) + String(repeating: "0", count: 3 - fraction.count)
        } else {
            return nil
        }
        return String(raw[..<afterDot]) + normalizedFraction + String(raw[digitEnd...])
    }
}

/// Type-erased `CodingKey` used for dynamic JSON decoding.
public struct AnyCodingKey: CodingKey, Sendable, Equatable, Hashable {
    public let stringValue: String
    public let intValue: Int?

    public init(stringValue: String) {
        self.stringValue = stringValue
        self.intValue = nil
    }

    public init(intValue: Int) {
        self.stringValue = String(intValue)
        self.intValue = intValue
    }
}

/// Wraps a `Decodable` element so a single malformed record captures its error message
/// instead of aborting decoding of an entire sync payload.
public struct Failable<T: Decodable>: Decodable {
    public let value: T?
    public let error: String?

    public var isSuccess: Bool { value != nil }

    public init(value: T) {
        self.value = value
        self.error = nil
    }

    public init(error: String) {
        self.value = nil
        self.error = error
    }

    public init(from decoder: any Decoder) throws {
        do {
            self.value = try T(from: decoder)
            self.error = nil
        } catch {
            self.value = nil
            self.error = String(describing: error)
        }
    }
}

extension Failable: Sendable where T: Sendable {}
extension Failable: Equatable where T: Equatable {}
extension Failable: Hashable where T: Hashable {}

extension KeyedDecodingContainer {
    func decodeLossyString(forKey key: Key) throws -> String? {
        guard contains(key) else { return nil }
        if (try? decodeNil(forKey: key)) == true { return nil }
        if let string = try? decode(String.self, forKey: key) { return string }
        if let intValue = try? decode(Int64.self, forKey: key) { return String(intValue) }
        return try decodeIfPresent(String.self, forKey: key)
    }
}
