import Foundation

/// Canonical JSON coding utilities for Bitwarden (PascalCase) and Vaultwarden (camelCase) wire payloads.
public enum BitwardenJSON {
    private static let iso8601WithFractional = Date.ISO8601FormatStyle(includingFractionalSeconds: true)
    private static let iso8601WithoutFractional = Date.ISO8601FormatStyle(includingFractionalSeconds: false)

    /// Wire decoder supporting both official Bitwarden (PascalCase) and Vaultwarden (camelCase) payloads.
    public static func decoder() -> JSONDecoder {
        let decoder = localDecoder()
        decoder.keyDecodingStrategy = .custom { codingPath in
            guard let last = codingPath.last else {
                return AnyCodingKey(stringValue: "")
            }
            return AnyCodingKey(stringValue: foldPascalToCamel(last.stringValue))
        }
        return decoder
    }

    /// Fast camelCase-only decoder for locally persisted SQLite payloads (avoids `.custom` key remapping overhead).
    public static func localDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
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
        let formatted = iso8601WithoutFractional.format(second)
        let ms = milliseconds % 1000
        var out = String(formatted.dropLast())
        out.reserveCapacity(out.utf8.count + 5)
        out.append(".")
        out.append(Character(UnicodeScalar(UInt8(48 + ms / 100))))
        out.append(Character(UnicodeScalar(UInt8(48 + (ms / 10) % 10))))
        out.append(Character(UnicodeScalar(UInt8(48 + ms % 10))))
        out.append("Z")
        return out
    }

    /// Parses an ISO-8601 timestamp with or without fractional seconds, including
    /// .NET 7-digit and Chrono 6-digit fractional second suffixes.
    public static func parseISO8601Date(_ raw: String) -> Date? {
        if let date = try? iso8601WithFractional.parse(raw) {
            return date
        }
        if let date = try? iso8601WithoutFractional.parse(raw) {
            return date
        }
        if let normalized = normalizeFractionalSeconds(raw),
           let date = try? iso8601WithFractional.parse(normalized) {
            return date
        }
        return nil
    }

    /// Converts leading PascalCase prefixes to camelCase while leaving snake_case and
    /// already-camelCase keys untouched.
    static func foldPascalToCamel(_ key: String) -> String {
        let utf8 = key.utf8
        guard let first = utf8.first, first >= 0x41, first <= 0x5A else {
            return key
        }
        switch key {
        case "URIs": return "uris"
        case "RPID": return "rpId"
        default: break
        }

        var bytes = Array(utf8)
        var upperRunEnd = 0
        while upperRunEnd < bytes.count, bytes[upperRunEnd] >= 0x41, bytes[upperRunEnd] <= 0x5A {
            upperRunEnd += 1
        }

        let lowerCount: Int
        if upperRunEnd == bytes.count {
            lowerCount = bytes.count
        } else if upperRunEnd == 1 {
            lowerCount = 1
        } else if upperRunEnd == bytes.count - 1, bytes[upperRunEnd] == 0x73 { // trailing 's'
            lowerCount = upperRunEnd
        } else {
            let nextByte = bytes[upperRunEnd]
            lowerCount = (nextByte >= 0x61 && nextByte <= 0x7A) ? (upperRunEnd - 1) : upperRunEnd
        }

        for i in 0..<lowerCount {
            bytes[i] |= 0x20
        }
        return String(decoding: bytes, as: UTF8.self)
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
