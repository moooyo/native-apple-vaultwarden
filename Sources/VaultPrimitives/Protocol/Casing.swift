import Foundation

/// Canonical JSON coding utilities for Bitwarden (PascalCase) and Vaultwarden (camelCase) wire payloads.
public enum BitwardenJSON {
    /// Returns a `JSONDecoder` configured for Bitwarden/Vaultwarden wire payloads.
    ///
    /// Handles PascalCase and camelCase coding keys as well as ISO-8601 timestamps
    /// with or without fractional seconds (including high-precision .NET / Chrono sub-second digits).
    public static func decoder(preservingSyncScopes: Bool = false) -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .custom { codingPath in
            guard let last = codingPath.last else {
                return AnyCodingKey(stringValue: "")
            }
            // Folding before a keyed container sees both spellings can turn
            // conflicting inventories into a seemingly authoritative empty one.
            if preservingSyncScopes, codingPath.count == 1 || (codingPath.count == 2 && codingPath[0].stringValue.lowercased() == "profile") {
                return AnyCodingKey(stringValue: last.stringValue)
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

    /// Returns a `JSONEncoder` producing canonical camelCase keys and ISO-8601 timestamps
    /// with fractional seconds.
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
        // Foundation can truncate an exact millisecond to its predecessor after
        // a Date round trip. Split the second before formatting and absorb only
        // floating-point representation error at a millisecond boundary.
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
    /// already-camelCase keys untouched. Handles common Bitwarden acronyms (`URIs` -> `uris`,
    /// `RPID` -> `rpId`, `IPAddress` -> `ipAddress`, `FIDO2Credentials` -> `fido2Credentials`).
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
        // Pluralized trailing 's' directly after an acronym (e.g. "IDs" -> "ids", "URLs" -> "urls").
        if upperRunEnd == scalars.count - 1, scalars[upperRunEnd] == "s" {
            return key.lowercased()
        }
        // Leading acronym followed by another word (e.g. "IPAddress" -> "ipAddress", "URLPath" -> "urlPath").
        let nextScalar = scalars[upperRunEnd]
        let lowerCount = (nextScalar.isASCII && Character(nextScalar).isLowercase) ? (upperRunEnd - 1) : upperRunEnd
        let prefix = String(String.UnicodeScalarView(scalars[..<lowerCount])).lowercased()
        let suffix = String(String.UnicodeScalarView(scalars[lowerCount...]))
        return prefix + suffix
    }

    /// Truncates or pads fractional-second digits to 3 digits so parsers with millisecond precision succeed.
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

/// Type-erased `CodingKey` used for dynamic and case-insensitive JSON decoding.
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

/// Case-insensitive keyed decoding wrapper used by `VaultProtocol` DTOs so arbitrary wire
/// casings (PascalCase, camelCase, lowercase, acronym variations) decode cleanly while
/// `CodingKeys` remain canonical camelCase for encoding.
struct CaseInsensitiveDecodingContainer {
    private let container: KeyedDecodingContainer<AnyCodingKey>
    private let keyMap: [String: AnyCodingKey]

    init(decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: AnyCodingKey.self)
        var map: [String: AnyCodingKey] = [:]
        map.reserveCapacity(container.allKeys.count)
        // Sort deterministically (preferring lowercase/camelCase ASCII keys over PascalCase)
        // so case-collision resolution never depends on Dictionary hash-seed iteration order.
        let sortedKeys = container.allKeys.sorted { $0.stringValue > $1.stringValue }
        for key in sortedKeys {
            let folded = key.stringValue.lowercased()
            if map[folded] == nil {
                map[folded] = key
            }
        }
        self.container = container
        self.keyMap = map
    }

    private func resolvedKey(for name: String) -> AnyCodingKey? {
        keyMap[name.lowercased()]
    }

    func presence(of key: some CodingKey) throws -> FieldPresence {
        guard let actual = resolvedKey(for: key.stringValue) else { return .missing }
        guard container.allKeys.lazy.filter({ $0.stringValue.lowercased() == actual.stringValue.lowercased() }).count == 1 else {
            throw DecodingError.dataCorruptedError(forKey: actual, in: container, debugDescription: "Ambiguous field casing")
        }
        return try container.decodeNil(forKey: actual) ? .null : .present
    }

    func decode<T: Decodable>(_ type: T.Type, forKey key: some CodingKey) throws -> T {
        guard let actualKey = resolvedKey(for: key.stringValue) else {
            throw DecodingError.keyNotFound(
                key,
                DecodingError.Context(
                    codingPath: container.codingPath,
                    debugDescription: "Missing required key '\(key.stringValue)'"
                )
            )
        }
        return try container.decode(T.self, forKey: actualKey)
    }

    func decodeIfPresent<T: Decodable>(_ type: T.Type, forKey key: some CodingKey) throws -> T? {
        guard let actualKey = resolvedKey(for: key.stringValue) else {
            return nil
        }
        return try container.decodeIfPresent(T.self, forKey: actualKey)
    }

    func decodeLossyString(forKey key: some CodingKey) throws -> String? {
        guard let actualKey = resolvedKey(for: key.stringValue) else {
            return nil
        }
        return try container.decodeLossyString(forKey: actualKey)
    }
}

extension KeyedDecodingContainer {
    func decodeLossyString(forKey key: Key) throws -> String? {
        guard contains(key) else { return nil }
        if (try? decodeNil(forKey: key)) == true {
            return nil
        }
        if let string = try? decode(String.self, forKey: key) {
            return string
        }
        if let intValue = try? decode(Int64.self, forKey: key) {
            return String(intValue)
        }
        return try decodeIfPresent(String.self, forKey: key)
    }
}
