import Foundation

/// A server revision is an exact wire value, not a floating-point display date.
/// Preserve its spelling on the wire, including .NET ticks and UTC offsets.
public struct RevisionTimestamp: Codable, Sendable, Equatable {
    public let rawValue: String
    public let date: Date

    public init?(rawValue: String) {
        guard let date = BitwardenJSON.parseISO8601Date(rawValue) else { return nil }
        self.rawValue = rawValue
        self.date = date
    }

    /// Only for locally generated values, never for copying a server response.
    public init(date: Date) {
        self.rawValue = BitwardenJSON.formatISO8601Date(date)
        self.date = date
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        guard let revision = Self(rawValue: try container.decode(String.self)) else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Invalid revision timestamp")
        }
        self = revision
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }

    /// Compare integral seconds in UTC and decimal digits independently. Parsing the
    /// fraction into a Date first can collapse distinct revisions or cross a second.
    public func compare(to other: Self) -> ComparisonResult {
        if rawValue == other.rawValue { return .orderedSame }
        let lhs = Self.orderingKey(rawValue)
        let rhs = Self.orderingKey(other.rawValue)
        if lhs == rhs { return .orderedSame }
        return lhs < rhs ? .orderedAscending : .orderedDescending
    }

    /// A variable-width UTC fraction sorts by its digits only if there is no
    /// trailing zone character. Never send this derived ordering key to a server.
    package static func orderingKey(_ raw: String) -> String {
        if raw.hasSuffix("Z"), raw.utf8.count >= 20 {
            var key = raw.dropLast()
            if key.contains(".") {
                while key.last == "0" { key.removeLast() }
                if key.last == "." { key.removeLast() }
            }
            return String(key)
        }
        guard let revision = Self(rawValue: raw) else { return raw }
        let (whole, digits) = revision.components
        let prefix = Date.ISO8601FormatStyle(includingFractionalSeconds: false).format(whole).dropLast()
        return digits.isEmpty ? String(prefix) : "\(prefix).\(digits)"
    }

    private var components: (seconds: Date, fraction: Substring) {
        guard let dot = rawValue.firstIndex(of: ".") else { return (date, "") }
        var digits = rawValue[rawValue.index(after: dot)...].prefix { $0.isASCII && $0.isNumber }
        let whole = String(rawValue[..<dot] + rawValue[digits.endIndex...])
        while digits.last == "0" { digits.removeLast() }
        return (BitwardenJSON.parseISO8601Date(whole) ?? date, digits)
    }
}
