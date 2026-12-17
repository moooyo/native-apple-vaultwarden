import Foundation

/// Preserves exact server revision spelling on the wire alongside its parsed `Date`.
public struct RevisionTimestamp: Codable, Sendable, Equatable {
    public let rawValue: String
    public let date: Date

    public init?(rawValue: String) {
        guard let date = BitwardenJSON.parseISO8601Date(rawValue) else { return nil }
        self.rawValue = rawValue
        self.date = date
    }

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
}
