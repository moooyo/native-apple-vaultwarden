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
                    debugDescription: "Invalid ISO-8601 date: \(LogRedaction.redact(raw))"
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
        if let fast = parseFastUTCISO8601(raw) {
            return fast
        }
        if raw.utf8.contains(0x2E) {
            if let date = try? iso8601WithFractional.parse(raw) {
                return date
            }
            if let normalized = normalizeFractionalSeconds(raw),
               let date = try? iso8601WithFractional.parse(normalized) {
                return date
            }
            return nil
        }
        return try? iso8601WithoutFractional.parse(raw)
    }

    /// Zero-allocation parser for canonical UTC ISO-8601 timestamps (`YYYY-MM-DDTHH:MM:SS[.f{1,9}]Z`).
    /// Returns `nil` for non-UTC offsets so callers fall back to Foundation's `ISO8601FormatStyle`.
    private static func parseFastUTCISO8601(_ raw: String) -> Date? {
        var copy = raw
        return copy.withUTF8 { buf -> Date? in
            let count = buf.count
            guard count >= 20 else { return nil }
            guard buf[4] == 0x2D, buf[7] == 0x2D,
                  (buf[10] == 0x54 || buf[10] == 0x74),
                  buf[13] == 0x3A, buf[16] == 0x3A else {
                return nil
            }
            let last = buf[count - 1]
            guard last == 0x5A || last == 0x7A else { return nil }

            func digits2(_ offset: Int) -> Int? {
                let d0 = buf[offset] &- 0x30
                let d1 = buf[offset + 1] &- 0x30
                guard d0 <= 9, d1 <= 9 else { return nil }
                return Int(d0) * 10 + Int(d1)
            }

            guard let yHi = digits2(0), let yLo = digits2(2),
                  let month = digits2(5), (1...12).contains(month),
                  let day = digits2(8), day >= 1,
                  let hour = digits2(11), hour <= 23,
                  let minute = digits2(14), minute <= 59,
                  let second = digits2(17), second <= 59 else {
                return nil
            }
            let year = yHi * 100 + yLo
            let isLeap = (year % 4 == 0) && ((year % 100 != 0) || (year % 400 == 0))
            let maxDay: Int
            switch month {
            case 1, 3, 5, 7, 8, 10, 12: maxDay = 31
            case 4, 6, 9, 11: maxDay = 30
            case 2: maxDay = isLeap ? 29 : 28
            default: return nil
            }
            guard day <= maxDay else { return nil }

            var fractionalSeconds = 0.0
            if count > 20 {
                guard buf[19] == 0x2E else { return nil }
                let fracStart = 20
                let fracEnd = count - 1
                let fracLen = fracEnd - fracStart
                guard fracLen >= 1, fracLen <= 9 else { return nil }
                var nanos: UInt64 = 0
                var scale: UInt64 = 100_000_000
                for i in fracStart..<fracEnd {
                    let d = buf[i] &- 0x30
                    guard d <= 9 else { return nil }
                    nanos += UInt64(d) * scale
                    scale /= 10
                }
                fractionalSeconds = Double(nanos) / 1_000_000_000.0
            }

            // Civil date to days since 1970-01-01 (Howard Hinnant's algorithm).
            let y = Int64(month <= 2 ? year - 1 : year)
            let era = (y >= 0 ? y : y - 399) / 400
            let yoe = y - era * 400
            let mAdj = Int64(month > 2 ? month - 3 : month + 9)
            let doy = (153 * mAdj + 2) / 5 + Int64(day) - 1
            let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
            let days = era * 146_097 + doe - 719_468

            let wholeSeconds = days * 86_400 + Int64(hour) * 3_600 + Int64(minute) * 60 + Int64(second)
            return Date(timeIntervalSince1970: Double(wholeSeconds) + fractionalSeconds)
        }
    }

    /// Converts leading PascalCase prefixes to camelCase while leaving snake_case and
    /// already-camelCase keys untouched.
    static func foldPascalToCamel(_ key: String) -> String {
        guard let first = key.utf8.first, first >= 0x41, first <= 0x5A else {
            return key
        }
        if key == "RPID" {
            return "rpId"
        }

        var copy = key
        return copy.withUTF8 { src in
            let count = src.count
            var upperRunEnd = 0
            while upperRunEnd < count, src[upperRunEnd] >= 0x41, src[upperRunEnd] <= 0x5A {
                upperRunEnd += 1
            }

            let lowerCount: Int
            if upperRunEnd == count {
                lowerCount = count
            } else if upperRunEnd == 1 {
                lowerCount = 1
            } else if upperRunEnd == count - 1, src[upperRunEnd] == 0x73 { // trailing 's' (e.g. "URIs" -> "uris")
                lowerCount = upperRunEnd
            } else {
                let nextByte = src[upperRunEnd]
                lowerCount = (nextByte >= 0x61 && nextByte <= 0x7A) ? (upperRunEnd - 1) : upperRunEnd
            }

            return String(unsafeUninitializedCapacity: count) { dst in
                for i in 0..<lowerCount {
                    dst[i] = src[i] | 0x20
                }
                for i in lowerCount..<count {
                    dst[i] = src[i]
                }
                return count
            }
        }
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
            self.error = LogRedaction.redact(String(describing: error))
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
