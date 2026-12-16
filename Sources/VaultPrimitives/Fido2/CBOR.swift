import Foundation

/// A CBOR value supporting RFC 8949 core deterministic encoding and decoding
/// for WebAuthn / COSE types (integers, byte/text strings, arrays, maps, and booleans).
public enum CBOR: Sendable, Equatable, Hashable {
    /// Major type 0: unsigned integer (`0 ... 2^64 - 1`).
    case unsigned(UInt64)
    /// Major type 1: negative integer representing `-1 - value` (`-1 ... -2^64`).
    case negative(UInt64)
    /// Major type 2: byte string.
    case bytes(Data)
    /// Major type 3: UTF-8 text string.
    case text(String)
    /// Major type 4: array of CBOR items.
    case array([CBOR])
    /// Major type 5: map of CBOR key-value pairs.
    case map([CBOR: CBOR])
    /// Major type 7 (simple values 20 and 21): boolean.
    case bool(Bool)

    // MARK: - Convenience Constructors

    /// Creates a CBOR integer (major type 0 for non-negative, major type 1 for negative).
    public static func int(_ value: Int) -> CBOR {
        int64(Int64(value))
    }

    /// Creates a CBOR integer from an `Int64`.
    public static func int64(_ value: Int64) -> CBOR {
        if value >= 0 {
            return .unsigned(UInt64(value))
        }
        return .negative(UInt64(bitPattern: ~value))
    }

    // MARK: - Convenience Accessors

    /// Returns the integer value if this item fits in a signed `Int`.
    public var intValue: Int? {
        switch self {
        case .unsigned(let value):
            return Int(exactly: value)
        case .negative(let value):
            guard let signed = Int(exactly: value) else { return nil }
            return ~signed
        default:
            return nil
        }
    }

    /// Returns the unsigned 64-bit integer value if this item is `.unsigned`.
    public var uint64Value: UInt64? {
        guard case .unsigned(let value) = self else { return nil }
        return value
    }

    /// Returns the byte string payload if this item is `.bytes`.
    public var bytesValue: Data? {
        guard case .bytes(let data) = self else { return nil }
        return data
    }

    /// Returns the text string payload if this item is `.text`.
    public var textValue: String? {
        guard case .text(let string) = self else { return nil }
        return string
    }

    /// Returns the boolean value if this item is `.bool`.
    public var boolValue: Bool? {
        guard case .bool(let value) = self else { return nil }
        return value
    }

    /// Returns the elements if this item is `.array`.
    public var arrayValue: [CBOR]? {
        guard case .array(let elements) = self else { return nil }
        return elements
    }

    /// Returns the dictionary if this item is `.map`.
    public var mapValue: [CBOR: CBOR]? {
        guard case .map(let entries) = self else { return nil }
        return entries
    }

    /// Looks up a key if this item is `.map`.
    public subscript(_ key: CBOR) -> CBOR? {
        guard case .map(let entries) = self else { return nil }
        return entries[key]
    }

    /// Looks up a UTF-8 text key if this item is `.map`.
    public subscript(_ key: String) -> CBOR? {
        self[.text(key)]
    }

    /// Looks up an integer key if this item is `.map`.
    public subscript(_ key: Int) -> CBOR? {
        self[.int(key)]
    }

    // MARK: - Deterministic Encoding (RFC 8949 Section 4.2.1)

    /// Encodes this value using RFC 8949 core deterministic encoding.
    ///
    /// Integers and lengths use the shortest possible representation, definite
    /// lengths are always used, and map keys are sorted in bytewise
    /// lexicographic order of their deterministic encodings.
    public func encoded() -> Data {
        var output = Data()
        encode(into: &output)
        return output
    }

    private func encode(into output: inout Data) {
        switch self {
        case .unsigned(let value):
            Self.encodeHead(majorType: 0, argument: value, into: &output)

        case .negative(let value):
            Self.encodeHead(majorType: 1, argument: value, into: &output)

        case .bytes(let data):
            Self.encodeHead(majorType: 2, argument: UInt64(data.count), into: &output)
            output.append(data)

        case .text(let string):
            let utf8 = Data(string.utf8)
            Self.encodeHead(majorType: 3, argument: UInt64(utf8.count), into: &output)
            output.append(utf8)

        case .array(let elements):
            Self.encodeHead(majorType: 4, argument: UInt64(elements.count), into: &output)
            for element in elements {
                element.encode(into: &output)
            }

        case .map(let entries):
            Self.encodeHead(majorType: 5, argument: UInt64(entries.count), into: &output)
            let sorted = entries
                .map { (encodedKey: $0.key.encoded(), value: $0.value) }
                .sorted { $0.encodedKey.lexicographicallyPrecedes($1.encodedKey) }
            for entry in sorted {
                output.append(entry.encodedKey)
                entry.value.encode(into: &output)
            }

        case .bool(let value):
            output.append(value ? 0xF5 : 0xF4)
        }
    }

    private static func encodeHead(majorType: UInt8, argument: UInt64, into output: inout Data) {
        let prefix = majorType << 5
        if argument < 24 {
            output.append(prefix | UInt8(argument))
        } else if argument <= UInt64(UInt8.max) {
            output.append(prefix | 24)
            output.append(UInt8(argument))
        } else if argument <= UInt64(UInt16.max) {
            output.append(prefix | 25)
            var bigEndian = UInt16(argument).bigEndian
            withUnsafeBytes(of: &bigEndian) { output.append(contentsOf: $0) }
        } else if argument <= UInt64(UInt32.max) {
            output.append(prefix | 26)
            var bigEndian = UInt32(argument).bigEndian
            withUnsafeBytes(of: &bigEndian) { output.append(contentsOf: $0) }
        } else {
            output.append(prefix | 27)
            var bigEndian = argument.bigEndian
            withUnsafeBytes(of: &bigEndian) { output.append(contentsOf: $0) }
        }
    }
}
