import Foundation

/// Alias for `CBOR` values used by tagged CBOR APIs.
public typealias CBORValue = CBOR

/// A CBOR value supporting RFC 8949 core deterministic encoding and decoding
/// across major types 0...7 (integers, byte/text strings, arrays, maps,
/// semantic tags, booleans, null, undefined, and IEEE 754 floats).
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
    /// Major type 6: semantic tag wrapping a tagged CBOR value.
    indirect case tagged(UInt64, CBOR)
    /// Major type 7 (simple values 20 and 21): boolean.
    case bool(Bool)
    /// Major type 7 (simple value 22): null.
    case null
    /// Major type 7 (simple value 23): undefined.
    case undefined
    /// Major type 7 (additional info 25, 26, 27): IEEE 754 floating-point number (float16 / float32 / float64).
    case float(Double)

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

    /// Creates a CBOR floating-point value from a 32-bit `Float`.
    public static func float32(_ value: Float) -> CBOR {
        .float(Double(value))
    }

    /// Creates a CBOR floating-point value from a 64-bit `Double`.
    public static func float64(_ value: Double) -> CBOR {
        .float(value)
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

    /// Returns `true` if this item is `.null`.
    public var isNull: Bool {
        if case .null = self { return true }
        return false
    }

    /// Returns `true` if this item is `.undefined`.
    public var isUndefined: Bool {
        if case .undefined = self { return true }
        return false
    }

    /// Returns the `Double` value if this item is `.float`.
    public var doubleValue: Double? {
        guard case .float(let value) = self else { return nil }
        return value
    }

    /// Returns `(tag, value)` if this item is `.tagged`.
    public var taggedValue: (tag: UInt64, value: CBOR)? {
        guard case .tagged(let tag, let value) = self else { return nil }
        return (tag, value)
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

        case .tagged(let tag, let inner):
            Self.encodeHead(majorType: 6, argument: tag, into: &output)
            inner.encode(into: &output)

        case .bool(let value):
            output.append(value ? 0xF5 : 0xF4)

        case .null:
            output.append(0xF6)

        case .undefined:
            output.append(0xF7)

        case .float(let value):
            Self.encodeFloat(value, into: &output)
        }
    }

    private static func encodeFloat(_ value: Double, into output: inout Data) {
        if let f16Bits = encodeFloat16Exact(value) {
            output.append(0xF9)
            var be = f16Bits.bigEndian
            withUnsafeBytes(of: &be) { output.append(contentsOf: $0) }
            return
        }
        let f32 = Float(value)
        if Double(f32) == value && f32.sign == value.sign {
            output.append(0xFA)
            var be = f32.bitPattern.bigEndian
            withUnsafeBytes(of: &be) { output.append(contentsOf: $0) }
            return
        }
        output.append(0xFB)
        var be = value.bitPattern.bigEndian
        withUnsafeBytes(of: &be) { output.append(contentsOf: $0) }
    }

    /// Bit-exact IEEE 754 binary16 (float16) to binary64 (`Double`) conversion.
    private static func decodeFloat16(_ bits: UInt16) -> Double {
        let signBit = UInt64(bits >> 15) << 63
        let exponent = UInt64((bits >> 10) & 0x1F)
        let mantissa = UInt64(bits & 0x03FF)

        if exponent == 0 {
            if mantissa == 0 {
                return Double(bitPattern: signBit)
            }
            var normalizedMantissa = mantissa
            var exp = -14
            while (normalizedMantissa & 0x0400) == 0 {
                normalizedMantissa <<= 1
                exp -= 1
            }
            let doubleExp = UInt64(exp + 1023) << 52
            let doubleMant = (normalizedMantissa & 0x03FF) << 42
            return Double(bitPattern: signBit | doubleExp | doubleMant)
        }

        if exponent == 0x1F {
            if mantissa == 0 {
                return Double(bitPattern: signBit | (0x7FF << 52))
            }
            return Double(bitPattern: signBit | (0x7FF << 52) | (mantissa << 42))
        }

        let doubleExp = (exponent + (1023 - 15)) << 52
        let doubleMant = mantissa << 42
        return Double(bitPattern: signBit | doubleExp | doubleMant)
    }

    /// Returns the exact IEEE 754 binary16 bit pattern if `value` is losslessly representable
    /// in float16 (or canonical quiet NaN `0x7E00` per RFC 8949 Section 4.2.1).
    private static func encodeFloat16Exact(_ value: Double) -> UInt16? {
        if value.isNaN {
            return 0x7E00
        }
        let bits = value.bitPattern
        let sign = UInt16((bits >> 63) & 0x01) << 15
        let exp = Int((bits >> 52) & 0x7FF)
        let mant = bits & 0x000F_FFFF_FFFF_FFFF

        if exp == 0x7FF {
            // Infinity (NaN already handled above).
            return sign | 0x7C00
        }
        if exp == 0 && mant == 0 {
            return sign
        }

        let unbiased = exp - 1023
        if unbiased >= -14 && unbiased <= 15 {
            guard (mant & ((UInt64(1) << 42) - 1)) == 0 else { return nil }
            let f16Exp = UInt16(unbiased + 15) << 10
            let f16Mant = UInt16(mant >> 42)
            return sign | f16Exp | f16Mant
        }
        if unbiased >= -24 && unbiased <= -15 {
            let shift = (-14 - unbiased) + 42
            let fullSignificand = (UInt64(1) << 52) | mant
            guard (fullSignificand & ((UInt64(1) << shift) - 1)) == 0 else { return nil }
            return sign | UInt16(fullSignificand >> shift)
        }
        return nil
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

    // MARK: - Decoding

    /// Decodes a single complete CBOR value from `data`.
    ///
    /// Rejects trailing bytes, duplicate map keys, indefinite-length items,
    /// invalid UTF-8 strings, and nesting deeper than 64 levels. When
    /// `strictCanonical` is `true`, also enforces RFC 8949 core deterministic
    /// encoding (minimal integer/length widths and strictly sorted map keys).
    public static func decode(_ data: Data, strictCanonical: Bool = false) throws -> CBOR {
        let (value, bytesRead) = try decodePrefix(data, strictCanonical: strictCanonical)
        guard bytesRead == data.count else {
            throw Fido2Error.cborTrailingBytes
        }
        return value
    }

    /// Decodes a single CBOR value from the start of `data` and returns both
    /// the decoded value and the number of bytes consumed.
    public static func decodePrefix(
        _ data: Data,
        strictCanonical: Bool = false
    ) throws -> (value: CBOR, bytesRead: Int) {
        var decoder = Decoder(bytes: Array(data), strictCanonical: strictCanonical)
        let value = try decoder.decodeItem(depth: 0)
        return (value, decoder.offset)
    }

    private struct Decoder {
        static let maxDepth = 64

        let bytes: [UInt8]
        let strictCanonical: Bool
        var offset: Int = 0

        var remaining: Int {
            bytes.count - offset
        }

        mutating func decodeItem(depth: Int) throws -> CBOR {
            guard depth <= Self.maxDepth else {
                throw Fido2Error.cborDepthLimitExceeded
            }
            let initialByte = try readByte()
            let majorType = initialByte >> 5
            let additionalInfo = initialByte & 0x1F

            switch majorType {
            case 0:
                let value = try readArgument(additionalInfo: additionalInfo)
                return .unsigned(value)

            case 1:
                let value = try readArgument(additionalInfo: additionalInfo)
                return .negative(value)

            case 2:
                let length = try readLength(additionalInfo: additionalInfo)
                let slice = try readSlice(count: length)
                return .bytes(Data(slice))

            case 3:
                let length = try readLength(additionalInfo: additionalInfo)
                let slice = try readSlice(count: length)
                guard let string = String(validating: slice, as: UTF8.self) else {
                    throw Fido2Error.cborInvalidUTF8
                }
                return .text(string)

            case 4:
                let count = try readLength(additionalInfo: additionalInfo)
                guard count <= remaining else {
                    throw Fido2Error.cborUnexpectedEndOfInput
                }
                var elements: [CBOR] = []
                elements.reserveCapacity(count)
                for _ in 0..<count {
                    elements.append(try decodeItem(depth: depth + 1))
                }
                return .array(elements)

            case 5:
                let count = try readLength(additionalInfo: additionalInfo)
                guard count <= remaining / 2 else {
                    throw Fido2Error.cborUnexpectedEndOfInput
                }
                var entries: [CBOR: CBOR] = Dictionary(minimumCapacity: count)
                var previousKeyBytes: ArraySlice<UInt8>?
                for _ in 0..<count {
                    let keyStart = offset
                    let key = try decodeItem(depth: depth + 1)
                    let keyBytes = bytes[keyStart..<offset]

                    if let previous = previousKeyBytes {
                        if previous.elementsEqual(keyBytes) {
                            throw Fido2Error.cborDuplicateMapKey
                        }
                        if strictCanonical && !previous.lexicographicallyPrecedes(keyBytes) {
                            throw Fido2Error.cborNonCanonicalEncoding
                        }
                    }
                    previousKeyBytes = keyBytes

                    guard entries[key] == nil else {
                        throw Fido2Error.cborDuplicateMapKey
                    }
                    let value = try decodeItem(depth: depth + 1)
                    entries[key] = value
                }
                return .map(entries)

            case 6:
                let tag = try readArgument(additionalInfo: additionalInfo)
                let content = try decodeItem(depth: depth + 1)
                return .tagged(tag, content)

            case 7:
                switch additionalInfo {
                case 20:
                    return .bool(false)
                case 21:
                    return .bool(true)
                case 22:
                    return .null
                case 23:
                    return .undefined
                case 25:
                    let slice = try readSlice(count: 2)
                    var bits: UInt16 = 0
                    for byte in slice {
                        bits = (bits << 8) | UInt16(byte)
                    }
                    let value = CBOR.decodeFloat16(bits)
                    if strictCanonical && value.isNaN && bits != 0x7E00 {
                        throw Fido2Error.cborNonCanonicalEncoding
                    }
                    return .float(value)
                case 26:
                    let slice = try readSlice(count: 4)
                    var bits: UInt32 = 0
                    for byte in slice {
                        bits = (bits << 8) | UInt32(byte)
                    }
                    let value = Double(Float(bitPattern: bits))
                    if strictCanonical && CBOR.encodeFloat16Exact(value) != nil {
                        throw Fido2Error.cborNonCanonicalEncoding
                    }
                    return .float(value)
                case 27:
                    let slice = try readSlice(count: 8)
                    var bits: UInt64 = 0
                    for byte in slice {
                        bits = (bits << 8) | UInt64(byte)
                    }
                    let value = Double(bitPattern: bits)
                    if strictCanonical {
                        if CBOR.encodeFloat16Exact(value) != nil {
                            throw Fido2Error.cborNonCanonicalEncoding
                        }
                        let f32 = Float(value)
                        if Double(f32) == value && f32.sign == value.sign {
                            throw Fido2Error.cborNonCanonicalEncoding
                        }
                    }
                    return .float(value)
                default:
                    throw Fido2Error.cborUnsupportedAdditionalInfo(additionalInfo)
                }

            default:
                throw Fido2Error.cborUnsupportedMajorType(majorType)
            }
        }

        private mutating func readByte() throws -> UInt8 {
            guard offset < bytes.count else {
                throw Fido2Error.cborUnexpectedEndOfInput
            }
            let byte = bytes[offset]
            offset += 1
            return byte
        }

        private mutating func readSlice(count: Int) throws -> ArraySlice<UInt8> {
            guard count >= 0, count <= remaining else {
                throw Fido2Error.cborUnexpectedEndOfInput
            }
            let end = offset + count
            let slice = bytes[offset..<end]
            offset = end
            return slice
        }

        private mutating func readLength(additionalInfo: UInt8) throws -> Int {
            let arg = try readArgument(additionalInfo: additionalInfo)
            guard let length = Int(exactly: arg) else {
                throw Fido2Error.cborIntegerOverflow
            }
            return length
        }

        private mutating func readArgument(additionalInfo: UInt8) throws -> UInt64 {
            switch additionalInfo {
            case 0..<24:
                return UInt64(additionalInfo)

            case 24:
                let value = UInt64(try readByte())
                if strictCanonical && value < 24 {
                    throw Fido2Error.cborNonCanonicalEncoding
                }
                return value

            case 25:
                let slice = try readSlice(count: 2)
                var value: UInt64 = 0
                for byte in slice {
                    value = (value << 8) | UInt64(byte)
                }
                if strictCanonical && value <= UInt64(UInt8.max) {
                    throw Fido2Error.cborNonCanonicalEncoding
                }
                return value

            case 26:
                let slice = try readSlice(count: 4)
                var value: UInt64 = 0
                for byte in slice {
                    value = (value << 8) | UInt64(byte)
                }
                if strictCanonical && value <= UInt64(UInt16.max) {
                    throw Fido2Error.cborNonCanonicalEncoding
                }
                return value

            case 27:
                let slice = try readSlice(count: 8)
                var value: UInt64 = 0
                for byte in slice {
                    value = (value << 8) | UInt64(byte)
                }
                if strictCanonical && value <= UInt64(UInt32.max) {
                    throw Fido2Error.cborNonCanonicalEncoding
                }
                return value

            default:
                throw Fido2Error.cborUnsupportedAdditionalInfo(additionalInfo)
            }
        }
    }
}
