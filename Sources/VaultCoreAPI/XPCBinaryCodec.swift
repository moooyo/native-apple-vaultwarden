import Foundation

/// Errors thrown by `XPCBinaryCodec` on malformed, hostile, or incompatible binary wire frames.
public enum XPCBinaryCodecError: Error, Equatable, Sendable, LocalizedError {
    case invalidMagic
    case unsupportedVersion(UInt8)
    case unexpectedEndOfData
    case unknownTag(UInt8)
    case malformedVarint
    case invalidUTF8
    case invalidURL
    case maxDepthExceeded(Int)
    case containerTooLarge(Int)
    case trailingBytes(Int)
    case integerOutOfRange
    case typeMismatch(expected: String, actual: String)

    public var errorDescription: String? {
        switch self {
        case .invalidMagic:
            return "Invalid XPC binary frame header magic."
        case .unsupportedVersion(let version):
            return "Unsupported XPC binary format version \(version)."
        case .unexpectedEndOfData:
            return "Unexpected end of XPC binary payload."
        case .unknownTag(let tag):
            return "Unknown XPC binary value tag 0x\(String(tag, radix: 16))."
        case .malformedVarint:
            return "Malformed LEB128 varint in XPC binary payload."
        case .invalidUTF8:
            return "Invalid UTF-8 byte sequence in XPC binary payload."
        case .invalidURL:
            return "Invalid URL string in XPC binary payload."
        case .maxDepthExceeded(let limit):
            return "XPC binary payload exceeded maximum nesting depth of \(limit)."
        case .containerTooLarge(let count):
            return "XPC binary container item count \(count) exceeds safety bounds."
        case .trailingBytes(let remaining):
            return "XPC binary payload contained \(remaining) unexpected trailing byte(s)."
        case .integerOutOfRange:
            return "Integer value out of range for target type."
        case .typeMismatch(let expected, let actual):
            return "XPC binary type mismatch: expected \(expected), found \(actual)."
        }
    }
}

/// Zero-dependency, deterministic, compact binary `Codable` encoder and decoder for XPC payloads.
///
/// Wire layout:
/// - Header: 4-byte ASCII magic `"OVXB"` (`0x4F 0x56 0x58 0x42`) + 1-byte version (`0x01`).
/// - Body: a single tag-prefixed value with LEB128/ZigZag varints, raw length-prefixed UTF-8 strings
///   and `Data` blobs (eliminating JSON Base64 overhead), IEEE-754 little-endian floats/doubles,
///   raw 8-byte millisecond `Date` values, raw 16-byte `UUID` values, and sorted keyed containers.
public enum XPCBinaryCodec {
    public static let magic: [UInt8] = [0x4F, 0x56, 0x58, 0x42] // "OVXB"
    public static let formatVersion: UInt8 = 1
    public static let maximumDepth: Int = 64
    public static let maximumContainerElements: Int = 1_000_000

    private enum Tag: UInt8 {
        case null = 0x00
        case boolFalse = 0x01
        case boolTrue = 0x02
        case int64 = 0x03
        case uint64 = 0x04
        case float32 = 0x05
        case float64 = 0x06
        case string = 0x07
        case bytes = 0x08
        case date = 0x09
        case uuid = 0x0A
        case url = 0x0B
        case array = 0x0C
        case keyed = 0x0D
    }

    public static func encode<T: Encodable>(_ value: T) throws -> Data {
        let rootNode = BinaryNode(.null)
        let encoder = BinaryEncoderImpl(node: rootNode, codingPath: [])
        try encoder.encodeRoot(value)

        var output = Data()
        output.reserveCapacity(64)
        output.append(contentsOf: magic)
        output.append(formatVersion)
        try serializeNode(rootNode, into: &output, depth: 0)
        return output
    }

    public static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        let decodedRoot: DecodedValue = try data.withUnsafeBytes { rawBuffer in
            var reader = BinaryReader(buffer: rawBuffer)
            try reader.readHeader()
            let root = try reader.readValue(depth: 0)
            if reader.remaining > 0 {
                throw XPCBinaryCodecError.trailingBytes(reader.remaining)
            }
            return root
        }
        return try decodeValue(type, from: decodedRoot, codingPath: [])
    }

    // MARK: - Varint & ZigZag Helpers

    private static func zigZagEncode(_ value: Int64) -> UInt64 {
        UInt64(bitPattern: (value &<< 1) ^ (value >> 63))
    }

    private static func zigZagDecode(_ value: UInt64) -> Int64 {
        Int64(bitPattern: (value >> 1) ^ (0 &- (value & 1)))
    }

    private static func appendVarint(_ value: UInt64, to output: inout Data) {
        var remaining = value
        while remaining >= 0x80 {
            output.append(UInt8((remaining & 0x7F) | 0x80))
            remaining >>= 7
        }
        output.append(UInt8(remaining))
    }

    private static func appendLittleEndian(_ value: UInt32, to output: inout Data) {
        output.append(UInt8(truncatingIfNeeded: value))
        output.append(UInt8(truncatingIfNeeded: value >> 8))
        output.append(UInt8(truncatingIfNeeded: value >> 16))
        output.append(UInt8(truncatingIfNeeded: value >> 24))
    }

    private static func appendLittleEndian(_ value: UInt64, to output: inout Data) {
        output.append(UInt8(truncatingIfNeeded: value))
        output.append(UInt8(truncatingIfNeeded: value >> 8))
        output.append(UInt8(truncatingIfNeeded: value >> 16))
        output.append(UInt8(truncatingIfNeeded: value >> 24))
        output.append(UInt8(truncatingIfNeeded: value >> 32))
        output.append(UInt8(truncatingIfNeeded: value >> 40))
        output.append(UInt8(truncatingIfNeeded: value >> 48))
        output.append(UInt8(truncatingIfNeeded: value >> 56))
    }

    private static func appendStringBytes(_ string: String, to output: inout Data) {
        let utf8 = string.utf8
        appendVarint(UInt64(utf8.count), to: &output)
        output.append(contentsOf: utf8)
    }

    private static func serializeNode(_ node: BinaryNode, into output: inout Data, depth: Int) throws {
        guard depth <= maximumDepth else {
            throw XPCBinaryCodecError.maxDepthExceeded(maximumDepth)
        }

        switch node.storage {
        case .null:
            output.append(Tag.null.rawValue)

        case .bool(let flag):
            output.append(flag ? Tag.boolTrue.rawValue : Tag.boolFalse.rawValue)

        case .int64(let value):
            output.append(Tag.int64.rawValue)
            appendVarint(zigZagEncode(value), to: &output)

        case .uint64(let value):
            output.append(Tag.uint64.rawValue)
            appendVarint(value, to: &output)

        case .float32(let value):
            output.append(Tag.float32.rawValue)
            appendLittleEndian(value.bitPattern, to: &output)

        case .float64(let value):
            output.append(Tag.float64.rawValue)
            appendLittleEndian(value.bitPattern, to: &output)

        case .string(let value):
            output.append(Tag.string.rawValue)
            appendStringBytes(value, to: &output)

        case .bytes(let data):
            output.append(Tag.bytes.rawValue)
            appendVarint(UInt64(data.count), to: &output)
            output.append(data)

        case .date(let milliseconds):
            output.append(Tag.date.rawValue)
            appendLittleEndian(milliseconds.bitPattern, to: &output)

        case .uuid(let uuid):
            output.append(Tag.uuid.rawValue)
            withUnsafeBytes(of: uuid.uuid) { raw in
                output.append(contentsOf: raw)
            }

        case .url(let absoluteString):
            output.append(Tag.url.rawValue)
            appendStringBytes(absoluteString, to: &output)

        case .array(let elements):
            output.append(Tag.array.rawValue)
            appendVarint(UInt64(elements.count), to: &output)
            for element in elements {
                try serializeNode(element, into: &output, depth: depth + 1)
            }

        case .keyed(let dictionary):
            output.append(Tag.keyed.rawValue)
            appendVarint(UInt64(dictionary.count), to: &output)
            // Sort keys deterministically by UTF-8 lexicographical order.
            let sortedEntries = dictionary.sorted { lhs, rhs in
                lhs.key.utf8.lexicographicallyPrecedes(rhs.key.utf8)
            }
            for (key, child) in sortedEntries {
                appendStringBytes(key, to: &output)
                try serializeNode(child, into: &output, depth: depth + 1)
            }
        }
    }

    // MARK: - Defensive Binary Reader

    private struct BinaryReader {
        private let buffer: UnsafeRawBufferPointer
        private var offset: Int = 0

        init(buffer: UnsafeRawBufferPointer) {
            self.buffer = buffer
        }

        var remaining: Int {
            buffer.count - offset
        }

        mutating func readHeader() throws {
            guard remaining >= 5 else {
                throw XPCBinaryCodecError.invalidMagic
            }
            for index in 0..<4 {
                if buffer[offset + index] != XPCBinaryCodec.magic[index] {
                    throw XPCBinaryCodecError.invalidMagic
                }
            }
            let version = buffer[offset + 4]
            guard version == XPCBinaryCodec.formatVersion else {
                throw XPCBinaryCodecError.unsupportedVersion(version)
            }
            offset += 5
        }

        mutating func readByte() throws -> UInt8 {
            guard offset < buffer.count else {
                throw XPCBinaryCodecError.unexpectedEndOfData
            }
            let byte = buffer[offset]
            offset += 1
            return byte
        }

        mutating func readVarint() throws -> UInt64 {
            var result: UInt64 = 0
            var shift: UInt64 = 0
            while true {
                let byte = try readByte()
                if shift == 63 && byte > 0x01 {
                    throw XPCBinaryCodecError.malformedVarint
                }
                result |= UInt64(byte & 0x7F) << shift
                if (byte & 0x80) == 0 {
                    return result
                }
                shift += 7
                if shift > 63 {
                    throw XPCBinaryCodecError.malformedVarint
                }
            }
        }

        mutating func readCount(minimumBytesPerItem: Int) throws -> Int {
            let rawCount = try readVarint()
            guard rawCount <= UInt64(XPCBinaryCodec.maximumContainerElements),
                  let count = Int(exactly: rawCount) else {
                throw XPCBinaryCodecError.containerTooLarge(Int(min(rawCount, UInt64(Int.max))))
            }
            if minimumBytesPerItem > 0 {
                let maxPossible = remaining / minimumBytesPerItem
                guard count <= maxPossible else {
                    throw XPCBinaryCodecError.unexpectedEndOfData
                }
            }
            return count
        }

        mutating func readUInt32LE() throws -> UInt32 {
            guard remaining >= 4 else {
                throw XPCBinaryCodecError.unexpectedEndOfData
            }
            let b0 = UInt32(buffer[offset])
            let b1 = UInt32(buffer[offset + 1]) << 8
            let b2 = UInt32(buffer[offset + 2]) << 16
            let b3 = UInt32(buffer[offset + 3]) << 24
            offset += 4
            return b0 | b1 | b2 | b3
        }

        mutating func readUInt64LE() throws -> UInt64 {
            guard remaining >= 8 else {
                throw XPCBinaryCodecError.unexpectedEndOfData
            }
            let b0 = UInt64(buffer[offset])
            let b1 = UInt64(buffer[offset + 1]) << 8
            let b2 = UInt64(buffer[offset + 2]) << 16
            let b3 = UInt64(buffer[offset + 3]) << 24
            let b4 = UInt64(buffer[offset + 4]) << 32
            let b5 = UInt64(buffer[offset + 5]) << 40
            let b6 = UInt64(buffer[offset + 6]) << 48
            let b7 = UInt64(buffer[offset + 7]) << 56
            offset += 8
            return b0 | b1 | b2 | b3 | b4 | b5 | b6 | b7
        }

        mutating func readExactBytes(_ length: Int) throws -> Data {
            guard length >= 0, length <= remaining else {
                throw XPCBinaryCodecError.unexpectedEndOfData
            }
            if length == 0 {
                return Data()
            }
            guard let base = buffer.baseAddress else {
                throw XPCBinaryCodecError.unexpectedEndOfData
            }
            let data = Data(bytes: base.advanced(by: offset), count: length)
            offset += length
            return data
        }

        mutating func readLengthPrefixedBytes() throws -> Data {
            let rawLength = try readVarint()
            guard let length = Int(exactly: rawLength), length <= remaining else {
                throw XPCBinaryCodecError.unexpectedEndOfData
            }
            return try readExactBytes(length)
        }

        mutating func readUTF8String() throws -> String {
            let rawLength = try readVarint()
            guard let length = Int(exactly: rawLength), length <= remaining else {
                throw XPCBinaryCodecError.unexpectedEndOfData
            }
            if length == 0 {
                return ""
            }
            let slice = UnsafeRawBufferPointer(rebasing: buffer[offset..<(offset + length)])
            offset += length
            guard let string = String(bytes: slice, encoding: .utf8) else {
                throw XPCBinaryCodecError.invalidUTF8
            }
            return string
        }

        mutating func readValue(depth: Int) throws -> DecodedValue {
            guard depth <= XPCBinaryCodec.maximumDepth else {
                throw XPCBinaryCodecError.maxDepthExceeded(XPCBinaryCodec.maximumDepth)
            }

            let rawTag = try readByte()
            guard let tag = Tag(rawValue: rawTag) else {
                throw XPCBinaryCodecError.unknownTag(rawTag)
            }

            switch tag {
            case .null:
                return .null

            case .boolFalse:
                return .bool(false)

            case .boolTrue:
                return .bool(true)

            case .int64:
                let zigZag = try readVarint()
                return .int64(XPCBinaryCodec.zigZagDecode(zigZag))

            case .uint64:
                let value = try readVarint()
                return .uint64(value)

            case .float32:
                let bits = try readUInt32LE()
                return .float32(Float(bitPattern: bits))

            case .float64:
                let bits = try readUInt64LE()
                return .float64(Double(bitPattern: bits))

            case .string:
                return .string(try readUTF8String())

            case .bytes:
                return .bytes(try readLengthPrefixedBytes())

            case .date:
                let bits = try readUInt64LE()
                return .date(Double(bitPattern: bits))

            case .uuid:
                guard remaining >= 16 else {
                    throw XPCBinaryCodecError.unexpectedEndOfData
                }
                let tuple: uuid_t = (
                    buffer[offset], buffer[offset + 1], buffer[offset + 2], buffer[offset + 3],
                    buffer[offset + 4], buffer[offset + 5], buffer[offset + 6], buffer[offset + 7],
                    buffer[offset + 8], buffer[offset + 9], buffer[offset + 10], buffer[offset + 11],
                    buffer[offset + 12], buffer[offset + 13], buffer[offset + 14], buffer[offset + 15]
                )
                offset += 16
                return .uuid(UUID(uuid: tuple))

            case .url:
                return .url(try readUTF8String())

            case .array:
                let count = try readCount(minimumBytesPerItem: 1)
                var elements: [DecodedValue] = []
                elements.reserveCapacity(min(count, 4096))
                for _ in 0..<count {
                    elements.append(try readValue(depth: depth + 1))
                }
                return .array(elements)

            case .keyed:
                // Each entry requires at least 1 byte for key length + 1 byte for value tag.
                let count = try readCount(minimumBytesPerItem: 2)
                var dictionary: [String: DecodedValue] = [:]
                dictionary.reserveCapacity(min(count, 1024))
                for _ in 0..<count {
                    let key = try readUTF8String()
                    let value = try readValue(depth: depth + 1)
                    dictionary[key] = value
                }
                return .keyed(dictionary)
            }
        }
    }

    // MARK: - Intermediate Trees

    private final class BinaryNode {
        enum Storage {
            case null
            case bool(Bool)
            case int64(Int64)
            case uint64(UInt64)
            case float32(Float)
            case float64(Double)
            case string(String)
            case bytes(Data)
            case date(Double)
            case uuid(UUID)
            case url(String)
            case array([BinaryNode])
            case keyed([String: BinaryNode])
        }

        var storage: Storage

        init(_ storage: Storage) {
            self.storage = storage
        }

        func setKey(_ key: String, node: BinaryNode) {
            if case .keyed(var map) = storage {
                storage = .null
                map[key] = node
                storage = .keyed(map)
            } else {
                storage = .keyed([key: node])
            }
        }

        func appendElement(_ node: BinaryNode) {
            if case .array(var items) = storage {
                storage = .null
                items.append(node)
                storage = .array(items)
            } else {
                storage = .array([node])
            }
        }

        var arrayCount: Int {
            if case .array(let items) = storage {
                return items.count
            }
            return 0
        }
    }

    private enum DecodedValue {
        case null
        case bool(Bool)
        case int64(Int64)
        case uint64(UInt64)
        case float32(Float)
        case float64(Double)
        case string(String)
        case bytes(Data)
        case date(Double)
        case uuid(UUID)
        case url(String)
        case array([DecodedValue])
        case keyed([String: DecodedValue])

        var kindDescription: String {
            switch self {
            case .null: return "null"
            case .bool: return "Bool"
            case .int64: return "Int64"
            case .uint64: return "UInt64"
            case .float32: return "Float"
            case .float64: return "Double"
            case .string: return "String"
            case .bytes: return "Data"
            case .date: return "Date"
            case .uuid: return "UUID"
            case .url: return "URL"
            case .array: return "Array"
            case .keyed: return "Keyed"
            }
        }
    }

    private struct BinaryCodingKey: CodingKey {
        let stringValue: String
        let intValue: Int?

        init(stringValue: String) {
            self.stringValue = stringValue
            self.intValue = Int(stringValue)
        }

        init(intValue: Int) {
            self.stringValue = "\(intValue)"
            self.intValue = intValue
        }

        static let `super` = BinaryCodingKey(stringValue: "super")
    }

    // MARK: - Encoder Implementation

    private final class BinaryEncoderImpl: Encoder {
        let node: BinaryNode
        let codingPath: [any CodingKey]
        let userInfo: [CodingUserInfoKey: Any] = [:]

        init(node: BinaryNode, codingPath: [any CodingKey]) {
            self.node = node
            self.codingPath = codingPath
        }

        func container<Key: CodingKey>(keyedBy type: Key.Type) -> KeyedEncodingContainer<Key> {
            if case .keyed = node.storage {
                // Keep existing entries if reopened.
            } else {
                node.storage = .keyed([:])
            }
            let container = BinaryKeyedEncodingContainer<Key>(node: node, codingPath: codingPath)
            return KeyedEncodingContainer(container)
        }

        func unkeyedContainer() -> any UnkeyedEncodingContainer {
            if case .array = node.storage {
                // Keep existing elements if reopened.
            } else {
                node.storage = .array([])
            }
            return BinaryUnkeyedEncodingContainer(node: node, codingPath: codingPath)
        }

        func singleValueContainer() -> any SingleValueEncodingContainer {
            BinarySingleValueEncodingContainer(node: node, codingPath: codingPath)
        }

        func encodeRoot<T: Encodable>(_ value: T) throws {
            if encodeSpecial(value, into: node) {
                return
            }
            try value.encode(to: self)
        }

        /// Encodes compact native binary representations for `Data`, `Date`, `UUID`, and absolute `URL`.
        static func encodeSpecial<T: Encodable>(_ value: T, into target: BinaryNode) -> Bool {
            if let data = value as? Data {
                target.storage = .bytes(data)
                return true
            }
            if let date = value as? Date {
                target.storage = .date(date.timeIntervalSince1970 * 1000.0)
                return true
            }
            if let uuid = value as? UUID {
                target.storage = .uuid(uuid)
                return true
            }
            if let url = value as? URL, url.baseURL == nil {
                target.storage = .url(url.absoluteString)
                return true
            }
            return false
        }

        func encodeSpecial<T: Encodable>(_ value: T, into target: BinaryNode) -> Bool {
            Self.encodeSpecial(value, into: target)
        }
    }

    private struct BinarySingleValueEncodingContainer: SingleValueEncodingContainer {
        let node: BinaryNode
        let codingPath: [any CodingKey]

        mutating func encodeNil() throws { node.storage = .null }
        mutating func encode(_ value: Bool) throws { node.storage = .bool(value) }
        mutating func encode(_ value: String) throws { node.storage = .string(value) }
        mutating func encode(_ value: Double) throws { node.storage = .float64(value) }
        mutating func encode(_ value: Float) throws { node.storage = .float32(value) }
        mutating func encode(_ value: Int) throws { node.storage = .int64(Int64(value)) }
        mutating func encode(_ value: Int8) throws { node.storage = .int64(Int64(value)) }
        mutating func encode(_ value: Int16) throws { node.storage = .int64(Int64(value)) }
        mutating func encode(_ value: Int32) throws { node.storage = .int64(Int64(value)) }
        mutating func encode(_ value: Int64) throws { node.storage = .int64(value) }
        mutating func encode(_ value: UInt) throws { node.storage = .uint64(UInt64(value)) }
        mutating func encode(_ value: UInt8) throws { node.storage = .uint64(UInt64(value)) }
        mutating func encode(_ value: UInt16) throws { node.storage = .uint64(UInt64(value)) }
        mutating func encode(_ value: UInt32) throws { node.storage = .uint64(UInt64(value)) }
        mutating func encode(_ value: UInt64) throws { node.storage = .uint64(value) }

        mutating func encode<T: Encodable>(_ value: T) throws {
            if BinaryEncoderImpl.encodeSpecial(value, into: node) {
                return
            }
            let nested = BinaryEncoderImpl(node: node, codingPath: codingPath)
            try value.encode(to: nested)
        }
    }

    private struct BinaryKeyedEncodingContainer<Key: CodingKey>: KeyedEncodingContainerProtocol {
        let node: BinaryNode
        let codingPath: [any CodingKey]

        mutating func encodeNil(forKey key: Key) throws {
            node.setKey(key.stringValue, node: BinaryNode(.null))
        }

        mutating func encode(_ value: Bool, forKey key: Key) throws {
            node.setKey(key.stringValue, node: BinaryNode(.bool(value)))
        }

        mutating func encode(_ value: String, forKey key: Key) throws {
            node.setKey(key.stringValue, node: BinaryNode(.string(value)))
        }

        mutating func encode(_ value: Double, forKey key: Key) throws {
            node.setKey(key.stringValue, node: BinaryNode(.float64(value)))
        }

        mutating func encode(_ value: Float, forKey key: Key) throws {
            node.setKey(key.stringValue, node: BinaryNode(.float32(value)))
        }

        mutating func encode(_ value: Int, forKey key: Key) throws {
            node.setKey(key.stringValue, node: BinaryNode(.int64(Int64(value))))
        }

        mutating func encode(_ value: Int8, forKey key: Key) throws {
            node.setKey(key.stringValue, node: BinaryNode(.int64(Int64(value))))
        }

        mutating func encode(_ value: Int16, forKey key: Key) throws {
            node.setKey(key.stringValue, node: BinaryNode(.int64(Int64(value))))
        }

        mutating func encode(_ value: Int32, forKey key: Key) throws {
            node.setKey(key.stringValue, node: BinaryNode(.int64(Int64(value))))
        }

        mutating func encode(_ value: Int64, forKey key: Key) throws {
            node.setKey(key.stringValue, node: BinaryNode(.int64(value)))
        }

        mutating func encode(_ value: UInt, forKey key: Key) throws {
            node.setKey(key.stringValue, node: BinaryNode(.uint64(UInt64(value))))
        }

        mutating func encode(_ value: UInt8, forKey key: Key) throws {
            node.setKey(key.stringValue, node: BinaryNode(.uint64(UInt64(value))))
        }

        mutating func encode(_ value: UInt16, forKey key: Key) throws {
            node.setKey(key.stringValue, node: BinaryNode(.uint64(UInt64(value))))
        }

        mutating func encode(_ value: UInt32, forKey key: Key) throws {
            node.setKey(key.stringValue, node: BinaryNode(.uint64(UInt64(value))))
        }

        mutating func encode(_ value: UInt64, forKey key: Key) throws {
            node.setKey(key.stringValue, node: BinaryNode(.uint64(value)))
        }

        mutating func encode<T: Encodable>(_ value: T, forKey key: Key) throws {
            let child = BinaryNode(.null)
            node.setKey(key.stringValue, node: child)
            if BinaryEncoderImpl.encodeSpecial(value, into: child) {
                return
            }
            let nested = BinaryEncoderImpl(node: child, codingPath: codingPath + [key])
            try value.encode(to: nested)
        }

        mutating func nestedContainer<NestedKey: CodingKey>(
            keyedBy keyType: NestedKey.Type,
            forKey key: Key
        ) -> KeyedEncodingContainer<NestedKey> {
            let child = BinaryNode(.keyed([:]))
            node.setKey(key.stringValue, node: child)
            let container = BinaryKeyedEncodingContainer<NestedKey>(
                node: child,
                codingPath: codingPath + [key]
            )
            return KeyedEncodingContainer(container)
        }

        mutating func nestedUnkeyedContainer(forKey key: Key) -> any UnkeyedEncodingContainer {
            let child = BinaryNode(.array([]))
            node.setKey(key.stringValue, node: child)
            return BinaryUnkeyedEncodingContainer(node: child, codingPath: codingPath + [key])
        }

        mutating func superEncoder() -> any Encoder {
            let child = BinaryNode(.null)
            node.setKey(BinaryCodingKey.super.stringValue, node: child)
            return BinaryEncoderImpl(node: child, codingPath: codingPath + [BinaryCodingKey.super])
        }

        mutating func superEncoder(forKey key: Key) -> any Encoder {
            let child = BinaryNode(.null)
            node.setKey(key.stringValue, node: child)
            return BinaryEncoderImpl(node: child, codingPath: codingPath + [key])
        }
    }

    private struct BinaryUnkeyedEncodingContainer: UnkeyedEncodingContainer {
        let node: BinaryNode
        let codingPath: [any CodingKey]

        var count: Int { node.arrayCount }

        mutating func encodeNil() throws { node.appendElement(BinaryNode(.null)) }
        mutating func encode(_ value: Bool) throws { node.appendElement(BinaryNode(.bool(value))) }
        mutating func encode(_ value: String) throws { node.appendElement(BinaryNode(.string(value))) }
        mutating func encode(_ value: Double) throws { node.appendElement(BinaryNode(.float64(value))) }
        mutating func encode(_ value: Float) throws { node.appendElement(BinaryNode(.float32(value))) }
        mutating func encode(_ value: Int) throws { node.appendElement(BinaryNode(.int64(Int64(value)))) }
        mutating func encode(_ value: Int8) throws { node.appendElement(BinaryNode(.int64(Int64(value)))) }
        mutating func encode(_ value: Int16) throws { node.appendElement(BinaryNode(.int64(Int64(value)))) }
        mutating func encode(_ value: Int32) throws { node.appendElement(BinaryNode(.int64(Int64(value)))) }
        mutating func encode(_ value: Int64) throws { node.appendElement(BinaryNode(.int64(value))) }
        mutating func encode(_ value: UInt) throws { node.appendElement(BinaryNode(.uint64(UInt64(value)))) }
        mutating func encode(_ value: UInt8) throws { node.appendElement(BinaryNode(.uint64(UInt64(value)))) }
        mutating func encode(_ value: UInt16) throws { node.appendElement(BinaryNode(.uint64(UInt64(value)))) }
        mutating func encode(_ value: UInt32) throws { node.appendElement(BinaryNode(.uint64(UInt64(value)))) }
        mutating func encode(_ value: UInt64) throws { node.appendElement(BinaryNode(.uint64(value))) }

        mutating func encode<T: Encodable>(_ value: T) throws {
            let indexKey = BinaryCodingKey(intValue: count)
            let child = BinaryNode(.null)
            node.appendElement(child)
            if BinaryEncoderImpl.encodeSpecial(value, into: child) {
                return
            }
            let nested = BinaryEncoderImpl(node: child, codingPath: codingPath + [indexKey])
            try value.encode(to: nested)
        }

        mutating func nestedContainer<NestedKey: CodingKey>(
            keyedBy keyType: NestedKey.Type
        ) -> KeyedEncodingContainer<NestedKey> {
            let indexKey = BinaryCodingKey(intValue: count)
            let child = BinaryNode(.keyed([:]))
            node.appendElement(child)
            let container = BinaryKeyedEncodingContainer<NestedKey>(
                node: child,
                codingPath: codingPath + [indexKey]
            )
            return KeyedEncodingContainer(container)
        }

        mutating func nestedUnkeyedContainer() -> any UnkeyedEncodingContainer {
            let indexKey = BinaryCodingKey(intValue: count)
            let child = BinaryNode(.array([]))
            node.appendElement(child)
            return BinaryUnkeyedEncodingContainer(node: child, codingPath: codingPath + [indexKey])
        }

        mutating func superEncoder() -> any Encoder {
            let indexKey = BinaryCodingKey(intValue: count)
            let child = BinaryNode(.null)
            node.appendElement(child)
            return BinaryEncoderImpl(node: child, codingPath: codingPath + [indexKey])
        }
    }

    // MARK: - Decoder Implementation

    private static func decodeValue<T: Decodable>(
        _ type: T.Type,
        from value: DecodedValue,
        codingPath: [any CodingKey]
    ) throws -> T {
        if type == Data.self, case .bytes(let data) = value {
            return data as! T
        }
        if type == Date.self, case .date(let milliseconds) = value {
            return Date(timeIntervalSince1970: milliseconds / 1000.0) as! T
        }
        if type == UUID.self, case .uuid(let uuid) = value {
            return uuid as! T
        }
        if type == URL.self {
            if case .url(let raw) = value {
                guard let url = URL(string: raw) else {
                    throw XPCBinaryCodecError.invalidURL
                }
                return url as! T
            }
            if case .string(let raw) = value {
                guard let url = URL(string: raw) else {
                    throw XPCBinaryCodecError.invalidURL
                }
                return url as! T
            }
        }

        let decoder = BinaryDecoderImpl(value: value, codingPath: codingPath)
        return try T(from: decoder)
    }

    private static func decodeInteger<T: FixedWidthInteger>(
        _ type: T.Type,
        from value: DecodedValue
    ) throws -> T {
        switch value {
        case .int64(let signed):
            guard let exact = T(exactly: signed) else {
                throw XPCBinaryCodecError.integerOutOfRange
            }
            return exact
        case .uint64(let unsigned):
            guard let exact = T(exactly: unsigned) else {
                throw XPCBinaryCodecError.integerOutOfRange
            }
            return exact
        default:
            throw XPCBinaryCodecError.typeMismatch(
                expected: String(describing: type),
                actual: value.kindDescription
            )
        }
    }

    private static func decodeDouble(from value: DecodedValue) throws -> Double {
        switch value {
        case .float64(let double):
            return double
        case .float32(let float):
            return Double(float)
        case .int64(let signed):
            return Double(signed)
        case .uint64(let unsigned):
            return Double(unsigned)
        default:
            throw XPCBinaryCodecError.typeMismatch(expected: "Double", actual: value.kindDescription)
        }
    }

    private static func decodeFloat(from value: DecodedValue) throws -> Float {
        switch value {
        case .float32(let float):
            return float
        case .float64(let double):
            return Float(double)
        case .int64(let signed):
            return Float(signed)
        case .uint64(let unsigned):
            return Float(unsigned)
        default:
            throw XPCBinaryCodecError.typeMismatch(expected: "Float", actual: value.kindDescription)
        }
    }

    private struct BinaryDecoderImpl: Decoder {
        let value: DecodedValue
        let codingPath: [any CodingKey]
        let userInfo: [CodingUserInfoKey: Any] = [:]

        func container<Key: CodingKey>(keyedBy type: Key.Type) throws -> KeyedDecodingContainer<Key> {
            guard case .keyed(let map) = value else {
                throw XPCBinaryCodecError.typeMismatch(expected: "Keyed", actual: value.kindDescription)
            }
            let container = BinaryKeyedDecodingContainer<Key>(map: map, codingPath: codingPath)
            return KeyedDecodingContainer(container)
        }

        func unkeyedContainer() throws -> any UnkeyedDecodingContainer {
            guard case .array(let elements) = value else {
                throw XPCBinaryCodecError.typeMismatch(expected: "Array", actual: value.kindDescription)
            }
            return BinaryUnkeyedDecodingContainer(elements: elements, codingPath: codingPath)
        }

        func singleValueContainer() throws -> any SingleValueDecodingContainer {
            BinarySingleValueDecodingContainer(value: value, codingPath: codingPath)
        }
    }

    private struct BinarySingleValueDecodingContainer: SingleValueDecodingContainer {
        let value: DecodedValue
        let codingPath: [any CodingKey]

        func decodeNil() -> Bool {
            if case .null = value { return true }
            return false
        }

        func decode(_ type: Bool.Type) throws -> Bool {
            guard case .bool(let flag) = value else {
                throw XPCBinaryCodecError.typeMismatch(expected: "Bool", actual: value.kindDescription)
            }
            return flag
        }

        func decode(_ type: String.Type) throws -> String {
            guard case .string(let str) = value else {
                throw XPCBinaryCodecError.typeMismatch(expected: "String", actual: value.kindDescription)
            }
            return str
        }

        func decode(_ type: Double.Type) throws -> Double {
            try XPCBinaryCodec.decodeDouble(from: value)
        }

        func decode(_ type: Float.Type) throws -> Float {
            try XPCBinaryCodec.decodeFloat(from: value)
        }

        func decode(_ type: Int.Type) throws -> Int { try XPCBinaryCodec.decodeInteger(Int.self, from: value) }
        func decode(_ type: Int8.Type) throws -> Int8 { try XPCBinaryCodec.decodeInteger(Int8.self, from: value) }
        func decode(_ type: Int16.Type) throws -> Int16 { try XPCBinaryCodec.decodeInteger(Int16.self, from: value) }
        func decode(_ type: Int32.Type) throws -> Int32 { try XPCBinaryCodec.decodeInteger(Int32.self, from: value) }
        func decode(_ type: Int64.Type) throws -> Int64 { try XPCBinaryCodec.decodeInteger(Int64.self, from: value) }
        func decode(_ type: UInt.Type) throws -> UInt { try XPCBinaryCodec.decodeInteger(UInt.self, from: value) }
        func decode(_ type: UInt8.Type) throws -> UInt8 { try XPCBinaryCodec.decodeInteger(UInt8.self, from: value) }
        func decode(_ type: UInt16.Type) throws -> UInt16 { try XPCBinaryCodec.decodeInteger(UInt16.self, from: value) }
        func decode(_ type: UInt32.Type) throws -> UInt32 { try XPCBinaryCodec.decodeInteger(UInt32.self, from: value) }
        func decode(_ type: UInt64.Type) throws -> UInt64 { try XPCBinaryCodec.decodeInteger(UInt64.self, from: value) }

        func decode<T: Decodable>(_ type: T.Type) throws -> T {
            try XPCBinaryCodec.decodeValue(type, from: value, codingPath: codingPath)
        }
    }

    private struct BinaryKeyedDecodingContainer<Key: CodingKey>: KeyedDecodingContainerProtocol {
        let map: [String: DecodedValue]
        let codingPath: [any CodingKey]

        var allKeys: [Key] {
            map.keys.compactMap { rawKey in
                Key(stringValue: rawKey) ?? Int(rawKey).flatMap(Key.init(intValue:))
            }
        }

        func contains(_ key: Key) -> Bool {
            map[key.stringValue] != nil
        }

        private func requireValue(forKey key: Key) throws -> DecodedValue {
            guard let found = map[key.stringValue] else {
                throw DecodingError.keyNotFound(
                    key,
                    DecodingError.Context(
                        codingPath: codingPath,
                        debugDescription: "Missing key '\(key.stringValue)' in XPC binary container."
                    )
                )
            }
            return found
        }

        func decodeNil(forKey key: Key) throws -> Bool {
            guard let found = map[key.stringValue] else {
                return true
            }
            if case .null = found {
                return true
            }
            return false
        }

        func decode(_ type: Bool.Type, forKey key: Key) throws -> Bool {
            let found = try requireValue(forKey: key)
            guard case .bool(let flag) = found else {
                throw XPCBinaryCodecError.typeMismatch(expected: "Bool", actual: found.kindDescription)
            }
            return flag
        }

        func decode(_ type: String.Type, forKey key: Key) throws -> String {
            let found = try requireValue(forKey: key)
            guard case .string(let str) = found else {
                throw XPCBinaryCodecError.typeMismatch(expected: "String", actual: found.kindDescription)
            }
            return str
        }

        func decode(_ type: Double.Type, forKey key: Key) throws -> Double {
            try XPCBinaryCodec.decodeDouble(from: try requireValue(forKey: key))
        }

        func decode(_ type: Float.Type, forKey key: Key) throws -> Float {
            try XPCBinaryCodec.decodeFloat(from: try requireValue(forKey: key))
        }

        func decode(_ type: Int.Type, forKey key: Key) throws -> Int {
            try XPCBinaryCodec.decodeInteger(Int.self, from: try requireValue(forKey: key))
        }

        func decode(_ type: Int8.Type, forKey key: Key) throws -> Int8 {
            try XPCBinaryCodec.decodeInteger(Int8.self, from: try requireValue(forKey: key))
        }

        func decode(_ type: Int16.Type, forKey key: Key) throws -> Int16 {
            try XPCBinaryCodec.decodeInteger(Int16.self, from: try requireValue(forKey: key))
        }

        func decode(_ type: Int32.Type, forKey key: Key) throws -> Int32 {
            try XPCBinaryCodec.decodeInteger(Int32.self, from: try requireValue(forKey: key))
        }

        func decode(_ type: Int64.Type, forKey key: Key) throws -> Int64 {
            try XPCBinaryCodec.decodeInteger(Int64.self, from: try requireValue(forKey: key))
        }

        func decode(_ type: UInt.Type, forKey key: Key) throws -> UInt {
            try XPCBinaryCodec.decodeInteger(UInt.self, from: try requireValue(forKey: key))
        }

        func decode(_ type: UInt8.Type, forKey key: Key) throws -> UInt8 {
            try XPCBinaryCodec.decodeInteger(UInt8.self, from: try requireValue(forKey: key))
        }

        func decode(_ type: UInt16.Type, forKey key: Key) throws -> UInt16 {
            try XPCBinaryCodec.decodeInteger(UInt16.self, from: try requireValue(forKey: key))
        }

        func decode(_ type: UInt32.Type, forKey key: Key) throws -> UInt32 {
            try XPCBinaryCodec.decodeInteger(UInt32.self, from: try requireValue(forKey: key))
        }

        func decode(_ type: UInt64.Type, forKey key: Key) throws -> UInt64 {
            try XPCBinaryCodec.decodeInteger(UInt64.self, from: try requireValue(forKey: key))
        }

        func decode<T: Decodable>(_ type: T.Type, forKey key: Key) throws -> T {
            let found = try requireValue(forKey: key)
            return try XPCBinaryCodec.decodeValue(type, from: found, codingPath: codingPath + [key])
        }

        func nestedContainer<NestedKey: CodingKey>(
            keyedBy type: NestedKey.Type,
            forKey key: Key
        ) throws -> KeyedDecodingContainer<NestedKey> {
            let found = try requireValue(forKey: key)
            guard case .keyed(let nestedMap) = found else {
                throw XPCBinaryCodecError.typeMismatch(expected: "Keyed", actual: found.kindDescription)
            }
            let container = BinaryKeyedDecodingContainer<NestedKey>(
                map: nestedMap,
                codingPath: codingPath + [key]
            )
            return KeyedDecodingContainer(container)
        }

        func nestedUnkeyedContainer(forKey key: Key) throws -> any UnkeyedDecodingContainer {
            let found = try requireValue(forKey: key)
            guard case .array(let elements) = found else {
                throw XPCBinaryCodecError.typeMismatch(expected: "Array", actual: found.kindDescription)
            }
            return BinaryUnkeyedDecodingContainer(elements: elements, codingPath: codingPath + [key])
        }

        func superDecoder() throws -> any Decoder {
            let found = map[BinaryCodingKey.super.stringValue] ?? .null
            return BinaryDecoderImpl(value: found, codingPath: codingPath + [BinaryCodingKey.super])
        }

        func superDecoder(forKey key: Key) throws -> any Decoder {
            let found = map[key.stringValue] ?? .null
            return BinaryDecoderImpl(value: found, codingPath: codingPath + [key])
        }
    }

    private struct BinaryUnkeyedDecodingContainer: UnkeyedDecodingContainer {
        let elements: [DecodedValue]
        let codingPath: [any CodingKey]
        var currentIndex: Int = 0

        var count: Int? { elements.count }
        var isAtEnd: Bool { currentIndex >= elements.count }

        private mutating func nextValue() throws -> DecodedValue {
            guard !isAtEnd else {
                throw DecodingError.valueNotFound(
                    Any.self,
                    DecodingError.Context(
                        codingPath: codingPath + [BinaryCodingKey(intValue: currentIndex)],
                        debugDescription: "Unkeyed XPC binary container is at end."
                    )
                )
            }
            let value = elements[currentIndex]
            currentIndex += 1
            return value
        }

        mutating func decodeNil() throws -> Bool {
            guard !isAtEnd else { return false }
            if case .null = elements[currentIndex] {
                currentIndex += 1
                return true
            }
            return false
        }

        mutating func decode(_ type: Bool.Type) throws -> Bool {
            let value = try nextValue()
            guard case .bool(let flag) = value else {
                throw XPCBinaryCodecError.typeMismatch(expected: "Bool", actual: value.kindDescription)
            }
            return flag
        }

        mutating func decode(_ type: String.Type) throws -> String {
            let value = try nextValue()
            guard case .string(let str) = value else {
                throw XPCBinaryCodecError.typeMismatch(expected: "String", actual: value.kindDescription)
            }
            return str
        }

        mutating func decode(_ type: Double.Type) throws -> Double {
            try XPCBinaryCodec.decodeDouble(from: try nextValue())
        }

        mutating func decode(_ type: Float.Type) throws -> Float {
            try XPCBinaryCodec.decodeFloat(from: try nextValue())
        }

        mutating func decode(_ type: Int.Type) throws -> Int { try XPCBinaryCodec.decodeInteger(Int.self, from: try nextValue()) }
        mutating func decode(_ type: Int8.Type) throws -> Int8 { try XPCBinaryCodec.decodeInteger(Int8.self, from: try nextValue()) }
        mutating func decode(_ type: Int16.Type) throws -> Int16 { try XPCBinaryCodec.decodeInteger(Int16.self, from: try nextValue()) }
        mutating func decode(_ type: Int32.Type) throws -> Int32 { try XPCBinaryCodec.decodeInteger(Int32.self, from: try nextValue()) }
        mutating func decode(_ type: Int64.Type) throws -> Int64 { try XPCBinaryCodec.decodeInteger(Int64.self, from: try nextValue()) }
        mutating func decode(_ type: UInt.Type) throws -> UInt { try XPCBinaryCodec.decodeInteger(UInt.self, from: try nextValue()) }
        mutating func decode(_ type: UInt8.Type) throws -> UInt8 { try XPCBinaryCodec.decodeInteger(UInt8.self, from: try nextValue()) }
        mutating func decode(_ type: UInt16.Type) throws -> UInt16 { try XPCBinaryCodec.decodeInteger(UInt16.self, from: try nextValue()) }
        mutating func decode(_ type: UInt32.Type) throws -> UInt32 { try XPCBinaryCodec.decodeInteger(UInt32.self, from: try nextValue()) }
        mutating func decode(_ type: UInt64.Type) throws -> UInt64 { try XPCBinaryCodec.decodeInteger(UInt64.self, from: try nextValue()) }

        mutating func decode<T: Decodable>(_ type: T.Type) throws -> T {
            let indexKey = BinaryCodingKey(intValue: currentIndex)
            let value = try nextValue()
            return try XPCBinaryCodec.decodeValue(type, from: value, codingPath: codingPath + [indexKey])
        }

        mutating func nestedContainer<NestedKey: CodingKey>(
            keyedBy type: NestedKey.Type
        ) throws -> KeyedDecodingContainer<NestedKey> {
            let indexKey = BinaryCodingKey(intValue: currentIndex)
            let value = try nextValue()
            guard case .keyed(let map) = value else {
                throw XPCBinaryCodecError.typeMismatch(expected: "Keyed", actual: value.kindDescription)
            }
            let container = BinaryKeyedDecodingContainer<NestedKey>(
                map: map,
                codingPath: codingPath + [indexKey]
            )
            return KeyedDecodingContainer(container)
        }

        mutating func nestedUnkeyedContainer() throws -> any UnkeyedDecodingContainer {
            let indexKey = BinaryCodingKey(intValue: currentIndex)
            let value = try nextValue()
            guard case .array(let nested) = value else {
                throw XPCBinaryCodecError.typeMismatch(expected: "Array", actual: value.kindDescription)
            }
            return BinaryUnkeyedDecodingContainer(elements: nested, codingPath: codingPath + [indexKey])
        }

        mutating func superDecoder() throws -> any Decoder {
            let indexKey = BinaryCodingKey(intValue: currentIndex)
            let value = try nextValue()
            return BinaryDecoderImpl(value: value, codingPath: codingPath + [indexKey])
        }
    }
}
