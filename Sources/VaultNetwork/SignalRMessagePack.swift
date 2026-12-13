import Foundation

/// Minimal, bounds-checked MessagePack value tree and LEB128 VarInt framing codec for
/// Bitwarden / Vaultwarden SignalR binary hub messages (`/notifications/hub`).
public enum MessagePackValue: Sendable, Equatable {
    case `nil`
    case bool(Bool)
    case int(Int64)
    case uint(UInt64)
    case double(Double)
    case string(String)
    case binary(Data)
    case array([MessagePackValue])
    case map([(MessagePackValue, MessagePackValue)])
    case ext(type: Int8, data: Data)

    public static func == (lhs: MessagePackValue, rhs: MessagePackValue) -> Bool {
        switch (lhs, rhs) {
        case (.nil, .nil): return true
        case (.bool(let a), .bool(let b)): return a == b
        case (.int(let a), .int(let b)): return a == b
        case (.uint(let a), .uint(let b)): return a == b
        case (.double(let a), .double(let b)): return a == b
        case (.string(let a), .string(let b)): return a == b
        case (.binary(let a), .binary(let b)): return a == b
        case (.array(let a), .array(let b)): return a == b
        case (.map(let a), .map(let b)):
            guard a.count == b.count else { return false }
            return zip(a, b).allSatisfy { $0.0 == $1.0 && $0.1 == $1.1 }
        case (.ext(let ta, let da), .ext(let tb, let db)):
            return ta == tb && da == db
        default:
            return false
        }
    }

    public var intValue: Int? {
        switch self {
        case .int(let v):
            return Int(exactly: v)
        case .uint(let v):
            return Int(exactly: v)
        default:
            return nil
        }
    }

    public var stringValue: String? {
        if case .string(let s) = self { return s }
        return nil
    }

    public var arrayValue: [MessagePackValue]? {
        if case .array(let a) = self { return a }
        return nil
    }

    public var mapEntries: [(MessagePackValue, MessagePackValue)]? {
        if case .map(let m) = self { return m }
        return nil
    }

    /// Looks up a string key case-insensitively in a MessagePack map.
    public func mapValue(forKeyCaseInsensitive target: String) -> MessagePackValue? {
        guard case .map(let entries) = self else { return nil }
        let foldedTarget = target.lowercased()
        for (key, value) in entries {
            if case .string(let k) = key, k.lowercased() == foldedTarget {
                return value
            }
        }
        return nil
    }

    /// Converts a string or 16-byte binary UUID to canonical lowercased UUID string.
    public var identifierString: String? {
        switch self {
        case .string(let s):
            return s.isEmpty ? nil : s
        case .binary(let data):
            guard data.count == 16 else { return nil }
            let uuid = data.withUnsafeBytes { raw -> uuid_t in
                let b = raw.bindMemory(to: UInt8.self)
                return (
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                    b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
                )
            }
            return UUID(uuid: uuid).uuidString.lowercased()
        default:
            return nil
        }
    }
}

/// Errors raised when LEB128 SignalR MessagePack framing is invalid or corrupted.
public enum SignalRMessagePackError: Error, Sendable, Equatable {
    /// VarInt frame length prefix is malformed (>5 bytes), zero, or exceeds `maximumFrameBytes`.
    case invalidFrameLength
}

public enum SignalRMessagePack {
    /// Maximum single SignalR MessagePack frame accepted from the server (1 MiB).
    public static let maximumFrameBytes = 1_048_576
    private static let maximumDepth = 32

    /// Canonical SignalR MessagePack Ping frame: varint(2) + fixarray(1)[fixint(6)].
    public static let pingFrame = Data([0x02, 0x91, 0x06])

    /// Encodes an unsigned integer length prefix using SignalR's LEB128 VarInt format.
    public static func encodeVarInt(_ value: Int) -> Data {
        precondition(value >= 0)
        var remaining = UInt64(value)
        var out = Data()
        repeat {
            var byte = UInt8(remaining & 0x7F)
            remaining >>= 7
            if remaining != 0 {
                byte |= 0x80
            }
            out.append(byte)
        } while remaining != 0
        return out
    }

    /// Wraps a raw MessagePack payload with its SignalR LEB128 length prefix.
    public static func frame(_ payload: Data) -> Data {
        encodeVarInt(payload.count) + payload
    }

    /// Drains all complete LEB128-framed MessagePack values from `buffer`.
    /// Incomplete trailing frames remain in `buffer`. Invalid or oversized varint frame lengths
    /// clear `buffer` and throw `SignalRMessagePackError.invalidFrameLength` so the caller can
    /// terminate and reconnect a desynchronized stream instead of silently dropping frames.
    public static func drainFrames(from buffer: inout Data) throws -> [MessagePackValue] {
        var values: [MessagePackValue] = []
        var offset = 0

        while offset < buffer.count {
            guard let (frameLength, lengthByteCount) = readVarInt(in: buffer, at: offset) else {
                // Need more bytes for varint length, or invalid >5-byte / overflowing varint.
                if buffer.count - offset >= 5 {
                    buffer.removeAll(keepingCapacity: false)
                    throw SignalRMessagePackError.invalidFrameLength
                }
                break
            }
            guard frameLength > 0, frameLength <= maximumFrameBytes else {
                buffer.removeAll(keepingCapacity: false)
                throw SignalRMessagePackError.invalidFrameLength
            }

            let payloadStart = offset + lengthByteCount
            let payloadEnd = payloadStart + frameLength
            guard payloadEnd <= buffer.count else {
                // Wait for remaining bytes of this frame.
                break
            }

            let base = buffer.startIndex
            let sliceStart = buffer.index(base, offsetBy: payloadStart)
            let sliceEnd = buffer.index(base, offsetBy: payloadEnd)
            let slice = buffer.subdata(in: sliceStart..<sliceEnd)
            if let decoded = decode(slice) {
                values.append(decoded)
            }
            offset = payloadEnd
        }

        if offset > 0 {
            if offset >= buffer.count {
                buffer.removeAll(keepingCapacity: true)
            } else {
                let base = buffer.startIndex
                let removeEnd = buffer.index(base, offsetBy: offset)
                buffer.removeSubrange(base..<removeEnd)
            }
        }
        return values
    }

    /// Decodes a single MessagePack value from `data`.
    public static func decode(_ data: Data) -> MessagePackValue? {
        var cursor = Cursor(bytes: Array(data))
        return cursor.readValue(depth: 0)
    }

    /// Encodes a `MessagePackValue` (used by tests and client frames).
    public static func encode(_ value: MessagePackValue) -> Data {
        var out = Data()
        append(value, to: &out)
        return out
    }

    // MARK: - VarInt

    private static func readVarInt(in data: Data, at start: Int) -> (value: Int, byteCount: Int)? {
        var result: UInt64 = 0
        var shift: UInt64 = 0
        var index = start
        var count = 0

        while index < data.count && count < 5 {
            let byte = data[data.index(data.startIndex, offsetBy: index)]
            result |= UInt64(byte & 0x7F) << shift
            count += 1
            index += 1
            if (byte & 0x80) == 0 {
                guard let intValue = Int(exactly: result) else { return nil }
                return (intValue, count)
            }
            shift += 7
        }
        return nil
    }

    // MARK: - Decoder Cursor

    private struct Cursor {
        let bytes: [UInt8]
        var index: Int = 0

        mutating func readByte() -> UInt8? {
            guard index < bytes.count else { return nil }
            let b = bytes[index]
            index += 1
            return b
        }

        mutating func readBytes(_ count: Int) -> Data? {
            guard count >= 0, index <= bytes.count - count else { return nil }
            let slice = Data(bytes[index..<(index + count)])
            index += count
            return slice
        }

        mutating func readUInt16() -> UInt16? {
            guard index <= bytes.count - 2 else { return nil }
            let v = (UInt16(bytes[index]) << 8) | UInt16(bytes[index + 1])
            index += 2
            return v
        }

        mutating func readUInt32() -> UInt32? {
            guard index <= bytes.count - 4 else { return nil }
            let v = (UInt32(bytes[index]) << 24)
                | (UInt32(bytes[index + 1]) << 16)
                | (UInt32(bytes[index + 2]) << 8)
                | UInt32(bytes[index + 3])
            index += 4
            return v
        }

        mutating func readUInt64() -> UInt64? {
            guard let hi = readUInt32(), let lo = readUInt32() else { return nil }
            return (UInt64(hi) << 32) | UInt64(lo)
        }

        mutating func readValue(depth: Int) -> MessagePackValue? {
            guard depth <= maximumDepth, let tag = readByte() else { return nil }

            switch tag {
            case 0x00...0x7F:
                return .uint(UInt64(tag))
            case 0x80...0x8F:
                return readMap(count: Int(tag & 0x0F), depth: depth + 1)
            case 0x90...0x9F:
                return readArray(count: Int(tag & 0x0F), depth: depth + 1)
            case 0xA0...0xBF:
                return readString(count: Int(tag & 0x1F))
            case 0xC0:
                return .nil
            case 0xC2:
                return .bool(false)
            case 0xC3:
                return .bool(true)
            case 0xC4:
                guard let len = readByte(), let d = readBytes(Int(len)) else { return nil }
                return .binary(d)
            case 0xC5:
                guard let len = readUInt16(), let d = readBytes(Int(len)) else { return nil }
                return .binary(d)
            case 0xC6:
                guard let len = readUInt32(),
                      let n = Int(exactly: len),
                      n <= maximumFrameBytes,
                      let d = readBytes(n) else { return nil }
                return .binary(d)
            case 0xC7:
                guard let len = readByte(), let extType = readByte(),
                      let d = readBytes(Int(len)) else { return nil }
                return .ext(type: Int8(bitPattern: extType), data: d)
            case 0xC8:
                guard let len = readUInt16(), let extType = readByte(),
                      let d = readBytes(Int(len)) else { return nil }
                return .ext(type: Int8(bitPattern: extType), data: d)
            case 0xC9:
                guard let len = readUInt32(),
                      let n = Int(exactly: len),
                      n <= maximumFrameBytes,
                      let extType = readByte(),
                      let d = readBytes(n) else { return nil }
                return .ext(type: Int8(bitPattern: extType), data: d)
            case 0xCA:
                guard let bits = readUInt32() else { return nil }
                return .double(Double(Float(bitPattern: bits)))
            case 0xCB:
                guard let bits = readUInt64() else { return nil }
                return .double(Double(bitPattern: bits))
            case 0xCC:
                guard let v = readByte() else { return nil }
                return .uint(UInt64(v))
            case 0xCD:
                guard let v = readUInt16() else { return nil }
                return .uint(UInt64(v))
            case 0xCE:
                guard let v = readUInt32() else { return nil }
                return .uint(UInt64(v))
            case 0xCF:
                guard let v = readUInt64() else { return nil }
                return .uint(v)
            case 0xD0:
                guard let v = readByte() else { return nil }
                return .int(Int64(Int8(bitPattern: v)))
            case 0xD1:
                guard let v = readUInt16() else { return nil }
                return .int(Int64(Int16(bitPattern: v)))
            case 0xD2:
                guard let v = readUInt32() else { return nil }
                return .int(Int64(Int32(bitPattern: v)))
            case 0xD3:
                guard let v = readUInt64() else { return nil }
                return .int(Int64(bitPattern: v))
            case 0xD4:
                return readFixExt(length: 1)
            case 0xD5:
                return readFixExt(length: 2)
            case 0xD6:
                return readFixExt(length: 4)
            case 0xD7:
                return readFixExt(length: 8)
            case 0xD8:
                return readFixExt(length: 16)
            case 0xD9:
                guard let len = readByte() else { return nil }
                return readString(count: Int(len))
            case 0xDA:
                guard let len = readUInt16() else { return nil }
                return readString(count: Int(len))
            case 0xDB:
                guard let len = readUInt32(),
                      let n = Int(exactly: len),
                      n <= maximumFrameBytes else { return nil }
                return readString(count: n)
            case 0xDC:
                guard let len = readUInt16() else { return nil }
                return readArray(count: Int(len), depth: depth + 1)
            case 0xDD:
                guard let len = readUInt32(),
                      let n = Int(exactly: len),
                      n <= 65_536 else { return nil }
                return readArray(count: n, depth: depth + 1)
            case 0xDE:
                guard let len = readUInt16() else { return nil }
                return readMap(count: Int(len), depth: depth + 1)
            case 0xDF:
                guard let len = readUInt32(),
                      let n = Int(exactly: len),
                      n <= 65_536 else { return nil }
                return readMap(count: n, depth: depth + 1)
            case 0xE0...0xFF:
                return .int(Int64(Int8(bitPattern: tag)))
            default:
                return nil
            }
        }

        private mutating func readString(count: Int) -> MessagePackValue? {
            guard let data = readBytes(count),
                  let str = String(data: data, encoding: .utf8) else { return nil }
            return .string(str)
        }

        private mutating func readFixExt(length: Int) -> MessagePackValue? {
            guard let extType = readByte(), let d = readBytes(length) else { return nil }
            return .ext(type: Int8(bitPattern: extType), data: d)
        }

        private mutating func readArray(count: Int, depth: Int) -> MessagePackValue? {
            var items: [MessagePackValue] = []
            items.reserveCapacity(min(count, 256))
            for _ in 0..<count {
                guard let item = readValue(depth: depth) else { return nil }
                items.append(item)
            }
            return .array(items)
        }

        private mutating func readMap(count: Int, depth: Int) -> MessagePackValue? {
            var pairs: [(MessagePackValue, MessagePackValue)] = []
            pairs.reserveCapacity(min(count, 256))
            for _ in 0..<count {
                guard let key = readValue(depth: depth),
                      let val = readValue(depth: depth) else { return nil }
                pairs.append((key, val))
            }
            return .map(pairs)
        }
    }

    // MARK: - Encoder

    private static func append(_ value: MessagePackValue, to out: inout Data) {
        switch value {
        case .nil:
            out.append(0xC0)
        case .bool(let b):
            out.append(b ? 0xC3 : 0xC2)
        case .int(let v):
            if v >= 0 {
                append(.uint(UInt64(v)), to: &out)
            } else if v >= -32 {
                out.append(UInt8(bitPattern: Int8(v)))
            } else if v >= Int64(Int8.min) {
                out.append(0xD0)
                out.append(UInt8(bitPattern: Int8(v)))
            } else if v >= Int64(Int16.min) {
                out.append(0xD1)
                let u = UInt16(bitPattern: Int16(v))
                out.append(UInt8(u >> 8))
                out.append(UInt8(u & 0xFF))
            } else if v >= Int64(Int32.min) {
                out.append(0xD2)
                let u = UInt32(bitPattern: Int32(v))
                for shift in stride(from: 24, through: 0, by: -8) {
                    out.append(UInt8((u >> shift) & 0xFF))
                }
            } else {
                out.append(0xD3)
                let u = UInt64(bitPattern: v)
                for shift in stride(from: 56, through: 0, by: -8) {
                    out.append(UInt8((u >> shift) & 0xFF))
                }
            }
        case .uint(let v):
            if v <= 0x7F {
                out.append(UInt8(v))
            } else if v <= UInt64(UInt8.max) {
                out.append(0xCC)
                out.append(UInt8(v))
            } else if v <= UInt64(UInt16.max) {
                out.append(0xCD)
                out.append(UInt8((v >> 8) & 0xFF))
                out.append(UInt8(v & 0xFF))
            } else if v <= UInt64(UInt32.max) {
                out.append(0xCE)
                for shift in stride(from: 24, through: 0, by: -8) {
                    out.append(UInt8((v >> shift) & 0xFF))
                }
            } else {
                out.append(0xCF)
                for shift in stride(from: 56, through: 0, by: -8) {
                    out.append(UInt8((v >> shift) & 0xFF))
                }
            }
        case .double(let d):
            out.append(0xCB)
            let bits = d.bitPattern
            for shift in stride(from: 56, through: 0, by: -8) {
                out.append(UInt8((bits >> shift) & 0xFF))
            }
        case .string(let s):
            let utf8 = Data(s.utf8)
            if utf8.count <= 31 {
                out.append(0xA0 | UInt8(utf8.count))
            } else if utf8.count <= 0xFF {
                out.append(0xD9)
                out.append(UInt8(utf8.count))
            } else if utf8.count <= 0xFFFF {
                out.append(0xDA)
                out.append(UInt8((utf8.count >> 8) & 0xFF))
                out.append(UInt8(utf8.count & 0xFF))
            } else {
                out.append(0xDB)
                let len = UInt32(utf8.count)
                for shift in stride(from: 24, through: 0, by: -8) {
                    out.append(UInt8((len >> shift) & 0xFF))
                }
            }
            out.append(utf8)
        case .binary(let d):
            if d.count <= 0xFF {
                out.append(0xC4)
                out.append(UInt8(d.count))
            } else if d.count <= 0xFFFF {
                out.append(0xC5)
                out.append(UInt8((d.count >> 8) & 0xFF))
                out.append(UInt8(d.count & 0xFF))
            } else {
                out.append(0xC6)
                let len = UInt32(d.count)
                for shift in stride(from: 24, through: 0, by: -8) {
                    out.append(UInt8((len >> shift) & 0xFF))
                }
            }
            out.append(d)
        case .array(let items):
            if items.count <= 15 {
                out.append(0x90 | UInt8(items.count))
            } else if items.count <= 0xFFFF {
                out.append(0xDC)
                out.append(UInt8((items.count >> 8) & 0xFF))
                out.append(UInt8(items.count & 0xFF))
            } else {
                out.append(0xDD)
                let len = UInt32(items.count)
                for shift in stride(from: 24, through: 0, by: -8) {
                    out.append(UInt8((len >> shift) & 0xFF))
                }
            }
            for item in items {
                append(item, to: &out)
            }
        case .map(let entries):
            if entries.count <= 15 {
                out.append(0x80 | UInt8(entries.count))
            } else if entries.count <= 0xFFFF {
                out.append(0xDE)
                out.append(UInt8((entries.count >> 8) & 0xFF))
                out.append(UInt8(entries.count & 0xFF))
            } else {
                out.append(0xDF)
                let len = UInt32(entries.count)
                for shift in stride(from: 24, through: 0, by: -8) {
                    out.append(UInt8((len >> shift) & 0xFF))
                }
            }
            for (k, v) in entries {
                append(k, to: &out)
                append(v, to: &out)
            }
        case .ext(let type, let data):
            out.append(0xC7)
            out.append(UInt8(min(data.count, 255)))
            out.append(UInt8(bitPattern: type))
            out.append(data.prefix(255))
        }
    }
}
