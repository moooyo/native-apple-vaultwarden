import Foundation

/// Canonical unpadded Base64URL encoding and strict decoding (RFC 4648 Section 5).
public enum Base64URL {
    private static let invalidSextet: UInt8 = 0xFF

    private static let encodeTable: InlineArray<64, UInt8> = {
        var table = InlineArray<64, UInt8>(repeating: 0)
        var index = 0
        for byte in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".utf8 {
            table[index] = byte
            index += 1
        }
        return table
    }()

    private static let decodeTable: InlineArray<128, UInt8> = {
        var table = InlineArray<128, UInt8>(repeating: invalidSextet)
        for i in 0..<26 {
            table[0x41 + i] = UInt8(i)        // 'A'...'Z'
            table[0x61 + i] = UInt8(26 + i)   // 'a'...'z'
        }
        for i in 0..<10 {
            table[0x30 + i] = UInt8(52 + i)   // '0'...'9'
        }
        table[0x2D] = 62                      // '-'
        table[0x5F] = 63                      // '_'
        return table
    }()

    /// Encodes `data` into canonical unpadded Base64URL.
    public static func encode(_ data: Data) -> String {
        guard !data.isEmpty else { return "" }
        return data.withUnsafeBytes { raw in
            encode(raw)
        }
    }

    /// Encodes a raw byte buffer into canonical unpadded Base64URL without rebinding memory.
    public static func encode(_ raw: UnsafeRawBufferPointer) -> String {
        let count = raw.count
        guard count > 0 else { return "" }
        let encodedLength = (count * 4 + 2) / 3

        return String(unsafeUninitializedCapacity: encodedLength) { out in
            var i = 0
            var o = 0
            while i + 2 < count {
                let b0 = raw[i]
                let b1 = raw[i + 1]
                let b2 = raw[i + 2]
                out[o] = encodeTable[Int(b0 >> 2)]
                out[o + 1] = encodeTable[Int(((b0 & 0x03) << 4) | (b1 >> 4))]
                out[o + 2] = encodeTable[Int(((b1 & 0x0F) << 2) | (b2 >> 6))]
                out[o + 3] = encodeTable[Int(b2 & 0x3F)]
                i += 3
                o += 4
            }

            let remaining = count - i
            if remaining == 1 {
                let b0 = raw[i]
                out[o] = encodeTable[Int(b0 >> 2)]
                out[o + 1] = encodeTable[Int((b0 & 0x03) << 4)]
                o += 2
            } else if remaining == 2 {
                let b0 = raw[i]
                let b1 = raw[i + 1]
                out[o] = encodeTable[Int(b0 >> 2)]
                out[o + 1] = encodeTable[Int(((b0 & 0x03) << 4) | (b1 >> 4))]
                out[o + 2] = encodeTable[Int((b1 & 0x0F) << 2)]
                o += 3
            }
            return o
        }
    }

    /// Encodes `bytes` into canonical unpadded Base64URL.
    public static func encode(_ bytes: Span<UInt8>) -> String {
        let count = bytes.count
        guard count > 0 else { return "" }
        let encodedLength = (count * 4 + 2) / 3

        return String(unsafeUninitializedCapacity: encodedLength) { out in
            var i = 0
            var o = 0
            while i + 2 < count {
                let b0 = bytes[unchecked: i]
                let b1 = bytes[unchecked: i + 1]
                let b2 = bytes[unchecked: i + 2]
                out[o] = encodeTable[Int(b0 >> 2)]
                out[o + 1] = encodeTable[Int(((b0 & 0x03) << 4) | (b1 >> 4))]
                out[o + 2] = encodeTable[Int(((b1 & 0x0F) << 2) | (b2 >> 6))]
                out[o + 3] = encodeTable[Int(b2 & 0x3F)]
                i += 3
                o += 4
            }

            let remaining = count - i
            if remaining == 1 {
                let b0 = bytes[unchecked: i]
                out[o] = encodeTable[Int(b0 >> 2)]
                out[o + 1] = encodeTable[Int((b0 & 0x03) << 4)]
                o += 2
            } else if remaining == 2 {
                let b0 = bytes[unchecked: i]
                let b1 = bytes[unchecked: i + 1]
                out[o] = encodeTable[Int(b0 >> 2)]
                out[o + 1] = encodeTable[Int(((b0 & 0x03) << 4) | (b1 >> 4))]
                out[o + 2] = encodeTable[Int((b1 & 0x0F) << 2)]
                o += 3
            }
            return o
        }
    }

    /// Strictly decodes canonical unpadded Base64URL.
    /// Rejects whitespace, padding (`=`), standard Base64 characters (`+`, `/`),
    /// invalid lengths (`len % 4 == 1`), and non-zero trailing unused bits.
    public static func decode(_ string: String) -> Data? {
        if let result: Data? = string.utf8.withContiguousStorageIfAvailable({ buf in
            decode(utf8: buf.span)
        }) {
            return result
        }
        var copy = string
        return copy.withUTF8 { buf in
            decode(utf8: buf.span)
        }
    }

    /// Strictly decodes canonical unpadded Base64URL directly from a UTF-8 byte `Span`.
    public static func decode(utf8 span: Span<UInt8>) -> Data? {
        let count = span.count
        if count == 0 { return Data() }
        let rem = count & 3
        if rem == 1 { return nil }

        let decodedLength = (count >> 2) * 3 + (rem == 0 ? 0 : rem - 1)
        var out = Data(count: decodedLength)

        let ok: Bool = out.withUnsafeMutableBytes { rawOut in
            var i = 0
            var o = 0
            while i + 3 < count {
                let v0 = decodeSextet(span[unchecked: i])
                let v1 = decodeSextet(span[unchecked: i + 1])
                let v2 = decodeSextet(span[unchecked: i + 2])
                let v3 = decodeSextet(span[unchecked: i + 3])
                guard ((v0 | v1 | v2 | v3) & 0xC0) == 0 else {
                    return false
                }
                rawOut[o] = (v0 << 2) | (v1 >> 4)
                rawOut[o + 1] = ((v1 & 0x0F) << 4) | (v2 >> 2)
                rawOut[o + 2] = ((v2 & 0x03) << 6) | v3
                i += 4
                o += 3
            }

            if rem == 2 {
                let v0 = decodeSextet(span[unchecked: i])
                let v1 = decodeSextet(span[unchecked: i + 1])
                guard ((v0 | v1) & 0xC0) == 0, (v1 & 0x0F) == 0 else {
                    return false
                }
                rawOut[o] = (v0 << 2) | (v1 >> 4)
            } else if rem == 3 {
                let v0 = decodeSextet(span[unchecked: i])
                let v1 = decodeSextet(span[unchecked: i + 1])
                let v2 = decodeSextet(span[unchecked: i + 2])
                guard ((v0 | v1 | v2) & 0xC0) == 0, (v2 & 0x03) == 0 else {
                    return false
                }
                rawOut[o] = (v0 << 2) | (v1 >> 4)
                rawOut[o + 1] = ((v1 & 0x0F) << 4) | (v2 >> 2)
            }

            return true
        }

        return ok ? out : nil
    }

    @inline(__always)
    private static func decodeSextet(_ byte: UInt8) -> UInt8 {
        guard byte < 128 else { return invalidSextet }
        return decodeTable[Int(byte)]
    }
}
