import Foundation

/// Unified RFC 4648 Base64 (standard padded) and Base64URL (unpadded) byte codec.
package enum Base64Codec {
    private static let invalidSextet: UInt8 = 0xFF

    private static let standardEncodeTable: InlineArray<64, UInt8> = makeEncodeTable(char62: 0x2B, char63: 0x2F)
    private static let urlEncodeTable: InlineArray<64, UInt8> = makeEncodeTable(char62: 0x2D, char63: 0x5F)
    private static let standardDecodeTable: InlineArray<128, UInt8> = makeDecodeTable(char62: 0x2B, char63: 0x2F)
    private static let urlDecodeTable: InlineArray<128, UInt8> = makeDecodeTable(char62: 0x2D, char63: 0x5F)

    private static func makeEncodeTable(char62: UInt8, char63: UInt8) -> InlineArray<64, UInt8> {
        var table = InlineArray<64, UInt8>(repeating: 0)
        for i in 0..<26 {
            table[i] = UInt8(0x41 + i)       // 'A'...'Z'
            table[26 + i] = UInt8(0x61 + i)  // 'a'...'z'
        }
        for i in 0..<10 {
            table[52 + i] = UInt8(0x30 + i)  // '0'...'9'
        }
        table[62] = char62
        table[63] = char63
        return table
    }

    private static func makeDecodeTable(char62: UInt8, char63: UInt8) -> InlineArray<128, UInt8> {
        var table = InlineArray<128, UInt8>(repeating: invalidSextet)
        for i in 0..<26 {
            table[0x41 + i] = UInt8(i)
            table[0x61 + i] = UInt8(26 + i)
        }
        for i in 0..<10 {
            table[0x30 + i] = UInt8(52 + i)
        }
        table[Int(char62)] = 62
        table[Int(char63)] = 63
        return table
    }

    @inline(__always)
    package static func standardEncodedLength(byteCount: Int) -> Int {
        guard byteCount > 0 else { return 0 }
        return ((byteCount + 2) / 3) * 4
    }

    /// Encodes `raw` as standard padded Base64 directly into `dst` starting at `offset`.
    package static func encodeStandard(
        _ raw: UnsafeRawBufferPointer,
        into dst: UnsafeMutableBufferPointer<UInt8>,
        at offset: inout Int
    ) {
        encode(raw, into: dst, at: &offset, urlSafe: false, padded: true)
    }

    /// Encodes `raw` directly into a standard padded Base64 `String` without an intermediate `Data`.
    package static func encodeStandardString(_ raw: UnsafeRawBufferPointer) -> String {
        guard !raw.isEmpty else { return "" }
        let encodedLength = standardEncodedLength(byteCount: raw.count)
        return String(unsafeUninitializedCapacity: encodedLength) { dst in
            var offset = 0
            encode(raw, into: dst, at: &offset, urlSafe: false, padded: true)
            return offset
        }
    }

    /// Encodes `raw` directly into an unpadded Base64URL `String`.
    package static func encodeURLString(_ raw: UnsafeRawBufferPointer) -> String {
        guard !raw.isEmpty else { return "" }
        let encodedLength = (raw.count * 4 + 2) / 3
        return String(unsafeUninitializedCapacity: encodedLength) { dst in
            var offset = 0
            encode(raw, into: dst, at: &offset, urlSafe: true, padded: false)
            return offset
        }
    }

    /// Strictly decodes non-empty standard padded Base64 from a UTF-8 `Span`.
    package static func decodeStandard(_ span: Span<UInt8>) -> Data? {
        let count = span.count
        guard count > 0, (count & 3) == 0 else { return nil }

        let padding: Int
        if span[unchecked: count - 1] == 0x3D {
            padding = (span[unchecked: count - 2] == 0x3D) ? 2 : 1
        } else {
            padding = 0
        }
        let bodyCount = count - padding
        guard bodyCount > 0 else { return nil }
        return decodeUnpadded(span.extracting(0..<bodyCount), urlSafe: false)
    }

    /// Strictly decodes canonical unpadded Base64URL from a UTF-8 `Span`.
    package static func decodeURL(_ span: Span<UInt8>) -> Data? {
        decodeUnpadded(span, urlSafe: true)
    }

    private static func encode(
        _ raw: UnsafeRawBufferPointer,
        into dst: UnsafeMutableBufferPointer<UInt8>,
        at offset: inout Int,
        urlSafe: Bool,
        padded: Bool
    ) {
        let count = raw.count
        var i = 0
        while i + 2 < count {
            let b0 = raw[i]
            let b1 = raw[i + 1]
            let b2 = raw[i + 2]
            dst[offset] = encodeByte(Int(b0 >> 2), urlSafe: urlSafe)
            dst[offset + 1] = encodeByte(Int(((b0 & 0x03) << 4) | (b1 >> 4)), urlSafe: urlSafe)
            dst[offset + 2] = encodeByte(Int(((b1 & 0x0F) << 2) | (b2 >> 6)), urlSafe: urlSafe)
            dst[offset + 3] = encodeByte(Int(b2 & 0x3F), urlSafe: urlSafe)
            offset += 4
            i += 3
        }

        let remaining = count - i
        if remaining == 1 {
            let b0 = raw[i]
            dst[offset] = encodeByte(Int(b0 >> 2), urlSafe: urlSafe)
            dst[offset + 1] = encodeByte(Int((b0 & 0x03) << 4), urlSafe: urlSafe)
            offset += 2
            if padded {
                dst[offset] = 0x3D
                dst[offset + 1] = 0x3D
                offset += 2
            }
        } else if remaining == 2 {
            let b0 = raw[i]
            let b1 = raw[i + 1]
            dst[offset] = encodeByte(Int(b0 >> 2), urlSafe: urlSafe)
            dst[offset + 1] = encodeByte(Int(((b0 & 0x03) << 4) | (b1 >> 4)), urlSafe: urlSafe)
            dst[offset + 2] = encodeByte(Int((b1 & 0x0F) << 2), urlSafe: urlSafe)
            offset += 3
            if padded {
                dst[offset] = 0x3D
                offset += 1
            }
        }
    }

    private static func decodeUnpadded(_ span: Span<UInt8>, urlSafe: Bool) -> Data? {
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
                let v0 = decodeSextet(span[unchecked: i], urlSafe: urlSafe)
                let v1 = decodeSextet(span[unchecked: i + 1], urlSafe: urlSafe)
                let v2 = decodeSextet(span[unchecked: i + 2], urlSafe: urlSafe)
                let v3 = decodeSextet(span[unchecked: i + 3], urlSafe: urlSafe)
                guard ((v0 | v1 | v2 | v3) & 0xC0) == 0 else { return false }
                rawOut[o] = (v0 << 2) | (v1 >> 4)
                rawOut[o + 1] = ((v1 & 0x0F) << 4) | (v2 >> 2)
                rawOut[o + 2] = ((v2 & 0x03) << 6) | v3
                i += 4
                o += 3
            }

            if rem == 2 {
                let v0 = decodeSextet(span[unchecked: i], urlSafe: urlSafe)
                let v1 = decodeSextet(span[unchecked: i + 1], urlSafe: urlSafe)
                guard ((v0 | v1) & 0xC0) == 0, (v1 & 0x0F) == 0 else { return false }
                rawOut[o] = (v0 << 2) | (v1 >> 4)
            } else if rem == 3 {
                let v0 = decodeSextet(span[unchecked: i], urlSafe: urlSafe)
                let v1 = decodeSextet(span[unchecked: i + 1], urlSafe: urlSafe)
                let v2 = decodeSextet(span[unchecked: i + 2], urlSafe: urlSafe)
                guard ((v0 | v1 | v2) & 0xC0) == 0, (v2 & 0x03) == 0 else { return false }
                rawOut[o] = (v0 << 2) | (v1 >> 4)
                rawOut[o + 1] = ((v1 & 0x0F) << 4) | (v2 >> 2)
            }
            return true
        }

        return ok ? out : nil
    }

    @inline(__always)
    private static func encodeByte(_ sextet: Int, urlSafe: Bool) -> UInt8 {
        urlSafe ? urlEncodeTable[sextet] : standardEncodeTable[sextet]
    }

    @inline(__always)
    private static func decodeSextet(_ byte: UInt8, urlSafe: Bool) -> UInt8 {
        guard byte < 128 else { return invalidSextet }
        return urlSafe ? urlDecodeTable[Int(byte)] : standardDecodeTable[Int(byte)]
    }
}

/// Canonical unpadded Base64URL encoding and strict decoding (RFC 4648 Section 5).
public enum Base64URL {
    /// Encodes `data` into canonical unpadded Base64URL.
    public static func encode(_ data: Data) -> String {
        guard !data.isEmpty else { return "" }
        return data.withUnsafeBytes(Base64Codec.encodeURLString)
    }

    /// Encodes a raw byte buffer into canonical unpadded Base64URL without rebinding memory.
    public static func encode(_ raw: UnsafeRawBufferPointer) -> String {
        Base64Codec.encodeURLString(raw)
    }

    /// Encodes `bytes` into canonical unpadded Base64URL.
    public static func encode(_ bytes: Span<UInt8>) -> String {
        bytes.withUnsafeBytes(Base64Codec.encodeURLString)
    }

    /// Strictly decodes canonical unpadded Base64URL.
    /// Rejects whitespace, padding (`=`), standard Base64 characters (`+`, `/`),
    /// invalid lengths (`len % 4 == 1`), and non-zero trailing unused bits.
    public static func decode(_ string: String) -> Data? {
        if let result: Data? = string.utf8.withContiguousStorageIfAvailable({ buf in
            Base64Codec.decodeURL(buf.span)
        }) {
            return result
        }
        var copy = string
        return copy.withUTF8 { buf in
            Base64Codec.decodeURL(buf.span)
        }
    }

    /// Strictly decodes canonical unpadded Base64URL directly from a UTF-8 byte `Span`.
    public static func decode(utf8 span: Span<UInt8>) -> Data? {
        Base64Codec.decodeURL(span)
    }
}
