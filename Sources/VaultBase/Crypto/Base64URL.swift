import Foundation

/// Canonical unpadded Base64URL encoding and strict decoding (RFC 4648 Section 5).
public enum Base64URL {
    private static let encodeAlphabet: [UInt8] = Array(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".utf8
    )

    private static let decodeTable: [UInt8] = {
        var table = [UInt8](repeating: 0xFF, count: 256)
        for (idx, byte) in encodeAlphabet.enumerated() {
            table[Int(byte)] = UInt8(idx)
        }
        return table
    }()

    /// Encodes `data` into canonical unpadded Base64URL.
    public static func encode(_ data: Data) -> String {
        data.withUnsafeBytes { encode($0) }
    }

    /// Encodes a raw byte buffer into canonical unpadded Base64URL without copying secrets into intermediate buffers.
    public static func encode(_ raw: UnsafeRawBufferPointer) -> String {
        let count = raw.count
        guard count > 0 else { return "" }
        let outLen = (count / 3) * 4 + (count % 3 == 0 ? 0 : (count % 3) + 1)
        return Self.encodeAlphabet.withUnsafeBufferPointer { alphabet in
            String(unsafeUninitializedCapacity: outLen) { out in
                var i = 0
                var o = 0
                while i + 2 < count {
                    let b0 = raw[i]
                    let b1 = raw[i + 1]
                    let b2 = raw[i + 2]
                    out[o] = alphabet[Int(b0 >> 2)]
                    out[o + 1] = alphabet[Int(((b0 & 0x03) << 4) | (b1 >> 4))]
                    out[o + 2] = alphabet[Int(((b1 & 0x0F) << 2) | (b2 >> 6))]
                    out[o + 3] = alphabet[Int(b2 & 0x3F)]
                    i += 3
                    o += 4
                }
                let rem = count - i
                if rem == 1 {
                    let b0 = raw[i]
                    out[o] = alphabet[Int(b0 >> 2)]
                    out[o + 1] = alphabet[Int((b0 & 0x03) << 4)]
                } else if rem == 2 {
                    let b0 = raw[i]
                    let b1 = raw[i + 1]
                    out[o] = alphabet[Int(b0 >> 2)]
                    out[o + 1] = alphabet[Int(((b0 & 0x03) << 4) | (b1 >> 4))]
                    out[o + 2] = alphabet[Int((b1 & 0x0F) << 2)]
                }
                return outLen
            }
        }
    }

    /// Strictly decodes canonical unpadded Base64URL in a single table-driven pass.
    /// Rejects whitespace, padding (`=`), standard Base64 characters (`+`, `/`),
    /// invalid lengths (`len % 4 == 1`), and non-zero trailing unused bits.
    public static func decode(_ string: String) -> Data? {
        if let decoded = string.utf8.withContiguousStorageIfAvailable({ decodeUTF8($0) }) {
            return decoded
        }
        var copy = Array(string.utf8)
        defer { copy.withUnsafeMutableBytes(SecureBytes.erase) }
        return copy.withUnsafeBufferPointer { decodeUTF8($0) }
    }

    private static func decodeUTF8(_ utf8: UnsafeBufferPointer<UInt8>) -> Data? {
        let count = utf8.count
        if count == 0 { return Data() }
        let rem = count & 3
        guard rem != 1 else { return nil }

        let fullGroups = count >> 2
        let outLen = fullGroups * 3 + (rem == 0 ? 0 : rem - 1)
        var out = Data(count: outLen)

        let ok: Bool = Self.decodeTable.withUnsafeBufferPointer { table in
            out.withUnsafeMutableBytes { rawOut in
                guard let dst = rawOut.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                    return outLen == 0
                }
                var i = 0
                var o = 0
                while i + 3 < count {
                    let s0 = table[Int(utf8[i])]
                    let s1 = table[Int(utf8[i + 1])]
                    let s2 = table[Int(utf8[i + 2])]
                    let s3 = table[Int(utf8[i + 3])]
                    if (s0 | s1 | s2 | s3) & 0xC0 != 0 { return false }
                    dst[o] = (s0 << 2) | (s1 >> 4)
                    dst[o + 1] = (s1 << 4) | (s2 >> 2)
                    dst[o + 2] = (s2 << 6) | s3
                    i += 4
                    o += 3
                }
                if rem == 2 {
                    let s0 = table[Int(utf8[i])]
                    let s1 = table[Int(utf8[i + 1])]
                    if ((s0 | s1) & 0xC0) != 0 || (s1 & 0x0F) != 0 { return false }
                    dst[o] = (s0 << 2) | (s1 >> 4)
                } else if rem == 3 {
                    let s0 = table[Int(utf8[i])]
                    let s1 = table[Int(utf8[i + 1])]
                    let s2 = table[Int(utf8[i + 2])]
                    if ((s0 | s1 | s2) & 0xC0) != 0 || (s2 & 0x03) != 0 { return false }
                    dst[o] = (s0 << 2) | (s1 >> 4)
                    dst[o + 1] = (s1 << 4) | (s2 >> 2)
                }
                return true
            }
        }
        if !ok {
            out.withUnsafeMutableBytes(SecureBytes.erase)
            return nil
        }
        return out
    }
}
