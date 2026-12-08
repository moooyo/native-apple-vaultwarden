import Foundation

/// Canonical unpadded Base64URL encoding and strict decoding (RFC 4648 Section 5).
public enum Base64URL {
    private static let alphabet: [UInt8] = Array(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".utf8
    )

    /// Encodes `data` into canonical unpadded Base64URL.
    public static func encode(_ data: Data) -> String {
        guard !data.isEmpty else { return "" }
        let count = data.count
        var out = [UInt8]()
        out.reserveCapacity((count * 4 + 2) / 3)

        data.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            var i = 0
            while i + 2 < count {
                let b0 = bytes[i]
                let b1 = bytes[i + 1]
                let b2 = bytes[i + 2]
                out.append(alphabet[Int(b0 >> 2)])
                out.append(alphabet[Int(((b0 & 0x03) << 4) | (b1 >> 4))])
                out.append(alphabet[Int(((b1 & 0x0F) << 2) | (b2 >> 6))])
                out.append(alphabet[Int(b2 & 0x3F)])
                i += 3
            }

            let remaining = count - i
            if remaining == 1 {
                let b0 = bytes[i]
                out.append(alphabet[Int(b0 >> 2)])
                out.append(alphabet[Int((b0 & 0x03) << 4)])
            } else if remaining == 2 {
                let b0 = bytes[i]
                let b1 = bytes[i + 1]
                out.append(alphabet[Int(b0 >> 2)])
                out.append(alphabet[Int(((b0 & 0x03) << 4) | (b1 >> 4))])
                out.append(alphabet[Int((b1 & 0x0F) << 2)])
            }
        }

        return String(decoding: out, as: UTF8.self)
    }

    /// Strictly decodes canonical unpadded Base64URL.
    /// Rejects whitespace, padding (`=`), standard Base64 characters (`+`, `/`),
    /// invalid lengths (`len % 4 == 1`), and non-zero trailing unused bits.
    public static func decode(_ string: String) -> Data? {
        let utf8 = Array(string.utf8)
        let count = utf8.count
        if count == 0 { return Data() }
        let rem = count % 4
        if rem == 1 { return nil }

        let decodedLength = (count / 4) * 3 + (rem == 0 ? 0 : rem - 1)
        var out = Data(capacity: decodedLength)

        var i = 0
        while i + 3 < count {
            guard let v0 = decodeSextet(utf8[i]),
                  let v1 = decodeSextet(utf8[i + 1]),
                  let v2 = decodeSextet(utf8[i + 2]),
                  let v3 = decodeSextet(utf8[i + 3]) else {
                return nil
            }
            out.append((v0 << 2) | (v1 >> 4))
            out.append(((v1 & 0x0F) << 4) | (v2 >> 2))
            out.append(((v2 & 0x03) << 6) | v3)
            i += 4
        }

        if rem == 2 {
            guard let v0 = decodeSextet(utf8[i]),
                  let v1 = decodeSextet(utf8[i + 1]),
                  (v1 & 0x0F) == 0 else {
                return nil
            }
            out.append((v0 << 2) | (v1 >> 4))
        } else if rem == 3 {
            guard let v0 = decodeSextet(utf8[i]),
                  let v1 = decodeSextet(utf8[i + 1]),
                  let v2 = decodeSextet(utf8[i + 2]),
                  (v2 & 0x03) == 0 else {
                return nil
            }
            out.append((v0 << 2) | (v1 >> 4))
            out.append(((v1 & 0x0F) << 4) | (v2 >> 2))
        }

        return out
    }

    @inline(__always)
    private static func decodeSextet(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 0x41...0x5A: return byte - 0x41          // 'A'...'Z'
        case 0x61...0x7A: return byte - 0x61 + 26     // 'a'...'z'
        case 0x30...0x39: return byte - 0x30 + 52     // '0'...'9'
        case 0x2D:        return 62                   // '-'
        case 0x5F:        return 63                   // '_'
        default:          return nil
        }
    }
}
