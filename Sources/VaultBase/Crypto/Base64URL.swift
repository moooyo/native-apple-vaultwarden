import Foundation

/// Canonical unpadded Base64URL encoding and strict decoding (RFC 4648 Section 5).
public enum Base64URL {
    /// Encodes `data` into canonical unpadded Base64URL.
    public static func encode(_ data: Data) -> String {
        guard !data.isEmpty else { return "" }
        return data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Encodes a raw byte buffer into canonical unpadded Base64URL.
    public static func encode(_ raw: UnsafeRawBufferPointer) -> String {
        guard let base = raw.baseAddress, !raw.isEmpty else { return "" }
        return encode(Data(bytes: base, count: raw.count))
    }

    /// Strictly decodes canonical unpadded Base64URL.
    /// Rejects whitespace, padding (`=`), standard Base64 characters (`+`, `/`),
    /// invalid lengths (`len % 4 == 1`), and non-zero trailing unused bits.
    public static func decode(_ string: String) -> Data? {
        if string.isEmpty { return Data() }
        let rem = string.utf8.count & 3
        guard rem != 1 else { return nil }

        var std = String()
        std.reserveCapacity(string.utf8.count + (rem == 0 ? 0 : 4 - rem))
        var lastSextet: UInt8 = 0
        for byte in string.utf8 {
            let sextet: UInt8
            switch byte {
            case 0x41...0x5A: // 'A'...'Z'
                sextet = byte - 0x41
                std.append(Character(UnicodeScalar(byte)))
            case 0x61...0x7A: // 'a'...'z'
                sextet = byte - 0x61 + 26
                std.append(Character(UnicodeScalar(byte)))
            case 0x30...0x39: // '0'...'9'
                sextet = byte - 0x30 + 52
                std.append(Character(UnicodeScalar(byte)))
            case 0x2D: // '-'
                sextet = 62
                std.append("+")
            case 0x5F: // '_'
                sextet = 63
                std.append("/")
            default:
                return nil
            }
            lastSextet = sextet
        }

        if rem == 2 {
            guard (lastSextet & 0x0F) == 0 else { return nil }
            std.append("==")
        } else if rem == 3 {
            guard (lastSextet & 0x03) == 0 else { return nil }
            std.append("=")
        }
        return Data(base64Encoded: std)
    }
}
