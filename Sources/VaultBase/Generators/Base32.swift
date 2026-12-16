import Foundation

/// Errors thrown during RFC 4648 Base32 decoding.
public enum Base32Error: Error, Equatable, Sendable {
    case invalidCharacter(Character)
    case invalidLength
}

/// RFC 4648 Base32 encoder and decoder.
public enum Base32: Sendable {
    private static let alphabet: [Character] = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

    /// Decodes an RFC 4648 Base32 string.
    ///
    /// Decoding is case-insensitive and ignores whitespace, hyphens (`-`), and padding (`=`).
    public static func decode(_ input: String) throws -> Data {
        var values: [UInt8] = []
        values.reserveCapacity(input.count)

        for character in input {
            guard let ascii = character.asciiValue else {
                throw Base32Error.invalidCharacter(character)
            }

            switch ascii {
            case 0x20, 0x09, 0x0A, 0x0D, 0x2D, 0x3D:
                // Ignore space, tab, LF, CR, hyphen, and '=' padding.
                continue
            case 0x41...0x5A:
                // 'A'...'Z' -> 0...25
                values.append(ascii - 0x41)
            case 0x61...0x7A:
                // 'a'...'z' -> 0...25
                values.append(ascii - 0x61)
            case 0x32...0x37:
                // '2'...'7' -> 26...31
                values.append(ascii - 0x32 + 26)
            default:
                throw Base32Error.invalidCharacter(character)
            }
        }

        let remainder = values.count % 8
        if remainder == 1 || remainder == 3 || remainder == 6 {
            throw Base32Error.invalidLength
        }

        if values.isEmpty {
            return Data()
        }

        var output = Data()
        output.reserveCapacity((values.count * 5) / 8)

        var buffer: UInt32 = 0
        var bitsInBuffer = 0

        for value in values {
            buffer = (buffer << 5) | UInt32(value)
            bitsInBuffer += 5
            if bitsInBuffer >= 8 {
                bitsInBuffer -= 8
                output.append(UInt8((buffer >> bitsInBuffer) & 0xFF))
            }
        }

        return output
    }

    /// Encodes binary data into an RFC 4648 Base32 string.
    public static func encode(_ data: Data, padding: Bool = true) -> String {
        if data.isEmpty {
            return ""
        }

        var output = ""
        output.reserveCapacity(((data.count + 4) / 5) * 8)

        var buffer: UInt32 = 0
        var bitsInBuffer = 0

        for byte in data {
            buffer = (buffer << 8) | UInt32(byte)
            bitsInBuffer += 8
            while bitsInBuffer >= 5 {
                bitsInBuffer -= 5
                let index = Int((buffer >> bitsInBuffer) & 0x1F)
                output.append(alphabet[index])
            }
        }

        if bitsInBuffer > 0 {
            let index = Int((buffer << (5 - bitsInBuffer)) & 0x1F)
            output.append(alphabet[index])
        }

        if padding {
            let remainder = output.count % 8
            if remainder != 0 {
                output.append(String(repeating: "=", count: 8 - remainder))
            }
        }

        return output
    }
}
