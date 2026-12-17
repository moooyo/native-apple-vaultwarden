import Foundation

/// Errors thrown during RFC 4648 Base32 decoding.
public enum Base32Error: Error, Equatable, Sendable {
    case invalidCharacter(Character)
    case invalidLength
}

/// RFC 4648 Base32 decoder (case-insensitive, ignoring whitespace, hyphens, and `=` padding).
public enum Base32: Sendable {
    public static func decode(_ input: String) throws -> Data {
        var values: [UInt8] = []
        values.reserveCapacity(input.count)

        for character in input {
            guard let ascii = character.asciiValue else {
                throw Base32Error.invalidCharacter(character)
            }
            switch ascii {
            case 0x20, 0x09, 0x0A, 0x0D, 0x2D, 0x3D:
                continue
            case 0x41...0x5A:
                values.append(ascii - 0x41)
            case 0x61...0x7A:
                values.append(ascii - 0x61)
            case 0x32...0x37:
                values.append(ascii - 0x32 + 26)
            default:
                throw Base32Error.invalidCharacter(character)
            }
        }

        let remainder = values.count % 8
        if remainder == 1 || remainder == 3 || remainder == 6 {
            throw Base32Error.invalidLength
        }
        guard !values.isEmpty else { return Data() }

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
}
