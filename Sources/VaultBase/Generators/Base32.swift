import Foundation

/// Errors thrown during RFC 4648 Base32 decoding.
public enum Base32Error: Error, Equatable, Sendable {
    case invalidCharacter(Character)
    case invalidLength
}

/// RFC 4648 Base32 decoder (case-insensitive, ignoring whitespace, hyphens, and `=` padding).
public enum Base32: Sendable {
    public static func decode(_ input: String) throws -> Data {
        let utf8 = input.utf8
        var output = Data()
        output.reserveCapacity((utf8.count * 5) / 8)
        var buffer: UInt32 = 0
        var bitsInBuffer = 0
        var symbolCount = 0

        var idx = utf8.startIndex
        while idx < utf8.endIndex {
            let byte = utf8[idx]
            let value: UInt8
            switch byte {
            case 0x20, 0x09, 0x0A, 0x0D, 0x2D, 0x3D:
                idx = utf8.index(after: idx)
                continue
            case 0x41...0x5A:
                value = byte - 0x41
            case 0x61...0x7A:
                value = byte - 0x61
            case 0x32...0x37:
                value = byte - 0x32 + 26
            default:
                output.withUnsafeMutableBytes(SecureBytes.erase)
                let badChar: Character = byte < 0x80 ? Character(UnicodeScalar(byte)) : input[idx]
                throw Base32Error.invalidCharacter(badChar)
            }
            symbolCount += 1
            buffer = (buffer << 5) | UInt32(value)
            bitsInBuffer += 5
            if bitsInBuffer >= 8 {
                bitsInBuffer -= 8
                output.append(UInt8((buffer >> bitsInBuffer) & 0xFF))
            }
            idx = utf8.index(after: idx)
        }

        let remainder = symbolCount % 8
        if remainder == 1 || remainder == 3 || remainder == 6 {
            output.withUnsafeMutableBytes(SecureBytes.erase)
            throw Base32Error.invalidLength
        }
        guard symbolCount > 0 else { return Data() }
        return output
    }
}
