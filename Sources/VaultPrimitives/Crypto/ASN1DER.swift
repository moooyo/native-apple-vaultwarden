import Foundation

/// Shared strict canonical ASN.1 DER error surface for `VaultPrimitives` and `VaultCore`.
public enum ASN1DERError: Error, Equatable, Sendable {
    case invalidDER
}

/// Canonical ASN.1 DER tags and standard cryptographic OIDs shared by RSA, FIDO2, and SSH codecs.
public enum ASN1DERConstants {
    public static let tagInteger: UInt8 = 0x02
    public static let tagBitString: UInt8 = 0x03
    public static let tagOctetString: UInt8 = 0x04
    public static let tagNull: UInt8 = 0x05
    public static let tagObjectIdentifier: UInt8 = 0x06
    public static let tagSequence: UInt8 = 0x30
    public static let tagContextSpecific0Constructed: UInt8 = 0xA0
    public static let tagContextSpecific1Primitive: UInt8 = 0x81

    /// OID 1.2.840.10045.2.1 (`id-ecPublicKey`).
    public static let oidECPublicKey: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]
    /// OID 1.2.840.10045.3.1.7 (`prime256v1` / NIST P-256).
    public static let oidPrime256v1: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
    /// OID 1.3.132.0.34 (`secp384r1` / NIST P-384).
    public static let oidSecp384r1: [UInt8] = [0x2B, 0x81, 0x04, 0x00, 0x22]
    /// OID 1.3.132.0.35 (`secp521r1` / NIST P-521).
    public static let oidSecp521r1: [UInt8] = [0x2B, 0x81, 0x04, 0x00, 0x23]
    /// OID 1.3.101.112 (`id-Ed25519`).
    public static let oidEd25519: [UInt8] = [0x2B, 0x65, 0x70]
    /// OID 1.2.840.113549.1.1.1 (`rsaEncryption`).
    public static let oidRSAEncryption: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]
}

/// Zero-copy strict canonical ASN.1 DER reader operating directly on an `UnsafeRawBufferPointer`.
public struct ASN1DERReader {
    public let bytes: UnsafeRawBufferPointer
    public var offset: Int

    public init(_ bytes: UnsafeRawBufferPointer, offset: Int = 0) {
        self.bytes = bytes
        self.offset = offset
    }

    public var isAtEnd: Bool {
        offset == bytes.count
    }

    public func peekTag() -> UInt8? {
        guard offset < bytes.count else { return nil }
        return bytes[offset]
    }

    public mutating func readElement(expectedTag: UInt8) throws -> Range<Int> {
        guard offset < bytes.count, bytes[offset] == expectedTag else {
            throw ASN1DERError.invalidDER
        }
        offset += 1
        let length = try readLength()
        guard offset + length <= bytes.count else {
            throw ASN1DERError.invalidDER
        }
        let range = offset..<(offset + length)
        offset += length
        return range
    }

    public mutating func readOptionalElement(tag: UInt8) throws -> Range<Int>? {
        guard offset < bytes.count, bytes[offset] == tag else {
            return nil
        }
        return try readElement(expectedTag: tag)
    }

    public mutating func readOID() throws -> [UInt8] {
        let range = try readElement(expectedTag: ASN1DERConstants.tagObjectIdentifier)
        guard !range.isEmpty else {
            throw ASN1DERError.invalidDER
        }
        return Array(bytes[range])
    }

    /// Reads a canonical non-negative DER `INTEGER` and returns the byte range of its
    /// minimal unsigned big-endian magnitude (empty range represents zero).
    public mutating func readUnsignedIntegerRange() throws -> Range<Int> {
        let range = try readElement(expectedTag: ASN1DERConstants.tagInteger)
        guard !range.isEmpty else {
            throw ASN1DERError.invalidDER
        }
        let first = bytes[range.lowerBound]
        if (first & 0x80) != 0 {
            throw ASN1DERError.invalidDER
        }
        if first == 0x00 {
            if range.count == 1 {
                return range.upperBound..<range.upperBound
            }
            guard (bytes[range.lowerBound + 1] & 0x80) != 0 else {
                throw ASN1DERError.invalidDER
            }
            return (range.lowerBound + 1)..<range.upperBound
        }
        return range
    }

    public mutating func readSmallInteger() throws -> Int {
        let range = try readUnsignedIntegerRange()
        if range.isEmpty { return 0 }
        guard range.count <= 4 else {
            throw ASN1DERError.invalidDER
        }
        var value = 0
        for i in range {
            value = (value << 8) | Int(bytes[i])
        }
        return value
    }

    private mutating func readLength() throws -> Int {
        guard offset < bytes.count else {
            throw ASN1DERError.invalidDER
        }
        let first = bytes[offset]
        offset += 1
        if first < 0x80 {
            return Int(first)
        }
        let byteCount = Int(first & 0x7F)
        guard byteCount >= 1, byteCount <= 4, offset + byteCount <= bytes.count else {
            throw ASN1DERError.invalidDER
        }
        guard bytes[offset] != 0x00 else {
            throw ASN1DERError.invalidDER
        }
        var length = 0
        for _ in 0..<byteCount {
            length = (length << 8) | Int(bytes[offset])
            offset += 1
        }
        guard length >= 0x80 else {
            throw ASN1DERError.invalidDER
        }
        return length
    }
}

/// Canonical ASN.1 DER encoder supporting both `Data` and direct `SecretBox` writes.
public enum ASN1DERWriter {
    public static func lengthBytes(_ length: Int) -> [UInt8] {
        if length < 0x80 {
            return [UInt8(length)]
        } else if length <= 0xFF {
            return [0x81, UInt8(length)]
        } else if length <= 0xFFFF {
            return [0x82, UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)]
        } else if length <= 0xFF_FFFF {
            return [
                0x83,
                UInt8((length >> 16) & 0xFF),
                UInt8((length >> 8) & 0xFF),
                UInt8(length & 0xFF),
            ]
        } else {
            return [
                0x84,
                UInt8((length >> 24) & 0xFF),
                UInt8((length >> 16) & 0xFF),
                UInt8((length >> 8) & 0xFF),
                UInt8(length & 0xFF),
            ]
        }
    }

    public static func encodeTLV(tag: UInt8, content: Data) -> Data {
        let lenBytes = lengthBytes(content.count)
        var out = Data(capacity: 1 + lenBytes.count + content.count)
        out.append(tag)
        out.append(contentsOf: lenBytes)
        out.append(content)
        return out
    }

    public static func encodeTLV(tag: UInt8, content: [UInt8]) -> Data {
        encodeTLV(tag: tag, content: Data(content))
    }

    public static func encodeSequence(_ content: Data) -> Data {
        encodeTLV(tag: ASN1DERConstants.tagSequence, content: content)
    }

    /// Computes exact encoded DER `INTEGER` byte count for an unsigned big-endian magnitude.
    public static func unsignedIntegerEncodedLength(_ magnitude: [UInt8]) -> Int {
        let trimmed = stripLeadingZeros(magnitude)
        if trimmed.isEmpty {
            return 3
        }
        let needsSignPad = (trimmed[trimmed.startIndex] & 0x80) != 0
        let payloadLen = trimmed.count + (needsSignPad ? 1 : 0)
        return 1 + lengthBytes(payloadLen).count + payloadLen
    }

    /// Writes a canonical DER `INTEGER` for an unsigned big-endian magnitude directly into `dest`.
    public static func writeUnsignedInteger(
        _ magnitude: [UInt8],
        into dest: UnsafeMutableRawBufferPointer,
        at offset: inout Int
    ) {
        let trimmed = stripLeadingZeros(magnitude)
        if trimmed.isEmpty {
            dest[offset] = ASN1DERConstants.tagInteger
            dest[offset + 1] = 0x01
            dest[offset + 2] = 0x00
            offset += 3
            return
        }
        let needsSignPad = (trimmed[trimmed.startIndex] & 0x80) != 0
        let payloadLen = trimmed.count + (needsSignPad ? 1 : 0)
        let lenBytes = lengthBytes(payloadLen)
        dest[offset] = ASN1DERConstants.tagInteger
        offset += 1
        for b in lenBytes {
            dest[offset] = b
            offset += 1
        }
        if needsSignPad {
            dest[offset] = 0x00
            offset += 1
        }
        for b in trimmed {
            dest[offset] = b
            offset += 1
        }
    }

    public static func encodeUnsignedInteger(_ magnitude: Data) -> Data {
        var bytes = Array(magnitude)
        defer { bytes.withUnsafeMutableBytes(SecureBytes.erase) }
        let total = unsignedIntegerEncodedLength(bytes)
        var out = Data(count: total)
        out.withUnsafeMutableBytes { dest in
            var offset = 0
            writeUnsignedInteger(bytes, into: dest, at: &offset)
        }
        return out
    }

    private static func stripLeadingZeros(_ bytes: [UInt8]) -> ArraySlice<UInt8> {
        var idx = bytes.startIndex
        while idx < bytes.endIndex, bytes[idx] == 0x00 {
            idx += 1
        }
        return bytes[idx..<bytes.endIndex]
    }
}

/// Strict canonical standard Base64 decoder writing directly into a zeroizable `SecretBox`.
public enum StrictBase64 {
    public static func decodeIntoSecretBox(_ encoded: [UInt8]) throws -> SecretBox {
        guard encoded.count % 4 == 0, !encoded.isEmpty else {
            throw ASN1DERError.invalidDER
        }
        var padCount = 0
        if encoded[encoded.count - 1] == UInt8(ascii: "=") {
            padCount += 1
            if encoded[encoded.count - 2] == UInt8(ascii: "=") {
                padCount += 1
            }
        }

        let outLength = (encoded.count / 4) * 3 - padCount
        var box = SecretBox(count: outLength)
        try box.withUnsafeMutableBytes { dest in
            var outIdx = 0
            var i = 0
            while i < encoded.count {
                let c0 = encoded[i]
                let c1 = encoded[i + 1]
                let c2 = encoded[i + 2]
                let c3 = encoded[i + 3]
                let isLastBlock = (i + 4 == encoded.count)

                guard let v0 = base64Value(c0), let v1 = base64Value(c1) else {
                    throw ASN1DERError.invalidDER
                }

                if isLastBlock && padCount == 2 {
                    guard c2 == UInt8(ascii: "="), c3 == UInt8(ascii: "="), (v1 & 0x0F) == 0 else {
                        throw ASN1DERError.invalidDER
                    }
                    dest[outIdx] = (v0 << 2) | (v1 >> 4)
                    outIdx += 1
                } else if isLastBlock && padCount == 1 {
                    guard let v2 = base64Value(c2), c3 == UInt8(ascii: "="), (v2 & 0x03) == 0 else {
                        throw ASN1DERError.invalidDER
                    }
                    dest[outIdx] = (v0 << 2) | (v1 >> 4)
                    dest[outIdx + 1] = ((v1 & 0x0F) << 4) | (v2 >> 2)
                    outIdx += 2
                } else {
                    guard let v2 = base64Value(c2), let v3 = base64Value(c3) else {
                        throw ASN1DERError.invalidDER
                    }
                    dest[outIdx] = (v0 << 2) | (v1 >> 4)
                    dest[outIdx + 1] = ((v1 & 0x0F) << 4) | (v2 >> 2)
                    dest[outIdx + 2] = ((v2 & 0x03) << 6) | v3
                    outIdx += 3
                }
                i += 4
            }
        }
        return box
    }

    private static func base64Value(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 65...90: return byte - 65
        case 97...122: return byte - 71
        case 48...57: return byte + 4
        case 43: return 62
        case 47: return 63
        default: return nil
        }
    }
}
