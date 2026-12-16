import Foundation

/// Shared strict canonical ASN.1 DER error surface for `VaultPrimitives`.
public enum ASN1DERError: Error, Equatable, Sendable {
    case invalidDER
}

/// Canonical ASN.1 DER tags and cryptographic OIDs used for PKCS#8 FIDO2 EC/Ed25519 keys.
public enum ASN1DERConstants {
    public static let tagInteger: UInt8 = 0x02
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
    /// OID 1.3.101.112 (`id-Ed25519`).
    public static let oidEd25519: [UInt8] = [0x2B, 0x65, 0x70]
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

    public mutating func readOID() throws -> [UInt8] {
        let range = try readElement(expectedTag: ASN1DERConstants.tagObjectIdentifier)
        guard !range.isEmpty else {
            throw ASN1DERError.invalidDER
        }
        return Array(bytes[range])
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

/// Minimal canonical ASN.1 DER TLV/SEQUENCE encoder for PKCS#8 key wrapping.
public enum ASN1DERWriter {
    public static func lengthBytes(_ length: Int) -> [UInt8] {
        if length < 0x80 {
            return [UInt8(length)]
        } else if length <= 0xFF {
            return [0x81, UInt8(length)]
        } else if length <= 0xFFFF {
            return [0x82, UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)]
        } else if length <= 0xFF_FFFF {
            return [0x83, UInt8((length >> 16) & 0xFF), UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)]
        } else {
            return [0x84, UInt8((length >> 24) & 0xFF), UInt8((length >> 16) & 0xFF), UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)]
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
}
