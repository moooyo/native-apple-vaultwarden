import CryptoKit
import Foundation

/// A WebAuthn credential private key supporting CryptoKit-native ES256 (P-256)
/// and EdDSA (Ed25519) with PKCS#8 DER import/export.
public struct CredentialKey: Sendable {
    private enum Storage: Sendable {
        case es256(P256.Signing.PrivateKey)
        case edDSA(Curve25519.Signing.PrivateKey)
    }

    private let storage: Storage

    public var algorithm: COSEAlgorithm {
        switch storage {
        case .es256: return .es256
        case .edDSA: return .edDSA
        }
    }

    /// The PKCS#8 `PrivateKeyInfo` DER encoding of the private key.
    public var pkcs8Representation: Data {
        switch storage {
        case .es256(let key):
            return key.derRepresentation
        case .edDSA(let key):
            // CryptoKit's `rawRepresentation` exposes `key`'s own zero-on-deinit storage;
            // do not mutate it in place or copy into an extra intermediate `Data`.
            return PKCS8DER.encodeEd25519PKCS8(seed: key.rawRepresentation)
        }
    }

    public var cosePublicKey: COSEKey {
        switch storage {
        case .es256(let key): return .es256(publicKey: key.publicKey)
        case .edDSA(let key): return .edDSA(publicKey: key.publicKey)
        }
    }

    // MARK: - Key Generation & Import

    public static func generate(algorithm: COSEAlgorithm = .es256) throws -> CredentialKey {
        switch algorithm {
        case .es256: return CredentialKey(storage: .es256(P256.Signing.PrivateKey()))
        case .edDSA: return CredentialKey(storage: .edDSA(Curve25519.Signing.PrivateKey()))
        }
    }

    public init(algorithm: COSEAlgorithm = .es256) throws {
        self = try Self.generate(algorithm: algorithm)
    }

    /// Imports an ES256 (P-256) or EdDSA (Ed25519) credential key from PKCS#8 DER bytes.
    public init(pkcs8Representation der: Data) throws {
        var info = try PKCS8DER.parsePrivateKeyInfo(der)
        defer { info.privateKeyOctets.withUnsafeMutableBytes(SecureBytes.erase) }

        switch info.algorithmOID {
        case PKCS8DER.oidECPublicKey:
            guard info.version == 0 || info.version == 1,
                  info.parameterOID == PKCS8DER.oidPrime256v1
            else {
                throw Fido2Error.invalidKey
            }
            let key: P256.Signing.PrivateKey
            if info.version == 0 {
                do {
                    key = try P256.Signing.PrivateKey(derRepresentation: der)
                } catch {
                    throw Fido2Error.invalidKey
                }
            } else {
                var v0DER = try PKCS8DER.encodeECP256PKCS8V0(ecPrivateKeyDER: info.privateKeyOctets)
                defer { v0DER.withUnsafeMutableBytes(SecureBytes.erase) }
                do {
                    key = try P256.Signing.PrivateKey(derRepresentation: v0DER)
                } catch {
                    throw Fido2Error.invalidKey
                }
                if let optionalPubKey = info.optionalPublicKey {
                    let expectedX963 = key.publicKey.x963Representation
                    guard optionalPubKey.count == expectedX963.count + 1,
                          optionalPubKey.first == 0x00,
                          optionalPubKey.dropFirst().elementsEqual(expectedX963)
                    else {
                        throw Fido2Error.invalidKey
                    }
                }
            }
            self.storage = .es256(key)

        case PKCS8DER.oidEd25519:
            guard info.parameterOID == nil, !info.hasNullParameter else {
                throw Fido2Error.invalidKey
            }
            var seed = try PKCS8DER.parseEd25519Seed(info.privateKeyOctets)
            defer { seed.withUnsafeMutableBytes(SecureBytes.erase) }
            let key: Curve25519.Signing.PrivateKey
            do {
                key = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
            } catch {
                throw Fido2Error.invalidKey
            }
            if let optionalPubKey = info.optionalPublicKey {
                guard optionalPubKey.count == 33,
                      optionalPubKey.first == 0x00,
                      optionalPubKey.dropFirst().elementsEqual(key.publicKey.rawRepresentation)
                else {
                    throw Fido2Error.invalidKey
                }
            }
            self.storage = .edDSA(key)

        default:
            throw Fido2Error.invalidKey
        }
    }

    private init(storage: Storage) {
        self.storage = storage
    }

    // MARK: - Signing & Verification

    public func sign(_ payload: Data) throws -> Data {
        switch storage {
        case .es256(let key):
            do { return try key.signature(for: payload).derRepresentation }
            catch { throw Fido2Error.signingFailed }
        case .edDSA(let key):
            do { return try key.signature(for: payload) }
            catch { throw Fido2Error.signingFailed }
        }
    }

    public func verify(signature: Data, for payload: Data) throws -> Bool {
        switch storage {
        case .es256(let key):
            guard let ecdsaSig = try? P256.Signing.ECDSASignature(derRepresentation: signature) else {
                return false
            }
            return key.publicKey.isValidSignature(ecdsaSig, for: payload)
        case .edDSA(let key):
            return key.publicKey.isValidSignature(signature, for: payload)
        }
    }
}

// MARK: - Internal Minimal PKCS#8 DER Codec (ES256 / Ed25519 Only)

private enum PKCS8DER {
    static let tagInteger: UInt8 = 0x02
    static let tagOctetString: UInt8 = 0x04
    static let tagNull: UInt8 = 0x05
    static let tagOID: UInt8 = 0x06
    static let tagSequence: UInt8 = 0x30
    static let tagContext0Constructed: UInt8 = 0xA0
    static let tagContext1Primitive: UInt8 = 0x81

    static let oidECPublicKey: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]
    static let oidPrime256v1: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
    static let oidEd25519: [UInt8] = [0x2B, 0x65, 0x70]

    /// Fixed 16-byte RFC 8410 v0 PKCS#8 prefix for a 32-byte Ed25519 private seed.
    private static let ed25519Prefix: [UInt8] = [
        0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
        0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    ]

    /// Fixed DER encoding of `version = 0 || AlgorithmIdentifier(id-ecPublicKey, prime256v1)`.
    private static let ecP256V0Prefix: [UInt8] = [
        0x02, 0x01, 0x00,
        0x30, 0x13,
        0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
    ]

    struct PrivateKeyInfo {
        let version: UInt8
        let algorithmOID: [UInt8]
        let parameterOID: [UInt8]?
        let hasNullParameter: Bool
        var privateKeyOctets: Data
        let optionalPublicKey: Data?
    }

    private struct Reader {
        let bytes: UnsafeRawBufferPointer
        var offset: Int = 0

        var isAtEnd: Bool { offset == bytes.count }
        func peekTag() -> UInt8? { offset < bytes.count ? bytes[offset] : nil }

        mutating func readElement(tag: UInt8) throws -> Range<Int> {
            guard offset < bytes.count, bytes[offset] == tag else { throw Fido2Error.invalidKey }
            offset += 1
            let length = try readLength()
            guard length <= bytes.count - offset else { throw Fido2Error.invalidKey }
            let range = offset..<(offset + length)
            offset += length
            return range
        }

        mutating func readOID() throws -> [UInt8] {
            let range = try readElement(tag: PKCS8DER.tagOID)
            guard !range.isEmpty else { throw Fido2Error.invalidKey }
            return Array(bytes[range])
        }

        private mutating func readLength() throws -> Int {
            guard offset < bytes.count else { throw Fido2Error.invalidKey }
            let first = bytes[offset]
            offset += 1
            if first < 0x80 { return Int(first) }
            let byteCount = Int(first & 0x7F)
            guard (1...4).contains(byteCount), byteCount <= bytes.count - offset, bytes[offset] != 0x00 else {
                throw Fido2Error.invalidKey
            }
            var length = 0
            for _ in 0..<byteCount {
                length = (length << 8) | Int(bytes[offset])
                offset += 1
            }
            guard length >= 0x80 else { throw Fido2Error.invalidKey }
            return length
        }
    }

    static func encodeEd25519PKCS8(seed: Data) -> Data {
        var out = Data(capacity: ed25519Prefix.count + seed.count)
        out.append(contentsOf: ed25519Prefix)
        out.append(seed)
        return out
    }

    /// Re-wraps an RFC 5958 v1 P-256 `ECPrivateKey` octet string as canonical v0 PKCS#8 for CryptoKit.
    static func encodeECP256PKCS8V0(ecPrivateKeyDER: Data) throws -> Data {
        var privateKeyField = try encodeTLV(tag: tagOctetString, content: ecPrivateKeyDER)
        defer { privateKeyField.withUnsafeMutableBytes(SecureBytes.erase) }
        var body = Data(capacity: ecP256V0Prefix.count + privateKeyField.count)
        defer { body.withUnsafeMutableBytes(SecureBytes.erase) }
        body.append(contentsOf: ecP256V0Prefix)
        body.append(privateKeyField)
        return try encodeTLV(tag: tagSequence, content: body)
    }

    static func parsePrivateKeyInfo(_ der: Data) throws -> PrivateKeyInfo {
        try der.withUnsafeBytes { bytes in
            var outer = Reader(bytes: bytes)
            let seqRange = try outer.readElement(tag: tagSequence)
            guard outer.isAtEnd else { throw Fido2Error.invalidKey }

            let seqBytes = UnsafeRawBufferPointer(rebasing: bytes[seqRange])
            var seq = Reader(bytes: seqBytes)

            let versionRange = try seq.readElement(tag: tagInteger)
            guard versionRange.count == 1 else { throw Fido2Error.invalidKey }
            let version = seqBytes[versionRange.lowerBound]
            guard version == 0 || version == 1 else { throw Fido2Error.invalidKey }

            let algSeqRange = try seq.readElement(tag: tagSequence)
            let algSeqBytes = UnsafeRawBufferPointer(rebasing: seqBytes[algSeqRange])
            var algSeq = Reader(bytes: algSeqBytes)
            let algOID = try algSeq.readOID()

            var parameterOID: [UInt8]?
            var hasNullParameter = false
            if let paramTag = algSeq.peekTag() {
                if paramTag == tagNull {
                    guard try algSeq.readElement(tag: tagNull).isEmpty else { throw Fido2Error.invalidKey }
                    hasNullParameter = true
                } else if paramTag == tagOID {
                    parameterOID = try algSeq.readOID()
                } else {
                    throw Fido2Error.invalidKey
                }
                guard algSeq.isAtEnd else { throw Fido2Error.invalidKey }
            }

            let privateKeyRange = try seq.readElement(tag: tagOctetString)
            let privateKeyOctets = Data(seqBytes[privateKeyRange])

            var optionalPublicKey: Data?
            while let tag = seq.peekTag() {
                if tag == tagContext0Constructed {
                    _ = try seq.readElement(tag: tag)
                } else if tag == tagContext1Primitive, version == 1, optionalPublicKey == nil {
                    optionalPublicKey = Data(seqBytes[try seq.readElement(tag: tag)])
                } else {
                    throw Fido2Error.invalidKey
                }
            }

            return PrivateKeyInfo(
                version: version,
                algorithmOID: algOID,
                parameterOID: parameterOID,
                hasNullParameter: hasNullParameter,
                privateKeyOctets: privateKeyOctets,
                optionalPublicKey: optionalPublicKey
            )
        }
    }

    static func parseEd25519Seed(_ data: Data) throws -> Data {
        try data.withUnsafeBytes { bytes in
            var reader = Reader(bytes: bytes)
            let seedRange = try reader.readElement(tag: tagOctetString)
            guard reader.isAtEnd, seedRange.count == 32 else { throw Fido2Error.invalidKey }
            return Data(bytes[seedRange])
        }
    }

    private static func encodeTLV(tag: UInt8, content: Data) throws -> Data {
        let len = content.count
        guard len >= 0, len <= 0xFFFF_FFFF else { throw Fido2Error.invalidKey }
        var out = Data(capacity: 6 + len)
        out.append(tag)
        if len < 0x80 {
            out.append(UInt8(len))
        } else if len <= 0xFF {
            out.append(contentsOf: [0x81, UInt8(len)])
        } else if len <= 0xFFFF {
            out.append(contentsOf: [0x82, UInt8((len >> 8) & 0xFF), UInt8(len & 0xFF)])
        } else if len <= 0xFF_FFFF {
            out.append(contentsOf: [0x83, UInt8((len >> 16) & 0xFF), UInt8((len >> 8) & 0xFF), UInt8(len & 0xFF)])
        } else {
            out.append(contentsOf: [
                0x84,
                UInt8((len >> 24) & 0xFF),
                UInt8((len >> 16) & 0xFF),
                UInt8((len >> 8) & 0xFF),
                UInt8(len & 0xFF),
            ])
        }
        out.append(content)
        return out
    }
}
