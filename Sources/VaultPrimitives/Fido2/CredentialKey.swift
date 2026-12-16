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
            var seed = Data()
            seed.append(key.rawRepresentation)
            defer { seed.withUnsafeMutableBytes(SecureBytes.erase) }
            return ASN1DER.encodeEd25519PKCS8(seed: seed)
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
        var info = try ASN1DER.parsePKCS8PrivateKeyInfo(der)
        defer { info.privateKeyOctets.withUnsafeMutableBytes(SecureBytes.erase) }

        switch info.algorithmOID {
        case ASN1DERConstants.oidECPublicKey:
            guard info.version == 0 || info.version == 1,
                  info.parameterOID == ASN1DERConstants.oidPrime256v1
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
                var v1DER = ASN1DER.encodeECP256PKCS8V1(ecPrivateKeyDER: info.privateKeyOctets)
                defer { v1DER.withUnsafeMutableBytes(SecureBytes.erase) }
                do {
                    key = try P256.Signing.PrivateKey(derRepresentation: v1DER)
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

        case ASN1DERConstants.oidEd25519:
            guard info.parameterOID == nil, !info.hasNullParameter else {
                throw Fido2Error.invalidKey
            }
            var seed = try ASN1DER.parseEd25519PrivateKeyOctetString(info.privateKeyOctets)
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

// MARK: - Internal Minimal PKCS#8 Codec

enum ASN1DER {
    struct PKCS8PrivateKeyInfo {
        let version: UInt8
        let algorithmOID: [UInt8]
        let parameterOID: [UInt8]?
        let hasNullParameter: Bool
        var privateKeyOctets: Data
        let optionalPublicKey: Data?
    }

    /// Fixed 16-byte RFC 8410 v1 PKCS#8 prefix for a 32-byte Ed25519 private seed.
    private static let ed25519PKCS8Prefix: [UInt8] = [
        0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
        0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    ]

    static func encodeEd25519PKCS8(seed: Data) -> Data {
        var out = Data(capacity: ed25519PKCS8Prefix.count + seed.count)
        out.append(contentsOf: ed25519PKCS8Prefix)
        out.append(seed)
        return out
    }

    static func encodeECP256PKCS8V1(ecPrivateKeyDER: Data) -> Data {
        let version = ASN1DERWriter.encodeTLV(tag: ASN1DERConstants.tagInteger, content: [0x00])
        var algBody = Data()
        algBody.append(ASN1DERWriter.encodeTLV(tag: ASN1DERConstants.tagObjectIdentifier, content: ASN1DERConstants.oidECPublicKey))
        algBody.append(ASN1DERWriter.encodeTLV(tag: ASN1DERConstants.tagObjectIdentifier, content: ASN1DERConstants.oidPrime256v1))
        let algID = ASN1DERWriter.encodeSequence(algBody)
        var privateKeyField = ASN1DERWriter.encodeTLV(tag: ASN1DERConstants.tagOctetString, content: ecPrivateKeyDER)
        defer { privateKeyField.withUnsafeMutableBytes(SecureBytes.erase) }
        var body = Data()
        defer { body.withUnsafeMutableBytes(SecureBytes.erase) }
        body.append(version)
        body.append(algID)
        body.append(privateKeyField)
        return ASN1DERWriter.encodeSequence(body)
    }

    static func parsePKCS8PrivateKeyInfo(_ der: Data) throws -> PKCS8PrivateKeyInfo {
        do {
            return try der.withUnsafeBytes { bytes in
                var outer = ASN1DERReader(bytes)
                let seqRange = try outer.readElement(expectedTag: ASN1DERConstants.tagSequence)
                guard outer.isAtEnd else { throw Fido2Error.invalidKey }

                let seqBytes = UnsafeRawBufferPointer(rebasing: bytes[seqRange])
                var seq = ASN1DERReader(seqBytes)

                let versionRange = try seq.readElement(expectedTag: ASN1DERConstants.tagInteger)
                guard versionRange.count == 1 else { throw Fido2Error.invalidKey }
                let version = seqBytes[versionRange.lowerBound]
                guard version == 0 || version == 1 else { throw Fido2Error.invalidKey }

                let algSeqRange = try seq.readElement(expectedTag: ASN1DERConstants.tagSequence)
                let algSeqBytes = UnsafeRawBufferPointer(rebasing: seqBytes[algSeqRange])
                var algSeq = ASN1DERReader(algSeqBytes)
                let algOID = try algSeq.readOID()

                var parameterOID: [UInt8]?
                var hasNullParameter = false
                if let paramTag = algSeq.peekTag() {
                    if paramTag == ASN1DERConstants.tagNull {
                        let paramRange = try algSeq.readElement(expectedTag: ASN1DERConstants.tagNull)
                        guard paramRange.isEmpty else { throw Fido2Error.invalidKey }
                        hasNullParameter = true
                    } else if paramTag == ASN1DERConstants.tagObjectIdentifier {
                        parameterOID = try algSeq.readOID()
                    } else {
                        throw Fido2Error.invalidKey
                    }
                    guard algSeq.isAtEnd else { throw Fido2Error.invalidKey }
                }

                let privateKeyRange = try seq.readElement(expectedTag: ASN1DERConstants.tagOctetString)
                let privateKeyOctets = Data(seqBytes[privateKeyRange])

                var optionalPublicKey: Data?
                while let tag = seq.peekTag() {
                    if tag == ASN1DERConstants.tagContextSpecific0Constructed {
                        _ = try seq.readElement(expectedTag: tag)
                    } else if tag == ASN1DERConstants.tagContextSpecific1Primitive, version == 1, optionalPublicKey == nil {
                        let pubRange = try seq.readElement(expectedTag: tag)
                        optionalPublicKey = Data(seqBytes[pubRange])
                    } else {
                        throw Fido2Error.invalidKey
                    }
                }

                return PKCS8PrivateKeyInfo(
                    version: version,
                    algorithmOID: algOID,
                    parameterOID: parameterOID,
                    hasNullParameter: hasNullParameter,
                    privateKeyOctets: privateKeyOctets,
                    optionalPublicKey: optionalPublicKey
                )
            }
        } catch is ASN1DERError {
            throw Fido2Error.invalidKey
        }
    }

    static func parseEd25519PrivateKeyOctetString(_ data: Data) throws -> Data {
        do {
            return try data.withUnsafeBytes { bytes in
                var reader = ASN1DERReader(bytes)
                let seedRange = try reader.readElement(expectedTag: ASN1DERConstants.tagOctetString)
                guard reader.isAtEnd, seedRange.count == 32 else { throw Fido2Error.invalidKey }
                return Data(bytes[seedRange])
            }
        } catch is ASN1DERError {
            throw Fido2Error.invalidKey
        }
    }
}
