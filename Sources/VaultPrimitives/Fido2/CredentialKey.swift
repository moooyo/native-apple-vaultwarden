import CryptoKit
import Foundation
import Security

/// A WebAuthn credential private key supporting ES256 (P-256), EdDSA (Ed25519),
/// and RS256 (RSA-2048) with PKCS#8 DER import/export.
public struct CredentialKey: Sendable {
    private enum Storage: Sendable {
        case es256(P256.Signing.PrivateKey)
        case edDSA(Curve25519.Signing.PrivateKey)
        case rs256(RSAPrivateKeyBox)
    }

    /// Thread-safe wrapper around an in-memory RSA `SecKey` pair that zeroes its PKCS#8 and
    /// canonical PKCS#1 buffers on `deinit`.
    private final class RSAPrivateKeyBox: @unchecked Sendable {
        let privateKey: SecKey
        let publicKey: SecKey
        private var pkcs8Bytes: [UInt8]
        private var pkcs1Bytes: [UInt8]
        let coseKey: COSEKey

        var pkcs8Representation: Data {
            Data(pkcs8Bytes)
        }

        var pkcs1Representation: Data {
            Data(pkcs1Bytes)
        }

        init(
            privateKey: SecKey,
            publicKey: SecKey,
            pkcs8Representation: Data,
            pkcs1Representation: Data,
            coseKey: COSEKey
        ) {
            self.privateKey = privateKey
            self.publicKey = publicKey
            self.pkcs8Bytes = Array(pkcs8Representation)
            self.pkcs1Bytes = Array(pkcs1Representation)
            self.coseKey = coseKey
        }

        deinit {
            pkcs8Bytes.withUnsafeMutableBytes(SecureBytes.erase)
            pkcs1Bytes.withUnsafeMutableBytes(SecureBytes.erase)
        }
    }

    private let storage: Storage

    /// The COSE algorithm for this credential key.
    public var algorithm: COSEAlgorithm {
        switch storage {
        case .es256:
            return .es256
        case .edDSA:
            return .edDSA
        case .rs256:
            return .rs256
        }
    }

    /// The PKCS#8 `PrivateKeyInfo` DER encoding of the private key.
    public var pkcs8Representation: Data {
        switch storage {
        case .es256(let key):
            return key.derRepresentation
        case .edDSA(let key):
            // Copy rawRepresentation into an isolated buffer before erasing — CryptoKit's
            // rawRepresentation may share storage with the PrivateKey's internal seed buffer.
            var seed = Data()
            seed.append(key.rawRepresentation)
            defer { seed.withUnsafeMutableBytes(SecureBytes.erase) }
            return ASN1DER.encodeEd25519PKCS8(seed: seed)
        case .rs256(let box):
            return box.pkcs8Representation
        }
    }

    /// Canonical private key material invariant to PKCS#8 v1/v2 wrapper differences:
    /// - ES256: 32-byte raw P-256 scalar
    /// - EdDSA: 32-byte raw Ed25519 seed
    /// - RS256: canonical PKCS#1 `RSAPrivateKey` DER
    ///
    /// Callers MUST zero the returned mutable buffer with `SecureBytes.erase` after use.
    var canonicalPRFKeyMaterial: Data {
        switch storage {
        case .es256(let key):
            var copy = Data()
            copy.append(key.rawRepresentation)
            return copy
        case .edDSA(let key):
            var copy = Data()
            copy.append(key.rawRepresentation)
            return copy
        case .rs256(let box):
            return box.pkcs1Representation
        }
    }

    /// The corresponding COSE public key.
    public var cosePublicKey: COSEKey {
        switch storage {
        case .es256(let key):
            return .es256(publicKey: key.publicKey)
        case .edDSA(let key):
            return .edDSA(publicKey: key.publicKey)
        case .rs256(let box):
            return box.coseKey
        }
    }

    // MARK: - Key Generation & Import

    /// Generates a fresh credential key pair for `algorithm`.
    public static func generate(algorithm: COSEAlgorithm = .es256) throws -> CredentialKey {
        switch algorithm {
        case .es256:
            return CredentialKey(storage: .es256(P256.Signing.PrivateKey()))

        case .edDSA:
            return CredentialKey(storage: .edDSA(Curve25519.Signing.PrivateKey()))

        case .rs256:
            let attributes: [CFString: Any] = [
                kSecAttrKeyType: kSecAttrKeyTypeRSA,
                kSecAttrKeySizeInBits: 2048,
            ]
            var cfError: Unmanaged<CFError>?
            defer { cfError?.release() }
            guard let secKey = SecKeyCreateRandomKey(attributes as CFDictionary, &cfError) else {
                throw Fido2Error.keyGenerationFailed
            }
            let box = try Self.makeRSABox(from: secKey)
            return CredentialKey(storage: .rs256(box))

        case .es384, .es512, .ps256, .rs384, .rs512:
            throw Fido2Error.keyGenerationFailed
        }
    }

    /// Generates a fresh credential key pair for `algorithm`.
    public init(algorithm: COSEAlgorithm = .es256) throws {
        self = try Self.generate(algorithm: algorithm)
    }

    /// Imports a credential key from PKCS#8 `PrivateKeyInfo` DER bytes.
    ///
    /// Automatically identifies ES256 (P-256), EdDSA (Ed25519), or RS256 (RSA)
    /// from the PKCS#8 `AlgorithmIdentifier`.
    public init(pkcs8Representation der: Data) throws {
        var info = try ASN1DER.parsePKCS8PrivateKeyInfo(der)
        defer { info.privateKeyOctets.withUnsafeMutableBytes(SecureBytes.erase) }

        switch info.algorithmOID {
        case ASN1DERConstants.oidECPublicKey:
            guard info.version == 0 || info.version == 1,
                  let paramOID = info.parameterOID,
                  paramOID == ASN1DERConstants.oidPrime256v1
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
                // RFC 5958 v2 EC PrivateKeyInfo: re-wrap the inner SEC1 ECPrivateKey as canonical v1
                // and verify optional [1] publicKey when present.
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
                // RFC 8410 Section 7: IMPLICIT BIT STRING begins with 0x00 unused-bits byte.
                guard optionalPubKey.count == 33,
                      optionalPubKey.first == 0x00,
                      optionalPubKey.dropFirst().elementsEqual(key.publicKey.rawRepresentation)
                else {
                    throw Fido2Error.invalidKey
                }
            }
            self.storage = .edDSA(key)

        case ASN1DERConstants.oidRSAEncryption:
            // RFC 3447 / RFC 5958: rsaEncryption AlgorithmIdentifier requires ASN.1 NULL parameter.
            guard (info.version == 0 || info.version == 1),
                  info.parameterOID == nil,
                  info.hasNullParameter else {
                throw Fido2Error.invalidKey
            }
            let attributes: [CFString: Any] = [
                kSecAttrKeyType: kSecAttrKeyTypeRSA,
                kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            ]
            let secKey: SecKey = try autoreleasepool {
                try info.privateKeyOctets.withUnsafeBytes { rawBuffer in
                    guard !rawBuffer.isEmpty,
                          let base = rawBuffer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                          let cfKeyData = CFDataCreateWithBytesNoCopy(
                              kCFAllocatorDefault,
                              base,
                              rawBuffer.count,
                              kCFAllocatorNull
                          ) else {
                        throw Fido2Error.invalidKey
                    }
                    var cfError: Unmanaged<CFError>?
                    defer { cfError?.release() }
                    guard let created = SecKeyCreateWithData(
                        cfKeyData,
                        attributes as CFDictionary,
                        &cfError
                    ) else {
                        throw Fido2Error.invalidKey
                    }
                    return created
                }
            }
            guard SecKeyGetBlockSize(secKey) >= COSEKey.minimumRSAModulusBytes else {
                throw Fido2Error.invalidKey
            }
            let box = try Self.makeRSABox(from: secKey)
            self.storage = .rs256(box)

        default:
            throw Fido2Error.invalidKey
        }
    }

    private init(storage: Storage) {
        self.storage = storage
    }

    private static func copyMutableData(from cfData: CFData) -> Data {
        let length = CFDataGetLength(cfData)
        guard length > 0, let ptr = CFDataGetBytePtr(cfData) else {
            return Data()
        }
        var copy = Data(count: length)
        copy.withUnsafeMutableBytes { dest in
            dest.copyMemory(from: UnsafeRawBufferPointer(start: ptr, count: length))
        }
        return copy
    }

    private static func makeRSABox(from privateKey: SecKey) throws -> RSAPrivateKeyBox {
        guard SecKeyGetBlockSize(privateKey) >= COSEKey.minimumRSAModulusBytes else {
            throw Fido2Error.invalidKey
        }
        return try autoreleasepool {
            var privExportError: Unmanaged<CFError>?
            defer { privExportError?.release() }
            guard let pkcs1PrivateCF = SecKeyCopyExternalRepresentation(privateKey, &privExportError) else {
                throw Fido2Error.invalidKey
            }
            // Copy raw bytes out of immutable CFData directly into a uniquely-owned mutable Data
            // so SecureBytes.erase zeroes the actual buffer instead of triggering CoW.
            var pkcs1Private = copyMutableData(from: pkcs1PrivateCF)
            guard !pkcs1Private.isEmpty else {
                throw Fido2Error.invalidKey
            }
            defer { pkcs1Private.withUnsafeMutableBytes(SecureBytes.erase) }

            guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
                throw Fido2Error.invalidKey
            }
            var pubExportError: Unmanaged<CFError>?
            defer { pubExportError?.release() }
            guard let pkcs1PublicCF = SecKeyCopyExternalRepresentation(publicKey, &pubExportError) else {
                throw Fido2Error.invalidKey
            }
            let pkcs1Public = copyMutableData(from: pkcs1PublicCF)
            let coseKey = try COSEKey.rs256(pkcs1PublicKey: pkcs1Public)
            guard case .rs256(let modulus, _) = coseKey, modulus.count >= COSEKey.minimumRSAModulusBytes else {
                throw Fido2Error.invalidKey
            }
            var pkcs8 = ASN1DER.encodeRSAPKCS8(pkcs1PrivateKey: pkcs1Private)
            defer { pkcs8.withUnsafeMutableBytes(SecureBytes.erase) }
            return RSAPrivateKeyBox(
                privateKey: privateKey,
                publicKey: publicKey,
                pkcs8Representation: pkcs8,
                pkcs1Representation: pkcs1Private,
                coseKey: coseKey
            )
        }
    }

    // MARK: - Signing & Verification

    /// Signs `payload` according to this key's WebAuthn COSE algorithm:
    /// - `.es256`: ASN.1 DER ECDSA signature over SHA-256(payload).
    /// - `.edDSA`: raw 64-byte PureEdDSA (Ed25519) signature over payload.
    /// - `.rs256`: RSASSA-PKCS1-v1_5 SHA-256 signature over payload.
    public func sign(_ payload: Data) throws -> Data {
        switch storage {
        case .es256(let key):
            do {
                return try key.signature(for: payload).derRepresentation
            } catch {
                throw Fido2Error.signingFailed
            }

        case .edDSA(let key):
            do {
                return try key.signature(for: payload)
            } catch {
                throw Fido2Error.signingFailed
            }

        case .rs256(let box):
            var cfError: Unmanaged<CFError>?
            defer { cfError?.release() }
            guard let signatureCF = SecKeyCreateSignature(
                box.privateKey,
                .rsaSignatureMessagePKCS1v15SHA256,
                payload as CFData,
                &cfError
            ) else {
                throw Fido2Error.signingFailed
            }
            return Self.copyMutableData(from: signatureCF)
        }
    }

    /// Verifies `signature` over `payload` using this key's public key.
    public func verify(signature: Data, for payload: Data) throws -> Bool {
        switch storage {
        case .es256(let key):
            guard let ecdsaSig = try? P256.Signing.ECDSASignature(derRepresentation: signature) else {
                return false
            }
            return key.publicKey.isValidSignature(ecdsaSig, for: payload)

        case .edDSA(let key):
            return key.publicKey.isValidSignature(signature, for: payload)

        case .rs256(let box):
            var cfError: Unmanaged<CFError>?
            defer { cfError?.release() }
            return SecKeyVerifySignature(
                box.publicKey,
                .rsaSignatureMessagePKCS1v15SHA256,
                payload as CFData,
                signature as CFData,
                &cfError
            )
        }
    }
}

// MARK: - Internal ASN.1 DER Codec

/// PKCS#8 and PKCS#1 key-envelope codec backed by shared `ASN1DERReader` / `ASN1DERWriter`.
enum ASN1DER {
    struct PKCS8PrivateKeyInfo {
        let version: UInt8
        let algorithmOID: [UInt8]
        let parameterOID: [UInt8]?
        let hasNullParameter: Bool
        var privateKeyOctets: Data
        let optionalPublicKey: Data?
    }

    // MARK: - Encoding

    /// Encodes a 32-byte Ed25519 seed as RFC 8410 PKCS#8 `PrivateKeyInfo` DER (48 bytes).
    static func encodeEd25519PKCS8(seed: Data) -> Data {
        let version = ASN1DERWriter.encodeTLV(tag: ASN1DERConstants.tagInteger, content: [0x00])
        let algID = ASN1DERWriter.encodeSequence(
            ASN1DERWriter.encodeTLV(tag: ASN1DERConstants.tagObjectIdentifier, content: ASN1DERConstants.oidEd25519)
        )
        var curvePrivateKey = ASN1DERWriter.encodeTLV(tag: ASN1DERConstants.tagOctetString, content: seed)
        defer { curvePrivateKey.withUnsafeMutableBytes(SecureBytes.erase) }
        var privateKeyField = ASN1DERWriter.encodeTLV(tag: ASN1DERConstants.tagOctetString, content: curvePrivateKey)
        defer { privateKeyField.withUnsafeMutableBytes(SecureBytes.erase) }
        var body = Data()
        defer { body.withUnsafeMutableBytes(SecureBytes.erase) }
        body.append(version)
        body.append(algID)
        body.append(privateKeyField)
        return ASN1DERWriter.encodeSequence(body)
    }

    /// Wraps an inner SEC1 `ECPrivateKey` DER blob in canonical RFC 5208 v1 PKCS#8 `PrivateKeyInfo` DER for P-256.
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

    /// Wraps a PKCS#1 `RSAPrivateKey` DER blob in RFC 5208 PKCS#8 `PrivateKeyInfo` DER.
    static func encodeRSAPKCS8(pkcs1PrivateKey: Data) -> Data {
        let version = ASN1DERWriter.encodeTLV(tag: ASN1DERConstants.tagInteger, content: [0x00])
        var algBody = Data()
        algBody.append(ASN1DERWriter.encodeTLV(tag: ASN1DERConstants.tagObjectIdentifier, content: ASN1DERConstants.oidRSAEncryption))
        algBody.append(ASN1DERWriter.encodeTLV(tag: ASN1DERConstants.tagNull, content: Data()))
        let algID = ASN1DERWriter.encodeSequence(algBody)
        var privateKeyField = ASN1DERWriter.encodeTLV(tag: ASN1DERConstants.tagOctetString, content: pkcs1PrivateKey)
        defer { privateKeyField.withUnsafeMutableBytes(SecureBytes.erase) }
        var body = Data()
        defer { body.withUnsafeMutableBytes(SecureBytes.erase) }
        body.append(version)
        body.append(algID)
        body.append(privateKeyField)
        return ASN1DERWriter.encodeSequence(body)
    }

    /// Encodes RSA `(n, e)` as PKCS#1 `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`.
    static func encodeRSAPublicKeyPKCS1(modulus: Data, exponent: Data) -> Data {
        var body = Data()
        body.append(ASN1DERWriter.encodeUnsignedInteger(modulus))
        body.append(ASN1DERWriter.encodeUnsignedInteger(exponent))
        return ASN1DERWriter.encodeSequence(body)
    }

    // MARK: - Decoding

    static func parsePKCS8PrivateKeyInfo(_ der: Data) throws -> PKCS8PrivateKeyInfo {
        do {
            return try der.withUnsafeBytes { bytes in
                var outer = ASN1DERReader(bytes)
                let seqRange = try outer.readElement(expectedTag: ASN1DERConstants.tagSequence)
                guard outer.isAtEnd else {
                    throw Fido2Error.invalidKey
                }

                let seqBytes = UnsafeRawBufferPointer(rebasing: bytes[seqRange])
                var seq = ASN1DERReader(seqBytes)

                let versionRange = try seq.readElement(expectedTag: ASN1DERConstants.tagInteger)
                guard versionRange.count == 1 else {
                    throw Fido2Error.invalidKey
                }
                let version = seqBytes[versionRange.lowerBound]
                guard version == 0 || version == 1 else {
                    throw Fido2Error.invalidKey
                }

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
                    guard algSeq.isAtEnd else {
                        throw Fido2Error.invalidKey
                    }
                }

                let privateKeyRange = try seq.readElement(expectedTag: ASN1DERConstants.tagOctetString)
                let privateKeyOctets = Data(seqBytes[privateKeyRange])

                var optionalPublicKey: Data?
                while let tag = seq.peekTag() {
                    if tag == ASN1DERConstants.tagContextSpecific0Constructed {
                        // Optional [0] Attributes.
                        _ = try seq.readElement(expectedTag: tag)
                    } else if tag == ASN1DERConstants.tagContextSpecific1Primitive, version == 1, optionalPublicKey == nil {
                        // Optional [1] IMPLICIT PublicKey (RFC 5958 / RFC 8410).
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
                guard reader.isAtEnd, seedRange.count == 32 else {
                    throw Fido2Error.invalidKey
                }
                return Data(bytes[seedRange])
            }
        } catch is ASN1DERError {
            throw Fido2Error.invalidKey
        }
    }

    static func parseRSAPublicKeyPKCS1(_ der: Data) throws -> (modulus: Data, exponent: Data) {
        do {
            return try der.withUnsafeBytes { bytes in
                var outer = ASN1DERReader(bytes)
                let seqRange = try outer.readElement(expectedTag: ASN1DERConstants.tagSequence)
                guard outer.isAtEnd else {
                    throw Fido2Error.invalidKey
                }

                let seqBytes = UnsafeRawBufferPointer(rebasing: bytes[seqRange])
                var seq = ASN1DERReader(seqBytes)
                let nRange = try seq.readUnsignedIntegerRange()
                let eRange = try seq.readUnsignedIntegerRange()
                guard seq.isAtEnd, !nRange.isEmpty, !eRange.isEmpty else {
                    throw Fido2Error.invalidKey
                }

                return (Data(seqBytes[nRange]), Data(seqBytes[eRange]))
            }
        } catch is ASN1DERError {
            throw Fido2Error.invalidKey
        }
    }
}
