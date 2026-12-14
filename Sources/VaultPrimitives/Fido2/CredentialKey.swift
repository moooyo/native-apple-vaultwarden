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
        case ASN1DER.oidECPublicKey:
            guard info.version == 0 || info.version == 1,
                  let paramOID = info.parameterOID,
                  paramOID == ASN1DER.oidPrime256v1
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

        case ASN1DER.oidEd25519:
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

        case ASN1DER.oidRSAEncryption:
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

/// Minimal strict ASN.1 DER reader and writer for PKCS#8 and PKCS#1 key envelopes.
enum ASN1DER {
    static let tagInteger: UInt8 = 0x02
    static let tagOctetString: UInt8 = 0x04
    static let tagNull: UInt8 = 0x05
    static let tagObjectIdentifier: UInt8 = 0x06
    static let tagSequence: UInt8 = 0x30
    static let tagContextSpecific0Constructed: UInt8 = 0xA0
    static let tagContextSpecific1Primitive: UInt8 = 0x81

    /// OID 1.2.840.10045.2.1 (`id-ecPublicKey`).
    static let oidECPublicKey: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]
    /// OID 1.2.840.10045.3.1.7 (`prime256v1` / NIST P-256).
    static let oidPrime256v1: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
    /// OID 1.3.101.112 (`id-Ed25519`).
    static let oidEd25519: [UInt8] = [0x2B, 0x65, 0x70]
    /// OID 1.2.840.113549.1.1.1 (`rsaEncryption`).
    static let oidRSAEncryption: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]

    struct PKCS8PrivateKeyInfo {
        let version: UInt8
        let algorithmOID: [UInt8]
        let parameterOID: [UInt8]?
        let hasNullParameter: Bool
        var privateKeyOctets: Data
        let optionalPublicKey: Data?
    }

    // MARK: - Encoding

    static func encodeTLV(tag: UInt8, content: Data) -> Data {
        var result = Data()
        result.append(tag)
        encodeLength(content.count, into: &result)
        result.append(content)
        return result
    }

    static func encodeTLV(tag: UInt8, content: [UInt8]) -> Data {
        encodeTLV(tag: tag, content: Data(content))
    }

    static func encodeLength(_ length: Int, into output: inout Data) {
        if length < 0x80 {
            output.append(UInt8(length))
            return
        }
        var bytes: [UInt8] = []
        var remaining = length
        while remaining > 0 {
            bytes.append(UInt8(remaining & 0xFF))
            remaining >>= 8
        }
        bytes.reverse()
        output.append(0x80 | UInt8(bytes.count))
        output.append(contentsOf: bytes)
    }

    static func encodePositiveInteger(_ unsignedBigEndian: Data) -> Data {
        let stripped = unsignedBigEndian.drop { $0 == 0 }
        var body = Data()
        if let first = stripped.first {
            if first & 0x80 != 0 {
                body.append(0x00)
            }
            body.append(contentsOf: stripped)
        } else {
            body.append(0x00)
        }
        return encodeTLV(tag: tagInteger, content: body)
    }

    /// Encodes a 32-byte Ed25519 seed as RFC 8410 PKCS#8 `PrivateKeyInfo` DER (48 bytes).
    static func encodeEd25519PKCS8(seed: Data) -> Data {
        let version = encodeTLV(tag: tagInteger, content: [0x00])
        let algID = encodeTLV(
            tag: tagSequence,
            content: encodeTLV(tag: tagObjectIdentifier, content: oidEd25519)
        )
        var curvePrivateKey = encodeTLV(tag: tagOctetString, content: seed)
        defer { curvePrivateKey.withUnsafeMutableBytes(SecureBytes.erase) }
        var privateKeyField = encodeTLV(tag: tagOctetString, content: curvePrivateKey)
        defer { privateKeyField.withUnsafeMutableBytes(SecureBytes.erase) }
        var body = Data()
        defer { body.withUnsafeMutableBytes(SecureBytes.erase) }
        body.append(version)
        body.append(algID)
        body.append(privateKeyField)
        return encodeTLV(tag: tagSequence, content: body)
    }

    /// Wraps an inner SEC1 `ECPrivateKey` DER blob in canonical RFC 5208 v1 PKCS#8 `PrivateKeyInfo` DER for P-256.
    static func encodeECP256PKCS8V1(ecPrivateKeyDER: Data) -> Data {
        let version = encodeTLV(tag: tagInteger, content: [0x00])
        var algBody = Data()
        algBody.append(encodeTLV(tag: tagObjectIdentifier, content: oidECPublicKey))
        algBody.append(encodeTLV(tag: tagObjectIdentifier, content: oidPrime256v1))
        let algID = encodeTLV(tag: tagSequence, content: algBody)
        var privateKeyField = encodeTLV(tag: tagOctetString, content: ecPrivateKeyDER)
        defer { privateKeyField.withUnsafeMutableBytes(SecureBytes.erase) }
        var body = Data()
        defer { body.withUnsafeMutableBytes(SecureBytes.erase) }
        body.append(version)
        body.append(algID)
        body.append(privateKeyField)
        return encodeTLV(tag: tagSequence, content: body)
    }

    /// Wraps a PKCS#1 `RSAPrivateKey` DER blob in RFC 5208 PKCS#8 `PrivateKeyInfo` DER.
    static func encodeRSAPKCS8(pkcs1PrivateKey: Data) -> Data {
        let version = encodeTLV(tag: tagInteger, content: [0x00])
        var algBody = Data()
        algBody.append(encodeTLV(tag: tagObjectIdentifier, content: oidRSAEncryption))
        algBody.append(encodeTLV(tag: tagNull, content: Data()))
        let algID = encodeTLV(tag: tagSequence, content: algBody)
        var privateKeyField = encodeTLV(tag: tagOctetString, content: pkcs1PrivateKey)
        defer { privateKeyField.withUnsafeMutableBytes(SecureBytes.erase) }
        var body = Data()
        defer { body.withUnsafeMutableBytes(SecureBytes.erase) }
        body.append(version)
        body.append(algID)
        body.append(privateKeyField)
        return encodeTLV(tag: tagSequence, content: body)
    }

    /// Encodes RSA `(n, e)` as PKCS#1 `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`.
    static func encodeRSAPublicKeyPKCS1(modulus: Data, exponent: Data) -> Data {
        var body = Data()
        body.append(encodePositiveInteger(modulus))
        body.append(encodePositiveInteger(exponent))
        return encodeTLV(tag: tagSequence, content: body)
    }

    // MARK: - Decoding

    static func parsePKCS8PrivateKeyInfo(_ der: Data) throws -> PKCS8PrivateKeyInfo {
        var outer = Reader(bytes: Array(der))
        defer { outer.erase() }
        let seqBytes = try outer.readElement(expectedTag: tagSequence)
        guard outer.isAtEnd else {
            throw Fido2Error.invalidKey
        }

        var seq = Reader(bytes: Array(seqBytes))
        defer { seq.erase() }

        let versionBytes = try seq.readElement(expectedTag: tagInteger)
        guard versionBytes.count == 1, let version = versionBytes.first, version == 0 || version == 1 else {
            throw Fido2Error.invalidKey
        }

        let algSeqBytes = try seq.readElement(expectedTag: tagSequence)
        var algSeq = Reader(bytes: Array(algSeqBytes))
        let algOID = Array(try algSeq.readElement(expectedTag: tagObjectIdentifier))
        guard !algOID.isEmpty else {
            throw Fido2Error.invalidKey
        }

        var parameterOID: [UInt8]?
        var hasNullParameter = false
        if !algSeq.isAtEnd {
            let (paramTag, paramValue) = try algSeq.readAnyElement()
            guard algSeq.isAtEnd else {
                throw Fido2Error.invalidKey
            }
            if paramTag == tagNull {
                guard paramValue.isEmpty else { throw Fido2Error.invalidKey }
                hasNullParameter = true
            } else if paramTag == tagObjectIdentifier {
                guard !paramValue.isEmpty else { throw Fido2Error.invalidKey }
                parameterOID = Array(paramValue)
            } else {
                throw Fido2Error.invalidKey
            }
        }

        let privateKeyOctets = Data(try seq.readElement(expectedTag: tagOctetString))

        var optionalPublicKey: Data?
        while !seq.isAtEnd {
            let (tag, value) = try seq.readAnyElement()
            if tag == tagContextSpecific0Constructed {
                // Optional [0] Attributes.
                continue
            } else if tag == tagContextSpecific1Primitive, version == 1, optionalPublicKey == nil {
                // Optional [1] IMPLICIT PublicKey (RFC 5958 / RFC 8410).
                optionalPublicKey = Data(value)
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

    static func parseEd25519PrivateKeyOctetString(_ data: Data) throws -> Data {
        var reader = Reader(bytes: Array(data))
        defer { reader.erase() }
        let seed = try reader.readElement(expectedTag: tagOctetString)
        guard reader.isAtEnd, seed.count == 32 else {
            throw Fido2Error.invalidKey
        }
        return Data(seed)
    }

    static func parseRSAPublicKeyPKCS1(_ der: Data) throws -> (modulus: Data, exponent: Data) {
        var outer = Reader(bytes: Array(der))
        let seqBytes = try outer.readElement(expectedTag: tagSequence)
        guard outer.isAtEnd else {
            throw Fido2Error.invalidKey
        }

        var seq = Reader(bytes: Array(seqBytes))
        let rawN = try seq.readElement(expectedTag: tagInteger)
        let rawE = try seq.readElement(expectedTag: tagInteger)
        guard seq.isAtEnd else {
            throw Fido2Error.invalidKey
        }

        let n = try decodePositiveInteger(rawN)
        let e = try decodePositiveInteger(rawE)
        return (n, e)
    }

    private static func decodePositiveInteger(_ bytes: ArraySlice<UInt8>) throws -> Data {
        guard let first = bytes.first else {
            throw Fido2Error.invalidKey
        }
        // Negative integer in two's complement is invalid for RSA modulus/exponent.
        guard first & 0x80 == 0 else {
            throw Fido2Error.invalidKey
        }
        if bytes.count > 1 && first == 0x00 {
            let second = bytes[bytes.index(after: bytes.startIndex)]
            // Minimal DER encoding requires the second byte's high bit to be set.
            guard second & 0x80 != 0 else {
                throw Fido2Error.invalidKey
            }
            return Data(bytes.dropFirst())
        }
        let result = Data(bytes)
        guard result != Data([0x00]) else {
            throw Fido2Error.invalidKey
        }
        return result
    }

    private struct Reader {
        var bytes: [UInt8]
        var offset: Int = 0

        mutating func erase() {
            bytes.withUnsafeMutableBytes(SecureBytes.erase)
        }

        var isAtEnd: Bool {
            offset == bytes.count
        }

        mutating func readElement(expectedTag: UInt8) throws -> ArraySlice<UInt8> {
            let (tag, content) = try readAnyElement()
            guard tag == expectedTag else {
                throw Fido2Error.invalidKey
            }
            return content
        }

        mutating func readAnyElement() throws -> (tag: UInt8, content: ArraySlice<UInt8>) {
            guard offset < bytes.count else {
                throw Fido2Error.invalidKey
            }
            let tag = bytes[offset]
            offset += 1
            let length = try readLength()
            guard length >= 0, length <= bytes.count - offset else {
                throw Fido2Error.invalidKey
            }
            let content = bytes[offset..<(offset + length)]
            offset += length
            return (tag, content)
        }

        private mutating func readLength() throws -> Int {
            guard offset < bytes.count else {
                throw Fido2Error.invalidKey
            }
            let first = bytes[offset]
            offset += 1

            if first < 0x80 {
                return Int(first)
            }
            // Reject indefinite length (0x80) and reserved 0xFF.
            if first == 0x80 || first == 0xFF {
                throw Fido2Error.invalidKey
            }
            let count = Int(first & 0x7F)
            guard count >= 1, count <= 4, count <= bytes.count - offset else {
                throw Fido2Error.invalidKey
            }
            // DER requires minimal length encoding (no leading zero byte).
            guard bytes[offset] != 0x00 else {
                throw Fido2Error.invalidKey
            }
            var length = 0
            for _ in 0..<count {
                length = (length << 8) | Int(bytes[offset])
                offset += 1
            }
            // Long form must only be used for lengths >= 128.
            guard length >= 0x80 else {
                throw Fido2Error.invalidKey
            }
            return length
        }
    }
}
