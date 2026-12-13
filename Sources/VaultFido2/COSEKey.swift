import CryptoKit
import Foundation
import Security

/// COSE algorithm identifiers supported by `VaultFido2` (RFC 8152 / RFC 8812).
public enum COSEAlgorithm: Int, Sendable, Equatable, Hashable, Codable, CaseIterable {
    /// ECDSA with SHA-256 over NIST P-256 (secp256r1).
    case es256 = -7
    /// PureEdDSA over Ed25519.
    case edDSA = -8
    /// ECDSA with SHA-384 over NIST P-384 (secp384r1).
    case es384 = -35
    /// ECDSA with SHA-512 over NIST P-521 (secp521r1).
    case es512 = -36
    /// RSASSA-PSS with SHA-256.
    case ps256 = -37
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    case rs256 = -257
    /// RSASSA-PKCS1-v1_5 with SHA-384.
    case rs384 = -258
    /// RSASSA-PKCS1-v1_5 with SHA-512.
    case rs512 = -259

    /// Algorithms supported for local software credential key generation and signing.
    public static let supportedSigningAlgorithms: [COSEAlgorithm] = [.es256, .edDSA, .rs256]
}

/// A COSE public key (`COSE_Key`, RFC 8152 / RFC 8230) encoded in WebAuthn
/// attested credential data.
public enum COSEKey: Sendable, Equatable, Hashable {
    /// EC2 / ES256 / P-256 public key with 32-byte big-endian coordinates `x` and `y`.
    case es256(x: Data, y: Data)
    /// OKP / EdDSA / Ed25519 public key with 32-byte coordinate `x`.
    case edDSA(x: Data)
    /// EC2 / ES384 / P-384 public key with 48-byte big-endian coordinates `x` and `y`.
    case es384(x: Data, y: Data)
    /// EC2 / ES512 / P-521 public key with 66-byte big-endian coordinates `x` and `y`.
    case es512(x: Data, y: Data)
    /// RSA / PS256 public key with unsigned big-endian modulus `n` and public exponent `e`.
    case ps256(n: Data, e: Data)
    /// RSA / RS256 public key with unsigned big-endian modulus `n` and public exponent `e`.
    case rs256(n: Data, e: Data)
    /// RSA / RS384 public key with unsigned big-endian modulus `n` and public exponent `e`.
    case rs384(n: Data, e: Data)
    /// RSA / RS512 public key with unsigned big-endian modulus `n` and public exponent `e`.
    case rs512(n: Data, e: Data)

    /// The COSE algorithm associated with this key.
    public var algorithm: COSEAlgorithm {
        switch self {
        case .es256:
            return .es256
        case .edDSA:
            return .edDSA
        case .es384:
            return .es384
        case .es512:
            return .es512
        case .ps256:
            return .ps256
        case .rs256:
            return .rs256
        case .rs384:
            return .rs384
        case .rs512:
            return .rs512
        }
    }

    // MARK: - Constructors

    /// Builds an ES256 COSE key from a CryptoKit P-256 public key.
    public static func es256(publicKey: P256.Signing.PublicKey) -> COSEKey {
        let raw = publicKey.rawRepresentation
        return .es256(x: Data(raw.prefix(32)), y: Data(raw.suffix(32)))
    }

    /// Builds an ES256 COSE key from a 65-byte uncompressed X9.63 point (`0x04 || x || y`).
    public static func es256(publicKeyX963 point: Data) throws -> COSEKey {
        guard point.count == 65, point.first == 0x04 else {
            throw Fido2Error.invalidKey
        }
        let publicKey: P256.Signing.PublicKey
        do {
            publicKey = try P256.Signing.PublicKey(x963Representation: point)
        } catch {
            throw Fido2Error.invalidKey
        }
        return es256(publicKey: publicKey)
    }

    /// Builds an EdDSA COSE key from a CryptoKit Ed25519 public key.
    public static func edDSA(publicKey: Curve25519.Signing.PublicKey) -> COSEKey {
        .edDSA(x: publicKey.rawRepresentation)
    }

    /// Builds an EdDSA COSE key from a 32-byte raw Ed25519 public key.
    public static func edDSA(rawPublicKey: Data) throws -> COSEKey {
        guard rawPublicKey.count == 32 else {
            throw Fido2Error.invalidKey
        }
        let publicKey: Curve25519.Signing.PublicKey
        do {
            publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: rawPublicKey)
        } catch {
            throw Fido2Error.invalidKey
        }
        return edDSA(publicKey: publicKey)
    }

    /// Minimum permitted RSA modulus length in bytes (2048 bits).
    package static let minimumRSAModulusBytes = 256

    /// Validates that an RS256 public key has a canonical >=2048-bit modulus and odd exponent >= 3.
    private static func isValidRSAKey(modulus n: Data, exponent e: Data) -> Bool {
        guard n.count >= minimumRSAModulusBytes,
              n.first != 0,
              !e.isEmpty,
              let firstExpByte = e.first, firstExpByte != 0,
              let lastExpByte = e.last, (lastExpByte & 1) == 1 else {
            return false
        }
        if e.count == 1 && firstExpByte < 3 {
            return false
        }
        return true
    }

    /// Builds an RS256 COSE key from big-endian positive modulus and exponent bytes.
    /// Leading zero padding octets are stripped per RFC 8230 Section 4.
    public static func rs256(modulus: Data, exponent: Data) throws -> COSEKey {
        let strippedN = Data(modulus.drop { $0 == 0 })
        let strippedE = Data(exponent.drop { $0 == 0 })
        guard isValidRSAKey(modulus: strippedN, exponent: strippedE) else {
            throw Fido2Error.invalidKey
        }
        return .rs256(n: strippedN, e: strippedE)
    }

    /// Builds an ES384 COSE key from a CryptoKit P-384 public key.
    public static func es384(publicKey: P384.Signing.PublicKey) -> COSEKey {
        let raw = publicKey.rawRepresentation
        return .es384(x: Data(raw.prefix(48)), y: Data(raw.suffix(48)))
    }

    /// Builds an ES512 COSE key from a CryptoKit P-521 public key.
    public static func es512(publicKey: P521.Signing.PublicKey) -> COSEKey {
        let raw = publicKey.rawRepresentation
        return .es512(x: Data(raw.prefix(66)), y: Data(raw.suffix(66)))
    }

    /// Builds an RS256 COSE key from a PKCS#1 ASN.1 DER `RSAPublicKey` structure.
    public static func rs256(pkcs1PublicKey: Data) throws -> COSEKey {
        let (n, e) = try ASN1DER.parseRSAPublicKeyPKCS1(pkcs1PublicKey)
        return try rs256(modulus: n, exponent: e)
    }

    // MARK: - CBOR Encoding & Decoding

    /// Converts this COSE key into its canonical CBOR map representation.
    public func cbor() throws -> CBOR {
        switch self {
        case .es256(let x, let y):
            guard x.count == 32, y.count == 32 else {
                throw Fido2Error.invalidKey
            }
            return .map([
                .int(1): .int(2),                            // kty: EC2
                .int(3): .int(COSEAlgorithm.es256.rawValue), // alg: ES256 (-7)
                .int(-1): .int(1),                           // crv: P-256
                .int(-2): .bytes(x),
                .int(-3): .bytes(y),
            ])

        case .edDSA(let x):
            guard x.count == 32 else {
                throw Fido2Error.invalidKey
            }
            return .map([
                .int(1): .int(1),                            // kty: OKP
                .int(3): .int(COSEAlgorithm.edDSA.rawValue), // alg: EdDSA (-8)
                .int(-1): .int(6),                           // crv: Ed25519
                .int(-2): .bytes(x),
            ])

        case .es384(let x, let y):
            guard x.count == 48, y.count == 48 else {
                throw Fido2Error.invalidKey
            }
            return .map([
                .int(1): .int(2),                            // kty: EC2
                .int(3): .int(COSEAlgorithm.es384.rawValue), // alg: ES384 (-35)
                .int(-1): .int(2),                           // crv: P-384
                .int(-2): .bytes(x),
                .int(-3): .bytes(y),
            ])

        case .es512(let x, let y):
            guard x.count == 66, y.count == 66 else {
                throw Fido2Error.invalidKey
            }
            return .map([
                .int(1): .int(2),                            // kty: EC2
                .int(3): .int(COSEAlgorithm.es512.rawValue), // alg: ES512 (-36)
                .int(-1): .int(3),                           // crv: P-521
                .int(-2): .bytes(x),
                .int(-3): .bytes(y),
            ])

        case .ps256(let n, let e):
            return try Self.encodeRSACBOR(n: n, e: e, algorithm: .ps256)

        case .rs256(let n, let e):
            return try Self.encodeRSACBOR(n: n, e: e, algorithm: .rs256)

        case .rs384(let n, let e):
            return try Self.encodeRSACBOR(n: n, e: e, algorithm: .rs384)

        case .rs512(let n, let e):
            return try Self.encodeRSACBOR(n: n, e: e, algorithm: .rs512)
        }
    }

    private static func encodeRSACBOR(n: Data, e: Data, algorithm: COSEAlgorithm) throws -> CBOR {
        guard isValidRSAKey(modulus: n, exponent: e) else {
            throw Fido2Error.invalidKey
        }
        return .map([
            .int(1): .int(3),                 // kty: RSA
            .int(3): .int(algorithm.rawValue),
            .int(-1): .bytes(n),
            .int(-2): .bytes(e),
        ])
    }

    /// Encodes this COSE key into canonical CBOR bytes.
    public func encoded() throws -> Data {
        try cbor().encoded()
    }

    /// Decodes a `COSEKey` from its CBOR map representation.
    public init(cbor: CBOR) throws {
        guard let map = cbor.mapValue,
              let kty = map[.int(1)]?.intValue,
              let alg = map[.int(3)]?.intValue
        else {
            throw Fido2Error.invalidKey
        }

        switch (kty, alg) {
        case (2, COSEAlgorithm.es256.rawValue):
            guard map[.int(-1)]?.intValue == 1,
                  let x = map[.int(-2)]?.bytesValue,
                  let y = map[.int(-3)]?.bytesValue,
                  x.count == 32,
                  y.count == 32
            else {
                throw Fido2Error.invalidKey
            }
            do {
                _ = try P256.Signing.PublicKey(rawRepresentation: x + y)
            } catch {
                throw Fido2Error.invalidKey
            }
            self = .es256(x: x, y: y)

        case (1, COSEAlgorithm.edDSA.rawValue):
            guard map[.int(-1)]?.intValue == 6,
                  let x = map[.int(-2)]?.bytesValue,
                  x.count == 32
            else {
                throw Fido2Error.invalidKey
            }
            do {
                _ = try Curve25519.Signing.PublicKey(rawRepresentation: x)
            } catch {
                throw Fido2Error.invalidKey
            }
            self = .edDSA(x: x)

        case (2, COSEAlgorithm.es384.rawValue):
            guard map[.int(-1)]?.intValue == 2,
                  let x = map[.int(-2)]?.bytesValue,
                  let y = map[.int(-3)]?.bytesValue,
                  x.count == 48,
                  y.count == 48
            else {
                throw Fido2Error.invalidKey
            }
            do {
                _ = try P384.Signing.PublicKey(rawRepresentation: x + y)
            } catch {
                throw Fido2Error.invalidKey
            }
            self = .es384(x: x, y: y)

        case (2, COSEAlgorithm.es512.rawValue):
            guard map[.int(-1)]?.intValue == 3,
                  let x = map[.int(-2)]?.bytesValue,
                  let y = map[.int(-3)]?.bytesValue,
                  x.count == 66,
                  y.count == 66
            else {
                throw Fido2Error.invalidKey
            }
            do {
                _ = try P521.Signing.PublicKey(rawRepresentation: x + y)
            } catch {
                throw Fido2Error.invalidKey
            }
            self = .es512(x: x, y: y)

        case (3, COSEAlgorithm.ps256.rawValue):
            let (n, e) = try Self.extractValidRSAFields(from: map)
            self = .ps256(n: n, e: e)

        case (3, COSEAlgorithm.rs256.rawValue):
            let (n, e) = try Self.extractValidRSAFields(from: map)
            self = .rs256(n: n, e: e)

        case (3, COSEAlgorithm.rs384.rawValue):
            let (n, e) = try Self.extractValidRSAFields(from: map)
            self = .rs384(n: n, e: e)

        case (3, COSEAlgorithm.rs512.rawValue):
            let (n, e) = try Self.extractValidRSAFields(from: map)
            self = .rs512(n: n, e: e)

        default:
            throw Fido2Error.invalidKey
        }
    }

    private static func extractValidRSAFields(from map: [CBOR: CBOR]) throws -> (Data, Data) {
        guard let n = map[.int(-1)]?.bytesValue,
              let e = map[.int(-2)]?.bytesValue,
              isValidRSAKey(modulus: n, exponent: e)
        else {
            throw Fido2Error.invalidKey
        }
        return (n, e)
    }

    /// Decodes a `COSEKey` from CBOR-encoded bytes.
    public static func decode(_ data: Data, strictCanonical: Bool = false) throws -> COSEKey {
        let cbor = try CBOR.decode(data, strictCanonical: strictCanonical)
        return try COSEKey(cbor: cbor)
    }

    // MARK: - Signature Verification

    /// Verifies a WebAuthn signature produced for `payload` (`authenticatorData || clientDataHash`).
    ///
    /// - Returns: `true` if `signature` is cryptographically valid for `payload`, `false` otherwise.
    /// - Throws: `Fido2Error.invalidKey` if this `COSEKey` does not represent a valid public key.
    public func verify(signature: Data, for payload: Data) throws -> Bool {
        switch self {
        case .es256(let x, let y):
            guard x.count == 32, y.count == 32 else {
                throw Fido2Error.invalidKey
            }
            let publicKey: P256.Signing.PublicKey
            do {
                publicKey = try P256.Signing.PublicKey(rawRepresentation: x + y)
            } catch {
                throw Fido2Error.invalidKey
            }
            guard let ecdsaSignature = try? P256.Signing.ECDSASignature(derRepresentation: signature) else {
                return false
            }
            return publicKey.isValidSignature(ecdsaSignature, for: payload)

        case .edDSA(let x):
            guard x.count == 32 else {
                throw Fido2Error.invalidKey
            }
            let publicKey: Curve25519.Signing.PublicKey
            do {
                publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: x)
            } catch {
                throw Fido2Error.invalidKey
            }
            return publicKey.isValidSignature(signature, for: payload)

        case .es384(let x, let y):
            guard x.count == 48, y.count == 48 else {
                throw Fido2Error.invalidKey
            }
            let publicKey: P384.Signing.PublicKey
            do {
                publicKey = try P384.Signing.PublicKey(rawRepresentation: x + y)
            } catch {
                throw Fido2Error.invalidKey
            }
            guard let ecdsaSignature = try? P384.Signing.ECDSASignature(derRepresentation: signature) else {
                return false
            }
            return publicKey.isValidSignature(ecdsaSignature, for: payload)

        case .es512(let x, let y):
            guard x.count == 66, y.count == 66 else {
                throw Fido2Error.invalidKey
            }
            let publicKey: P521.Signing.PublicKey
            do {
                publicKey = try P521.Signing.PublicKey(rawRepresentation: x + y)
            } catch {
                throw Fido2Error.invalidKey
            }
            guard let ecdsaSignature = try? P521.Signing.ECDSASignature(derRepresentation: signature) else {
                return false
            }
            return publicKey.isValidSignature(ecdsaSignature, for: payload)

        case .ps256(let n, let e):
            return try Self.verifyRSASignature(
                modulus: n,
                exponent: e,
                algorithm: .rsaSignatureMessagePSSSHA256,
                signature: signature,
                for: payload
            )

        case .rs256(let n, let e):
            return try Self.verifyRSASignature(
                modulus: n,
                exponent: e,
                algorithm: .rsaSignatureMessagePKCS1v15SHA256,
                signature: signature,
                for: payload
            )

        case .rs384(let n, let e):
            return try Self.verifyRSASignature(
                modulus: n,
                exponent: e,
                algorithm: .rsaSignatureMessagePKCS1v15SHA384,
                signature: signature,
                for: payload
            )

        case .rs512(let n, let e):
            return try Self.verifyRSASignature(
                modulus: n,
                exponent: e,
                algorithm: .rsaSignatureMessagePKCS1v15SHA512,
                signature: signature,
                for: payload
            )
        }
    }

    private static func verifyRSASignature(
        modulus n: Data,
        exponent e: Data,
        algorithm: SecKeyAlgorithm,
        signature: Data,
        for payload: Data
    ) throws -> Bool {
        guard isValidRSAKey(modulus: n, exponent: e) else {
            throw Fido2Error.invalidKey
        }
        let pkcs1PublicKey = ASN1DER.encodeRSAPublicKeyPKCS1(modulus: n, exponent: e)
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass: kSecAttrKeyClassPublic,
        ]
        var cfError: Unmanaged<CFError>?
        defer { cfError?.release() }
        guard let secPublicKey = SecKeyCreateWithData(
            pkcs1PublicKey as CFData,
            attributes as CFDictionary,
            &cfError
        ) else {
            throw Fido2Error.invalidKey
        }
        var verifyError: Unmanaged<CFError>?
        defer { verifyError?.release() }
        return SecKeyVerifySignature(
            secPublicKey,
            algorithm,
            payload as CFData,
            signature as CFData,
            &verifyError
        )
    }
}
