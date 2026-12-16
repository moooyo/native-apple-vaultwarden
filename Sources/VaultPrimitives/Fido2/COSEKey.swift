import CryptoKit
import Foundation

/// COSE algorithm identifiers supported by `VaultPrimitives` (RFC 8152 / RFC 8812).
public enum COSEAlgorithm: Int, Sendable, Equatable, Hashable, Codable, CaseIterable {
    /// ECDSA with SHA-256 over NIST P-256 (secp256r1).
    case es256 = -7
    /// PureEdDSA over Ed25519.
    case edDSA = -8

    /// Algorithms supported for local software credential key generation and signing.
    public static let supportedSigningAlgorithms: [COSEAlgorithm] = [.es256, .edDSA]
}

/// A COSE public key (`COSE_Key`, RFC 8152) encoded in WebAuthn attested credential data.
public enum COSEKey: Sendable, Equatable, Hashable {
    /// EC2 / ES256 / P-256 public key with 32-byte big-endian coordinates `x` and `y`.
    case es256(x: Data, y: Data)
    /// OKP / EdDSA / Ed25519 public key with 32-byte coordinate `x`.
    case edDSA(x: Data)

    /// The COSE algorithm associated with this key.
    public var algorithm: COSEAlgorithm {
        switch self {
        case .es256: return .es256
        case .edDSA: return .edDSA
        }
    }

    // MARK: - Constructors

    public static func es256(publicKey: P256.Signing.PublicKey) -> COSEKey {
        let raw = publicKey.rawRepresentation
        return .es256(x: Data(raw.prefix(32)), y: Data(raw.suffix(32)))
    }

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

    public static func edDSA(publicKey: Curve25519.Signing.PublicKey) -> COSEKey {
        .edDSA(x: publicKey.rawRepresentation)
    }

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

    // MARK: - CBOR Encoding & Decoding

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
        }
    }

    public func encoded() throws -> Data {
        try cbor().encoded()
    }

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

        default:
            throw Fido2Error.invalidKey
        }
    }

    public static func decode(_ data: Data, strictCanonical: Bool = false) throws -> COSEKey {
        let cbor = try CBOR.decode(data, strictCanonical: strictCanonical)
        return try COSEKey(cbor: cbor)
    }

    // MARK: - Signature Verification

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
        }
    }
}
