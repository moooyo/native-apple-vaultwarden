import CryptoKit
import Foundation

/// COSE algorithm identifiers supported by OpenVault (RFC 8152 / RFC 8812).
public enum COSEAlgorithm: Int, Sendable, Equatable, Hashable, Codable, CaseIterable {
    case es256 = -7
    case edDSA = -8

    public static let supportedSigningAlgorithms: [COSEAlgorithm] = [.es256, .edDSA]
}

/// A COSE public key (`COSE_Key`, RFC 8152) encoded in WebAuthn attested credential data.
public enum COSEKey: Sendable, Equatable, Hashable {
    case es256(x: Data, y: Data)
    case edDSA(x: Data)

    public var algorithm: COSEAlgorithm {
        switch self {
        case .es256: return .es256
        case .edDSA: return .edDSA
        }
    }

    public static func es256(publicKey: P256.Signing.PublicKey) -> COSEKey {
        let raw = publicKey.rawRepresentation
        return .es256(x: Data(raw.prefix(32)), y: Data(raw.suffix(32)))
    }

    public static func edDSA(publicKey: Curve25519.Signing.PublicKey) -> COSEKey {
        .edDSA(x: publicKey.rawRepresentation)
    }

    public func cbor() throws -> CBOR {
        switch self {
        case .es256(let x, let y):
            guard x.count == 32, y.count == 32 else { throw Fido2Error.invalidKey }
            return .map([
                .int(1): .int(2),
                .int(3): .int(COSEAlgorithm.es256.rawValue),
                .int(-1): .int(1),
                .int(-2): .bytes(x),
                .int(-3): .bytes(y),
            ])
        case .edDSA(let x):
            guard x.count == 32 else { throw Fido2Error.invalidKey }
            return .map([
                .int(1): .int(1),
                .int(3): .int(COSEAlgorithm.edDSA.rawValue),
                .int(-1): .int(6),
                .int(-2): .bytes(x),
            ])
        }
    }

    public func encoded() throws -> Data {
        try cbor().encoded()
    }
}
