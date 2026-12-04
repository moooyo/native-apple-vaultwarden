import CryptoKit
import Foundation

/// Encodes a P-256 public key as a COSE_Key map (RFC 8152) for WebAuthn
/// attested credential data: EC2 key type, ES256 algorithm, P-256 curve.
public enum COSEKey {
    /// COSE_Key for an EC2 / ES256 / P-256 public key from an X9.63 uncompressed point.
    ///
    /// Map = `{1:2 (kty EC2), 3:-7 (alg ES256), -1:1 (crv P-256), -2:<32B X>, -3:<32B Y>}`.
    ///
    /// Throws `Fido2Error.invalidKey` if `point` is not a 65-byte uncompressed point.
    public static func encode(publicKeyX963 point: Data) throws -> Data {
        guard point.count == 65, point[point.startIndex] == 0x04 else {
            throw Fido2Error.invalidKey
        }
        let base = point.startIndex
        let x = point.subdata(in: point.index(base, offsetBy: 1)..<point.index(base, offsetBy: 33))
        let y = point.subdata(in: point.index(base, offsetBy: 33)..<point.index(base, offsetBy: 65))
        return encode(x: x, y: y)
    }

    static func encode(publicKey: P256.Signing.PublicKey) -> Data {
        let raw = publicKey.rawRepresentation
        return encode(x: raw.prefix(32), y: raw.suffix(32))
    }

    private static func encode(x: Data, y: Data) -> Data {
        CBOR.map([
            (.int(1), .int(2)),    // kty: EC2
            (.int(3), .int(-7)),   // alg: ES256
            (.int(-1), .int(1)),   // crv: P-256
            (.int(-2), .bytes(x)),
            (.int(-3), .bytes(y)),
        ]).encoded()
    }
}
