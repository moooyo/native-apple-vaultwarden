import CryptoKit
import Foundation
import Testing
import VaultTestSupport
@testable import VaultPrimitives

@Suite("COSEKey Encoding and Decoding")
struct COSEKeyTests {
    @Test("COSEAlgorithm raw values and Codable round-trip")
    func algorithmValues() throws {
        #expect(COSEAlgorithm.es256.rawValue == -7)
        #expect(COSEAlgorithm.edDSA.rawValue == -8)
        #expect(COSEAlgorithm.supportedSigningAlgorithms == [.es256, .edDSA])
        #expect(COSEAlgorithm.allCases == [.es256, .edDSA])

        let encoded = try JSONEncoder().encode(COSEAlgorithm.allCases)
        let decoded = try JSONDecoder().decode([COSEAlgorithm].self, from: encoded)
        #expect(decoded == COSEAlgorithm.allCases)
    }

    @Test("ES256 COSE key encodes kty=2, alg=-7, crv=1, x, y canonically")
    func es256COSEKey() throws {
        let priv = P256.Signing.PrivateKey()
        let coseKey = COSEKey.es256(publicKey: priv.publicKey)
        #expect(coseKey.algorithm == .es256)

        let fromX963 = try COSEKey.es256(publicKeyX963: priv.publicKey.x963Representation)
        #expect(fromX963 == coseKey)

        let encoded = try coseKey.encoded()
        let cbor = try CBOR.decode(encoded, strictCanonical: true)
        #expect(cbor[1] == .int(2))
        #expect(cbor[3] == .int(-7))
        #expect(cbor[-1] == .int(1))
        #expect(cbor[-2]?.bytesValue?.count == 32)
        #expect(cbor[-3]?.bytesValue?.count == 32)
        #expect(cbor.mapValue?.count == 5)

        let decoded = try COSEKey.decode(encoded, strictCanonical: true)
        #expect(decoded == coseKey)
    }

    @Test("EdDSA COSE key encodes kty=1, alg=-8, crv=6, x canonically")
    func edDSACOSEKey() throws {
        let priv = Curve25519.Signing.PrivateKey()
        let coseKey = COSEKey.edDSA(publicKey: priv.publicKey)
        #expect(coseKey.algorithm == .edDSA)

        let fromRaw = try COSEKey.edDSA(rawPublicKey: priv.publicKey.rawRepresentation)
        #expect(fromRaw == coseKey)

        let encoded = try coseKey.encoded()
        let cbor = try CBOR.decode(encoded, strictCanonical: true)
        #expect(cbor[1] == .int(1))
        #expect(cbor[3] == .int(-8))
        #expect(cbor[-1] == .int(6))
        #expect(cbor[-2]?.bytesValue == priv.publicKey.rawRepresentation)
        #expect(cbor.mapValue?.count == 4)

        let decoded = try COSEKey.decode(encoded, strictCanonical: true)
        #expect(decoded == coseKey)
    }

    @Test("Rejects invalid COSE key inputs and malformed maps")
    func invalidCOSEKeysRejected() {
        // Bad X9.63 length and prefix.
        #expect(throws: Fido2Error.invalidKey) {
            _ = try COSEKey.es256(publicKeyX963: Data(repeating: 0x04, count: 64))
        }
        #expect(throws: Fido2Error.invalidKey) {
            _ = try COSEKey.es256(publicKeyX963: Data(repeating: 0x02, count: 65))
        }
        // Off-curve P-256 point.
        #expect(throws: Fido2Error.invalidKey) {
            _ = try COSEKey.es256(publicKeyX963: Data([0x04]) + Data(repeating: 0x01, count: 64))
        }

        // Bad Ed25519 length.
        #expect(throws: Fido2Error.invalidKey) {
            _ = try COSEKey.edDSA(rawPublicKey: Data(repeating: 0x01, count: 31))
        }

        // Malformed CBOR maps (wrong curve, unsupported RS256 alg).
        let wrongCurve = CBOR.map([
            .int(1): .int(2),
            .int(3): .int(-7),
            .int(-1): .int(2), // P-384 instead of P-256
            .int(-2): .bytes(Data(repeating: 0x01, count: 32)),
            .int(-3): .bytes(Data(repeating: 0x02, count: 32)),
        ])
        #expect(throws: Fido2Error.invalidKey) {
            _ = try COSEKey(cbor: wrongCurve)
        }

        let unsupportedRSA = CBOR.map([
            .int(1): .int(3),
            .int(3): .int(-257),
            .int(-1): .bytes(Data([0x80]) + Data(repeating: 0xAA, count: 255)),
            .int(-2): .bytes(Data([0x01, 0x00, 0x01])),
        ])
        #expect(throws: Fido2Error.invalidKey) {
            _ = try COSEKey(cbor: unsupportedRSA)
        }
    }
}
