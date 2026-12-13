import CryptoKit
import Foundation
import Testing
@testable import VaultPrimitives

@Suite("COSEKey Encoding and Decoding")
struct COSEKeyTests {
    @Test("COSEAlgorithm raw values and Codable round-trip")
    func algorithmValues() throws {
        #expect(COSEAlgorithm.es256.rawValue == -7)
        #expect(COSEAlgorithm.edDSA.rawValue == -8)
        #expect(COSEAlgorithm.rs256.rawValue == -257)
        #expect(COSEAlgorithm.supportedSigningAlgorithms == [.es256, .edDSA, .rs256])
        #expect(COSEAlgorithm.allCases.contains(.es384))
        #expect(COSEAlgorithm.allCases.contains(.ps256))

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

    @Test("RS256 COSE key encodes kty=3, alg=-257, n, e without leading zeros")
    func rs256COSEKey() throws {
        let key = try CredentialKey.generate(algorithm: .rs256)
        let coseKey = key.cosePublicKey
        #expect(coseKey.algorithm == .rs256)

        let encoded = try coseKey.encoded()
        let cbor = try CBOR.decode(encoded, strictCanonical: true)
        #expect(cbor[1] == .int(3))
        #expect(cbor[3] == .int(-257))
        let n = try #require(cbor[-1]?.bytesValue)
        let e = try #require(cbor[-2]?.bytesValue)
        #expect(n.count == 256) // 2048-bit modulus
        #expect(n.first != 0)
        #expect(e == Data([0x01, 0x00, 0x01])) // 65537
        #expect(cbor.mapValue?.count == 4)

        let decoded = try COSEKey.decode(encoded, strictCanonical: true)
        #expect(decoded == coseKey)

        // Leading zero bytes are normalized out when using factory.
        let normalized = try COSEKey.rs256(
            modulus: Data([0x00, 0x00]) + n,
            exponent: Data([0x00, 0x01, 0x00, 0x01])
        )
        #expect(normalized == coseKey)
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

        // Empty or zero RSA parameters.
        #expect(throws: Fido2Error.invalidKey) {
            _ = try COSEKey.rs256(modulus: Data([0x00, 0x00]), exponent: Data([0x01, 0x00, 0x01]))
        }
        #expect(throws: Fido2Error.invalidKey) {
            _ = try COSEKey.rs256(modulus: Data([0xAB]), exponent: Data())
        }

        // Leading zero directly in enum associated value rejected on encode.
        #expect(throws: Fido2Error.invalidKey) {
            _ = try COSEKey.rs256(n: Data([0x00, 0x80]), e: Data([0x01, 0x00, 0x01])).encoded()
        }

        // Malformed CBOR maps (wrong curve, unsupported alg, missing y).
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

        let leadingZeroRSA = CBOR.map([
            .int(1): .int(3),
            .int(3): .int(-257),
            .int(-1): .bytes(Data([0x00, 0xAA])),
            .int(-2): .bytes(Data([0x01, 0x00, 0x01])),
        ])
        #expect(throws: Fido2Error.invalidKey) {
            _ = try COSEKey(cbor: leadingZeroRSA)
        }
    }

    @Test("Rejects weak <2048-bit RSA moduli and invalid public exponents in COSEKey")
    func weakRSAAndInvalidExponentRejected() throws {
        let validModulus = Data([0x80]) + Data(repeating: 0xAA, count: 255) // 256 bytes (2048-bit)
        let weak1024Modulus = Data([0x80]) + Data(repeating: 0xAA, count: 127) // 128 bytes (1024-bit)
        let weak2040Modulus = Data([0x80]) + Data(repeating: 0xAA, count: 254) // 255 bytes
        let e65537 = Data([0x01, 0x00, 0x01])

        // 1024-bit and 2040-bit moduli rejected in both CBOR decode and factory.
        for weakModulus in [weak1024Modulus, weak2040Modulus] {
            let map = CBOR.map([
                .int(1): .int(3),
                .int(3): .int(-257),
                .int(-1): .bytes(weakModulus),
                .int(-2): .bytes(e65537),
            ])
            #expect(throws: Fido2Error.invalidKey) {
                _ = try COSEKey(cbor: map)
            }
            #expect(throws: Fido2Error.invalidKey) {
                _ = try COSEKey.rs256(modulus: weakModulus, exponent: e65537)
            }
        }

        // Invalid public exponents (1, 2, even 65536) rejected.
        for badExponent in [Data([0x01]), Data([0x02]), Data([0x01, 0x00, 0x00])] {
            let map = CBOR.map([
                .int(1): .int(3),
                .int(3): .int(-257),
                .int(-1): .bytes(validModulus),
                .int(-2): .bytes(badExponent),
            ])
            #expect(throws: Fido2Error.invalidKey) {
                _ = try COSEKey(cbor: map)
            }
            #expect(throws: Fido2Error.invalidKey) {
                _ = try COSEKey.rs256(modulus: validModulus, exponent: badExponent)
            }
        }

        // Valid 2048-bit modulus with odd exponent >= 3 (e = 3 and e = 65537) accepted.
        for validExponent in [Data([0x03]), e65537] {
            let map = CBOR.map([
                .int(1): .int(3),
                .int(3): .int(-257),
                .int(-1): .bytes(validModulus),
                .int(-2): .bytes(validExponent),
            ])
            let decoded = try COSEKey(cbor: map)
            #expect(decoded == .rs256(n: validModulus, e: validExponent))
        }
    }
}
