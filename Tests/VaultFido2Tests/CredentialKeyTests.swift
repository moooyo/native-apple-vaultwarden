import CryptoKit
import Foundation
import Security
import Testing
@testable import VaultPrimitives

@Suite("CredentialKey Generation, PKCS#8, and Signatures")
struct CredentialKeyTests {
    @Test("All three algorithms generate, round-trip PKCS#8 DER, sign, and verify")
    func allAlgorithmsRoundTrip() throws {
        let payload = Data("authenticatorData||clientDataHash-payload".utf8)
        let wrongPayload = Data("authenticatorData||tampered-payload".utf8)

        for algorithm in COSEAlgorithm.supportedSigningAlgorithms {
            let key = try CredentialKey.generate(algorithm: algorithm)
            #expect(key.algorithm == algorithm)

            let pkcs8 = key.pkcs8Representation
            #expect(!pkcs8.isEmpty)

            let imported = try CredentialKey(pkcs8Representation: pkcs8)
            #expect(imported.algorithm == algorithm)
            #expect(imported.cosePublicKey == key.cosePublicKey)
            #expect(imported.pkcs8Representation == pkcs8)

            let signature = try imported.sign(payload)
            #expect(try key.verify(signature: signature, for: payload))
            #expect(try imported.verify(signature: signature, for: payload))
            #expect(try key.cosePublicKey.verify(signature: signature, for: payload))

            // Wrong payload and tampered signature must fail verification.
            #expect(try !key.verify(signature: signature, for: wrongPayload))
            #expect(try !key.cosePublicKey.verify(signature: signature, for: wrongPayload))

            var tamperedSig = signature
            tamperedSig[tamperedSig.count - 1] ^= 0xFF
            #expect(try !key.verify(signature: tamperedSig, for: payload))
            #expect(try !key.cosePublicKey.verify(signature: tamperedSig, for: payload))

            // Algorithm-specific format checks.
            switch algorithm {
            case .es256:
                // ASN.1 DER ECDSA signature begins with SEQUENCE tag 0x30.
                #expect(signature.first == 0x30)
            case .edDSA:
                // PureEdDSA Ed25519 signature is always 64 bytes; RFC 8410 v1 PKCS#8 is 48 bytes.
                #expect(signature.count == 64)
                #expect(pkcs8.count == 48)
                let expectedPrefix = Data([
                    0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
                    0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
                ])
                #expect(pkcs8.prefix(16) == expectedPrefix)
            case .rs256:
                // RSA-2048 signature is 256 bytes.
                #expect(signature.count == 256)
            case .es384, .es512, .ps256, .rs384, .rs512:
                Issue.record("Unexpected unsupported signing algorithm \(algorithm)")
            }
        }
    }

    @Test("Imports RFC 8410 v2 Ed25519 PKCS#8 key with optional public key and rejects mismatch")
    func ed25519PKCS8Version2() throws {
        let raw = Curve25519.Signing.PrivateKey()
        let seed = raw.rawRepresentation
        let pub = raw.publicKey.rawRepresentation

        // Build RFC 8410 OneAsymmetricKey (version = 1) with [1] IMPLICIT BIT STRING publicKey.
        var body = Data()
        body.append(contentsOf: [0x02, 0x01, 0x01]) // version = 1
        body.append(contentsOf: [0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70]) // AlgorithmIdentifier(Ed25519)
        body.append(contentsOf: [0x04, 0x22, 0x04, 0x20])
        body.append(seed)
        body.append(contentsOf: [0x81, 0x21, 0x00]) // [1] IMPLICIT BIT STRING (0 unused bits + 32B pub)
        body.append(pub)

        var v2DER = Data([0x30, UInt8(body.count)])
        v2DER.append(body)

        let imported = try CredentialKey(pkcs8Representation: v2DER)
        #expect(imported.algorithm == .edDSA)
        #expect(imported.cosePublicKey == .edDSA(publicKey: raw.publicKey))

        // Corrupt the embedded public key byte -> must be rejected.
        var mismatchedDER = v2DER
        mismatchedDER[mismatchedDER.count - 1] ^= 0x01
        #expect(throws: Fido2Error.invalidKey) {
            _ = try CredentialKey(pkcs8Representation: mismatchedDER)
        }
    }

    @Test("Rejects invalid PKCS#8 DER inputs")
    func invalidPKCS8Rejected() throws {
        // Empty and garbage bytes.
        #expect(throws: Fido2Error.invalidKey) {
            _ = try CredentialKey(pkcs8Representation: Data())
        }
        #expect(throws: Fido2Error.invalidKey) {
            _ = try CredentialKey(pkcs8Representation: Data([0x01, 0x02, 0x03, 0x04]))
        }

        // Raw 32-byte Ed25519 seed (not PKCS#8 wrapped).
        let rawEd25519 = Curve25519.Signing.PrivateKey().rawRepresentation
        #expect(throws: Fido2Error.invalidKey) {
            _ = try CredentialKey(pkcs8Representation: rawEd25519)
        }

        // P-384 PKCS#8 key (unsupported curve).
        let p384 = P384.Signing.PrivateKey().derRepresentation
        #expect(throws: Fido2Error.invalidKey) {
            _ = try CredentialKey(pkcs8Representation: p384)
        }

        // Trailing bytes appended to a valid PKCS#8 key.
        let validES256 = try CredentialKey.generate(algorithm: .es256).pkcs8Representation
        #expect(throws: Fido2Error.invalidKey) {
            _ = try CredentialKey(pkcs8Representation: validES256 + Data([0x00]))
        }

        // Truncated valid PKCS#8 key.
        #expect(throws: Fido2Error.invalidKey) {
            _ = try CredentialKey(pkcs8Representation: validES256.dropLast(4))
        }
    }

    @Test("Rejects weak 1024-bit RSA private key PKCS#8 import")
    func weak1024BitRSAImportRejected() throws {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits: 1024,
        ]
        var cfError: Unmanaged<CFError>?
        let weakSecKey = try #require(SecKeyCreateRandomKey(attributes as CFDictionary, &cfError))
        var exportError: Unmanaged<CFError>?
        let pkcs1Private = try #require(SecKeyCopyExternalRepresentation(weakSecKey, &exportError) as Data?)
        let weakPKCS8 = ASN1DER.encodeRSAPKCS8(pkcs1PrivateKey: pkcs1Private)

        #expect(throws: Fido2Error.invalidKey) {
            _ = try CredentialKey(pkcs8Representation: weakPKCS8)
        }
    }
}
