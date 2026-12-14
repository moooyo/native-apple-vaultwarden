import CryptoKit
import Foundation
import Testing
@testable import VaultPrimitives

@Suite("Phase 3 Track 3C: Real WebAuthn PRF and Extended CBOR Decoding")
struct Phase3WebAuthnPRFAndCBORTests {
    private static func sha256(_ string: String) -> Data {
        Data(SHA256.hash(data: Data(string.utf8)))
    }

    // MARK: - Real WebAuthn PRF (hmac-secret) Derivation

    @Test("Real WebAuthn PRF evaluates deterministic 32-byte HMAC-SHA256 outputs across ES256, EdDSA, and RS256")
    func realWebAuthnPRFDeterminismAndSpecificationMatch() throws {
        let salt1 = Data("bitwarden-vault-unlock-salt-v1".utf8)
        let salt2 = Data("bitwarden-vault-rotate-salt-v2".utf8)
        let clientDataHash = Self.sha256("{\"type\":\"webauthn.get\",\"challenge\":\"prf-test\"}")

        for algorithm in COSEAlgorithm.supportedSigningAlgorithms {
            let key = try CredentialKey.generate(algorithm: algorithm)
            let reloadedKey = try CredentialKey(pkcs8Representation: key.pkcs8Representation)
            let otherKey = try CredentialKey.generate(algorithm: algorithm)

            // Evaluate via assertion ceremony with PRFAssertionInput (first + second).
            let assertReq = AssertionRequest(
                rpId: "vault.example.com",
                clientDataHash: clientDataHash,
                credentialKey: key,
                extensions: AssertionExtensionInputs(
                    prfInput: PRFAssertionInput(first: salt1, second: salt2)
                )
            )
            let assertResult = try Fido2Authenticator.assert(assertReq)
            let prfOut = try #require(assertResult.extensionOutputs?.prf)

            #expect(prfOut.results.first.count == 32)
            let secondOut = try #require(prfOut.results.second)
            #expect(secondOut.count == 32)
            #expect(prfOut.results.first != secondOut)

            // Verify exact WebAuthn Level 3 / CTAP2 hmac-secret formula:
            // prfKey   = HKDF-SHA256(ikm: canonicalPRFKeyMaterial, info: "OpenVault.WebAuthn.PRF.v1", len: 32)
            // saltHash = SHA-256("WebAuthn PRF\0" || salt)
            // output   = HMAC-SHA256(key: prfKey, data: saltHash)
            var canonicalKey = key.canonicalPRFKeyMaterial
            defer { canonicalKey.withUnsafeMutableBytes(SecureBytes.erase) }
            let expectedKey = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: canonicalKey),
                info: Data("OpenVault.WebAuthn.PRF.v1".utf8),
                outputByteCount: 32
            )
            let expectedSaltHash1 = Data(SHA256.hash(data: Data("WebAuthn PRF\0".utf8) + salt1))
            let expectedSaltHash2 = Data(SHA256.hash(data: Data("WebAuthn PRF\0".utf8) + salt2))
            let expectedFirst = Data(HMAC<SHA256>.authenticationCode(
                for: expectedSaltHash1,
                using: expectedKey
            ))
            let expectedSecond = Data(HMAC<SHA256>.authenticationCode(
                for: expectedSaltHash2,
                using: expectedKey
            ))
            #expect(prfOut.results.first == expectedFirst)
            #expect(secondOut == expectedSecond)

            // Reloading credential from PKCS#8 produces identical deterministic PRF outputs.
            let reloadedResult = try Fido2Authenticator.assert(
                AssertionRequest(
                    rpId: "vault.example.com",
                    clientDataHash: clientDataHash,
                    credentialKey: reloadedKey,
                    extensions: AssertionExtensionInputs(
                        prfInput: PRFAssertionInput(first: salt1, second: salt2)
                    )
                )
            )
            #expect(reloadedResult.extensionOutputs?.prf == prfOut)

            // Distinct credential produces distinct PRF output for the same salt.
            let otherResult = try Fido2Authenticator.assert(
                AssertionRequest(
                    rpId: "vault.example.com",
                    clientDataHash: clientDataHash,
                    credentialKey: otherKey,
                    extensions: AssertionExtensionInputs(
                        prfInput: PRFAssertionInput(first: salt1)
                    )
                )
            )
            let otherFirst = try #require(otherResult.extensionOutputs?.prf?.results.first)
            #expect(otherFirst.count == 32)
            #expect(otherFirst != prfOut.results.first)
            #expect(otherResult.extensionOutputs?.prf?.results.second == nil)
        }
    }

    @Test("Registration PRF evaluation matches subsequent assertion PRF evaluation for the same credential")
    func registrationAndAssertionPRFConsistency() throws {
        let salt = Data("initial-registration-salt".utf8)
        let regHash = Self.sha256("reg-challenge")
        let assertHash = Self.sha256("assert-challenge")

        let regResult = try Fido2Authenticator.register(
            RegistrationRequest(
                rpId: "prf.example.org",
                clientDataHash: regHash,
                credentialId: Data([0xAA, 0xBB, 0xCC, 0xDD]),
                algorithm: .es256,
                extensions: RegistrationExtensionInputs(
                    includeCredProps: true,
                    prfInput: PRFAssertionInput(first: salt)
                )
            )
        )
        let regPRF = try #require(regResult.extensionOutputs?.prf)
        #expect(regPRF.enabled == true)
        let regFirst = try #require(regPRF.results?.first)
        #expect(regFirst.count == 32)

        let assertResult = try Fido2Authenticator.assert(
            AssertionRequest(
                rpId: "prf.example.org",
                clientDataHash: assertHash,
                credentialKey: regResult.credentialKey,
                extensions: AssertionExtensionInputs(
                    prfInput: PRFAssertionInput(first: salt)
                )
            )
        )
        #expect(assertResult.extensionOutputs?.prf?.results.first == regFirst)
    }

    // MARK: - CBOR Major Type 6 Tags, Major Type 7 Floats & Undefined

    @Test("CBOR decodes and encodes Major Type 6 semantic tags, IEEE 754 floats (16/32/64), and undefined")
    func cborTagsFloatsAndUndefined() throws {
        // Major Type 6: RFC 8949 tag 0 (ISO-8601 date/time string) and nested tags.
        let taggedDate = CBOR.tagged(0, .text("2026-12-13T00:00:00Z"))
        let encodedTag = taggedDate.encoded()
        #expect(encodedTag.first == 0xC0)
        let decodedTag = try CBOR.decode(encodedTag, strictCanonical: true)
        #expect(decodedTag == taggedDate)
        #expect(decodedTag.taggedValue?.tag == 0)
        #expect(decodedTag.taggedValue?.value == .text("2026-12-13T00:00:00Z"))

        // Larger tag number (tag 55799 self-described CBOR, 2-byte argument 0xD9 0xD9 0xF7).
        let selfDescribed = CBOR.tagged(55_799, .tagged(1, .unsigned(1_700_000_000)))
        let decodedNested = try CBOR.decode(selfDescribed.encoded(), strictCanonical: true)
        #expect(decodedNested == selfDescribed)

        // Simple value 23: undefined (0xF7).
        let decodedUndef = try CBOR.decode(Data([0xF7]), strictCanonical: true)
        #expect(decodedUndef == .undefined)
        #expect(decodedUndef.isUndefined == true)
        #expect(CBOR.undefined.encoded() == Data([0xF7]))

        // RFC 8949 Appendix A IEEE 754 float16 vectors.
        let float16Vectors: [([UInt8], Double)] = [
            ([0xF9, 0x00, 0x00], 0.0),
            ([0xF9, 0x3C, 0x00], 1.0),
            ([0xF9, 0x3E, 0x00], 1.5),
            ([0xF9, 0x7B, 0xFF], 65504.0),
            ([0xF9, 0x00, 0x01], 5.960464477539063e-8),
            ([0xF9, 0xC4, 0x00], -4.0),
            ([0xF9, 0x7C, 0x00], Double.infinity),
            ([0xF9, 0xFC, 0x00], -Double.infinity),
        ]
        for (bytes, expected) in float16Vectors {
            let decoded = try CBOR.decode(Data(bytes), strictCanonical: true)
            #expect(decoded.doubleValue == expected)
            #expect(decoded.encoded() == Data(bytes))
        }

        // Negative zero (-0.0) preserves sign bit.
        let negZero = try CBOR.decode(Data([0xF9, 0x80, 0x00]), strictCanonical: true)
        #expect(negZero.doubleValue?.bitPattern == (-0.0 as Double).bitPattern)
        #expect(negZero.encoded() == Data([0xF9, 0x80, 0x00]))

        // Canonical float16 NaN (0xF9 0x7E 0x00).
        let decodedNaN = try CBOR.decode(Data([0xF9, 0x7E, 0x00]), strictCanonical: true)
        #expect(decodedNaN.doubleValue?.isNaN == true)
        #expect(CBOR.float(.nan).encoded() == Data([0xF9, 0x7E, 0x00]))

        // Float32 (100000.0 -> 0xFA 0x47 0xC3 0x50 0x00) and Float64 (1.1 -> 0xFB 0x3F 0xF1 0x99 ...).
        let f32Bytes = Data([0xFA, 0x47, 0xC3, 0x50, 0x00])
        let decodedF32 = try CBOR.decode(f32Bytes, strictCanonical: true)
        #expect(decodedF32.doubleValue == 100_000.0)
        #expect(decodedF32.encoded() == f32Bytes)

        let f64Bytes = Data([0xFB, 0x3F, 0xF1, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9A])
        let decodedF64 = try CBOR.decode(f64Bytes, strictCanonical: true)
        #expect(decodedF64.doubleValue == 1.1)
        #expect(decodedF64.encoded() == f64Bytes)
    }

    @Test("AuthenticatorData.parse succeeds on third-party extensions containing CBOR tags, floats, and undefined")
    func authenticatorDataParseWithTaggedAndFloatExtensions() throws {
        let extensions: [CBOR: CBOR] = [
            .text("thirdPartyTimestamp"): .tagged(1, .float(1_734_000_000.25)),
            .text("riskScore"): .float(0.875),
            .text("optionalFlag"): .undefined,
        ]
        let authData = try AuthenticatorData(
            rpId: "ext.example.com",
            flags: [.userPresent, .userVerified],
            signCount: 7,
            extensions: extensions
        )
        let encoded = try authData.encoded()
        let parsed = try AuthenticatorData.parse(encoded, strictCanonical: true)
        #expect(parsed.extensions == extensions)
        #expect(parsed.flags.contains(.extensionDataIncluded))
    }
}
