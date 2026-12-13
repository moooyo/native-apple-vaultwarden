import CryptoKit
import Foundation
import Testing
@testable import VaultPrimitives

@Suite("Fido2Authenticator Registration and Assertion")
struct Fido2AuthenticatorTests {
    private static func sha256(_ string: String) -> Data {
        Data(SHA256.hash(data: Data(string.utf8)))
    }

    @Test("Full registration, attestation parsing, assertion, and RP verification for all 3 algorithms")
    func fullCeremonyForAllAlgorithms() throws {
        let rpId = "login.example.com"
        let regClientDataHash = Self.sha256("{\"type\":\"webauthn.create\",\"challenge\":\"abc\"}")
        let assertClientDataHash = Self.sha256("{\"type\":\"webauthn.get\",\"challenge\":\"xyz\"}")
        let aaguid = Data([
            0xD5, 0x48, 0x82, 0x6E, 0x79, 0xB4, 0xDB, 0x40,
            0xA3, 0xD8, 0x11, 0x11, 0x6F, 0x7E, 0x83, 0x49,
        ])

        for algorithm in COSEAlgorithm.supportedSigningAlgorithms {
            let credentialId = Data("cred-\(algorithm.rawValue)-id".utf8)

            // 1. Register credential.
            let regRequest = RegistrationRequest(
                rpId: rpId,
                clientDataHash: regClientDataHash,
                credentialId: credentialId,
                algorithm: algorithm,
                aaguid: aaguid
            )
            let regResult = try Fido2Authenticator.register(regRequest)

            #expect(regResult.credentialId == credentialId)
            #expect(regResult.credentialKey.algorithm == algorithm)
            #expect(regResult.signCount == 0)
            #expect(regResult.extensionOutputs == nil)

            // 2. Relying Party decodes canonical CBOR attestationObject.
            let attObj = try CBOR.decode(regResult.attestationObject, strictCanonical: true)
            #expect(attObj["fmt"] == .text("none"))
            #expect(attObj["attStmt"] == .map([:]))
            let authDataBytes = try #require(attObj["authData"]?.bytesValue)
            #expect(authDataBytes == regResult.authenticatorData)

            // 3. Relying Party parses authenticatorData & extracts COSE public key.
            let parsedRegAuthData = try AuthenticatorData.parse(authDataBytes, strictCanonical: true)
            #expect(parsedRegAuthData.rpIdHash == Self.sha256(rpId))
            #expect(parsedRegAuthData.flags == [.userPresent, .userVerified, .backupEligible, .backupState, .attestedCredentialData])
            #expect(parsedRegAuthData.signCount == 0)

            let acd = try #require(parsedRegAuthData.attestedCredentialData)
            #expect(acd.aaguid == aaguid)
            #expect(acd.credentialId == credentialId)
            #expect(acd.cosePublicKey.algorithm == algorithm)
            #expect(try acd.cosePublicKey.encoded() == regResult.cosePublicKey)

            // 4. Persist & reload key via PKCS#8 DER, then perform assertion.
            let reloadedKey = try CredentialKey(pkcs8Representation: regResult.credentialKey.pkcs8Representation)
            let assertRequest = AssertionRequest(
                rpId: rpId,
                clientDataHash: assertClientDataHash,
                credentialKey: reloadedKey,
                storedSignCount: regResult.signCount
            )
            let assertResult = try Fido2Authenticator.assert(assertRequest)

            #expect(assertResult.signCount == 0)
            #expect(assertResult.extensionOutputs == nil)

            let parsedAssertAuthData = try AuthenticatorData.parse(assertResult.authenticatorData, strictCanonical: true)
            #expect(parsedAssertAuthData.rpIdHash == Self.sha256(rpId))
            #expect(parsedAssertAuthData.flags == [.userPresent, .userVerified, .backupEligible, .backupState])
            #expect(parsedAssertAuthData.signCount == 0)
            #expect(parsedAssertAuthData.attestedCredentialData == nil)

            // 5. Relying Party verifies signature over (authData || clientDataHash) using ONLY the extracted COSEKey.
            let signedPayload = assertResult.authenticatorData + assertClientDataHash
            #expect(try acd.cosePublicKey.verify(signature: assertResult.signature, for: signedPayload))

            // Wrong clientDataHash must fail verification.
            let wrongPayload = assertResult.authenticatorData + regClientDataHash
            #expect(try !acd.cosePublicKey.verify(signature: assertResult.signature, for: wrongPayload))
        }
    }

    @Test("WebAuthn L3 flags: defaults to BE | BS and supports non-backed-up and non-UV modes")
    func webAuthnLevel3Flags() throws {
        let clientDataHash = Self.sha256("challenge")
        let key = try CredentialKey.generate(algorithm: .es256)

        // Device-bound, user-present-only registration (BE=false, BS=false, UV=false).
        let reg = try Fido2Authenticator.register(
            RegistrationRequest(
                rpId: "example.com",
                clientDataHash: clientDataHash,
                credentialId: Data([0x01, 0x02, 0x03]),
                algorithm: .es256,
                userVerified: false,
                backupEligible: false,
                backupState: false
            ),
            key: key
        )
        let regAuth = try AuthenticatorData.parse(reg.authenticatorData)
        #expect(regAuth.flags == [.userPresent, .attestedCredentialData])
        #expect(!regAuth.flags.contains(.userVerified))
        #expect(!regAuth.flags.contains(.backupEligible))
        #expect(!regAuth.flags.contains(.backupState))

        // Backup-eligible but not currently backed up (BE=true, BS=false).
        let assertion = try Fido2Authenticator.assert(
            AssertionRequest(
                rpId: "example.com",
                clientDataHash: clientDataHash,
                credentialKey: key,
                userVerified: false,
                backupEligible: true,
                backupState: false
            )
        )
        let assertAuth = try AuthenticatorData.parse(assertion.authenticatorData)
        #expect(assertAuth.flags == [.userPresent, .backupEligible])
    }

    @Test("Registration and assertion frame credProps, prf, and authenticator CBOR extensions")
    func extensionsFraming() throws {
        let clientDataHash = Self.sha256("ext-challenge")
        let firstPRF = Data(repeating: 0x11, count: 32)
        let secondPRF = Data(repeating: 0x22, count: 32)

        let regExt = RegistrationExtensionInputs(
            includeCredProps: true,
            discoverable: true,
            prf: PRFRegistrationOutput(
                enabled: true,
                results: PRFValues(first: firstPRF, second: secondPRF)
            ),
            authenticatorExtensions: [.text("hmac-secret"): .bool(true)]
        )

        let reg = try Fido2Authenticator.register(
            RegistrationRequest(
                rpId: "prf.example.com",
                clientDataHash: clientDataHash,
                credentialId: Data([0x10, 0x20, 0x30, 0x40]),
                extensions: regExt
            )
        )

        let regOutputs = try #require(reg.extensionOutputs)
        #expect(regOutputs.credProps == CredPropsOutput(rk: true))
        #expect(regOutputs.prf == PRFRegistrationOutput(enabled: true, results: PRFValues(first: firstPRF, second: secondPRF)))

        let regOutputsCBOR = regOutputs.cbor()
        #expect(regOutputsCBOR["credProps"]?["rk"] == .bool(true))
        #expect(regOutputsCBOR["prf"]?["enabled"] == .bool(true))
        #expect(regOutputsCBOR["prf"]?["results"]?["first"] == .bytes(firstPRF))
        #expect(regOutputsCBOR["prf"]?["results"]?["second"] == .bytes(secondPRF))

        let parsedRegAuth = try AuthenticatorData.parse(reg.authenticatorData, strictCanonical: true)
        #expect(parsedRegAuth.flags.contains(.extensionDataIncluded))
        #expect(parsedRegAuth.extensions == [.text("hmac-secret"): .bool(true)])

        // Assertion with PRF output and authenticator CBOR extension.
        let assertExt = AssertionExtensionInputs(
            prf: PRFAssertionOutput(results: PRFValues(first: firstPRF)),
            authenticatorExtensions: [.text("hmac-secret"): .bytes(firstPRF)]
        )
        let assertion = try Fido2Authenticator.assert(
            AssertionRequest(
                rpId: "prf.example.com",
                clientDataHash: clientDataHash,
                credentialKey: reg.credentialKey,
                extensions: assertExt
            )
        )

        let assertOutputs = try #require(assertion.extensionOutputs)
        #expect(assertOutputs.prf == PRFAssertionOutput(results: PRFValues(first: firstPRF)))
        #expect(assertOutputs.cbor()["prf"]?["results"]?["first"] == .bytes(firstPRF))
        #expect(assertOutputs.cbor()["prf"]?["results"]?["second"] == nil)

        let parsedAssertAuth = try AuthenticatorData.parse(assertion.authenticatorData, strictCanonical: true)
        #expect(parsedAssertAuth.flags.contains(.extensionDataIncluded))
        #expect(parsedAssertAuth.extensions == [.text("hmac-secret"): .bytes(firstPRF)])
        #expect(try reg.credentialKey.verify(signature: assertion.signature, for: assertion.authenticatorData + clientDataHash))
    }

    @Test("signCount stays 0 when stored is 0, increments when > 0, and checks UInt32 overflow")
    func signCountSemantics() throws {
        let key = try CredentialKey.generate(algorithm: .es256)
        let clientDataHash = Self.sha256("counter-test")

        // 0 stays 0.
        let zeroResult = try Fido2Authenticator.assert(
            AssertionRequest(rpId: "example.com", clientDataHash: clientDataHash, credentialKey: key, storedSignCount: 0)
        )
        #expect(zeroResult.signCount == 0)
        #expect(try AuthenticatorData.parse(zeroResult.authenticatorData).signCount == 0)

        // 1 increments to 2.
        let oneResult = try Fido2Authenticator.assert(
            AssertionRequest(rpId: "example.com", clientDataHash: clientDataHash, credentialKey: key, storedSignCount: 1)
        )
        #expect(oneResult.signCount == 2)
        #expect(try AuthenticatorData.parse(oneResult.authenticatorData).signCount == 2)

        // 41 increments to 42.
        let midResult = try Fido2Authenticator.assert(
            AssertionRequest(rpId: "example.com", clientDataHash: clientDataHash, credentialKey: key, storedSignCount: 41)
        )
        #expect(midResult.signCount == 42)
        #expect(try AuthenticatorData.parse(midResult.authenticatorData).signCount == 42)

        // UInt32.max - 1 increments to UInt32.max.
        let maxMinusOneResult = try Fido2Authenticator.assert(
            AssertionRequest(
                rpId: "example.com",
                clientDataHash: clientDataHash,
                credentialKey: key,
                storedSignCount: UInt32.max - 1
            )
        )
        #expect(maxMinusOneResult.signCount == UInt32.max)
        #expect(try AuthenticatorData.parse(maxMinusOneResult.authenticatorData).signCount == UInt32.max)

        // UInt32.max throws signCountOverflow instead of trapping.
        #expect(throws: Fido2Error.signCountOverflow) {
            _ = try Fido2Authenticator.assert(
                AssertionRequest(
                    rpId: "example.com",
                    clientDataHash: clientDataHash,
                    credentialKey: key,
                    storedSignCount: UInt32.max
                )
            )
        }
    }

    @Test("Rejects invalid registration and assertion inputs")
    func invalidInputsRejected() throws {
        let validHash = Self.sha256("valid")
        let key = try CredentialKey.generate(algorithm: .es256)

        // Empty rpId.
        #expect(throws: Fido2Error.invalidRelyingPartyID) {
            _ = try Fido2Authenticator.register(
                RegistrationRequest(rpId: "", clientDataHash: validHash, credentialId: Data([0x01]))
            )
        }
        #expect(throws: Fido2Error.invalidRelyingPartyID) {
            _ = try Fido2Authenticator.assert(
                AssertionRequest(rpId: "", clientDataHash: validHash, credentialKey: key)
            )
        }

        // Bad clientDataHash length.
        #expect(throws: Fido2Error.invalidClientDataHashLength(31)) {
            _ = try Fido2Authenticator.register(
                RegistrationRequest(rpId: "example.com", clientDataHash: Data(repeating: 0, count: 31), credentialId: Data([0x01]))
            )
        }
        #expect(throws: Fido2Error.invalidClientDataHashLength(33)) {
            _ = try Fido2Authenticator.assert(
                AssertionRequest(rpId: "example.com", clientDataHash: Data(repeating: 0, count: 33), credentialKey: key)
            )
        }

        // Bad AAGUID length.
        #expect(throws: Fido2Error.invalidAAGUIDLength(15)) {
            _ = try Fido2Authenticator.register(
                RegistrationRequest(
                    rpId: "example.com",
                    clientDataHash: validHash,
                    credentialId: Data([0x01]),
                    aaguid: Data(repeating: 0, count: 15)
                )
            )
        }

        // Oversized and empty credentialId.
        #expect(throws: Fido2Error.invalidCredentialIDLength(0)) {
            _ = try Fido2Authenticator.register(
                RegistrationRequest(rpId: "example.com", clientDataHash: validHash, credentialId: Data())
            )
        }
        #expect(throws: Fido2Error.invalidCredentialIDLength(Int(UInt16.max) + 1)) {
            _ = try Fido2Authenticator.register(
                RegistrationRequest(
                    rpId: "example.com",
                    clientDataHash: validHash,
                    credentialId: Data(repeating: 0x01, count: Int(UInt16.max) + 1)
                )
            )
        }

        // BS=true with BE=false.
        #expect(throws: Fido2Error.invalidFlags) {
            _ = try Fido2Authenticator.register(
                RegistrationRequest(
                    rpId: "example.com",
                    clientDataHash: validHash,
                    credentialId: Data([0x01]),
                    backupEligible: false,
                    backupState: true
                )
            )
        }
        #expect(throws: Fido2Error.invalidFlags) {
            _ = try Fido2Authenticator.assert(
                AssertionRequest(
                    rpId: "example.com",
                    clientDataHash: validHash,
                    credentialKey: key,
                    backupEligible: false,
                    backupState: true
                )
            )
        }

        // Algorithm mismatch when providing key explicitly.
        #expect(throws: Fido2Error.algorithmMismatch(expected: .edDSA, actual: .es256)) {
            _ = try Fido2Authenticator.register(
                RegistrationRequest(
                    rpId: "example.com",
                    clientDataHash: validHash,
                    credentialId: Data([0x01]),
                    algorithm: .edDSA
                ),
                key: key
            )
        }

        // Empty authenticatorExtensions map.
        #expect(throws: Fido2Error.invalidExtensions) {
            _ = try Fido2Authenticator.register(
                RegistrationRequest(
                    rpId: "example.com",
                    clientDataHash: validHash,
                    credentialId: Data([0x01]),
                    extensions: RegistrationExtensionInputs(authenticatorExtensions: [:])
                )
            )
        }
    }
}
