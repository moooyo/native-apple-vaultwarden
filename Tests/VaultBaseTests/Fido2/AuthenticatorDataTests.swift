import CryptoKit
import Foundation
import Testing
@testable import VaultBase

@Suite("AuthenticatorData WebAuthn Level 3")
struct AuthenticatorDataTests {
    @Test("WebAuthn Level 3 flag bit values match specification")
    func flagBitValues() {
        #expect(AuthenticatorData.Flags.userPresent.rawValue == 0x01)
        #expect(AuthenticatorData.Flags.userVerified.rawValue == 0x04)
        #expect(AuthenticatorData.Flags.backupEligible.rawValue == 0x08)
        #expect(AuthenticatorData.Flags.backupState.rawValue == 0x10)
        #expect(AuthenticatorData.Flags.attestedCredentialData.rawValue == 0x40)
        #expect(AuthenticatorData.Flags.extensionDataIncluded.rawValue == 0x80)
    }

    @Test("Builds and parses assertion authenticatorData with BE, BS, and big-endian signCount")
    func assertionAuthDataLayout() throws {
        let flags: AuthenticatorData.Flags = [.userPresent, .userVerified, .backupEligible, .backupState]
        let authData = try AuthenticatorData(
            rpId: "example.com",
            flags: flags,
            signCount: 0x0102_0304
        )
        let bytes = try authData.encoded()

        #expect(bytes.count == 37)
        let expectedHash = Data(SHA256.hash(data: Data("example.com".utf8)))
        #expect(bytes.prefix(32) == expectedHash)
        #expect(bytes[32] == 0x1D) // UP(0x01) | UV(0x04) | BE(0x08) | BS(0x10)
        #expect(Data(bytes[33..<37]) == Data([0x01, 0x02, 0x03, 0x04]))

        let parsed = try AuthenticatorData.parse(bytes, strictCanonical: true)
        #expect(parsed == authData)
    }

    @Test("Builds and parses authenticatorData with attestedCredentialData")
    func fullAuthDataWithAT() throws {
        let key = try CredentialKey.generate(algorithm: .es256)
        let aaguid = Data(0..<16)
        let credId = Data("credential-identifier-123".utf8)
        let acd = try AuthenticatorData.AttestedCredentialData(
            aaguid: aaguid,
            credentialId: credId,
            cosePublicKey: key.cosePublicKey
        )

        let authData = try AuthenticatorData(
            rpId: "vault.example.org",
            flags: [.userPresent, .userVerified, .backupEligible, .backupState],
            signCount: 7,
            attestedCredentialData: acd
        )

        #expect(authData.flags.contains(.attestedCredentialData))
        #expect(authData.flags.rawValue == 0x5D) // UP|UV|BE|BS|AT

        let encoded = try authData.encoded()
        let parsed = try AuthenticatorData.parse(encoded, strictCanonical: true)
        #expect(parsed == authData)
        #expect(parsed.attestedCredentialData == acd)
    }

    @Test("Validates AAGUID length and maximum UInt16 credential ID length without trapping")
    func boundaryValidationNeverTraps() throws {
        let coseKey = COSEKey.es256(publicKey: P256.Signing.PrivateKey().publicKey)
        let validAAGUID = Data(repeating: 0xAA, count: 16)

        // Exact UInt16.max (65,535 bytes) must succeed cleanly.
        let maxCredId = Data(repeating: 0x42, count: Int(UInt16.max))
        let maxACD = try AuthenticatorData.AttestedCredentialData(
            aaguid: validAAGUID,
            credentialId: maxCredId,
            cosePublicKey: coseKey
        )
        let encoded = try maxACD.encoded()
        #expect(Data(encoded[16..<18]) == Data([0xFF, 0xFF]))

        // UInt16.max + 1 (65,536 bytes) must throw, never trap.
        let oversizedCredId = Data(repeating: 0x42, count: Int(UInt16.max) + 1)
        #expect(throws: Fido2Error.invalidCredentialIDLength(Int(UInt16.max) + 1)) {
            _ = try AuthenticatorData.AttestedCredentialData(
                aaguid: validAAGUID,
                credentialId: oversizedCredId,
                cosePublicKey: coseKey
            )
        }

        // Empty credential ID must throw.
        #expect(throws: Fido2Error.invalidCredentialIDLength(0)) {
            _ = try AuthenticatorData.AttestedCredentialData(
                aaguid: validAAGUID,
                credentialId: Data(),
                cosePublicKey: coseKey
            )
        }

        // Wrong AAGUID lengths must throw.
        for badLength in [0, 15, 17, 32] {
            #expect(throws: Fido2Error.invalidAAGUIDLength(badLength)) {
                _ = try AuthenticatorData.AttestedCredentialData(
                    aaguid: Data(repeating: 0, count: badLength),
                    credentialId: Data([0x01]),
                    cosePublicKey: coseKey
                )
            }
        }
    }

    @Test("Rejects invalid flags, empty rpId, inconsistent AT/ED flags, and truncated bytes")
    func invalidAuthenticatorDataRejected() throws {
        // Empty rpId.
        #expect(throws: Fido2Error.invalidRelyingPartyID) {
            _ = try AuthenticatorData(rpId: "", flags: [.userPresent])
        }

        // WebAuthn L3 invariant: BS set without BE is invalid.
        #expect(throws: Fido2Error.invalidFlags) {
            _ = try AuthenticatorData(rpId: "example.com", flags: [.userPresent, .backupState])
        }

        // AT flag set without attestedCredentialData.
        #expect(throws: Fido2Error.invalidAuthenticatorData) {
            _ = try AuthenticatorData(rpId: "example.com", flags: [.userPresent, .attestedCredentialData])
        }

        // ED flag set without extensions.
        #expect(throws: Fido2Error.invalidAuthenticatorData) {
            _ = try AuthenticatorData(rpId: "example.com", flags: [.userPresent, .extensionDataIncluded])
        }

        // Truncated raw bytes (< 37 bytes).
        #expect(throws: Fido2Error.invalidAuthenticatorData) {
            _ = try AuthenticatorData.parse(Data(repeating: 0, count: 36))
        }

        // Trailing bytes after valid authData.
        let valid = try AuthenticatorData(rpId: "example.com", flags: [.userPresent]).encoded()
        #expect(throws: Fido2Error.invalidAuthenticatorData) {
            _ = try AuthenticatorData.parse(valid + Data([0x00]))
        }

        // Raw bytes with BS set and BE unset.
        var badFlagsBytes = valid
        badFlagsBytes[32] = AuthenticatorData.Flags([.userPresent, .backupState]).rawValue
        #expect(throws: Fido2Error.invalidFlags) {
            _ = try AuthenticatorData.parse(badFlagsBytes)
        }

        // Reserved RFU1 (0x02) and RFU2 (0x20) flag bits must be rejected.
        #expect(throws: Fido2Error.invalidFlags) {
            _ = try AuthenticatorData(rpId: "example.com", flags: AuthenticatorData.Flags(rawValue: 0x01 | 0x02))
        }
        #expect(throws: Fido2Error.invalidFlags) {
            _ = try AuthenticatorData(rpId: "example.com", flags: AuthenticatorData.Flags(rawValue: 0x01 | 0x20))
        }

        // Invalid RP IDs (IP literal, port, path) rejected by AuthenticatorData.rpIdHash.
        #expect(throws: Fido2Error.invalidRelyingPartyID) {
            _ = try AuthenticatorData.rpIdHash(for: "127.0.0.1")
        }
        #expect(throws: Fido2Error.invalidRelyingPartyID) {
            _ = try AuthenticatorData.rpIdHash(for: "example.com:443")
        }
    }
}
