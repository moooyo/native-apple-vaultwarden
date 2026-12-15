import Foundation
import Testing
@testable import VaultCore
import VaultCoreAPI
import VaultPrimitives

@Suite("WebAuthn 2FA & Type 7 Read-Only Fallback")
struct WebAuthn2FAAndCOSEType7Tests {
    @Test("Type 7 COSE_Encrypt0 ciphers are flagged as non-Type-2 unsupported envelopes")
    func type7FlaggedAsNonType2ReadOnlyFallback() {
        let encName = EncString(type: .coseEncrypt0_B64, iv: nil, ciphertext: Data([0xD0, 0x01]), mac: nil)
        let serverCipher = CipherResponse(
            id: "c-type7",
            type: .login,
            name: encName,
            revisionDate: Date()
        )
        #expect(SyncEngine.firstNonType2EncryptionType(in: serverCipher) == .coseEncrypt0_B64)
    }

    // MARK: - WebAuthn 2FA

    @Test("BitwardenAPIClient preserves full TwoFactorProviders2[\"7\"] WebAuthn challenge including allowCredentials")
    func bitwardenAPIClientParsesWebAuthnTwoFactorChallenge() async throws {
        let host = "webauthn-\(UUID().uuidString.lowercased()).test"
        let challengeBytes = Data([0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80])
        let credIDBytes = Data([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        let challengeB64 = Base64URL.encode(challengeBytes)
        let credIDB64 = Base64URL.encode(credIDBytes)

        VaultCoreStubURLProtocol.register(host: host) { _, _ in
            let body = """
            {
              "error": "invalid_grant",
              "error_description": "Two factor required.",
              "TwoFactorProviders": ["7", "0"],
              "TwoFactorProviders2": {
                "0": null,
                "7": {
                  "challenge": "\(challengeB64)",
                  "timeout": 60000,
                  "rpId": "\(host)",
                  "allowCredentials": [
                    { "type": "public-key", "id": "\(credIDB64)", "transports": ["usb", "nfc"] }
                  ],
                  "userVerification": "preferred"
                }
              }
            }
            """
            return .success((400, Data(body.utf8)))
        }
        defer { VaultCoreStubURLProtocol.unregister(host: host) }

        let env = try ServerEnvironment(baseURL: URL(string: "https://\(host)")!)
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [VaultCoreStubURLProtocol.self]
        let client = BitwardenAPIClient(
            environment: env,
            transport: HTTPTransport(baseConfiguration: cfg),
            authMiddleware: AuthMiddleware()
        )

        do {
            _ = try await client.passwordToken(
                email: "alice@example.com",
                masterPasswordHash: "hash",
                device: VaultContainerConfiguration.defaultDeviceMetadata()
            )
            Issue.record("Expected NetworkingError.twoFactorRequired")
        } catch let NetworkingError.twoFactorRequired(providers, details) {
            #expect(providers == [.webAuthn, .authenticator])
            let parsed = try #require(
                WebAuthnTwoFactorChallenge(fromTwoFactorDetails: details, fallbackServerURL: "https://\(host)")
            )
            #expect(parsed.challenge == challengeBytes)
            #expect(parsed.relyingPartyID == host)
            #expect(parsed.userVerification == "preferred")
            #expect(parsed.timeoutMilliseconds == 60_000)
            #expect(parsed.allowCredentials.count == 1)
            #expect(parsed.allowCredentials[0].id == credIDBytes)
            #expect(parsed.allowCredentials[0].transports == ["usb", "nfc"])
        }
    }

    @Test("WebAuthnTwoFactorChallenge parses nested Bitwarden 'data' JSON and assertion encodes canonical Base64URL token")
    func webAuthnNestedChallengeAndAssertionEncoding() throws {
        let challengeBytes = Data("nested-challenge-bytes".utf8)
        let credID = Data([0x01, 0x02, 0x03, 0x04])
        let innerJSON = """
        {"challenge":"\(Base64URL.encode(challengeBytes))","rpId":"vault.bitwarden.com","allowCredentials":[{"id":"\(Base64URL.encode(credID))","transports":["usb"]}],"userVerification":"required"}
        """
        let wrappedDetails: [String: String] = [
            WebAuthnTwoFactorChallenge.rawPayloadDetailKey: "{\"data\":\(String(data: try JSONEncoder().encode(innerJSON), encoding: .utf8)!)}",
        ]
        let parsed = try #require(WebAuthnTwoFactorChallenge(fromTwoFactorDetails: wrappedDetails))
        #expect(parsed.challenge == challengeBytes)
        #expect(parsed.relyingPartyID == "vault.bitwarden.com")
        #expect(parsed.userVerification == "required")
        #expect(parsed.allowCredentials.map(\.id) == [credID])

        let assertion = WebAuthnTwoFactorAssertion(
            credentialID: credID,
            authenticatorData: Data([0xAA, 0xBB]),
            clientDataJSON: Data("{\"type\":\"webauthn.get\"}".utf8),
            signature: Data([0xCC, 0xDD, 0xEE]),
            userHandle: Data([0x11, 0x22])
        )
        let tokenJSON = try assertion.encodedBitwardenToken()
        let obj = try #require(
            try JSONSerialization.jsonObject(with: Data(tokenJSON.utf8)) as? [String: Any]
        )
        #expect(obj["id"] as? String == Base64URL.encode(credID))
        #expect(obj["rawId"] as? String == Base64URL.encode(credID))
        #expect(obj["type"] as? String == "public-key")
        let response = try #require(obj["response"] as? [String: Any])
        #expect(response["authenticatorData"] as? String == Base64URL.encode(Data([0xAA, 0xBB])))
        #expect(response["signature"] as? String == Base64URL.encode(Data([0xCC, 0xDD, 0xEE])))
        #expect(response["userHandle"] as? String == Base64URL.encode(Data([0x11, 0x22])))
    }

    @Test("WebAuthnTwoFactorChallenge rejects cross-origin and public-suffix rpId phishing")
    func webAuthnRejectsCrossOriginAndPublicSuffixRPID() {
        let challengeB64 = Base64URL.encode(Data([0x01, 0x02, 0x03, 0x04]))
        func makeDetails(rpId: String) -> [String: String] {
            [
                WebAuthnTwoFactorChallenge.rawPayloadDetailKey:
                    "{\"challenge\":\"\(challengeB64)\",\"rpId\":\"\(rpId)\"}"
            ]
        }

        #expect(
            WebAuthnTwoFactorChallenge(
                fromTwoFactorDetails: makeDetails(rpId: "vault.bitwarden.com"),
                fallbackServerURL: "https://vault.bitwarden.com"
            )?.relyingPartyID == "vault.bitwarden.com"
        )
        #expect(
            WebAuthnTwoFactorChallenge(
                fromTwoFactorDetails: makeDetails(rpId: "bitwarden.com"),
                fallbackServerURL: "https://vault.bitwarden.com"
            )?.relyingPartyID == "bitwarden.com"
        )
        #expect(
            WebAuthnTwoFactorChallenge(
                fromTwoFactorDetails: makeDetails(rpId: "github.com"),
                fallbackServerURL: "https://vault.evil.example"
            ) == nil
        )
        #expect(
            WebAuthnTwoFactorChallenge(
                fromTwoFactorDetails: makeDetails(rpId: "com"),
                fallbackServerURL: "https://vault.bitwarden.com"
            ) == nil
        )
        #expect(
            WebAuthnTwoFactorChallenge(
                fromTwoFactorDetails: makeDetails(rpId: "co.uk"),
                fallbackServerURL: "https://vault.example.co.uk"
            ) == nil
        )
    }
}
