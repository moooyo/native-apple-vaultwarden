import Foundation
import Testing
@testable import VaultCore
import VaultBase

@Suite("WebAuthn 2FA")
struct WebAuthn2FAAndCOSEType7Tests {
    @Test("BitwardenAPIClient preserves full TwoFactorProviders2[\"7\"] WebAuthn challenge including allowCredentials")
    func bitwardenAPIClientParsesWebAuthnTwoFactorChallenge() async throws {
        let host = "webauthn-\(UUID().uuidString.lowercased()).test"
        let challengeBytes = Data([0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80])
        let credIDBytes = Data([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        let challengeB64 = Base64URL.encode(challengeBytes)
        let credIDB64 = Base64URL.encode(credIDBytes)

        VaultEngineTests.EngineMockURLProtocol.register(host: host) { _, _ in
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
            return (400, Data(body.utf8))
        }
        defer { VaultEngineTests.EngineMockURLProtocol.unregister(host: host) }

        let env = try ServerEnvironment(baseURL: URL(string: "https://\(host)")!)
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [VaultEngineTests.EngineMockURLProtocol.self]
        let client = BitwardenAPIClient(
            environment: env,
            transport: HTTPTransport(baseConfiguration: cfg)
        )

        do {
            _ = try await client.passwordToken(
                email: "alice@example.com",
                masterPasswordHash: "hash",
                device: VaultEngine.Configuration().device
            )
            Issue.record("Expected NetworkingError.twoFactorRequired")
        } catch let NetworkingError.twoFactorRequired(providers, _, webAuthnChallenge) {
            #expect(providers == [.webAuthn, .authenticator])
            let parsed = try #require(webAuthnChallenge)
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
        let wrappedData = Data("{\"data\":\(String(data: try JSONEncoder().encode(innerJSON), encoding: .utf8)!)}".utf8)
        let parsed = try #require(WebAuthnTwoFactorChallenge.parse(jsonData: wrappedData))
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
        func makeData(rpId: String) -> Data {
            Data("{\"challenge\":\"\(challengeB64)\",\"rpId\":\"\(rpId)\"}".utf8)
        }

        #expect(
            WebAuthnTwoFactorChallenge.parse(
                jsonData: makeData(rpId: "vault.bitwarden.com"),
                fallbackServerURL: "https://vault.bitwarden.com"
            )?.relyingPartyID == "vault.bitwarden.com"
        )
        #expect(
            WebAuthnTwoFactorChallenge.parse(
                jsonData: makeData(rpId: "bitwarden.com"),
                fallbackServerURL: "https://vault.bitwarden.com"
            )?.relyingPartyID == "bitwarden.com"
        )
        #expect(
            WebAuthnTwoFactorChallenge.parse(
                jsonData: makeData(rpId: "github.com"),
                fallbackServerURL: "https://vault.evil.example"
            ) == nil
        )
        #expect(
            WebAuthnTwoFactorChallenge.parse(
                jsonData: makeData(rpId: "com"),
                fallbackServerURL: "https://vault.bitwarden.com"
            ) == nil
        )
        #expect(
            WebAuthnTwoFactorChallenge.parse(
                jsonData: makeData(rpId: "co.uk"),
                fallbackServerURL: "https://vault.example.co.uk"
            ) == nil
        )
    }
}
