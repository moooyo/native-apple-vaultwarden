import CryptoKit
import Foundation
import Testing
@testable import VaultCore
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives

@Suite("COSE_Encrypt0 (Type 7) & WebAuthn 2FA")
struct WebAuthn2FAAndCOSEType7Tests {

    // MARK: - COSE_Encrypt0 (EncryptionType 7)

    @Test("COSEEncrypt0 round-trips A256GCM, A128GCM, and ChaCha20-Poly1305 with RFC 9052 AAD & header authentication")
    func coseEncrypt0AllAlgorithmsAndTamperRejection() throws {
        let key = try SymmetricCryptoKey.random()
        defer { key.erase() }
        let plaintext = Data("Bitwarden COSE_Encrypt0 Type 7 payload — OpenVault 2026".utf8)
        let kid = Data([0xDE, 0xAD, 0xBE, 0xEF])

        for alg in [COSEEncryptAlgorithm.a256GCM, .chacha20Poly1305] {
            let encrypted = try COSEEncrypt0.encrypt(
                plaintext,
                using: key,
                algorithm: alg,
                keyID: kid,
                protectedHeaders: [.int(-65538): .int(0)],
                externalAAD: Data("ctx-v1".utf8)
            )
            #expect(encrypted.type == .coseEncrypt0_B64)
            #expect(encrypted.stringValue.hasPrefix("7."))

            let header = try COSEEncrypt0.inspectHeader(encrypted)
            #expect(header.algorithm == alg)
            #expect(header.iv.count == 12)
            #expect(header.keyID == kid)
            #expect(header.protectedHeaders[.int(-65538)] == .int(0))

            let decrypted = try COSEEncrypt0.decrypt(
                encrypted,
                using: key,
                externalAAD: Data("ctx-v1".utf8)
            )
            #expect(decrypted == plaintext)

            // Wrong externalAAD MUST fail AEAD authentication.
            #expect(throws: CryptoError.decryptionFailed) {
                _ = try COSEEncrypt0.decrypt(
                    encrypted,
                    using: key,
                    externalAAD: Data("wrong-ctx".utf8)
                )
            }

            // Wrong key MUST fail AEAD authentication.
            let wrongKey = try SymmetricCryptoKey.random()
            defer { wrongKey.erase() }
            #expect(throws: CryptoError.decryptionFailed) {
                _ = try COSEEncrypt0.decrypt(
                    encrypted,
                    using: wrongKey,
                    externalAAD: Data("ctx-v1".utf8)
                )
            }

            // Tampering with ciphertext/tag byte MUST fail authentication.
            var tamperedBytes = encrypted.ciphertext
            tamperedBytes[tamperedBytes.count - 1] ^= 0x01
            let tampered = EncString(type: .coseEncrypt0_B64, iv: nil, ciphertext: tamperedBytes, mac: nil)
            #expect(throws: CryptoError.decryptionFailed) {
                _ = try COSEEncrypt0.decrypt(tampered, using: key, externalAAD: Data("ctx-v1".utf8))
            }
        }

        // A128GCM strictly requires an explicit 16-byte raw key (never silently truncating a 32/64-byte key).
        let raw16 = Data(repeating: 0x42, count: 16)
        let enc128 = try raw16.withUnsafeBytes { ptr in
            try COSEEncrypt0.encrypt(
                plaintext,
                usingRawKey: ptr,
                algorithm: .a128GCM,
                keyID: kid,
                externalAAD: Data("ctx-128".utf8)
            )
        }
        let dec128 = try raw16.withUnsafeBytes { ptr in
            try COSEEncrypt0.decrypt(enc128, usingRawKey: ptr, externalAAD: Data("ctx-128".utf8))
        }
        #expect(dec128 == plaintext)
        #expect(throws: CryptoError.invalidKeyLength) {
            _ = try COSEEncrypt0.encrypt(plaintext, using: key, algorithm: .a128GCM)
        }
    }

    @Test("COSEEncrypt0 rejects unprotected alg, unknown crit headers, and duplicate protected/unprotected headers")
    func coseEncrypt0DuplicateHeadersAndUntaggedForm() throws {
        let key = try SymmetricCryptoKey.random()
        defer { key.erase() }

        // Duplicate `alg` header label in both protected and unprotected maps MUST be rejected.
        let dupProtected = CBOR.map([.int(1): .int(COSEEncryptAlgorithm.a256GCM.rawValue)]).encoded()
        let dupEnvelope = CBOR.tagged(16, .array([
            .bytes(dupProtected),
            .map([
                .int(1): .int(COSEEncryptAlgorithm.a256GCM.rawValue),
                .int(5): .bytes(Data(repeating: 0x01, count: 12)),
            ]),
            .bytes(Data(repeating: 0x02, count: 24)),
        ])).encoded()
        let dupEnc = EncString(type: .coseEncrypt0_B64, iv: nil, ciphertext: dupEnvelope, mac: nil)
        #expect(throws: CryptoError.invalidEncString) {
            _ = try COSEEncrypt0.decrypt(dupEnc, using: key)
        }

        // Unprotected-only `alg` (RFC 9052 §3.1 downgrade attack) MUST be rejected.
        let unprotAlgEnvelope = CBOR.tagged(16, .array([
            .bytes(Data()),
            .map([
                .int(1): .int(COSEEncryptAlgorithm.a256GCM.rawValue),
                .int(5): .bytes(Data(repeating: 0x01, count: 12)),
            ]),
            .bytes(Data(repeating: 0x02, count: 24)),
        ])).encoded()
        let unprotAlgEnc = EncString(type: .coseEncrypt0_B64, iv: nil, ciphertext: unprotAlgEnvelope, mac: nil)
        #expect(throws: CryptoError.invalidEncString) {
            _ = try COSEEncrypt0.decrypt(unprotAlgEnc, using: key)
        }

        // Unrecognized `crit` header (label 2, RFC 9052 §3.1) MUST be rejected.
        let critProtected = CBOR.map([
            .int(1): .int(COSEEncryptAlgorithm.a256GCM.rawValue),
            .int(2): .array([.int(-65538)]),
        ]).encoded()
        let critEnvelope = CBOR.tagged(16, .array([
            .bytes(critProtected),
            .map([.int(5): .bytes(Data(repeating: 0x01, count: 12))]),
            .bytes(Data(repeating: 0x02, count: 24)),
        ])).encoded()
        let critEnc = EncString(type: .coseEncrypt0_B64, iv: nil, ciphertext: critEnvelope, mac: nil)
        #expect(throws: CryptoError.unsupportedEncStringType(EncryptionType.coseEncrypt0_B64.rawValue)) {
            _ = try COSEEncrypt0.decrypt(critEnc, using: key)
        }

        // Untagged 3-element COSE_Encrypt0 array decodes & decrypts identically.
        let tagged = try COSEEncrypt0.encrypt("untagged-interop", using: key, algorithm: .chacha20Poly1305)
        guard case .tagged(16, let innerArray) = try CBOR.decode(tagged.ciphertext) else {
            Issue.record("Expected CBOR tag 16")
            return
        }
        let untaggedEnc = EncString(type: .coseEncrypt0_B64, iv: nil, ciphertext: innerArray.encoded(), mac: nil)
        #expect(try COSEEncrypt0.decryptString(untaggedEnc, using: key) == "untagged-interop")
    }

    @Test("VaultKeyring unlocks with a Type 7 protected user key and decrypts Type 7 cipher fields")
    func vaultKeyringSupportsType7UserKeyAndCipherFields() async throws {
        let keyring = VaultKeyring()
        let email = "cose@example.com"
        let password = "CoseType7StrongPassword!2026"
        let kdf = KdfParameters.pbkdf2(iterations: 5_000)

        let masterKey = try KDF.deriveMasterKey(password: password, email: email, parameters: kdf)
        let stretched = KeyStretch.stretchMasterKey(masterKey)
        defer { stretched.erase() }

        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        var rawUserKey = userKey.withCombinedBytes { Data($0) }
        defer { rawUserKey.withUnsafeMutableBytes(SecureBytes.erase) }

        let protectedUserKeyType7 = try COSEEncrypt0.encrypt(rawUserKey, using: stretched, algorithm: .a256GCM)
        _ = try await keyring.unlock(
            accountID: "acct-cose",
            password: password,
            email: email,
            parameters: kdf,
            protectedUserKey: protectedUserKeyType7
        )

        let itemKey = try SymmetricCryptoKey.random()
        defer { itemKey.erase() }
        var rawItemKey = itemKey.withCombinedBytes { Data($0) }
        defer { rawItemKey.withUnsafeMutableBytes(SecureBytes.erase) }

        let encItemKey = try COSEEncrypt0.encrypt(rawItemKey, using: userKey, algorithm: .chacha20Poly1305)
        let encName = try COSEEncrypt0.encrypt("Type-7 Login", using: itemKey, algorithm: .a256GCM)
        let encPassword = try COSEEncrypt0.encrypt("ultra-secret-cose-pw", using: itemKey, algorithm: .a256GCM)
        let encUser = try COSEEncrypt0.encrypt("cose-user", using: itemKey, algorithm: .chacha20Poly1305)

        let payload = CipherPayload(login: LoginModel(username: encUser, password: encPassword))
        let record = CipherRecordInput(
            id: "c-type7",
            accountID: "acct-cose",
            type: .login,
            revisionDate: Date(),
            encName: encName,
            encBlob: try payload.encodedJSON(),
            encCipherKey: encItemKey
        )

        let detail = try await keyring.decryptDetail(accountID: "acct-cose", record: record)
        #expect(detail.name == "Type-7 Login")
        #expect(detail.login?.username == "cose-user")
        #expect(detail.login?.password == "ultra-secret-cose-pw")

        // Verify SyncEngine accepts type-7 ciphers as modern authenticated envelopes.
        let serverCipher = CipherResponse(
            id: "c-type7",
            type: .login,
            name: encName,
            login: LoginModel(username: encUser, password: encPassword),
            key: encItemKey,
            revisionDate: Date()
        )
        #expect(SyncEngine.firstNonType2EncryptionType(in: serverCipher) == nil)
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

        // Same host and valid registrable parent domain are allowed.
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

        // Cross-origin domain phishing MUST be rejected.
        #expect(
            WebAuthnTwoFactorChallenge(
                fromTwoFactorDetails: makeDetails(rpId: "github.com"),
                fallbackServerURL: "https://vault.evil.example"
            ) == nil
        )
        // Public suffix (`com`, `co.uk`) MUST be rejected.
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

    @Test("HChaCha20 matches draft-irtf-cfrg-xchacha-03 Section 2.2.1 vector and COSEEncrypt0 supports XChaCha20-Poly1305 & COSE_Key unwrap")
    func xchacha20Poly1305RFCVectorAndCOSEKeyUnwrap() throws {
        func hex(_ string: String) -> Data {
            var bytes = Data()
            var idx = string.startIndex
            while idx < string.endIndex {
                let next = string.index(idx, offsetBy: 2)
                bytes.append(UInt8(string[idx..<next], radix: 16)!)
                idx = next
            }
            return bytes
        }

        // Official draft-irtf-cfrg-xchacha-03 Section 2.2.1 HChaCha20 test vector.
        let rfcKey = SymmetricKey(data: hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
        let rfcNoncePrefix = hex("000000090000004a0000000031415927")
        let expectedSubkey = hex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")

        let derivedSubkey = try COSEEncrypt0.hchacha20(key: rfcKey, noncePrefix16: rfcNoncePrefix)
        let derivedData = derivedSubkey.withUnsafeBytes { Data($0) }
        #expect(derivedData == expectedSubkey)

        // End-to-end COSE_Encrypt0 with XChaCha20-Poly1305 (24-byte nonce) + tamper rejection.
        let symKey = try SymmetricCryptoKey.random()
        defer { symKey.erase() }
        let secret = "Bitwarden v2/v3 XChaCha20-Poly1305 payload 🔐"
        let aad = Data("bitwarden.namespace.v2".utf8)
        let enc = try COSEEncrypt0.encrypt(
            secret,
            using: symKey,
            algorithm: .xchacha20Poly1305,
            externalAAD: aad
        )
        let header = try COSEEncrypt0.inspectHeader(enc)
        #expect(header.algorithm == .xchacha20Poly1305)
        #expect(header.iv.count == 24)
        #expect(try COSEEncrypt0.decryptString(enc, using: symKey, externalAAD: aad) == secret)

        #expect(throws: CryptoError.decryptionFailed) {
            _ = try COSEEncrypt0.decryptString(enc, using: symKey, externalAAD: Data("wrong-ns".utf8))
        }

        // CBOR COSE_Key symmetric unwrapping (kty=4, k=-1).
        let raw32 = Data(repeating: 0xAB, count: 32)
        let coseKeyCBOR = CBOR.map([
            .int(1): .int(4),
            .int(-1): .bytes(raw32),
        ]).encoded()
        var unwrapped = try COSEEncrypt0.unwrapSymmetricCOSEKey(coseKeyCBOR)
        defer { unwrapped.withUnsafeMutableBytes(SecureBytes.erase) }
        #expect(unwrapped == raw32)

        // Non-symmetric COSE_Key (kty != 4) MUST fail closed.
        let badCOSEKey = CBOR.map([.int(1): .int(2), .int(-1): .bytes(raw32)]).encoded()
        #expect(throws: CryptoError.invalidKeyLength) {
            _ = try COSEEncrypt0.unwrapSymmetricCOSEKey(badCOSEKey)
        }
    }
}
