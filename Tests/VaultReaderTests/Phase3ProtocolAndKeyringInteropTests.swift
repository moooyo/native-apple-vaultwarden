import CommonCrypto
import CryptoKit
import Foundation
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

@Suite("Phase 3 Track 3C: Keyring Legacy/Re-Keying, Protocol Models, and VaultReader URI Parity")
struct Phase3ProtocolAndKeyringInteropTests {
    // MARK: - Independent Legacy Encryption Helpers

    private static func aesCBCEncrypt(plaintext: Data, key: Data, iv: Data) throws -> Data {
        var out = Data(count: plaintext.count + kCCBlockSizeAES128)
        let outCapacity = out.count
        var moved = 0
        let status = out.withUnsafeMutableBytes { outPtr in
            plaintext.withUnsafeBytes { ptPtr in
                key.withUnsafeBytes { keyPtr in
                    iv.withUnsafeBytes { ivPtr in
                        CCCrypt(
                            CCOperation(kCCEncrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionPKCS7Padding),
                            keyPtr.baseAddress, key.count,
                            ivPtr.baseAddress,
                            ptPtr.baseAddress, plaintext.count,
                            outPtr.baseAddress, outCapacity,
                            &moved
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess else { throw CryptoError.encryptionFailed }
        out.removeSubrange(moved..<outCapacity)
        return out
    }

    private static func makeType0(_ plaintext: Data, key32: Data) throws -> EncString {
        let iv = try SecureRandom.bytes(16)
        let ct = try aesCBCEncrypt(plaintext: plaintext, key: key32, iv: iv)
        return EncString(type: .aesCbc256_B64, iv: iv, ciphertext: ct, mac: nil)
    }

    private static func makeType1(_ plaintext: Data, key32: Data) throws -> EncString {
        let iv = try SecureRandom.bytes(16)
        let ct = try aesCBCEncrypt(plaintext: plaintext, key: Data(key32.prefix(16)), iv: iv)
        var hmac = HMAC<SHA256>(key: SymmetricKey(data: Data(key32.suffix(16))))
        hmac.update(data: iv)
        hmac.update(data: ct)
        return EncString(type: .aesCbc128_HmacSha256_B64, iv: iv, ciphertext: ct, mac: Data(hmac.finalize()))
    }

    // MARK: - VaultKeyring Type-2 Enforcement

    @Test("VaultKeyring rejects non-Type-2 envelopes (Type 0, Type 1, Type 7) cleanly")
    func keyringRejectsNonType2Envelopes() async throws {
        let modernKeyring = VaultKeyring()
        let modernKey = try SymmetricCryptoKey.random()
        defer { modernKey.erase() }
        try await modernKeyring.unlock(accountID: "acct-modern", userKey: modernKey)

        let modernEncHalf = modernKey.withCombinedBytes { Data($0.prefix(32)) }
        let downgradedType0 = try Self.makeType0(Data("downgraded".utf8), key32: modernEncHalf)
        let downgradedType1 = try Self.makeType1(Data("downgraded".utf8), key32: modernEncHalf)
        let type7Unsupported = EncString(type: .coseEncrypt0_B64, iv: nil, ciphertext: Data([0xD0, 0x01]), mac: nil)

        await #expect(throws: VaultKeyringError.unsupportedEncryptionType(0)) {
            _ = try await modernKeyring.decryptString(downgradedType0, accountID: "acct-modern")
        }
        await #expect(throws: VaultKeyringError.unsupportedEncryptionType(1)) {
            _ = try await modernKeyring.decryptString(downgradedType1, accountID: "acct-modern")
        }
        await #expect(throws: VaultKeyringError.unsupportedEncryptionType(7)) {
            _ = try await modernKeyring.decrypt(type7Unsupported, accountID: "acct-modern")
        }
    }

    // MARK: - Cross-Vault Cipher Re-Keying

    @Test("VaultKeyring.encryptCipher re-keys existing per-item cipher key across personal <-> org moves")
    func crossVaultCipherReKeyingPreservesItemKey() async throws {
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        let orgKey = try SymmetricCryptoKey.random()
        defer {
            userKey.erase()
            orgKey.erase()
        }

        let rsaPair = try RSACrypto.generateKeyPair()
        var pkcs8 = rsaPair.privateKeyPKCS8.withUnsafeBytes { Data($0) }
        defer { pkcs8.withUnsafeMutableBytes(SecureBytes.erase) }
        let encPriv = try SymmetricCrypto.encrypt(pkcs8, using: userKey)
        let encOrg = try RSACrypto.encrypt(
            orgKey.withCombinedBytes { Data($0) },
            publicKeySPKI: rsaPair.publicKeySPKI,
            type: .rsa2048_OaepSha256_B64
        )
        try await keyring.unlock(
            accountID: "acct-move",
            userKey: userKey,
            protectedPrivateKey: encPriv,
            protectedOrgKeys: ["org-team": encOrg]
        )

        // 1. Create personal cipher with a per-item key + attachment encrypted under that per-item key.
        let personalPlain = PlaintextCipher(
            id: "c-move",
            type: .login,
            name: "Shared Tool",
            organizationID: nil,
            login: PlaintextLogin(username: "alice", password: "pw-1")
        )
        let personalEnc = try await keyring.encryptCipher(
            accountID: "acct-move",
            plaintext: personalPlain,
            generatePerItemKey: true
        )
        let personalWrappedKey = try #require(personalEnc.encCipherKey)
        let originalItemKey = try await keyring.unwrapCipherKey(personalWrappedKey, accountID: "acct-move")
        defer { originalItemKey.erase() }

        let attachment = AttachmentModel(
            id: "att-1",
            fileName: try SymmetricCrypto.encrypt("keys.pem", using: originalItemKey),
            size: "512"
        )

        // 2. Move Personal -> Org (`sourceOrganizationID: nil`, `plaintext.organizationID: "org-team"`).
        var orgPlain = personalPlain
        orgPlain.organizationID = "org-team"
        orgPlain.collectionIDs = ["col-eng"]
        let movedToOrg = try await keyring.encryptCipher(
            accountID: "acct-move",
            plaintext: orgPlain,
            generatePerItemKey: true,
            existingEncCipherKey: personalWrappedKey,
            existingAttachments: [attachment],
            sourceOrganizationID: nil
        )
        let orgWrappedKey = try #require(movedToOrg.encCipherKey)
        #expect(orgWrappedKey != personalWrappedKey)

        // Verify the exact same per-item key is now wrapped under orgKey and attachment decrypts!
        let unwrappedFromOrg = try await keyring.unwrapCipherKey(orgWrappedKey, accountID: "acct-move", organizationID: "org-team")
        defer { unwrappedFromOrg.erase() }
        #expect(unwrappedFromOrg == originalItemKey)

        let orgRecord = CipherRecordInput(
            id: "c-move",
            accountID: "acct-move",
            type: .login,
            organizationID: "org-team",
            revisionDate: Date(timeIntervalSince1970: 1_700_000_000),
            encName: movedToOrg.encName,
            encNotes: movedToOrg.encNotes,
            encBlob: try movedToOrg.payload.encodedJSON(),
            encCipherKey: orgWrappedKey
        )
        let orgDetail = try await keyring.decryptDetail(accountID: "acct-move", record: orgRecord)
        #expect(orgDetail.attachments.map(\.fileName) == ["keys.pem"])

        // 3. Move Org -> Personal (`sourceOrganizationID: "org-team"`, `plaintext.organizationID: nil`).
        var backToPersonal = orgPlain
        backToPersonal.organizationID = nil
        backToPersonal.collectionIDs = []
        let movedBack = try await keyring.encryptCipher(
            accountID: "acct-move",
            plaintext: backToPersonal,
            generatePerItemKey: true,
            existingEncCipherKey: orgWrappedKey,
            existingAttachments: [attachment],
            sourceOrganizationID: "org-team"
        )
        let reWrappedPersonalKey = try #require(movedBack.encCipherKey)
        let unwrappedPersonalAgain = try await keyring.unwrapCipherKey(reWrappedPersonalKey, accountID: "acct-move", organizationID: nil)
        defer { unwrappedPersonalAgain.erase() }
        #expect(unwrappedPersonalAgain == originalItemKey)
    }

    // MARK: - Canonical Passkey Credential ID Normalization

    @Test("VaultKeyring.canonicalCredentialID normalizes UUID, Base64, and Base64URL identically")
    func canonicalCredentialIDNormalization() throws {
        let uuid = try #require(UUID(uuidString: "550e8400-e29b-41d4-a716-446655440000"))
        let rawBytes = withUnsafeBytes(of: uuid.uuid) { Data($0) }
        let b64Standard = rawBytes.base64EncodedString()
        let b64URL = Base64URL.encode(rawBytes)

        #expect(VaultKeyring.canonicalCredentialID(uuid.uuidString.lowercased()) == b64URL)
        #expect(VaultKeyring.canonicalCredentialID(uuid.uuidString.uppercased()) == b64URL)
        #expect(VaultKeyring.canonicalCredentialID(b64Standard) == b64URL)
        #expect(VaultKeyring.canonicalCredentialID(b64URL) == b64URL)
    }

    // MARK: - Protocol Decoding: Domains, Policies, UserDecryptionOptions, Send v2

    @Test("SyncResponse decodes domains, policies, Profile flags, TokenResponse.userDecryptionOptions, and Send v2 authType/emails")
    func protocolModelsParityDecodingAndEncoding() async throws {
        let syncJSON = """
        {
            "Profile": {
                "Id": "user-1",
                "Email": "alice@corp.example",
                "UsesKeyConnector": true,
                "Organizations": [
                    {
                        "Id": "org-1",
                        "Name": "Acme Corp",
                        "Status": 2,
                        "Enabled": true,
                        "UsesKeyConnector": true,
                        "UseSso": true,
                        "UsePolicies": true,
                        "UseTotp": false
                    }
                ]
            },
            "Domains": {
                "EquivalentDomains": [
                    ["corp.example", "corp-sso.example"]
                ],
                "GlobalEquivalentDomains": [
                    { "Type": 1, "Domains": ["apple.com", "icloud.com"], "Excluded": false },
                    { "Type": 2, "Domains": ["excluded-a.com", "excluded-b.com"], "Excluded": true }
                ]
            },
            "Policies": [
                {
                    "Id": "pol-1",
                    "OrganizationId": "org-1",
                    "Type": 2,
                    "Data": { "minLength": 14, "useUppercase": true, "type": "password" },
                    "Enabled": true
                }
            ]
        }
        """

        let decoder = BitwardenJSON.decoder()
        let sync = try decoder.decode(SyncResponse.self, from: Data(syncJSON.utf8))
        #expect(sync.profile.usesKeyConnector == true)
        #expect(sync.profile.organizations.first?.usesKeyConnector == true)
        #expect(sync.profile.organizations.first?.useSso == true)
        #expect(sync.profile.organizations.first?.usePolicies == true)
        #expect(sync.profile.organizations.first?.useTotp == false)

        let domains = try #require(sync.domains)
        #expect(domains.equivalentDomains == [["corp.example", "corp-sso.example"]])
        #expect(domains.globalEquivalentDomains?.count == 2)
        #expect(domains.globalEquivalentDomains?.first?.excluded == false)

        let policies = try #require(sync.policies)
        #expect(policies.count == 1)
        #expect(policies[0].id == "pol-1")
        #expect(policies[0].type == 2)
        #expect(policies[0].enabled == true)
        #expect(policies[0].data?["minLength"] == .int(14))
        #expect(policies[0].data?["useUppercase"] == .bool(true))
        #expect(policies[0].data?["type"] == .string("password"))

        // TokenResponse.userDecryptionOptions
        let tokenJSON = """
        {
            "access_token": "tok-123",
            "expires_in": 3600,
            "token_type": "Bearer",
            "UserDecryptionOptions": {
                "HasMasterPassword": false,
                "KeyConnectorOption": { "KeyConnectorUrl": "https://kc.corp.example" },
                "TrustedDeviceOption": {
                    "HasAdminApproval": true,
                    "HasLoginApprovingDevice": true,
                    "HasManageResetPasswordPermission": false
                },
                "MasterPasswordUnlock": {
                    "Kdf": { "KdfType": 1, "Iterations": 3, "Memory": 64, "Parallelism": 4 },
                    "Salt": "alice@corp.example"
                }
            }
        }
        """
        let token = try decoder.decode(TokenResponse.self, from: Data(tokenJSON.utf8))
        let opts = try #require(token.userDecryptionOptions)
        #expect(opts.hasMasterPassword == false)
        #expect(opts.keyConnectorOption?.keyConnectorUrl == "https://kc.corp.example")
        #expect(opts.trustedDeviceOption?.hasAdminApproval == true)
        #expect(opts.masterPasswordUnlock?.kdf?.kdfType == 1)
        #expect(opts.masterPasswordUnlock?.salt == "alice@corp.example")

        // Send v2 authType + emails round-trip via VaultKeyring.encryptSend -> SendRequest JSON
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        try await keyring.unlock(accountID: "acct-send", userKey: userKey)

        let draft = SendDraft(
            type: .text,
            name: "Email OTP Send",
            text: "secret-payload",
            authType: 2,
            emails: "bob@example.com,carol@example.com",
            deletionDate: Date(timeIntervalSince1970: 1_800_000_000)
        )
        let encSend = try await keyring.encryptSend(accountID: "acct-send", draft: draft)
        defer { encSend.contentKey.erase() }
        #expect(encSend.request.authType == 2)
        #expect(encSend.request.emails == "bob@example.com,carol@example.com")

        let encodedSendReq = try BitwardenJSON.encoder().encode(encSend.request)
        let decodedSendReq = try decoder.decode(SendRequest.self, from: encodedSendReq)
        #expect(decodedSendReq.authType == 2)
        #expect(decodedSendReq.emails == "bob@example.com,carol@example.com")
    }

    // MARK: - VaultReader URI Matching Parity & EquivalentDomainMatcher

    @Test("VaultReader URI matching enforces .host port parity, .startsWith non-delimiter prefixes, strict .exact, and EquivalentDomainMatcher")
    func vaultReaderURIMatchingAndEquivalentDomains() throws {
        // 1. `.host`: schemeless "example.com" must NOT match explicit non-default port ":8443".
        let hostEntry = [VaultReader.DecryptedURIMetadata(rawURI: "example.com", normalized: BlindIndex.normalizeDomain("example.com"), match: .host)]
        let qPort = try #require(BlindIndex.normalizeDomain("https://example.com:8443/login"))
        let qDefault = try #require(BlindIndex.normalizeDomain("https://example.com/login"))
        #expect(VaultReader.bestMatchingURI(in: hostEntry, queryRaw: "https://example.com:8443/login", queryNormalized: qPort) == nil)
        #expect(VaultReader.bestMatchingURI(in: hostEntry, queryRaw: "https://example.com/login", queryNormalized: qDefault) != nil)

        // 2. `.startsWith`: allows non-delimiter prefixes like `?tenant=` and `/app-` when host matches.
        let startsEntries = [
            VaultReader.DecryptedURIMetadata(
                rawURI: "https://example.com/login?tenant=",
                normalized: BlindIndex.normalizeDomain("https://example.com/login?tenant="),
                match: .startsWith
            ),
            VaultReader.DecryptedURIMetadata(
                rawURI: "https://example.com/app-",
                normalized: BlindIndex.normalizeDomain("https://example.com/app-"),
                match: .startsWith
            ),
        ]
        #expect(VaultReader.bestMatchingURI(in: startsEntries, queryRaw: "https://example.com/login?tenant=acme", queryNormalized: qDefault) != nil)
        #expect(VaultReader.bestMatchingURI(in: startsEntries, queryRaw: "https://example.com/app-staging/home", queryNormalized: qDefault) != nil)
        #expect(VaultReader.bestMatchingURI(in: startsEntries, queryRaw: "https://example.com/other", queryNormalized: qDefault) == nil)

        // 3. `.exact`: schemeless "example.com" must NOT synthesize "https://" to match "https://example.com".
        let schemelessExact = [VaultReader.DecryptedURIMetadata(rawURI: "example.com", normalized: BlindIndex.normalizeDomain("example.com"), match: .exact)]
        #expect(VaultReader.bestMatchingURI(in: schemelessExact, queryRaw: "https://example.com", queryNormalized: qDefault) == nil)

        // 4. `.regex`: case-insensitive LinearRegex matching.
        let regexEntries = [
            VaultReader.DecryptedURIMetadata(rawURI: #"^https://[a-z]+\.example\.com/SSO$"#, normalized: nil, match: .regex),
        ]
        let qSub = try #require(BlindIndex.normalizeDomain("https://portal.example.com/sso"))
        #expect(VaultReader.bestMatchingURI(in: regexEntries, queryRaw: "https://PORTAL.example.com/sso", queryNormalized: qSub) != nil)

        // 5. EquivalentDomainMatcher (`apple.com` <-> `icloud.com`, ignoring excluded global groups).
        let domainsResp = DomainsResponse(
            equivalentDomains: [["corp.example", "sso-corp.example"]],
            globalEquivalentDomains: [
                GlobalEquivalentDomain(type: 1, domains: ["apple.com", "icloud.com"], excluded: false),
                GlobalEquivalentDomain(type: 2, domains: ["blocked-a.com", "blocked-b.com"], excluded: true),
            ]
        )
        let matcher = EquivalentDomainMatcher(domainsResponse: domainsResp)
        #expect(matcher.areEquivalent("apple.com", "icloud.com") == true)
        #expect(matcher.areEquivalent("https://id.apple.com/login", "https://mail.icloud.com") == true)
        #expect(matcher.areEquivalent("corp.example", "sso-corp.example") == true)
        #expect(matcher.areEquivalent("blocked-a.com", "blocked-b.com") == false)

        let appleEntry = [VaultReader.DecryptedURIMetadata(rawURI: "https://apple.com", normalized: BlindIndex.normalizeDomain("https://apple.com"), match: .domain)]
        let icloudNorm = try #require(BlindIndex.normalizeDomain("https://www.icloud.com"))
        let eqMatch = VaultReader.bestMatchingURI(
            in: appleEntry,
            queryRaw: "https://www.icloud.com",
            queryNormalized: icloudNorm,
            equivalentDomains: matcher
        )
        #expect(eqMatch != nil)
        #expect(eqMatch?.isExactHost == false)
    }
}
