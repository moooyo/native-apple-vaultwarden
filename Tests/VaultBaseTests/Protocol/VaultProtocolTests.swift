import Foundation
import Testing
@testable import VaultBase

// MARK: - Test Helpers

private func sampleEnc(_ label: String = "sample") throws -> EncString {
    let iv = Data(repeating: 0x11, count: 16)
    let ct = Data("\(label)-ciphertext-bytes".utf8)
    let mac = Data(repeating: 0x22, count: 32)
    return EncString(type: .aesCbc256_HmacSha256_B64, iv: iv, ciphertext: ct, mac: mac)
}

private func sampleRsaEnc(_ label: String = "orgkey") -> EncString {
    EncString(
        type: .rsa2048_OaepSha1_B64,
        iv: nil,
        ciphertext: Data("\(label)-rsa-wrapped-payload-bytes".utf8),
        mac: nil
    )
}

// MARK: - Casing, Dates, Failable, & Prelogin

@Suite("BitwardenJSON & Prelogin")
struct CasingAndPreloginTests {
    @Test("Decodes PascalCase and camelCase PreloginResponse for Argon2id and PBKDF2")
    func preloginArgon2idAndPbkdf2() throws {
        let pascalArgon2 = """
        {
            "Kdf": 1,
            "KdfIterations": 3,
            "KdfMemory": 64,
            "KdfParallelism": 4
        }
        """
        let camelArgon2 = """
        {
            "kdf": 1,
            "kdfIterations": 3,
            "kdfMemory": 64,
            "kdfParallelism": 4
        }
        """
        let pbkdf2JSON = """
        {
            "Kdf": 0,
            "KdfIterations": 600000,
            "KdfMemory": null,
            "KdfParallelism": null
        }
        """

        let decoder = BitwardenJSON.decoder()
        let p1 = try decoder.decode(PreloginResponse.self, from: Data(pascalArgon2.utf8))
        let p2 = try decoder.decode(PreloginResponse.self, from: Data(camelArgon2.utf8))
        let p3 = try decoder.decode(PreloginResponse.self, from: Data(pbkdf2JSON.utf8))

        #expect(p1 == p2)
        #expect(p1.kdf == 1)
        #expect(p1.kdfParameters == .argon2id(iterations: 3, memoryMiB: 64, parallelism: 4))
        #expect(p1.kdfIterations == 3)
        #expect(p1.kdfMemory == 64)
        #expect(p1.kdfParallelism == 4)

        #expect(p3.kdf == 0)
        #expect(p3.kdfParameters == .pbkdf2(iterations: 600_000))
        #expect(p3.kdfIterations == 600_000)
        #expect(p3.kdfMemory == nil)
        #expect(p3.kdfParallelism == nil)
    }

    @Test("BitwardenJSON decodes ISO-8601 dates with and without fractional seconds")
    func iso8601Dates() throws {
        struct DateBox: Decodable {
            let plain: Date
            let millis: Date
            let micros: Date
            let dotnetTicks: Date
            let offset: Date
        }

        let json = """
        {
            "Plain": "2026-03-15T14:22:31Z",
            "Millis": "2026-03-15T14:22:31.123Z",
            "Micros": "2026-03-15T14:22:31.123456Z",
            "DotnetTicks": "2026-03-15T14:22:31.1234567Z",
            "Offset": "2026-03-15T16:22:31+02:00"
        }
        """

        let decoded = try BitwardenJSON.decoder().decode(DateBox.self, from: Data(json.utf8))
        #expect(decoded.plain == decoded.offset)
        #expect(abs(decoded.millis.timeIntervalSince(decoded.plain) - 0.123) < 0.001)
        #expect(abs(decoded.micros.timeIntervalSince(decoded.plain) - 0.123456) < 0.001)
        #expect(abs(decoded.dotnetTicks.timeIntervalSince(decoded.plain) - 0.1234567) < 0.001)
    }

    @Test("BitwardenJSON folds PascalCase acronyms for downstream Decodable structs")
    func pascalToCamelFolding() throws {
        struct DownstreamWire: Decodable, Equatable {
            let id: String
            let userId: String
            let ipAddress: String
            let url: String
            let accessToken: String

            enum CodingKeys: String, CodingKey {
                case id
                case userId
                case ipAddress
                case url
                case accessToken = "access_token"
            }
        }

        let json = """
        {
            "ID": "abc",
            "UserId": "u1",
            "IPAddress": "127.0.0.1",
            "URL": "https://vault.example",
            "access_token": "tok"
        }
        """
        let decoded = try BitwardenJSON.decoder().decode(DownstreamWire.self, from: Data(json.utf8))
        #expect(decoded == DownstreamWire(
            id: "abc",
            userId: "u1",
            ipAddress: "127.0.0.1",
            url: "https://vault.example",
            accessToken: "tok"
        ))
    }

    @Test("Failable<T> captures decode failure without aborting surrounding array")
    func failableArrayDecoding() throws {
        struct Item: Decodable, Equatable {
            let id: String
            let count: Int
        }

        let json = """
        [
            {"Id": "ok-1", "Count": 1},
            {"Id": "bad", "Count": "not-an-int"},
            {"id": "ok-2", "count": 2}
        ]
        """

        let results = try BitwardenJSON.decoder().decode([Failable<Item>].self, from: Data(json.utf8))
        #expect(results.count == 3)
        #expect(results[0].value == Item(id: "ok-1", count: 1))
        #expect(results[0].error == nil)
        #expect(results[1].value == nil)
        #expect(results[1].error != nil)
        #expect(results[2].value == Item(id: "ok-2", count: 2))
        #expect(results[2].error == nil)
    }
}

// MARK: - CipherModels, CipherPayload, & Requests

@Suite("CipherModels, CipherPayload & Requests")
struct CipherPayloadTests {
    @Test("CipherResponse decodes both PascalCase and camelCase identically across all sub-payloads")
    func cipherResponseCaseInsensitiveDecoding() throws {
        let encName = try sampleEnc("name")
        let encNotes = try sampleEnc("notes")
        let encUser = try sampleEnc("user")
        let encPass = try sampleEnc("pass")
        let encTotp = try sampleEnc("totp")
        let encUri = try sampleEnc("uri")
        let encCredId = try sampleEnc("cred")
        let encFieldName = try sampleEnc("fname")
        let encFieldVal = try sampleEnc("fval")
        let encFileName = try sampleEnc("file")
        let encAttachKey = try sampleEnc("akey")
        let encOldPass = try sampleEnc("oldpass")
        let encItemKey = try sampleEnc("itemkey")

        let pascalJSON = """
        {
            "Id": "cipher-1",
            "OrganizationId": "org-1",
            "FolderId": "folder-1",
            "Type": 1,
            "Name": "\(encName.stringValue)",
            "Notes": "\(encNotes.stringValue)",
            "Favorite": true,
            "Reprompt": 1,
            "Edit": true,
            "ViewPassword": true,
            "Key": "\(encItemKey.stringValue)",
            "Login": {
                "Username": "\(encUser.stringValue)",
                "Password": "\(encPass.stringValue)",
                "Totp": "\(encTotp.stringValue)",
                "PasswordRevisionDate": "2026-01-10T08:00:00Z",
                "Uris": [
                    { "Uri": "\(encUri.stringValue)", "Match": 0 }
                ],
                "Fido2Credentials": [
                    {
                        "CredentialId": "\(encCredId.stringValue)",
                        "RpId": "\(encUri.stringValue)",
                        "CreationDate": "2026-01-11T09:30:00.250Z"
                    }
                ]
            },
            "Fields": [
                { "Type": 1, "Name": "\(encFieldName.stringValue)", "Value": "\(encFieldVal.stringValue)", "LinkedId": 100 }
            ],
            "Attachments": [
                { "Id": "att-1", "Url": "https://vault.example/att/1", "FileName": "\(encFileName.stringValue)", "Key": "\(encAttachKey.stringValue)", "Size": 2048, "SizeName": "2 KB" }
            ],
            "CollectionIds": ["col-b", "col-a"],
            "PasswordHistory": [
                { "Password": "\(encOldPass.stringValue)", "LastUsedDate": "2025-12-01T00:00:00Z" }
            ],
            "RevisionDate": "2026-03-15T14:22:31.500Z",
            "CreationDate": "2025-01-01T00:00:00Z",
            "DeletedDate": null,
            "ArchivedDate": null
        }
        """

        let camelJSON = """
        {
            "id": "cipher-1",
            "organizationId": "org-1",
            "folderId": "folder-1",
            "type": 1,
            "name": "\(encName.stringValue)",
            "notes": "\(encNotes.stringValue)",
            "favorite": true,
            "reprompt": 1,
            "edit": true,
            "viewPassword": true,
            "key": "\(encItemKey.stringValue)",
            "login": {
                "username": "\(encUser.stringValue)",
                "password": "\(encPass.stringValue)",
                "totp": "\(encTotp.stringValue)",
                "passwordRevisionDate": "2026-01-10T08:00:00Z",
                "uris": [
                    { "uri": "\(encUri.stringValue)", "match": 0 }
                ],
                "fido2Credentials": [
                    {
                        "credentialId": "\(encCredId.stringValue)",
                        "rpId": "\(encUri.stringValue)",
                        "creationDate": "2026-01-11T09:30:00.250Z"
                    }
                ]
            },
            "fields": [
                { "type": 1, "name": "\(encFieldName.stringValue)", "value": "\(encFieldVal.stringValue)", "linkedId": 100 }
            ],
            "attachments": [
                { "id": "att-1", "url": "https://vault.example/att/1", "fileName": "\(encFileName.stringValue)", "key": "\(encAttachKey.stringValue)", "size": "2048", "sizeName": "2 KB" }
            ],
            "collectionIds": ["col-b", "col-a"],
            "passwordHistory": [
                { "password": "\(encOldPass.stringValue)", "lastUsedDate": "2025-12-01T00:00:00Z" }
            ],
            "revisionDate": "2026-03-15T14:22:31.500Z",
            "creationDate": "2025-01-01T00:00:00Z"
        }
        """

        let decoder = BitwardenJSON.decoder()
        let fromPascal = try decoder.decode(CipherResponse.self, from: Data(pascalJSON.utf8))
        let fromCamel = try decoder.decode(CipherResponse.self, from: Data(camelJSON.utf8))

        #expect(fromPascal == fromCamel)
        #expect(fromPascal.attachments?.first?.size == "2048")
        #expect(fromPascal.passwordHistory?.count == 1)
        #expect(fromPascal.login?.fido2Credentials?.count == 1)
    }

    @Test("CipherRequest emits camelCase JSON and preserves lastKnownRevisionDate")
    func cipherRequestAndDeviceApproval() throws {
        let encName = try sampleEnc("item")
        let encUser = try sampleEnc("alice")

        let revision = Date(timeIntervalSince1970: 1_773_584_551.25)
        let request = CipherRequest(
            type: .login,
            name: encName,
            folderId: "f-1",
            favorite: true,
            login: LoginModel(username: encUser, uris: []),
            lastKnownRevision: RevisionTimestamp(date: revision)
        )
        let requestData = try BitwardenJSON.encoder().encode(request)
        let requestJSON = String(decoding: requestData, as: UTF8.self)
        #expect(requestJSON.contains("\"lastKnownRevisionDate\""))
        #expect(requestJSON.contains("\"folderId\":\"f-1\""))
    }
}

// MARK: - SyncResponse, TokenResponse, RevisionDate, ServerConfig

@Suite("SyncModels")
struct SyncModelsTests {
    @Test("SyncResponse decodes orgs, collections, attachments, sends, and tolerates one corrupt cipher")
    func syncResponseFullAndFailable() throws {
        let encUserKey = try sampleEnc("ukey")
        let encOrgKey = sampleRsaEnc("org1")
        let encCipherName = try sampleEnc("github")
        let encFolderName = try sampleEnc("work")
        let encColName = try sampleEnc("engineering")
        let encAttachName = try sampleEnc("recovery.txt")
        let encSendKey = try sampleEnc("skey")
        let encSendName = try sampleEnc("secret-note")
        let encSendText = try sampleEnc("hello")

        let json = """
        {
            "Profile": {
                "Id": "user-1",
                "Email": "alice@example.com",
                "Name": "Alice",
                "Key": "\(encUserKey.stringValue)",
                "SecurityStamp": "stamp-1",
                "Organizations": [
                    {
                        "Id": "org-1",
                        "Name": "Acme Corp",
                        "Key": "\(encOrgKey.stringValue)",
                        "Status": 2,
                        "Enabled": true,
                        "Type": 0
                    }
                ]
            },
            "Folders": [
                {
                    "Id": "folder-1",
                    "Name": "\(encFolderName.stringValue)",
                    "RevisionDate": "2026-03-01T00:00:00Z"
                }
            ],
            "Collections": [
                {
                    "Id": "col-1",
                    "OrganizationId": "org-1",
                    "Name": "\(encColName.stringValue)",
                    "ReadOnly": false,
                    "HidePasswords": true
                }
            ],
            "Ciphers": [
                {
                    "Id": "cipher-good",
                    "OrganizationId": "org-1",
                    "FolderId": "folder-1",
                    "Type": 1,
                    "Name": "\(encCipherName.stringValue)",
                    "Favorite": false,
                    "Reprompt": 0,
                    "CollectionIds": ["col-1"],
                    "Attachments": [
                        {
                            "Id": "att-1",
                            "FileName": "\(encAttachName.stringValue)",
                            "Size": "512",
                            "SizeName": "512 B"
                        }
                    ],
                    "RevisionDate": "2026-03-10T12:00:00.1234567Z"
                },
                {
                    "Id": "cipher-corrupt",
                    "Type": 1,
                    "Name": "not-a-valid-encstring",
                    "RevisionDate": "2026-03-10T12:00:00Z"
                }
            ],
            "Sends": [
                {
                    "Id": "send-1",
                    "AccessId": "acc-1",
                    "Type": 0,
                    "Key": "\(encSendKey.stringValue)",
                    "Name": "\(encSendName.stringValue)",
                    "Text": { "Text": "\(encSendText.stringValue)", "Hidden": true },
                    "AccessCount": 1,
                    "MaxAccessCount": 5,
                    "Disabled": false,
                    "HideEmail": true,
                    "RevisionDate": "2026-03-10T12:00:00Z",
                    "DeletionDate": "2026-03-17T12:00:00Z"
                }
            ]
        }
        """

        let sync = try BitwardenJSON.decoder().decode(SyncResponse.self, from: Data(json.utf8))
        #expect(sync.profile.id == "user-1")

        #expect(sync.folders.count == 1)
        #expect(sync.droppedFolderErrors.isEmpty)

        // One good cipher decoded, one malformed cipher captured without aborting sync.
        #expect(sync.ciphers.count == 1)
        #expect(sync.ciphers[0].id == "cipher-good")
        #expect(sync.ciphers[0].attachments?.count == 1)
        #expect(sync.droppedCipherErrors.count == 1)
    }

    @Test("TokenResponse mixes OAuth snake_case and Bitwarden PascalCase keys")
    func tokenResponseDecoding() throws {
        let encKey = try sampleEnc("user-key")
        let json = """
        {
            "access_token": "eyJhbGciOiJSUzI1NiJ9.payload.sig",
            "expires_in": 3600,
            "refresh_token": "refresh-xyz",
            "token_type": "Bearer",
            "Key": "\(encKey.stringValue)",
            "Kdf": 1,
            "KdfIterations": 3,
            "KdfMemory": 64,
            "KdfParallelism": 4,
            "TwoFactorToken": "remember-me-token"
        }
        """

        let token = try BitwardenJSON.decoder().decode(TokenResponse.self, from: Data(json.utf8))
        #expect(token.accessToken == "eyJhbGciOiJSUzI1NiJ9.payload.sig")
        #expect(token.expiresIn == 3600)
        #expect(token.refreshToken == "refresh-xyz")
        #expect(token.tokenType == "Bearer")
        #expect(token.key == encKey)
        #expect(token.kdf == 1)
        #expect(token.kdfMemory == 64)
        #expect(token.kdfParallelism == 4)
        #expect(token.twoFactorToken == "remember-me-token")
    }

    @Test("RevisionDateResponse handles epoch ms, string, null, and object forms")
    func revisionDateForms() throws {
        let decoder = BitwardenJSON.decoder()

        let fromInt = try decoder.decode(RevisionDateResponse.self, from: Data("1715509230123".utf8))
        #expect(fromInt.rawMilliseconds == 1_715_509_230_123)
        #expect(fromInt.revisionDate != nil)

        let fromNumString = try decoder.decode(RevisionDateResponse.self, from: Data("\"1715509230123\"".utf8))
        #expect(fromNumString.rawMilliseconds == 1_715_509_230_123)

        let fromISO = try decoder.decode(RevisionDateResponse.self, from: Data("\"2026-03-15T14:22:31.500Z\"".utf8))
        #expect(fromISO.revisionDate != nil)

        let fromNull = try decoder.decode(RevisionDateResponse.self, from: Data("null".utf8))
        #expect(fromNull.revisionDate == nil)
        #expect(fromNull.rawMilliseconds == nil)

        let fromObject = try decoder.decode(RevisionDateResponse.self, from: Data(#"{"RevisionDate": 1715509230123}"#.utf8))
        #expect(fromObject.rawMilliseconds == 1_715_509_230_123)
    }
}

// MARK: - LogRedaction, Constants & Domain Models

@Suite("AppConstants & LogRedaction")
struct AppConstantsAndSecurityTests {
    @Test("LogRedaction strips EncStrings, Bearer tokens, JWTs, and long key blobs")
    func logRedaction() throws {
        let enc = try sampleEnc("secret")
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        let rawKey = String(repeating: "A", count: 48) + "=="

        let message = "Sync failed for cipher id=12345 enc=\(enc.stringValue) auth=Bearer tok_secret_123 jwt=\(jwt) key=\(rawKey)"
        let redacted = LogRedaction.redact(message)

        #expect(redacted.contains("Sync failed for cipher id=12345"))
        #expect(!redacted.contains(enc.stringValue))
        #expect(!redacted.contains("tok_secret_123"))
        #expect(!redacted.contains("eyJhbGci"))
        #expect(!redacted.contains(rawKey))
        #expect(redacted.contains("<redacted>"))
    }

    @Test("LogRedaction scrubs query/form token parameters and Base64URL long secrets")
    func logRedactionQueryTokensAndBase64URL() {
        let b64URLToken = "aB3-cD4_eF5-gH6_iJ7-kL8_mN9-oP0_qR1-sT2_uV3"
        let leadingHyphenB64URL = "-Z9_yX8-wV7_uT6-sR5_qP4-oN3_mL2-kJ1_iH0-gF9"
        let message = """
        Connect failed url=wss://vault.example.com/notifications/hub?access_token=secretAccess123&mode=1 \
        body=grant_type=refresh_token&refresh_token=secretRefresh456&twoFactorToken=987654 \
        b64url=\(b64URLToken) lead=\(leadingHyphenB64URL)
        """

        let redacted = LogRedaction.redact(message)

        #expect(redacted.contains("wss://vault.example.com/notifications/hub?access_token=<redacted>&mode=1"))
        #expect(redacted.contains("grant_type=refresh_token&refresh_token=<redacted>&twoFactorToken=<redacted>"))
        #expect(!redacted.contains("secretAccess123"))
        #expect(!redacted.contains("secretRefresh456"))
        #expect(!redacted.contains("987654"))
        #expect(!redacted.contains(b64URLToken))
        #expect(!redacted.contains(leadingHyphenB64URL))
        #expect(redacted.contains("b64url=<redacted>"))
        #expect(redacted.contains("lead=<redacted>"))
    }

    @Test("AutoLockPolicy, VaultItemIndex, and PlaintextCipher round-trip")
    func constantsAndDomainModels() throws {
        let policies: [AutoLockPolicy] = [
            .immediately, .minutes(5), .onSystemIdle(15), .onSleep, .onScreenLock, .onRestart, .never,
        ]
        let encodedPolicies = try BitwardenJSON.encoder().encode(policies)
        let decodedPolicies = try BitwardenJSON.decoder().decode([AutoLockPolicy].self, from: encodedPolicies)
        #expect(decodedPolicies == policies)

        let index = VaultItemIndex(
            id: "c1",
            type: .login,
            name: "GitHub",
            subtitle: "alice",
            favorite: true,
            username: "alice",
            domains: ["github.com", "com.github.storm"],
            hasPassword: true,
            hasTOTP: true,
            hasValidTOTP: true,
            revisionDate: Date(timeIntervalSince1970: 1_773_584_551)
        )
        #expect(index.isActive)
        #expect(!index.isArchived)
        #expect(!index.isTrashed)
        #expect(index.hasPassword)
        #expect(index.hasTOTP)
        #expect(index.hasValidTOTP)
        #expect(index.domains.contains("github.com"))
        #expect(index.domains.contains("com.github.storm"))

        let plaintext = PlaintextCipher(
            id: "c1",
            body: .sshKey(PlaintextSshKey(
                privateKey: "-----BEGIN OPENSSH PRIVATE KEY-----",
                publicKey: "ssh-ed25519 AAAA",
                keyFingerprint: "SHA256:abc"
            )),
            name: "Prod Bastion",
            usesPerItemKey: true
        )
        #expect(plaintext.type == .sshKey)
        #expect(plaintext.sshKey?.isComplete == true)
        #expect(plaintext.usesPerItemKey == true)
        let mappedSsh = plaintext.sshKey?.mapFields { $0?.uppercased() }
        #expect(mappedSsh?.keyFingerprint == "SHA256:ABC")
    }

    @Test("All CipherType sub-payloads (card, identity, secureNote, sshKey) decode and round-trip via CipherResponse")
    func allCipherSubPayloadsRoundTrip() throws {
        let enc = try sampleEnc("field")

        let cardJSON = """
        {
            "Id": "c-card",
            "Type": 3,
            "Name": "\(enc.stringValue)",
            "Card": {
                "CardholderName": "\(enc.stringValue)",
                "Brand": "\(enc.stringValue)",
                "Number": "\(enc.stringValue)",
                "ExpMonth": "\(enc.stringValue)",
                "ExpYear": "\(enc.stringValue)",
                "Code": "\(enc.stringValue)"
            },
            "RevisionDate": "2026-03-15T10:00:00Z"
        }
        """

        let identityJSON = """
        {
            "Id": "c-ident",
            "Type": 4,
            "Name": "\(enc.stringValue)",
            "Identity": {
                "Title": "\(enc.stringValue)",
                "FirstName": "\(enc.stringValue)",
                "MiddleName": "\(enc.stringValue)",
                "LastName": "\(enc.stringValue)",
                "Address1": "\(enc.stringValue)",
                "PostalCode": "\(enc.stringValue)",
                "SSN": "\(enc.stringValue)",
                "PassportNumber": "\(enc.stringValue)",
                "LicenseNumber": "\(enc.stringValue)"
            },
            "RevisionDate": "2026-03-15T10:00:00Z"
        }
        """

        let noteJSON = """
        {
            "Id": "c-note",
            "Type": 2,
            "Name": "\(enc.stringValue)",
            "Notes": "\(enc.stringValue)",
            "SecureNote": { "Type": 0 },
            "RevisionDate": "2026-03-15T10:00:00Z"
        }
        """

        let sshJSON = """
        {
            "Id": "c-ssh",
            "Type": 5,
            "Name": "\(enc.stringValue)",
            "SshKey": {
                "PrivateKey": "\(enc.stringValue)",
                "PublicKey": "\(enc.stringValue)",
                "KeyFingerprint": "\(enc.stringValue)"
            },
            "RevisionDate": "2026-03-15T10:00:00Z"
        }
        """

        let decoder = BitwardenJSON.decoder()
        let encoder = BitwardenJSON.encoder(sortedKeys: true)
        for raw in [cardJSON, identityJSON, noteJSON, sshJSON] {
            let response = try decoder.decode(CipherResponse.self, from: Data(raw.utf8))
            let encoded = try encoder.encode(response)
            let decoded = try decoder.decode(CipherResponse.self, from: encoded)
            #expect(decoded == response)
        }
    }

    @Test("Enums, AttachmentUploadRequest, and TwoFactor DTOs")
    func enumsAndRequestDTOs() throws {
        #expect(CipherType.login.rawValue == 1)
        #expect(CipherType.secureNote.rawValue == 2)
        #expect(CipherType.card.rawValue == 3)
        #expect(CipherType.identity.rawValue == 4)
        #expect(CipherType.sshKey.rawValue == 5)
        #expect(TwoFactorProvider.organizationDuo.rawValue == 6)
        #expect(TwoFactorProvider.webAuthn.rawValue == 7)
        #expect(TwoFactorProvider.recoveryCode.rawValue == 8)
        #expect(TimeoutAction.signOut.rawValue == "signOut")
        #expect(VaultScope.trashed.rawValue == "trashed")

        let enc = try sampleEnc("att")

        let attachReq = AttachmentUploadRequest(key: enc, fileName: enc, fileSize: 4096)
        let attachData = try BitwardenJSON.encoder().encode(attachReq)
        let attachDecoded = try BitwardenJSON.decoder().decode(AttachmentUploadRequest.self, from: attachData)
        #expect(attachDecoded == attachReq)
    }

    @Test("PlaintextCipher.body keeps type and payload consistent, computes revisionDate from revision, and Casing folds Bitwarden acronyms")
    func cipherBodyAndAcronymFolding() throws {
        let rev = RevisionTimestamp(rawValue: "2026-12-17T08:09:10.1234567Z")!
        var item = PlaintextCipher(
            id: "c-body",
            body: .login(PlaintextLogin(username: "alice")),
            name: "Example",
            revision: rev
        )
        #expect(item.type == .login)
        #expect(item.login?.username == "alice")
        #expect(item.card == nil)
        #expect(item.revisionDate == rev.date)

        // Switching `type` atomically switches `body` so type/payload mismatch is impossible.
        item.type = .card
        #expect(item.type == .card)
        #expect(item.login == nil)
        #expect(item.card != nil)

        // Acronym folding in BitwardenJSON.foldPascalToCamel
        #expect(BitwardenJSON.foldPascalToCamel("URIs") == "uris")
        #expect(BitwardenJSON.foldPascalToCamel("RPID") == "rpId")
        #expect(BitwardenJSON.foldPascalToCamel("IDs") == "ids")
        #expect(BitwardenJSON.foldPascalToCamel("URLs") == "urls")
        #expect(BitwardenJSON.foldPascalToCamel("IPAddress") == "ipAddress")
        #expect(BitwardenJSON.foldPascalToCamel("FIDO2Credentials") == "fido2Credentials")
    }

    @Test("WebAuthnTwoFactorChallenge fails closed on invalid fallbackServerURL and malformed allowCredentials")
    func webAuthnTwoFactorChallengeFailClosed() {
        let validChallenge = Data(#"{"challenge":"AQIDBAUGBwg","rpId":"example.com"}"#.utf8)

        // Malformed fallbackServerURL or IP fallback URL must fail closed (return nil), never silently skip RP validation.
        #expect(WebAuthnTwoFactorChallenge.parse(jsonData: validChallenge, fallbackServerURL: "not a valid url") == nil)
        #expect(WebAuthnTwoFactorChallenge.parse(jsonData: validChallenge, fallbackServerURL: "https://127.0.0.1") == nil)
        #expect(WebAuthnTwoFactorChallenge.parse(jsonData: validChallenge, fallbackServerURL: "") == nil)

        // Valid fallbackServerURL allows matching rpId and registrable parent domain.
        let valid = WebAuthnTwoFactorChallenge.parse(jsonData: validChallenge, fallbackServerURL: "https://vault.example.com")
        #expect(valid?.relyingPartyID == "example.com")

        // Non-empty allowCredentials where all entries fail decode must return nil (not downgrade to discoverable `[]`).
        let badCreds = Data(#"{"challenge":"AQIDBAUGBwg","rpId":"example.com","allowCredentials":[{"id":"!!!not-base64!!!"}]}"#.utf8)
        #expect(WebAuthnTwoFactorChallenge.parse(jsonData: badCreds, fallbackServerURL: "https://example.com") == nil)
    }

    @Test("RevisionTimestamp and RevisionDateResponse Codable round-trip Equatable with sub-millisecond Date")
    func revisionTimestampSubMillisecondRoundTrip() throws {
        // Sub-millisecond timestamp (e.g. 0.1234567s) must truncate to millisecond precision so Codable round-trip == holds.
        let subMsDate = Date(timeIntervalSince1970: 1_715_509_230.1234567)
        let ts = RevisionTimestamp(date: subMsDate)
        let encodedTS = try BitwardenJSON.encoder().encode(ts)
        let decodedTS = try BitwardenJSON.decoder().decode(RevisionTimestamp.self, from: encodedTS)
        #expect(decodedTS == ts)

        let resp = RevisionDateResponse(revisionDate: subMsDate)
        let encodedResp = try BitwardenJSON.encoder().encode(resp)
        let decodedResp = try BitwardenJSON.decoder().decode(RevisionDateResponse.self, from: encodedResp)
        #expect(decodedResp == resp)

        // Object form with stringified epoch ms decodes cleanly; unrelated object missing revisionDate throws keyNotFound.
        let fromStringObj = try BitwardenJSON.decoder().decode(
            RevisionDateResponse.self,
            from: Data(#"{"RevisionDate": "1715509230123"}"#.utf8)
        )
        #expect(fromStringObj.rawMilliseconds == 1_715_509_230_123)

        #expect(throws: DecodingError.self) {
            _ = try BitwardenJSON.decoder().decode(
                RevisionDateResponse.self,
                from: Data(#"{"unrelated": 1}"#.utf8)
            )
        }
    }

    @Test("LogRedaction scrubs JSON secrets, percent-encoded form passwords, and Send share URL keys")
    func logRedactionExtendedSecretPatterns() {
        let sample = """
        json={"access_token": "tok_json_123", "refresh_token":"ref_json_456", "twoFactorToken":"2fa_json_789", "masterPasswordHash": "hash_abc", "password": "pw\\"escaped"} \
        form=email=alice&password=p%40ss%26word%3D1&masterPasswordHash=abc%2Bdef%3D%3D&grant_type=password \
        share=https://vault.example.com/#/send/accID_123/s3ndK3yB64urlVal12345
        """
        let redacted = LogRedaction.redact(sample)
        #expect(!redacted.contains("tok_json_123"))
        #expect(!redacted.contains("ref_json_456"))
        #expect(!redacted.contains("2fa_json_789"))
        #expect(!redacted.contains("hash_abc"))
        #expect(!redacted.contains("pw\\\"escaped"))
        #expect(!redacted.contains("p%40ss%26word%3D1"))
        #expect(!redacted.contains("abc%2Bdef%3D%3D"))
        #expect(!redacted.contains("s3ndK3yB64urlVal12345"))
        #expect(redacted.contains("https://vault.example.com/#/send/accID_123/<redacted>"))
        #expect(redacted.contains("password=<redacted>"))
        #expect(redacted.contains("masterPasswordHash=<redacted>"))
    }

    @Test("PlaintextCipher, TokenResponse, and Send models redact secrets in String(describing:), String(reflecting:), and Mirror")
    func secretModelsRedactedDescriptionsAndMirrors() {
        let cipher = PlaintextCipher(
            id: "c-secret",
            body: .login(PlaintextLogin(
                username: "alice-secret-user",
                password: "SuperSecretPassword!99",
                totp: "JBSWY3DPEHPK3PXP"
            )),
            name: "Bank",
            notes: "PrivateRecoveryNote77",
            fields: [PlaintextField(type: .hidden, name: "PIN", value: "987654")],
            passwordHistory: [PlaintextPasswordHistory(password: "OldSecretPw!88", lastUsedDate: Date())]
        )
        let cipherOutputs = [
            String(describing: cipher),
            String(reflecting: cipher),
            String(describing: cipher.body),
            String(reflecting: cipher.body),
            String(describing: cipher.login!),
            String(reflecting: cipher.login!),
        ]
        for text in cipherOutputs {
            #expect(!text.contains("SuperSecretPassword!99"))
            #expect(!text.contains("JBSWY3DPEHPK3PXP"))
            #expect(!text.contains("PrivateRecoveryNote77"))
            #expect(!text.contains("987654"))
            #expect(!text.contains("OldSecretPw!88"))
        }
        let cipherMirror = Mirror(reflecting: cipher)
        for child in cipherMirror.children {
            let rendered = String(describing: child.value)
            #expect(!rendered.contains("SuperSecretPassword!99"))
            #expect(!rendered.contains("PrivateRecoveryNote77"))
        }

        let token = TokenResponse(
            accessToken: "secret_access_token_xyz",
            expiresIn: 3600,
            refreshToken: "secret_refresh_token_xyz",
            twoFactorToken: "secret_2fa_token_xyz",
            tokenType: "Bearer"
        )
        for text in [String(describing: token), String(reflecting: token)] {
            #expect(!text.contains("secret_access_token_xyz"))
            #expect(!text.contains("secret_refresh_token_xyz"))
            #expect(!text.contains("secret_2fa_token_xyz"))
            #expect(text.contains("<redacted>"))
        }

        let send = SendSummary(
            id: "s1",
            accessID: "a1",
            type: .text,
            name: "Secret",
            text: "send-body-secret",
            shareURL: "https://vault.example.com/#/send/a1/sendKeySecret123",
            deletionDate: Date()
        )
        for text in [String(describing: send), String(reflecting: send)] {
            #expect(!text.contains("send-body-secret"))
            #expect(!text.contains("sendKeySecret123"))
        }
    }

    @Test("CredentialIDCodec decodes padded Base64URL and unpadded standard Base64")
    func credentialIDCodecVariants() {
        let raw = Data([0xFB, 0xEF, 0xFF, 0x01, 0x02])
        // Base64URL padded ("--__AQI=") and unpadded ("--__AQI")
        #expect(CredentialIDCodec.decode("--__AQI") == raw)
        #expect(CredentialIDCodec.decode("--__AQI=") == raw)
        // Standard Base64 padded ("++//AQI=") and unpadded ("++//AQI")
        #expect(CredentialIDCodec.decode("++//AQI=") == raw)
        #expect(CredentialIDCodec.decode("++//AQI") == raw)
        // Mixed standard + URL-safe alphabet rejected
        #expect(CredentialIDCodec.decode("+-/_AQI") == nil)
    }

    @Test("Protocol & generator edge-case hardening: optional upload URLs, KdfParameters Argon2 requirements, SecureNote default, PasswordGenerator NaN, UsernameGenerator domain, TOTP whitespace")
    func protocolAndGeneratorHardening() throws {
        let decoder = BitwardenJSON.decoder()

        // Direct upload responses with empty or null `url` decode cleanly as nil.
        let attEmpty = try decoder.decode(
            AttachmentUploadResponse.self,
            from: Data(#"{"AttachmentId":"a1","Url":"","FileUploadType":0}"#.utf8)
        )
        #expect(attEmpty.url == nil)
        let attNull = try decoder.decode(
            AttachmentUploadResponse.self,
            from: Data(#"{"AttachmentId":"a1","Url":null,"FileUploadType":0}"#.utf8)
        )
        #expect(attNull.url == nil)

        // KdfParameters.fromWire requires explicit memory & parallelism for Argon2id (kdf == 1).
        #expect(KdfParameters.fromWire(kdf: 1, iterations: 3, memory: nil, parallelism: 4) == nil)
        #expect(KdfParameters.fromWire(kdf: 1, iterations: 3, memory: 64, parallelism: nil) == nil)
        #expect(KdfParameters.fromWire(kdf: 1, iterations: 3, memory: 64, parallelism: 4) == .argon2id(iterations: 3, memoryMiB: 64, parallelism: 4))

        // SecureNoteModel defaults missing/null/unknown type to .generic.
        let missingNote = try decoder.decode(SecureNoteModel.self, from: Data(#"{}"#.utf8))
        #expect(missingNote.type == .generic)
        let unknownNote = try decoder.decode(SecureNoteModel.self, from: Data(#"{"Type":99}"#.utf8))
        #expect(unknownNote.type == .generic)

        // PasswordGenerator guards non-finite entropy bits (NaN must not return .veryStrong).
        #expect(PasswordGenerator.strengthLevel(forEntropyBits: .nan) == .veryWeak)
        #expect(PasswordGenerator.strengthLevel(forEntropyBits: -.infinity) == .veryWeak)

        // UsernameGenerator rejects schemes, paths, ports, and control characters in domain.
        for badDomain in ["https://example.com", "example.com/path", "example.com:8080", "bad\u{0007}.com"] {
            #expect(throws: UsernameGeneratorError.invalidDomain(badDomain)) {
                _ = try UsernameGenerator.catchAllEmail(domain: badDomain)
            }
        }

        // TOTP trims whitespace on digits and period.
        let totpCfg = try TOTP.parse("otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP&digits=%208%20&period=%2060%20")
        #expect(totpCfg.digits == 8)
        #expect(totpCfg.period == 60)
    }
}
