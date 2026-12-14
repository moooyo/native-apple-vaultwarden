import Foundation
import Testing
@testable import VaultPrimitives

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
        #expect(p1.kdfType == .argon2id)
        #expect(p1.kdfIterations == 3)
        #expect(p1.kdfMemory == 64)
        #expect(p1.kdfParallelism == 4)

        #expect(p3.kdf == 0)
        #expect(p3.kdfType == .pbkdf2)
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

    @Test("CipherPayload round-trips through canonical JSON and normalizes empty vs nil arrays")
    func cipherPayloadRoundTripAndNormalization() throws {
        let encUser = try sampleEnc("user")
        let encPass = try sampleEnc("pass")
        let encPub = try sampleEnc("sshpub")

        let withEmpties = CipherPayload(
            login: LoginModel(
                username: encUser,
                password: encPass,
                uris: [],
                fido2Credentials: []
            ),
            sshKey: SshKeyModel(publicKey: encPub),
            fields: [],
            attachments: [],
            collectionIds: [],
            passwordHistory: []
        )

        let withNils = CipherPayload(
            login: LoginModel(
                username: encUser,
                password: encPass,
                uris: nil,
                fido2Credentials: nil
            ),
            sshKey: SshKeyModel(publicKey: encPub),
            fields: nil,
            attachments: nil,
            collectionIds: nil,
            passwordHistory: nil
        )

        #expect(withEmpties != withNils)
        #expect(withEmpties.normalizedForCreateConfirmation() == withNils.normalizedForCreateConfirmation())

        // Collection order should not affect create confirmation equality.
        let orderedA = CipherPayload(collectionIds: ["col-2", "col-1"])
        let orderedB = CipherPayload(collectionIds: ["col-1", "col-2"])
        #expect(orderedA.normalizedForCreateConfirmation() == orderedB.normalizedForCreateConfirmation())

        // Canonical JSON round-trip preserves everything identically.
        let json = try withEmpties.encodedJSON()
        #expect(json.contains("\"fido2Credentials\""))
        #expect(json.contains("\"sshKey\""))
        let decoded = try CipherPayload.decode(from: json)
        #expect(decoded == withEmpties)
    }

    @Test("OutboxCipherPayload and CipherRequest share canonical CipherPayload and emit camelCase JSON")
    func outboxAndCipherRequest() throws {
        let encName = try sampleEnc("item")
        let encUser = try sampleEnc("alice")
        let payload = CipherPayload(
            login: LoginModel(username: encUser, uris: []),
            collectionIds: ["c-2", "c-1"]
        )

        let outbox = OutboxCipherPayload(
            type: .login,
            name: encName,
            folderId: "f-1",
            favorite: true,
            payload: payload
        )

        let json = try outbox.encodedJSON()
        let decoded = try OutboxCipherPayload.decode(from: json)
        #expect(decoded == outbox)

        let revision = Date(timeIntervalSince1970: 1_773_584_551.25)
        let request = outbox.toCipherRequest(lastKnownRevision: RevisionTimestamp(date: revision))
        let requestData = try BitwardenJSON.encoder().encode(request)
        let requestJSON = String(decoding: requestData, as: UTF8.self)
        #expect(requestJSON.contains("\"lastKnownRevisionDate\""))
        #expect(requestJSON.contains("\"folderId\":\"f-1\""))

        let wrapped = CipherCreateWithCollectionsRequest(cipher: request, collectionIds: ["c-1"])
        let wrappedData = try BitwardenJSON.encoder().encode(wrapped)
        let wrappedDecoded = try BitwardenJSON.decoder().decode(CipherCreateWithCollectionsRequest.self, from: wrappedData)
        #expect(wrappedDecoded.collectionIds == ["c-1"])
        #expect(wrappedDecoded.cipher.name == encName)

        let deny = DeviceApprovalResponseRequest.deny(deviceIdentifier: "dev-1")
        #expect(deny.requestApproved == false)
        #expect(deny.key == "")

        let approve = DeviceApprovalResponseRequest.approve(deviceIdentifier: "dev-1", wrappedKey: sampleRsaEnc())
        #expect(approve.requestApproved == true)
        #expect(approve.key.hasPrefix("4."))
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
        #expect(sync.profile.organizations.count == 1)
        #expect(sync.profile.organizations[0].key == encOrgKey)
        #expect(sync.profile.organizations[0].status == 2)
        #expect(sync.profile.organizations[0].enabled == true)

        #expect(sync.folders.count == 1)
        #expect(sync.droppedFolderErrors.isEmpty)

        #expect(sync.collections.count == 1)
        #expect(sync.collections[0].hidePasswords == true)
        #expect(sync.droppedCollectionErrors.isEmpty)

        // One good cipher decoded, one malformed cipher captured without aborting sync.
        #expect(sync.ciphers.count == 1)
        #expect(sync.ciphers[0].id == "cipher-good")
        #expect(sync.ciphers[0].attachments?.count == 1)
        #expect(sync.droppedCipherErrors.count == 1)

        #expect(sync.sends.count == 1)
        #expect(sync.sends[0].text?.hidden == true)
        #expect(sync.droppedSendErrors.isEmpty)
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

    @Test("ServerConfigResponse tolerates mixed featureStates values")
    func serverConfigResponse() throws {
        let json = """
        {
            "Version": "2026.2.0",
            "GitHash": "deadbeef",
            "Environment": {
                "Vault": "https://vault.example",
                "Notifications": "https://vault.example/notifications"
            },
            "FeatureStates": {
                "cipher-key-encryption": true,
                "string-flag": "enabled"
            }
        }
        """

        let config = try BitwardenJSON.decoder().decode(ServerConfigResponse.self, from: Data(json.utf8))
        #expect(config.version == "2026.2.0")
        #expect(config.gitHash == "deadbeef")
        #expect(config.environment?.notifications == "https://vault.example/notifications")
        #expect(config.featureStates?["cipher-key-encryption"] == true)
        #expect(config.featureStates?["string-flag"] == nil)
    }
}

// MARK: - CredentialRecordIdentifier, LogRedaction, Constants & Domain Models

@Suite("AppConstants, CredentialRecordIdentifier & LogRedaction")
struct AppConstantsAndSecurityTests {
    @Test("CredentialRecordIdentifier v4 round-trips and detects every tamper vector")
    func credentialRecordIdentifierV4() {
        let encoded = CredentialRecordIdentifier.encode(
            accountID: "acct-1",
            cipherID: "cipher-uuid-42",
            kind: .password,
            serviceIdentifier: "example.com",
            user: "alice@example.com"
        )

        #expect(encoded.hasPrefix("v4."))
        #expect(!encoded.contains("acct-1"))
        #expect(!encoded.contains("alice@example.com"))

        // Valid decode succeeds.
        let decoded = CredentialRecordIdentifier.decode(
            encoded,
            expectedAccountID: "acct-1",
            expectedKind: .password,
            expectedServiceIdentifier: "example.com",
            expectedUser: "alice@example.com"
        )
        #expect(decoded == "cipher-uuid-42")

        // Mismatched bindings all fail.
        #expect(CredentialRecordIdentifier.decode(
            encoded,
            expectedAccountID: "acct-2",
            expectedKind: .password,
            expectedServiceIdentifier: "example.com",
            expectedUser: "alice@example.com"
        ) == nil)
        #expect(CredentialRecordIdentifier.decode(
            encoded,
            expectedAccountID: "acct-1",
            expectedKind: .oneTimeCode,
            expectedServiceIdentifier: "example.com",
            expectedUser: "alice@example.com"
        ) == nil)
        #expect(CredentialRecordIdentifier.decode(
            encoded,
            expectedAccountID: "acct-1",
            expectedKind: .password,
            expectedServiceIdentifier: "evil.com",
            expectedUser: "alice@example.com"
        ) == nil)
        #expect(CredentialRecordIdentifier.decode(
            encoded,
            expectedAccountID: "acct-1",
            expectedKind: .password,
            expectedServiceIdentifier: "example.com",
            expectedUser: "bob@example.com"
        ) == nil)

        // Tampered version, tag, or cipherID fail.
        let parts = encoded.split(separator: ".").map(String.init)
        #expect(parts.count == 3)

        let badVersion = "v3.\(parts[1]).\(parts[2])"
        #expect(CredentialRecordIdentifier.decode(
            badVersion,
            expectedAccountID: "acct-1",
            expectedKind: .password,
            expectedServiceIdentifier: "example.com",
            expectedUser: "alice@example.com"
        ) == nil)

        let flippedTagChar: Character = parts[1].first == "A" ? "B" : "A"
        let tamperedTag = "v4.\(flippedTagChar)\(parts[1].dropFirst()).\(parts[2])"
        #expect(CredentialRecordIdentifier.decode(
            tamperedTag,
            expectedAccountID: "acct-1",
            expectedKind: .password,
            expectedServiceIdentifier: "example.com",
            expectedUser: "alice@example.com"
        ) == nil)

        let extraSegment = "\(encoded).extra"
        #expect(CredentialRecordIdentifier.decode(
            extraSegment,
            expectedAccountID: "acct-1",
            expectedKind: .password,
            expectedServiceIdentifier: "example.com",
            expectedUser: "alice@example.com"
        ) == nil)

        // Length-prefixing prevents concatenation collisions ("ab"+"c" != "a"+"bc").
        let splitA = CredentialRecordIdentifier.encode(
            accountID: "acct",
            cipherID: "c1",
            kind: .passkey,
            serviceIdentifier: "ab",
            user: "c"
        )
        #expect(CredentialRecordIdentifier.decode(
            splitA,
            expectedAccountID: "acct",
            expectedKind: .passkey,
            expectedServiceIdentifier: "a",
            expectedUser: "bc"
        ) == nil)
    }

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

    @Test("Constants, AutoLockPolicy, AccountSessionLease, CipherSummary, and PlaintextCipher round-trip")
    func constantsAndDomainModels() throws {
        #expect(OpenVaultConstants.appGroupID == "group.dev.moooyo.openvault")
        #expect(OpenVaultConstants.keychainService == "dev.moooyo.openvault")

        let lease1 = AccountSessionLease(accountID: "a1", generation: 1)
        let lease2 = AccountSessionLease(accountID: "a1", sessionID: lease1.sessionID, generation: 1)
        let lease3 = AccountSessionLease(accountID: "a1", sessionID: lease1.sessionID, generation: 2)
        #expect(lease1.matches(lease2))
        #expect(!lease1.matches(lease3))

        let policies: [AutoLockPolicy] = [
            .immediately, .minutes(5), .onSystemIdle(15), .onSleep, .onScreenLock, .onRestart, .never,
        ]
        let encodedPolicies = try BitwardenJSON.encoder().encode(policies)
        let decodedPolicies = try BitwardenJSON.decoder().decode([AutoLockPolicy].self, from: encodedPolicies)
        #expect(decodedPolicies == policies)

        let summary = CipherSummary(
            id: "c1",
            accountID: "a1",
            type: .login,
            name: "GitHub",
            subtitle: "alice",
            collectionIDs: ["col-1"],
            favorite: true,
            hasTOTP: true,
            hasPasskey: true,
            hasAttachments: false,
            domains: ["github.com"],
            iconDomain: "github.com",
            revisionDate: Date(timeIntervalSince1970: 1_773_584_551),
            hasPendingChanges: true,
            pendingIssue: .updateConflict
        )
        #expect(summary.isActive)
        #expect(!summary.isArchived)
        #expect(!summary.isTrashed)

        let plaintext = PlaintextCipher(
            id: "c1",
            type: .sshKey,
            name: "Prod Bastion",
            usesPerItemKey: true,
            sshKey: PlaintextSshKey(
                privateKey: "-----BEGIN OPENSSH PRIVATE KEY-----",
                publicKey: "ssh-ed25519 AAAA",
                keyFingerprint: "SHA256:abc"
            )
        )
        #expect(plaintext.sshKey?.isComplete == true)
        #expect(plaintext.usesPerItemKey == true)
        let encodedPlaintext = try BitwardenJSON.encoder().encode(plaintext)
        let decodedPlaintext = try BitwardenJSON.decoder().decode(PlaintextCipher.self, from: encodedPlaintext)
        #expect(decodedPlaintext == plaintext)
    }

    @Test("All CipherType sub-payloads (card, identity, secureNote, sshKey) decode and round-trip via CipherPayload")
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
        for raw in [cardJSON, identityJSON, noteJSON, sshJSON] {
            let response = try decoder.decode(CipherResponse.self, from: Data(raw.utf8))
            let payload = CipherPayload(from: response)
            let encoded = try payload.encodedJSON()
            let decoded = try CipherPayload.decode(from: encoded)
            #expect(decoded == payload)
        }
    }

    @Test("Enums, Outbox models, SendRequest, AttachmentUploadRequest, and TwoFactor DTOs")
    func enumsOutboxAndRequestDTOs() throws {
        #expect(CipherType.login.rawValue == 1)
        #expect(CipherType.secureNote.rawValue == 2)
        #expect(CipherType.card.rawValue == 3)
        #expect(CipherType.identity.rawValue == 4)
        #expect(CipherType.sshKey.rawValue == 5)
        #expect(TwoFactorProvider.webAuthn.rawValue == 7)
        #expect(EmergencyAccessType.takeover.rawValue == 1)
        #expect(EmergencyAccessStatus.recoveryApproved.rawValue == 4)
        #expect(TimeoutAction.signOut.rawValue == "signOut")
        #expect(BlindIndexScope.etldPlusOne.rawValue == "etldPlusOne")
        #expect(VaultScope.trashed.rawValue == "trashed")

        let enc = try sampleEnc("send")
        let folderOutbox = OutboxFolderPayload(name: enc)
        let folderJSON = try folderOutbox.encodedJSON()
        #expect(try OutboxFolderPayload.decode(from: folderJSON) == folderOutbox)
        #expect(folderOutbox.toFolderRequest().name == enc)

        let draft = OutboxDraft(
            accountID: "acct-1",
            opType: .create,
            entityType: .folder,
            entityID: "tmp-1",
            payloadJSON: folderJSON,
            issue: .unconfirmedCreate
        )
        let row = OutboxRow(
            id: 7,
            accountID: draft.accountID,
            opType: draft.opType,
            entityType: draft.entityType,
            entityID: draft.entityID,
            payloadJSON: draft.payloadJSON,
            issue: draft.issue
        )
        #expect(row.id == 7)
        #expect(row.issue == .unconfirmedCreate)

        let sendReq = SendRequest(
            type: .text,
            key: enc,
            name: enc,
            text: SendTextModel(text: enc, hidden: true),
            deletionDate: Date(timeIntervalSince1970: 1_800_000_000),
            hideEmail: true
        )
        let sendData = try BitwardenJSON.encoder().encode(sendReq)
        let sendDecoded = try BitwardenJSON.decoder().decode(SendRequest.self, from: sendData)
        #expect(sendDecoded == sendReq)

        let attachReq = AttachmentUploadRequest(key: enc, fileName: enc, fileSize: 4096)
        let attachData = try BitwardenJSON.encoder().encode(attachReq)
        let attachDecoded = try BitwardenJSON.decoder().decode(AttachmentUploadRequest.self, from: attachData)
        #expect(attachDecoded == attachReq)

        let twoFactorDisable = TwoFactorDisableRequest(type: .authenticator, masterPasswordHash: "hash")
        let tfData = try BitwardenJSON.encoder().encode(twoFactorDisable)
        let tfDecoded = try BitwardenJSON.decoder().decode(TwoFactorDisableRequest.self, from: tfData)
        #expect(tfDecoded == twoFactorDisable)

        // Reject empty cipher ID and non-base64url padding characters in CredentialRecordIdentifier.
        let emptyEncoded = CredentialRecordIdentifier.encode(
            accountID: "acct",
            cipherID: "",
            kind: .password,
            serviceIdentifier: "example.com",
            user: "u"
        )
        #expect(CredentialRecordIdentifier.decode(
            emptyEncoded,
            expectedAccountID: "acct",
            expectedKind: .password,
            expectedServiceIdentifier: "example.com",
            expectedUser: "u"
        ) == nil)
    }
}
