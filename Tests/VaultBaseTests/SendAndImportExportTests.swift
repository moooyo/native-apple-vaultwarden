import Foundation
import Testing
@testable import VaultBase

@Suite("Send Crypto & 5-Format Import / 3-Format Export")
struct SendAndImportExportTests {
    @Test("SendCrypto derives HKDF key, encrypts/decrypts text Send, and hashes access password")
    func sendCryptoRoundTrip() throws {
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let draft = SendDraft(
            type: .text,
            name: "Staging API Token",
            text: "sk_live_test_token_12345",
            textHidden: true,
            notes: "Rotate on Friday",
            deletionDate: Date().addingTimeInterval(86400 * 7),
            expirationDate: Date().addingTimeInterval(3600),
            maxAccessCount: 3,
            password: "share-secret-passphrase"
        )

        let built = try SendCrypto.encrypt(draft: draft, using: userKey)
        defer {
            built.sendKey.erase()
            built.symmetricKey.erase()
        }
        #expect(built.request.type == SendType.text)
        #expect(built.request.password != nil)
        #expect(built.request.text?.hidden == true)

        let response = SendResponse(
            id: "send-1",
            accessId: "abcDEF123",
            type: .text,
            name: built.request.name,
            notes: built.request.notes,
            key: built.request.key,
            text: built.request.text,
            file: built.request.file,
            maxAccessCount: built.request.maxAccessCount,
            accessCount: 1,
            hasPassword: built.request.password != nil,
            disabled: false,
            hideEmail: true,
            revisionDate: Date(),
            expirationDate: built.request.expirationDate?.date,
            deletionDate: built.request.deletionDate.date
        )

        let decrypted = try SendCrypto.decrypt(
            response,
            serverBaseURL: "https://vault.example.com",
            using: userKey
        )
        #expect(decrypted.name == "Staging API Token")
        #expect(decrypted.notes == "Rotate on Friday")
        #expect(decrypted.text == "sk_live_test_token_12345")
        #expect(decrypted.textHidden == true)
        #expect(decrypted.hasPassword == true)
        #expect(decrypted.shareURL.hasPrefix("https://vault.example.com/#/send/abcDEF123/") == true)
    }

    @Test("VaultImporter parses Bitwarden JSON, Bitwarden CSV, Apple CSV, Chrome CSV, and 1Password 1PUX JSON")
    func importAllFiveFormats() throws {
        // 1. Bitwarden JSON
        let bwJSON = Data("""
        {
          "encrypted": false,
          "folders": [{"id": "f1", "name": "Work"}],
          "items": [{
            "type": 1, "folderId": "f1", "name": "GitHub", "favorite": true,
            "login": {"username": "dev@example.com", "password": "pw1", "uris": [{"uri": "https://github.com"}], "totp": "JBSWY3DPEHPK3PXP"}
          }]
        }
        """.utf8)
        let r1 = try VaultImporter.parse(data: bwJSON, source: .bitwardenJSON)
        #expect(r1.folderNames.count == 1)
        #expect(r1.items.count == 1)
        #expect(r1.items[0].cipher.name == "GitHub")
        #expect(r1.items[0].cipher.login?.totp == "JBSWY3DPEHPK3PXP")

        // 2. Bitwarden CSV
        let bwCSV = Data("""
        folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
        Personal,1,login,Linear,Track bugs,,0,https://linear.app,alex@example.com,pw2,
        """.utf8)
        let r2 = try VaultImporter.parse(data: bwCSV, source: .bitwardenCSV)
        #expect(r2.folderNames == ["Personal"])
        #expect(r2.items.count == 1)
        #expect(r2.items[0].cipher.name == "Linear")

        // 3. Apple Passwords CSV
        let appleCSV = Data("""
        Title,URL,Username,Password,Notes,OTPAuth
        iCloud,https://icloud.com,alex@icloud.com,pw3,Apple account,otpauth://totp/iCloud?secret=JBSWY3DPEHPK3PXP
        """.utf8)
        let r3 = try VaultImporter.parse(data: appleCSV, source: .applePasswordsCSV)
        #expect(r3.items.count == 1)
        #expect(r3.items[0].cipher.login?.username == "alex@icloud.com")

        // 4. Chrome / Edge CSV
        let chromeCSV = Data("""
        name,url,username,password,note
        Cloudflare,https://dash.cloudflare.com,ops@example.com,pw4,DNS
        """.utf8)
        let r4 = try VaultImporter.parse(data: chromeCSV, source: .chromeEdgeCSV)
        #expect(r4.items.count == 1)
        #expect(r4.items[0].cipher.name == "Cloudflare")

        // 5. 1Password 1PUX export.data JSON
        let onePuxJSON = Data("""
        {
          "accounts": [{
            "vaults": [{
              "attrs": {"name": "Engineering"},
              "items": [{
                "categoryUuid": "001",
                "favIndex": 1,
                "overview": {"title": "AWS Prod", "url": "https://console.aws.amazon.com"},
                "details": {
                  "notesPlain": "Root console",
                  "loginFields": [
                    {"designation": "username", "value": "admin@corp.example"},
                    {"designation": "password", "value": "pw5"}
                  ]
                }
              }]
            }]
          }]
        }
        """.utf8)
        let r5 = try VaultImporter.parse(data: onePuxJSON, source: .onePassword1PUX)
        #expect(r5.folderNames == ["Engineering"])
        #expect(r5.items.count == 1)
        #expect(r5.items[0].cipher.name == "AWS Prod")
        #expect(r5.items[0].cipher.login?.password == "pw5")
    }

    @Test("VaultExporter generates Plaintext JSON, Password-Encrypted JSON, and CSV")
    func exportAllThreeFormats() throws {
        let folder = FolderSummary(id: "f1", name: "Work", itemCount: 1)
        let item = PlaintextCipher(
            id: "c1",
            body: .login(PlaintextLogin(
                username: "dev@example.com",
                password: "SuperSecretPassword!",
                totp: "JBSWY3DPEHPK3PXP",
                uris: [.init(uri: "https://github.com")]
            )),
            name: "GitHub",
            notes: "Main repo",
            folderID: "f1",
            favorite: true
        )

        // 1. Plaintext JSON roundtrips back through VaultImporter
        let plainData = try VaultExporter.exportPlaintextJSON(folders: [folder], items: [item])
        let reparsed = try VaultImporter.parse(data: plainData, source: .bitwardenJSON)
        #expect(reparsed.items.count == 1)
        #expect(reparsed.items[0].cipher.login?.password == "SuperSecretPassword!")

        // 2. Password-encrypted JSON uses case-sensitive UTF-8 salt PBKDF2 + EncString (round-trip decrypt verified)
        let encData = try VaultExporter.exportPasswordEncryptedJSON(
            folders: [folder],
            items: [item],
            filePassword: "ExportPassword123!",
            iterations: 5_000
        )
        struct EncryptedExportCheck: Decodable {
            let encrypted: Bool
            let passwordProtected: Bool
            let salt: String
            let kdfIterations: Int
            let encKeyValidation_DO_NOT_EDIT: String
            let data: String
        }
        let encObj = try JSONDecoder().decode(EncryptedExportCheck.self, from: encData)
        #expect(encObj.encrypted == true)
        #expect(encObj.passwordProtected == true)
        #expect(encObj.kdfIterations == 5_000)
        #expect(encObj.data.hasPrefix("2.") == true)

        // Verify exact Bitwarden decryption using verbatim (case-sensitive) UTF-8 salt bytes.
        let mk = try KDF.deriveKey(
            password: "ExportPassword123!",
            rawSalt: Data(encObj.salt.utf8),
            parameters: .pbkdf2(iterations: encObj.kdfIterations)
        )
        defer { mk.erase() }
        let stretched = try KeyStretch.stretchMasterKey(mk)
        defer { stretched.erase() }
        let decryptedJSON = try SymmetricCrypto.decrypt(try EncString(parsing: encObj.data), using: stretched)
        let decryptedImport = try VaultImporter.parse(data: decryptedJSON, source: .bitwardenJSON)
        #expect(decryptedImport.items.count == 1)
        #expect(decryptedImport.items[0].cipher.login?.password == "SuperSecretPassword!")

        // 3. CSV roundtrips back through VaultImporter
        let csvData = VaultExporter.exportCSV(folders: [folder], items: [item])
        let reparsedCSV = try VaultImporter.parse(data: csvData, source: .bitwardenCSV)
        #expect(reparsedCSV.items.count == 1)
        #expect(reparsedCSV.items[0].cipher.name == "GitHub")
    }

    @Test("CSV parser handles CRLF line endings, preserves password/note whitespace, and parses Bitwarden fields")
    func csvCRLFWhitespaceAndFields() throws {
        let crlfCSV = Data(
            ("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\r\n" +
             "Work,1,login,GitHub,\"  spaced note  \",\"PIN: 1234\nEnv: prod\",0,https://github.com,dev,\"  pw with spaces  \",\r\n" +
             "Personal,0,note,Recovery,\"line1\r\nline2\",,0,,,,\r\n").utf8
        )
        let parsed = try VaultImporter.parse(data: crlfCSV, source: .bitwardenCSV)
        #expect(parsed.items.count == 2)
        #expect(parsed.items[0].cipher.login?.password == "  pw with spaces  ")
        #expect(parsed.items[0].cipher.notes == "  spaced note  ")
        #expect(parsed.items[0].cipher.fields.count == 2)
        #expect(parsed.items[0].cipher.fields[0].name == "PIN")
        #expect(parsed.items[0].cipher.fields[0].value == "1234")
        #expect(parsed.items[1].cipher.type == .secureNote)
        #expect(parsed.items[1].cipher.notes == "line1\r\nline2")
    }

    @Test("Bitwarden JSON export/import preserves passkeys and password history")
    func jsonPasskeyAndPasswordHistoryRoundTrip() throws {
        let created = Date(timeIntervalSince1970: 1_700_000_000)
        let pk = PlaintextPasskey(
            credentialID: "cred-1",
            keyType: "public-key",
            keyAlgorithm: "ECDSA",
            keyCurve: "P-256",
            keyValue: "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg",
            rpID: "example.com",
            rpName: "Example",
            userHandle: "dXNlcg",
            userName: "alice@example.com",
            userDisplayName: "Alice",
            counter: "0",
            discoverable: "true",
            creationDate: created
        )
        let hist = PlaintextPasswordHistory(password: "OldPassword!", lastUsedDate: created)
        let item = PlaintextCipher(
            id: "c-pk",
            body: .login(PlaintextLogin(username: "alice", password: "NewPassword!", passkeys: [pk])),
            name: "Example",
            passwordHistory: [hist]
        )
        let exported = try VaultExporter.exportPlaintextJSON(folders: [], items: [item])
        let imported = try VaultImporter.parse(data: exported, source: .bitwardenJSON)
        #expect(imported.items.count == 1)
        #expect(imported.items[0].cipher.login?.passkeys.count == 1)
        #expect(imported.items[0].cipher.login?.passkeys[0].rpID == "example.com")
        #expect(imported.items[0].cipher.passwordHistory.count == 1)
        #expect(imported.items[0].cipher.passwordHistory[0].password == "OldPassword!")
    }

    @Test("SendFileModel decodes numeric size and CredentialKey rejects raw SEC1 ECPrivateKey")
    func sendFileNumericSizeAndCredentialKeyHeaderCheck() throws {
        let json = Data(#"{"id":"f1","size":4096,"sizeName":"4 KB"}"#.utf8)
        let model = try JSONDecoder().decode(SendFileModel.self, from: json)
        #expect(model.size == "4096")

        // Valid PKCS#8 v0 P-256 key round-trips
        let validKey = try CredentialKey.generate(algorithm: .es256)
        let reimported = try CredentialKey(pkcs8Representation: validKey.pkcs8Representation)
        #expect(reimported.algorithm == .es256)

        // Synthetic SEC1 ECPrivateKey (SEQUENCE + version INTEGER 1 + OCTET STRING + P-256 OID) must be rejected
        let sec1Fake = Data([0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20] + [UInt8](repeating: 0x11, count: 32)
            + [0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
            + [UInt8](repeating: 0x22, count: 32))
        #expect(throws: Fido2Error.invalidKey) {
            _ = try CredentialKey(pkcs8Representation: sec1Fake)
        }
    }

    @Test("CSV export quotes CRLF & combining-mark quotes, handles duplicate folder IDs, and Bitwarden CSV splits on first colon")
    func csvEscapingDuplicateFoldersAndColonSplit() throws {
        // Duplicate folder IDs must not crash exportCSV (first wins).
        let folders = [
            FolderSummary(id: "f-dup", name: "FirstFolder"),
            FolderSummary(id: "f-dup", name: "SecondFolder"),
        ]
        let combiningQuote = "value with \"\u{0301} combining quote"
        let item = PlaintextCipher(
            id: "c-crlf",
            body: .login(PlaintextLogin(username: "alice", password: "pw")),
            name: "CRLF Item",
            notes: "line1\r\nline2",
            folderID: "f-dup",
            fields: [
                PlaintextField(type: .text, name: "QuoteField", value: combiningQuote),
            ]
        )
        let exported = VaultExporter.exportCSV(folders: folders, items: [item])
        let imported = try VaultImporter.parse(data: exported, source: .bitwardenCSV)
        #expect(imported.items.count == 1)
        #expect(imported.items[0].sourceFolderName == "FirstFolder")
        #expect(imported.items[0].cipher.notes == "line1\r\nline2")
        #expect(imported.items[0].cipher.fields.first?.value == combiningQuote)

        // Bitwarden CSV custom fields split on FIRST ':' (stripping single optional space), not later ': '.
        let colonCSV = Data("""
        folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
        ,,login,ColonTest,,"Endpoint:https://host: 8443\nSpaced:  keep-leading",0,https://example.com,u,p,
        """.utf8)
        let parsedColon = try VaultImporter.parse(data: colonCSV, source: .bitwardenCSV)
        let fields = parsedColon.items[0].cipher.fields
        #expect(fields.count == 2)
        #expect(fields[0].name == "Endpoint")
        #expect(fields[0].value == "https://host: 8443")
        #expect(fields[1].name == "Spaced")
        #expect(fields[1].value == " keep-leading")
    }

    @Test("1Password 1PUX import maps card brand/expiry/PIN, custom section fields, and full Identity fields")
    func onePassword1PUXFullMapping() throws {
        let pux = Data("""
        {
          "accounts": [{
            "vaults": [{
              "attrs": {"name": "Finance"},
              "items": [
                {
                  "categoryUuid": "002",
                  "overview": {"title": "Corp Visa"},
                  "details": {
                    "sections": [{
                      "title": "Card",
                      "fields": [
                        {"id": "cardholder", "title": "cardholder", "value": {"string": "Jane Doe"}},
                        {"id": "ccnum", "title": "number", "value": {"creditCardNumber": "4111111111111111"}},
                        {"id": "type", "title": "type", "value": {"creditCardType": "visa"}},
                        {"id": "validFrom", "title": "valid from", "value": {"monthYear": 202201}},
                        {"id": "expiry", "title": "expiry date", "value": {"monthYear": 202809}},
                        {"id": "cvv", "title": "cvv", "value": {"concealed": "987"}},
                        {"id": "pin", "title": "PIN", "value": {"concealed": "4321"}},
                        {"id": "custom_bank", "title": "Issuing Bank", "value": {"string": "Acme Bank"}}
                      ]
                    }]
                  }
                },
                {
                  "categoryUuid": "004",
                  "overview": {"title": "Jane Identity"},
                  "details": {
                    "sections": [{
                      "title": "Info",
                      "fields": [
                        {"id": "firstname", "value": {"string": "Jane"}},
                        {"id": "middlename", "value": {"string": "Q"}},
                        {"id": "lastname", "value": {"string": "Doe"}},
                        {"id": "username", "value": {"string": "janedoe"}},
                        {"id": "ssn", "value": {"concealed": "123-45-6789"}},
                        {"id": "passport", "value": {"string": "P998877"}},
                        {"id": "driverlicense", "value": {"string": "DL-1234"}},
                        {"id": "address", "value": {"address": {"street": "100 Main St\\nApt 4B", "city": "Boston", "state": "MA", "zip": "02108", "country": "US"}}}
                      ]
                    }]
                  }
                }
              ]
            }]
          }]
        }
        """.utf8)

        let parsed = try VaultImporter.parse(data: pux, source: .onePassword1PUX)
        #expect(parsed.items.count == 2)

        let cardCipher = parsed.items[0].cipher
        #expect(cardCipher.card?.brand == "visa")
        #expect(cardCipher.card?.expYear == "2028")
        #expect(cardCipher.card?.expMonth == "09")
        #expect(cardCipher.card?.code == "987")
        let hasPIN = cardCipher.fields.contains { $0.name == "PIN" && $0.value == "4321" && $0.type == .hidden }
        let hasBank = cardCipher.fields.contains { $0.name == "Issuing Bank" && $0.value == "Acme Bank" && $0.type == .text }
        #expect(hasPIN)
        #expect(hasBank)

        let idCipher = parsed.items[1].cipher
        #expect(idCipher.identity?.middleName == "Q")
        #expect(idCipher.identity?.username == "janedoe")
        #expect(idCipher.identity?.ssn == "123-45-6789")
        #expect(idCipher.identity?.passportNumber == "P998877")
        #expect(idCipher.identity?.licenseNumber == "DL-1234")
        #expect(idCipher.identity?.address1 == "100 Main St")
        #expect(idCipher.identity?.address2 == "Apt 4B")
        #expect(idCipher.identity?.city == "Boston")
        #expect(idCipher.identity?.state == "MA")
        #expect(idCipher.identity?.postalCode == "02108")
        #expect(idCipher.identity?.country == "US")
    }

    @Test("SendCrypto.shareURL validates 16-byte Send key length")
    func sendShareURLValidatesKeyLength() {
        let badKey = SecretBox(count: 32)
        #expect(throws: CryptoError.invalidKeyLength) {
            _ = try SendCrypto.shareURL(serverBaseURL: "https://vault.example.com", accessID: "abc", sendKey: badKey)
        }
    }
}
