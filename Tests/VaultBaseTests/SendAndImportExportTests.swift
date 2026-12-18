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

        // 2. Password-encrypted JSON uses PBKDF2 + EncString (using low iterations for fast unit test)
        let encData = try VaultExporter.exportPasswordEncryptedJSON(
            folders: [folder],
            items: [item],
            filePassword: "ExportPassword123!",
            iterations: 5_000
        )
        struct EncryptedExportCheck: Decodable {
            let encrypted: Bool
            let passwordProtected: Bool
            let kdfIterations: Int
            let data: String
        }
        let encObj = try JSONDecoder().decode(EncryptedExportCheck.self, from: encData)
        #expect(encObj.encrypted == true)
        #expect(encObj.passwordProtected == true)
        #expect(encObj.kdfIterations == 5_000)
        #expect(encObj.data.hasPrefix("2.") == true)

        // 3. CSV roundtrips back through VaultImporter
        let csvData = VaultExporter.exportCSV(folders: [folder], items: [item])
        let reparsedCSV = try VaultImporter.parse(data: csvData, source: .bitwardenCSV)
        #expect(reparsedCSV.items.count == 1)
        #expect(reparsedCSV.items[0].cipher.name == "GitHub")
    }
}
