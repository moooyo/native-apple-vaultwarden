import Foundation
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("Bitwarden JSON Transfer")
struct BitwardenJSONTransferTests {
    private static func sampleFolders() -> [PlaintextFolder] {
        [
            PlaintextFolder(id: "folder-work", name: "Work"),
            PlaintextFolder(id: "folder-infra", name: "Infrastructure"),
        ]
    }

    private static func sampleCiphers() -> [PlaintextCipher] {
        let created = Date(timeIntervalSince1970: 1_700_000_000)
        let revised = Date(timeIntervalSince1970: 1_700_100_000)
        let pwRevised = Date(timeIntervalSince1970: 1_700_050_000)

        let login = PlaintextCipher(
            id: "cipher-login",
            type: .login,
            name: "GitHub",
            notes: "Primary engineering account\nLine 2",
            folderID: "folder-work",
            favorite: true,
            reprompt: 1,
            login: PlaintextLogin(
                username: "octocat@example.com",
                password: "Sup3r!Secret=Password",
                totp: "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
                uris: [
                    PlaintextUri(uri: "https://github.com/login", match: .domain),
                    PlaintextUri(uri: "https://api.github.com", match: .host),
                ],
                passkeys: [
                    PlaintextPasskey(
                        credentialID: "cred-1234",
                        keyType: "public-key",
                        keyAlgorithm: "ECDSA",
                        keyCurve: "P-256",
                        keyValue: "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg...",
                        rpID: "github.com",
                        rpName: "GitHub",
                        userHandle: "dXNlci1oYW5kbGU",
                        userName: "octocat",
                        userDisplayName: "The Octocat",
                        counter: "4",
                        discoverable: "true",
                        creationDate: created
                    ),
                ],
                passwordRevisionDate: pwRevised
            ),
            fields: [
                PlaintextField(type: .text, name: "Org", value: "Acme"),
                PlaintextField(type: .hidden, name: "Recovery PIN", value: "987654"),
                PlaintextField(type: .boolean, name: "SSO Enabled", value: "true"),
                PlaintextField(type: .linked, name: "Linked Username", value: nil, linkedID: 100),
            ],
            attachments: [
                PlaintextAttachment(id: "att-1", fileName: "recovery-codes.txt", size: "512"),
                PlaintextAttachment(id: "att-2", fileName: "backup.pdf", size: "2048"),
            ],
            passwordHistory: [
                PlaintextPasswordHistory(password: "OldPassword!1", lastUsedDate: created),
            ],
            revisionDate: revised,
            creationDate: created
        )

        let note = PlaintextCipher(
            id: "cipher-note",
            type: .secureNote,
            name: "Server Runbook",
            notes: "Restart sequence:\n1. Drain\n2. Reboot",
            folderID: "folder-infra",
            secureNote: PlaintextSecureNote(type: .generic),
            fields: [PlaintextField(type: .text, name: "Region", value: "us-west-2")],
            revisionDate: revised,
            creationDate: created
        )

        let card = PlaintextCipher(
            id: "cipher-card",
            type: .card,
            name: "Corporate Visa",
            notes: "Travel expenses only",
            favorite: true,
            card: PlaintextCard(
                cardholderName: "Jane Doe",
                brand: "Visa",
                number: "4111111111111111",
                expMonth: "11",
                expYear: "2029",
                code: "321"
            ),
            revisionDate: revised,
            creationDate: created
        )

        let identity = PlaintextCipher(
            id: "cipher-identity",
            type: .identity,
            name: "Jane Doe Profile",
            identity: PlaintextIdentity(
                title: "Dr",
                firstName: "Jane",
                middleName: "Q",
                lastName: "Doe",
                address1: "123 Market St",
                address2: "Suite 400",
                address3: "Floor 4",
                city: "San Francisco",
                state: "CA",
                postalCode: "94105",
                country: "US",
                company: "Acme Corp",
                email: "jane@acme.test",
                phone: "+1-555-0100",
                ssn: "123-45-6789",
                username: "janedoe",
                passportNumber: "P12345678",
                licenseNumber: "D9876543"
            ),
            revisionDate: revised,
            creationDate: created
        )

        let sshKey = PlaintextCipher(
            id: "cipher-ssh",
            type: .sshKey,
            name: "Production Bastion Key",
            folderID: "folder-infra",
            sshKey: PlaintextSshKey(
                privateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA=\n-----END OPENSSH PRIVATE KEY-----",
                publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey jane@acme",
                keyFingerprint: "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
            ),
            attachments: [
                PlaintextAttachment(id: "att-3", fileName: "cert.pub", size: "128"),
            ],
            revisionDate: revised,
            creationDate: created
        )

        let trashed = PlaintextCipher(
            id: "cipher-trashed",
            type: .login,
            name: "Deleted Service",
            login: PlaintextLogin(username: "old", password: "old"),
            attachments: [
                PlaintextAttachment(id: "att-trash", fileName: "ignored.bin"),
            ],
            revisionDate: revised,
            creationDate: created,
            deletedDate: revised
        )

        return [login, note, card, identity, sshKey, trashed]
    }

    @Test("Unencrypted Bitwarden JSON roundtrips all 5 cipher types, folders, passkeys, and excludes trash")
    func unencryptedRoundtrip() throws {
        let folders = Self.sampleFolders()
        let ciphers = Self.sampleCiphers()

        let exported = try TransferEngine.exportVault(
            ciphers: ciphers,
            folders: folders,
            format: .bitwardenJSON
        )

        #expect(exported.suggestedFileExtension == "json")
        #expect(exported.isEncrypted == false)
        #expect(exported.excludedTrashCount == 1)
        #expect(exported.excludedAttachmentsCount == 3)

        let imported = try TransferEngine.importData(
            exported.data,
            format: .bitwardenJSON
        )

        #expect(imported.skippedCount == 0)
        #expect(imported.warnings.isEmpty)
        #expect(imported.folders == folders)
        #expect(imported.ciphers.count == 5)

        // Compare each non-trashed cipher (attachments are intentionally excluded from JSON exports).
        let expected = ciphers.filter { $0.deletedDate == nil }.map { cipher -> PlaintextCipher in
            var copy = cipher
            copy.attachments = []
            return copy
        }
        #expect(imported.ciphers == expected)
    }

    @Test("Password-protected Bitwarden JSON roundtrips with PBKDF2-SHA256 and Argon2id")
    func encryptedRoundtripPBKDF2AndArgon2id() throws {
        let folders = Self.sampleFolders()
        let ciphers = Self.sampleCiphers()
        let password = "correct-horse-battery-staple"

        // 1. PBKDF2-SHA256
        let pbkdf2Payload = try TransferEngine.exportVault(
            ciphers: ciphers,
            folders: folders,
            format: .bitwardenEncryptedJSON,
            password: password,
            kdf: .pbkdf2(iterations: KDF.minimumPBKDF2Iterations)
        )
        #expect(pbkdf2Payload.isEncrypted == true)
        #expect(pbkdf2Payload.suggestedFileExtension == "json")
        #expect(pbkdf2Payload.excludedTrashCount == 1)
        #expect(pbkdf2Payload.excludedAttachmentsCount == 3)

        let pbkdf2Imported = try TransferEngine.importData(
            pbkdf2Payload.data,
            format: .bitwardenEncryptedJSON,
            password: password
        )
        #expect(pbkdf2Imported.folders == folders)
        #expect(pbkdf2Imported.ciphers.count == 5)
        #expect(pbkdf2Imported.ciphers[0].login?.passkeys.count == 1)
        #expect(pbkdf2Imported.ciphers[4].sshKey?.isComplete == true)

        // 2. Argon2id
        let argonPayload = try TransferEngine.exportVault(
            ciphers: ciphers,
            folders: folders,
            format: .bitwardenEncryptedJSON,
            password: password,
            kdf: .argon2id(iterations: 2, memoryMiB: 16, parallelism: 1)
        )
        #expect(argonPayload.isEncrypted == true)

        let argonImported = try TransferEngine.importData(
            argonPayload.data,
            format: .bitwardenEncryptedJSON,
            password: password
        )
        #expect(argonImported.folders == folders)
        #expect(argonImported.ciphers == pbkdf2Imported.ciphers)

        // 3. Wrong password & missing password errors
        #expect(throws: TransferError.decryptionFailed) {
            _ = try TransferEngine.importData(
                argonPayload.data,
                format: .bitwardenEncryptedJSON,
                password: "wrong-password"
            )
        }
        #expect(throws: TransferError.passwordRequired) {
            _ = try TransferEngine.importData(
                argonPayload.data,
                format: .bitwardenEncryptedJSON,
                password: "   "
            )
        }
        #expect(throws: TransferError.passwordRequired) {
            _ = try TransferEngine.exportVault(
                ciphers: ciphers,
                folders: folders,
                format: .bitwardenEncryptedJSON,
                password: nil
            )
        }

        // 4. Encrypted file passed to unencrypted format fails cleanly
        do {
            _ = try TransferEngine.importData(argonPayload.data, format: .bitwardenJSON)
            Issue.record("Expected TransferError.invalidFormat for encrypted JSON under unencrypted format")
        } catch let error as TransferError {
            if case .invalidFormat = error {
                // expected
            } else {
                Issue.record("Unexpected TransferError: \(error)")
            }
        }
    }

    @Test("Incomplete SSH keys are skipped per-item with a warning while valid items still import")
    func incompleteSSHKeyIsolation() throws {
        let baseValidLogin = """
        {
          "type": 1,
          "name": "Valid Login",
          "login": { "username": "alice", "password": "secret" }
        }
        """

        let cases: [(name: String, sshJSON: String)] = [
            (
                "Missing Private Key",
                """
                "sshKey": { "publicKey": "ssh-ed25519 AAAA", "keyFingerprint": "SHA256:abc" }
                """
            ),
            (
                "Missing Public Key",
                """
                "sshKey": { "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----", "keyFingerprint": "SHA256:abc" }
                """
            ),
            (
                "Missing Fingerprint",
                """
                "sshKey": { "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----", "publicKey": "ssh-ed25519 AAAA" }
                """
            ),
            (
                "Blank Fingerprint",
                """
                "sshKey": { "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----", "publicKey": "ssh-ed25519 AAAA", "keyFingerprint": "   " }
                """
            ),
            (
                "Nil SSH Payload",
                """
                "sshKey": null
                """
            ),
        ]

        for testCase in cases {
            let json = """
            {
              "encrypted": false,
              "folders": [],
              "items": [
                \(baseValidLogin),
                {
                  "type": 5,
                  "name": "\(testCase.name)",
                  \(testCase.sshJSON)
                }
              ]
            }
            """
            let result = try TransferEngine.importData(Data(json.utf8), format: .bitwardenJSON)
            #expect(result.ciphers.count == 1)
            #expect(result.ciphers[0].name == "Valid Login")
            #expect(result.skippedCount == 1)
            #expect(result.warnings.count == 1)
            #expect(result.warnings[0].contains(testCase.name))
        }
    }

    @Test("Supports destination folder override, UTF-8 BOM, PascalCase keys, and 32 MB file size guard")
    func destinationFolderBOMAndSizeLimit() throws {
        let bom = Data([0xEF, 0xBB, 0xBF])
        let pascalJSON = """
        {
          "Encrypted": false,
          "Folders": [{ "Id": "f1", "Name": "Original" }],
          "Items": [
            {
              "Type": 1,
              "Name": "Pascal Login",
              "FolderId": "f1",
              "Favorite": true,
              "Login": {
                "Username": "bob",
                "Password": "pw",
                "Fido2Credentials": [
                  {
                    "CredentialId": "cid",
                    "RpId": "example.com",
                    "Counter": 7,
                    "Discoverable": true
                  }
                ]
              }
            }
          ]
        }
        """
        var payload = bom
        payload.append(Data(pascalJSON.utf8))

        let imported = try TransferEngine.importData(
            payload,
            format: .bitwardenJSON,
            destinationFolderID: "dest-folder-99"
        )
        #expect(imported.folders.isEmpty)
        #expect(imported.ciphers.count == 1)
        #expect(imported.ciphers[0].folderID == "dest-folder-99")
        #expect(imported.ciphers[0].login?.passkeys.first?.counter == "7")
        #expect(imported.ciphers[0].login?.passkeys.first?.discoverable == "true")

        // Exceeding 32 MB is rejected before parsing
        let oversized = Data(count: TransferEngine.maxFileSizeBytes + 1)
        #expect(throws: TransferError.fileTooLarge) {
            _ = try TransferEngine.importData(oversized, format: .bitwardenJSON)
        }
    }
}
