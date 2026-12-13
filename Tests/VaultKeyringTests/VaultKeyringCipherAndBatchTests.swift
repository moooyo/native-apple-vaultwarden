import Foundation
import Testing
import VaultCrypto
import VaultProtocol
@testable import VaultKeyring

@Suite("VaultKeyring Ciphers, Summaries, Blind Indexes & Sends")
struct VaultKeyringCipherAndBatchTests {
    // MARK: - Helpers

    private static func makeUnlockedKeyring(accountID: String = "acct-1") async throws -> (VaultKeyring, SymmetricCryptoKey) {
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        try await keyring.unlock(accountID: accountID, userKey: userKey)
        return (keyring, userKey)
    }

    private static func makeRecord(
        id: String,
        accountID: String = "acct-1",
        plaintext: PlaintextCipher,
        encrypted: EncryptedCipherResult,
        revisionDate: Date = Date(timeIntervalSince1970: 1_700_000_000),
        hasPendingChanges: Bool = false,
        pendingIssue: OutboxIssue? = nil
    ) throws -> CipherRecordInput {
        CipherRecordInput(
            id: id,
            accountID: accountID,
            type: plaintext.type,
            folderID: plaintext.folderID,
            organizationID: plaintext.organizationID,
            favorite: plaintext.favorite,
            reprompt: plaintext.reprompt,
            edit: plaintext.edit,
            viewPassword: plaintext.viewPassword,
            revisionDate: revisionDate,
            creationDate: plaintext.creationDate,
            deletedDate: plaintext.deletedDate,
            archivedDate: plaintext.archivedDate,
            encName: encrypted.encName,
            encNotes: encrypted.encNotes,
            encBlob: try encrypted.payload.encodedJSON(),
            encCipherKey: encrypted.encCipherKey,
            hasPendingChanges: hasPendingChanges,
            pendingIssue: pendingIssue
        )
    }

    // MARK: - Full Encrypt / DecryptDetail Round-Trip for All 5 Cipher Types

    @Test("encryptCipher and decryptDetail round-trip for all 5 cipher types")
    func roundTripAllFiveCipherTypes() async throws {
        let (keyring, userKey) = try await Self.makeUnlockedKeyring()
        defer { userKey.erase() }

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let earlier = Date(timeIntervalSince1970: 1_690_000_000)

        // 1. Login (with URIs + checksum verification, FIDO2 passkey, password history, custom fields, per-item key)
        let loginPlain = PlaintextCipher(
            id: "cipher-login",
            type: .login,
            name: "GitHub",
            notes: "Work account notes",
            folderID: "folder-dev",
            collectionIDs: ["col-1"],
            favorite: true,
            reprompt: 1,
            edit: true,
            viewPassword: true,
            usesPerItemKey: true,
            login: PlaintextLogin(
                username: "octocat",
                password: "super-secret-password!",
                totp: "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP",
                uris: [
                    PlaintextUri(uri: "https://github.com/login", match: .domain),
                    PlaintextUri(uri: "https://gist.github.com", match: .host),
                ],
                passkeys: [
                    PlaintextPasskey(
                        credentialID: "cred-abc-123",
                        keyType: "public-key",
                        keyAlgorithm: "ECDSA",
                        keyCurve: "P-256",
                        keyValue: "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg...",
                        rpID: "github.com",
                        rpName: "GitHub",
                        userHandle: "dXNlci0x",
                        userName: "octocat",
                        userDisplayName: "The Octocat",
                        counter: "42",
                        discoverable: "true",
                        creationDate: earlier
                    ),
                ],
                passwordRevisionDate: earlier
            ),
            fields: [
                PlaintextField(type: .text, name: "Recovery Email", value: "backup@example.com"),
                PlaintextField(type: .hidden, name: "PIN", value: "9876"),
                PlaintextField(type: .boolean, name: "SSO", value: "true"),
                PlaintextField(type: .linked, name: "Linked User", value: nil, linkedID: 100),
            ],
            passwordHistory: [
                PlaintextPasswordHistory(password: "old-pass-1", lastUsedDate: earlier),
            ],
            revisionDate: now,
            creationDate: earlier
        )

        let loginEnc = try await keyring.encryptCipher(
            accountID: "acct-1",
            plaintext: loginPlain,
            generatePerItemKey: true
        )
        #expect(loginEnc.encCipherKey != nil)

        // Verify URI checksum was computed and encrypted with the per-item key.
        let unwrappedKey = try await keyring.unwrapCipherKey(loginEnc.encCipherKey!, accountID: "acct-1")
        defer { unwrappedKey.erase() }
        let encChecksum = try #require(loginEnc.payload.login?.uris?.first?.uriChecksum)
        let decryptedChecksum = try SymmetricCrypto.decryptString(encChecksum, using: unwrappedKey)
        #expect(decryptedChecksum == LoginURIChecksum.encoded("https://github.com/login"))

        let loginRecord = try Self.makeRecord(id: "cipher-login", plaintext: loginPlain, encrypted: loginEnc, revisionDate: now)
        let loginRoundTrip = try await keyring.decryptDetail(accountID: "acct-1", record: loginRecord)
        #expect(loginRoundTrip == loginPlain)

        // 2. Secure Note (without per-item key)
        let notePlain = PlaintextCipher(
            id: "cipher-note",
            type: .secureNote,
            name: "Recovery Codes",
            notes: "1111-2222\n3333-4444",
            usesPerItemKey: false,
            secureNote: PlaintextSecureNote(type: .generic),
            revisionDate: now
        )
        let noteEnc = try await keyring.encryptCipher(
            accountID: "acct-1",
            plaintext: notePlain,
            generatePerItemKey: false
        )
        #expect(noteEnc.encCipherKey == nil)
        let noteRecord = try Self.makeRecord(id: "cipher-note", plaintext: notePlain, encrypted: noteEnc, revisionDate: now)
        #expect(try await keyring.decryptDetail(accountID: "acct-1", record: noteRecord) == notePlain)

        // 3. Payment Card
        let cardPlain = PlaintextCipher(
            id: "cipher-card",
            type: .card,
            name: "Corporate Card",
            notes: "Travel expenses only",
            usesPerItemKey: true,
            card: PlaintextCard(
                cardholderName: "Jane Doe",
                brand: "Visa",
                number: "4111 1111 1111 4242",
                expMonth: "12",
                expYear: "2030",
                code: "789"
            ),
            revisionDate: now
        )
        let cardEnc = try await keyring.encryptCipher(accountID: "acct-1", plaintext: cardPlain)
        let cardRecord = try Self.makeRecord(id: "cipher-card", plaintext: cardPlain, encrypted: cardEnc, revisionDate: now)
        #expect(try await keyring.decryptDetail(accountID: "acct-1", record: cardRecord) == cardPlain)

        // 4. Identity (all 18 fields)
        let identityPlain = PlaintextCipher(
            id: "cipher-identity",
            type: .identity,
            name: "Personal Profile",
            usesPerItemKey: true,
            identity: PlaintextIdentity(
                title: "Dr",
                firstName: "Ada",
                middleName: "Augusta",
                lastName: "Lovelace",
                address1: "10 Downing St",
                address2: "Suite 2",
                address3: "Floor 3",
                city: "London",
                state: "Greater London",
                postalCode: "SW1A 2AA",
                country: "UK",
                company: "Analytical Engines",
                email: "ada@example.org",
                phone: "+44-20-7946-0958",
                ssn: "123-45-6789",
                username: "adalovelace",
                passportNumber: "P1234567",
                licenseNumber: "DL-998877"
            ),
            revisionDate: now
        )
        let identityEnc = try await keyring.encryptCipher(accountID: "acct-1", plaintext: identityPlain)
        let identityRecord = try Self.makeRecord(id: "cipher-identity", plaintext: identityPlain, encrypted: identityEnc, revisionDate: now)
        #expect(try await keyring.decryptDetail(accountID: "acct-1", record: identityRecord) == identityPlain)

        // 5. SSH Key
        let sshPlain = PlaintextCipher(
            id: "cipher-ssh",
            type: .sshKey,
            name: "Production Bastion",
            notes: "Rotated Q4",
            usesPerItemKey: true,
            sshKey: PlaintextSshKey(
                privateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n-----END OPENSSH PRIVATE KEY-----",
                publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey user@host",
                keyFingerprint: "SHA256:abcdef1234567890"
            ),
            revisionDate: now
        )
        let sshEnc = try await keyring.encryptCipher(accountID: "acct-1", plaintext: sshPlain)
        let sshRecord = try Self.makeRecord(id: "cipher-ssh", plaintext: sshPlain, encrypted: sshEnc, revisionDate: now)
        #expect(try await keyring.decryptDetail(accountID: "acct-1", record: sshRecord) == sshPlain)
    }

    // MARK: - Summary-Only Invariant (Never Decrypts Secrets)

    @Test("decryptSummaries decrypts ONLY display metadata and never touches passwords, notes, CVVs, SSNs, or private keys")
    func decryptSummariesNeverDecryptsSecrets() async throws {
        let (keyring, userKey) = try await Self.makeUnlockedKeyring()
        let wrongKey = try SymmetricCryptoKey.random()
        defer {
            userKey.erase()
            wrongKey.erase()
        }

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        // Encrypt secrets with a WRONG key: any attempt to decrypt them will fail MAC verification.
        let poisoned = try SymmetricCrypto.encrypt("poison-secret-must-not-be-decrypted", using: wrongKey)

        // 1. Login with poisoned password, totp, notes, and passkey private key
        let loginPayload = CipherPayload(
            login: LoginModel(
                username: try SymmetricCrypto.encrypt("alice@example.com", using: userKey),
                password: poisoned,
                totp: poisoned,
                uris: [
                    LoginUriModel(uri: try SymmetricCrypto.encrypt("https://app.github.com/login", using: userKey)),
                    LoginUriModel(uri: try SymmetricCrypto.encrypt("https://APP.GITHUB.COM/settings", using: userKey)),
                    LoginUriModel(uri: try SymmetricCrypto.encrypt("https://gist.github.com", using: userKey)),
                ],
                fido2Credentials: [
                    Fido2CredentialModel(
                        credentialId: poisoned,
                        keyValue: poisoned,
                        rpId: poisoned
                    ),
                ]
            ),
            attachments: [
                AttachmentModel(
                    id: "att-1",
                    fileName: try SymmetricCrypto.encrypt("backup.txt", using: userKey),
                    key: poisoned,
                    size: "1024",
                    sizeName: "1 KB"
                ),
            ],
            collectionIds: ["col-a"]
        )
        let loginRec = CipherRecordInput(
            id: "rec-login",
            accountID: "acct-1",
            type: .login,
            folderID: "f-1",
            favorite: true,
            reprompt: 1,
            revisionDate: now,
            encName: try SymmetricCrypto.encrypt("GitHub", using: userKey),
            encNotes: poisoned,
            encBlob: try loginPayload.encodedJSON(),
            hasPendingChanges: true,
            pendingIssue: .updateConflict
        )

        // 2. Card with poisoned CVV and notes
        let cardPayload = CipherPayload(
            card: CardModel(
                cardholderName: try SymmetricCrypto.encrypt("Alice", using: userKey),
                brand: try SymmetricCrypto.encrypt("Visa", using: userKey),
                number: try SymmetricCrypto.encrypt("4111-1111-1111-4242", using: userKey),
                expMonth: poisoned,
                expYear: poisoned,
                code: poisoned
            )
        )
        let cardRec = CipherRecordInput(
            id: "rec-card",
            accountID: "acct-1",
            type: .card,
            revisionDate: now,
            encName: try SymmetricCrypto.encrypt("Personal Visa", using: userKey),
            encNotes: poisoned,
            encBlob: try cardPayload.encodedJSON()
        )

        // 3. Identity with poisoned SSN, passport, license; email present
        let identityEmailPayload = CipherPayload(
            identity: IdentityModel(
                firstName: poisoned,
                lastName: poisoned,
                email: try SymmetricCrypto.encrypt("alice@corp.io", using: userKey),
                ssn: poisoned,
                passportNumber: poisoned,
                licenseNumber: poisoned
            )
        )
        let identityEmailRec = CipherRecordInput(
            id: "rec-id-email",
            accountID: "acct-1",
            type: .identity,
            revisionDate: now,
            encName: try SymmetricCrypto.encrypt("Work Identity", using: userKey),
            encNotes: poisoned,
            encBlob: try identityEmailPayload.encodedJSON()
        )

        // 4. Identity with no email -> falls back to full name, poisoned SSN
        let identityNamePayload = CipherPayload(
            identity: IdentityModel(
                firstName: try SymmetricCrypto.encrypt("Grace", using: userKey),
                lastName: try SymmetricCrypto.encrypt("Hopper", using: userKey),
                ssn: poisoned
            )
        )
        let identityNameRec = CipherRecordInput(
            id: "rec-id-name",
            accountID: "acct-1",
            type: .identity,
            revisionDate: now,
            encName: try SymmetricCrypto.encrypt("Home Identity", using: userKey),
            encNotes: poisoned,
            encBlob: try identityNamePayload.encodedJSON()
        )

        // 5. Secure note with poisoned notes
        let noteRec = CipherRecordInput(
            id: "rec-note",
            accountID: "acct-1",
            type: .secureNote,
            revisionDate: now,
            encName: try SymmetricCrypto.encrypt("Top Secret Note", using: userKey),
            encNotes: poisoned,
            encBlob: try CipherPayload(secureNote: SecureNoteModel(type: .generic)).encodedJSON()
        )

        // 6. SSH key with poisoned privateKey
        let sshPayload = CipherPayload(
            sshKey: SshKeyModel(
                privateKey: poisoned,
                publicKey: poisoned,
                keyFingerprint: try SymmetricCrypto.encrypt("SHA256:xyz987", using: userKey)
            )
        )
        let sshRec = CipherRecordInput(
            id: "rec-ssh",
            accountID: "acct-1",
            type: .sshKey,
            revisionDate: now,
            encName: try SymmetricCrypto.encrypt("Build Server SSH", using: userKey),
            encNotes: poisoned,
            encBlob: try sshPayload.encodedJSON()
        )

        let summaries = try await keyring.decryptSummaries(
            accountID: "acct-1",
            records: [loginRec, cardRec, identityEmailRec, identityNameRec, noteRec, sshRec],
            onMissingKey: .fail
        )
        #expect(summaries.count == 6)

        // Login summary assertions
        #expect(summaries[0].name == "GitHub")
        #expect(summaries[0].subtitle == "alice@example.com")
        #expect(summaries[0].domains == ["app.github.com", "gist.github.com"])
        #expect(summaries[0].iconDomain == "app.github.com")
        #expect(summaries[0].hasTOTP == true)
        #expect(summaries[0].hasPasskey == true)
        #expect(summaries[0].hasAttachments == true)
        #expect(summaries[0].collectionIDs == ["col-a"])
        #expect(summaries[0].hasPendingChanges == true)
        #expect(summaries[0].pendingIssue == .updateConflict)

        // Card summary assertions
        #expect(summaries[1].name == "Personal Visa")
        #expect(summaries[1].subtitle == "Visa •••• 4242")

        // Identity summary assertions
        #expect(summaries[2].subtitle == "alice@corp.io")
        #expect(summaries[3].subtitle == "Grace Hopper")

        // Secure note & SSH summary assertions
        #expect(summaries[4].name == "Top Secret Note")
        #expect(summaries[4].subtitle == nil)
        #expect(summaries[5].name == "Build Server SSH")
        #expect(summaries[5].subtitle == "SHA256:xyz987")

        // Confirm that decryptDetail DOES fail on poisoned records (proving secrets really were poisoned).
        await #expect(throws: VaultKeyringError.decryptionFailed) {
            _ = try await keyring.decryptDetail(accountID: "acct-1", record: loginRec)
        }
        await #expect(throws: VaultKeyringError.decryptionFailed) {
            _ = try await keyring.decryptDetail(accountID: "acct-1", record: sshRec)
        }
    }

    // MARK: - Missing Organization Key Handling in Batch Summaries

    @Test("decryptSummaries handles missing organization keys per MissingKeyStrategy")
    func decryptSummariesMissingOrgKeyStrategies() async throws {
        let (keyring, userKey) = try await Self.makeUnlockedKeyring()
        let missingOrgKey = try SymmetricCryptoKey.random()
        defer {
            userKey.erase()
            missingOrgKey.erase()
        }

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let personalRec = CipherRecordInput(
            id: "personal-1",
            accountID: "acct-1",
            type: .login,
            revisionDate: now,
            encName: try SymmetricCrypto.encrypt("Personal Login", using: userKey)
        )
        let missingOrgRec = CipherRecordInput(
            id: "org-item-1",
            accountID: "acct-1",
            type: .login,
            organizationID: "org-missing",
            revisionDate: now,
            encName: try SymmetricCrypto.encrypt("Secret Org Item", using: missingOrgKey),
            encBlob: try CipherPayload(collectionIds: ["col-org"]).encodedJSON()
        )

        // Strategy 1: placeholder (default)
        let withPlaceholder = try await keyring.decryptSummaries(
            accountID: "acct-1",
            records: [personalRec, missingOrgRec],
            onMissingKey: .placeholder(name: "[Locked Org]")
        )
        #expect(withPlaceholder.count == 2)
        #expect(withPlaceholder[0].name == "Personal Login")
        #expect(withPlaceholder[1].id == "org-item-1")
        #expect(withPlaceholder[1].name == "[Locked Org]")
        #expect(withPlaceholder[1].organizationID == "org-missing")
        #expect(withPlaceholder[1].collectionIDs == ["col-org"])

        // Strategy 2: skip
        let skipped = try await keyring.decryptSummaries(
            accountID: "acct-1",
            records: [personalRec, missingOrgRec],
            onMissingKey: .skip
        )
        #expect(skipped.count == 1)
        #expect(skipped[0].id == "personal-1")

        // Strategy 3: fail
        await #expect(throws: VaultKeyringError.organizationKeyUnavailable("org-missing")) {
            _ = try await keyring.decryptSummaries(
                accountID: "acct-1",
                records: [personalRec, missingOrgRec],
                onMissingKey: .fail
            )
        }
    }

    // MARK: - 1,000-Item Batch Performance Test

    @Test("Batch decryptSummaries processes 1,000 login records in a single actor hop quickly without decrypting passwords")
    func batchDecryptSummaries1000ItemsPerformance() async throws {
        let (keyring, userKey) = try await Self.makeUnlockedKeyring()
        let wrongKey = try SymmetricCryptoKey.random()
        defer {
            userKey.erase()
            wrongKey.erase()
        }

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        // Poisoned password & notes prove 1,000 passwords/notes are never decrypted during summary load.
        let poisonedPassword = try SymmetricCrypto.encrypt(String(repeating: "P", count: 64), using: wrongKey)
        let poisonedNotes = try SymmetricCrypto.encrypt(String(repeating: "N", count: 512), using: wrongKey)
        let poisonedTotp = try SymmetricCrypto.encrypt("JBSWY3DPEHPK3PXP", using: wrongKey)

        var records: [CipherRecordInput] = []
        records.reserveCapacity(1_000)

        for i in 0..<1_000 {
            let itemKey = try SymmetricCryptoKey.random()
            defer { itemKey.erase() }
            let rawItemKey = itemKey.withCombinedBytes { Data($0) }
            let encCipherKey = try SymmetricCrypto.encrypt(rawItemKey, using: userKey)

            let payload = CipherPayload(
                login: LoginModel(
                    username: try SymmetricCrypto.encrypt("user\(i)@example.com", using: itemKey),
                    password: poisonedPassword,
                    totp: (i % 3 == 0) ? poisonedTotp : nil,
                    uris: [
                        LoginUriModel(
                            uri: try SymmetricCrypto.encrypt("https://app\(i).service.example.com/login", using: itemKey)
                        ),
                    ]
                )
            )
            records.append(
                CipherRecordInput(
                    id: "item-\(i)",
                    accountID: "acct-1",
                    type: .login,
                    favorite: i % 10 == 0,
                    revisionDate: now,
                    encName: try SymmetricCrypto.encrypt("Service #\(i)", using: itemKey),
                    encNotes: poisonedNotes,
                    encBlob: try payload.encodedJSON(),
                    encCipherKey: encCipherKey
                )
            )
        }

        let clock = ContinuousClock()
        let start = clock.now
        let summaries = try await keyring.decryptSummaries(
            accountID: "acct-1",
            records: records,
            onMissingKey: .fail
        )
        let elapsed = start.duration(to: clock.now)

        #expect(summaries.count == 1_000)
        #expect(summaries[0].name == "Service #0")
        #expect(summaries[0].subtitle == "user0@example.com")
        #expect(summaries[0].iconDomain == "app0.service.example.com")
        #expect(summaries[0].hasTOTP == true)
        #expect(summaries[999].name == "Service #999")
        #expect(summaries[999].subtitle == "user999@example.com")
        #expect(summaries[999].hasTOTP == true)
        #expect(summaries[1].hasTOTP == false)

        // Single actor hop + summary-only decryption should complete 1,000 items well under 2 seconds.
        #expect(elapsed < .seconds(2))
    }

    // MARK: - Folders Batch Decryption

    @Test("decryptFolderNames decrypts folders in a single actor hop")
    func decryptFolderNames() async throws {
        let (keyring, userKey) = try await Self.makeUnlockedKeyring()
        defer { userKey.erase() }

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let inputs: [(id: String, encName: EncString?, revisionDate: Date)] = [
            ("f-1", try SymmetricCrypto.encrypt("Banking", using: userKey), now),
            ("f-2", try SymmetricCrypto.encrypt("Engineering", using: userKey), now),
            ("f-3", nil, now),
        ]

        let summaries = try await keyring.decryptFolderNames(accountID: "acct-1", folders: inputs)
        #expect(summaries.count == 3)
        #expect(summaries[0] == FolderSummary(id: "f-1", accountID: "acct-1", name: "Banking", itemCount: 0, revisionDate: now))
        #expect(summaries[1] == FolderSummary(id: "f-2", accountID: "acct-1", name: "Engineering", itemCount: 0, revisionDate: now))
        #expect(summaries[2] == FolderSummary(id: "f-3", accountID: "acct-1", name: "", itemCount: 0, revisionDate: now))
    }

    // MARK: - Blind Indexes

    @Test("blindTokens and computeCipherBlindIndexes extract, normalize, and deduplicate domain, eTLD+1, rpID, and credentialID")
    func blindIndexComputationAndLookup() async throws {
        let keyring = VaultKeyring()
        let keyA = try SymmetricCryptoKey.random()
        let keyB = try SymmetricCryptoKey.random()
        defer {
            keyA.erase()
            keyB.erase()
        }

        try await keyring.unlock(accountID: "acct-a", userKey: keyA)
        try await keyring.unlock(accountID: "acct-b", userKey: keyB)

        let plain = PlaintextCipher(
            id: "login-bi",
            type: .login,
            name: "UK Bank",
            login: PlaintextLogin(
                username: "alice",
                password: "pw",
                uris: [
                    PlaintextUri(uri: "https://Portal.MyBank.co.uk:8443/login"),
                    PlaintextUri(uri: "https://portal.mybank.co.uk/dashboard"), // duplicate host & eTLD+1
                    PlaintextUri(uri: "https://api.mybank.co.uk/v1"),           // new host, duplicate eTLD+1
                ],
                passkeys: [
                    PlaintextPasskey(credentialID: "Cred-ID-CaseSensitive", rpID: "MyBank.co.uk"),
                    PlaintextPasskey(credentialID: "Cred-ID-CaseSensitive", rpID: "mybank.co.uk"), // duplicate
                ]
            )
        )

        let encrypted = try await keyring.encryptCipher(
            accountID: "acct-a",
            plaintext: plain,
            generatePerItemKey: true
        )

        let entries = try await keyring.computeCipherBlindIndexes(
            accountID: "acct-a",
            payload: encrypted.payload,
            encCipherKey: encrypted.encCipherKey,
            organizationID: nil
        )

        let domainTokens = entries.filter { $0.scope == .domain }.map(\.tokenHash)
        let etldTokens = entries.filter { $0.scope == .etldPlusOne }.map(\.tokenHash)
        let rpTokens = entries.filter { $0.scope == .rpID }.map(\.tokenHash)
        let credTokens = entries.filter { $0.scope == .credentialID }.map(\.tokenHash)

        // Deduplicated counts: 2 distinct hosts, 1 distinct eTLD+1, 1 distinct rpID, 1 distinct credentialID.
        #expect(domainTokens.count == 2)
        #expect(etldTokens.count == 1)
        #expect(rpTokens.count == 1)
        #expect(credTokens.count == 1)
        #expect(entries.allSatisfy { $0.tokenHash.count == 16 })

        // Lookup tokens match computed index entries bit-for-bit.
        let expectedDomains = try await keyring.blindTokens(
            accountID: "acct-a",
            scope: .domain,
            values: ["portal.mybank.co.uk", "API.MYBANK.CO.UK"]
        )
        let expectedETLD = try await keyring.blindTokens(
            accountID: "acct-a",
            scope: .etldPlusOne,
            values: ["https://sub.mybank.co.uk/anything"]
        )
        let expectedRPID = try await keyring.blindTokens(
            accountID: "acct-a",
            scope: .rpID,
            values: ["MYBANK.CO.UK"]
        )
        let expectedCredID = try await keyring.blindTokens(
            accountID: "acct-a",
            scope: .credentialID,
            values: ["Cred-ID-CaseSensitive"]
        )

        #expect(domainTokens == expectedDomains)
        #expect(etldTokens == expectedETLD)
        #expect(rpTokens == expectedRPID)
        #expect(credTokens == expectedCredID)

        // Account isolation: acct-b produces different blind tokens for the same domain.
        let accountBDomains = try await keyring.blindTokens(
            accountID: "acct-b",
            scope: .domain,
            values: ["portal.mybank.co.uk"]
        )
        #expect(accountBDomains.first != expectedDomains.first)
    }

    // MARK: - Bitwarden Send Encrypt / Decrypt

    @Test("encryptSend and decryptSend round-trip for text and file Sends including key reuse")
    func sendEncryptDecryptRoundTrip() async throws {
        let (keyring, userKey) = try await Self.makeUnlockedKeyring()
        defer { userKey.erase() }

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let deletion = Date(timeIntervalSince1970: 1_700_600_000)

        // Text Send with password
        let textDraft = SendDraft(
            type: .text,
            name: "API Token Handoff",
            notes: "Internal note",
            text: "tok_live_1234567890",
            textHidden: true,
            password: "send-password-42",
            maxAccessCount: 3,
            expirationDate: deletion,
            deletionDate: deletion,
            hideEmail: true,
            disabled: false
        )

        let encryptedText = try await keyring.encryptSend(accountID: "acct-1", draft: textDraft)
        defer { encryptedText.contentKey.erase() }
        #expect(encryptedText.request.password != nil)
        #expect(encryptedText.request.password != "send-password-42")
        #expect(!encryptedText.shareKeyBase64URL.isEmpty)

        // Simulate server SendResponse echoing encrypted fields
        let textResponse = SendResponse(
            id: "send-text-1",
            accessId: "access-abc",
            type: encryptedText.request.type,
            key: encryptedText.request.key,
            name: encryptedText.request.name,
            notes: encryptedText.request.notes,
            text: encryptedText.request.text,
            file: nil,
            password: encryptedText.request.password,
            maxAccessCount: encryptedText.request.maxAccessCount,
            accessCount: 1,
            disabled: encryptedText.request.disabled,
            hideEmail: encryptedText.request.hideEmail,
            revisionDate: now,
            expirationDate: encryptedText.request.expirationDate,
            deletionDate: encryptedText.request.deletionDate
        )

        let baseURL = try #require(URL(string: "https://vault.example.com/"))
        let decryptedText = try await keyring.decryptSend(
            accountID: "acct-1",
            send: textResponse,
            vaultBaseURL: baseURL
        )

        #expect(decryptedText.id == "send-text-1")
        #expect(decryptedText.accessID == "access-abc")
        #expect(decryptedText.name == "API Token Handoff")
        #expect(decryptedText.notes == "Internal note")
        #expect(decryptedText.text == "tok_live_1234567890")
        #expect(decryptedText.textHidden == true)
        #expect(decryptedText.hasPassword == true)
        #expect(decryptedText.maxAccessCount == 3)
        #expect(decryptedText.accessCount == 1)
        #expect(decryptedText.hideEmail == true)
        #expect(decryptedText.shareURL == "https://vault.example.com/#/send/access-abc/\(encryptedText.shareKeyBase64URL)")

        // Updating an existing Send reuses its encrypted secret and share URL fragment.
        var updatedDraft = textDraft
        updatedDraft.name = "API Token Handoff (Updated)"
        let reEncrypted = try await keyring.encryptSend(
            accountID: "acct-1",
            draft: updatedDraft,
            existingEncryptedKey: encryptedText.request.key
        )
        defer { reEncrypted.contentKey.erase() }
        #expect(reEncrypted.request.key == encryptedText.request.key)
        #expect(reEncrypted.shareKeyBase64URL == encryptedText.shareKeyBase64URL)
        #expect(reEncrypted.contentKey == encryptedText.contentKey)

        // File Send
        let fileDraft = SendDraft(
            type: .file,
            name: "Quarterly Report",
            fileName: "report-q4.pdf",
            fileLength: 4096,
            deletionDate: deletion
        )
        let encryptedFile = try await keyring.encryptSend(accountID: "acct-1", draft: fileDraft)
        defer { encryptedFile.contentKey.erase() }
        let fileReq = try #require(encryptedFile.request.file)

        let fileResponse = SendResponse(
            id: "send-file-1",
            accessId: "access-file",
            type: .file,
            key: encryptedFile.request.key,
            name: encryptedFile.request.name,
            notes: nil,
            text: nil,
            file: SendFileModel(id: "f-99", fileName: fileReq.fileName, size: "4096", sizeName: "4 KB"),
            revisionDate: now,
            deletionDate: deletion
        )
        let decryptedFile = try await keyring.decryptSend(accountID: "acct-1", send: fileResponse)
        #expect(decryptedFile.type == .file)
        #expect(decryptedFile.name == "Quarterly Report")
        #expect(decryptedFile.fileID == "f-99")
        #expect(decryptedFile.fileName == "report-q4.pdf")
        #expect(decryptedFile.fileSize == "4096")
        #expect(decryptedFile.fileSizeName == "4 KB")
        #expect(decryptedFile.shareURL == nil)
    }

    // MARK: - Synced Attachments Metadata in decryptDetail

    @Test("decryptDetail decodes synced attachment metadata with fileName and encryption key presence")
    func decryptDetailAttachments() async throws {
        let (keyring, userKey) = try await Self.makeUnlockedKeyring()
        defer { userKey.erase() }

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let attKey = try SymmetricCryptoKey.random()
        defer { attKey.erase() }
        let wrappedAttKey = try SymmetricCrypto.encrypt(
            attKey.withCombinedBytes { Data($0) },
            using: userKey
        )

        let payload = CipherPayload(
            secureNote: SecureNoteModel(type: .generic),
            attachments: [
                AttachmentModel(
                    id: "att-1",
                    url: "https://cdn.example.com/att-1",
                    fileName: try SymmetricCrypto.encrypt("passport.pdf", using: userKey),
                    key: wrappedAttKey,
                    size: "2048",
                    sizeName: "2 KB"
                ),
            ]
        )

        let record = CipherRecordInput(
            id: "cipher-att",
            accountID: "acct-1",
            type: .secureNote,
            revisionDate: now,
            encName: try SymmetricCrypto.encrypt("Travel Docs", using: userKey),
            encBlob: try payload.encodedJSON()
        )

        let detail = try await keyring.decryptDetail(accountID: "acct-1", record: record)
        #expect(detail.attachments == [
            PlaintextAttachment(
                id: "att-1",
                fileName: "passport.pdf",
                size: "2048",
                sizeName: "2 KB",
                url: "https://cdn.example.com/att-1",
                hasEncryptionKey: true
            ),
        ])
    }

    // MARK: - Organization Cipher End-to-End (RSA Unwrap -> Encrypt -> Summary -> Detail -> Blind Index)

    @Test("Organization cipher encryptCipher, decryptSummaries, decryptDetail, and computeCipherBlindIndexes work end-to-end")
    func organizationCipherEndToEnd() async throws {
        let (keyring, userKey) = try await Self.makeUnlockedKeyring(accountID: "acct-org")
        let rsaPair = try RSACrypto.generateKeyPair()
        let orgKey = try SymmetricCryptoKey.random()
        defer {
            userKey.erase()
            orgKey.erase()
        }

        var pkcs8 = rsaPair.privateKeyPKCS8.withUnsafeBytes { Data($0) }
        defer { pkcs8.withUnsafeMutableBytes(SecureBytes.erase) }
        let protectedPriv = try SymmetricCrypto.encrypt(pkcs8, using: userKey)
        let encOrgKey = try RSACrypto.encrypt(
            orgKey.withCombinedBytes { Data($0) },
            publicKeySPKI: rsaPair.publicKeySPKI,
            type: .rsa2048_OaepSha1_B64
        )
        try await keyring.installOrganizationKeys(
            accountID: "acct-org",
            protectedPrivateKey: protectedPriv,
            protectedOrgKeys: ["org-shared": encOrgKey]
        )

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let plain = PlaintextCipher(
            id: "org-login-1",
            type: .login,
            name: "Shared AWS Console",
            notes: "Team root break-glass",
            organizationID: "org-shared",
            collectionIDs: ["col-infra"],
            usesPerItemKey: true,
            login: PlaintextLogin(
                username: "devops@company.com",
                password: "shared-org-password",
                totp: "JBSWY3DPEHPK3PXP",
                uris: [PlaintextUri(uri: "https://console.aws.amazon.com/iam")]
            ),
            revisionDate: now
        )

        let encrypted = try await keyring.encryptCipher(
            accountID: "acct-org",
            plaintext: plain,
            generatePerItemKey: true
        )

        let response = CipherResponse(
            id: "org-login-1",
            organizationId: "org-shared",
            type: .login,
            name: encrypted.encName,
            notes: encrypted.encNotes,
            login: encrypted.payload.login,
            collectionIds: encrypted.payload.collectionIds,
            key: encrypted.encCipherKey,
            revisionDate: now
        )
        let record = try CipherRecordInput(accountID: "acct-org", response: response)

        let summaries = try await keyring.decryptSummaries(
            accountID: "acct-org",
            records: [record],
            onMissingKey: .fail
        )
        #expect(summaries.count == 1)
        #expect(summaries[0].name == "Shared AWS Console")
        #expect(summaries[0].subtitle == "devops@company.com")
        #expect(summaries[0].domains == ["console.aws.amazon.com"])
        #expect(summaries[0].hasTOTP == true)
        #expect(summaries[0].organizationID == "org-shared")
        #expect(summaries[0].collectionIDs == ["col-infra"])

        let detail = try await keyring.decryptDetail(accountID: "acct-org", record: record)
        #expect(detail == plain)

        let blindEntries = try await keyring.computeCipherBlindIndexes(
            accountID: "acct-org",
            payload: encrypted.payload,
            encCipherKey: encrypted.encCipherKey,
            organizationID: "org-shared"
        )
        let expectedHost = try await keyring.blindTokens(
            accountID: "acct-org",
            scope: .domain,
            values: ["console.aws.amazon.com"]
        )
        #expect(blindEntries.contains { $0.scope == .domain && $0.tokenHash == expectedHost[0] })
    }

    @Test("encryptCipher reuses existingEncCipherKey and preserves attachments without orphaning them")
    func encryptCipherPreservesExistingKeyAndAttachments() async throws {
        let (keyring, userKey) = try await Self.makeUnlockedKeyring(accountID: "acct-att")

        // 1. Cipher with an existing per-item key and an attachment encrypted under that key.
        let initialPlain = PlaintextCipher(
            id: "c-att",
            type: .login,
            name: "Initial Login",
            login: PlaintextLogin(username: "alice", password: "old-password")
        )
        let initialEncrypted = try await keyring.encryptCipher(
            accountID: "acct-att",
            plaintext: initialPlain,
            generatePerItemKey: true
        )
        let originalEncKey = try #require(initialEncrypted.encCipherKey)
        let rawItemKey = try SymmetricCrypto.decrypt(originalEncKey, using: userKey)
        let itemKey = try SymmetricCryptoKey(combined: rawItemKey)
        let encFileName = try SymmetricCrypto.encrypt("recovery.txt", using: itemKey)
        let existingAttachment = AttachmentModel(
            id: "att-1",
            fileName: encFileName,
            size: "128",
            sizeName: "128 B"
        )

        var updatedPlain = initialPlain
        updatedPlain.name = "Updated Login"
        updatedPlain.login?.password = "new-password"

        let updatedEncrypted = try await keyring.encryptCipher(
            accountID: "acct-att",
            plaintext: updatedPlain,
            generatePerItemKey: true,
            existingEncCipherKey: originalEncKey,
            existingAttachments: [existingAttachment]
        )

        #expect(updatedEncrypted.encCipherKey == originalEncKey)
        #expect(updatedEncrypted.payload.attachments?.count == 1)

        let record = try Self.makeRecord(
            id: "c-att",
            accountID: "acct-att",
            plaintext: updatedPlain,
            encrypted: updatedEncrypted
        )
        let detail = try await keyring.decryptDetail(accountID: "acct-att", record: record)
        #expect(detail.name == "Updated Login")
        #expect(detail.login?.password == "new-password")
        #expect(detail.attachments.map { $0.fileName } == ["recovery.txt"])

        // 2. Legacy user-keyed cipher with attachments must NOT rotate to a per-item key.
        let legacyEncFileName = try SymmetricCrypto.encrypt("legacy.pdf", using: userKey)
        let legacyAttachment = AttachmentModel(
            id: "att-legacy",
            fileName: legacyEncFileName,
            size: "256",
            sizeName: "256 B"
        )
        let legacyUpdated = try await keyring.encryptCipher(
            accountID: "acct-att",
            plaintext: updatedPlain,
            generatePerItemKey: true,
            existingEncCipherKey: nil,
            existingAttachments: [legacyAttachment]
        )
        #expect(legacyUpdated.encCipherKey == nil)
        let legacyRecord = try Self.makeRecord(
            id: "c-legacy",
            accountID: "acct-att",
            plaintext: updatedPlain,
            encrypted: legacyUpdated
        )
        let legacyDetail = try await keyring.decryptDetail(accountID: "acct-att", record: legacyRecord)
        #expect(legacyDetail.attachments.map { $0.fileName } == ["legacy.pdf"])
    }

    @Test("computeCipherBlindIndexes tags .regex URIs with .regexURI sentinel and skips .never URIs")
    func computeCipherBlindIndexesHandlesRegexAndNeverURIs() async throws {
        let (keyring, _) = try await Self.makeUnlockedKeyring(accountID: "acct-regex")
        let plain = PlaintextCipher(
            id: "c-regex",
            type: .login,
            name: "Regex Login",
            login: PlaintextLogin(
                username: "alice",
                password: "pw",
                uris: [
                    PlaintextUri(uri: #"^https://[a-z]+\.corp\.example\.com/login$"#, match: .regex),
                    PlaintextUri(uri: "https://never.example.com", match: .never),
                ]
            )
        )
        let encrypted = try await keyring.encryptCipher(accountID: "acct-regex", plaintext: plain)
        let entries = try await keyring.computeCipherBlindIndexes(
            accountID: "acct-regex",
            payload: encrypted.payload,
            encCipherKey: encrypted.encCipherKey,
            organizationID: nil
        )
        let expectedSentinel = try await keyring.blindTokens(
            accountID: "acct-regex",
            scope: .regexURI,
            values: [BlindIndex.regexSentinelValue]
        )
        #expect(entries.contains { $0.scope == .regexURI && $0.tokenHash == expectedSentinel[0] })
        #expect(!entries.contains { $0.scope == .domain })
    }

    // MARK: - Concurrent Batch Summary Decryption & Lock Race Safety

    @Test("Concurrent decryptSummaries preserves exact order across >= 1,000 mixed org, per-item key, and missing-key records")
    func concurrentDecryptSummariesOrderMultiOrgAndMissingKeyStrategies() async throws {
        let (keyring, userKey) = try await Self.makeUnlockedKeyring(accountID: "acct-concurrent")
        let orgKeyA = try SymmetricCryptoKey.random()
        let orgKeyB = try SymmetricCryptoKey.random()
        let missingOrgKey = try SymmetricCryptoKey.random()
        let wrongKey = try SymmetricCryptoKey.random()
        defer {
            userKey.erase()
            orgKeyA.erase()
            orgKeyB.erase()
            missingOrgKey.erase()
            wrongKey.erase()
        }

        // Install RSA private key + 2 organization keys ("org-a" and "org-b"), leaving "org-missing" uninstalled.
        let keyPair = try RSACrypto.generateKeyPair()
        var pkcs8 = keyPair.privateKeyPKCS8.withUnsafeBytes { Data($0) }
        defer { pkcs8.withUnsafeMutableBytes(SecureBytes.erase) }
        let protectedPrivKey = try SymmetricCrypto.encrypt(pkcs8, using: userKey)
        let encOrgA = try RSACrypto.encrypt(
            orgKeyA.withCombinedBytes { Data($0) },
            publicKeySPKI: keyPair.publicKeySPKI,
            type: .rsa2048_OaepSha256_B64
        )
        let encOrgB = try RSACrypto.encrypt(
            orgKeyB.withCombinedBytes { Data($0) },
            publicKeySPKI: keyPair.publicKeySPKI,
            type: .rsa2048_OaepSha1_B64
        )
        try await keyring.installOrganizationKeys(
            accountID: "acct-concurrent",
            protectedPrivateKey: protectedPrivKey,
            protectedOrgKeys: ["org-a": encOrgA, "org-b": encOrgB]
        )

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let poisonedSecret = try SymmetricCrypto.encrypt("NEVER-DECRYPT-SECRET", using: wrongKey)

        let totalRecords = 1_050
        var records: [CipherRecordInput] = []
        records.reserveCapacity(totalRecords)

        for i in 0..<totalRecords {
            let orgID: String?
            let baseKey: SymmetricCryptoKey
            switch i % 10 {
            case 0, 1, 2:
                orgID = nil
                baseKey = userKey
            case 3, 4, 5:
                orgID = "org-a"
                baseKey = orgKeyA
            case 6, 7, 8:
                orgID = "org-b"
                baseKey = orgKeyB
            default:
                orgID = "org-missing"
                baseKey = missingOrgKey
            }

            let usePerItemKey = (i % 2 == 0)
            let itemKey: SymmetricCryptoKey? = usePerItemKey ? try SymmetricCryptoKey.random() : nil
            defer { itemKey?.erase() }
            let encCipherKey: EncString? = try itemKey.map { key in
                try SymmetricCrypto.encrypt(key.withCombinedBytes { Data($0) }, using: baseKey)
            }
            let effectiveKey = itemKey ?? baseKey

            let payload = CipherPayload(
                login: LoginModel(
                    username: try SymmetricCrypto.encrypt("u\(i)@example.com", using: effectiveKey),
                    password: poisonedSecret,
                    totp: (i % 5 == 0) ? poisonedSecret : nil,
                    uris: [
                        LoginUriModel(
                            uri: try SymmetricCrypto.encrypt("https://s\(i).example.org/login", using: effectiveKey)
                        ),
                    ]
                ),
                collectionIds: orgID.map { ["col-\($0)"] } ?? []
            )

            records.append(
                CipherRecordInput(
                    id: "rec-\(i)",
                    accountID: "acct-concurrent",
                    type: .login,
                    organizationID: orgID,
                    favorite: i % 7 == 0,
                    revisionDate: now,
                    encName: try SymmetricCrypto.encrypt("Item-\(i)", using: effectiveKey),
                    encNotes: poisonedSecret,
                    encBlob: try payload.encodedJSON(),
                    encCipherKey: encCipherKey
                )
            )
        }

        // 1. Placeholder strategy: exact count and exact input order preserved.
        let withPlaceholders = try await keyring.decryptSummaries(
            accountID: "acct-concurrent",
            records: records,
            onMissingKey: .placeholder(name: "[Missing Org]")
        )
        #expect(withPlaceholders.count == totalRecords)
        for i in 0..<totalRecords {
            let summary = withPlaceholders[i]
            #expect(summary.id == "rec-\(i)")
            if i % 10 == 9 {
                #expect(summary.name == "[Missing Org]")
                #expect(summary.organizationID == "org-missing")
                #expect(summary.collectionIDs == ["col-org-missing"])
            } else {
                #expect(summary.name == "Item-\(i)")
                #expect(summary.subtitle == "u\(i)@example.com")
                #expect(summary.iconDomain == "s\(i).example.org")
                #expect(summary.hasTOTP == (i % 5 == 0))
            }
        }

        // 2. Skip strategy: omits only missing-org records while preserving exact relative order.
        let skipped = try await keyring.decryptSummaries(
            accountID: "acct-concurrent",
            records: records,
            onMissingKey: .skip
        )
        let expectedIndices = (0..<totalRecords).filter { $0 % 10 != 9 }
        #expect(skipped.count == expectedIndices.count)
        for (pos, expectedIndex) in expectedIndices.enumerated() {
            #expect(skipped[pos].id == "rec-\(expectedIndex)")
            #expect(skipped[pos].name == "Item-\(expectedIndex)")
        }

        // 3. Fail strategy: throws organizationKeyUnavailable("org-missing").
        await #expect(throws: VaultKeyringError.organizationKeyUnavailable("org-missing")) {
            _ = try await keyring.decryptSummaries(
                accountID: "acct-concurrent",
                records: records,
                onMissingKey: .fail
            )
        }
    }

    @Test("Concurrent lock() racing with large decryptSummaries throws VaultKeyringError.locked cleanly without placeholder garbage")
    func concurrentLockRacingWithDecryptSummaries() async throws {
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        let replacementKey = try SymmetricCryptoKey.random()
        defer {
            userKey.erase()
            replacementKey.erase()
        }

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        var mutableRecords: [CipherRecordInput] = []
        mutableRecords.reserveCapacity(2_500)
        for i in 0..<2_500 {
            let payload = CipherPayload(
                login: LoginModel(
                    username: try SymmetricCrypto.encrypt("race\(i)@example.com", using: userKey),
                    uris: [
                        LoginUriModel(
                            uri: try SymmetricCrypto.encrypt("https://race\(i).example.com", using: userKey)
                        ),
                    ]
                )
            )
            mutableRecords.append(
                CipherRecordInput(
                    id: "race-\(i)",
                    accountID: "acct-race",
                    type: .login,
                    revisionDate: now,
                    encName: try SymmetricCrypto.encrypt("RaceItem-\(i)", using: userKey),
                    encBlob: try payload.encodedJSON()
                )
            )
        }
        let records = mutableRecords

        // Phase A: Race decryptSummaries against lock().
        var observedLockedError = false
        for attempt in 0..<12 {
            try await keyring.unlock(accountID: "acct-race", userKey: userKey)
            let batchTask = Task {
                try await keyring.decryptSummaries(
                    accountID: "acct-race",
                    records: records,
                    onMissingKey: .placeholder(name: "[POISON-PLACEHOLDER]")
                )
            }
            let lockTask = Task {
                if attempt % 2 == 1 {
                    try? await Task.sleep(for: .milliseconds(1))
                } else {
                    await Task.yield()
                }
                await keyring.lock(accountID: "acct-race")
            }

            do {
                let summaries = try await batchTask.value
                // If decryptSummaries finished strictly before lock() executed, every single
                // summary must be intact and NEVER a placeholder from an erased-key race.
                #expect(summaries.count == records.count)
                #expect(summaries.allSatisfy { $0.name != "[POISON-PLACEHOLDER]" })
            } catch let error as VaultKeyringError {
                #expect(error == .locked)
                observedLockedError = true
            }
            _ = await lockTask.value
            if observedLockedError && attempt >= 3 {
                break
            }
        }
        #expect(observedLockedError)

        // Phase B: Race decryptSummaries against lock() + immediate re-unlock (generation change).
        var observedGenerationMismatchLock = false
        for attempt in 0..<12 {
            try await keyring.unlock(accountID: "acct-race", userKey: userKey)
            let batchTask = Task {
                try await keyring.decryptSummaries(
                    accountID: "acct-race",
                    records: records,
                    onMissingKey: .placeholder(name: "[POISON-PLACEHOLDER]")
                )
            }
            let bounceTask = Task {
                if attempt % 2 == 1 {
                    try? await Task.sleep(for: .milliseconds(1))
                } else {
                    await Task.yield()
                }
                await keyring.lock(accountID: "acct-race")
                _ = try? await keyring.unlock(accountID: "acct-race", userKey: replacementKey)
            }

            do {
                let summaries = try await batchTask.value
                #expect(summaries.count == records.count)
                #expect(summaries.allSatisfy { $0.name != "[POISON-PLACEHOLDER]" })
            } catch let error as VaultKeyringError {
                #expect(error == .locked)
                observedGenerationMismatchLock = true
            }
            _ = await bounceTask.value
            if observedGenerationMismatchLock && attempt >= 3 {
                break
            }
        }
        #expect(observedGenerationMismatchLock)
    }
}
