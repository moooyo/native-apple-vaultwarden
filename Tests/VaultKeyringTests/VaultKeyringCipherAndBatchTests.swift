import Foundation
import Testing
import VaultCore
import VaultPrimitives
import VaultStorage
@testable import VaultAutoFillEngine

@Suite("VaultKeyring Ciphers, Summaries, Blind Indexes & Sends")
struct VaultKeyringCipherAndBatchTests {
    // MARK: - Helpers

    private static func makeUnlockedKeyring(accountID: String = "acct-1") async throws -> (VaultKeyring, SymmetricCryptoKey) {
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        try await keyring.unlock(accountID: accountID, userKey: userKey)
        return (keyring, userKey)
    }

    private static func makeCipher(
        id: String,
        plaintext: PlaintextCipher,
        request: CipherRequest,
        attachments: [AttachmentModel]? = nil,
        revisionDate: Date = Date(timeIntervalSince1970: 1_700_000_000)
    ) -> CipherResponse {
        CipherResponse(
            id: id,
            request: request,
            attachments: attachments,
            revision: plaintext.revision ?? RevisionTimestamp(date: revisionDate),
            creationDate: plaintext.creationDate,
            deletedDate: plaintext.deletedDate,
            archivedDate: plaintext.archivedDate
        )
    }

    // MARK: - Full Encrypt / DecryptDetail Round-Trip for All 5 Cipher Types

    @Test("encryptCipher and decryptDetail round-trip for all 5 cipher types")
    func roundTripAllFiveCipherTypes() async throws {
        let (keyring, userKey) = try await Self.makeUnlockedKeyring()
        defer { userKey.erase() }

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let nowRev = RevisionTimestamp(date: now)
        let earlier = Date(timeIntervalSince1970: 1_690_000_000)

        // 1. Login (with URIs + checksum verification, FIDO2 passkey, password history, custom fields, per-item key)
        let loginPlain = PlaintextCipher(
            id: "cipher-login",
            body: .login(PlaintextLogin(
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
            )),
            name: "GitHub",
            notes: "Work account notes",
            folderID: "folder-dev",
            favorite: true,
            reprompt: 1,
            usesPerItemKey: true,
            fields: [
                PlaintextField(type: .text, name: "Recovery Email", value: "backup@example.com"),
                PlaintextField(type: .hidden, name: "PIN", value: "9876"),
                PlaintextField(type: .boolean, name: "SSO", value: "true"),
                PlaintextField(type: .linked, name: "Linked User", value: nil, linkedID: 100),
            ],
            passwordHistory: [
                PlaintextPasswordHistory(password: "old-pass-1", lastUsedDate: earlier),
            ],
            revision: nowRev,
            creationDate: earlier
        )

        let loginReq = try await keyring.encryptCipher(
            accountID: "acct-1",
            plaintext: loginPlain,
            generatePerItemKey: true
        )
        #expect(loginReq.key != nil)

        // Verify URI checksum was computed and encrypted with the per-item key.
        let unwrappedKey = try await keyring.unwrapCipherKey(loginReq.key!, accountID: "acct-1")
        defer { unwrappedKey.erase() }
        let encChecksum = try #require(loginReq.login?.uris?.first?.uriChecksum)
        let decryptedChecksum = try SymmetricCrypto.decryptString(encChecksum, using: unwrappedKey)
        #expect(decryptedChecksum == LoginURIChecksum.encoded("https://github.com/login"))

        let loginCipher = Self.makeCipher(id: "cipher-login", plaintext: loginPlain, request: loginReq, revisionDate: now)
        let loginRoundTrip = try await keyring.decryptDetail(accountID: "acct-1", cipher: loginCipher)
        #expect(loginRoundTrip == loginPlain)

        // 2. Secure Note (without per-item key)
        let notePlain = PlaintextCipher(
            id: "cipher-note",
            body: .secureNote(PlaintextSecureNote(type: .generic)),
            name: "Recovery Codes",
            notes: "1111-2222\n3333-4444",
            usesPerItemKey: false,
            revision: nowRev
        )
        let noteReq = try await keyring.encryptCipher(
            accountID: "acct-1",
            plaintext: notePlain,
            generatePerItemKey: false
        )
        #expect(noteReq.key == nil)
        let noteCipher = Self.makeCipher(id: "cipher-note", plaintext: notePlain, request: noteReq, revisionDate: now)
        #expect(try await keyring.decryptDetail(accountID: "acct-1", cipher: noteCipher) == notePlain)

        // 3. Payment Card
        let cardPlain = PlaintextCipher(
            id: "cipher-card",
            body: .card(PlaintextCard(
                cardholderName: "Jane Doe",
                brand: "Visa",
                number: "4111 1111 1111 4242",
                expMonth: "12",
                expYear: "2030",
                code: "789"
            )),
            name: "Corporate Card",
            notes: "Travel expenses only",
            usesPerItemKey: true,
            revision: nowRev
        )
        let cardReq = try await keyring.encryptCipher(accountID: "acct-1", plaintext: cardPlain)
        let cardCipher = Self.makeCipher(id: "cipher-card", plaintext: cardPlain, request: cardReq, revisionDate: now)
        #expect(try await keyring.decryptDetail(accountID: "acct-1", cipher: cardCipher) == cardPlain)

        // 4. Identity (all 18 fields)
        let identityPlain = PlaintextCipher(
            id: "cipher-identity",
            body: .identity(PlaintextIdentity(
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
            )),
            name: "Personal Profile",
            usesPerItemKey: true,
            revision: nowRev
        )
        let identityReq = try await keyring.encryptCipher(accountID: "acct-1", plaintext: identityPlain)
        let identityCipher = Self.makeCipher(id: "cipher-identity", plaintext: identityPlain, request: identityReq, revisionDate: now)
        #expect(try await keyring.decryptDetail(accountID: "acct-1", cipher: identityCipher) == identityPlain)

        // 5. SSH Key
        let sshPlain = PlaintextCipher(
            id: "cipher-ssh",
            body: .sshKey(PlaintextSshKey(
                privateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n-----END OPENSSH PRIVATE KEY-----",
                publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey user@host",
                keyFingerprint: "SHA256:abcdef1234567890"
            )),
            name: "Production Bastion",
            notes: "Rotated Q4",
            usesPerItemKey: true,
            revision: nowRev
        )
        let sshReq = try await keyring.encryptCipher(accountID: "acct-1", plaintext: sshPlain)
        let sshCipher = Self.makeCipher(id: "cipher-ssh", plaintext: sshPlain, request: sshReq, revisionDate: now)
        #expect(try await keyring.decryptDetail(accountID: "acct-1", cipher: sshCipher) == sshPlain)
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
        let loginRec = CipherResponse(
            id: "rec-login",
            folderId: "f-1",
            type: .login,
            name: try SymmetricCrypto.encrypt("GitHub", using: userKey),
            notes: poisoned,
            favorite: true,
            reprompt: 1,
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
            revisionDate: now
        )

        // 2. Card with poisoned CVV and notes
        let cardRec = CipherResponse(
            id: "rec-card",
            type: .card,
            name: try SymmetricCrypto.encrypt("Personal Visa", using: userKey),
            notes: poisoned,
            card: CardModel(
                cardholderName: try SymmetricCrypto.encrypt("Alice", using: userKey),
                brand: try SymmetricCrypto.encrypt("Visa", using: userKey),
                number: try SymmetricCrypto.encrypt("4111-1111-1111-4242", using: userKey),
                expMonth: poisoned,
                expYear: poisoned,
                code: poisoned
            ),
            revisionDate: now
        )

        // 3. Identity with poisoned SSN, passport, license; email present
        let identityEmailRec = CipherResponse(
            id: "rec-id-email",
            type: .identity,
            name: try SymmetricCrypto.encrypt("Work Identity", using: userKey),
            notes: poisoned,
            identity: IdentityModel(
                firstName: poisoned,
                lastName: poisoned,
                email: try SymmetricCrypto.encrypt("alice@corp.io", using: userKey),
                ssn: poisoned,
                passportNumber: poisoned,
                licenseNumber: poisoned
            ),
            revisionDate: now
        )

        // 4. Identity with no email -> falls back to full name, poisoned SSN
        let identityNameRec = CipherResponse(
            id: "rec-id-name",
            type: .identity,
            name: try SymmetricCrypto.encrypt("Home Identity", using: userKey),
            notes: poisoned,
            identity: IdentityModel(
                firstName: try SymmetricCrypto.encrypt("Grace", using: userKey),
                lastName: try SymmetricCrypto.encrypt("Hopper", using: userKey),
                ssn: poisoned
            ),
            revisionDate: now
        )

        // 5. Secure note with poisoned notes
        let noteRec = CipherResponse(
            id: "rec-note",
            type: .secureNote,
            name: try SymmetricCrypto.encrypt("Top Secret Note", using: userKey),
            notes: poisoned,
            secureNote: SecureNoteModel(type: .generic),
            revisionDate: now
        )

        // 6. SSH key with poisoned privateKey
        let sshRec = CipherResponse(
            id: "rec-ssh",
            type: .sshKey,
            name: try SymmetricCrypto.encrypt("Build Server SSH", using: userKey),
            notes: poisoned,
            sshKey: SshKeyModel(
                privateKey: poisoned,
                publicKey: poisoned,
                keyFingerprint: try SymmetricCrypto.encrypt("SHA256:xyz987", using: userKey)
            ),
            revisionDate: now
        )

        let summaries = try await keyring.decryptSummaries(
            accountID: "acct-1",
            ciphers: [loginRec, cardRec, identityEmailRec, identityNameRec, noteRec, sshRec],
            onMissingKey: .fail
        )
        #expect(summaries.count == 6)

        // Login summary assertions
        #expect(summaries[0].name == "GitHub")
        #expect(summaries[0].subtitle == "alice@example.com")
        #expect(summaries[0].domains == ["app.github.com", "gist.github.com"])
        #expect(summaries[0].hasTOTP == true)
        #expect(summaries[0].hasPasskey == true)
        #expect(summaries[0].hasAttachments == true)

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
            _ = try await keyring.decryptDetail(accountID: "acct-1", cipher: loginRec)
        }
        await #expect(throws: VaultKeyringError.decryptionFailed) {
            _ = try await keyring.decryptDetail(accountID: "acct-1", cipher: sshRec)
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

        var ciphers: [CipherResponse] = []
        ciphers.reserveCapacity(1_000)

        for i in 0..<1_000 {
            let itemKey = try SymmetricCryptoKey.random()
            defer { itemKey.erase() }
            let encCipherKey = try itemKey.withLiveCombinedSpan { try SymmetricCrypto.encrypt($0, using: userKey) }

            ciphers.append(
                CipherResponse(
                    id: "item-\(i)",
                    type: .login,
                    name: try SymmetricCrypto.encrypt("Service #\(i)", using: itemKey),
                    notes: poisonedNotes,
                    favorite: i % 10 == 0,
                    login: LoginModel(
                        username: try SymmetricCrypto.encrypt("user\(i)@example.com", using: itemKey),
                        password: poisonedPassword,
                        totp: (i % 3 == 0) ? poisonedTotp : nil,
                        uris: [
                            LoginUriModel(
                                uri: try SymmetricCrypto.encrypt("https://app\(i).service.example.com/login", using: itemKey)
                            ),
                        ]
                    ),
                    key: encCipherKey,
                    revisionDate: now
                )
            )
        }

        let clock = ContinuousClock()
        let start = clock.now
        let summaries = try await keyring.decryptSummaries(
            accountID: "acct-1",
            ciphers: ciphers,
            onMissingKey: .fail
        )
        let elapsed = start.duration(to: clock.now)

        #expect(summaries.count == 1_000)
        #expect(summaries[0].name == "Service #0")
        #expect(summaries[0].subtitle == "user0@example.com")
        #expect(summaries[0].domains == ["app0.service.example.com"])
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

    // MARK: - Synced Attachments Metadata in decryptDetail

    @Test("decryptDetail decodes synced attachment metadata with fileName and encryption key presence")
    func decryptDetailAttachments() async throws {
        let (keyring, userKey) = try await Self.makeUnlockedKeyring()
        defer { userKey.erase() }

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let attKey = try SymmetricCryptoKey.random()
        defer { attKey.erase() }
        let wrappedAttKey = try attKey.withLiveCombinedSpan { try SymmetricCrypto.encrypt($0, using: userKey) }

        let cipher = CipherResponse(
            id: "cipher-att",
            type: .secureNote,
            name: try SymmetricCrypto.encrypt("Travel Docs", using: userKey),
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
            ],
            revisionDate: now
        )

        let detail = try await keyring.decryptDetail(accountID: "acct-1", cipher: cipher)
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

    @Test("encryptCipher reuses existingEncCipherKey and preserves attachments without orphaning them")
    func encryptCipherPreservesExistingKeyAndAttachments() async throws {
        let (keyring, userKey) = try await Self.makeUnlockedKeyring(accountID: "acct-att")

        // 1. Cipher with an existing per-item key and an attachment encrypted under that key.
        let initialPlain = PlaintextCipher(
            id: "c-att",
            body: .login(PlaintextLogin(username: "alice", password: "old-password")),
            name: "Initial Login"
        )
        let initialRequest = try await keyring.encryptCipher(
            accountID: "acct-att",
            plaintext: initialPlain,
            generatePerItemKey: true
        )
        let originalEncKey = try #require(initialRequest.key)
        let rawBox = try SymmetricCrypto.decryptToSecretBox(originalEncKey, using: userKey)
        let itemKey = try SymmetricCryptoKey(combined: rawBox)
        defer { itemKey.erase() }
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

        let updatedRequest = try await keyring.encryptCipher(
            accountID: "acct-att",
            plaintext: updatedPlain,
            generatePerItemKey: true,
            existingEncCipherKey: originalEncKey,
            existingAttachments: [existingAttachment]
        )

        #expect(updatedRequest.key == originalEncKey)

        let cipher = Self.makeCipher(
            id: "c-att",
            plaintext: updatedPlain,
            request: updatedRequest,
            attachments: [existingAttachment]
        )
        let detail = try await keyring.decryptDetail(accountID: "acct-att", cipher: cipher)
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
        #expect(legacyUpdated.key == nil)
        let legacyCipher = Self.makeCipher(
            id: "c-legacy",
            plaintext: updatedPlain,
            request: legacyUpdated,
            attachments: [legacyAttachment]
        )
        let legacyDetail = try await keyring.decryptDetail(accountID: "acct-att", cipher: legacyCipher)
        #expect(legacyDetail.attachments.map { $0.fileName } == ["legacy.pdf"])
    }

    // MARK: - Concurrent Batch Summary Decryption & Lock Race Safety

    @Test("Concurrent decryptSummaries preserves exact order across >= 1,000 mixed personal & per-item key records")
    func concurrentDecryptSummariesOrderPersonalAndPerItemKey() async throws {
        let (keyring, userKey) = try await Self.makeUnlockedKeyring(accountID: "acct-concurrent")
        let wrongKey = try SymmetricCryptoKey.random()
        defer {
            userKey.erase()
            wrongKey.erase()
        }

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let poisonedSecret = try SymmetricCrypto.encrypt("NEVER-DECRYPT-SECRET", using: wrongKey)

        let totalRecords = 1_050
        var ciphers: [CipherResponse] = []
        ciphers.reserveCapacity(totalRecords)

        for i in 0..<totalRecords {
            let usePerItemKey = (i % 2 == 0)
            let itemKey: SymmetricCryptoKey? = usePerItemKey ? try SymmetricCryptoKey.random() : nil
            defer { itemKey?.erase() }
            let encCipherKey: EncString? = try itemKey.map { key in
                try key.withLiveCombinedSpan { try SymmetricCrypto.encrypt($0, using: userKey) }
            }
            let effectiveKey = itemKey ?? userKey

            ciphers.append(
                CipherResponse(
                    id: "rec-\(i)",
                    type: .login,
                    name: try SymmetricCrypto.encrypt("Item-\(i)", using: effectiveKey),
                    notes: poisonedSecret,
                    favorite: i % 7 == 0,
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
                    key: encCipherKey,
                    revisionDate: now
                )
            )
        }

        let summaries = try await keyring.decryptSummaries(
            accountID: "acct-concurrent",
            ciphers: ciphers,
            onMissingKey: .fail
        )
        #expect(summaries.count == totalRecords)
        for i in 0..<totalRecords {
            let summary = summaries[i]
            #expect(summary.id == "rec-\(i)")
            #expect(summary.name == "Item-\(i)")
            #expect(summary.subtitle == "u\(i)@example.com")
            #expect(summary.domains == ["s\(i).example.org"])
            #expect(summary.hasTOTP == (i % 5 == 0))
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
        var mutableCiphers: [CipherResponse] = []
        mutableCiphers.reserveCapacity(2_500)
        for i in 0..<2_500 {
            mutableCiphers.append(
                CipherResponse(
                    id: "race-\(i)",
                    type: .login,
                    name: try SymmetricCrypto.encrypt("RaceItem-\(i)", using: userKey),
                    login: LoginModel(
                        username: try SymmetricCrypto.encrypt("race\(i)@example.com", using: userKey),
                        uris: [
                            LoginUriModel(
                                uri: try SymmetricCrypto.encrypt("https://race\(i).example.com", using: userKey)
                            ),
                        ]
                    ),
                    revisionDate: now
                )
            )
        }
        let ciphers = mutableCiphers

        // Phase A: Race decryptSummaries against lock().
        var observedLockedError = false
        for attempt in 0..<12 {
            try await keyring.unlock(accountID: "acct-race", userKey: userKey)
            let batchTask = Task {
                try await keyring.decryptSummaries(
                    accountID: "acct-race",
                    ciphers: ciphers,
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
                #expect(summaries.count == ciphers.count)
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
                    ciphers: ciphers,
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
                #expect(summaries.count == ciphers.count)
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

    @Test("decryptIdentityProjections validates TOTP URIs/seeds and standard Base64/Base64URL FIDO2 PKCS#8 keys directly over zeroized UTF-8 bytes")
    func decryptIdentityProjectionsByteLevelSecretValidation() async throws {
        let (keyring, userKey) = try await Self.makeUnlockedKeyring(accountID: "acct-zero-secret")
        defer { userKey.erase() }

        let keyURL = try CredentialKey.generate(algorithm: .es256)
        let keyStdB64 = try CredentialKey.generate(algorithm: .es256)
        let pkcs8Base64URL = Base64URL.encode(keyURL.pkcs8Representation)
        let pkcs8StdBase64 = keyStdB64.pkcs8Representation.base64EncodedString()

        let validLogin = PlaintextCipher(
            id: "c-valid-proj",
            body: .login(PlaintextLogin(
                username: "alice@example.com",
                password: "pw",
                totp: "  otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&digits=6&period=30  ",
                uris: [PlaintextUri(uri: "https://example.com")],
                passkeys: [
                    PlaintextPasskey(
                        credentialID: Base64URL.encode(Data([1, 2, 3, 4])),
                        keyValue: "  \(pkcs8Base64URL)\n",
                        rpID: "example.com",
                        userHandle: Base64URL.encode(Data("u1".utf8)),
                        userName: "alice",
                        discoverable: "true"
                    ),
                    PlaintextPasskey(
                        credentialID: Base64URL.encode(Data([5, 6, 7, 8])),
                        keyValue: "  \(pkcs8StdBase64)  ",
                        rpID: "example.com",
                        userHandle: Base64URL.encode(Data("u2".utf8)),
                        userName: "alice-std",
                        discoverable: "true"
                    ),
                    PlaintextPasskey(
                        credentialID: Base64URL.encode(Data([9, 10, 11, 12])),
                        keyValue: "not-a-valid-pkcs8-key!!!",
                        rpID: "example.com",
                        userHandle: Base64URL.encode(Data("u3".utf8)),
                        userName: "alice-bad",
                        discoverable: "true"
                    ),
                ]
            )),
            name: "Valid Projection"
        )
        let invalidTOTPLogin = PlaintextCipher(
            id: "c-invalid-totp",
            body: .login(PlaintextLogin(
                username: "bob@example.com",
                password: "",
                totp: "otpauth://totp/Broken?secret=INVALID0189&digits=99",
                uris: [PlaintextUri(uri: "https://broken.example.com")]
            )),
            name: "Invalid TOTP"
        )

        let reqValid = try await keyring.encryptCipher(accountID: "acct-zero-secret", plaintext: validLogin)
        let reqInvalid = try await keyring.encryptCipher(accountID: "acct-zero-secret", plaintext: invalidTOTPLogin)

        let cipherValid = Self.makeCipher(id: "c-valid-proj", plaintext: validLogin, request: reqValid)
        let cipherInvalid = Self.makeCipher(id: "c-invalid-totp", plaintext: invalidTOTPLogin, request: reqInvalid)

        let projections = try await keyring.decryptIdentityProjections(
            accountID: "acct-zero-secret",
            ciphers: [cipherValid, cipherInvalid]
        )
        #expect(projections.count == 2)

        let pValid = try #require(projections.first { $0.cipherID == "c-valid-proj" })
        #expect(pValid.hasPassword == true)
        #expect(pValid.hasValidTOTP == true)
        #expect(pValid.passkeys.map(\.hasValidPrivateKey) == [true, true, false])

        let pInvalid = try #require(projections.first { $0.cipherID == "c-invalid-totp" })
        #expect(pInvalid.hasPassword == false)
        #expect(pInvalid.hasValidTOTP == false)
    }

    @Test("Single-pass decryptVaultProjections produces consistent summaries, search docs, identity projections, and precomputed SQLite display_index across all 5 cipher types")
    func singlePassVaultProjectionsParityAndPrecomputedSnapshot() async throws {
        let (keyring, userKey) = try await Self.makeUnlockedKeyring(accountID: "acct-single-pass")
        defer { userKey.erase() }

        let p256Key = try CredentialKey.generate(algorithm: .es256)
        let pkcs8B64URL = Base64URL.encode(p256Key.pkcs8Representation)
        let credID = Base64URL.encode(Data([0xAA, 0xBB, 0xCC, 0xDD]))

        let login = PlaintextCipher(
            body: .login(PlaintextLogin(
                username: "alice@example.com",
                password: "super-secret-password",
                totp: "JBSWY3DPEHPK3PXP",
                uris: [PlaintextUri(uri: "https://github.com/login", match: .domain)],
                passkeys: [
                    PlaintextPasskey(
                        credentialID: credID,
                        keyType: "public-key",
                        keyAlgorithm: "ECDSA",
                        keyCurve: "P-256",
                        keyValue: pkcs8B64URL,
                        rpID: "github.com",
                        rpName: "GitHub",
                        userHandle: Data([0x01, 0x02]).base64EncodedString(),
                        userName: "alice@example.com",
                        userDisplayName: "Alice",
                        counter: "0",
                        discoverable: "true"
                    ),
                ]
            )),
            name: "GitHub",
            notes: "Work account",
            favorite: true
        )
        let card = PlaintextCipher(
            body: .card(PlaintextCard(cardholderName: "Alice Doe", brand: "Visa", number: "4111-1111-1111-4242", code: "123")),
            name: "Corporate Card"
        )
        let identity = PlaintextCipher(
            body: .identity(PlaintextIdentity(firstName: "Alice", lastName: "Doe", company: "Acme", email: "alice@acme.test", ssn: "123-45-6789")),
            name: "Personal ID"
        )
        let note = PlaintextCipher(
            body: .secureNote(PlaintextSecureNote(type: .generic)),
            name: "Recovery Note",
            notes: "Reprompted note",
            reprompt: 1
        )
        let ssh = PlaintextCipher(
            body: .sshKey(PlaintextSshKey(
                privateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n-----END OPENSSH PRIVATE KEY-----",
                publicKey: "ssh-ed25519 AAAA alice@prod",
                keyFingerprint: "SHA256:abcdef"
            )),
            name: "Prod SSH"
        )

        let pairs: [(String, PlaintextCipher)] = [
            ("c-login", login),
            ("c-card", card),
            ("c-identity", identity),
            ("c-note", note),
            ("c-ssh", ssh),
        ]
        var cipherResponses: [CipherResponse] = []
        for (id, plain) in pairs {
            let req = try await keyring.encryptCipher(accountID: "acct-single-pass", plaintext: plain)
            cipherResponses.append(Self.makeCipher(id: id, plaintext: plain, request: req))
        }

        let unified = try await keyring.decryptVaultProjections(
            accountID: "acct-single-pass",
            ciphers: cipherResponses,
            scope: .all,
            onMissingKey: .placeholder()
        )

        #expect(unified.summaries.count == 5)
        #expect(unified.searchDocuments.count == 5)
        #expect(unified.searchDocuments["c-note"]?.searchTerms.isEmpty == true) // reprompt != 0 notes excluded
        #expect(unified.searchDocuments["c-ssh"]?.searchTerms.contains("alice@prod") == true)
        #expect(unified.identityProjections.count == 1)
        #expect(unified.identityProjections[0].hasPassword == true)
        #expect(unified.identityProjections[0].hasValidTOTP == true)
        #expect(unified.identityProjections[0].passkeys.first?.hasValidPrivateKey == true)
        // SSH keys are excluded from AutoFill display inputs
        #expect(Set(unified.autoFillDisplays.keys) == Set(["c-login", "c-card", "c-identity", "c-note"]))

        // Verify precomputed SQLite display_index matches fallback decryptDetail path field-for-field
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-single-pass-idx-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let storePre = try VaultSQLiteStore(rootDirectory: tmpDir.appendingPathComponent("pre", isDirectory: true))
        let storeFallback = try VaultSQLiteStore(rootDirectory: tmpDir.appendingPathComponent("fallback", isDirectory: true))

        try await AutoFillDisplayIndex.publishAll(
            accountID: "acct-single-pass",
            ciphers: cipherResponses,
            precomputedDisplays: unified.autoFillDisplays,
            store: storePre,
            keyring: keyring
        )
        try await AutoFillDisplayIndex.publishAll(
            accountID: "acct-single-pass",
            ciphers: cipherResponses,
            store: storeFallback,
            keyring: keyring
        )

        let keys = try await AutoFillDisplayIndex.deriveKeys(accountID: "acct-single-pass", keyring: keyring)
        let rowsPre = try await storePre.allDisplayIndexRows(accountID: "acct-single-pass")
            .compactMap { AutoFillDisplayIndex.open(row: $0, accountID: "acct-single-pass", keys: keys) }
            .sorted { $0.id < $1.id }
        let rowsFallback = try await storeFallback.allDisplayIndexRows(accountID: "acct-single-pass")
            .compactMap { AutoFillDisplayIndex.open(row: $0, accountID: "acct-single-pass", keys: keys) }
            .sorted { $0.id < $1.id }
        #expect(rowsPre == rowsFallback)
        await storePre.closeConnection()
        await storeFallback.closeConnection()
    }
}
