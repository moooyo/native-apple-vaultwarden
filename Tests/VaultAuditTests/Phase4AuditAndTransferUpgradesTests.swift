import Foundation
import Testing
import VaultAutoFillEngine
import VaultPrimitives
@testable import VaultCore

@Suite("Phase 4 Track 4.2B: Generator, Audit, HIBP & Transfer Upgrades")
struct Phase4AuditAndTransferUpgradesTests {

    // MARK: - 1. Generator Entropy, Bias Clamping & RFC 4226 HOTP

    @Test("PasswordGenerator computes 8-symbol entropy accurately and uses unified 28/40/55/75 thresholds")
    func passwordGeneratorSymbolEntropyAndThresholds() {
        #expect(PasswordGenerator.symbolCharacters.count == 8)

        let mixed = "Abcd1234!@#$" // 12 chars: 26 + 26 + 10 + 8 = 70
        let expectedBits = 12.0 * log2(70.0)
        #expect(abs(PasswordGenerator.entropyBits(for: mixed) - expectedBits) < 1e-9)

        let symbolOnly = "!@#$%^&*" // 8 chars: pool = 8 -> 24 bits
        #expect(abs(PasswordGenerator.entropyBits(for: symbolOnly) - 24.0) < 1e-9)

        // Unified thresholds: 28 / 40 / 55 / 75
        #expect(PasswordGenerator.strengthLevel(forEntropyBits: 27.9) == .veryWeak)
        #expect(PasswordGenerator.strengthLevel(forEntropyBits: 28.0) == .weak)
        #expect(PasswordGenerator.strengthLevel(forEntropyBits: 39.9) == .weak)
        #expect(PasswordGenerator.strengthLevel(forEntropyBits: 40.0) == .fair)
        #expect(PasswordGenerator.strengthLevel(forEntropyBits: 54.9) == .fair)
        #expect(PasswordGenerator.strengthLevel(forEntropyBits: 55.0) == .strong)
        #expect(PasswordGenerator.strengthLevel(forEntropyBits: 74.9) == .strong)
        #expect(PasswordGenerator.strengthLevel(forEntropyBits: 75.0) == .veryStrong)
    }

    @Test("PasswordGenerator clamps minDigits + minSymbols when equal to length so enabled letter classes are preserved")
    func passwordGeneratorClampsMinimumsToPreserveLetters() throws {
        let options = PasswordOptions(
            length: 6,
            includeLowercase: true,
            includeUppercase: true,
            includeDigits: true,
            includeSymbols: true,
            minDigits: 3,
            minSymbols: 3,
            avoidAmbiguous: false
        )

        for _ in 0..<25 {
            let password = try PasswordGenerator.generate(options: options)
            #expect(password.count == 6)
            #expect(password.contains(where: { $0 >= "a" && $0 <= "z" }))
            #expect(password.contains(where: { $0 >= "A" && $0 <= "Z" }))
            #expect(password.contains(where: { $0 >= "0" && $0 <= "9" }))
            #expect(password.contains(where: { PasswordGenerator.symbolCharacters.contains($0) }))
        }
    }

    @Test("TOTP supports RFC 4226 HOTP generation and otpauth://hotp URI parsing")
    func rfc4226HOTPVectorsAndParsing() throws {
        // RFC 4226 Appendix D test vectors for ASCII secret "12345678901234567890"
        let secret = Data("12345678901234567890".utf8)
        let expected: [String] = [
            "755224",
            "287082",
            "359152",
            "969429",
            "338314",
            "254676",
            "287922",
            "162583",
            "399871",
            "520489",
        ]

        for (index, code) in expected.enumerated() {
            #expect(
                TOTP.generateHOTP(
                    secret: secret,
                    counter: UInt64(index),
                    digits: 6,
                    algorithm: .sha1
                ) == code
            )
        }

        // Parse otpauth://hotp URI
        let uri = "otpauth://hotp/Acme:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=4&digits=6&algorithm=SHA1&issuer=Acme"
        let config = try TOTP.parse(uri)
        #expect(config.type == .hotp)
        #expect(config.isHOTP == true)
        #expect(config.counter == 4)
        #expect(config.digits == 6)
        #expect(config.algorithm == .sha1)
        #expect(config.issuer == "Acme")
        #expect(config.accountName == "alice@example.com")
        #expect(TOTP.code(for: config) == "338314")
        #expect(TOTP.generateHOTP(for: config, counter: 9) == "520489")

        // Invalid counter parameter fails cleanly
        #expect(throws: TOTPError.invalidParameter("counter")) {
            _ = try TOTP.parse("otpauth://hotp/Test?secret=GEZDGNBVGY3TQOJQ&counter=-5")
        }
    }

    // MARK: - 2. Audit Upgrades: Dictionary Combinatorics, 2FA, Expiring Cards & HIBP

    @Test("PasswordStrengthEvaluator penalizes dictionary+year, compound dictionary, leetspeak, and AZERTY/numpad walks")
    func passwordStrengthDictionaryAndCombinatorics() {
        let weakCandidates = [
            "Liverpool2026!",
            "Summer2025!",
            "CorrectHorse99!",
            "L1v3rp00l2026!",
            "C0rr3ctH0rs399!",
            "azertyuiop12",
            "741852963!",
        ]

        for candidate in weakCandidates {
            let evaluation = PasswordStrengthEvaluator.evaluate(password: candidate)
            #expect(evaluation.isWeak, "Expected '\(candidate)' to be flagged as weak")
            #expect(
                evaluation.reasons.contains(.commonPattern),
                "Expected '\(candidate)' to include .commonPattern"
            )
            #expect(
                evaluation.estimatedEntropyBits < 45.0,
                "Expected realistic capped entropy for '\(candidate)', got \(evaluation.estimatedEntropyBits)"
            )
            #expect(
                evaluation.score <= 1,
                "Expected score <= 1 for '\(candidate)', got \(evaluation.score)"
            )
        }

        // Genuine random passwords and multi-word diceware passphrases remain strong
        let strongRandom = PasswordStrengthEvaluator.evaluate(password: "G7#kL9$mN2@pQ4!rV8&z")
        #expect(!strongRandom.isWeak)
        #expect(strongRandom.score == 4)

        let strongDiceware = PasswordStrengthEvaluator.evaluate(password: "cobalt-river-lantern-velvet")
        #expect(!strongDiceware.isWeak)
        #expect(strongDiceware.score >= 3)
    }

    @Test("VaultHealthAnalyzer detects standalone missingTwoFactorItems and expiringCardItems")
    func analyzerMissingTwoFactorAndExpiringCards() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("vault-phase4-audit-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("vault.sqlite"),
            passphrase: Data(repeating: 0x3C, count: 32),
            mode: .readWrite
        )
        let keyring = VaultKeyring()
        let accountID = "acct-phase4-audit"
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        try await keyring.unlock(accountID: accountID, userKey: userKey)
        try await db.upsertAccount(
            AccountRow(id: accountID, email: "audit@example.com", serverURL: "https://vault.example.com")
        )

        func insert(_ plaintext: PlaintextCipher, archivedDate: String? = nil, deletedDate: String? = nil) async throws {
            let encrypted = try await keyring.encryptCipher(
                accountID: accountID,
                plaintext: plaintext,
                generatePerItemKey: true
            )
            let row = CipherRow(
                id: plaintext.id ?? UUID().uuidString,
                accountID: accountID,
                type: plaintext.type.rawValue,
                revisionDate: "2026-12-01T00:00:00.000Z",
                creationDate: "2026-11-01T00:00:00.000Z",
                deletedDate: deletedDate,
                archivedDate: archivedDate,
                encName: encrypted.encName.stringValue,
                encNotes: encrypted.encNotes?.stringValue,
                encBlob: try encrypted.payload.encodedJSON(),
                encCipherKey: encrypted.encCipherKey?.stringValue
            )
            try await db.upsertCiphers([row])
        }

        // Reference date: 2026-12-13T12:00:00Z
        let refDate = try #require(BitwardenJSON.parseISO8601Date("2026-12-13T12:00:00.000Z"))

        // 1. HTTPS login without TOTP or Passkey -> FLAGGED in missingTwoFactorItems
        try await insert(
            PlaintextCipher(
                id: "login-no-2fa",
                type: .login,
                name: "Unprotected SaaS",
                login: PlaintextLogin(
                    username: "alice@example.com",
                    password: "G7#kL9$mN2@pQ4!rV8&z",
                    uris: [PlaintextUri(uri: "https://saas.example.com/login")]
                )
            )
        )

        // 2. HTTPS login WITH TOTP -> NOT flagged
        try await insert(
            PlaintextCipher(
                id: "login-with-totp",
                type: .login,
                name: "TOTP SaaS",
                login: PlaintextLogin(
                    username: "alice@example.com",
                    password: "K9#vM2$pQ7!xL4@nR8&w",
                    totp: "JBSWY3DPEHPK3PXP",
                    uris: [PlaintextUri(uri: "https://totp.example.com")]
                )
            )
        )

        // 3. HTTPS login WITH Passkey -> NOT flagged
        try await insert(
            PlaintextCipher(
                id: "login-with-passkey",
                type: .login,
                name: "Passkey SaaS",
                login: PlaintextLogin(
                    username: "alice@example.com",
                    password: "Q4!wE8@rT2#yU6$iO9%p",
                    uris: [PlaintextUri(uri: "https://passkey.example.com")],
                    passkeys: [
                        PlaintextPasskey(
                            credentialID: "cred-1",
                            rpID: "passkey.example.com",
                            userName: "alice"
                        ),
                    ]
                )
            )
        )

        // 4. Localhost HTTPS login without 2FA -> NOT flagged
        try await insert(
            PlaintextCipher(
                id: "login-localhost",
                type: .login,
                name: "Local Dev",
                login: PlaintextLogin(
                    username: "dev",
                    password: "M3#nB7$vC2!xZ8@lK5%j",
                    uris: [PlaintextUri(uri: "https://localhost:8443")]
                )
            )
        )

        // 5. Already expired card (11/2026) -> FLAGGED (isExpired == true)
        try await insert(
            PlaintextCipher(
                id: "card-expired",
                type: .card,
                name: "Expired Visa",
                card: PlaintextCard(brand: "Visa", number: "4111111111111111", expMonth: "11", expYear: "2026")
            )
        )

        // 6. Card expiring within 60 days (01/2027 -> valid through Jan 31, 2027 -> 50 days from Dec 13, 2026) -> FLAGGED
        try await insert(
            PlaintextCipher(
                id: "card-soon",
                type: .card,
                name: "Expiring Soon Mastercard",
                card: PlaintextCard(brand: "Mastercard", number: "5555555555554444", expMonth: "01", expYear: "2027")
            )
        )

        // 7. Card expiring well beyond 60 days (08/2028) -> NOT flagged
        try await insert(
            PlaintextCipher(
                id: "card-healthy",
                type: .card,
                name: "Healthy Amex",
                card: PlaintextCard(brand: "Amex", number: "378282246310005", expMonth: "08", expYear: "2028")
            )
        )

        // 8. Archived expired card -> NOT flagged
        try await insert(
            PlaintextCipher(
                id: "card-archived-expired",
                type: .card,
                name: "Archived Old Card",
                card: PlaintextCard(brand: "Visa", expMonth: "01", expYear: "2020")
            ),
            archivedDate: "2026-01-01T00:00:00.000Z"
        )

        let report = try await VaultHealthAnalyzer.analyze(
            accountID: accountID,
            database: db,
            keyring: keyring,
            referenceDate: refDate
        )

        #expect(report.scannedLoginCount == 4)
        #expect(report.missingTwoFactorItems.count == 1)
        let missing2FA = try #require(report.missingTwoFactorItems.first)
        #expect(missing2FA.cipherID == "login-no-2fa")
        #expect(missing2FA.cipherName == "Unprotected SaaS")
        #expect(missing2FA.httpsURLs == ["https://saas.example.com/login"])

        #expect(report.expiringCardItems.count == 2)
        #expect(report.expiringCardItems[0].cipherID == "card-expired")
        #expect(report.expiringCardItems[0].isExpired == true)
        #expect(report.expiringCardItems[0].daysUntilExpiration < 0)
        #expect(report.expiringCardItems[0].expMonth == 11)
        #expect(report.expiringCardItems[0].expYear == 2026)

        #expect(report.expiringCardItems[1].cipherID == "card-soon")
        #expect(report.expiringCardItems[1].isExpired == false)
        #expect(report.expiringCardItems[1].daysUntilExpiration > 0)
        #expect(report.expiringCardItems[1].daysUntilExpiration <= 60)
        #expect(report.expiringCardItems[1].brand == "Mastercard")

        try? await db.suspendAndClose()
        await keyring.lockAll()
        try? FileManager.default.removeItem(at: dir)
    }

    private final class MockHIBPTransport: HIBPHTTPTransport, @unchecked Sendable {
        private let lock = NSLock()
        private var recordedRequests: [URLRequest] = []
        private let responseStatusCode: Int
        private let responseBody: String

        init(statusCode: Int = 200, body: String) {
            self.responseStatusCode = statusCode
            self.responseBody = body
        }

        var requests: [URLRequest] {
            lock.lock()
            defer { lock.unlock() }
            return recordedRequests
        }

        func data(for request: URLRequest) async throws -> (Data, URLResponse) {
            lock.withLock {
                recordedRequests.append(request)
            }

            let url = request.url ?? HIBPBreachChecker.defaultBaseURL
            let response = HTTPURLResponse(
                url: url,
                statusCode: responseStatusCode,
                httpVersion: "HTTP/1.1",
                headerFields: ["Content-Type": "text/plain"]
            )!
            return (Data(responseBody.utf8), response)
        }
    }

    @Test("HIBPBreachChecker uses k-anonymity 5-char prefix isolation, Add-Padding header, and local suffix matching")
    func hibpKAnonymityOfflineVerification() async throws {
        // SHA-1("password") == 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let expectedPrefix = "5BAA6"
        let expectedSuffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"

        let rangeBody = """
        0018A45C4D1DEF81644B54AB7F969B88D65:0\r
        \(expectedSuffix):3861493\r
        00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2\r
        """

        let transport = MockHIBPTransport(body: rangeBody)
        let checker = HIBPBreachChecker(transport: transport)

        let breached = try await checker.check(password: "password")
        #expect(breached.isBreached == true)
        #expect(breached.exposureCount == 3_861_493)

        let captured = try #require(transport.requests.first)
        let urlString = try #require(captured.url?.absoluteString)
        #expect(urlString == "https://api.pwnedpasswords.com/range/\(expectedPrefix)")
        #expect(!urlString.contains(expectedSuffix))
        #expect(!(captured.url?.path.contains("password") ?? true))
        #expect(captured.value(forHTTPHeaderField: "Add-Padding") == "true")

        // Zero-count padding entry must NOT be treated as breached
        let paddingTransport = MockHIBPTransport(body: "\(expectedSuffix):0\r\n")
        let paddingChecker = HIBPBreachChecker(transport: paddingTransport)
        let paddedResult = try await paddingChecker.check(password: "password")
        #expect(paddedResult.isBreached == false)
        #expect(paddedResult.exposureCount == 0)
    }

    // MARK: - 3. Transfer Upgrades

    @Test("TransferEngine skips malformed SSH keys per-item with warning while preserving valid items")
    func perItemMalformedSSHKeyIsolation() throws {
        let json = """
        {
          "encrypted": false,
          "folders": [{ "id": "f-ops", "name": "Ops" }],
          "items": [
            {
              "type": 1,
              "name": "Good Login",
              "folderId": "f-ops",
              "login": { "username": "alice", "password": "secret" }
            },
            {
              "type": 5,
              "name": "Broken SSH Key",
              "folderId": "f-ops",
              "sshKey": { "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----" }
            },
            {
              "type": 5,
              "name": "Complete SSH Key",
              "folderId": "f-ops",
              "sshKey": {
                "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\\nAAA\\n-----END OPENSSH PRIVATE KEY-----",
                "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice@host",
                "keyFingerprint": "SHA256:abcdef123456"
              }
            }
          ]
        }
        """

        let result = try TransferEngine.importData(Data(json.utf8), format: .bitwardenJSON)
        #expect(result.ciphers.count == 2)
        #expect(result.ciphers.map(\.name) == ["Good Login", "Complete SSH Key"])
        #expect(result.skippedCount == 1)
        #expect(result.warnings.count == 1)
        #expect(result.warnings[0].contains("Broken SSH Key"))
    }

    @Test("Bitwarden CSV export populates excludedUnsupportedTypesCount for Cards, Identities, and SSH Keys")
    func bitwardenCSVExcludedUnsupportedTypesCount() throws {
        let ciphers: [PlaintextCipher] = [
            PlaintextCipher(type: .login, name: "Web", login: PlaintextLogin(username: "u", password: "p")),
            PlaintextCipher(type: .secureNote, name: "Note", notes: "body", secureNote: PlaintextSecureNote()),
            PlaintextCipher(type: .card, name: "Card", card: PlaintextCard(number: "4111")),
            PlaintextCipher(type: .identity, name: "ID", identity: PlaintextIdentity(firstName: "Alice")),
            PlaintextCipher(
                type: .sshKey,
                name: "SSH",
                sshKey: PlaintextSshKey(privateKey: "priv", publicKey: "pub", keyFingerprint: "fp")
            ),
            PlaintextCipher(type: .card, name: "Trashed Card", deletedDate: Date()),
        ]

        let payload = try TransferEngine.exportVault(
            ciphers: ciphers,
            folders: [],
            format: .bitwardenCSV
        )
        #expect(payload.excludedTrashCount == 1)
        #expect(payload.excludedUnsupportedTypesCount == 3)
    }

    @Test("Bitwarden account-encrypted JSON (encrypted: true, passwordProtected: false) decrypts with UserKey")
    func bitwardenAccountEncryptedJSONImport() throws {
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let perItemKey = try SymmetricCryptoKey.random()
        defer { perItemKey.erase() }

        let validationEnc = try SymmetricCrypto.encrypt(Data(UUID().uuidString.utf8), using: userKey).stringValue
        let folderNameEnc = try SymmetricCrypto.encrypt("Personal Vault", using: userKey).stringValue

        // Item 1: encrypted directly with UserKey
        let loginNameEnc = try SymmetricCrypto.encrypt("GitHub Account", using: userKey).stringValue
        let loginUserEnc = try SymmetricCrypto.encrypt("octocat", using: userKey).stringValue
        let loginPassEnc = try SymmetricCrypto.encrypt("Sup3r!Secret", using: userKey).stringValue
        let loginURIEnc = try SymmetricCrypto.encrypt("https://github.com", using: userKey).stringValue

        // Item 2: encrypted with per-item key wrapped under UserKey
        let wrappedItemKeyEnc: String = try perItemKey.withCombinedBytes { bytes in
            try SymmetricCrypto.encrypt(Data(bytes), using: userKey).stringValue
        }
        let noteNameEnc = try SymmetricCrypto.encrypt("Per-Item Key Note", using: perItemKey).stringValue
        let noteBodyEnc = try SymmetricCrypto.encrypt("Confidential runbook", using: perItemKey).stringValue

        let payloadDict: [String: Any] = [
            "encrypted": true,
            "passwordProtected": false,
            "encKeyValidation_DO_NOT_EDIT": validationEnc,
            "folders": [
                ["id": "f-1", "name": folderNameEnc],
            ],
            "items": [
                [
                    "id": "c-1",
                    "folderId": "f-1",
                    "type": 1,
                    "name": loginNameEnc,
                    "login": [
                        "username": loginUserEnc,
                        "password": loginPassEnc,
                        "uris": [["uri": loginURIEnc]],
                    ],
                ],
                [
                    "id": "c-2",
                    "type": 2,
                    "key": wrappedItemKeyEnc,
                    "name": noteNameEnc,
                    "notes": noteBodyEnc,
                    "secureNote": ["type": 0],
                ],
            ],
        ]
        let jsonData = try JSONSerialization.data(withJSONObject: payloadDict)

        let imported = try TransferEngine.importData(
            jsonData,
            format: .bitwardenEncryptedJSON,
            accountKey: userKey
        )
        #expect(imported.folders == [PlaintextFolder(id: "f-1", name: "Personal Vault")])
        #expect(imported.ciphers.count == 2)
        #expect(imported.ciphers[0].name == "GitHub Account")
        #expect(imported.ciphers[0].login?.username == "octocat")
        #expect(imported.ciphers[0].login?.password == "Sup3r!Secret")
        #expect(imported.ciphers[0].login?.uris.map(\.uri) == ["https://github.com"])
        #expect(imported.ciphers[1].type == .secureNote)
        #expect(imported.ciphers[1].name == "Per-Item Key Note")
        #expect(imported.ciphers[1].notes == "Confidential runbook")

        // Wrong UserKey fails with decryptionFailed
        let wrongKey = try SymmetricCryptoKey.random()
        defer { wrongKey.erase() }
        #expect(throws: TransferError.decryptionFailed) {
            _ = try TransferEngine.importData(
                jsonData,
                format: .bitwardenEncryptedJSON,
                accountKey: wrongKey
            )
        }
    }

    @Test("Apple / FIDO2 CXF JSON imports login, TOTP, passkey, note, card, and isolates incomplete SSH keys")
    func cxfJSONImport() throws {
        let cxfJSON = """
        {
          "version": { "major": 1, "minor": 0 },
          "exporter": "com.apple.Passwords",
          "timestamp": 1735689600,
          "accounts": [
            {
              "id": "acct-1",
              "email": "alice@example.com",
              "collections": [
                {
                  "id": "col-work",
                  "title": "Work",
                  "items": [{ "item": "item-github" }]
                }
              ],
              "items": [
                {
                  "id": "item-github",
                  "title": "GitHub",
                  "favorite": true,
                  "creationAt": 1735600000,
                  "modifiedAt": 1735689600,
                  "scope": { "urls": ["https://github.com/login"] },
                  "credentials": [
                    {
                      "type": "basic-auth",
                      "userName": { "fieldType": "string", "value": "octocat" },
                      "password": { "fieldType": "concealed-string", "value": "CXF!Secret99" }
                    },
                    {
                      "type": "totp",
                      "secret": "JBSWY3DPEHPK3PXP",
                      "period": 30,
                      "digits": 6,
                      "algorithm": "sha1",
                      "issuer": "GitHub",
                      "username": "octocat"
                    },
                    {
                      "type": "passkey",
                      "credentialId": "cred-cxf-1",
                      "rpId": "github.com",
                      "rpName": "GitHub",
                      "userHandle": "dXNlci1oYW5kbGU",
                      "userName": "octocat",
                      "userDisplayName": "The Octocat",
                      "key": "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEH"
                    },
                    {
                      "type": "note",
                      "content": { "value": "SSO backup note" }
                    }
                  ]
                },
                {
                  "id": "item-note",
                  "title": "Recovery Seed",
                  "credentials": [
                    {
                      "type": "note",
                      "content": "word1 word2 word3"
                    }
                  ]
                },
                {
                  "id": "item-card",
                  "title": "Travel Card",
                  "credentials": [
                    {
                      "type": "credit-card",
                      "fullName": { "value": "Alice Smith" },
                      "cardType": "visa",
                      "number": { "value": "4111111111111111" },
                      "verificationNumber": { "value": "456" },
                      "expiryDate": "2029-07"
                    }
                  ]
                },
                {
                  "id": "item-ssh-bad",
                  "title": "Malformed CXF SSH",
                  "credentials": [
                    {
                      "type": "ssh-key",
                      "privateKey": { "value": "-----BEGIN OPENSSH PRIVATE KEY-----" }
                    }
                  ]
                }
              ]
            }
          ]
        }
        """

        let result = try TransferEngine.importData(
            Data(cxfJSON.utf8),
            format: .credentialExchangeJSON
        )

        #expect(result.folders == [PlaintextFolder(id: "col-work", name: "Work")])
        #expect(result.skippedCount == 1)
        #expect(result.warnings.count == 1)
        #expect(result.warnings[0].contains("Malformed CXF SSH"))
        #expect(result.ciphers.count == 3)

        let github = result.ciphers[0]
        #expect(github.type == .login)
        #expect(github.name == "GitHub")
        #expect(github.folderID == "col-work")
        #expect(github.favorite == true)
        #expect(github.notes == "SSO backup note")
        #expect(github.login?.username == "octocat")
        #expect(github.login?.password == "CXF!Secret99")
        #expect(github.login?.uris.map(\.uri) == ["https://github.com/login"])
        let totpURI = try #require(github.login?.totp)
        let parsedTOTP = try TOTP.parse(totpURI)
        #expect(parsedTOTP.issuer == "GitHub")
        #expect(github.login?.passkeys.count == 1)
        #expect(github.login?.passkeys[0].credentialID == "cred-cxf-1")
        #expect(github.login?.passkeys[0].rpID == "github.com")
        #expect(github.login?.passkeys[0].keyValue == "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEH")

        let note = result.ciphers[1]
        #expect(note.type == .secureNote)
        #expect(note.name == "Recovery Seed")
        #expect(note.notes == "word1 word2 word3")

        let card = result.ciphers[2]
        #expect(card.type == .card)
        #expect(card.card?.brand == "Visa")
        #expect(card.card?.expMonth == "7")
        #expect(card.card?.expYear == "2029")
        #expect(card.card?.code == "456")
    }

    @Test("1Password .1pux supports ZIP64 EOCD/extra fields, enforces 32 MiB zip-bomb cap, preserves archived items, and maps passkeys")
    func onePassword1PUXZip64ArchivedAndPasskeys() throws {
        let exportJSON = Data("""
        {
          "accounts": [
            {
              "vaults": [
                {
                  "attrs": { "uuid": "v-main", "name": "Main" },
                  "items": [
                    {
                      "uuid": "item-passkey",
                      "createdAt": 1700000000,
                      "updatedAt": 1700001000,
                      "state": "active",
                      "categoryUuid": "001",
                      "overview": { "title": "Passkey Service", "url": "https://example.com" },
                      "details": {
                        "loginFields": [
                          { "value": "alice@example.com", "designation": "username", "fieldType": "T" }
                        ],
                        "sections": [
                          {
                            "title": "Passkeys",
                            "fields": [
                              {
                                "title": "passkey",
                                "id": "pk-1",
                                "value": {
                                  "passkey": {
                                    "credentialId": "1p-cred-abc",
                                    "rpId": "example.com",
                                    "rpName": "Example",
                                    "userHandle": "dXNlci0x",
                                    "userName": "alice@example.com",
                                    "userDisplayName": "Alice",
                                    "key": "jwk-private-key-material"
                                  }
                                }
                              }
                            ]
                          }
                        ]
                      }
                    },
                    {
                      "uuid": "item-archived",
                      "createdAt": 1690000000,
                      "updatedAt": 1695000000,
                      "state": "archived",
                      "categoryUuid": "003",
                      "overview": { "title": "Archived Note" },
                      "details": { "notesPlain": "Kept with archivedDate" }
                    },
                    {
                      "uuid": "item-trashed",
                      "state": "trashed",
                      "categoryUuid": "003",
                      "overview": { "title": "Trashed Note" },
                      "details": { "notesPlain": "Dropped" }
                    }
                  ]
                }
              ]
            }
          ]
        }
        """.utf8)

        let zip64Archive = Self.buildStoredZip64Archive(
            entryName: "export.data",
            payload: exportJSON
        )

        let imported = try TransferEngine.importData(zip64Archive, format: .onePassword1PUX)
        #expect(imported.folders == [PlaintextFolder(id: "v-main", name: "Main")])
        #expect(imported.skippedCount == 1) // trashed item skipped
        #expect(imported.ciphers.count == 2)

        let pkLogin = imported.ciphers[0]
        #expect(pkLogin.name == "Passkey Service")
        #expect(pkLogin.archivedDate == nil)
        #expect(pkLogin.login?.passkeys.count == 1)
        #expect(pkLogin.login?.passkeys[0].credentialID == "1p-cred-abc")
        #expect(pkLogin.login?.passkeys[0].rpID == "example.com")
        #expect(pkLogin.login?.passkeys[0].keyValue == "jwk-private-key-material")

        let archived = imported.ciphers[1]
        #expect(archived.type == .secureNote)
        #expect(archived.name == "Archived Note")
        #expect(archived.notes == "Kept with archivedDate")
        #expect(archived.archivedDate == Date(timeIntervalSince1970: 1_695_000_000))

        // ZIP64 zip-bomb guard: declaring uncompressed size > 32 MiB must throw .fileTooLarge
        let bombZip64 = Self.buildStoredZip64Archive(
            entryName: "export.data",
            payload: exportJSON,
            overrideUncompressedSize64: UInt64(TransferEngine.maxFileSizeBytes) + 1
        )
        #expect(throws: TransferError.fileTooLarge) {
            _ = try TransferEngine.importData(bombZip64, format: .onePassword1PUX)
        }
    }

    // MARK: - Synthetic ZIP64 Builder

    private static func buildStoredZip64Archive(
        entryName: String,
        payload: Data,
        overrideUncompressedSize64: UInt64? = nil
    ) -> Data {
        var archive = Data()
        let nameData = Data(entryName.utf8)
        let crc = CRC32.checksum(payload)
        let localHeaderOffset: UInt64 = 0
        let compSize64 = UInt64(payload.count)
        let uncompSize64 = overrideUncompressedSize64 ?? UInt64(payload.count)

        // Local File Header (30 bytes + name)
        appendUInt32LE(&archive, 0x0403_4B50)
        appendUInt16LE(&archive, 45) // version needed (ZIP64)
        appendUInt16LE(&archive, 0)
        appendUInt16LE(&archive, 0) // stored
        appendUInt16LE(&archive, 0)
        appendUInt16LE(&archive, 0)
        appendUInt32LE(&archive, crc)
        appendUInt32LE(&archive, UInt32(payload.count))
        appendUInt32LE(&archive, UInt32(payload.count))
        appendUInt16LE(&archive, UInt16(nameData.count))
        appendUInt16LE(&archive, 0)
        archive.append(nameData)
        archive.append(payload)

        // ZIP64 Extended Information Extra Field (0x0001) for Central Directory
        var zip64Extra = Data()
        appendUInt16LE(&zip64Extra, 0x0001)
        appendUInt16LE(&zip64Extra, 24) // 3 * UInt64: uncompSize, compSize, localHeaderOffset
        appendUInt64LE(&zip64Extra, uncompSize64)
        appendUInt64LE(&zip64Extra, compSize64)
        appendUInt64LE(&zip64Extra, localHeaderOffset)

        // Central Directory Header with 0xFFFF_FFFF ZIP64 sentinels
        let cdOffset = UInt64(archive.count)
        var cd = Data()
        appendUInt32LE(&cd, 0x0201_4B50)
        appendUInt16LE(&cd, 45)
        appendUInt16LE(&cd, 45)
        appendUInt16LE(&cd, 0)
        appendUInt16LE(&cd, 0) // stored
        appendUInt16LE(&cd, 0)
        appendUInt16LE(&cd, 0)
        appendUInt32LE(&cd, crc)
        appendUInt32LE(&cd, 0xFFFF_FFFF) // compressed size sentinel -> extra field
        appendUInt32LE(&cd, 0xFFFF_FFFF) // uncompressed size sentinel -> extra field
        appendUInt16LE(&cd, UInt16(nameData.count))
        appendUInt16LE(&cd, UInt16(zip64Extra.count))
        appendUInt16LE(&cd, 0)
        appendUInt16LE(&cd, 0)
        appendUInt16LE(&cd, 0)
        appendUInt32LE(&cd, 0)
        appendUInt32LE(&cd, 0xFFFF_FFFF) // local header offset sentinel -> extra field
        cd.append(nameData)
        cd.append(zip64Extra)

        let cdSize = UInt64(cd.count)
        archive.append(cd)

        // ZIP64 End of Central Directory Record (56 bytes)
        let zip64EOCDOffset = UInt64(archive.count)
        appendUInt32LE(&archive, 0x0606_4B50)
        appendUInt64LE(&archive, 44) // size of remaining record
        appendUInt16LE(&archive, 45)
        appendUInt16LE(&archive, 45)
        appendUInt32LE(&archive, 0) // disk number
        appendUInt32LE(&archive, 0) // cd start disk
        appendUInt64LE(&archive, 1) // entries on this disk
        appendUInt64LE(&archive, 1) // total entries
        appendUInt64LE(&archive, cdSize)
        appendUInt64LE(&archive, cdOffset)

        // ZIP64 End of Central Directory Locator (20 bytes)
        appendUInt32LE(&archive, 0x0706_4B50)
        appendUInt32LE(&archive, 0) // disk with ZIP64 EOCD
        appendUInt64LE(&archive, zip64EOCDOffset)
        appendUInt32LE(&archive, 1) // total disks

        // Standard EOCD Record with ZIP64 sentinels (22 bytes)
        appendUInt32LE(&archive, 0x0605_4B50)
        appendUInt16LE(&archive, 0)
        appendUInt16LE(&archive, 0)
        appendUInt16LE(&archive, 0xFFFF)
        appendUInt16LE(&archive, 0xFFFF)
        appendUInt32LE(&archive, 0xFFFF_FFFF)
        appendUInt32LE(&archive, 0xFFFF_FFFF)
        appendUInt16LE(&archive, 0)

        return archive
    }

    private static func appendUInt16LE(_ data: inout Data, _ value: UInt16) {
        data.append(UInt8(value & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
    }

    private static func appendUInt32LE(_ data: inout Data, _ value: UInt32) {
        data.append(UInt8(value & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 24) & 0xFF))
    }

    private static func appendUInt64LE(_ data: inout Data, _ value: UInt64) {
        appendUInt32LE(&data, UInt32(value & 0xFFFF_FFFF))
        appendUInt32LE(&data, UInt32((value >> 32) & 0xFFFF_FFFF))
    }
}
