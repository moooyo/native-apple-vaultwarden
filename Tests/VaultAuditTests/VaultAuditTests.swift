import Foundation
import Testing
import VaultAudit
import VaultCrypto
import VaultKeyring
import VaultProtocol
import VaultStorage

@Suite("VaultAudit")
struct VaultAuditTests {

    // MARK: - Test Harness

    private struct AuditFixture {
        let tempDir: URL
        let database: VaultDatabase
        let keyring: VaultKeyring
        let accountID: String

        init(accountID: String = "acct-audit-1") async throws {
            let dir = FileManager.default.temporaryDirectory
                .appendingPathComponent("vault-audit-tests-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

            let dbURL = dir.appendingPathComponent("vault.sqlite")
            let passphrase = Data(repeating: 0x5A, count: 32)
            let db = try VaultDatabase(databaseURL: dbURL, passphrase: passphrase, mode: .readWrite)

            let keyring = VaultKeyring()
            let userKey = try SymmetricCryptoKey.random()
            defer { userKey.erase() }
            try await keyring.unlock(accountID: accountID, userKey: userKey)

            try await db.upsertAccount(
                AccountRow(
                    id: accountID,
                    email: "audit@example.com",
                    serverURL: "https://vault.example.com"
                )
            )

            self.tempDir = dir
            self.database = db
            self.keyring = keyring
            self.accountID = accountID
        }

        func cleanup() async {
            try? await database.suspendAndClose()
            await keyring.lockAll()
            try? FileManager.default.removeItem(at: tempDir)
        }

        func insertLogin(
            id: String,
            accountID: String? = nil,
            name: String,
            username: String? = nil,
            password: String? = nil,
            totp: String? = nil,
            uris: [String] = [],
            usePerItemKey: Bool = true,
            organizationID: String? = nil,
            reprompt: Int = 0,
            viewPassword: Bool = true,
            archivedDate: String? = nil,
            deletedDate: String? = nil
        ) async throws {
            let targetAccount = accountID ?? self.accountID
            let plaintext = PlaintextCipher(
                id: id,
                type: .login,
                name: name,
                organizationID: organizationID,
                reprompt: reprompt,
                viewPassword: viewPassword,
                login: PlaintextLogin(
                    username: username,
                    password: password,
                    totp: totp,
                    uris: uris.map { PlaintextUri(uri: $0) }
                )
            )
            let encrypted = try await keyring.encryptCipher(
                accountID: targetAccount,
                plaintext: plaintext,
                generatePerItemKey: usePerItemKey
            )
            let blob = try encrypted.payload.encodedJSON()
            let row = CipherRow(
                id: id,
                accountID: targetAccount,
                type: CipherType.login.rawValue,
                organizationID: organizationID,
                reprompt: reprompt,
                viewPassword: viewPassword,
                revisionDate: "2026-06-01T00:00:00.000Z",
                creationDate: "2026-05-01T00:00:00.000Z",
                deletedDate: deletedDate,
                archivedDate: archivedDate,
                encName: encrypted.encName.stringValue,
                encNotes: encrypted.encNotes?.stringValue,
                encBlob: blob,
                encCipherKey: encrypted.encCipherKey?.stringValue
            )
            try await database.upsertCiphers([row])
        }

        func insertNonLogin(
            id: String,
            type: CipherType,
            name: String,
            usePerItemKey: Bool,
            organizationID: String? = nil,
            archivedDate: String? = nil,
            deletedDate: String? = nil
        ) async throws {
            let plaintext = PlaintextCipher(
                id: id,
                type: type,
                name: name,
                notes: type == .secureNote ? "Secret body" : nil,
                organizationID: organizationID,
                secureNote: type == .secureNote ? PlaintextSecureNote(type: .generic) : nil
            )
            let encrypted = try await keyring.encryptCipher(
                accountID: accountID,
                plaintext: plaintext,
                generatePerItemKey: usePerItemKey
            )
            let blob = try encrypted.payload.encodedJSON()
            let row = CipherRow(
                id: id,
                accountID: accountID,
                type: type.rawValue,
                organizationID: organizationID,
                revisionDate: "2026-06-01T00:00:00.000Z",
                creationDate: "2026-05-01T00:00:00.000Z",
                deletedDate: deletedDate,
                archivedDate: archivedDate,
                encName: encrypted.encName.stringValue,
                encNotes: encrypted.encNotes?.stringValue,
                encBlob: blob,
                encCipherKey: encrypted.encCipherKey?.stringValue
            )
            try await database.upsertCiphers([row])
        }
    }

    // MARK: - Weak Password Detection

    @Test("Detects short, low-entropy, common-pattern, and username-overlapping passwords while passing strong ones")
    func weakPasswordDetection() async throws {
        let fixture = try await AuditFixture()

        try await fixture.insertLogin(
            id: "weak-common",
            name: "Common Password Login",
            username: "user1@example.com",
            password: "Password123!"
        )
        try await fixture.insertLogin(
            id: "weak-short",
            name: "Short Login",
            username: "user2@example.com",
            password: "xK9!mP2#"
        )
        try await fixture.insertLogin(
            id: "weak-low-entropy",
            name: "Digits Only Login",
            username: "user3@example.com",
            password: "849201756384"
        )
        try await fixture.insertLogin(
            id: "weak-username",
            name: "Username Overlap Login",
            username: "alice.smith@acmecorp.io",
            password: "SuperSecret_alice_99!#"
        )
        try await fixture.insertLogin(
            id: "strong-random",
            name: "Strong Random Login",
            username: "user5@example.com",
            password: "G7#kL9$mN2@pQ4!rV8&z"
        )
        try await fixture.insertLogin(
            id: "strong-passphrase",
            name: "Strong Passphrase Login",
            username: "user6@example.com",
            password: "cobalt-river-lantern-velvet"
        )
        try await fixture.insertLogin(
            id: "passkey-only",
            name: "Passkey Only Login",
            username: "user7@example.com",
            password: nil
        )

        let report = try await VaultHealthAnalyzer.analyze(
            accountID: fixture.accountID,
            database: fixture.database,
            keyring: fixture.keyring
        )

        #expect(report.accountID == fixture.accountID)
        #expect(report.scannedLoginCount == 7)
        #expect(report.reusedGroups.isEmpty)
        #expect(report.overallSeverity == .critical)

        let byID = Dictionary(uniqueKeysWithValues: report.weakFindings.map { ($0.cipherID, $0) })
        #expect(byID.count == 4)

        let commonFinding = try #require(byID["weak-common"])
        #expect(commonFinding.reasons.contains(.commonPattern))
        #expect(commonFinding.score <= 1)
        #expect(commonFinding.severity == .critical)

        let shortFinding = try #require(byID["weak-short"])
        #expect(shortFinding.reasons.contains(.tooShort))
        #expect(shortFinding.score <= 2)

        let lowEntropyFinding = try #require(byID["weak-low-entropy"])
        #expect(lowEntropyFinding.reasons.contains(.lowEntropy))
        #expect(lowEntropyFinding.score <= 2)

        let usernameFinding = try #require(byID["weak-username"])
        #expect(usernameFinding.reasons.contains(.containsUsernameOrEmail))
        #expect(usernameFinding.username == "alice.smith@acmecorp.io")
        #expect(usernameFinding.score <= 2)

        #expect(byID["strong-random"] == nil)
        #expect(byID["strong-passphrase"] == nil)
        #expect(byID["passkey-only"] == nil)

        await fixture.cleanup()
    }

    @Test("PasswordStrengthEvaluator covers leetspeak, keyboard walks, repeats, and strong scores")
    func evaluatorEdgeCases() {
        let leet = PasswordStrengthEvaluator.evaluate(password: "P@ssw0rd")
        #expect(leet.isWeak)
        #expect(leet.reasons.contains(.commonPattern))
        #expect(leet.reasons.contains(.tooShort))
        #expect(leet.score == 0)
        #expect(leet.severity == .critical)

        let walk = PasswordStrengthEvaluator.evaluate(password: "qwertyuiop12")
        #expect(walk.isWeak)
        #expect(walk.reasons.contains(.commonPattern))
        #expect(walk.score <= 1)

        let repeated = PasswordStrengthEvaluator.evaluate(password: "aaaaaaaaaaaa")
        #expect(repeated.isWeak)
        #expect(repeated.reasons.contains(.commonPattern))
        #expect(repeated.reasons.contains(.lowEntropy))
        #expect(repeated.score == 0)

        let chunkRepeat = PasswordStrengthEvaluator.evaluate(password: "abcabcabcabc")
        #expect(chunkRepeat.isWeak)
        #expect(chunkRepeat.reasons.contains(.commonPattern))

        let datePattern = PasswordStrengthEvaluator.evaluate(password: "1994-07-19")
        #expect(datePattern.isWeak)
        #expect(datePattern.reasons.contains(.commonPattern))

        for leetAffixed in ["P@ssw0rd123!", "P@ssw0rd2025!", "W3lc0me2025!"] {
            let result = PasswordStrengthEvaluator.evaluate(password: leetAffixed)
            #expect(result.isWeak, "Expected \(leetAffixed) to be flagged as weak")
            #expect(result.reasons.contains(.commonPattern))
        }

        let strong = PasswordStrengthEvaluator.evaluate(
            password: "K9#vM2$pQ7!xL4@nR8",
            username: "jordan@example.org"
        )
        #expect(!strong.isWeak)
        #expect(strong.reasons.isEmpty)
        #expect(strong.score == 4)
        #expect(strong.severity == .good)
    }

    // MARK: - Reused Password Grouping & Zero Plaintext Leakage

    @Test("Groups identical passwords, excludes unique/empty passwords, and leaks zero plaintext passwords")
    func reusedPasswordGroupingAndNoPlaintextLeak() async throws {
        let fixture = try await AuditFixture()

        let sharedAlpha = "X9#kL2$mP7!qR4@vW8&z"
        let sharedBeta = "N4@tB8#yC2$dF6!hJ9^k"
        let uniqueOne = "Q3!wE7@rT5#yU9$iO2%p"
        let uniqueTwo = "Z8&xC4*vB6(nM2)aS9_d"

        // Group 1 (3 items, mixing per-item cipher key and legacy user key)
        try await fixture.insertLogin(
            id: "alpha-1",
            name: "Alpha Bank",
            username: "u1@example.com",
            password: sharedAlpha,
            usePerItemKey: true
        )
        try await fixture.insertLogin(
            id: "alpha-2",
            name: "Alpha Cloud",
            username: "u2@example.com",
            password: sharedAlpha,
            usePerItemKey: false
        )
        try await fixture.insertLogin(
            id: "alpha-3",
            name: "Alpha Mail",
            username: "u3@example.com",
            password: sharedAlpha,
            usePerItemKey: true
        )

        // Group 2 (2 items)
        try await fixture.insertLogin(
            id: "beta-1",
            name: "Beta Forum",
            username: "u4@example.com",
            password: sharedBeta
        )
        try await fixture.insertLogin(
            id: "beta-2",
            name: "Beta Shop",
            username: "u5@example.com",
            password: sharedBeta
        )

        // Unique strong logins
        try await fixture.insertLogin(
            id: "unique-1",
            name: "Unique One",
            username: "u6@example.com",
            password: uniqueOne
        )
        try await fixture.insertLogin(
            id: "unique-2",
            name: "Unique Two",
            username: "u7@example.com",
            password: uniqueTwo
        )

        // Multiple logins with nil or empty password must NOT form a reused group
        try await fixture.insertLogin(id: "empty-1", name: "Passkey A", password: nil)
        try await fixture.insertLogin(id: "empty-2", name: "Passkey B", password: "")
        try await fixture.insertLogin(id: "empty-3", name: "Passkey C", password: "")

        let report1 = try await VaultHealthAnalyzer.analyze(
            accountID: fixture.accountID,
            database: fixture.database,
            keyring: fixture.keyring
        )
        let report2 = try await VaultHealthAnalyzer.analyze(
            accountID: fixture.accountID,
            database: fixture.database,
            keyring: fixture.keyring
        )

        #expect(report1.scannedLoginCount == 10)
        #expect(report1.weakFindings.isEmpty)
        #expect(report1.reusedGroups.count == 2)
        #expect(report1.overallSeverity == .critical)

        // Sorted by count descending: group of 3 first, group of 2 second.
        let group3 = report1.reusedGroups[0]
        #expect(group3.count == 3)
        #expect(group3.cipherIDs == ["alpha-1", "alpha-2", "alpha-3"])
        #expect(group3.cipherNames == ["Alpha Bank", "Alpha Cloud", "Alpha Mail"])
        #expect(!group3.id.isEmpty)

        let group2 = report1.reusedGroups[1]
        #expect(group2.count == 2)
        #expect(group2.cipherIDs == ["beta-1", "beta-2"])
        #expect(group2.cipherNames == ["Beta Forum", "Beta Shop"])
        #expect(!group2.id.isEmpty)
        #expect(group3.id != group2.id)

        // Separate runs must generate fresh opaque IDs (never deterministic password hashes).
        #expect(report1.reusedGroups[0].id != report2.reusedGroups[0].id)
        #expect(report1.reusedGroups[1].id != report2.reusedGroups[1].id)

        // Verify zero plaintext passwords appear anywhere in the serialized report or debug description.
        let jsonData = try JSONEncoder().encode(report1)
        let jsonString = try #require(String(data: jsonData, encoding: .utf8))
        let debugString = String(describing: report1)

        for secret in [sharedAlpha, sharedBeta, uniqueOne, uniqueTwo] {
            #expect(!jsonString.contains(secret))
            #expect(!debugString.contains(secret))
            for group in report1.reusedGroups {
                #expect(group.id != secret)
                #expect(!group.id.contains(secret))
            }
        }

        await fixture.cleanup()
    }

    // MARK: - Insecure HTTP URI Flagging

    @Test("Flags non-localhost http:// URIs, excludes localhost/loopback/https, and records missingTOTP")
    func insecureHTTPURIFlagging() async throws {
        let fixture = try await AuditFixture()

        let strongPassword1 = "A9#bC3$dE7!fG2@hI5%j"
        let strongPassword2 = "K4!lM8@nO2#pQ6$rS9%t"
        let strongPassword3 = "U7$vW3!xY9@zA5#bC2%d"
        let strongPassword4 = "E6@fG2#hI8$jK4!lM9%n"
        let strongPassword5 = "O3#pQ7$rS2!tU8@vW4%x"

        // Flagged: cleartext HTTP without TOTP (also mixed with localhost + https + duplicate)
        try await fixture.insertLogin(
            id: "http-no-totp",
            name: "Legacy Portal",
            password: strongPassword1,
            totp: nil,
            uris: [
                "http://portal.example.com/login",
                "http://portal.example.com/login",
                "http://localhost:8080/debug",
                "https://portal.example.com/secure",
                "HTTP://INTRANET.CORP:8000/auth",
            ]
        )

        // Flagged: cleartext HTTP WITH TOTP + lookalike localhost domain + private LAN IP
        try await fixture.insertLogin(
            id: "http-with-totp",
            name: "Router & Spoofed Localhost",
            password: strongPassword2,
            totp: "JBSWY3DPEHPK3PXP",
            uris: [
                "http://localhost.evil.com/signin",
                "http://127.0.0.1.evil.com/signin",
                "http://192.168.1.1/admin",
            ]
        )

        // Excluded: all loopback variants
        try await fixture.insertLogin(
            id: "loopback-only",
            name: "Local Dev Services",
            password: strongPassword3,
            totp: nil,
            uris: [
                "http://localhost",
                "http://localhost:3000/login",
                "http://LOCALHOST./dashboard",
                "http://api.localhost:8080",
                "http://127.0.0.1",
                "http://127.0.0.1:8080/auth",
                "http://127.0.0.2:9000",
                "http://[::1]:8080/login",
            ]
        )

        // Excluded: HTTPS, bare domain, mobile app URIs
        try await fixture.insertLogin(
            id: "https-only",
            name: "Modern SaaS",
            password: strongPassword4,
            totp: nil,
            uris: [
                "https://app.example.com",
                "example.com",
                "androidapp://com.example.app",
                "iosapp://com.example.app",
            ]
        )

        // Excluded: no URIs
        try await fixture.insertLogin(
            id: "no-uris",
            name: "Offline App",
            password: strongPassword5,
            uris: []
        )

        let report = try await VaultHealthAnalyzer.analyze(
            accountID: fixture.accountID,
            database: fixture.database,
            keyring: fixture.keyring
        )

        #expect(report.scannedLoginCount == 5)
        #expect(report.weakFindings.isEmpty)
        #expect(report.reusedGroups.isEmpty)
        #expect(report.overallSeverity == .warning)
        #expect(report.insecureURLFindings.count == 2)

        let byID = Dictionary(uniqueKeysWithValues: report.insecureURLFindings.map { ($0.cipherID, $0) })

        let noTotpFinding = try #require(byID["http-no-totp"])
        #expect(noTotpFinding.missingTOTP == true)
        #expect(noTotpFinding.insecureHTTPURLs == [
            "http://portal.example.com/login",
            "HTTP://INTRANET.CORP:8000/auth",
        ])

        let withTotpFinding = try #require(byID["http-with-totp"])
        #expect(withTotpFinding.missingTOTP == false)
        #expect(withTotpFinding.insecureHTTPURLs == [
            "http://localhost.evil.com/signin",
            "http://127.0.0.1.evil.com/signin",
            "http://192.168.1.1/admin",
        ])

        #expect(byID["loopback-only"] == nil)
        #expect(byID["https-only"] == nil)
        #expect(byID["no-uris"] == nil)

        await fixture.cleanup()
    }

    // MARK: - Legacy User-Keyed Counting

    @Test("Counts only active personal ciphers lacking encCipherKey across all cipher types")
    func legacyUserKeyedCounting() async throws {
        let fixture = try await AuditFixture()

        // Active personal items WITHOUT per-item key -> counted (2)
        try await fixture.insertLogin(
            id: "legacy-login",
            name: "Legacy Login",
            password: "M8#nP2$qR6!sT4@uV9%w",
            usePerItemKey: false
        )
        try await fixture.insertNonLogin(
            id: "legacy-note",
            type: .secureNote,
            name: "Legacy Note",
            usePerItemKey: false
        )

        // Active personal items WITH per-item key -> NOT counted
        try await fixture.insertLogin(
            id: "modern-login",
            name: "Modern Login",
            password: "B5@cD9#eF3$gH7!iJ2%k",
            usePerItemKey: true
        )
        try await fixture.insertNonLogin(
            id: "modern-note",
            type: .secureNote,
            name: "Modern Note",
            usePerItemKey: true
        )

        // Active organization item WITHOUT per-item key -> NOT counted (not personal)
        let orgRow = CipherRow(
            id: "org-legacy-login",
            accountID: fixture.accountID,
            type: CipherType.login.rawValue,
            organizationID: "org-1",
            revisionDate: "2026-06-01T00:00:00.000Z",
            creationDate: "2026-05-01T00:00:00.000Z",
            encName: "2.invalid|org|cipher",
            encBlob: "{\"login\":{}}",
            encCipherKey: nil
        )
        try await fixture.database.upsertCiphers([orgRow])

        // Archived & trashed personal items WITHOUT per-item key -> NOT counted
        try await fixture.insertLogin(
            id: "archived-legacy",
            name: "Archived Legacy",
            password: "password",
            usePerItemKey: false,
            archivedDate: "2026-05-15T00:00:00.000Z"
        )
        try await fixture.insertNonLogin(
            id: "trashed-legacy",
            type: .secureNote,
            name: "Trashed Legacy",
            usePerItemKey: false,
            deletedDate: "2026-05-20T00:00:00.000Z"
        )

        let report = try await VaultHealthAnalyzer.analyze(
            accountID: fixture.accountID,
            database: fixture.database,
            keyring: fixture.keyring
        )

        #expect(report.scannedLoginCount == 2)
        #expect(report.legacyUserKeyedCount == 2)
        #expect(report.weakFindings.isEmpty)
        #expect(report.reusedGroups.isEmpty)
        #expect(report.insecureURLFindings.isEmpty)
        #expect(report.overallSeverity == .good)

        await fixture.cleanup()
    }

    // MARK: - Archived & Trashed Exclusion

    @Test("Excludes archived and trashed logins from weak, reused, HTTP, and scanned counts")
    func archivedAndTrashedExclusion() async throws {
        let fixture = try await AuditFixture()

        let sharedWithInactive = "R7#sT3$uV9!wX2@yZ5%a"

        // Active healthy login whose password also exists in an archived and a trashed login
        try await fixture.insertLogin(
            id: "active-healthy",
            name: "Active Healthy",
            username: "me@example.com",
            password: sharedWithInactive,
            uris: ["https://healthy.example.com"],
            usePerItemKey: true
        )

        // Archived login: weak/reused password, insecure HTTP URI, legacy user-keyed
        try await fixture.insertLogin(
            id: "archived-bad",
            name: "Archived Bad",
            username: "me@example.com",
            password: sharedWithInactive,
            uris: ["http://archived.example.com/login"],
            usePerItemKey: false,
            archivedDate: "2026-05-10T00:00:00.000Z"
        )

        // Trashed login: trivially weak password, insecure HTTP URI, legacy user-keyed
        try await fixture.insertLogin(
            id: "trashed-bad",
            name: "Trashed Bad",
            username: "me@example.com",
            password: "password",
            uris: ["http://trashed.example.com/login"],
            usePerItemKey: false,
            deletedDate: "2026-05-12T00:00:00.000Z"
        )

        let report = try await VaultHealthAnalyzer.analyze(
            accountID: fixture.accountID,
            database: fixture.database,
            keyring: fixture.keyring
        )

        #expect(report.scannedLoginCount == 1)
        #expect(report.weakFindings.isEmpty)
        #expect(report.reusedGroups.isEmpty)
        #expect(report.insecureURLFindings.isEmpty)
        #expect(report.legacyUserKeyedCount == 0)
        #expect(report.overallSeverity == .good)

        await fixture.cleanup()
    }

    // MARK: - Locked Keyring & Account Isolation

    @Test("Throws VaultKeyringError.locked when account is locked and isolates multiple accounts")
    func lockedKeyringAndAccountIsolation() async throws {
        let fixture = try await AuditFixture(accountID: "acct-a")

        let secondAccount = "acct-b"
        let secondKey = try SymmetricCryptoKey.random()
        defer { secondKey.erase() }
        try await fixture.keyring.unlock(accountID: secondAccount, userKey: secondKey)
        try await fixture.database.upsertAccount(
            AccountRow(id: secondAccount, email: "other@example.com", serverURL: "https://vault.example.com")
        )

        let sharedAcrossAccounts = "P6#qR2$sT8!uV4@wX9%y"
        try await fixture.insertLogin(
            id: "acct-a-login",
            accountID: "acct-a",
            name: "Account A Login",
            password: sharedAcrossAccounts
        )
        try await fixture.insertLogin(
            id: "acct-b-login",
            accountID: secondAccount,
            name: "Account B Weak Login",
            password: "password",
            uris: ["http://acct-b.example.com"]
        )
        try await fixture.insertLogin(
            id: "acct-b-same-pw",
            accountID: secondAccount,
            name: "Account B Same Password",
            password: sharedAcrossAccounts
        )

        // Account A report must never see Account B's weak/reused/HTTP items.
        let reportA = try await VaultHealthAnalyzer.analyze(
            accountID: "acct-a",
            database: fixture.database,
            keyring: fixture.keyring
        )
        #expect(reportA.scannedLoginCount == 1)
        #expect(reportA.weakFindings.isEmpty)
        #expect(reportA.reusedGroups.isEmpty)
        #expect(reportA.insecureURLFindings.isEmpty)

        // Locking account A causes VaultKeyringError.locked.
        await fixture.keyring.lock(accountID: "acct-a")
        await #expect(throws: VaultKeyringError.locked) {
            _ = try await VaultHealthAnalyzer.analyze(
                accountID: "acct-a",
                database: fixture.database,
                keyring: fixture.keyring
            )
        }

        await fixture.cleanup()
    }

    @Test("Returns a clean empty report for an account with no ciphers")
    func emptyVaultReport() async throws {
        let fixture = try await AuditFixture()

        let report = try await VaultHealthAnalyzer.analyze(
            accountID: fixture.accountID,
            database: fixture.database,
            keyring: fixture.keyring
        )

        #expect(report.accountID == fixture.accountID)
        #expect(report.scannedLoginCount == 0)
        #expect(report.weakFindings.isEmpty)
        #expect(report.reusedGroups.isEmpty)
        #expect(report.insecureURLFindings.isEmpty)
        #expect(report.legacyUserKeyedCount == 0)
        #expect(report.overallSeverity == .good)

        await fixture.cleanup()
    }

    @Test("LoginURIInspector accurately distinguishes non-localhost HTTP from loopback and HTTPS URIs")
    func loginURIInspectorEdgeCases() {
        // Non-localhost HTTP -> flagged
        #expect(LoginURIInspector.isInsecureHTTP("http://example.com"))
        #expect(LoginURIInspector.isInsecureHTTP("HTTP://EXAMPLE.COM:8080/login"))
        #expect(LoginURIInspector.isInsecureHTTP("  http://sub.example.com/path  "))
        #expect(LoginURIInspector.isInsecureHTTP("http://localhost.example.com"))
        #expect(LoginURIInspector.isInsecureHTTP("http://127.0.0.1.example.com"))
        #expect(LoginURIInspector.isInsecureHTTP("http://127.0.0.999"))
        #expect(LoginURIInspector.isInsecureHTTP("http://10.0.0.1/admin"))
        #expect(LoginURIInspector.isInsecureHTTP("http://192.168.0.1"))

        // Loopback HTTP -> excluded
        #expect(!LoginURIInspector.isInsecureHTTP("http://localhost"))
        #expect(!LoginURIInspector.isInsecureHTTP("http://localhost:8080/api"))
        #expect(!LoginURIInspector.isInsecureHTTP("http://LOCALHOST./login"))
        #expect(!LoginURIInspector.isInsecureHTTP("http://dev.localhost:3000"))
        #expect(!LoginURIInspector.isInsecureHTTP("http://127.0.0.1"))
        #expect(!LoginURIInspector.isInsecureHTTP("http://127.0.0.1:8000/login"))
        #expect(!LoginURIInspector.isInsecureHTTP("http://127.255.255.254:1234"))
        #expect(!LoginURIInspector.isInsecureHTTP("http://[::1]"))
        #expect(!LoginURIInspector.isInsecureHTTP("http://[::1]:8080/login"))

        // Non-HTTP / bare host / empty -> excluded
        #expect(!LoginURIInspector.isInsecureHTTP("https://example.com"))
        #expect(!LoginURIInspector.isInsecureHTTP("example.com"))
        #expect(!LoginURIInspector.isInsecureHTTP("androidapp://com.example.app"))
        #expect(!LoginURIInspector.isInsecureHTTP(""))
        #expect(!LoginURIInspector.isInsecureHTTP("   "))
        #expect(!LoginURIInspector.isInsecureHTTP("http://"))
    }

    @Test("Excludes viewPassword == false and reprompt != 0 logins from weak and reused password findings")
    func excludesRestrictedAndRepromptedLoginsFromPasswordOracle() async throws {
        let fixture = try await AuditFixture()

        let probeWeakPassword = "password"
        let probeStrongPassword = "Z9#kL4$mN7!pQ2@rS5%t"

        // Attacker-controlled personal probe logins sharing the same passwords.
        try await fixture.insertLogin(
            id: "probe-strong",
            name: "Probe Strong",
            username: "probe@example.com",
            password: probeStrongPassword,
            uris: ["https://probe.example.com"]
        )

        // Restricted organization-style item (`viewPassword == false`) with a weak password AND
        // a second restricted item sharing the strong probe password.
        try await fixture.insertLogin(
            id: "restricted-weak",
            name: "Restricted Weak",
            username: "ops@corp.example",
            password: probeWeakPassword,
            uris: ["https://corp.example"],
            viewPassword: false
        )
        try await fixture.insertLogin(
            id: "restricted-reused-probe",
            name: "Restricted Reused Probe",
            username: "ops2@corp.example",
            password: probeStrongPassword,
            uris: ["https://corp2.example"],
            viewPassword: false
        )

        // Master-password-reprompted item (`reprompt == 1`) with weak & shared password.
        try await fixture.insertLogin(
            id: "reprompted-weak",
            name: "Reprompted Weak",
            username: "admin@example.com",
            password: probeWeakPassword,
            uris: ["https://admin.example.com"],
            reprompt: 1
        )
        try await fixture.insertLogin(
            id: "reprompted-reused-probe",
            name: "Reprompted Reused Probe",
            username: "admin2@example.com",
            password: probeStrongPassword,
            uris: ["https://admin2.example.com"],
            reprompt: 1
        )

        let report = try await VaultHealthAnalyzer.analyze(
            accountID: fixture.accountID,
            database: fixture.database,
            keyring: fixture.keyring
        )

        #expect(report.weakFindings.isEmpty)
        #expect(report.reusedGroups.isEmpty)
        #expect(report.overallSeverity == .good)

        await fixture.cleanup()
    }
}
