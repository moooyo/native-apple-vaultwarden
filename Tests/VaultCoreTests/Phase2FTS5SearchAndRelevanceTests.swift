import Foundation
import Testing
import VaultCore
import VaultCoreAPI
import VaultPrimitives
import VaultAutoFillEngine

@Suite("Phase 2 Track 2B: Encrypted FTS5 Security Oracle, Relevance & Benchmark")
struct Phase2FTS5SearchAndRelevanceTests {
    @Test("Security Oracle: denylisted secret fields and reprompt!=0 notes/fields NEVER appear in search results")
    func securityOracleZeroLeakageAcrossAllDenylistedFields() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let accountFixture = try harness.server.addAccount(
            email: "oracle@example.com",
            password: "OracleMasterPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )

        let outcome = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: accountFixture.email,
                password: accountFixture.password
            )
        )
        guard case .authenticated(let info) = outcome else {
            Issue.record("Expected authenticated login outcome")
            return
        }

        // Unique sentinels for every single denylisted field.
        let sentinelPassword = "SNTL_PASSWORD_918273"
        let sentinelTOTP = "SNTLTOTPSECRETBASE32XYZ"
        let sentinelURIQuery = "SNTL_URI_QUERY_SECRET_4455"
        let sentinelPasskeyKeyValue = "SNTL_PASSKEY_PRIVKEY_7788"
        let sentinelCardFullNumber = "4532998877661234"
        let sentinelCardPrefix = "45329988"
        let sentinelCardCVV = "9471"
        let sentinelSSN = "SNTL_SSN_664422"
        let sentinelPassport = "SNTL_PASSPORT_883311"
        let sentinelLicense = "SNTL_LICENSE_552200"
        let sentinelSSHPrivateKey = "SNTL_SSH_PRIVATE_KEY_BEGIN_OPENSSH"
        let sentinelSSHPublicKeyBody = "AAAAC3NzaC1lZDI1NTE5AAAAISNTLPUBKEYBODY999999"
        let sentinelHiddenFieldName = "SNTL_HIDDEN_FIELD_NAME_1122"
        let sentinelHiddenFieldValue = "SNTL_HIDDEN_FIELD_VALUE_3344"
        let sentinelPasswordHistory = "SNTL_OLD_HISTORY_PASSWORD_6677"
        let sentinelRepromptNotes = "SNTL_REPROMPT_PROTECTED_NOTE_9900"
        let sentinelRepromptField = "SNTL_REPROMPT_PROTECTED_FIELD_8811"

        // Positive allowlisted tokens that MUST remain searchable.
        let allowedNoteToken = "ALLOWED_PUBLIC_NOTE_TOKEN_42"
        let allowedTextFieldToken = "ALLOWED_CUSTOM_TEXT_TOKEN_42"
        let allowedSSHFingerprint = "SHA256:ALLOWEDSSHFINGERPRINT42"
        let allowedSSHComment = "alice-workstation-comment42"

        // 1. Login with password, TOTP, query-string URI, passkey keyValue, hidden field, text field, notes, and passwordHistory.
        let loginCipher = PlaintextCipher(
            id: "oracle-login",
            type: .login,
            name: "Oracle Login Entry",
            notes: "Regular note containing \(allowedNoteToken)",
            reprompt: 0,
            login: PlaintextLogin(
                username: "oracle-user",
                password: sentinelPassword,
                totp: "otpauth://totp/Oracle?secret=\(sentinelTOTP)",
                uris: [
                    PlaintextUri(uri: "https://portal.github.com/account/settings?token=\(sentinelURIQuery)#frag"),
                ],
                passkeys: [
                    PlaintextPasskey(
                        credentialID: "cred-1",
                        keyValue: sentinelPasskeyKeyValue,
                        rpID: "passkey.example.com"
                    ),
                ]
            ),
            fields: [
                PlaintextField(type: .hidden, name: sentinelHiddenFieldName, value: sentinelHiddenFieldValue),
                PlaintextField(type: .text, name: "Department", value: allowedTextFieldToken),
            ],
            passwordHistory: [
                PlaintextPasswordHistory(password: sentinelPasswordHistory, lastUsedDate: Date(timeIntervalSince1970: 1_700_000_000)),
            ]
        )

        // 2. Payment card with full card number and CVV (`code`).
        let cardCipher = PlaintextCipher(
            id: "oracle-card",
            type: .card,
            name: "Oracle Corporate Card",
            card: PlaintextCard(
                cardholderName: "Alice Oracle",
                brand: "Visa",
                number: sentinelCardFullNumber,
                expMonth: "12",
                expYear: "2030",
                code: sentinelCardCVV
            )
        )

        // 3. Identity with SSN, passportNumber, licenseNumber, and allowed city/company.
        let identityCipher = PlaintextCipher(
            id: "oracle-identity",
            type: .identity,
            name: "Oracle Identity Profile",
            identity: PlaintextIdentity(
                firstName: "Alice",
                lastName: "Oracle",
                city: "Cupertino",
                company: "OpenVault Labs",
                email: "alice@openvault.example",
                ssn: sentinelSSN,
                passportNumber: sentinelPassport,
                licenseNumber: sentinelLicense
            )
        )

        // 4. SSH Key with privateKey, full publicKey body + comment, and fingerprint.
        let sshCipher = PlaintextCipher(
            id: "oracle-ssh",
            type: .sshKey,
            name: "Oracle Deploy Key",
            sshKey: PlaintextSshKey(
                privateKey: sentinelSSHPrivateKey,
                publicKey: "ssh-ed25519 \(sentinelSSHPublicKeyBody) \(allowedSSHComment)",
                keyFingerprint: allowedSSHFingerprint
            )
        )

        // 5. Reprompt-protected cipher (`reprompt = 1`) with notes and non-hidden custom field.
        let repromptCipher = PlaintextCipher(
            id: "oracle-reprompt",
            type: .secureNote,
            name: "Master Reprompt Vault Secret",
            notes: sentinelRepromptNotes,
            reprompt: 1,
            secureNote: PlaintextSecureNote(),
            fields: [
                PlaintextField(type: .text, name: "RecoveryHint", value: sentinelRepromptField),
            ]
        )

        let nowISO = "2026-06-01T12:00:00.000Z"
        var rows: [CipherRow] = []
        for plaintext in [loginCipher, cardCipher, identityCipher, sshCipher, repromptCipher] {
            let encrypted = try await harness.keyring.encryptCipher(
                accountID: info.id,
                plaintext: plaintext,
                generatePerItemKey: false
            )
            let blob = try encrypted.payload.encodedJSON()
            rows.append(
                CipherRow(
                    id: plaintext.id!,
                    accountID: info.id,
                    type: plaintext.type.rawValue,
                    folderID: plaintext.folderID,
                    organizationID: plaintext.organizationID,
                    favorite: plaintext.favorite,
                    reprompt: plaintext.reprompt,
                    edit: true,
                    viewPassword: true,
                    revisionDate: nowISO,
                    creationDate: nowISO,
                    deletedDate: nil,
                    archivedDate: nil,
                    encName: encrypted.encName.stringValue,
                    encNotes: encrypted.encNotes?.stringValue,
                    encBlob: blob,
                    encCipherKey: encrypted.encCipherKey?.stringValue
                )
            )
        }
        try await harness.database.upsertCiphers(rows)
        try await harness.container.syncSearchIndex(accountID: info.id)

        // EVERY SINGLE denylisted sentinel MUST return 0 search results!
        let denylistedSentinels = [
            sentinelPassword,
            sentinelTOTP,
            sentinelURIQuery,
            sentinelPasskeyKeyValue,
            sentinelCardFullNumber,
            sentinelCardPrefix,
            sentinelCardCVV,
            sentinelSSN,
            sentinelPassport,
            sentinelLicense,
            sentinelSSHPrivateKey,
            sentinelSSHPublicKeyBody,
            sentinelHiddenFieldName,
            sentinelHiddenFieldValue,
            sentinelPasswordHistory,
            sentinelRepromptNotes,
            sentinelRepromptField,
        ]

        for sentinel in denylistedSentinels {
            let hits = try await harness.container.searchSummaries(
                accountID: info.id,
                query: sentinel,
                scope: .active,
                typeFilter: nil,
                folderID: nil
            )
            #expect(hits.isEmpty, "Denylisted sentinel leaked into search index: \(sentinel)")
        }

        // Verify allowlisted non-secret fields ARE searchable:
        // - Domain & path (without query string)
        let domainHits = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "hub settings",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(domainHits.map(\.id) == ["oracle-login"])

        // - Notes when reprompt == 0
        let noteHits = try await harness.container.searchSummaries(
            accountID: info.id,
            query: allowedNoteToken,
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(noteHits.map(\.id) == ["oracle-login"])

        // - Non-hidden custom field when reprompt == 0
        let fieldHits = try await harness.container.searchSummaries(
            accountID: info.id,
            query: allowedTextFieldToken,
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(fieldHits.map(\.id) == ["oracle-login"])

        // - Card last-4 digits ONLY
        let cardLast4Hits = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "1234",
            scope: .active,
            typeFilter: .card,
            folderID: nil
        )
        #expect(cardLast4Hits.map(\.id) == ["oracle-card"])

        // - Non-sensitive identity attributes (company/city)
        let identityHits = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "Cupertino",
            scope: .active,
            typeFilter: .identity,
            folderID: nil
        )
        #expect(identityHits.map(\.id) == ["oracle-identity"])

        // - SSH fingerprint & public-key comment
        let sshCommentHits = try await harness.container.searchSummaries(
            accountID: info.id,
            query: allowedSSHComment,
            scope: .active,
            typeFilter: .sshKey,
            folderID: nil
        )
        #expect(sshCommentHits.map(\.id) == ["oracle-ssh"])

        let sshFingerprintHits = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "ALLOWEDSSHFINGERPRINT42",
            scope: .active,
            typeFilter: .sshKey,
            folderID: nil
        )
        #expect(sshFingerprintHits.map(\.id) == ["oracle-ssh"])

        // - Reprompt item's own name IS still searchable
        let repromptNameHits = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "Master Reprompt",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(repromptNameHits.map(\.id) == ["oracle-reprompt"])
    }

    @Test("VaultContainer.searchSummaries preserves BM25 relevance order, CJK substrings, metacharacter safety, and folder-name indexing")
    func coreSearchRelevanceCJKMetacharactersAndFolderSync() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let accountFixture = try harness.server.addAccount(
            email: "relevance@example.com",
            password: "RelevancePassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )

        let outcome = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: accountFixture.email,
                password: accountFixture.password
            )
        )
        guard case .authenticated(let info) = outcome else {
            Issue.record("Expected authenticated login outcome")
            return
        }

        let folder = try await harness.container.createFolder(accountID: info.id, name: "CloudOps")

        // Create notes-only match with alphabetically earlier name ("Alpha") vs name match ("Zebra").
        let notesMatch = try await harness.container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .secureNote,
                name: "Alpha Reference Document",
                notes: "Mentions nebula infrastructure once in the body.",
                secureNote: PlaintextSecureNote()
            )
        )
        let nameMatch = try await harness.container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Zebra Nebula Console",
                folderID: folder.id,
                login: PlaintextLogin(
                    username: "ops@example.com",
                    password: "pw",
                    uris: [PlaintextUri(uri: "https://github.com/nebula/console")]
                )
            )
        )
        let cjkShort = try await harness.container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .login,
                name: "招行掌上生活",
                login: PlaintextLogin(username: "cmb-user", password: "pw")
            )
        )
        let cjkLong = try await harness.container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .login,
                name: "中国招商银行网银",
                login: PlaintextLogin(username: "cmb-web", password: "pw")
            )
        )

        // BM25 ranking: name match ("Zebra Nebula Console") MUST come before notes match ("Alpha Reference Document").
        let nebulaHits = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "nebula",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(nebulaHits.map(\.id) == [nameMatch.id, notesMatch.id])

        // Domain substring ("hub" -> github.com).
        let hubHits = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "hub",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(hubHits.map(\.id) == [nameMatch.id])

        // CJK 2-char fallback & 4-char FTS5 trigram.
        let cjk2Hits = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "招行",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(cjk2Hits.map(\.id) == [cjkShort.id])

        let cjk4Hits = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "招商银行",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(cjk4Hits.map(\.id) == [cjkLong.id])

        // Folder name search & incremental re-indexing after renameFolder.
        let folderHitsBefore = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "CloudOps",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(folderHitsBefore.map(\.id) == [nameMatch.id])

        _ = try await harness.container.renameFolder(accountID: info.id, folderID: folder.id, name: "InfraPlatform")
        let folderHitsAfter = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "InfraPlatform",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(folderHitsAfter.map(\.id) == [nameMatch.id])

        // FTS5 metacharacters never throw syntax errors.
        let metacharHits = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "a\"b*c:d OR NOT",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(metacharHits.isEmpty)
    }

    @Test("Benchmark: VaultContainer.searchSummaries over 2,050 ciphers completes in under 15 ms")
    func coreSearchSummariesLatencyBenchmarkOver2050Ciphers() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let accountFixture = try harness.server.addAccount(
            email: "bench@example.com",
            password: "BenchmarkPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )

        let outcome = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: accountFixture.email,
                password: accountFixture.password
            )
        )
        guard case .authenticated(let info) = outcome else {
            Issue.record("Expected authenticated login outcome")
            return
        }

        let totalCount = 2_050
        let nowISO = "2026-06-01T12:00:00.000Z"

        // Reuse one encrypted boilerplate cipher template for the bulk rows so seeding 2,050 rows is fast in CI,
        // plus one unique encrypted target cipher.
        let fillerEncrypted = try await harness.keyring.encryptCipher(
            accountID: info.id,
            plaintext: PlaintextCipher(
                type: .login,
                name: "Standard Enterprise Service",
                notes: "Routine operational documentation.",
                login: PlaintextLogin(
                    username: "service@example.com",
                    password: "filler-password",
                    uris: [PlaintextUri(uri: "https://internal.example.org/app")]
                )
            ),
            generatePerItemKey: false
        )
        let fillerBlob = try fillerEncrypted.payload.encodedJSON()

        let targetEncrypted = try await harness.keyring.encryptCipher(
            accountID: info.id,
            plaintext: PlaintextCipher(
                id: "bench-target",
                type: .login,
                name: "Quantum GitHub Gateway",
                notes: "Primary gateway login.",
                login: PlaintextLogin(
                    username: "quantum-admin",
                    password: "target-secret-password",
                    uris: [PlaintextUri(uri: "https://gateway.github.com/admin")]
                )
            ),
            generatePerItemKey: false
        )
        let targetBlob = try targetEncrypted.payload.encodedJSON()

        var rows: [CipherRow] = []
        rows.reserveCapacity(totalCount)
        for index in 0..<(totalCount - 1) {
            rows.append(
                CipherRow(
                    id: String(format: "bulk-%04d", index),
                    accountID: info.id,
                    type: CipherType.login.rawValue,
                    revisionDate: nowISO,
                    creationDate: nowISO,
                    encName: fillerEncrypted.encName.stringValue,
                    encNotes: fillerEncrypted.encNotes?.stringValue,
                    encBlob: fillerBlob
                )
            )
        }
        rows.append(
            CipherRow(
                id: "bench-target",
                accountID: info.id,
                type: CipherType.login.rawValue,
                revisionDate: nowISO,
                creationDate: nowISO,
                encName: targetEncrypted.encName.stringValue,
                encNotes: targetEncrypted.encNotes?.stringValue,
                encBlob: targetBlob
            )
        )

        try await harness.database.upsertCiphers(rows)

        // Warm summary cache and FTS5 index (250-item batched backfill).
        _ = try await harness.container.vaultSnapshot(accountID: info.id, scope: .active)
        try await harness.container.syncSearchIndex(accountID: info.id)

        // Warm one query to populate WAL read-pool statement cache.
        _ = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "enterprise",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )

        let clock = ContinuousClock()
        let start = clock.now
        let hits = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "quantum hub",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        let elapsed = start.duration(to: clock.now)

        #expect(hits.map(\.id) == ["bench-target"])
        #expect(elapsed < .milliseconds(15))
    }

    @Test("Dual-tier SQLCipher isolation: search index lives in UserKey-encrypted DB, closes on lock, and deletes on signOut")
    func dualTierUserKeySearchIndexLifecycleAndIsolation() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "dual-tier@example.com",
            password: "DualTierSearchPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let info) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        ) else {
            Issue.record("Expected sign-in to succeed")
            return
        }

        _ = try await harness.container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .secureNote,
                name: "TopSecretArchitectureNote",
                notes: "UniqueDualTierSearchToken991"
            )
        )

        let searchHits = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "UniqueDualTierSearchToken991",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(searchHits.count == 1)
        #expect(await harness.container.hasOpenSearchIndexDatabase(accountID: info.id) == true)

        // Verify the derived search index DB file exists on disk under `search-indexes/`
        // and CANNOT be opened with the main database's device Keychain passphrase.
        let indexDir = try #require(harness.database.searchIndexDirectoryURL)
        let indexURL = VaultSearchIndexDatabase.databaseURL(for: info.id, in: indexDir)
        #expect(FileManager.default.fileExists(atPath: indexURL.path))

        let wrong32ByteKey = Data(harness.databasePassphrase.prefix(32))
        #expect(throws: VaultStorageError.self) {
            _ = try VaultSearchIndexDatabase(databaseURL: indexURL, key: wrong32ByteKey)
        }

        // Locking MUST immediately close the UserKey-encrypted search index DB handle.
        _ = await harness.container.lock(accountID: info.id)
        #expect(await harness.container.hasOpenSearchIndexDatabase(accountID: info.id) == false)

        // Unlocking again reopens the existing persisted index DB seamlessly.
        _ = try await harness.container.unlockWithMasterPassword(
            accountID: info.id,
            password: fixture.password
        )
        let postUnlockHits = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "UniqueDualTierSearchToken991",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(postUnlockHits.count == 1)

        // Signing out MUST close, delete the per-account search index file, and drop AccountRuntime completely.
        try await harness.container.signOut(accountID: info.id)
        #expect(await harness.container.hasOpenSearchIndexDatabase(accountID: info.id) == false)
        #expect(harness.container.hasAccountRuntime(accountID: info.id) == false)
        #expect(FileManager.default.fileExists(atPath: indexURL.path) == false)
    }

    @Test("ProjectionCoordinator self-heals pending revisions after simulated crash, keeps recordUse hot-only, and retries deferred targets")
    func projectionCoordinatorCrashCatchUpSelectiveRecentsAndRetry() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-projection-test-\(UUID().uuidString.lowercased())")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let dbURL = dir.appendingPathComponent("main.sqlite")
        let passphrase = Data("projection-test-passphrase-32b!!".utf8)
        let db = try VaultDatabase(databaseURL: dbURL, passphrase: passphrase, mode: .readWrite)
        let snapshotStore = AutoFillSnapshotStore(directoryURL: dir.appendingPathComponent("snapshots"))
        let keychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "test.group", service: "test.proj"),
            itemStore: InMemoryKeychainItemStore(),
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
        let server = MockBitwardenServer()
        let apiFactory: VaultAPIClientFactory = { env, auth in
            let cfg = URLSessionConfiguration.ephemeral
            cfg.protocolClasses = [VaultCoreStubURLProtocol.self]
            return BitwardenAPIClient(
                environment: env,
                transport: HTTPTransport(pinnedSPKISHA256: env.pinnedSPKISHA256, baseConfiguration: cfg),
                authMiddleware: auth
            )
        }

        let keyring = VaultKeyring()
        let container = VaultContainer(
            database: db,
            keyring: keyring,
            keychain: keychain,
            snapshotStore: snapshotStore,
            apiClientFactory: apiFactory
        )

        let fixture = try server.addAccount(
            email: "proj@example.com",
            password: "ProjectionCoordinator!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let info) = try await container.signIn(
            LoginRequest(
                serverURL: server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        ) else {
            Issue.record("Expected sign-in to succeed")
            return
        }

        let created = try await container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .login,
                name: "GitHub Main",
                login: PlaintextLogin(username: "dev", password: "pw")
            )
        )

        // Settle the independent create acknowledgement and publication before
        // measuring the effect of recordUse alone, even under a slow test host.
        _ = try await container.sync(accountID: info.id, forceFullSync: true)
        try #require(try await db.outbox(accountID: info.id).isEmpty)
        let snapKey1 = try await keyring.deriveAutoFillSnapshotKey(accountID: info.id)
        defer { snapKey1.erase() }
        let reader1 = try await snapshotStore.openSnapshot(accountID: info.id, snapshotKey: snapKey1)
        let genBeforeUse = reader1.generation
        #expect(reader1.cipherCount == 1)
        reader1.close()

        // 1. Selective hot path: `recordUse` updates `recents.ovrec` WITHOUT rewriting `.ovsnap` generation.
        try await container.recordUse(accountID: info.id, cipherID: created.id, context: "test")
        let readerAfterUse = try await snapshotStore.openSnapshot(accountID: info.id, snapshotKey: snapKey1)
        #expect(readerAfterUse.generation == genBeforeUse)
        #expect(readerAfterUse.metadata.recentCipherIDs == [readerAfterUse.resolveCipherID(created.id)])
        readerAfterUse.close()
        #expect(try await db.pendingProjectionTargets(accountID: info.id)[.autofillRecents] == nil)

        // 2. Simulate crash after writing a new cipher directly to SQLCipher (before projections publish).
        _ = await container.lock(accountID: info.id)
        try await db.upsertCiphers([
            CipherRow(
                id: "crashed-cipher-2",
                accountID: info.id,
                type: CipherType.login.rawValue,
                revisionDate: "2026-12-14T00:00:00Z",
                creationDate: "2026-12-14T00:00:00Z",
                encName: "2.iv|ct|mac"
            ),
        ])
        let pendingBeforeUnlock = try await db.pendingProjectionTargets(accountID: info.id)
        #expect(pendingBeforeUnlock[.autofillSnapshot] != nil)

        // Unlocking automatically heals the stale `.ovsnap` projection and advances `projection_cursor`.
        _ = try await container.unlockWithMasterPassword(accountID: info.id, password: fixture.password)
        let snapKey2 = try await keyring.deriveAutoFillSnapshotKey(accountID: info.id)
        defer { snapKey2.erase() }
        let healedReader = try await snapshotStore.openSnapshot(accountID: info.id, snapshotKey: snapKey2)
        #expect(healedReader.generation == genBeforeUse + 1)
        #expect(healedReader.cipherCount == 2)
        healedReader.close()
        #expect(try await db.pendingProjectionTargets(accountID: info.id)[.autofillSnapshot] == nil)

        // 3. Deferred failure retry: if a handler returns `false`, cursor stays behind and retries cleanly.
        let coordinator = ProjectionCoordinator(database: db)
        let targetRev = try await db.bumpVaultRevision(accountID: info.id, dirtyTargets: [.sshIdentities])
        await coordinator.reconcile(
            accountID: info.id,
            targets: [.sshIdentities],
            handlers: ProjectionCoordinator.Handlers(
                publishAutoFillSnapshot: { _ in true },
                publishAutoFillRecents: { _ in true },
                publishSSHIdentities: { _ in false },
                publishOSCredentialStore: { _ in true }
            )
        )
        #expect(try await db.pendingProjectionTargets(accountID: info.id)[.sshIdentities] == targetRev)

        await coordinator.reconcile(
            accountID: info.id,
            targets: [.sshIdentities],
            handlers: ProjectionCoordinator.Handlers(
                publishAutoFillSnapshot: { _ in true },
                publishAutoFillRecents: { _ in true },
                publishSSHIdentities: { _ in true },
                publishOSCredentialStore: { _ in true }
            )
        )
        #expect(try await db.pendingProjectionTargets(accountID: info.id)[.sshIdentities] == nil)
    }

    @Test("Zero-secret search indexing never decrypts secret fields (passwords, TOTP, CVV, SSN, private keys, hidden fields)")
    func zeroSecretSearchIndexingNeverDecryptsSecrets() async throws {
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: "acct-zero-sec", userKey: userKey)

        // Deliberately bogus/corrupt Type-2 EncString that ALWAYS throws on decrypt.
        let corruptSecret = EncString(
            type: .aesCbc256_HmacSha256_B64,
            iv: Data(repeating: 0x11, count: 16),
            ciphertext: Data(repeating: 0x22, count: 32),
            mac: Data(repeating: 0x33, count: 32)
        )

        let validName = try SymmetricCrypto.encrypt("Corporate Portal", using: userKey)
        let validNotes = try SymmetricCrypto.encrypt("Internal notes for 银行 portal", using: userKey)
        let validUser = try SymmetricCrypto.encrypt("alice@corp.example", using: userKey)
        let validURI = try SymmetricCrypto.encrypt("https://portal.corp.example/finance", using: userKey)
        let validRPID = try SymmetricCrypto.encrypt("portal.corp.example", using: userKey)
        let validFieldName = try SymmetricCrypto.encrypt("Department", using: userKey)
        let validFieldValue = try SymmetricCrypto.encrypt("研发中心", using: userKey)
        let validCardBrand = try SymmetricCrypto.encrypt("Visa", using: userKey)
        let validCardNumber = try SymmetricCrypto.encrypt("4111-2222-3333-9876", using: userKey)
        let validEmail = try SymmetricCrypto.encrypt("id@corp.example", using: userKey)
        let validSSHFingerprint = try SymmetricCrypto.encrypt("SHA256:abcdef1234", using: userKey)

        let payload = CipherPayload(
            login: LoginModel(
                username: validUser,
                password: corruptSecret,
                totp: corruptSecret,
                uris: [LoginUriModel(uri: validURI, match: .domain)],
                fido2Credentials: [
                    Fido2CredentialModel(
                        keyValue: corruptSecret,
                        rpId: validRPID
                    ),
                ]
            ),
            card: CardModel(
                brand: validCardBrand,
                number: validCardNumber,
                code: corruptSecret
            ),
            identity: IdentityModel(
                email: validEmail,
                ssn: corruptSecret,
                passportNumber: corruptSecret,
                licenseNumber: corruptSecret
            ),
            sshKey: SshKeyModel(
                privateKey: corruptSecret,
                keyFingerprint: validSSHFingerprint
            ),
            fields: [
                FieldModel(type: .text, name: validFieldName, value: validFieldValue),
                FieldModel(type: .hidden, name: corruptSecret, value: corruptSecret),
            ],
            passwordHistory: [
                PasswordHistoryModel(password: corruptSecret, lastUsedDate: Date()),
            ]
        )

        let record = CipherRecordInput(
            id: "c-corrupt-secrets",
            accountID: "acct-zero-sec",
            type: .login,
            reprompt: 0,
            revisionDate: Date(),
            encName: validName,
            encNotes: validNotes,
            encBlob: try payload.encodedJSON()
        )

        // 1. decryptSearchDocument MUST succeed without touching any secret ciphertext.
        let doc = try await keyring.decryptSearchDocument(accountID: "acct-zero-sec", record: record)
        #expect(doc.name == "Corporate Portal")
        #expect(doc.loginUsername == "alice@corp.example")
        #expect(doc.cardLastFour == "9876")
        #expect(doc.hasTOTP == true)
        #expect(doc.hasPasskey == true)
        #expect(doc.customFields.count == 1)
        #expect(doc.customFields[0].value == "研发中心")

        // 2. Full decryptDetail MUST fail because secret fields are corrupt.
        await #expect(throws: VaultKeyringError.decryptionFailed) {
            _ = try await keyring.decryptDetail(accountID: "acct-zero-sec", record: record)
        }

        // 3. For reprompt != 0, even corrupt notes & non-hidden fields MUST NOT be decrypted.
        let repromptRecord = CipherRecordInput(
            id: "c-reprompt-corrupt",
            accountID: "acct-zero-sec",
            type: .secureNote,
            reprompt: 1,
            revisionDate: Date(),
            encName: validName,
            encNotes: corruptSecret,
            encBlob: try CipherPayload(
                fields: [FieldModel(type: .text, name: corruptSecret, value: corruptSecret)]
            ).encodedJSON()
        )
        let repromptDoc = try await keyring.decryptSearchDocument(accountID: "acct-zero-sec", record: repromptRecord)
        #expect(repromptDoc.name == "Corporate Portal")
        #expect(repromptDoc.notes == nil)
        #expect(repromptDoc.customFields.isEmpty)
    }

    @Test("Short 1-2 char CJK queries search full allowlisted fields (notes, folder, fields, URI path) while excluding reprompt/hidden secrets")
    func cjkTwoCharFullFieldSearchAndSecretExclusion() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-cjk-search-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let indexURL = VaultSearchIndexDatabase.databaseURL(for: "acct-cjk", in: dir)
        let key = Data(repeating: 0x5A, count: 32)
        let indexDB = try VaultSearchIndexDatabase(databaseURL: indexURL, key: key)

        let entries: [CipherSearchIndexEntry] = [
            CipherSearchIndexEntry(
                cipherID: "c-note",
                accountID: "acct-cjk",
                contentHash: Data([0x01]),
                name: "General Entry",
                notes: "包含社保缴费记录和明细"
            ),
            CipherSearchIndexEntry(
                cipherID: "c-folder",
                accountID: "acct-cjk",
                contentHash: Data([0x02]),
                name: "Cloud Account",
                folder: "银行金融"
            ),
            CipherSearchIndexEntry(
                cipherID: "c-field",
                accountID: "acct-cjk",
                contentHash: Data([0x03]),
                name: "Internal Tool",
                fields: "部门 研发部"
            ),
            CipherSearchIndexEntry(
                cipherID: "c-uri",
                accountID: "acct-cjk",
                contentHash: Data([0x04]),
                name: "Portal",
                uris: "example.com/微信/login"
            ),
            CipherSearchIndexEntry(
                cipherID: "c-title-match",
                accountID: "acct-cjk",
                contentHash: Data([0x05]),
                name: "银行网银主账号",
                folder: "个人"
            ),
        ]
        try await indexDB.upsertEntries(entries)

        // 2-char CJK query hitting notes.
        let notePage = try await indexDB.querySummaries(
            accountID: "acct-cjk",
            request: SummaryQueryRequest(scope: .active, searchQuery: "社保", limit: 20)
        )
        #expect(notePage.items.map(\.id) == ["c-note"])

        // 2-char CJK query hitting both title and folder: title match must rank ahead of folder match.
        let bankPage = try await indexDB.querySummaries(
            accountID: "acct-cjk",
            request: SummaryQueryRequest(scope: .active, searchQuery: "银行", limit: 20)
        )
        #expect(bankPage.items.map(\.id) == ["c-title-match", "c-folder"])

        // 2-char CJK query hitting custom field.
        let fieldPage = try await indexDB.querySummaries(
            accountID: "acct-cjk",
            request: SummaryQueryRequest(scope: .active, searchQuery: "研发", limit: 20)
        )
        #expect(fieldPage.items.map(\.id) == ["c-field"])

        // 2-char CJK query hitting URI path.
        let uriPage = try await indexDB.querySummaries(
            accountID: "acct-cjk",
            request: SummaryQueryRequest(scope: .active, searchQuery: "微信", limit: 20)
        )
        #expect(uriPage.items.map(\.id) == ["c-uri"])

        try await indexDB.suspendAndClose()
    }
}
