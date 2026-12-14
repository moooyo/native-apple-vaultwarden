import Dispatch
import Foundation
import SQLCipher
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("Phase 2 Track 2B: Production SQLCipher, WAL Read Pool, Statement Cache & FTS5")
struct Phase2SQLCipherFTS5Tests {
    private struct PragmaSnapshot: Sendable {
        let sync: Int
        let secureDelete: Int
        let journal: String
        let pageSize: Int
    }

    private struct PrefColumnInfo: Sendable {
        let storageType: String
        let rawValue: String
    }

    @Test("Raw-key 32-byte open/reopen enforces cipher_compatibility=4, synchronous=FULL, WAL, secure_delete, and ISO-8601 app_preference.updated_at")
    func rawKeyPragmasAndISO8601PreferenceTimestamp() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let dbURL = dir.appendingPathComponent("rawkey-pragmas.sqlite")
        let key = TestDBFactory.makePassphrase(0x7A)

        let db = try VaultDatabase(databaseURL: dbURL, passphrase: key, mode: .readWrite)
        #expect(try await db.schemaVersion() == SchemaMigrations.currentVersion)

        // V6 main database must store ZERO plaintext search index tables (`cipher_fts` / `cipher_search_meta`).
        let legacyTableCount = try await db.inTransaction { isolatedDB -> Int in
            let stmt = try isolatedDB.prepare("""
            SELECT count(*) FROM sqlite_master
            WHERE name IN ('cipher_fts', 'cipher_search_meta');
            """)
            #expect(try stmt.step() == .row)
            return stmt.int(at: 0) ?? -1
        }
        #expect(legacyTableCount == 0)

        let pragmaValues = try await db.inTransaction { isolatedDB -> PragmaSnapshot in
            let syncStmt = try isolatedDB.prepare("PRAGMA synchronous;")
            #expect(try syncStmt.step() == .row)
            let syncVal = syncStmt.int(at: 0) ?? -1

            let sdStmt = try isolatedDB.prepare("PRAGMA secure_delete;")
            #expect(try sdStmt.step() == .row)
            let sdVal = sdStmt.int(at: 0) ?? -1

            let jmStmt = try isolatedDB.prepare("PRAGMA journal_mode;")
            #expect(try jmStmt.step() == .row)
            let jmVal = (jmStmt.text(at: 0) ?? "").lowercased()

            let psStmt = try isolatedDB.prepare("PRAGMA cipher_page_size;")
            #expect(try psStmt.step() == .row)
            let psVal = psStmt.int(at: 0) ?? -1

            return PragmaSnapshot(sync: syncVal, secureDelete: sdVal, journal: jmVal, pageSize: psVal)
        }

        // PRAGMA synchronous = FULL corresponds to integer 2 in SQLite.
        #expect(pragmaValues.sync == 2)
        #expect(pragmaValues.secureDelete == 1)
        #expect(pragmaValues.journal == "wal")
        #expect(pragmaValues.pageSize == 4096)

        // Verify `app_preference.updated_at` stores ISO-8601 TEXT (matching DDL `updated_at TEXT NOT NULL`).
        let fixedDate = Date(timeIntervalSince1970: 1_767_225_600)
        try await db.setPreferenceJSON("{\"autoLock\":\"immediately\"}", forKey: "policy.lock", at: fixedDate)

        let prefColumnInfo = try await db.inTransaction { isolatedDB -> PrefColumnInfo in
            let stmt = try isolatedDB.prepare("SELECT typeof(updated_at), updated_at FROM app_preference WHERE key = ?1;")
            try stmt.bind("policy.lock", at: 1)
            #expect(try stmt.step() == .row)
            return PrefColumnInfo(
                storageType: stmt.text(at: 0) ?? "",
                rawValue: stmt.text(at: 1) ?? ""
            )
        }
        #expect(prefColumnInfo.storageType == "text")
        #expect(BitwardenJSON.parseISO8601Date(prefColumnInfo.rawValue) == fixedDate)

        // Suspend (finalizes statement cache and runs wal_checkpoint(TRUNCATE))
        // then reopen with the exact same 32-byte raw key and verify persistence.
        try await db.suspendAndClose()
        try await db.reopen(passphrase: key)
        #expect(try await db.preferenceJSON(forKey: "policy.lock") == "{\"autoLock\":\"immediately\"}")

        try await db.suspendAndClose()
    }

    @Test("WAL read pool executes concurrent searchCipherIDs while writer holds an open BEGIN IMMEDIATE transaction")
    func walReadPoolNonBlockingDuringWriterTransaction() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let indexURL = VaultSearchIndexDatabase.databaseURL(for: "acct-1", in: dir)
        let userDerivedKey = TestDBFactory.makePassphrase(0x7B)

        let indexDB = try VaultSearchIndexDatabase(databaseURL: indexURL, key: userDerivedKey)
        #expect(await indexDB.hasReadPool == true)
        try await indexDB.upsertEntries([
            CipherSearchIndexEntry(
                cipherID: "c-gh",
                contentHash: Data([0x01]),
                name: "GitHub Enterprise",
                subtitle: "octocat",
                uris: "github.com/login",
                domainsFolded: "github.com"
            ),
        ])

        let (enteredStream, enteredContinuation) = AsyncStream<Void>.makeStream()
        let releaseWriter = DispatchSemaphore(value: 0)

        let writerTask = Task.detached {
            try await indexDB.inTransaction { isolatedDB in
                let stmt = try isolatedDB.prepare("""
                INSERT INTO cipher_summary (
                    cipher_id, content_hash, scope_code, cipher_type,
                    name, name_folded, subtitle, subtitle_folded,
                    folder_id, organization_id, collection_ids_json,
                    favorite, reprompt, has_totp, has_passkey, has_attachments,
                    domains_json, domains_folded, icon_domain,
                    revision_date, has_pending_changes
                ) VALUES (
                    'c-uncommitted', X'02', 0, 1,
                    'Tmp', 'tmp', NULL, '',
                    NULL, NULL, NULL,
                    0, 0, 0, 0, 0,
                    NULL, '', NULL,
                    0, 0
                );
                """)
                try stmt.stepDone()
                enteredContinuation.yield(())
                enteredContinuation.finish()
                // Hold the BEGIN IMMEDIATE write transaction open until the concurrent reader finishes.
                _ = releaseWriter.wait(timeout: .now() + .seconds(5))
            }
        }

        var enteredIterator = enteredStream.makeAsyncIterator()
        let entered = await enteredIterator.next() != nil
        #expect(entered)

        // While the writer holds the actor and SQLite's write lock, `searchCipherIDs` MUST complete
        // immediately on the WAL read pool and see the committed snapshot.
        let ids = try await indexDB.searchCipherIDs(
            query: "hub",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(ids == ["c-gh"])

        releaseWriter.signal()
        try await writerTask.value

        try await indexDB.suspendAndClose()

        // Verify wrong (device-level) key strictly fails to open the UserKey-encrypted index DB.
        let wrongDeviceKey = TestDBFactory.makePassphrase(0xEE)
        #expect(throws: VaultStorageError.self) {
            _ = try VaultSearchIndexDatabase(databaseURL: indexURL, key: wrongDeviceKey)
        }
    }

    @Test("SQLiteStatementCache reuses prepared statements, evicts LRU at capacity, and finalizes cleanly")
    func statementCacheReuseEvictionAndFinalize() throws {
        var rawDB: OpaquePointer?
        #expect(sqlite3_open_v2(":memory:", &rawDB, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nil) == SQLITE_OK)
        let db = try #require(rawDB)
        defer { sqlite3_close_v2(db) }

        let cache = SQLiteStatementCache(db: db, capacity: 2)
        let p1 = try cache.prepare(sql: "SELECT 1;")
        let p1Again = try cache.prepare(sql: "SELECT 1;")
        #expect(p1 == p1Again)
        #expect(cache.count == 1)

        _ = try cache.prepare(sql: "SELECT 2;")
        #expect(cache.count == 2)

        // Touch "SELECT 1;" so "SELECT 2;" becomes LRU and gets evicted when "SELECT 3;" is prepared.
        _ = try cache.prepare(sql: "SELECT 1;")
        _ = try cache.prepare(sql: "SELECT 3;")
        #expect(cache.count == 2)

        // Verify checked-out cached statement resets without finalizing on deinit.
        do {
            let stmt = try cache.statement(for: "SELECT 1;")
            #expect(try stmt.step() == .row)
            #expect(stmt.int(at: 0) == 1)
        }
        do {
            let stmt = try cache.statement(for: "SELECT 1;")
            #expect(try stmt.step() == .row)
            #expect(stmt.int(at: 0) == 1)
        }

        cache.finalizeAll()
        #expect(cache.count == 0)
    }

    @Test("In-memory search index database safely skips read pool and still supports FTS5 and short-token search")
    func inMemoryDatabaseSearchFallback() async throws {
        let indexDB = try VaultSearchIndexDatabase(
            databaseURL: URL(fileURLWithPath: ":memory:"),
            key: TestDBFactory.makePassphrase(0x7C)
        )
        #expect(await indexDB.hasReadPool == false)

        try await indexDB.upsertEntries([
            CipherSearchIndexEntry(
                cipherID: "c-mem",
                contentHash: Data([0xAA]),
                name: "GitHub InMemory",
                subtitle: "dev",
                uris: "github.com",
                domainsFolded: "github.com"
            ),
        ])

        #expect(try await indexDB.searchCipherIDs(
            query: "hub",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        ) == ["c-mem"])

        #expect(try await indexDB.searchCipherIDs(
            query: "gi",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        ) == ["c-mem"])

        try await indexDB.suspendAndClose()
    }

    @Test("FTS5 trigram handles English substrings, CJK 2-char fallback & 4-char trigram, metacharacters, BM25 ranking, filters, and clear cleanup")
    func fts5TrigramCJKMetacharactersBM25AndFilters() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let indexURL = VaultSearchIndexDatabase.databaseURL(for: "acct-1", in: dir)
        let indexDB = try VaultSearchIndexDatabase(databaseURL: indexURL, key: TestDBFactory.makePassphrase(0x7D))

        try await indexDB.upsertEntries([
            CipherSearchIndexEntry(
                cipherID: "c-github",
                contentHash: Data([1]),
                scope: .active,
                cipherType: .login,
                folderID: "f-dev",
                favorite: false,
                collectionIDs: ["col-eng"],
                name: "Source Control",
                subtitle: "alice",
                uris: "github.com/org/repo",
                folder: "Engineering",
                domainsFolded: "github.com"
            ),
            CipherSearchIndexEntry(
                cipherID: "c-cmb-short",
                contentHash: Data([2]),
                scope: .active,
                cipherType: .card,
                folderID: nil,
                name: "招行信用卡",
                subtitle: "Visa •••• 8888",
                domainsFolded: "cmbchina.com"
            ),
            CipherSearchIndexEntry(
                cipherID: "c-cmb-full",
                contentHash: Data([3]),
                scope: .active,
                cipherType: .login,
                folderID: nil,
                name: "中国招商银行个人网银",
                subtitle: "user-cmb",
                uris: "cmbchina.com/personal",
                domainsFolded: "cmbchina.com"
            ),
            CipherSearchIndexEntry(
                cipherID: "c-rank-notes",
                contentHash: Data([4]),
                scope: .active,
                cipherType: .secureNote,
                folderID: nil,
                favorite: false,
                name: "Alpha General Memo",
                notes: "Reference keyword hyperion appears only in notes."
            ),
            CipherSearchIndexEntry(
                cipherID: "c-rank-name",
                contentHash: Data([5]),
                scope: .active,
                cipherType: .login,
                folderID: nil,
                favorite: false,
                name: "Zebra Hyperion Portal",
                notes: "Unrelated description."
            ),
            CipherSearchIndexEntry(
                cipherID: "c-trashed",
                contentHash: Data([6]),
                scope: .trashed,
                cipherType: .login,
                name: "Trashed Hyperion",
                uris: "github.com/trashed",
                domainsFolded: "github.com"
            ),
        ])

        // 1. English domain substring via FTS5 trigram ("hub" -> github.com).
        let hubHits = try await indexDB.searchCipherIDs(
            query: "hub",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(hubHits == ["c-github"])

        // 2. CJK 2-character short-token fallback ("招行" -> "招行信用卡").
        let cjk2Hits = try await indexDB.searchCipherIDs(
            query: "招行",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(cjk2Hits == ["c-cmb-short"])

        // 3. CJK 4-character FTS5 trigram ("招商银行" -> "中国招商银行个人网银").
        let cjk4Hits = try await indexDB.searchCipherIDs(
            query: "招商银行",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(cjk4Hits == ["c-cmb-full"])

        // 4. Special FTS5 metacharacters must NEVER throw syntax errors (both Path 2 and Path 1).
        let metaHits1 = try await indexDB.searchCipherIDs(
            query: "a\"b*c:d OR NOT",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(metaHits1.isEmpty)

        let metaHits2 = try await indexDB.searchCipherIDs(
            query: "a\"b*c:d AND NOT NEAR^()",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(metaHits2.isEmpty)

        // 5. BM25 relevance ranking: name match (weight 10.0) MUST outrank notes match (weight 1.0).
        let rankedHits = try await indexDB.searchCipherIDs(
            query: "hyperion",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(rankedHits == ["c-rank-name", "c-rank-notes"])

        // 6. Scope, unfiledOnly, folderID, typeFilter, and collectionID SQL filters.
        let trashedHits = try await indexDB.searchCipherIDs(
            query: "hyperion",
            scope: .trashed,
            typeFilter: nil,
            folderID: nil
        )
        #expect(trashedHits == ["c-trashed"])

        let unfiledHubHits = try await indexDB.searchCipherIDs(
            query: "hub",
            scope: .active,
            typeFilter: nil,
            folderID: nil,
            unfiledOnly: true
        )
        #expect(unfiledHubHits.isEmpty)

        let collectionHits = try await indexDB.searchCipherIDs(
            query: "hub",
            scope: .active,
            typeFilter: .login,
            folderID: "f-dev",
            collectionID: "col-eng"
        )
        #expect(collectionHits == ["c-github"])

        let wrongCollectionHits = try await indexDB.searchCipherIDs(
            query: "hub",
            scope: .active,
            typeFilter: .login,
            folderID: "f-dev",
            collectionID: "col-other"
        )
        #expect(wrongCollectionHits.isEmpty)

        // 7. Clearing wipes `cipher_fts` and `cipher_search_meta` cleanly inside the transaction.
        try await indexDB.clear()
        #expect(try await indexDB.contentHashes().isEmpty)
        let residualFTSCount = try await indexDB.inTransaction { isolatedDB -> Int in
            let stmt = try isolatedDB.prepare("SELECT count(*) FROM cipher_fts;")
            #expect(try stmt.step() == .row)
            return stmt.int(at: 0) ?? -1
        }
        #expect(residualFTSCount == 0)

        try await indexDB.suspendAndClose()
    }

    @Test("Benchmark: FTS5 trigram search over 2,200 indexed ciphers completes in under 15 ms")
    func fts5SearchLatencyBenchmarkOver2200Ciphers() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let indexURL = VaultSearchIndexDatabase.databaseURL(for: "acct-bench", in: dir)
        let indexDB = try VaultSearchIndexDatabase(databaseURL: indexURL, key: TestDBFactory.makePassphrase(0x7E))

        let count = 2_200
        var entries: [CipherSearchIndexEntry] = []
        entries.reserveCapacity(count)

        for i in 0..<count {
            let id = String(format: "bench-%04d", i)
            let isTarget = (i == 1_337)
            let name = isTarget ? "Needle GitHub Production" : "Service Account \(i)"
            let uri = isTarget ? "github.com/needle/prod" : "service-\(i).internal.example/app"
            let domain = isTarget ? "github.com" : "service-\(i).internal.example"
            entries.append(
                CipherSearchIndexEntry(
                    cipherID: id,
                    contentHash: Data([UInt8(i & 0xFF), UInt8((i >> 8) & 0xFF)]),
                    name: name,
                    subtitle: "user\(i)@example.com",
                    uris: uri,
                    folder: "Folder \(i % 10)",
                    fields: "env production region us-west-\(i % 4)",
                    notes: "Operational metadata entry number \(i).",
                    domainsFolded: domain
                )
            )
        }

        try await indexDB.upsertEntries(entries)

        // Warm statement cache once before timing.
        _ = try await indexDB.searchCipherIDs(
            query: "service",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )

        let clock = ContinuousClock()
        let start = clock.now
        let hits = try await indexDB.searchCipherIDs(
            query: "hub needle",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        let elapsed = start.duration(to: clock.now)

        #expect(hits == ["bench-1337"])
        #expect(elapsed < .milliseconds(15))

        try await indexDB.suspendAndClose()
    }

    @Test("Keyset cursor pagination traverses all sort orders without duplicates or gaps and overviewStats aggregates counts accurately")
    func keysetCursorPaginationAndOverviewStats() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let indexURL = VaultSearchIndexDatabase.databaseURL(for: "acct-page", in: dir)
        let indexDB = try VaultSearchIndexDatabase(databaseURL: indexURL, key: TestDBFactory.makePassphrase(0x7F))

        var entries: [CipherSearchIndexEntry] = []
        for i in 0..<15 {
            let id = String(format: "item-%02d", i)
            let scope: VaultScope = i == 13 ? .archived : (i == 14 ? .trashed : .active)
            let cipherType: CipherType = i % 3 == 0 ? .card : (i % 2 == 0 ? .secureNote : .login)
            let folderID: String? = i < 5 ? "f-work" : nil
            entries.append(
                CipherSearchIndexEntry(
                    cipherID: id,
                    accountID: "acct-page",
                    contentHash: Data([UInt8(i)]),
                    scope: scope,
                    cipherType: cipherType,
                    folderID: folderID,
                    favorite: i % 4 == 0,
                    hasTOTP: i % 5 == 0,
                    revisionDate: Date(timeIntervalSince1970: Double(1_000 + (i % 5) * 100)),
                    name: i % 3 == 0 ? "SameName" : String(format: "Item-%02d", 15 - i)
                )
            )
        }
        try await indexDB.upsertEntries(entries)

        // Verify SQL-aggregated overview counts.
        let stats = try await indexDB.overviewStats(accountID: "acct-page", previewLimit: 20)
        #expect(stats.totalActiveCount == 13)
        #expect(stats.archivedCount == 1)
        #expect(stats.trashedCount == 1)
        #expect(stats.activeCountByFolder["f-work"] == 5)
        #expect(stats.unfiledCount == 8)
        #expect(stats.pinnedCount == 4) // 0, 4, 8, 12
        #expect(stats.codesCount == 3) // 0, 5, 10
        #expect(stats.pinnedSummaries.count == 4)

        // Verify every (sortOrder, sortPinnedFirst) combination walks all 13 active items in
        // page chunks of 4 with zero duplicates and exact parity with a single-page fetch.
        for sortPinnedFirst in [false, true] {
            for sortOrder in SummarySortOrder.allCases {
                let full = try await indexDB.querySummaries(
                    accountID: "acct-page",
                    request: SummaryQueryRequest(
                        scope: .active,
                        sortOrder: sortOrder,
                        sortPinnedFirst: sortPinnedFirst,
                        limit: 100
                    )
                )
                #expect(full.totalMatchedCount == 13)
                #expect(full.nextCursor == nil)

                var pagedIDs: [String] = []
                var cursor: SummaryPageCursor?
                var pageCount = 0
                repeat {
                    let page = try await indexDB.querySummaries(
                        accountID: "acct-page",
                        request: SummaryQueryRequest(
                            scope: .active,
                            sortOrder: sortOrder,
                            sortPinnedFirst: sortPinnedFirst,
                            cursor: cursor,
                            limit: 4
                        )
                    )
                    #expect(page.totalMatchedCount == 13)
                    pagedIDs.append(contentsOf: page.items.map(\.id))
                    cursor = page.nextCursor
                    pageCount += 1
                } while cursor != nil

                #expect(pageCount == 4) // 4 + 4 + 4 + 1 = 13
                #expect(pagedIDs == full.items.map(\.id))
                #expect(Set(pagedIDs).count == 13)
            }
        }

        try await indexDB.suspendAndClose()
    }

    @Test("V7 vault_revision and projection_cursor advance atomically per target on cipher writes and recordUse")
    func vaultRevisionAndProjectionCursorSemantics() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let dbURL = dir.appendingPathComponent("rev-cursor.sqlite")
        let db = try VaultDatabase(databaseURL: dbURL, passphrase: TestDBFactory.makePassphrase(0x80))

        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-rev"))
        #expect(try await db.pendingProjectionTargets(accountID: "acct-rev").isEmpty)

        // 1. Upserting a login cipher advances autofillSnapshot & osCredentialStore, NOT sshIdentities or autofillRecents.
        try await db.upsertCiphers([
            TestDBFactory.makeCipher(id: "c-login", accountID: "acct-rev", type: .login),
        ])
        let afterLogin = try await db.vaultRevisionState(accountID: "acct-rev")
        #expect(afterLogin.revision == 1)
        #expect(afterLogin.autofillSnapshotRevision == 1)
        #expect(afterLogin.osCredentialStoreRevision == 1)
        #expect(afterLogin.sshIdentitiesRevision == 0)
        #expect(afterLogin.autofillRecentsRevision == 0)

        // Advance cursors for snapshot & OS store.
        try await db.advanceProjectionCursor(accountID: "acct-rev", target: .autofillSnapshot, appliedRevision: 1)
        try await db.advanceProjectionCursor(accountID: "acct-rev", target: .osCredentialStore, appliedRevision: 1)
        #expect(try await db.pendingProjectionTargets(accountID: "acct-rev").isEmpty)

        // 2. recordUse advances ONLY autofillRecents (never full autofillSnapshot or sshIdentities).
        try await db.recordUse(of: "c-login", accountID: "acct-rev", context: "test")
        let pendingAfterUse = try await db.pendingProjectionTargets(accountID: "acct-rev")
        #expect(Set(pendingAfterUse.keys) == [.autofillRecents])
        #expect(pendingAfterUse[.autofillRecents] == 2)

        // 3. Upserting an SSH key cipher advances sshIdentities as well.
        try await db.upsertCiphers([
            TestDBFactory.makeCipher(id: "c-ssh", accountID: "acct-rev", type: .sshKey),
        ])
        let pendingAfterSSH = try await db.pendingProjectionTargets(accountID: "acct-rev")
        #expect(pendingAfterSSH[.sshIdentities] == 3)
        #expect(pendingAfterSSH[.autofillSnapshot] == 3)

        try await db.suspendAndClose()
    }

    @Test("AccountStore clears stale Argon2id kdf_memory and kdf_parallelism when downgrading to PBKDF2")
    func accountStoreDowngradeToPBKDF2ClearsArgon2Columns() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("kdf-downgrade.sqlite"),
            passphrase: TestDBFactory.makePassphrase(0x88),
            mode: .readWrite
        )

        let argonRow = AccountRow(
            id: "acct-kdf",
            email: "kdf@example.com",
            serverURL: "https://vault.example.com",
            kdfType: 1,
            kdfIterations: 3,
            kdfMemory: 64,
            kdfParallelism: 4
        )
        try await db.upsertAccount(argonRow)
        let loadedArgon = try #require(try await db.account(id: "acct-kdf"))
        #expect(loadedArgon.kdfType == 1)
        #expect(loadedArgon.kdfMemory == 64)
        #expect(loadedArgon.kdfParallelism == 4)

        let pbkdf2Row = AccountRow(
            id: "acct-kdf",
            email: "kdf@example.com",
            serverURL: "https://vault.example.com",
            kdfType: 0,
            kdfIterations: 600_000,
            kdfMemory: nil,
            kdfParallelism: nil
        )
        try await db.upsertAccount(pbkdf2Row)
        let loadedPBKDF2 = try #require(try await db.account(id: "acct-kdf"))
        #expect(loadedPBKDF2.kdfType == 0)
        #expect(loadedPBKDF2.kdfIterations == 600_000)
        #expect(loadedPBKDF2.kdfMemory == nil)
        #expect(loadedPBKDF2.kdfParallelism == nil)

        try await db.suspendAndClose()
    }
}
