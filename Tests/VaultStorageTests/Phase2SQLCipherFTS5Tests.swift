import Dispatch
import Foundation
import SQLCipher
import Testing
import VaultProtocol
@testable import VaultStorage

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
        #expect(await db.hasReadPool == true)
        #expect(try await db.schemaVersion() == 5)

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

        // Suspend (which closes readPool, finalizes statement cache, and runs wal_checkpoint(TRUNCATE))
        // then reopen with the exact same 32-byte raw key and verify persistence + read pool recovery.
        try await db.suspendAndClose()
        try await db.reopen(passphrase: key)
        #expect(try await db.preferenceJSON(forKey: "policy.lock") == "{\"autoLock\":\"immediately\"}")

        let readPoolQueryOnly = try await db.withReadConnection { _, cache -> Int in
            let stmt = try cache.statement(for: "PRAGMA query_only;")
            #expect(try stmt.step() == .row)
            return stmt.int(at: 0) ?? -1
        }
        #expect(readPoolQueryOnly == 1)

        try await db.suspendAndClose()
    }

    @Test("WAL read pool executes concurrent searchCipherIDs while writer holds an open BEGIN IMMEDIATE transaction")
    func walReadPoolNonBlockingDuringWriterTransaction() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let dbURL = dir.appendingPathComponent("wal-concurrent.sqlite")
        let key = TestDBFactory.makePassphrase(0x7B)

        let db = try VaultDatabase(databaseURL: dbURL, passphrase: key, mode: .readWrite)
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))
        try await db.upsertCiphers([
            TestDBFactory.makeCipher(id: "c-gh", accountID: "acct-1"),
        ])
        try await db.upsertSearchIndexEntries(
            accountID: "acct-1",
            entries: [
                CipherSearchIndexEntry(
                    cipherID: "c-gh",
                    contentHash: Data([0x01]),
                    name: "GitHub Enterprise",
                    subtitle: "octocat",
                    uris: "github.com/login",
                    domainsFolded: "github.com"
                ),
            ]
        )

        let (enteredStream, enteredContinuation) = AsyncStream<Void>.makeStream()
        let releaseWriter = DispatchSemaphore(value: 0)

        let writerTask = Task.detached {
            try await db.inTransaction { isolatedDB in
                try isolatedDB.upsertCiphersInCurrentTransaction([
                    TestDBFactory.makeCipher(id: "c-uncommitted", accountID: "acct-1"),
                ])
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
        let ids = try await db.searchCipherIDs(
            accountID: "acct-1",
            query: "hub",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(ids == ["c-gh"])

        releaseWriter.signal()
        try await writerTask.value

        try await db.suspendAndClose()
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

    @Test("In-memory database safely skips read pool and still supports FTS5 and short-token search")
    func inMemoryDatabaseSearchFallback() async throws {
        let db = try VaultDatabase(
            databaseURL: URL(fileURLWithPath: ":memory:"),
            passphrase: TestDBFactory.makePassphrase(0x7C),
            mode: .readWrite
        )
        #expect(await db.hasReadPool == false)

        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-mem"))
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "c-mem", accountID: "acct-mem")])
        try await db.upsertSearchIndexEntries(
            accountID: "acct-mem",
            entries: [
                CipherSearchIndexEntry(
                    cipherID: "c-mem",
                    contentHash: Data([0xAA]),
                    name: "GitHub InMemory",
                    subtitle: "dev",
                    uris: "github.com",
                    domainsFolded: "github.com"
                ),
            ]
        )

        #expect(try await db.searchCipherIDs(
            accountID: "acct-mem",
            query: "hub",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        ) == ["c-mem"])

        #expect(try await db.searchCipherIDs(
            accountID: "acct-mem",
            query: "gi",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        ) == ["c-mem"])

        try await db.suspendAndClose()
    }

    @Test("FTS5 trigram handles English substrings, CJK 2-char fallback & 4-char trigram, metacharacters, BM25 ranking, filters, and account-delete cleanup")
    func fts5TrigramCJKMetacharactersBM25AndFilters() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let dbURL = dir.appendingPathComponent("fts5-semantics.sqlite")
        let db = try VaultDatabase(databaseURL: dbURL, passphrase: TestDBFactory.makePassphrase(0x7D))

        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))
        try await db.upsertFolders([
            FolderRow(id: "f-dev", accountID: "acct-1", encName: "2.f|f|f", revisionDate: "2026-01-01T00:00:00Z"),
        ])

        try await db.upsertCiphers([
            TestDBFactory.makeCipher(
                id: "c-github",
                accountID: "acct-1",
                type: .login,
                folderID: "f-dev",
                encBlob: "{\"collectionIds\":[\"col-eng\"]}"
            ),
            TestDBFactory.makeCipher(
                id: "c-cmb-short",
                accountID: "acct-1",
                type: .card,
                folderID: nil
            ),
            TestDBFactory.makeCipher(
                id: "c-cmb-full",
                accountID: "acct-1",
                type: .login,
                folderID: nil
            ),
            TestDBFactory.makeCipher(
                id: "c-rank-notes",
                accountID: "acct-1",
                type: .secureNote,
                folderID: nil,
                favorite: false
            ),
            TestDBFactory.makeCipher(
                id: "c-rank-name",
                accountID: "acct-1",
                type: .login,
                folderID: nil,
                favorite: false
            ),
            TestDBFactory.makeCipher(
                id: "c-trashed",
                accountID: "acct-1",
                type: .login,
                deletedDate: "2026-01-05T00:00:00Z"
            ),
        ])

        try await db.upsertSearchIndexEntries(
            accountID: "acct-1",
            entries: [
                CipherSearchIndexEntry(
                    cipherID: "c-github",
                    contentHash: Data([1]),
                    name: "Source Control",
                    subtitle: "alice",
                    uris: "github.com/org/repo",
                    folder: "Engineering",
                    domainsFolded: "github.com"
                ),
                CipherSearchIndexEntry(
                    cipherID: "c-cmb-short",
                    contentHash: Data([2]),
                    name: "招行信用卡",
                    subtitle: "Visa •••• 8888",
                    domainsFolded: "cmbchina.com"
                ),
                CipherSearchIndexEntry(
                    cipherID: "c-cmb-full",
                    contentHash: Data([3]),
                    name: "中国招商银行个人网银",
                    subtitle: "user-cmb",
                    uris: "cmbchina.com/personal",
                    domainsFolded: "cmbchina.com"
                ),
                CipherSearchIndexEntry(
                    cipherID: "c-rank-notes",
                    contentHash: Data([4]),
                    name: "Alpha General Memo",
                    notes: "Reference keyword hyperion appears only in notes."
                ),
                CipherSearchIndexEntry(
                    cipherID: "c-rank-name",
                    contentHash: Data([5]),
                    name: "Zebra Hyperion Portal",
                    notes: "Unrelated description."
                ),
                CipherSearchIndexEntry(
                    cipherID: "c-trashed",
                    contentHash: Data([6]),
                    name: "Trashed Hyperion",
                    uris: "github.com/trashed",
                    domainsFolded: "github.com"
                ),
            ]
        )

        // 1. English domain substring via FTS5 trigram ("hub" -> github.com).
        let hubHits = try await db.searchCipherIDs(
            accountID: "acct-1",
            query: "hub",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(hubHits == ["c-github"])

        // 2. CJK 2-character short-token fallback ("招行" -> "招行信用卡").
        let cjk2Hits = try await db.searchCipherIDs(
            accountID: "acct-1",
            query: "招行",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(cjk2Hits == ["c-cmb-short"])

        // 3. CJK 4-character FTS5 trigram ("招商银行" -> "中国招商银行个人网银").
        let cjk4Hits = try await db.searchCipherIDs(
            accountID: "acct-1",
            query: "招商银行",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(cjk4Hits == ["c-cmb-full"])

        // 4. Special FTS5 metacharacters must NEVER throw syntax errors (both Path 2 and Path 1).
        let metaHits1 = try await db.searchCipherIDs(
            accountID: "acct-1",
            query: "a\"b*c:d OR NOT",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(metaHits1.isEmpty)

        let metaHits2 = try await db.searchCipherIDs(
            accountID: "acct-1",
            query: "a\"b*c:d AND NOT NEAR^()",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(metaHits2.isEmpty)

        // 5. BM25 relevance ranking: name match (weight 10.0) MUST outrank notes match (weight 1.0).
        let rankedHits = try await db.searchCipherIDs(
            accountID: "acct-1",
            query: "hyperion",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(rankedHits == ["c-rank-name", "c-rank-notes"])

        // 6. Scope, unfiledOnly, folderID, typeFilter, and collectionID SQL filters.
        let trashedHits = try await db.searchCipherIDs(
            accountID: "acct-1",
            query: "hyperion",
            scope: .trashed,
            typeFilter: nil,
            folderID: nil
        )
        #expect(trashedHits == ["c-trashed"])

        let unfiledHubHits = try await db.searchCipherIDs(
            accountID: "acct-1",
            query: "hub",
            scope: .active,
            typeFilter: nil,
            folderID: nil,
            unfiledOnly: true
        )
        #expect(unfiledHubHits.isEmpty)

        let collectionHits = try await db.searchCipherIDs(
            accountID: "acct-1",
            query: "hub",
            scope: .active,
            typeFilter: .login,
            folderID: "f-dev",
            collectionID: "col-eng"
        )
        #expect(collectionHits == ["c-github"])

        let wrongCollectionHits = try await db.searchCipherIDs(
            accountID: "acct-1",
            query: "hub",
            scope: .active,
            typeFilter: .login,
            folderID: "f-dev",
            collectionID: "col-other"
        )
        #expect(wrongCollectionHits.isEmpty)

        // 7. Deleting account wipes `cipher_fts` and `cipher_search_meta` cleanly inside the transaction.
        try await db.deleteAccount(id: "acct-1")
        #expect(try await db.searchIndexContentHashes(accountID: "acct-1").isEmpty)
        let residualFTSCount = try await db.inTransaction { isolatedDB -> Int in
            let stmt = try isolatedDB.prepare("SELECT count(*) FROM cipher_fts WHERE account_id = 'acct-1';")
            #expect(try stmt.step() == .row)
            return stmt.int(at: 0) ?? -1
        }
        #expect(residualFTSCount == 0)

        try await db.suspendAndClose()
    }

    @Test("Benchmark: FTS5 trigram search over 2,200 indexed ciphers completes in under 15 ms")
    func fts5SearchLatencyBenchmarkOver2200Ciphers() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let dbURL = dir.appendingPathComponent("fts5-bench.sqlite")
        let db = try VaultDatabase(databaseURL: dbURL, passphrase: TestDBFactory.makePassphrase(0x7E))

        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-bench"))

        let count = 2_200
        var ciphers: [CipherRow] = []
        var entries: [CipherSearchIndexEntry] = []
        ciphers.reserveCapacity(count)
        entries.reserveCapacity(count)

        for i in 0..<count {
            let id = String(format: "bench-%04d", i)
            ciphers.append(TestDBFactory.makeCipher(id: id, accountID: "acct-bench"))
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

        try await db.upsertCiphers(ciphers)
        try await db.upsertSearchIndexEntries(accountID: "acct-bench", entries: entries)

        // Warm statement cache once before timing.
        _ = try await db.searchCipherIDs(
            accountID: "acct-bench",
            query: "service",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )

        let clock = ContinuousClock()
        let start = clock.now
        let hits = try await db.searchCipherIDs(
            accountID: "acct-bench",
            query: "hub needle",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        let elapsed = start.duration(to: clock.now)

        #expect(hits == ["bench-1337"])
        #expect(elapsed < .milliseconds(15))

        try await db.suspendAndClose()
    }
}
