import Foundation
import SQLite3
import Testing
import VaultPrimitives
@testable import VaultCore

fileprivate extension VaultDatabase {
    func testStatementSurvivesSuspendAndClose() async throws {
        let stmt = try prepare("SELECT 1;")
        #expect(try stmt.step() == .row)
        #expect(stmt.int(at: 0) == 1)
        // Hold the cached statement across suspendAndClose(), which finalizes the statement cache
        // and closes the underlying sqlite3 handle. Its deinit must observe the finalized liveness
        // token and skip touching the finalized sqlite3_stmt pointer.
        try await suspendAndClose()
        withExtendedLifetime(stmt) {}
    }
}

@Suite("VaultDatabase Lifecycle, Migrations & File Protection")
struct VaultStorageLifecycleTests {
    @Test("PRAGMA user_version migrations are idempotent, enforce PRAGMAs, and reject newer future versions")
    func migrationIdempotencyAndFutureVersionGuard() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let dbURL = dir.appendingPathComponent("migrations.sqlite")

        do {
            let db = try VaultDatabase(databaseURL: dbURL)
            #expect(try await db.schemaVersion() == SchemaMigrations.currentVersion)
            #expect(SchemaMigrations.currentVersion == 1)

            let pragmas = try await db.readSnapshot { isolatedDB -> (foreignKeys: Int, secureDelete: Int) in
                let fkStmt = try isolatedDB.prepare("PRAGMA foreign_keys;")
                let fk = (try fkStmt.step() == .row) ? (fkStmt.int(at: 0) ?? -1) : -1
                let sdStmt = try isolatedDB.prepare("PRAGMA secure_delete;")
                let sd = (try sdStmt.step() == .row) ? (sdStmt.int(at: 0) ?? -1) : -1
                return (fk, sd)
            }
            #expect(pragmas.foreignKeys == 1)
            #expect(pragmas.secureDelete == 1)

            try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-mig"))
            try await db.suspendAndClose()
        }

        // Verify schema strictly excludes `refresh_token` column and `remembered_device` table.
        do {
            var inspectHandle: OpaquePointer?
            #expect(sqlite3_open_v2(dbURL.path, &inspectHandle, SQLITE_OPEN_READONLY, nil) == SQLITE_OK)
            if let inspectHandle {
                defer { sqlite3_close_v2(inspectHandle) }
                let colsStmt = try SQLiteStatement(db: inspectHandle, sql: "PRAGMA table_info(account_session);")
                var columnNames: [String] = []
                while try colsStmt.step() == .row {
                    if let name = colsStmt.text(at: 1) {
                        columnNames.append(name)
                    }
                }
                #expect(!columnNames.contains("refresh_token"))

                let tableStmt = try SQLiteStatement(
                    db: inspectHandle,
                    sql: "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'remembered_device';"
                )
                #expect(try tableStmt.step() == .done)
            }
        }

        // Reopen multiple times to confirm migration idempotency.
        for _ in 0..<3 {
            let db = try VaultDatabase(databaseURL: dbURL)
            #expect(try await db.schemaVersion() == SchemaMigrations.currentVersion)
            #expect(try await db.account(id: "acct-mig")?.id == "acct-mig")
            try await db.suspendAndClose()
        }

        // Bump user_version ahead of currentVersion using raw SQLite3 and verify open rejects it.
        do {
            var rawHandle: OpaquePointer?
            #expect(sqlite3_open_v2(dbURL.path, &rawHandle, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK)
            let handle = try #require(rawHandle)
            defer { sqlite3_close_v2(handle) }
            #expect(sqlite3_exec(handle, "PRAGMA user_version = 99;", nil, nil, nil) == SQLITE_OK)
        }

        do {
            _ = try VaultDatabase(databaseURL: dbURL)
            Issue.record("Expected future schema version to throw migrationFailed")
        } catch let error as VaultStorageError {
            if case .migrationFailed(let version, _) = error {
                #expect(version == 99)
            } else {
                Issue.record("Unexpected error: \(error)")
            }
        }
    }

    @Test("suspendAndClose and reopen lifecycle guards against suspended access")
    func suspendAndReopenLifecycle() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let dbURL = dir.appendingPathComponent("suspend.sqlite")

        let db = try VaultDatabase(databaseURL: dbURL)
        #expect(await db.isOpen == true)
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-s"))

        try await db.suspendAndClose()
        #expect(await db.isOpen == false)
        // Second suspend is an idempotent no-op.
        try await db.suspendAndClose()

        await #expect(throws: VaultStorageError.suspended) {
            _ = try await db.account(id: "acct-s")
        }
        await #expect(throws: VaultStorageError.suspended) {
            try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-s2"))
        }

        // Reopen restores full read/write access.
        try await db.reopen()
        #expect(await db.isOpen == true)
        #expect(try await db.account(id: "acct-s")?.id == "acct-s")
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "c-after-reopen", accountID: "acct-s")])
        #expect(try await db.cipher(id: "c-after-reopen", accountID: "acct-s")?.id == "c-after-reopen")
    }

    @Test("Applies 0o600 permissions to database and WAL/SHM files on macOS and rejects symlinks")
    func filePermissionsAndSymlinkRejection() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let dbURL = dir.appendingPathComponent("protected.sqlite")

        let db = try VaultDatabase(databaseURL: dbURL)

        #if os(macOS)
        let fm = FileManager.default
        let walPath = dbURL.path + "-wal"
        let shmPath = dbURL.path + "-shm"
        #expect(fm.fileExists(atPath: dbURL.path))
        #expect(fm.fileExists(atPath: walPath))

        for path in [dbURL.path, walPath, shmPath] where fm.fileExists(atPath: path) {
            let attrs = try fm.attributesOfItem(atPath: path)
            let perms = try #require((attrs[.posixPermissions] as? NSNumber)?.intValue)
            #expect((perms & 0o777) == 0o600)
        }
        #endif

        try await db.suspendAndClose()

        // Symlink to the database must be rejected on open.
        let symlinkURL = dir.appendingPathComponent("symlink.sqlite")
        try FileManager.default.createSymbolicLink(at: symlinkURL, withDestinationURL: dbURL)

        do {
            _ = try VaultDatabase(databaseURL: symlinkURL)
            Issue.record("Expected symlink open to fail")
        } catch let error as VaultStorageError {
            if case .openFailed = error {
                // expected
            } else {
                Issue.record("Unexpected VaultStorageError: \(error)")
            }
        }
    }

    @Test("Legacy encrypted or non-SQLite database file (SQLITE_NOTADB) is automatically deleted and rebuilt cleanly")
    func legacyNotADatabaseFileIsDeletedAndRebuilt() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let dbURL = dir.appendingPathComponent("legacy-encrypted.sqlite")
        let walURL = URL(fileURLWithPath: dbURL.path + "-wal")
        let shmURL = URL(fileURLWithPath: dbURL.path + "-shm")

        // Write opaque non-SQLite bytes simulating a legacy encrypted cache and stale sidecars.
        let legacyPayload = Data((0..<4096).map { UInt8(($0 &* 37 &+ 13) & 0xFF) })
        try legacyPayload.write(to: dbURL, options: .atomic)
        try Data("stale-wal".utf8).write(to: walURL, options: .atomic)
        try Data("stale-shm".utf8).write(to: shmURL, options: .atomic)

        let db = try VaultDatabase(databaseURL: dbURL)
        #expect(await db.isOpen == true)
        #expect(try await db.schemaVersion() == SchemaMigrations.currentVersion)

        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-rebuilt"))
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "c-rebuilt", accountID: "acct-rebuilt")])
        #expect(try await db.account(id: "acct-rebuilt")?.id == "acct-rebuilt")
        #expect(try await db.cipher(id: "c-rebuilt", accountID: "acct-rebuilt")?.id == "c-rebuilt")

        try await db.suspendAndClose()

        // Rebuilt database must now start with standard SQLite3 header magic and reopen cleanly.
        let diskBytes = try Data(contentsOf: dbURL)
        let sqliteMagic = Data("SQLite format 3\0".utf8)
        #expect(diskBytes.prefix(sqliteMagic.count) == sqliteMagic)

        try await db.reopen()
        #expect(try await db.cipher(id: "c-rebuilt", accountID: "acct-rebuilt")?.id == "c-rebuilt")
        try await db.suspendAndClose()
    }

    @Test("B6: Borrowed SQLiteStatement survives cache finalization and suspendAndClose without crashing")
    func sqliteStatementSurvivesFinalizationAndClose() async throws {
        // 1. Direct SQLiteStatementCache finalization + sqlite3_close_v2 before borrowed statement deinit.
        do {
            var rawHandle: OpaquePointer?
            #expect(sqlite3_open_v2(":memory:", &rawHandle, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nil) == SQLITE_OK)
            let handle = try #require(rawHandle)

            let cache = SQLiteStatementCache(db: handle)
            var borrowed: SQLiteStatement? = try cache.statement(for: "SELECT 42;")
            #expect(try borrowed?.step() == .row)
            #expect(borrowed?.int(at: 0) == 42)

            cache.finalizeAll()
            sqlite3_close_v2(handle)

            // Releasing borrowed statement after finalizeAll + close must be a safe no-op.
            borrowed = nil
        }

        // 2. VaultDatabase.suspendAndClose() while a cached SQLiteStatement is still alive.
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("b6-stmt.sqlite"))
        try await db.testStatementSurvivesSuspendAndClose()
        #expect(await db.isOpen == false)

        try await db.reopen()
        #expect(await db.isOpen == true)
        #expect(try await db.schemaVersion() == SchemaMigrations.currentVersion)
        try await db.suspendAndClose()
    }
}
