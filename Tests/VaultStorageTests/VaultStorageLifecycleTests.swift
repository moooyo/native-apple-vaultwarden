import Foundation
import SQLCipher
import Testing
import VaultProtocol
@testable import VaultStorage

@Suite("VaultDatabase Lifecycle, SQLCipher, Migrations & ReadOnly")
struct VaultStorageLifecycleTests {
    @Test("Rejects empty and wrong passphrases and encrypts database on disk")
    func sqlCipherPassphraseValidationAndDiskEncryption() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let dbURL = dir.appendingPathComponent("vault.sqlite")

        let key = TestDBFactory.makePassphrase(0x11)
        let wrongKey = TestDBFactory.makePassphrase(0x99)

        #expect(throws: VaultStorageError.invalidPassphrase) {
            _ = try VaultDatabase(databaseURL: dbURL, passphrase: Data(), mode: .readWrite)
        }

        let sentinel = "SUPER_SECRET_SENTINEL_VALUE_987654321"
        do {
            let db = try VaultDatabase(databaseURL: dbURL, passphrase: key, mode: .readWrite)
            try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1", email: sentinel))
            try await db.suspendAndClose()
        }

        // Verify raw file bytes on disk are encrypted (no SQLite header magic and no plaintext sentinel).
        let diskBytes = try Data(contentsOf: dbURL)
        #expect(!diskBytes.isEmpty)
        let sqliteMagic = Data("SQLite format 3\0".utf8)
        #expect(diskBytes.prefix(sqliteMagic.count) != sqliteMagic)
        #expect(diskBytes.range(of: Data(sentinel.utf8)) == nil)

        // Wrong passphrase must fail key validation immediately during init.
        do {
            _ = try VaultDatabase(databaseURL: dbURL, passphrase: wrongKey, mode: .readWrite)
            Issue.record("Expected wrong passphrase to throw keyValidationFailed")
        } catch let error as VaultStorageError {
            if case .keyValidationFailed = error {
                // expected
            } else {
                Issue.record("Unexpected VaultStorageError: \(error)")
            }
        }

        // Correct passphrase reopens cleanly and reads the persisted record.
        let reopened = try VaultDatabase(databaseURL: dbURL, passphrase: key, mode: .readWrite)
        let account = try await reopened.account(id: "acct-1")
        #expect(account?.email == sentinel)
    }

    @Test("PRAGMA user_version migrations are idempotent and reject newer future versions")
    func migrationIdempotencyAndFutureVersionGuard() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let dbURL = dir.appendingPathComponent("migrations.sqlite")
        let key = TestDBFactory.makePassphrase(0x22)

        do {
            let db = try VaultDatabase(databaseURL: dbURL, passphrase: key, mode: .readWrite)
            #expect(try await db.schemaVersion() == SchemaMigrations.currentVersion)
            #expect(SchemaMigrations.currentVersion == 4)
            try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-mig"))
            try await db.suspendAndClose()
        }

        // Verify V3 schema strictly excludes `refresh_token` column and `remembered_device` table.
        do {
            var inspectHandle: OpaquePointer?
            #expect(sqlite3_open_v2(dbURL.path, &inspectHandle, SQLITE_OPEN_READONLY, nil) == SQLITE_OK)
            if let inspectHandle {
                defer { sqlite3_close_v2(inspectHandle) }
                key.withUnsafeBytes { bytes in
                    _ = sqlite3_key(inspectHandle, bytes.baseAddress, Int32(bytes.count))
                }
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
            let db = try VaultDatabase(databaseURL: dbURL, passphrase: key, mode: .readWrite)
            #expect(try await db.schemaVersion() == SchemaMigrations.currentVersion)
            #expect(try await db.account(id: "acct-mig")?.id == "acct-mig")
            try await db.suspendAndClose()
        }

        // Bump user_version ahead of currentVersion using raw SQLCipher and verify open rejects it.
        var rawHandle: OpaquePointer?
        #expect(sqlite3_open_v2(dbURL.path, &rawHandle, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK)
        guard let handle = rawHandle else {
            Issue.record("Failed to open raw SQLCipher handle")
            return
        }
        defer { sqlite3_close_v2(handle) }
        key.withUnsafeBytes { bytes in
            _ = sqlite3_key(handle, bytes.baseAddress, Int32(bytes.count))
        }
        #expect(sqlite3_exec(handle, "PRAGMA user_version = 99;", nil, nil, nil) == SQLITE_OK)
        sqlite3_close_v2(handle)
        rawHandle = nil

        do {
            _ = try VaultDatabase(databaseURL: dbURL, passphrase: key, mode: .readWrite)
            Issue.record("Expected future schema version to throw migrationFailed")
        } catch let error as VaultStorageError {
            if case .migrationFailed(let version, _) = error {
                #expect(version == 99)
            } else {
                Issue.record("Unexpected error: \(error)")
            }
        }
    }

    @Test("Read-only mode reads concurrently from WAL database and rejects all writes")
    func readOnlyModeConcurrentWALAndWriteRejection() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let dbURL = dir.appendingPathComponent("wal-shared.sqlite")
        let key = TestDBFactory.makePassphrase(0x33)

        let writer = try VaultDatabase(databaseURL: dbURL, passphrase: key, mode: .readWrite)
        try await writer.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))
        try await writer.upsertCiphers([TestDBFactory.makeCipher(id: "c-1")])

        let reader = try VaultDatabase(databaseURL: dbURL, passphrase: key, mode: .readOnly)
        #expect(try await reader.schemaVersion() == SchemaMigrations.currentVersion)
        #expect(try await reader.ciphers(accountID: "acct-1").map(\.id) == ["c-1"])

        // Writer commits another cipher while reader stays open under WAL.
        try await writer.upsertCiphers([TestDBFactory.makeCipher(id: "c-2", revisionDate: "2026-01-02T12:00:00.000Z")])
        let visibleToReader = try await reader.ciphers(accountID: "acct-1").map(\.id)
        #expect(visibleToReader == ["c-2", "c-1"])

        // Reader must reject writes and transactions with readOnlyDatabase.
        await #expect(throws: VaultStorageError.readOnlyDatabase) {
            try await reader.upsertAccount(TestDBFactory.makeAccount(id: "acct-forbidden"))
        }
        await #expect(throws: VaultStorageError.readOnlyDatabase) {
            try await reader.upsertCiphers([TestDBFactory.makeCipher(id: "c-forbidden")])
        }
        await #expect(throws: VaultStorageError.readOnlyDatabase) {
            try await reader.inTransaction { 1 }
        }
        await #expect(throws: VaultStorageError.readOnlyDatabase) {
            try await reader.deleteCipher(id: "c-1", accountID: "acct-1")
        }

        try await reader.suspendAndClose()
        try await writer.suspendAndClose()
    }

    @Test("suspendAndClose and reopen lifecycle guards against suspended access")
    func suspendAndReopenLifecycle() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let dbURL = dir.appendingPathComponent("suspend.sqlite")
        let key = TestDBFactory.makePassphrase(0x44)
        let wrongKey = TestDBFactory.makePassphrase(0x55)

        let db = try VaultDatabase(databaseURL: dbURL, passphrase: key, mode: .readWrite)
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

        // Reopen with wrong passphrase must fail and leave DB suspended.
        do {
            try await db.reopen(passphrase: wrongKey)
            Issue.record("Expected reopen with wrong key to fail")
        } catch let error as VaultStorageError {
            if case .keyValidationFailed = error {
                // expected
            } else {
                Issue.record("Unexpected error: \(error)")
            }
        }
        #expect(await db.isOpen == false)

        // Reopen with correct passphrase restores full read/write access.
        try await db.reopen(passphrase: key)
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
        let key = TestDBFactory.makePassphrase(0x66)

        let db = try VaultDatabase(databaseURL: dbURL, passphrase: key, mode: .readWrite)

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

        // Symlink to the database must be rejected by SQLITE_OPEN_NOFOLLOW in both modes.
        let symlinkURL = dir.appendingPathComponent("symlink.sqlite")
        try FileManager.default.createSymbolicLink(at: symlinkURL, withDestinationURL: dbURL)

        for mode in [DatabaseOpenMode.readWrite, DatabaseOpenMode.readOnly] {
            do {
                _ = try VaultDatabase(databaseURL: symlinkURL, passphrase: key, mode: mode)
                Issue.record("Expected symlink open in \(mode) mode to fail")
            } catch let error as VaultStorageError {
                if case .openFailed = error {
                    // expected
                } else {
                    Issue.record("Unexpected VaultStorageError: \(error)")
                }
            }
        }
    }
}
