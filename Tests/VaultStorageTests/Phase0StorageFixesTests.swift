import Foundation
import SQLCipher
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("Phase 0 Storage Fixes Regression Tests")
struct Phase0StorageFixesTests {
    @Test("Database parent directory, sqlite file, and WAL/SHM sidecars are excluded from backup and 0o600 protected across open and reopen writes")
    func backupExclusionAndSidecarProtectionOnOpenAndWrite() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }

        let dbSubdir = dir.appendingPathComponent("vault-data", isDirectory: true)
        try FileManager.default.createDirectory(at: dbSubdir, withIntermediateDirectories: true)
        let dbURL = dbSubdir.appendingPathComponent("openvault.sqlite")
        let key = TestDBFactory.makePassphrase(0xA1)

        let db = try VaultDatabase(databaseURL: dbURL, passphrase: key, mode: .readWrite)
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-p0"))
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "c-p0", accountID: "acct-p0")])

        let resolvedSubdir = dbSubdir.resolvingSymlinksInPath()
        let resolvedDBPath = resolvedSubdir.appendingPathComponent("openvault.sqlite").path
        let walPath = resolvedDBPath + "-wal"
        let shmPath = resolvedDBPath + "-shm"
        let fm = FileManager.default

        let dirValues = try resolvedSubdir.resourceValues(forKeys: [.isExcludedFromBackupKey])
        #expect(dirValues.isExcludedFromBackup == true)

        #expect(fm.fileExists(atPath: resolvedDBPath))
        #expect(fm.fileExists(atPath: walPath))

        for path in [resolvedDBPath, walPath, shmPath] where fm.fileExists(atPath: path) {
            let values = try URL(fileURLWithPath: path).resourceValues(forKeys: [.isExcludedFromBackupKey])
            #expect(values.isExcludedFromBackup == true)
            let attrs = try fm.attributesOfItem(atPath: path)
            let perms = try #require((attrs[.posixPermissions] as? NSNumber)?.intValue)
            #expect((perms & 0o777) == 0o600)
        }

        // Suspend and close (removing WAL/SHM), reopen without migrations, then commit a fresh write
        // so newly created WAL/SHM sidecars are also protected and excluded from backup.
        try await db.suspendAndClose()
        try await db.reopen(passphrase: key)
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "c-p0-reopened", accountID: "acct-p0")])

        #expect(fm.fileExists(atPath: walPath))
        for path in [resolvedDBPath, walPath, shmPath] where fm.fileExists(atPath: path) {
            let values = try URL(fileURLWithPath: path).resourceValues(forKeys: [.isExcludedFromBackupKey])
            #expect(values.isExcludedFromBackup == true)
            let attrs = try fm.attributesOfItem(atPath: path)
            let perms = try #require((attrs[.posixPermissions] as? NSNumber)?.intValue)
            #expect((perms & 0o777) == 0o600)
        }

        try await db.suspendAndClose()
    }

    @Test("Resolved openPath applies file protection through symlinked parent directory and configures busy_timeout after sqlite3_key")
    func resolvedParentProtectionAndBusyTimeoutAfterKey() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }

        let realParent = dir.appendingPathComponent("real-parent", isDirectory: true)
        try FileManager.default.createDirectory(at: realParent, withIntermediateDirectories: true)
        let symlinkParent = dir.appendingPathComponent("link-parent", isDirectory: true)
        try FileManager.default.createSymbolicLink(at: symlinkParent, withDestinationURL: realParent)

        // Database file itself is not a symlink; only an ancestor directory is a symlink (like /var -> /private/var).
        let dbViaLink = symlinkParent.appendingPathComponent("openvault.sqlite")
        let key = TestDBFactory.makePassphrase(0xA2)
        let wrongKey = TestDBFactory.makePassphrase(0xA3)

        let db = try VaultDatabase(databaseURL: dbViaLink, passphrase: key, mode: .readWrite)
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-link"))

        let resolvedParent = realParent.resolvingSymlinksInPath()
        let resolvedDB = resolvedParent.appendingPathComponent("openvault.sqlite")
        let dbValues = try resolvedDB.resourceValues(forKeys: [.isExcludedFromBackupKey])
        #expect(dbValues.isExcludedFromBackup == true)

        let timeoutMS = try await db.inTransaction { isolatedDB -> Int in
            let stmt = try isolatedDB.prepare("PRAGMA busy_timeout;")
            guard try stmt.step() == .row, let ms = stmt.int(at: 0) else {
                return -1
            }
            return ms
        }
        #expect(timeoutMS == 5000)

        try await db.suspendAndClose()

        // Confirm wrong key still fails keyValidationFailed immediately.
        do {
            _ = try VaultDatabase(databaseURL: dbViaLink, passphrase: wrongKey, mode: .readWrite)
            Issue.record("Expected wrong passphrase to throw keyValidationFailed")
        } catch let error as VaultStorageError {
            if case .keyValidationFailed = error {
                // expected
            } else {
                Issue.record("Unexpected VaultStorageError: \(error)")
            }
        }
    }

    @Test("Attachment table uses composite PK(account_id, cipher_id, id) on fresh DB and migrates legacy V3 DB cleanly")
    func attachmentCompositePrimaryKeyAndV3Migration() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let key = TestDBFactory.makePassphrase(0xA4)

        // 1. Fresh database: two ciphers in the same account share attachment ID "att-dup".
        let freshURL = dir.appendingPathComponent("fresh-v4.sqlite")
        let freshDB = try VaultDatabase(databaseURL: freshURL, passphrase: key, mode: .readWrite)
        #expect(try await freshDB.schemaVersion() == SchemaMigrations.currentVersion)
        try await freshDB.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))
        try await freshDB.upsertCiphers([
            TestDBFactory.makeCipher(id: "cipher-1", accountID: "acct-1"),
            TestDBFactory.makeCipher(id: "cipher-2", accountID: "acct-1"),
        ])

        try await freshDB.upsertAttachments([
            AttachmentRow(
                id: "att-dup",
                accountID: "acct-1",
                cipherID: "cipher-1",
                encKey: "2.k1|k1|k1",
                encFileName: "2.n1|n1|n1",
                fileSize: 100,
                url: "https://example.com/1"
            ),
            AttachmentRow(
                id: "att-dup",
                accountID: "acct-1",
                cipherID: "cipher-2",
                encKey: "2.k2|k2|k2",
                encFileName: "2.n2|n2|n2",
                fileSize: 200,
                url: "https://example.com/2"
            ),
        ])

        let c1Attachments = try await freshDB.attachments(accountID: "acct-1", cipherID: "cipher-1")
        let c2Attachments = try await freshDB.attachments(accountID: "acct-1", cipherID: "cipher-2")
        #expect(c1Attachments.count == 1)
        #expect(c1Attachments[0].fileSize == 100)
        #expect(c2Attachments.count == 1)
        #expect(c2Attachments[0].fileSize == 200)

        // Updating cipher-1's attachment must not overwrite cipher-2's row.
        try await freshDB.upsertAttachments([
            AttachmentRow(
                id: "att-dup",
                accountID: "acct-1",
                cipherID: "cipher-1",
                encKey: "2.k1b|k1b|k1b",
                encFileName: "2.n1b|n1b|n1b",
                fileSize: 150,
                url: "https://example.com/1b"
            ),
        ])
        #expect(try await freshDB.attachments(accountID: "acct-1", cipherID: "cipher-1").first?.fileSize == 150)
        #expect(try await freshDB.attachments(accountID: "acct-1", cipherID: "cipher-2").first?.fileSize == 200)
        try await freshDB.suspendAndClose()

        // 2. Legacy V3 database migration: rebuilds old PRIMARY KEY(account_id, id) into (account_id, cipher_id, id).
        let legacyURL = dir.appendingPathComponent("legacy-v3.sqlite")
        do {
            // Seed a fresh DB, then downgrade `attachment` table and `user_version` to legacy V3 layout.
            let seed = try VaultDatabase(databaseURL: legacyURL, passphrase: key, mode: .readWrite)
            try await seed.upsertAccount(TestDBFactory.makeAccount(id: "acct-mig"))
            try await seed.upsertCiphers([
                TestDBFactory.makeCipher(id: "c-a", accountID: "acct-mig"),
                TestDBFactory.makeCipher(id: "c-b", accountID: "acct-mig"),
            ])
            try await seed.suspendAndClose()

            var rawHandle: OpaquePointer?
            #expect(sqlite3_open_v2(legacyURL.path, &rawHandle, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK)
            let handle = try #require(rawHandle)
            defer { sqlite3_close_v2(handle) }
            try VaultDatabase.applySQLCipherKey(db: handle, passphrase: key)
            let legacySQL = """
            PRAGMA foreign_keys = ON;
            DROP TABLE upload_chunk;
            DROP TABLE file_upload;
            DROP TABLE unverified_send_file;
            DROP TRIGGER forget_binding;
            DROP TABLE projection_change;
            DROP TABLE entity_binding;
            DROP TRIGGER immutable_command_target;
            CREATE TABLE entity_id_alias (account_id TEXT NOT NULL, local_id TEXT NOT NULL, server_id TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(account_id, local_id));
            DROP TABLE removal_cleanup;
            DROP TABLE import_folder_receipt;
            DROP TABLE command_attempt;
            DROP TABLE account_binding;
            DROP TABLE server_profile;
            DROP TABLE attachment;
            CREATE TABLE attachment (
                id TEXT NOT NULL,
                account_id TEXT NOT NULL,
                cipher_id TEXT NOT NULL,
                enc_key TEXT,
                enc_file_name TEXT,
                file_size INTEGER,
                url TEXT,
                PRIMARY KEY(account_id, id),
                FOREIGN KEY(account_id, cipher_id) REFERENCES cipher(account_id, id) ON DELETE CASCADE
            );
            INSERT INTO attachment (id, account_id, cipher_id, enc_key, enc_file_name, file_size, url)
            VALUES ('shared-att', 'acct-mig', 'c-a', '2.old|old|old', '2.fn|fn|fn', 42, 'https://example.com/old');
            PRAGMA user_version = 3;
            """
            #expect(sqlite3_exec(handle, legacySQL, nil, nil, nil) == SQLITE_OK)
        }

        let migratedDB = try VaultDatabase(databaseURL: legacyURL, passphrase: key, mode: .readWrite)
        #expect(try await migratedDB.schemaVersion() == SchemaMigrations.currentVersion)
        #expect(try await migratedDB.attachments(accountID: "acct-mig", cipherID: "c-a").first?.fileSize == 42)

        // After V4 migration, inserting the same attachment ID on another cipher must succeed without collision.
        try await migratedDB.upsertAttachments([
            AttachmentRow(
                id: "shared-att",
                accountID: "acct-mig",
                cipherID: "c-b",
                encKey: "2.new|new|new",
                encFileName: "2.fn2|fn2|fn2",
                fileSize: 99,
                url: "https://example.com/new"
            ),
        ])
        #expect(try await migratedDB.attachments(accountID: "acct-mig", cipherID: "c-a").first?.fileSize == 42)
        #expect(try await migratedDB.attachments(accountID: "acct-mig", cipherID: "c-b").first?.fileSize == 99)
        try await migratedDB.suspendAndClose()
    }

    @Test("Remote folder omission detaches drafts but preserves conflict and accountKeyChanged inputs")
    func deleteFolderFreezesOutboxFolderIDOnParkedRows() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("folder-parked.sqlite"),
            passphrase: TestDBFactory.makePassphrase(0xA5)
        )

        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))
        try await db.upsertFolders([
            FolderRow(id: "f-del", accountID: "acct-1", encName: "2.f1|f1|f1", revisionDate: "2026-01-01T00:00:00Z"),
            FolderRow(id: "f-keep", accountID: "acct-1", encName: "2.f2|f2|f2", revisionDate: "2026-01-02T00:00:00Z"),
        ])

        let unblockedID = try await db.enqueueOutbox(
            OutboxDraft(
                accountID: "acct-1",
                opType: .update,
                entityType: .cipher,
                entityID: "c-unblocked",
                payloadJSON: "{\"v\":1}"
            ),
            folderID: "f-del"
        )
        let conflictID = try await db.enqueueOutbox(
            OutboxDraft(
                accountID: "acct-1",
                opType: .update,
                entityType: .cipher,
                entityID: "c-conflict",
                payloadJSON: "{\"v\":2}",
                issue: .updateConflict
            ),
            folderID: "f-del"
        )
        let rotatedID = try await db.enqueueOutbox(
            OutboxDraft(
                accountID: "acct-1",
                opType: .create,
                entityType: .cipher,
                entityID: "c-rotated",
                payloadJSON: "{\"v\":3}",
                issue: .accountKeyChanged
            ),
            folderID: "f-del"
        )
        let keepID = try await db.enqueueOutbox(
            OutboxDraft(
                accountID: "acct-1",
                opType: .update,
                entityType: .cipher,
                entityID: "c-keep",
                payloadJSON: "{\"v\":4}",
                issue: .updateConflict
            ),
            folderID: "f-keep"
        )

        try await db.inTransaction { writer in
            try writer.deleteFolderInCurrentTransaction(id: "f-del", accountID: "acct-1", requireExisting: false, remoteOmission: true)
        }
        #expect(try await db.folder(id: "f-del", accountID: "acct-1") == nil)
        #expect(try await db.outboxFolderID(id: unblockedID, accountID: "acct-1") == nil)
        #expect(try await db.outboxFolderID(id: conflictID, accountID: "acct-1") == "f-del")
        #expect(try await db.outboxFolderID(id: rotatedID, accountID: "acct-1") == "f-del")
        #expect(try await db.outboxFolderID(id: keepID, accountID: "acct-1") == "f-keep")
        try await db.suspendAndClose()
    }
}
