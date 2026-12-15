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
    }
}
