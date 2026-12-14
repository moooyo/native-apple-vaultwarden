import Foundation
import SQLCipher
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("Option C Stage 3: online-only Send/Folder, R17 ancestor, R21 backoff/park, and open guard")
struct OptionCSimplificationTests {
    @Test("Interactive Folder CRUD is online-only and never enqueues offline folder outbox rows")
    func interactiveFoldersAreOnlineOnly() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }

        let user = try h.server.addAccount(email: "folder-online@example.test", password: "test-password-1")
        guard case .authenticated(let account) = try await h.container.signIn(LoginRequest(
            serverURL: h.server.baseURLString,
            email: user.email,
            password: user.password
        )) else {
            throw VaultCoreError.notAuthenticated
        }

        // Offline createFolder must fail closed with zero outbox rows.
        h.server.setOffline(true)
        await #expect(throws: VaultCoreError.offline) {
            _ = try await h.container.createFolder(accountID: account.id, name: "Offline Folder")
        }
        #expect(try await h.database.outbox(accountID: account.id).isEmpty)

        // Online create, rename, and delete commit directly to server and local cache.
        h.server.setOffline(false)
        let created = try await h.container.createFolder(accountID: account.id, name: "Personal")
        #expect(try await h.database.outbox(accountID: account.id).isEmpty)
        #expect(try await h.container.vaultOverview(accountID: account.id).folders.map(\.name) == ["Personal"])

        h.server.setOffline(true)
        await #expect(throws: VaultCoreError.offline) {
            _ = try await h.container.renameFolder(accountID: account.id, folderID: created.id, name: "Offline Rename")
        }
        await #expect(throws: VaultCoreError.offline) {
            try await h.container.deleteFolder(accountID: account.id, folderID: created.id)
        }
        #expect(try await h.database.outbox(accountID: account.id).isEmpty)

        h.server.setOffline(false)
        let renamed = try await h.container.renameFolder(accountID: account.id, folderID: created.id, name: "Work")
        #expect(renamed.name == "Work")
        #expect(try await h.container.vaultOverview(accountID: account.id).folders.map(\.name) == ["Work"])

        try await h.container.deleteFolder(accountID: account.id, folderID: created.id)
        #expect(try await h.container.vaultOverview(accountID: account.id).folders.isEmpty)
        #expect(try await h.database.outbox(accountID: account.id).isEmpty)
    }

    @Test("Bulk transfer import creates folders online with replay-safe receipts and zero folder outbox rows")
    func bulkImportFoldersAreOnlineOnly() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }

        let user = try h.server.addAccount(email: "import-folder-online@example.test", password: "test-password-1")
        guard case .authenticated(let account) = try await h.container.signIn(LoginRequest(
            serverURL: h.server.baseURLString,
            email: user.email,
            password: user.password
        )) else {
            throw VaultCoreError.notAuthenticated
        }

        let json = Data("""
        {
          "folders": [
            { "id": "src-f1", "name": "Imported Work" }
          ],
          "items": [
            {
              "id": "src-c1",
              "folderId": "src-f1",
              "type": 1,
              "name": "Imported Login",
              "login": { "username": "alice", "password": "secret" }
            }
          ]
        }
        """.utf8)

        // Offline import with folders fails closed without creating any outbox rows.
        h.server.setOffline(true)
        await #expect(throws: VaultCoreError.offline) {
            _ = try await h.container.importVault(
                accountID: account.id,
                data: json,
                format: .bitwardenJSON,
                password: nil,
                destinationFolderID: nil
            )
        }
        #expect(try await h.database.outbox(accountID: account.id).isEmpty)
        #expect(try await h.database.folders(accountID: account.id).isEmpty)

        // Online import creates the folder directly on the server and maps the cipher straight to the server folder ID.
        h.server.setOffline(false)
        let summary = try await h.container.importVault(
            accountID: account.id,
            data: json,
            format: .bitwardenJSON,
            password: nil,
            destinationFolderID: nil
        )
        #expect(summary.importedFolderCount == 1)
        #expect(summary.importedCipherCount == 1)
        let outbox = try await h.database.outbox(accountID: account.id)
        #expect(outbox.allSatisfy { $0.entityType == .cipher })

        let cachedFolders = try await h.database.folders(accountID: account.id)
        #expect(cachedFolders.count == 1)
        let importedCipher = try #require(try await h.database.ciphers(accountID: account.id).first)
        #expect(importedCipher.folderID == cachedFolders[0].id)

        // Full sync confirms the server owns that exact folder ID without any ID remapping.
        _ = try await h.container.sync(accountID: account.id, forceFullSync: true)
        #expect(try await h.database.folders(accountID: account.id).map(\.id) == [cachedFolders[0].id])
        #expect(try await h.database.outbox(accountID: account.id).isEmpty)
    }

    @Test("Online-only updateSend preserves wire revision precision and password protection without outbox rows")
    func onlineUpdateSendPreservesPasswordAndPrecision() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        h.server.setTextSendCreationRevision(try #require(BitwardenJSON.parseISO8601Date("2026-12-15T01:01:01.005500Z")))

        let user = try h.server.addAccount(email: "send-online-prec@example.test", password: "test-password-1")
        guard case .authenticated(let account) = try await h.container.signIn(LoginRequest(
            serverURL: h.server.baseURLString,
            email: user.email,
            password: user.password
        )) else {
            throw VaultCoreError.notAuthenticated
        }

        let created = try await h.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Protected v0",
                text: "body 0",
                deletionDate: Date().addingTimeInterval(3600),
                password: "StartPass!1"
            ),
            fileURL: nil
        )
        #expect(created.publicationState == .published)
        #expect(created.hasPassword == true)

        let updated = try await h.container.updateSend(
            accountID: account.id,
            sendID: created.id,
            draft: SendDraftInput(
                type: .text,
                name: "Protected v1",
                text: "body 1",
                deletionDate: Date().addingTimeInterval(3600)
            )
        )
        #expect(updated.name == "Protected v1")
        #expect(updated.text == "body 1")
        #expect(updated.hasPassword == true)
        #expect(updated.publicationState == .published)
        #expect(try await h.database.outbox(accountID: account.id).isEmpty)
    }

    @Test("R17: offline edit followed by trash or archive delivers cleanly without false conflict, while remote trash still conflicts")
    func r17PreHeadLifecycleAncestor() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }

        let user = try h.server.addAccount(email: "r17@example.test", password: "test-password-1")
        h.server.addCipher(email: user.email, cipher: try h.server.makeCipherResponse(
            email: user.email, id: "c-trash", name: "Item To Trash", username: "u1", password: "p1"
        ))
        h.server.addCipher(email: user.email, cipher: try h.server.makeCipherResponse(
            email: user.email, id: "c-archive", name: "Item To Archive", username: "u2", password: "p2"
        ))
        h.server.addCipher(email: user.email, cipher: try h.server.makeCipherResponse(
            email: user.email, id: "c-remote-conflict", name: "Item Remote Trash", username: "u3", password: "p3"
        ))

        guard case .authenticated(let account) = try await h.container.signIn(LoginRequest(
            serverURL: h.server.baseURLString,
            email: user.email,
            password: user.password
        )) else {
            throw VaultCoreError.notAuthenticated
        }
        _ = try await h.container.sync(accountID: account.id, forceFullSync: true)

        // Go offline: edit then trash c-trash, edit then archive c-archive, edit c-remote-conflict.
        h.server.setOffline(true)
        _ = try await h.container.patchCipher(accountID: account.id, patch: CipherPatch(cipherID: "c-trash", name: "Edited Before Trash"))
        try await h.container.trashCipher(accountID: account.id, cipherID: "c-trash")

        _ = try await h.container.patchCipher(accountID: account.id, patch: CipherPatch(cipherID: "c-archive", name: "Edited Before Archive"))
        try await h.container.archiveCipher(accountID: account.id, cipherID: "c-archive")

        _ = try await h.container.patchCipher(accountID: account.id, patch: CipherPatch(cipherID: "c-remote-conflict", name: "Local Edit"))

        // Independently trash c-remote-conflict on the server while offline.
        if var remoteConflict = h.server.ciphers(forEmail: user.email).first(where: { $0.id == "c-remote-conflict" }) {
            let trashed = CipherResponse(
                id: remoteConflict.id,
                organizationId: remoteConflict.organizationId,
                folderId: remoteConflict.folderId,
                type: remoteConflict.type,
                name: remoteConflict.name,
                notes: remoteConflict.notes,
                favorite: remoteConflict.favorite,
                reprompt: remoteConflict.reprompt,
                edit: remoteConflict.edit,
                viewPassword: remoteConflict.viewPassword,
                login: remoteConflict.login,
                card: remoteConflict.card,
                identity: remoteConflict.identity,
                secureNote: remoteConflict.secureNote,
                sshKey: remoteConflict.sshKey,
                fields: remoteConflict.fields,
                attachments: remoteConflict.attachments,
                collectionIds: remoteConflict.collectionIds,
                passwordHistory: remoteConflict.passwordHistory,
                key: remoteConflict.key,
                revisionDate: Date().addingTimeInterval(60),
                creationDate: remoteConflict.creationDate,
                deletedDate: Date().addingTimeInterval(60),
                archivedDate: nil
            )
            remoteConflict = trashed
            h.server.addCipher(email: user.email, cipher: remoteConflict)
        }

        // Reconnect and sync: edit->trash and edit->archive MUST converge cleanly with zero false conflicts;
        // c-remote-conflict MUST fail closed with .updateConflict!
        try await h.advancePastRetries()
        h.server.setOffline(false)
        _ = try await h.container.sync(accountID: account.id, forceFullSync: true)

        let remainingOutbox = try await h.database.outbox(accountID: account.id)
        #expect(remainingOutbox.map(\.entityID) == ["c-remote-conflict"])
        #expect(remainingOutbox.first?.issue == .updateConflict)

        let serverTrash = try #require(h.server.ciphers(forEmail: user.email).first(where: { $0.id == "c-trash" }))
        #expect(serverTrash.deletedDate != nil)
        let serverArchive = try #require(h.server.ciphers(forEmail: user.email).first(where: { $0.id == "c-archive" }))
        #expect(serverArchive.archivedDate != nil)
        #expect(try await h.container.cipherDetail(accountID: account.id, cipherID: "c-trash").name == "Edited Before Trash")
        #expect(try await h.container.cipherDetail(accountID: account.id, cipherID: "c-archive").name == "Edited Before Archive")
    }

    @Test("R21: unconfirmed create backs off exponentially and parks after 8 unchanged rounds across reopen")
    func r21UnconfirmedCreateBackoffAndParking() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-r21-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let key = Data(repeating: 0x33, count: 32)
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("r21.sqlite"), passphrase: key)
        try await db.upsertAccount(AccountRow(id: "acct-1", email: "r21@example.test", serverURL: "https://vault.example"))
        try await db.enqueueAndCoalesceOutbox(OutboxDraft(
            accountID: "acct-1",
            opType: .create,
            entityType: .cipher,
            entityID: "local-1",
            payloadJSON: "{}",
            issue: .unconfirmedCreate
        ))
        let row = try #require(try await db.outbox(accountID: "acct-1").first)

        let expectedDelays: [TimeInterval] = [2, 4, 8, 16, 32, 64, 128]
        var clock = Date(timeIntervalSince1970: 1_700_000_000)

        for (roundIndex, expectedDelay) in expectedDelays.enumerated() {
            try await db.recordUnconfirmedCreateVerificationMiss(
                commandID: row.id,
                now: clock,
                jitterFraction: 0
            )
            let plan = try await db.deliveryWakeupPlan(accountID: "acct-1", now: clock)
            guard case .waitUntil(let deadline) = plan else {
                Issue.record("Expected .waitUntil after round \(roundIndex + 1), got \(plan)")
                return
            }
            #expect(abs(deadline.timeIntervalSince(clock) - expectedDelay) < 0.01)
            clock = deadline
        }

        // Round 8 parks automatic verification indefinitely (returns .idle, even across reopen).
        try await db.recordUnconfirmedCreateVerificationMiss(
            commandID: row.id,
            now: clock,
            jitterFraction: 0
        )
        #expect(try await db.deliveryWakeupPlan(accountID: "acct-1", now: clock.addingTimeInterval(86_400)) == .idle)

        try await db.suspendAndClose()
        try await db.reopen(passphrase: key)
        #expect(try await db.deliveryWakeupPlan(accountID: "acct-1", now: clock.addingTimeInterval(86_400)) == .idle)
        try await db.suspendAndClose()
    }

    @Test("Lightweight open guard rejects future versions on readWrite/readOnly and never creates missing file on reopen")
    func lightweightOpenGuardChecksVersionAndReopen() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-guard-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let key = Data(repeating: 0x44, count: 32)
        let dbURL = dir.appendingPathComponent("guard.sqlite")

        // 1. Fresh DB opens at current schema version.
        let db = try VaultDatabase(databaseURL: dbURL, passphrase: key, mode: .readWrite)
        #expect(try await db.schemaVersion() == SchemaMigrations.currentVersion)

        // 2. Reopen refuses to create a missing file when the DB disappeared while suspended.
        try await db.suspendAndClose()
        try FileManager.default.removeItem(at: dbURL)
        await #expect(throws: VaultStorageError.self) {
            try await db.reopen(passphrase: key)
        }
        #expect(FileManager.default.fileExists(atPath: dbURL.path) == false)

        // 3. Future schema version (99) is rejected on both .readWrite and .readOnly opens.
        let futureURL = dir.appendingPathComponent("future.sqlite")
        let futureDB = try VaultDatabase(databaseURL: futureURL, passphrase: key, mode: .readWrite)
        try await futureDB.inTransaction { store in
            let stmt = try store.prepareWrite("PRAGMA user_version = 99;")
            try stmt.stepDone()
        }
        try await futureDB.suspendAndClose()

        #expect(throws: VaultStorageError.migrationFailed(99, "Database schema version 99 is newer than supported version \(SchemaMigrations.currentVersion)")) {
            _ = try VaultDatabase(databaseURL: futureURL, passphrase: key, mode: .readWrite)
        }
        #expect(throws: VaultStorageError.migrationFailed(99, "Database schema version 99 is newer than supported version \(SchemaMigrations.currentVersion)")) {
            _ = try VaultDatabase(databaseURL: futureURL, passphrase: key, mode: .readOnly)
        }

        // 4. Read-only open rejects uninitialized (user_version = 0) encrypted files.
        let zeroURL = dir.appendingPathComponent("zero.sqlite")
        let zeroDB = try VaultDatabase(databaseURL: zeroURL, passphrase: key, mode: .readWrite)
        try await zeroDB.inTransaction { store in
            let stmt = try store.prepareWrite("PRAGMA user_version = 0;")
            try stmt.stepDone()
        }
        try await zeroDB.suspendAndClose()

        #expect(throws: VaultStorageError.migrationFailed(0, "Read-only open requires schema version \(SchemaMigrations.currentVersion), found 0")) {
            _ = try VaultDatabase(databaseURL: zeroURL, passphrase: key, mode: .readOnly)
        }
    }
}
