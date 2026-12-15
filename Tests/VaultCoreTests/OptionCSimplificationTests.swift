import Foundation
import SQLCipher
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("Online-First Folder/Send CRUD and Open Guard")
struct OptionCSimplificationTests {
    @Test("Interactive Folder CRUD is online-only")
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

        h.server.setOffline(true)
        await #expect(throws: VaultCoreError.offline) {
            _ = try await h.container.createFolder(accountID: account.id, name: "Offline Folder")
        }

        h.server.setOffline(false)
        let created = try await h.container.createFolder(accountID: account.id, name: "Personal")
        #expect(try await h.container.vaultOverview(accountID: account.id).folders.map(\.name) == ["Personal"])

        h.server.setOffline(true)
        await #expect(throws: VaultCoreError.offline) {
            _ = try await h.container.renameFolder(accountID: account.id, folderID: created.id, name: "Offline Rename")
        }
        await #expect(throws: VaultCoreError.offline) {
            try await h.container.deleteFolder(accountID: account.id, folderID: created.id)
        }

        h.server.setOffline(false)
        let renamed = try await h.container.renameFolder(accountID: account.id, folderID: created.id, name: "Work")
        #expect(renamed.name == "Work")
        #expect(try await h.container.vaultOverview(accountID: account.id).folders.map(\.name) == ["Work"])

        try await h.container.deleteFolder(accountID: account.id, folderID: created.id)
        #expect(try await h.container.vaultOverview(accountID: account.id).folders.isEmpty)
    }

    @Test("Bulk transfer import creates folders and ciphers directly online")
    func bulkImportFoldersAndCiphersAreOnlineOnly() async throws {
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
        #expect(try await h.database.folders(accountID: account.id).isEmpty)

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

        let cachedFolders = try await h.database.folders(accountID: account.id)
        #expect(cachedFolders.count == 1)
        let importedCipher = try #require(try await h.database.ciphers(accountID: account.id).first)
        #expect(importedCipher.folderID == cachedFolders[0].id)
        #expect(h.server.ciphers(forEmail: user.email).count == 1)

        _ = try await h.container.sync(accountID: account.id, forceFullSync: true)
        #expect(try await h.database.folders(accountID: account.id).map(\.id) == [cachedFolders[0].id])
    }

    @Test("Online-only updateSend preserves wire revision precision and password protection")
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
        #expect(try await h.container.revealSendSecret(accountID: account.id, sendID: created.id, field: .text) == "body 1")
        #expect(updated.hasPassword == true)
        #expect(updated.publicationState == .published)
    }

    @Test("Lightweight open guard rejects future versions on readWrite/readOnly and never creates missing file on reopen")
    func lightweightOpenGuardChecksVersionAndReopen() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-guard-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let key = Data(repeating: 0x44, count: 32)
        let dbURL = dir.appendingPathComponent("guard.sqlite")

        let db = try VaultDatabase(databaseURL: dbURL, passphrase: key, mode: .readWrite)
        #expect(try await db.schemaVersion() == SchemaMigrations.currentVersion)

        try await db.suspendAndClose()
        try FileManager.default.removeItem(at: dbURL)
        await #expect(throws: VaultStorageError.self) {
            try await db.reopen(passphrase: key)
        }
        #expect(FileManager.default.fileExists(atPath: dbURL.path) == false)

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
