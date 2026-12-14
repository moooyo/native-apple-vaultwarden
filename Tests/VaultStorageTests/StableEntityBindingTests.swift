import Foundation
import SQLCipher
import Testing
import VaultPrimitives
@testable import VaultCore
#if os(macOS)
import Darwin
#endif

@Suite("Permanent local entity identity")
struct StableEntityBindingTests {
    private static let account = "acct-1"

    private static func stage(_ db: VaultDatabase) async throws -> OutboxRow {
        let row = TestDBFactory.makeCipher(id: "draft")
        try await db.upsertAccount(TestDBFactory.makeAccount())
        try await db.enqueueAndCoalesceOutbox(OutboxDraft(
            accountID: account, opType: .create, entityType: .cipher, entityID: row.id,
            payloadJSON: "{}", issue: .unconfirmedCreate
        ), localCipher: row)
        return try #require(try await db.outbox(accountID: account).first)
    }

    @Test("A create receipt rebases its successor without changing the working row or command target")
    func successor() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let key = TestDBFactory.makePassphrase()
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("test.sqlite"), passphrase: key)
        let create = try await Self.stage(db)
        let id = Self.account
        let newer = TestDBFactory.makeCipher(id: "draft", folderID: "edited")
        try await db.enqueueAndCoalesceOutbox(OutboxDraft(
            accountID: id, opType: .update, entityType: .cipher, entityID: newer.id, payloadJSON: "{\"edit\":2}"
        ), localCipher: newer)
        let successor = try #require(try await db.outbox(accountID: id).last)
        let confirmed = TestDBFactory.makeCipher(id: "remote", revisionDate: "2026-12-01T00:00:00Z")
        try await db.finalizeOutboxWrite(id: create.id, accountID: id, localEntityID: newer.id, serverCipher: confirmed)
        try await db.suspendAndClose()
        try await db.reopen(passphrase: key)
        let queued = try await db.outbox(accountID: id)
        try #require(queued.count == 1)
        #expect(queued[0].id == successor.id && queued[0].entityID == newer.id && queued[0].opType == .update)
        #expect(queued[0].payloadJSON == successor.payloadJSON && queued[0].lastKnownRevisionDate == confirmed.revisionDate)
        #expect(try await db.cipher(id: newer.id, accountID: id)?.folderID == "edited")
        #expect(try await db.cipher(id: confirmed.id, accountID: id) == nil)
        #expect(try await db.resolveCipherID(newer.id, accountID: id) == confirmed.id)
        await #expect(throws: VaultStorageError.self) {
            try await db.finalizeOutboxWrite(id: successor.id, accountID: id, localEntityID: newer.id,
                                             serverCipher: TestDBFactory.makeCipher(id: "wrong"))
        }
        #expect(try await db.outbox(accountID: id) == queued)
        try await db.suspendAndClose()
    }

    @Test("Mapping uniqueness is per account and kind; a collision rolls back without consuming the create")
    func collisions() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("test.sqlite"), passphrase: TestDBFactory.makePassphrase())
        let create = try await Self.stage(db)
        let id = Self.account
        let other = "acct-2"
        try await db.upsertAccount(TestDBFactory.makeAccount(id: other))
        let existing = TestDBFactory.makeCipher(id: "occupied")
        try await db.upsertCiphers([existing])
        await #expect(throws: VaultStorageError.self) {
            try await db.finalizeOutboxWrite(id: create.id, accountID: id, localEntityID: create.entityID, serverCipher: existing)
        }
        #expect(try await db.outbox(accountID: id) == [create])
        #expect(try await db.cipher(id: existing.id, accountID: id) == existing)
        #expect(try await db.resolveCipherID(create.entityID, accountID: id) == create.entityID)
        try await db.finalizeOutboxWrite(id: create.id, accountID: id, localEntityID: create.entityID,
                                         serverCipher: TestDBFactory.makeCipher(id: "remote"))
        try await db.inTransaction { db in
            try db.bindEntity(accountID: id, kind: .folder, localID: "folder", remoteID: "remote")
            try db.bindEntity(accountID: id, kind: .send, localID: "send", remoteID: "remote")
            try db.bindEntity(accountID: other, kind: .cipher, localID: "other", remoteID: "remote")
        }
        #expect(try await db.resolveCipherID("other", accountID: other) == "remote")
        #expect(try await db.resolveFolderID("folder", accountID: id) == "remote")
        #expect(try await db.resolveSendID("send", accountID: id) == "remote")
        await #expect(throws: VaultStorageError.self) {
            try await db.enqueueAndCoalesceOutbox(OutboxDraft(accountID: id, opType: .create, entityType: .cipher,
                                                              entityID: create.entityID, payloadJSON: "{}"))
        }
        await #expect(throws: VaultStorageError.self) { _ = try await db.resolveCipherID("remote", accountID: id) }
        await #expect(throws: VaultStorageError.self) {
            _ = try await db.enqueueOutbox(OutboxDraft(accountID: id, opType: .delete, entityType: .cipher,
                                                       entityID: "remote", payloadJSON: "{}"))
        }
        await #expect(throws: VaultStorageError.self) {
            _ = try await db.enqueueOutbox(OutboxDraft(accountID: id, opType: .update, entityType: .cipher,
                                                       entityID: "draft", payloadJSON: "{}"), folderID: "remote")
        }
        #expect(try await db.outbox(accountID: id).isEmpty)
        for (local, remote) in [("draft", "new"), ("new", "remote"), ("remote", "new"), ("new", "draft")] {
            await #expect(throws: VaultStorageError.self) {
                try await db.bindEntity(accountID: id, kind: .cipher, localID: local, remoteID: remote)
            }
        }
        try await db.suspendAndClose()
    }

    @Test("An incompatible wire-keyed development store stays untouched and readable by its matching build")
    func refuseMixedStore() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let key = TestDBFactory.makePassphrase()
        let url = dir.appendingPathComponent("wire.sqlite")
        let db = try VaultDatabase(databaseURL: url, passphrase: key)
        _ = try await Self.stage(db)
        try await db.suspendAndClose()
        do {
            var handle: OpaquePointer?
            try #require(sqlite3_open_v2(url.path, &handle, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK)
            let raw = try #require(handle)
            defer { sqlite3_close_v2(raw) }
            try VaultDatabase.applySQLCipherKey(db: raw, passphrase: key)
            try VaultDatabase.exec(raw, """
                DROP TABLE entity_binding;
                DROP TRIGGER immutable_command_target;
                CREATE TABLE entity_id_alias(account_id TEXT, local_id TEXT, server_id TEXT);
                CREATE TABLE folder_alias(account_id TEXT, local_id TEXT, server_id TEXT);
                CREATE TABLE send_alias(account_id TEXT, local_id TEXT, server_id TEXT);
                INSERT INTO entity_id_alias VALUES('acct-1','prior','old-wire');
                PRAGMA user_version = 10;
                """)
        }
        do {
            _ = try VaultDatabase(databaseURL: url, passphrase: key)
            Issue.record("Unexpected automatic conversion")
        } catch VaultStorageError.migrationFailed(let version, _) { #expect(version == 11) }
        var handle: OpaquePointer?
        try #require(sqlite3_open_v2(url.path, &handle, SQLITE_OPEN_READONLY, nil) == SQLITE_OK)
        let raw = try #require(handle)
        defer { sqlite3_close_v2(raw) }
        try VaultDatabase.applySQLCipherKey(db: raw, passphrase: key)
        #expect(try SchemaMigrations.userVersion(of: raw) == 10)
        let check = try SQLiteStatement(db: raw, sql: "SELECT (SELECT count(*) FROM entity_id_alias), (SELECT count(*) FROM outbox);")
        try #require(try check.step() == .row)
        #expect(check.int(at: 0) == 1 && check.int(at: 1) == 1)
    }

    #if os(macOS)
    @Test("Process death inside acknowledgement leaves no binding and retains the original command and item")
    func interruptedAck() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let url = dir.appendingPathComponent("ack.sqlite")
        _ = try await #require(processExitsWith: .exitCode(78)) { [url = url as URL] in
            let db = try VaultDatabase(databaseURL: url, passphrase: TestDBFactory.makePassphrase())
            let create = try await StableEntityBindingTests.stage(db)
            try await db.inTransaction { db -> Void in
                try db.finalizeOutboxWrite(id: create.id, accountID: create.accountID, localEntityID: create.entityID,
                                           serverCipher: TestDBFactory.makeCipher(id: "remote"))
                Darwin._exit(78)
            }
        }
        let db = try VaultDatabase(databaseURL: url, passphrase: TestDBFactory.makePassphrase())
        #expect(try await db.incomingEntities(accountID: Self.account).ciphers.isEmpty)
        #expect(try await db.ciphers(accountID: Self.account).map(\.id) == ["draft"])
        #expect(try await db.outbox(accountID: Self.account).map(\.entityID) == ["draft"])
        try await db.suspendAndClose()
    }
    #endif
}
