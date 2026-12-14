import Foundation
#if os(macOS)
import Darwin
#endif
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("v5 durable dispatch boundaries")
struct V5CommandAttemptTests {
    @Test("Older attempts and signed-out sessions cannot consume current commands")
    func fencedReceipts() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("db"), passphrase: TestDBFactory.makePassphrase())
        try await db.upsertAccount(TestDBFactory.makeAccount())
        let id = "acct-1"
        let session = UUID()
        try await db.upsertSession(AccountSessionRow(accountID: id, sessionID: session))
        try await db.enqueueOutbox(OutboxDraft(accountID: id, opType: .update, entityType: .cipher, entityID: "a", payloadJSON: "{}"))
        let row = try #require(try await db.outbox(accountID: id).first)
        let first = try #require(try await db.beginAttempt(row, sessionID: session))
        #expect(try await db.beginAttempt(row, sessionID: session) == nil)
        try await db.deferAttempt(first, now: Date(), ambiguous: false)
        let second = try #require(try await db.beginAttempt(row, sessionID: session))
        await #expect(throws: VaultCoreError.self) {
            try await db.commitAttempt(first) { try $0.clearOutbox(id: row.id, accountID: id) }
        }
        try await db.upsertSession(AccountSessionRow(accountID: id, sessionID: UUID()))
        await #expect(throws: VaultCoreError.self) {
            try await db.commitAttempt(second) { try $0.clearOutbox(id: row.id, accountID: id) }
        }
        #expect(try await db.outbox(accountID: id) == [row])
        try await db.suspendAndClose()
    }

    @Test("Reopening separates pre-POST work from possible creates and ambiguous mutations")
    func abandonedAttempts() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let key = TestDBFactory.makePassphrase()
        let url = dir.appendingPathComponent("db")
        let db = try VaultDatabase(databaseURL: url, passphrase: key)
        try await db.upsertAccount(TestDBFactory.makeAccount())
        let id = "acct-1"
        for (index, operation) in [OutboxOpType.create, .create, .update, .delete].enumerated() {
            try await db.enqueueOutbox(OutboxDraft(accountID: id, opType: operation, entityType: .cipher,
                                                   entityID: "entity-\(index)", payloadJSON: "{}"))
        }
        let rows = try await db.outbox(accountID: id)
        for row in rows { #expect(try await db.beginAttempt(row, sessionID: nil) != nil) }
        #expect(try await db.setOutboxIssue(expected: rows[1], issue: .unconfirmedCreate))
        try await db.suspendAndClose()
        let reopened = try VaultDatabase(databaseURL: url, passphrase: key)
        let work = try await reopened.pendingChangeSummaries(accountID: id)
        #expect(work.map(\.status) == [.retryScheduled, .uncertain, .conflict, .conflict])
        #expect(work.map(\.issue) == [nil, .unconfirmedCreate, .updateConflict, .deleteConflict])
        #expect(try await reopened.beginAttempt(rows[0], sessionID: nil) != nil)
        for row in rows.dropFirst() { #expect(try await reopened.beginAttempt(row, sessionID: nil) == nil) }
        try await reopened.suspendAndClose()
    }

    @Test("A delete after a possibly accepted create never restores the item during reconciliation")
    func deleteAfterCreate() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("db"), passphrase: TestDBFactory.makePassphrase())
        try await db.upsertAccount(TestDBFactory.makeAccount())
        let id = "acct-1"
        let original = TestDBFactory.makeCipher(id: "draft")
        let create = OutboxDraft(accountID: id, opType: .create, entityType: .cipher, entityID: original.id,
                                 payloadJSON: "{}", issue: .unconfirmedCreate)
        try await db.enqueueAndCoalesceOutbox(create, localCipher: original)
        let command = try #require(try await db.outbox(accountID: id).first)
        try await db.enqueueAndCoalesceOutbox(OutboxDraft(accountID: id, opType: .delete, entityType: .cipher,
                                                         entityID: original.id, payloadJSON: "{}"))
        #expect(try await db.outbox(accountID: id).map(\.opType) == [.create, .delete])
        let remote = TestDBFactory.makeCipher(id: "confirmed")
        try await db.applySyncBatch(SyncBatch(accountID: id, unconfirmedCreateReconciliations: [
            SyncUnconfirmedCreateReconciliation(outboxID: command.id, localEntityID: original.id, serverCipher: remote)
        ]))
        let pending = try await db.outbox(accountID: id)
        #expect(pending.map(\.opType) == [.delete])
        #expect(pending.first?.entityID == original.id)
        #expect(try await db.resolveCipherID(original.id, accountID: id) == remote.id)
        #expect(try await db.ciphers(accountID: id, scope: .all).isEmpty)
        try await db.suspendAndClose()
    }

    @Test("A new unlock of the same login does not authorize the previous runtime")
    func unlockGenerationFence() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("db"), passphrase: TestDBFactory.makePassphrase())
        try await db.upsertAccount(TestDBFactory.makeAccount())
        let id = "acct-1"
        let first = AccountSessionLease(accountID: id, generation: 1)
        try await db.upsertSession(AccountSessionRow(accountID: id, sessionID: first.sessionID))
        try await db.activateWriter(first)
        try await db.enqueueOutbox(OutboxDraft(accountID: id, opType: .update, entityType: .cipher, entityID: "a", payloadJSON: "{}"))
        let row = try #require(try await db.outbox(accountID: id).first)
        let attempt = try #require(try await db.beginAttempt(row, sessionID: first.sessionID, runtime: first))
        await db.fenceWriter(accountID: id)
        #expect(try await !db.accepts(first))
        let next = AccountSessionLease(accountID: id, sessionID: first.sessionID, generation: 2)
        try await db.activateWriter(next)
        #expect(try await db.accepts(next))
        await #expect(throws: VaultCoreError.locked) {
            try await db.commitAttempt(attempt) { try $0.clearOutbox(id: row.id, accountID: id) }
        }
        #expect(try await db.outbox(accountID: id) == [row])
        try await db.suspendAndClose()
    }

    #if os(macOS)
    @Test("Process exit leaves the claimed create recoverable and rolls back the unfinished second transaction")
    func abruptWriterExit() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let url = dir.appendingPathComponent("crash.sqlite")
        _ = try await #require(processExitsWith: .exitCode(71)) { [url = url as URL] in
            let db = try VaultDatabase(databaseURL: url, passphrase: TestDBFactory.makePassphrase())
            try await db.upsertAccount(TestDBFactory.makeAccount())
            let id = "acct-1"
            let op = OutboxDraft(accountID: id, opType: .create, entityType: .cipher, entityID: "kept", payloadJSON: "{}")
            try await db.enqueueAndCoalesceOutbox(op, localCipher: TestDBFactory.makeCipher(id: "kept"))
            guard let row = try await db.outbox(accountID: id).first,
                  let attempt = try await db.beginAttempt(row, sessionID: nil) else { return }
            try await db.commitAttempt(attempt) { db in
                guard try db.setOutboxIssue(expected: row, issue: .unconfirmedCreate) else { throw VaultStorageError.notFound }
            }
            try await db.inTransaction { db -> Void in
                try db.clearOutbox(id: row.id, accountID: id)
                try db.upsertCiphers([TestDBFactory.makeCipher(id: "unfinished")])
                Darwin._exit(71)
            }
        }
        let db = try VaultDatabase(databaseURL: url, passphrase: TestDBFactory.makePassphrase())
        #expect(try await db.ciphers(accountID: "acct-1", scope: .all).map(\.id) == ["kept"])
        #expect(try await db.pendingChangeSummaries(accountID: "acct-1").map(\.status) == [.uncertain])
        #expect(try await db.vaultRevisionState(accountID: "acct-1").revision == 1)
        try await db.suspendAndClose()
    }
    #endif
}
