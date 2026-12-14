import Foundation
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("v5 transactional projection journal")
struct V5ProjectionJournalTests {
    @Test("An old receipt does not remove a newer edit, even across close and reopen")
    func prefixPruning() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let key = TestDBFactory.makePassphrase()
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("db"), passphrase: key)
        try await db.upsertAccount(TestDBFactory.makeAccount())
        let id = "acct-1"
        let target = ProjectionTarget.osCredentialStore
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "a"), TestDBFactory.makeCipher(id: "b")])
        let high = try await db.vaultRevisionState(accountID: id).revision
        #expect(high == 1)
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "a", favorite: true)])
        try await db.advanceProjectionCursor(accountID: id, target: target, appliedRevision: high)
        try await db.suspendAndClose()
        try await db.reopen(passphrase: key)
        let current = try await db.vaultRevisionState(accountID: id).revision
        #expect(try await db.projectionDelta(accountID: id, target: target, through: current) == ["a"])
        let snapshot = try await db.projectionDelta(accountID: id, target: .autofillSnapshot, through: current)
        #expect(Set(snapshot ?? []) == ["a", "b"])
        try await db.suspendAndClose()
    }

    @Test("Rollback leaves no optimistic row, receipt, command or revision; long lag becomes a rebuild")
    func rollbackAndCompaction() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("db"), passphrase: TestDBFactory.makePassphrase())
        let id = "acct-1"
        try await db.upsertAccount(TestDBFactory.makeAccount())
        #expect(try await db.committedRevision(accountID: id) == 0)
        do {
            try await db.inTransaction { store in
                try store.completePasskeyImport(id: "event", accountID: id)
                try store.enqueueAndCoalesceOutbox(OutboxDraft(
                    accountID: id, opType: .create, entityType: .cipher, entityID: "a", payloadJSON: "{}"
                ), localCipher: TestDBFactory.makeCipher(id: "a"))
                throw VaultStorageError.suspended
            }
            Issue.record("Expected interruption")
        } catch VaultStorageError.suspended {}
        #expect(try await db.ciphers(accountID: id).isEmpty)
        #expect(try await db.outbox(accountID: id).isEmpty)
        #expect(try await !db.isPasskeyImportCompleted(id: "event", accountID: id))
        #expect(try await db.vaultRevisionState(accountID: id).revision == 0)
        #expect(try await db.committedRevision(accountID: id) == 0)
        for n in 0..<70 { try await db.upsertCiphers([TestDBFactory.makeCipher(id: "item-\(n)")]) }
        let high = try await db.vaultRevisionState(accountID: id).revision
        #expect(high == 70)
        #expect(try await db.committedRevision(accountID: id) == high)
        #expect(try await db.projectionDelta(accountID: id, target: .autofillSnapshot, through: high) == nil)
        let count = try await db.inTransaction { store in
            let stmt = try store.prepare("SELECT count(*) FROM projection_change;")
            guard try stmt.step() == .row else { throw VaultStorageError.notFound }
            return stmt.int(at: 0)
        }
        // One compacted structural rebuild marker each for autofill_snapshot, os_credential_store, and search_index.
        #expect(count == 3)
        #expect(try await db.searchJournalHasRebuildMarker(accountID: id))
        try await db.suspendAndClose()
    }
}
