#if os(macOS)
import Foundation
import Darwin
import SQLCipher
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("Schema 12 continuity: dispatch boundary", .serialized)
struct Schema12ContinuityEffectTests {
    private typealias C = Schema12Continuity
    private typealias F = Schema12AdmissionFixture

    // A post-commit witness has to gate effects, not just the receipt returned to the UI.
    // The observer file stands in for a remote create. No request is sent.
    @Test(arguments: ["sqlOnly", "published", "effect", "unsafeEffect"])
    func lostDispatchMarker(_ stage: String) async throws {
        let root = try F.allocate()
        defer { TestDBFactory.removeTempDirectory(root.root) }
        let store = UUID(), first = C.Tip.initial()
        let witness = C.Witness(root: root.root, store: store, policy: .post)
        let database = try VaultDatabase(databaseURL: root.source, passphrase: F.key)
        try await database.upsertAccount(TestDBFactory.makeAccount())
        try await database.inTransaction { writer in
            try C.install(writer.requireOpenHandle(), store: store, initial: first)
            _ = try writer.enqueueOutbox(OutboxDraft(accountID: "acct-1", opType: .create,
                entityType: .folder, entityID: "local", payloadJSON: "{}"))
        }
        try await database.suspendAndClose()
        try witness.publish(first, .clean, create: true)
        _ = try await #require(processExitsWith: .exitCode(97)) { [url = root.source as URL, marker = witness as Schema12Continuity.Witness,
            start = first as Schema12Continuity.Tip, barrier = stage as String] in
            let db = try VaultDatabase(databaseURL: url, passphrase: Schema12AdmissionFixture.key)
            let next = start.next()
            try await db.inTransaction { writer in
                guard let head = try writer.outbox(accountID: "acct-1").first,
                      let claim = try writer.beginAttempt(head, permit: .isolatedStore("acct-1")) else {
                    throw Schema12Continuity.Fault.invalid
                }
                try writer.commitAttempt(claim) { current in
                    guard try current.setOutboxIssue(expected: head, issue: .unconfirmedCreate) else {
                        throw Schema12Continuity.Fault.stale
                    }
                }
                try Schema12Continuity.advance(writer.requireOpenHandle(), store: marker.store, from: start, to: next)
            }
            if barrier == "sqlOnly" { Darwin._exit(97) }
            if barrier != "unsafeEffect" { try marker.publish(next, .clean) }
            if barrier == "published" { Darwin._exit(97) }
            try Data([1]).write(to: url.deletingLastPathComponent().appendingPathComponent("synthetic-effect"))
            Darwin._exit(97)
        }
        let effected = FileManager.default.fileExists(atPath: root.root.appendingPathComponent("synthetic-effect").path)
        #expect(effected == (stage == "effect" || stage == "unsafeEffect"))
        // Use a private copy of the quiescent synthetic host, not the auto-recovering initializer.
        let fm = FileManager.default
        let copy = root.root.appendingPathComponent("view.sqlite")
        try fm.copyItem(at: root.source, to: copy)
        try fm.copyItem(at: root.member("-wal"), to: URL(fileURLWithPath: copy.path + "-wal"))
        let observed = try F.connection(copy, flags: SQLITE_OPEN_READONLY) { db in
            let marked = try F.scalar(db, "SELECT count(*) FROM outbox WHERE issue='unconfirmedCreate';")
            return try (C.read(db, store: store), marked)
        }
        try #require(observed.0.follows(first) && observed.1 == 1)
        let published = stage == "published" || stage == "effect"
        #expect(witness.verdict(for: observed.0) == (published ? .consistent : .finishPublication))
        try fm.removeItem(at: root.member("-shm"))
        try fm.removeItem(at: root.member("-wal"))
        let older = try F.connection(root.source, flags: SQLITE_OPEN_READONLY, immutable: true) { db in
            let unmarked = try F.scalar(db, "SELECT count(*) FROM outbox WHERE issue IS NULL;")
            return try (C.read(db, store: store), unmarked)
        }
        #expect(older.0 == first && older.1 == 1)
        let verdict = witness.verdict(for: older.0)
        #expect(verdict == (published ? .rollback : .consistent))
        #expect((effected && verdict == .consistent) == (stage == "unsafeEffect"))
    }
}
#endif
