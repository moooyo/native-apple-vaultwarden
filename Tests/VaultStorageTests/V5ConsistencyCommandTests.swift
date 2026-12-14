import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore
#if os(macOS)
import Darwin
#endif

@Suite("V5Consistency: durable command boundaries")
struct V5ConsistencyCommandTests {
    private static let account = "acct-1"

    private static func edit(_ value: String, db: VaultDatabase) async throws {
        let item = TestDBFactory.makeCipher(id: "item", encName: value)
        let op = OutboxDraft(accountID: account, opType: .update, entityType: .cipher, entityID: item.id,
                             payloadJSON: value, lastKnownRevisionDate: item.revisionDate)
        try await db.enqueueAndCoalesceOutbox(op, localCipher: item)
    }

    @Test func retryFloorSurvivesReplacement() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("retry"), passphrase: TestDBFactory.makePassphrase())
        let account = Self.account
        try await db.upsertAccount(TestDBFactory.makeAccount())
        let clock = Date(timeIntervalSince1970: 1_800_000_000)
        try await Self.edit("a", db: db)
        let a = try #require(try await db.outbox(accountID: account).first)
        let claim = try #require(try await db.beginAttempt(a, permit: .isolatedStore(account), now: clock))
        let due = try #require(try await db.deferAttempt(claim, now: clock, ambiguous: false, minimumDelay: 800))
        try await Self.edit("b", db: db)
        let b = try #require(try await db.outbox(accountID: account).first)
        #expect(b.id != a.id && b.payloadJSON == "b")
        #expect(try await !db.hasAttempt(commandID: a.id))
        #expect(try await db.beginAttempt(b, permit: .isolatedStore(account), now: due.addingTimeInterval(-1)) == nil)
        let next = try #require(try await db.beginAttempt(b, permit: .isolatedStore(account), now: due))
        #expect(next.id != claim.id)
        await #expect(throws: VaultCoreError.self) {
            try await db.commitAttempt(claim) { try $0.clearOutbox(id: b.id, accountID: account) }
        }
        #expect(try await db.outbox(accountID: account) == [b])
        try await db.suspendAndClose()
    }

    @Test(arguments: [false, true]) func importedInputHasItsOwnReceipt(_ deferred: Bool) async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("import"), passphrase: TestDBFactory.makePassphrase())
        let id = Self.account
        try await db.upsertAccount(TestDBFactory.makeAccount())
        try await Self.edit("original", db: db)
        let head = try #require(try await db.outbox(accountID: id).first)
        let claim = try #require(try await db.beginAttempt(head, permit: .isolatedStore(id)))
        if deferred { try await db.deferAttempt(claim, now: Date(timeIntervalSince1970: 123), ambiguous: false) }
        for value in ["first", "second"] {
            let op = OutboxDraft(accountID: id, opType: .update, entityType: .cipher, entityID: head.entityID, payloadJSON: value)
            let row = TestDBFactory.makeCipher(id: head.entityID, encName: value)
            #expect(try await db.enqueueOutboxForPasskeyImport(receiptID: value, accountID: id, operation: op, localCipher: row))
            #expect(try await !db.enqueueOutboxForPasskeyImport(receiptID: value, accountID: id, operation: op, localCipher: row))
        }
        let chain = try await db.outbox(accountID: id)
        #expect(chain.first == head && chain.map(\.payloadJSON) == ["original", "first", "second"])
        let linked = try await db.inTransaction { writer in
            let query = try writer.prepare("SELECT outbox_id FROM passkey_import_receipt WHERE completed = 1 ORDER BY outbox_id;")
            var ids = [Int64]()
            while try query.step() == .row { if let id = query.int64(at: 0) { ids.append(id) } }
            return ids
        }
        #expect(linked == chain.dropFirst().map(\.id))
        try await db.suspendAndClose()
    }

    @Test func changedInputRejectsReceipt() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("cas"), passphrase: TestDBFactory.makePassphrase())
        let account = Self.account
        try await db.upsertAccount(TestDBFactory.makeAccount())
        try await Self.edit("original", db: db)
        let row = try #require(try await db.outbox(accountID: account).first)
        let claim = try #require(try await db.beginAttempt(row, permit: .isolatedStore(account)))
        // Fault injection: simulate a bulk writer bypassing the normal reducer.
        try await db.inTransaction { writer in
            let fault = try writer.prepareWrite("UPDATE outbox SET folder_id = 'wrong' WHERE id = ?;")
            try fault.bind(row.id, at: 1)
            try fault.stepDone()
        }
        await #expect(throws: VaultCoreError.self) {
            try await db.commitAttempt(claim) { try $0.clearOutbox(id: row.id, accountID: account) }
        }
        #expect(try await db.outbox(accountID: account).count == 1)
        try await db.suspendAndClose()
    }

    @Test("Local command acceptance, actor wait and mock receipt drain",
          .enabled(if: ProcessInfo.processInfo.environment["OPENVAULT_SCALE"] == "1"))
    func commandCost() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("cost"), passphrase: TestDBFactory.makePassphrase())
        let id = Self.account, clock = ContinuousClock()
        try await db.upsertAccount(TestDBFactory.makeAccount())
        var waits = [Double](), accepts = [Double]()
        func ms(_ duration: Duration) -> Double {
            Double(duration.components.seconds) * 1000 + Double(duration.components.attoseconds) / 1e15
        }
        for i in 0..<500 {
            let row = TestDBFactory.makeCipher(id: "item-\(i)")
            let op = OutboxDraft(accountID: id, opType: .update, entityType: .cipher, entityID: row.id, payloadJSON: "{}")
            let start = clock.now
            let entered = try await db.inTransaction { writer in
                let entered = clock.now
                try writer.enqueueAndCoalesceOutbox(op, localCipher: row)
                return entered
            }
            waits.append(ms(start.duration(to: entered)))
            accepts.append(ms(start.duration(to: clock.now)))
        }
        let start = clock.now
        for item in try await db.outbox(accountID: id) {
            let claim = try #require(try await db.beginAttempt(item, permit: .isolatedStore(id)))
            let confirmed = TestDBFactory.makeCipher(id: item.entityID)
            try await db.commitAttempt(claim) { writer in
                try writer.finalizeOutboxWrite(id: item.id, accountID: id, localEntityID: item.entityID,
                                               serverCipher: confirmed, blindIndexes: nil, expectedPayloadJSON: item.payloadJSON)
            }
        }
        let drain = ms(start.duration(to: clock.now))
        #expect(try await db.outbox(accountID: id).isEmpty)
        print(String(format: "CommandCost samples=500 writerEntryP95Ms=%.3f acceptanceP95Ms=%.3f drainMs=%.3f",
                     waits.sorted()[474], accepts.sorted()[474], drain))
        try await db.suspendAndClose()
    }

    #if os(macOS)
    @Test(arguments: [false, true]) func exitAtReceipt(_ committed: Bool) async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let url = dir.appendingPathComponent("receipt.sqlite")
        _ = try await #require(processExitsWith: .exitCode(81)) { [url = url as URL, committed = committed as Bool] in
            let db = try VaultDatabase(databaseURL: url, passphrase: TestDBFactory.makePassphrase())
            try await db.upsertAccount(TestDBFactory.makeAccount())
            try await V5ConsistencyCommandTests.edit("a", db: db)
            let account = V5ConsistencyCommandTests.account
            guard let a = try await db.outbox(accountID: account).first,
                  let claim = try await db.beginAttempt(a, permit: .isolatedStore(account)) else { return }
            try await V5ConsistencyCommandTests.edit("b", db: db)
            let remote = TestDBFactory.makeCipher(id: "item", revisionDate: "2026-02-01T00:00:00Z", encName: "a")
            try await db.commitAttempt(claim) { writer in
                try writer.finalizeOutboxWrite(id: a.id, accountID: account, localEntityID: a.entityID,
                                               serverCipher: remote, blindIndexes: nil, expectedPayloadJSON: a.payloadJSON)
                if !committed { Darwin._exit(81) }
            }
            Darwin._exit(81)
        }
        let db = try VaultDatabase(databaseURL: url, passphrase: TestDBFactory.makePassphrase())
        let id = Self.account
        let commands = try await db.outbox(accountID: id)
        #expect(commands.map(\.payloadJSON) == (committed ? ["b"] : ["a", "b"]))
        #expect(try await db.cipher(id: "item", accountID: id)?.encName == "b")
        let pending = try await db.pendingChangeSummaries(accountID: id)
        #expect(pending.last?.status == .queued && pending.last?.attemptCount == 0)
        #expect(!pending.contains { $0.status == .inFlight })
        if committed {
            #expect(commands.first?.lastKnownRevisionDate == "2026-02-01T00:00:00Z")
        } else {
            #expect(commands.first?.issue == .updateConflict)
        }
        try await db.suspendAndClose()
    }
    #endif
}
