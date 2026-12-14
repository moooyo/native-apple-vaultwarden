import Darwin
import Foundation
import Testing
import VaultPrimitives
@testable import VaultCore

/// Compare the same synthetic SQLCipher writer with and without an external barrier.
/// An exclusive owner caches the last published tip, never crossing an actor suspension.
@Suite("Schema 12 continuity costs")
struct Schema12ContinuityCostTests {
    private typealias C = Schema12Continuity
    private typealias Input = RevisionOrderCostTests

    @Test("Opt-in continuity barrier costs", .enabled(if: ProcessInfo.processInfo.environment["OPENVAULT_SCALE"] == "1"))
    func continuityBarrierCost() async throws {
        try await run(cached: false)
    }

    @Test("Opt-in continuity reusable writer costs", .enabled(if: ProcessInfo.processInfo.environment["OPENVAULT_SCALE"] == "1"))
    func continuityCachedCost() async throws {
        try await run(cached: true)
    }

    private func run(cached: Bool) async throws {
        let input = RevisionOrderScaleTests.records(20_000, mixed: true)
        let policies = C.Policy.allCases
        for round in policies.indices {
            for step in policies.indices {
                let policy = policies[(round + step) % policies.count]
                let root = try TestDBFactory.makeTempDirectory()
                defer { TestDBFactory.removeTempDirectory(root) }
                let db = try VaultDatabase(databaseURL: root.appendingPathComponent("cost.sqlite"),
                                           passphrase: TestDBFactory.makePassphrase())
                do {
                    try await Self.measure(db, input: input, policy: policy, round: round, root: root, cached: cached)
                    try await db.suspendAndClose()
                } catch {
                    try? await db.suspendAndClose()
                    throw error
                }
            }
        }
    }

    private static func measure(_ db: isolated VaultDatabase, input: [Input.Record], policy: C.Policy,
                                round: Int, root: URL, cached: Bool) throws {
        let account = TestDBFactory.makeAccount()
        let lease = AccountSessionLease(accountID: account.id)
        try db.upsertAccount(account)
        try db.upsertSession(AccountSessionRow(accountID: account.id, sessionID: lease.sessionID))
        try db.gateSQL("""
            DROP INDEX idx_cipher_scope;
            CREATE INDEX idx_cipher_scope ON cipher(account_id, deleted_date, archived_date,
                revision_order(revision_date) DESC, id ASC);
            """)
        for start in stride(from: 0, to: input.count, by: 250) {
            try db.upsertCiphers(input[start..<(start + 250)].map { Input.row($0) })
        }
        let store = UUID()
        var current = C.Tip.initial()
        let witness = C.Witness(root: root, store: store, policy: policy)
        if policy != .baseline {
            try C.install(db.requireOpenHandle(), store: store, initial: current)
            try witness.publish(current, .clean, create: true)
        }
        try db.reopen(passphrase: TestDBFactory.makePassphrase())
        try db.activateWriter(lease)
        let edits = (0..<500).map { Input.row(input[$0], revision: String(format: "2026-01-03T00:00:00.%03dZ", $0)) }
        let additions = (0..<1000).map { i in
            TestDBFactory.makeCipher(id: String(format: "new-%04d", i), revisionDate: "2026-01-04T00:00:00.000Z", encBlob: Input.blob)
        }
        let clock = ContinuousClock()
        func ms(_ start: ContinuousClock.Instant) -> Double {
            let duration = start.duration(to: clock.now).components
            return Double(duration.seconds) * 1000 + Double(duration.attoseconds) / 1e15
        }
        let fd = cached && policy != .baseline ? try witness.openWriter() : nil
        defer { if let fd { Darwin.close(fd) } }
        var external = 0
        var edges = 0.0
        if policy == .lifecycle {
            let start = clock.now
            try witness.publish(current, .dirty, using: fd)
            edges += ms(start)
            external += 1
        }
        func commit(_ action: () throws -> Void) throws {
            if policy == .baseline {
                try db.transaction(action)
                return
            }
            let next = current.next()
            if policy == .paired {
                try witness.publish(next, .prepared, using: fd)
                external += 1
            }
            try db.transaction {
                try action()
                try C.advance(db.requireOpenHandle(), store: store, from: current, to: next)
            }
            if policy != .lifecycle {
                try witness.publish(next, .clean, using: fd)
                external += 1
            }
            current = next
        }
        var saves = [Double]()
        for (i, row) in edits.enumerated() {
            let start = clock.now
            try commit {
                guard try db.accepts(lease), try db.cipher(id: row.id, accountID: account.id)?.revisionDate == input[i].token else {
                    throw C.Fault.stale
                }
                try Input.accept(db, row, base: input[i].token)
            }
            saves.append(ms(start))
        }
        var append = 0.0
        for start in stride(from: 0, to: additions.count, by: 250) {
            let begin = clock.now
            try commit {
                guard try db.accepts(lease) else { throw C.Fault.stale }
                for item in additions[start..<(start + 250)] {
                    let receipt = "transfer-row:" + item.id
                    guard try !db.isPasskeyImportCompleted(id: receipt, accountID: account.id) else { throw C.Fault.stale }
                    try db.completePasskeyImport(id: receipt, accountID: account.id)
                    try Input.accept(db, item, base: nil)
                }
            }
            append += ms(begin)
        }
        if policy == .lifecycle {
            let start = clock.now
            try witness.publish(current, .clean, using: fd)
            edges += ms(start)
            external += 1
        }
        try db.reopen(passphrase: TestDBFactory.makePassphrase())
        try #require(try db.outbox(accountID: account.id).count == 1500)
        try #require(try db.gateInt("SELECT count(*) FROM passkey_import_receipt WHERE completed=1;") == 1000)
        if policy != .baseline {
            let observed = try C.read(db.requireOpenHandle(), store: store)
            try #require(observed.sequence == 505 && observed == current && witness.verdict(for: observed) == .consistent)
        }
        let expected = switch policy { case .baseline: 0; case .lifecycle: 2; case .post: 504; case .paired: 1008 }
        try #require(external == expected)
        saves.sort()
        print("Continuity cached=\(cached) round=\(round + 1) policy=\(policy.rawValue) external=\(external) " +
              String(format: "p50=%.4f p95=%.4f p99=%.4f sum=%.3f append=%.3f edges=%.3f",
                     saves[249], saves[474], saves[494], saves.reduce(0, +), append, edges))
    }
}
