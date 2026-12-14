import Foundation
import SQLCipher
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

/// Only fresh, isolated SQLCipher files. Neither candidate is an application migration.
@Suite("Host revision index trade-offs", .serialized)
struct RevisionOrderCostTests {
    private enum Layout: String, CaseIterable {
        case baseline, expression, stored
        var key: String { self == .stored ? "revision_key" : "revision_order(revision_date)" }

        func install(_ db: isolated VaultDatabase, consolidated: Bool) throws {
            try #require(try db.gateInt("SELECT count(*) FROM cipher;") == 0)
            if self == .stored {
                try db.gateSQL("""
                    ALTER TABLE cipher ADD COLUMN revision_key TEXT
                    GENERATED ALWAYS AS (revision_order(revision_date)) STORED NOT NULL;
                    """)
            }
            if self != .baseline && consolidated {
                // The same lifecycle prefix, with one chronological suffix instead of two indexes.
                try db.gateSQL("""
                    DROP INDEX idx_cipher_scope;
                    CREATE INDEX active_order ON cipher(account_id, deleted_date, archived_date, \(key) DESC, id ASC);
                    """)
            } else if self != .baseline {
                try db.gateSQL("""
                    CREATE INDEX active_order ON cipher(account_id, \(key) DESC, id ASC)
                    WHERE deleted_date IS NULL AND archived_date IS NULL;
                    """)
            }
        }
    }

    private typealias Record = RevisionOrderScaleTests.Record
    private static let account = "acct-1"
    private static let passphrase = TestDBFactory.makePassphrase()
    private static let blob = "{\"login\":{\"username\":\"" + TestDBFactory.makeEncString(String(repeating: "x", count: 384)).stringValue + "\"}}"
    private static let blind = [BlindIndexEntry(scope: .domain, tokenHash: Data(repeating: 1, count: 32)),
                                BlindIndexEntry(scope: .etldPlusOne, tokenHash: Data(repeating: 2, count: 32))]

    private static func fixture(_ layout: Layout, consolidated: Bool = false,
                                body: @Sendable (isolated VaultDatabase, AccountSessionLease) throws -> Void) async throws {
        let directory = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(directory) }
        let db = try VaultDatabase(databaseURL: directory.appendingPathComponent("order.sqlite"), passphrase: passphrase)
        let lease = AccountSessionLease(accountID: account)
        do {
            try await layout.install(db, consolidated: consolidated)
            try await db.upsertAccount(TestDBFactory.makeAccount())
            try await db.upsertSession(AccountSessionRow(accountID: account, sessionID: lease.sessionID))
            try await db.activateWriter(lease)
            try await body(db, lease)
            try await db.suspendAndClose()
        } catch {
            try? await db.suspendAndClose()
            throw error
        }
    }

    private static func row(_ record: Record, revision: String? = nil) -> CipherRow {
        TestDBFactory.makeCipher(id: record.id, revisionDate: revision ?? record.token,
                                 encName: TestDBFactory.makeEncString(record.id).stringValue, encBlob: blob)
    }

    private static func page(_ db: isolated VaultDatabase, _ lease: AccountSessionLease,
                             _ layout: Layout, _ cursor: SummaryPageCursor? = nil) throws -> DirectBrowsePage {
        let request = SummaryQueryRequest(cursor: cursor, limit: 50)
        if layout == .stored { return try RevisionOrderScaleTests.control(db, lease, request, mode: .stored) }
        return try db.directBrowse(lease: lease, request: request)
    }

    private static func validate(_ db: isolated VaultDatabase, layout: Layout) throws {
        try #require(try db.gateInt("SELECT count(*) FROM pragma_foreign_key_check;") == 0)
        try #require(try db.gateInt("SELECT count(*) FROM pragma_integrity_check WHERE integrity_check <> 'ok';") == 0)
        if layout == .stored {
            try #require(try db.gateInt("SELECT count(*) FROM cipher NOT INDEXED WHERE revision_key IS NOT revision_order(revision_date);") == 0)
        }
    }

    @Test func orderSurvivesTiesLifecycleAndReopen() async throws {
        for layout in Layout.allCases {
            try await Self.fixture(layout) { db, lease in
                let records = RevisionOrderScaleTests.records(1000, mixed: true)
                try db.upsertCiphers(records.map { Self.row($0, revision: "2026-01-01T00:00:00.0050001Z") })
                let newest = "2026-01-01T01:00:00.0050002+01:00"
                try db.upsertCiphers([Self.row(records[999], revision: newest)])
                try db.setCipherVisibility(id: records[0].id, accountID: Self.account, deletedDate: newest, archivedDate: nil)
                try db.setCipherVisibility(id: records[1].id, accountID: Self.account, deletedDate: nil, archivedDate: newest)
                try db.reopen(passphrase: Self.passphrase)
                try db.activateWriter(lease)
                let expected = [records[999].id] + records[2..<999].map(\.id)
                var cursor: SummaryPageCursor?
                for start in stride(from: 0, to: expected.count, by: 50) {
                    let result = try Self.page(db, lease, layout, cursor)
                    try #require(!result.restarted && result.total == expected.count)
                    try #require(result.rows.map(\.id) == Array(expected.dropFirst(start).prefix(50)))
                    cursor = result.cursor
                }
                try #require(cursor == nil)
                for i in 0...1 {
                    try db.setCipherVisibility(id: records[i].id, accountID: Self.account, deletedDate: nil, archivedDate: nil)
                }
                let restored = try Self.page(db, lease, layout)
                #expect(restored.total == 1000)
                #expect(restored.rows.first?.revisionDate == newest)
                #expect(restored.rows.dropFirst().map(\.id) == records.prefix(49).map(\.id))
                try Self.validate(db, layout: layout)
            }
        }
    }

    @Test func normalizationChangeNeedsDifferentMaintenance() async throws {
        for layout in [Layout.expression, .stored] {
            try await Self.fixture(layout) { db, lease in
                // Simulate a previous implementation that stored raw timestamp text.
                let rc = sqlite3_create_function_v2(try db.requireOpenHandle(), "revision_order", 1,
                    SQLITE_UTF8 | SQLITE_DETERMINISTIC, nil, { context, _, args in
                        if let value = args?[0] { sqlite3_result_value(context, value) }
                    }, nil, nil, nil)
                try #require(rc == SQLITE_OK)
                let records = RevisionOrderScaleTests.records(1000, mixed: true)
                try db.upsertCiphers(records.map { Self.row($0) })
                let expected = Self.ordered(records).prefix(50).map(\.id)
                try db.reopen(passphrase: Self.passphrase)
                try db.activateWriter(lease)
                try db.gateSQL("REINDEX active_order;")
                let after = try Self.page(db, lease, layout)
                #expect((after.rows.map(\.id) == expected) == (layout == .expression))
                if layout == .stored {
                    try db.gateSQL("UPDATE cipher SET revision_date=revision_date;")
                    #expect(try Self.page(db, lease, layout).rows.map(\.id) == expected)
                }
                #expect(try db.gateInt("SELECT count(*) FROM cipher;") == 1000)
                try Self.validate(db, layout: layout)
            }
        }
    }

    private static func ordered(_ input: [Record]) -> [Record] {
        input.sorted { $0.tick == $1.tick ? $0.id < $1.id : $0.tick > $1.tick }
    }

    private static func ms(_ duration: Duration) -> Double {
        Double(duration.components.seconds) * 1000 + Double(duration.components.attoseconds) / 1e15
    }

    /// SQLite cache writes include WAL pages but not checkpoint copies to the main file.
    private static func writes(_ db: isolated VaultDatabase) throws -> Int32 {
        var count: Int32 = 0, high: Int32 = 0
        let rc = sqlite3_db_status(try db.requireOpenHandle(), SQLITE_DBSTATUS_CACHE_WRITE, &count, &high, 1)
        guard rc == SQLITE_OK else { throw VaultStorageError.stepFailed("Cache write accounting unavailable") }
        return count
    }

    private static func report(_ tag: String, _ samples: [Double], pages: Int32 = 0) {
        let sorted = samples.sorted()
        let median = sorted[(sorted.count - 1) / 2]
        let p95 = sorted[(sorted.count * 95 + 99) / 100 - 1]
        print("Cost \(tag) n=\(sorted.count) pages=\(pages) " + String(format: "sum=%.3f p50=%.4f p95=%.4f", samples.reduce(0, +), median, p95))
    }

    @Test("Opt-in host revision index cost", .enabled(if: ProcessInfo.processInfo.environment["OPENVAULT_SCALE"] == "1"))
    func revisionOrderTradeoffs() async throws {
        try await compare(sizes: [20_000, 100_000], consolidated: false)
    }

    @Test("Opt-in consolidated scope index cost", .enabled(if: ProcessInfo.processInfo.environment["OPENVAULT_SCALE"] == "1"))
    func revisionOrderConsolidated() async throws {
        try await compare(sizes: [20_000, 100_000], consolidated: true)
    }

    private func compare(sizes: [Int], consolidated: Bool) async throws {
        for size in sizes {
            let input = RevisionOrderScaleTests.records(size, mixed: true)
            let oracle = Self.ordered(input)
            for round in 0..<3 {
                for step in 0..<3 {
                    let layout = Layout.allCases[(round + step) % 3]
                    try await Self.fixture(layout, consolidated: consolidated) { db, lease in
                        let tag = "consolidated=\(consolidated) rows=\(size) layout=\(layout.rawValue) round=\(round + 1)"
                        try Self.populate(db, input: input, tag: tag)
                        try db.reopen(passphrase: Self.passphrase)
                        try db.activateWriter(lease)
                        try Self.reads(db, lease, layout, oracle, tag)
                        try Self.mutations(db, lease, input, tag)
                        try Self.maintenance(db, layout, tag)
                        try db.reopen(passphrase: Self.passphrase)
                        try db.activateWriter(lease)
                        try Self.validate(db, layout: layout)
                        let result = try Self.page(db, lease, layout)
                        try #require(result.total == size + 1000)
                        try #require(result.rows.map(\.id) == (0..<50).map { String(format: "new-%04d", $0) })
                    }
                }
            }
        }
    }

    @Test("Opt-in filtered ordering and large ties",
          .enabled(if: ProcessInfo.processInfo.environment["OPENVAULT_SCALE"] == "1"), arguments: [false, true])
    func revisionOrderScopes(consolidated: Bool) async throws {
        let input = RevisionOrderScaleTests.records(20_000, mixed: true)
        for layout in [Layout.expression, .stored] {
            try await Self.fixture(layout, consolidated: consolidated) { db, lease in
                let tag = "consolidated=\(consolidated) layout=\(layout.rawValue)"
                let records = input.enumerated().map { i, record in
                    TestDBFactory.makeCipher(id: record.id, favorite: i % 20 == 2, revisionDate: record.token,
                        deletedDate: i % 10 == 0 ? record.token : nil, archivedDate: i % 10 == 1 ? record.token : nil,
                        encName: TestDBFactory.makeEncString(record.id).stringValue, encBlob: Self.blob)
                }
                for start in stride(from: 0, to: records.count, by: 250) {
                    try db.upsertCiphers(Array(records[start..<(start + 250)]))
                }
                let clock = ContinuousClock()
                for op in ["favorite", "archived", "trash", "all"] {
                    let predicate = switch op {
                    case "favorite": "deleted_date IS NULL AND archived_date IS NULL AND favorite != 0"
                    case "archived": "deleted_date IS NULL AND archived_date IS NOT NULL"
                    case "trash": "deleted_date IS NOT NULL"
                    default: "1=1"
                    }
                    let matching = input.indices.filter { i in
                        switch op {
                        case "favorite": i % 20 == 2
                        case "archived": i % 10 == 1
                        case "trash": i % 10 == 0
                        default: true
                        }
                    }.map { input[$0] }
                    let expected = Self.ordered(matching).prefix(50).map(\.id)
                    let sql = """
                        \(VaultDatabase.cipherSelectColumns) WHERE account_id=?1 AND \(predicate)
                        ORDER BY \(layout.key) DESC, id ASC LIMIT 51;
                        """
                    let plan = try db.prepare("EXPLAIN QUERY PLAN " + sql)
                    var parts = [String]()
                    while try plan.step() == .row { parts.append(plan.text(at: 3) ?? "") }
                    print("ScopePlan \(tag) op=\(op) \(parts.joined(separator: " / "))")
                    var times = [Double]()
                    for i in 0..<105 {
                        let begin = clock.now
                        let stmt = try db.prepare(sql)
                        try stmt.bind(Self.account, at: 1)
                        let rows = try db.collectCipherRows(from: stmt)
                        let time = Self.ms(begin.duration(to: clock.now))
                        try #require(rows.count == 51 && rows.prefix(50).map(\.id) == expected)
                        if i >= 5 { times.append(time) }
                    }
                    Self.report("\(tag) op=\(op)", times)
                }
                // An inclusive revision bound still needs to pass earlier IDs inside a tie.
                try db.gateSQL("UPDATE cipher SET revision_date='2026-01-01T00:00:00Z', deleted_date=NULL, archived_date=NULL;")
                let first = try Self.page(db, lease, layout)
                guard case let .bound(owner, key, version, _) = first.cursor else { throw VaultStorageError.notFound }
                let deep = SummaryPageCursor.bound(accountID: owner, fingerprint: key, revision: version,
                    position: .direct(revisionDate: "2026-01-01T00:00:00Z", cipherID: records[17_999].id))
                let expected = records[18_000..<18_050].map(\.id)
                var times = [Double]()
                for i in 0..<105 {
                    let begin = clock.now
                    let page = try Self.page(db, lease, layout, deep)
                    let time = Self.ms(begin.duration(to: clock.now))
                    try #require(!page.restarted && page.total == records.count && page.rows.map(\.id) == expected)
                    if i >= 5 { times.append(time) }
                }
                Self.report("\(tag) op=deepTie", times)
                try Self.validate(db, layout: layout)
            }
        }
    }

    private static func populate(_ db: isolated VaultDatabase, input: [Record], tag: String) throws {
        let clock = ContinuousClock()
        var times = [Double]()
        _ = try writes(db)
        for start in stride(from: 0, to: input.count, by: 250) {
            let rows = input[start..<(start + 250)].map { row($0) }
            let begin = clock.now
            try db.upsertCiphers(rows)
            times.append(ms(begin.duration(to: clock.now)))
        }
        report(tag + " op=seed250", times, pages: try writes(db))
        let bytes = try db.gateInt("PRAGMA page_count;") * db.gateInt("PRAGMA page_size;")
        print("CostSize \(tag) bytes=\(bytes)")
    }

    private static func reads(_ db: isolated VaultDatabase, _ lease: AccountSessionLease,
                              _ layout: Layout, _ oracle: [Record], _ tag: String) throws {
        let clock = ContinuousClock()
        let first = try page(db, lease, layout)
        try #require(first.rows.map(\.id) == oracle.prefix(50).map(\.id))
        // The unchanged baseline's 100-sample read distribution is recorded separately.
        guard layout != .baseline else { return }
        guard case let .bound(owner, key, version, _) = first.cursor else { throw VaultStorageError.notFound }
        let offset = oracle.count * 9 / 10
        let last = oracle[offset - 1]
        let deep = SummaryPageCursor.bound(accountID: owner, fingerprint: key, revision: version,
            position: .direct(revisionDate: last.token, cipherID: last.id))
        for (op, start, cursor) in [("first", 0, nil as SummaryPageCursor?), ("deep", offset, deep)] {
            let expected = oracle[start..<(start + 50)].map(\.id)
            var times = [Double]()
            for sample in 0..<105 {
                let begin = clock.now
                let result = try page(db, lease, layout, cursor)
                let time = ms(begin.duration(to: clock.now))
                try #require(!result.restarted && result.total == oracle.count)
                try #require(result.rows.map(\.id) == expected)
                if sample >= 5 { times.append(time) }
            }
            report(tag + " op=" + op, times)
        }
        let plan = try db.prepare("""
            EXPLAIN QUERY PLAN \(VaultDatabase.cipherSelectColumns) WHERE account_id=?1
            AND deleted_date IS NULL AND archived_date IS NULL
            AND (\(layout.key) < ?2 OR (\(layout.key) = ?2 AND id > ?3))
            ORDER BY \(layout.key) DESC, id ASC LIMIT ?4;
            """)
        var details = [String]()
        while try plan.step() == .row { details.append(plan.text(at: 3) ?? "") }
        try #require(details.contains { $0.contains("active_order") })
        try #require(!details.contains { $0.contains("TEMP B-TREE") })
    }

    private static func mutations(_ db: isolated VaultDatabase, _ lease: AccountSessionLease,
                                  _ input: [Record], _ tag: String) throws {
        let clock = ContinuousClock()
        func sample(_ name: String, count: Int, _ action: (Int) throws -> Void) throws {
            var times = [Double]()
            _ = try writes(db)
            for i in 0..<count {
                let begin = clock.now
                try action(i)
                times.append(ms(begin.duration(to: clock.now)))
            }
            report(tag + " op=" + name, times, pages: try writes(db))
        }
        let edits = (0..<500).map { i in
            row(input[i], revision: String(format: "2026-01-03T00:00:00.%03dZ", i))
        }
        try sample("save", count: edits.count) { i in
            let item = edits[i]
            try db.transaction {
                guard try db.accepts(lease), try db.cipher(id: item.id, accountID: account)?.revisionDate == input[i].token else {
                    throw VaultStorageError.notFound
                }
                try accept(db, item, base: input[i].token)
            }
        }
        try sample("classify", count: 500) { i in
            try db.setCipherClassification(id: input[i + 500].id, accountID: account, folderID: nil, favorite: true)
        }
        try sample("hideRestore", count: 250) { i in
            let id = input[i + 1000].id
            try db.setCipherVisibility(id: id, accountID: account, deletedDate: nil, archivedDate: input[i].token)
            try db.setCipherVisibility(id: id, accountID: account, deletedDate: nil, archivedDate: nil)
        }
        let additions = (0..<1000).map { i in
            TestDBFactory.makeCipher(id: String(format: "new-%04d", i), revisionDate: "2026-01-04T00:00:00.000Z", encBlob: blob)
        }
        try sample("append250", count: 4) { batch in
            try db.transaction {
                guard try db.accepts(lease) else { throw VaultStorageError.notFound }
                for item in additions[(batch * 250)..<(batch * 250 + 250)] {
                    let receipt = "transfer-row:" + item.id
                    guard try !db.isPasskeyImportCompleted(id: receipt, accountID: account) else { throw VaultStorageError.notFound }
                    try db.completePasskeyImport(id: receipt, accountID: account)
                    try accept(db, item, base: nil)
                }
            }
        }
        try #require(try db.outbox(accountID: account).count == 1500)
        try #require(try db.gateInt("SELECT count(*) FROM passkey_import_receipt WHERE completed=1;") == 1000)
    }

    private static func accept(_ db: isolated VaultDatabase, _ row: CipherRow, base: String?) throws {
        let op = OutboxDraft(accountID: account, opType: base == nil ? .create : .update, entityType: .cipher,
                             entityID: row.id, payloadJSON: blob, lastKnownRevisionDate: base)
        try db.enqueueAndCoalesceOutbox(op, localCipher: row)
        try db.replaceBlindIndexesInCurrentTransaction(accountID: account, cipherID: row.id, entries: blind)
    }

    private static func maintenance(_ db: isolated VaultDatabase, _ layout: Layout, _ tag: String) throws {
        guard layout != .baseline else { return }
        let clock = ContinuousClock()
        _ = try writes(db)
        let begin = clock.now
        try db.gateSQL("REINDEX active_order;")
        report(tag + " op=reindex", [ms(begin.duration(to: clock.now))], pages: try writes(db))
        if layout == .stored {
            let start = clock.now
            try db.gateSQL("UPDATE cipher SET revision_date=revision_date;")
            report(tag + " op=refresh", [ms(start.duration(to: clock.now))], pages: try writes(db))
        }
    }
}
