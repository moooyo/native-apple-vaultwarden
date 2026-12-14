import Foundation
import SQLCipher
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

/// Run alone in Release. The index and the two SQL controls exist only in a disposable file.
@Suite("Host revision ordering scale")
struct RevisionOrderScaleTests {
    private static let width = 50
    private static let filter = "account_id = ?1 AND \(VaultDatabase.scopePredicate(for: .active))"
    private enum Mode: String { case raw, current, indexed, seek }

    struct Record {
        let id: String
        let token: String
        let tick: Int
    }

    // A permutation of every tier, four identical instants per group. The oracle
    // uses integer ticks, never Date, the revision comparator or a SQL order key.
    static func records(_ count: Int, mixed: Bool) -> [Record] {
        (0..<count).map { i in
            let rank = (i * 7919 + 17) % count
            let tick = rank / 4
            let offset = mixed && rank.isMultiple(of: 64)
            let second = tick / 1000
            let prefix = String(format: "2026-01-02T%02d:00:%02d", offset ? 13 : 12, second)
            let fraction: String
            if mixed {
                let digits = String(format: "%07d", (tick % 1000) * 10)
                fraction = rank.isMultiple(of: 2) ? String(digits.dropLast()) : digits
            } else {
                fraction = String(format: "%03d", tick % 1000)
            }
            return Record(id: String(format: "item-%08d", i), token: prefix + "." + fraction + (offset ? "+01:00" : "Z"), tick: tick)
        }
    }

    private static func ms(_ elapsed: Duration) -> Double {
        let parts = elapsed.components
        return Double(parts.seconds) * 1000 + Double(parts.attoseconds) / 1e15
    }

    @Test("Opt-in direct browse scale and ordering controls", .enabled(if: ProcessInfo.processInfo.environment["OPENVAULT_SCALE"] == "1"))
    func revisionOrderScale() async throws {
        for size in [100, 1_000, 10_000, 20_000, 100_000] {
            if size == 20_000 { try await run(size: size, mixed: false) }
            try await run(size: size, mixed: true)
        }
    }

    @Test("Opt-in 20k consecutive direct pages and count cost", .enabled(if: ProcessInfo.processInfo.environment["OPENVAULT_SCALE"] == "1"))
    func revisionOrderScroll() async throws {
        try await run(size: 20_000, mixed: true, scroll: true)
    }

    private func run(size: Int, mixed: Bool, scroll: Bool = false) async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("browse.sqlite"), passphrase: TestDBFactory.makePassphrase())
        do {
            try await Self.measure(db, size: size, mixed: mixed, scroll: scroll)
            try await db.suspendAndClose()
        } catch {
            try? await db.suspendAndClose()
            throw error
        }
    }

    private static func measure(_ db: isolated VaultDatabase, size: Int, mixed: Bool, scroll: Bool) throws {
        let account = TestDBFactory.makeAccount()
        let lease = AccountSessionLease(accountID: account.id)
        try db.upsertAccount(account)
        try db.upsertSession(AccountSessionRow(accountID: account.id, sessionID: lease.sessionID))
        let input = records(size, mixed: mixed)
        let oracle = input.sorted { $0.tick == $1.tick ? $0.id < $1.id : $0.tick > $1.tick }
        let blob = "{\"login\":{\"username\":\"" + TestDBFactory.makeEncString(String(repeating: "x", count: 384)).stringValue + "\"}}"
        for start in stride(from: 0, to: size, by: 250) {
            try db.upsertCiphers(input[start..<min(start + 250, size)].map {
                TestDBFactory.makeCipher(id: $0.id, revisionDate: $0.token,
                                         encName: TestDBFactory.makeEncString($0.id).stringValue, encBlob: blob)
            })
        }
        let label = "rows=\(size) data=\(mixed ? "mixed" : "utc")"
        let clock = ContinuousClock()
        for indexed in [false, true] {
            if indexed {
                let before = try db.gateInt("PRAGMA page_count;")
                let start = clock.now
                try VaultDatabase.exec(db.requireOpenHandle(), """
                    CREATE INDEX candidate_active_order ON cipher(account_id, revision_order(revision_date) DESC, id ASC)
                    WHERE deleted_date IS NULL AND archived_date IS NULL;
                    """)
                let elapsed = ms(start.duration(to: clock.now))
                let growth = try (db.gateInt("PRAGMA page_count;") - before) * db.gateInt("PRAGMA page_size;")
                print("OrderIndex \(label) " + String(format: "buildMs=%.2f growthBytes=%d", elapsed, growth))
            }
            try db.reopen(passphrase: TestDBFactory.makePassphrase())
            try db.activateWriter(lease)
            let mode: Mode = indexed ? .indexed : .current
            let first = SummaryQueryRequest(limit: width)
            let start = clock.now
            let page = try db.directBrowse(lease: lease, request: first)
            let elapsed = ms(start.duration(to: clock.now))
            print("OrderOpen \(label) mode=\(mode.rawValue) " + String(format: "firstMs=%.3f", elapsed))
            try #require(page.rows.map(\.id) == oracle.prefix(width).map(\.id))
            guard case let .bound(owner, fingerprint, version, _) = page.cursor else { throw VaultStorageError.notFound }
            if scroll {
                try measureScroll(db, lease: lease, oracle: oracle, label: label + " mode=\(mode.rawValue)")
                continue
            }
            let offsets = size == 100 ? [0, width] : [0, width, size * 9 / 10]
            for offset in offsets {
                var cursor = page.cursor
                if offset == 0 { cursor = nil }
                if offset > width {
                    let prev = oracle[offset - 1]
                    cursor = .bound(accountID: owner, fingerprint: fingerprint, revision: version,
                                    position: .direct(revisionDate: prev.token, cipherID: prev.id))
                }
                let request = SummaryQueryRequest(cursor: cursor, limit: width)
                let expected = oracle[offset..<(offset + width)].map(\.id)
                var modes = [mode]
                if !indexed && !mixed { modes.append(.raw) }
                if indexed && offset > 0 && size >= 20_000 { modes.append(.seek) }
                for variant in modes {
                    let tag = "\(label) mode=\(variant.rawValue) offset=\(offset)"
                    var samples = [Double]()
                    for sample in 0..<105 {
                        let begin = clock.now
                        let result: DirectBrowsePage
                        switch variant {
                        case .current, .indexed: result = try db.directBrowse(lease: lease, request: request)
                        case .raw, .seek: result = try control(db, lease, request, mode: variant == .raw ? .raw : .seek)
                        }
                        let duration = ms(begin.duration(to: clock.now))
                        guard result.total == size, !result.restarted, result.rows.map(\.id) == expected,
                              (result.cursor != nil) == (offset + width < size) else {
                            Issue.record("Incorrect ordered page: \(tag)")
                            throw VaultStorageError.notFound
                        }
                        if sample >= 5 { samples.append(duration) }
                    }
                    samples.sort()
                    print("OrderPage \(tag) " + String(format: "p50=%.3f p95=%.3f max=%.3f", samples[49], samples[94], samples[99]))
                    if size == 20_000 || size == 100_000 {
                        try reportPlan(db, variant: variant, first: offset == 0, tag: tag)
                    }
                }
            }
            if !indexed && mixed {
                let raw = try control(db, lease, first, mode: .raw)
                let errors = zip(raw.rows, oracle).filter { $0.id != $1.id }.count
                print("OrderRaw \(label) firstPageMismatches=\(errors)")
            }
        }
    }

    // Follow real cursors through the entire account. Time each read, not the oracle.
    private static func measureScroll(_ db: isolated VaultDatabase, lease: AccountSessionLease,
                                      oracle: [Record], label: String) throws {
        let clock = ContinuousClock()
        var counts = [Double]()
        for i in 0..<105 {
            let start = clock.now
            let stmt = try db.prepare("SELECT count(*) FROM cipher WHERE \(filter);")
            try stmt.bind(lease.accountID, at: 1)
            guard try stmt.step() == .row, stmt.int(at: 0) == oracle.count else { throw VaultStorageError.notFound }
            let elapsed = ms(start.duration(to: clock.now))
            if i >= 5 { counts.append(elapsed) }
        }
        var samples = [Double]()
        var cursor: SummaryPageCursor?
        for offset in stride(from: 0, to: oracle.count, by: width) {
            let request = SummaryQueryRequest(cursor: cursor, limit: width)
            let start = clock.now
            let result = try db.directBrowse(lease: lease, request: request)
            samples.append(ms(start.duration(to: clock.now)))
            try #require(result.total == oracle.count && !result.restarted)
            try #require(result.rows.map(\.id) == oracle[offset..<(offset + width)].map(\.id))
            cursor = result.cursor
            try #require((cursor == nil) == (offset + width == oracle.count))
        }
        samples.sort()
        print("OrderScroll \(label) pages=\(samples.count) " + String(format: "sumMs=%.2f p50=%.3f p95=%.3f countP95=%.3f",
              samples.reduce(0, +), samples[samples.count / 2 - 1], samples[samples.count * 95 / 100 - 1], counts.sorted()[94]))
    }

    // Match the production active/unfiltered path including count, lookahead and
    // materialization. Raw is valid only for fixed-width UTC. Seek adds an inclusive
    // range bound so the planner can enter the index near a deep cursor.
    enum Control { case raw, seek, stored }

    static func control(_ db: isolated VaultDatabase, _ lease: AccountSessionLease,
                        _ request: SummaryQueryRequest, mode: Control) throws -> DirectBrowsePage {
        guard try db.accepts(lease) else { throw VaultCoreError.locked }
        let id = lease.accountID
        let revision = try db.vaultRevisionState(accountID: id).revision
        let key = "direct:\(lease.sessionID):\(lease.generation):" + VaultSearchIndexDatabase.queryFingerprint(for: request, trimmedQuery: "")
        let count = try db.prepare("SELECT count(*) FROM cipher WHERE \(filter);")
        try count.bind(id, at: 1)
        guard try count.step() == .row, let total = count.int(at: 0) else { throw VaultStorageError.notFound }
        let order = switch mode {
        case .raw: "revision_date"
        case .seek: "revision_order(revision_date)"
        case .stored: "revision_key"
        }
        var values = [id]
        var after = ""
        if case let .bound(owner, fingerprint, version, .direct(token, last)) = request.cursor {
            guard owner == id, fingerprint == key, version == Int64(bitPattern: revision) else { throw VaultStorageError.notFound }
            values += [mode == .raw ? token : RevisionTimestamp.orderingKey(token), last]
            after = mode == .seek ? " AND \(order) <= ?2 AND (\(order) < ?2 OR id > ?3)"
                                  : " AND (\(order) < ?2 OR (\(order) = ?2 AND id > ?3))"
        }
        let stmt = try db.prepare("""
            \(VaultDatabase.cipherSelectColumns) WHERE \(filter)\(after)
            ORDER BY \(order) DESC, id ASC LIMIT ?\(values.count + 1);
            """)
        for (i, value) in values.enumerated() { try stmt.bind(value, at: Int32(i + 1)) }
        try stmt.bind(width + 1, at: Int32(values.count + 1))
        var rows = try db.collectCipherRows(from: stmt)
        var cursor: SummaryPageCursor?
        if rows.count > width {
            rows.removeLast()
            let last = rows[width - 1]
            cursor = .bound(accountID: id, fingerprint: key, revision: Int64(bitPattern: revision),
                            position: .direct(revisionDate: last.revisionDate, cipherID: last.id))
        }
        return DirectBrowsePage(rows: rows, revision: revision, total: total, cursor: cursor, restarted: false)
    }

    private static func reportPlan(_ db: isolated VaultDatabase, variant: Mode, first: Bool, tag: String) throws {
        let handle = try db.requireOpenHandle()
        var current = sqlite3_next_stmt(handle, nil)
        while let statement = current {
            current = sqlite3_next_stmt(handle, statement)
            guard let sql = sqlite3_sql(statement).map({ String(cString: $0) }),
                  sql.hasPrefix(VaultDatabase.cipherSelectColumns), sql.contains("LIMIT"),
                  sql.contains("ORDER BY revision_date DESC") == (variant == .raw),
                  sql.contains(" <= ?2") == (variant == .seek),
                  sql.contains("id > ?3") != first else { continue }
            let plan = try SQLiteStatement(db: handle, sql: "EXPLAIN QUERY PLAN " + sql)
            var lines = [String]()
            while try plan.step() == .row { lines.append(plan.text(at: 3) ?? "?") }
            let runs = max(1, sqlite3_stmt_status(statement, SQLITE_STMTSTATUS_RUN, 1))
            let steps = sqlite3_stmt_status(statement, SQLITE_STMTSTATUS_VM_STEP, 1) / runs
            let sorts = sqlite3_stmt_status(statement, SQLITE_STMTSTATUS_SORT, 1) / runs
            print("OrderPlan \(tag) vmSteps=\(steps) sorts=\(sorts) \(lines.joined(separator: " / "))")
            return
        }
        throw VaultStorageError.notFound
    }
}
