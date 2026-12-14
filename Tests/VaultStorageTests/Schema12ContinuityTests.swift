import Darwin
import Foundation
import SQLCipher
import Testing
@testable import VaultCore

private typealias Continuity = Schema12Continuity

@Suite("Schema 12 continuity: isolated witness boundaries", .serialized)
struct Schema12ContinuityTests {
    private typealias Fixture = Schema12AdmissionFixture
    private typealias Tip = Continuity.Tip
    private typealias Policy = Continuity.Policy
    private typealias Verdict = Continuity.Verdict

    private struct Trial: Codable, Sendable {
        let source: Fixture
        let witness: Continuity.Witness
        let initial: Tip
        let next: Tip

        init(_ policy: Policy) throws {
            let f = try Fixture.allocate()
            source = f
            let first = Tip.initial()
            initial = first
            next = first.next()
            let store = UUID()
            let marker = Continuity.Witness(root: f.root, store: store, policy: policy)
            witness = marker
            do {
                try f.seed()
                try f.exclusive {
                    try Fixture.connection(f.source, flags: SQLITE_OPEN_READWRITE) { db in
                        try Continuity.install(db, store: store, initial: first)
                    }
                    try marker.publish(first, .clean, create: true)
                }
            } catch {
                TestDBFactory.removeTempDirectory(f.root)
                throw error
            }
        }

        func cleanup() { TestDBFactory.removeTempDirectory(source.root) }

        func observe() throws -> (Tip, Verdict) {
            try source.exclusive {
                let before = try source.stamps()
                let tip = try source.inspectCopyLocked(.init(minimumCommit: 1)) { db, observation in
                    let tip = try Continuity.read(db, store: witness.store)
                    // Each synthetic commit adds one input and changes both markers atomically.
                    guard tip.sequence == observation.pending, tip.sequence == observation.commit else {
                        throw Continuity.Fault.invalid
                    }
                    return tip
                }
                let verdict = witness.verdict(for: tip)
                guard try source.stamps() == before else { throw Fixture.Refusal.changed }
                return (tip, verdict)
            }
        }

        func write(_ db: OpaquePointer, from: Tip, to: Tip, stop: String = "") throws {
            guard witness.verdict(for: from) == .consistent else { throw Continuity.Fault.stale }
            guard try Continuity.read(db, store: witness.store) == from else { throw Continuity.Fault.stale }
            if witness.policy == .paired { try witness.publish(to, .prepared) }
            if witness.policy == .lifecycle { try witness.publish(from, .dirty) }
            if stop == "intent" { Darwin._exit(96) }
            try VaultDatabase.exec(db, "BEGIN IMMEDIATE;")
            do {
                try Continuity.advance(db, store: witness.store, from: from, to: to)
                try VaultDatabase.exec(db, """
                    UPDATE store_format SET sequence=sequence+1;
                    INSERT INTO pending(revision_date,body) VALUES('2026-01-01T00:00:01Z',zeroblob(16384));
                    """)
                if stop == "uncommitted" {
                    guard sqlite3_db_cacheflush(db) == SQLITE_OK else { throw Continuity.Fault.invalid }
                    Darwin._exit(96)
                }
                if stop == "rollback" { throw Continuity.Fault.interrupted }
                try VaultDatabase.exec(db, "COMMIT;")
            } catch {
                try? VaultDatabase.exec(db, "ROLLBACK;")
                throw error
            }
            if stop == "committed" { Darwin._exit(96) }
            if witness.policy != .lifecycle { try witness.publish(to, .clean, tear: stop == "torn") }
            if stop == "published" { Darwin._exit(96) }
        }
    }

    @Test func transactionRollbackAndWriterFence() throws {
        for policy in [Policy.paired, .post] {
            let t = try Trial(policy)
            defer { t.cleanup() }
            try t.source.exclusive {
                try Fixture.connection(t.source.source, flags: SQLITE_OPEN_READWRITE) { db in
                    #expect(throws: Continuity.Fault.interrupted) {
                        try t.write(db, from: t.initial, to: t.next, stop: "rollback")
                    }
                    let old = try Continuity.read(db, store: t.witness.store)
                    #expect(old == t.initial)
                    // Only the live writer that actually observed rollback can cancel its prepare.
                    #expect(t.witness.verdict(for: old) == (policy == .paired ? Verdict.review : .consistent))
                    if policy == .paired { try t.witness.publish(old, .clean) }
                    #expect(throws: Continuity.Fault.witnessIO) {
                        try t.write(db, from: old, to: t.next, stop: "torn")
                    }
                    let committed = try Continuity.read(db, store: t.witness.store)
                    #expect(committed == t.next)
                    #expect(t.witness.verdict(for: committed) == .invalid)
                    #expect(throws: Continuity.Fault.stale) {
                        try t.write(db, from: committed, to: committed.next())
                    }
                }
            }
            let (tip, verdict) = try t.observe()
            #expect(tip == t.next && verdict == .invalid)
        }
    }

    @Test func lifecycleCanOnlyCertifyACleanBoundary() throws {
        let t = try Trial(.lifecycle)
        defer { t.cleanup() }
        let snapshot = try Data(contentsOf: t.source.source)
        try t.source.exclusive {
            try Fixture.connection(t.source.source, flags: SQLITE_OPEN_READWRITE) { db in
                try t.write(db, from: t.initial, to: t.next)
                #expect(t.witness.verdict(for: t.next) == .review)
                guard sqlite3_wal_checkpoint_v2(db, "main", SQLITE_CHECKPOINT_TRUNCATE, nil, nil) == SQLITE_OK else {
                    throw Continuity.Fault.invalid
                }
            }
            try t.witness.publish(t.next, .clean)
        }
        let (clean, admitted) = try t.observe()
        #expect(clean == t.next && admitted == .consistent)
        try #require(try t.source.stamps().count == 1)
        try snapshot.write(to: t.source.source, options: .atomic)
        let (older, refused) = try t.observe()
        #expect(older == t.initial && refused == .rollback)
    }

    @Test func invalidAndDivergentWitnesses() throws {
        let t = try Trial(.post)
        defer { t.cleanup() }
        let w = t.witness
        let first = t.initial
        for other in [Continuity.Witness(root: t.source.root, store: UUID(), policy: .post),
                      Continuity.Witness(root: t.source.root, store: w.store, policy: .paired),
                      Continuity.Witness(root: t.source.root, store: w.store, policy: .post, generation: 8)] {
            #expect(other.verdict(for: first) == .invalid)
        }
        #expect(w.verdict(for: Tip.initial()) == .conflict)
        #expect(w.verdict(for: Tip.initial().next()) == .conflict)
        #expect(w.verdict(for: t.next.next()) == .conflict)
        let intact = try Data(contentsOf: w.file)
        var corrupt = intact
        corrupt[0] ^= 1
        for bytes in [Data(), Data(intact.dropLast()), corrupt, intact + Data([0])] {
            try bytes.write(to: w.file)
            #expect(w.verdict(for: first) == .invalid)
        }
        try FileManager.default.removeItem(at: w.file)
        #expect(w.verdict(for: first) == .invalid)
        #expect(throws: Continuity.Fault.witnessIO) { try w.publish(first, .clean) }
        #expect(!FileManager.default.fileExists(atPath: w.file.path))
    }

    @Test func cachedWriterMustNotCertifyAReplacedFile() throws {
        let t = try Trial(.post)
        defer { t.cleanup() }
        let fd = try t.witness.openWriter()
        defer { Darwin.close(fd) }
        let original = try Data(contentsOf: t.witness.file)
        try FileManager.default.moveItem(at: t.witness.file, to: t.source.root.appendingPathComponent("retired"))
        try original.write(to: t.witness.file, options: .withoutOverwriting)
        #expect(throws: Continuity.Fault.witnessIO) { try t.witness.publish(t.next, .clean, using: fd) }
        #expect(t.witness.verdict(for: t.initial) == .consistent)
    }

    @Test func historicalRestoreAndCommonRollback() throws {
        for policy in [Policy.post, .paired] {
            let t = try Trial(policy)
            defer { t.cleanup() }
            let main = t.source.source
            let saved = try Data(contentsOf: main)
            let prior = try Data(contentsOf: t.witness.file)
            try t.source.exclusive {
                try Fixture.connection(main, flags: SQLITE_OPEN_READWRITE) { db in
                    try t.write(db, from: t.initial, to: t.next)
                }
            }
            try #require(try t.source.stamps().count == 1)
            let (latest, valid) = try t.observe()
            try #require(latest == t.next && valid == .consistent)
            try saved.write(to: main, options: .atomic)
            let (restored, stale) = try t.observe()
            #expect(restored == t.initial && stale == .rollback)
            // A replay of BOTH matching files is indistinguishable without another authority.
            try prior.write(to: t.witness.file, options: .atomic)
            let (replayed, indistinguishable) = try t.observe()
            #expect(replayed == t.initial && indistinguishable == .consistent)
            // Divergent branch at the same sequence is not a matching commit.
            let alternate = t.initial.next()
            try t.source.exclusive {
                try Fixture.connection(main, flags: SQLITE_OPEN_READWRITE) { db in
                    try t.write(db, from: t.initial, to: alternate)
                }
            }
            try t.witness.publish(t.next, .clean)
            let (branch, result) = try t.observe()
            #expect(branch.sequence == t.next.sequence && branch.id != t.next.id && result == .conflict)
        }
    }

    #if os(macOS)
    @Test(arguments: ["post", "paired"])
    func detectsLossOfEarlierSaveDuringNextPublication(_ name: String) async throws {
        let policy = try #require(Policy(rawValue: name))
        let t = try Trial(policy)
        defer { t.cleanup() }
        _ = try await #require(processExitsWith: .exitCode(96)) { [trial = t as Trial] in
            try trial.source.exclusive {
                try Fixture.connection(trial.source.source, flags: SQLITE_OPEN_READWRITE) { db in
                    try VaultDatabase.exec(db, "PRAGMA wal_autocheckpoint=0; PRAGMA synchronous=FULL;")
                    try trial.write(db, from: trial.initial, to: trial.next)
                    try trial.write(db, from: trial.next, to: trial.next.next(), stop: "committed")
                }
            }
        }
        let (tip, state) = try t.observe()
        #expect(tip.follows(t.next) && state == .finishPublication)
        try FileManager.default.removeItem(at: t.source.member("-shm"))
        try FileManager.default.removeItem(at: t.source.member("-wal"))
        let (lost, result) = try t.observe()
        #expect(lost == t.initial && result == .rollback)
    }

    @Test(arguments: ["lifecycle", "post", "paired"], ["intent", "uncommitted", "committed", "published", "returned"])
    func crashMatrix(_ name: String, _ stage: String) async throws {
        let policy = try #require(Policy(rawValue: name))
        let t = try Trial(policy)
        defer { t.cleanup() }
        let returned = t.source.root.appendingPathComponent("observed-success")
        _ = try await #require(processExitsWith: .exitCode(96)) { [trial = t as Trial, barrier = stage as String] in
            try trial.source.exclusive {
                try Fixture.connection(trial.source.source, flags: SQLITE_OPEN_READWRITE) { db in
                    try VaultDatabase.exec(db, "PRAGMA wal_autocheckpoint=0; PRAGMA synchronous=FULL;")
                    try trial.write(db, from: trial.initial, to: trial.next, stop: barrier)
                    // External observer for the test only. Recovery never consults this file.
                    try Data([1]).write(to: trial.source.root.appendingPathComponent("observed-success"))
                    Darwin._exit(96)
                }
            }
        }
        #expect(FileManager.default.fileExists(atPath: returned.path) == (stage == "returned"))
        let committed = !["intent", "uncommitted"].contains(stage)
        let (tip, verdict) = try t.observe()
        #expect(tip == (committed ? t.next : t.initial))
        let expected: Verdict
        if policy == .lifecycle || (policy == .paired && !committed) { expected = .review }
        else if stage == "committed" { expected = .finishPublication }
        else { expected = .consistent }
        #expect(verdict == expected)
        guard committed else { return }
        let wal = t.source.member("-wal")
        let bytes = try Data(contentsOf: wal)
        try #require(bytes.count > 4096)
        try FileManager.default.removeItem(at: t.source.member("-shm"))
        for loss in ["short", "missing"] {
            if loss == "short" { try #require(truncate(wal.path, off_t(bytes.count - 1)) == 0) }
            else { try FileManager.default.removeItem(at: wal) }
            let (older, status) = try t.observe()
            #expect(older == t.initial)
            if policy == .lifecycle || (policy == .paired && stage == "committed") {
                #expect(status == .review)
            } else if stage == "committed" {
                // Post-only misses a lost SQL commit that had not returned success.
                #expect(status == .consistent)
            } else {
                #expect(status == .rollback)
            }
        }
        try bytes.write(to: wal, options: .withoutOverwriting)
        if expected == .finishPublication {
            // The observed committed transaction must not be run again.
            try t.source.exclusive {
                let observed = try t.source.inspectCopyLocked(.init(minimumCommit: 2)) { db, _ in
                    try Continuity.read(db, store: t.witness.store)
                }
                guard observed == t.next, t.witness.verdict(for: observed) == .finishPublication else { throw Continuity.Fault.stale }
                try t.witness.publish(observed, .clean)
            }
            let (recovered, result) = try t.observe()
            #expect(recovered == t.next && result == .consistent)
        }
    }
    #endif
}
