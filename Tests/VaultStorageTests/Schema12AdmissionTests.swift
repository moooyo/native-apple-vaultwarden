import Darwin
import Foundation
import SQLCipher
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("Schema 12 admission: encrypted synthetic files only", .serialized)
struct Schema12AdmissionTests {
    private typealias Fixture = Schema12AdmissionFixture
    private typealias Refusal = Fixture.Refusal
    private static let original = Fixture.Observation(version: 12, commit: 1, pending: 1)
    private static let latest = Fixture.Observation(version: 12, commit: 2, pending: 2)

    private func allocate() throws -> Fixture {
        // Resolve the trusted system temp parent once, never the selected file.
        let directory = try TestDBFactory.makeTempDirectory()
        do {
            guard let path = realpath(directory.path, nil) else { throw Refusal.unreadable }
            defer { free(path) }
            let fixture = Fixture(root: URL(fileURLWithPath: String(cString: path), isDirectory: true))
            try Data().write(to: fixture.lock, options: .withoutOverwriting)
            return fixture
        } catch {
            TestDBFactory.removeTempDirectory(directory)
            throw error
        }
    }

    // Compare bytes, identity, size and modification time without logging contents.
    private func unchanged(_ fixture: Fixture, _ test: () throws -> Void) throws {
        let initial = try fixture.stamps()
        let names = try FileManager.default.contentsOfDirectory(atPath: fixture.root.path).sorted()
        let bytes = try initial.keys.map { ($0, try Data(contentsOf: fixture.member($0))) }
        try test()
        #expect(try fixture.stamps() == initial)
        for (suffix, original) in bytes {
            let matches = try Data(contentsOf: fixture.member(suffix)) == original
            #expect(matches)
        }
        #expect(try FileManager.default.contentsOfDirectory(atPath: fixture.root.path).sorted() == names)
    }

    @Test func cleanInspectionAndReadOnlyControl() throws {
        let f = try allocate()
        defer { TestDBFactory.removeTempDirectory(f.root) }
        try f.seed()
        try #require(try f.stamps().count == 1)
        try unchanged(f) {
            let observed = try f.inspect()
            #expect(observed == Self.original)
            #expect(throws: Refusal.wrongIdentity) { _ = try f.inspect(.init(store: "other", minimumCommit: 1)) }
            #expect(throws: Refusal.wrongIdentity) { _ = try f.inspect(.init(generation: 8, minimumCommit: 1)) }
            #expect(throws: Refusal.unreadable) { _ = try f.inspect(key: TestDBFactory.makePassphrase(0x50)) }
            #expect(throws: Refusal.unsafeFamily) { try f.seed() }
        }
        // Negative control: SQLite read-only is not a filesystem no-write guarantee.
        try Fixture.connection(f.source, flags: SQLITE_OPEN_READONLY) { db in
            let observed = try Fixture.read(db)
            let stamps = try f.stamps()
            #expect(observed == Self.original)
            #expect(stamps["-shm"] != nil)
        }
    }

    @Test(arguments: [0, 5, 11, 13]) func wrongVersion(_ version: Int) throws {
        let f = try allocate()
        defer { TestDBFactory.removeTempDirectory(f.root) }
        try f.seed(version: version)
        try unchanged(f) {
            #expect(throws: Refusal.wrongFormat) { _ = try f.recoverSelected(.init(minimumCommit: 1)) }
        }
    }

    @Test func actualHost11RemainsWithItsMatchingWriter() async throws {
        let f = try allocate()
        defer { TestDBFactory.removeTempDirectory(f.root) }
        let source = try VaultDatabase(databaseURL: f.source, passphrase: Fixture.key)
        try await source.upsertAccount(TestDBFactory.makeAccount())
        let command = try await source.enqueueOutbox(OutboxDraft(accountID: "acct-1", opType: .create,
            entityType: .folder, entityID: "local", payloadJSON: "{}"))
        try await source.suspendAndClose()
        try unchanged(f) {
            #expect(throws: Refusal.wrongFormat) { _ = try f.recoverSelected(.init(minimumCommit: 1)) }
        }
        try await source.reopen(passphrase: Fixture.key)
        #expect(try await source.schemaVersion() == 11)
        #expect(try await source.outbox(accountID: "acct-1").map(\.id) == [command])
        try await source.suspendAndClose()
    }

    @Test func metadataAndShapeAreNotJustUserVersion() throws {
        let cases: [(String, Refusal)] = [
            ("UPDATE store_format SET role='search';", .wrongIdentity),
            ("UPDATE store_format SET codec=99;", .wrongFormat),
            ("UPDATE store_format SET ordering=0;", .maintenance),
            ("INSERT INTO store_format SELECT * FROM store_format;", .wrongFormat),
            ("DROP INDEX pending_time;", .wrongFormat),
            ("ALTER TABLE pending RENAME COLUMN body TO other;", .wrongFormat),
            ("DROP TABLE pending;", .wrongFormat)
        ]
        for (extra, reason) in cases {
            let f = try allocate()
            defer { TestDBFactory.removeTempDirectory(f.root) }
            try f.seed(extra: extra)
            try unchanged(f) {
                #expect(throws: reason) { _ = try f.recoverSelected(.init(minimumCommit: 1)) }
            }
        }
    }

    @Test func rejectMissingUnownedAndContendedFamilies() throws {
        let f = try allocate()
        defer { TestDBFactory.removeTempDirectory(f.root) }
        let fm = FileManager.default
        #expect(throws: Refusal.missing) { _ = try f.recoverSelected(.init(minimumCommit: 1)) }
        #expect(!fm.fileExists(atPath: f.source.path))
        try Data().write(to: f.source)
        #expect(throws: Refusal.unsafeFamily) { _ = try f.inspect() }
        try fm.removeItem(at: f.source)
        try f.seed()
        try unchanged(f) {
            try f.exclusive {
                _ = #expect(throws: Refusal.busy) { _ = try f.inspect() }
            }
            #expect(throws: Refusal.busy) {
                _ = try f.inspect(afterMain: { throw Refusal.busy })
            }
        }
        for suffix in ["-journal", "-shm"] {
            try Data([1]).write(to: f.member(suffix))
            #expect(throws: Refusal.unsafeFamily) { _ = try f.inspect() }
            try fm.removeItem(at: f.member(suffix))
        }
        try fm.createSymbolicLink(at: f.member("-wal"), withDestinationURL: f.source)
        #expect(throws: Refusal.unsafeFamily) { _ = try f.inspect() }
    }

    @Test(arguments: ["copy", "checked", "opening", "opened"])
    func replacementIsNotTheSelectedHandle(_ stage: String) throws {
        let f = try allocate()
        defer { TestDBFactory.removeTempDirectory(f.root) }
        try f.seed()
        let duplicate = f.root.appendingPathComponent("same-descriptor.sqlite")
        try FileManager.default.copyItem(at: f.source, to: duplicate)
        func replace() throws {
            guard Darwin.rename(duplicate.path, f.source.path) == 0 else { throw Refusal.unreadable }
        }
        #expect(throws: Refusal.changed) {
            switch stage {
            case "copy": _ = try f.inspect(afterMain: replace)
            case "checked": _ = try f.inspect(afterCheck: replace)
            case "opening": _ = try f.recoverSelected(.init(minimumCommit: 1), beforeOpen: replace)
            default: _ = try f.recoverSelected(.init(minimumCommit: 1), afterOpen: replace)
            }
        }
    }

    #if os(macOS)
    // Force frames for an unfinished transaction, not just an empty BEGIN.
    private func crash(_ f: Fixture, commit: Bool = true, version: Int = 12) async throws {
        _ = try await #require(processExitsWith: .exitCode(87)) { [root = f.root as URL, commit = commit as Bool, version = version as Int] in
            let child = Schema12AdmissionFixture(root: root)
            try child.exclusive {
                try Schema12AdmissionFixture.connection(child.source, flags: SQLITE_OPEN_READWRITE) { db in
                    try VaultDatabase.exec(db, """
                        PRAGMA wal_autocheckpoint=0; PRAGMA synchronous=FULL;
                        BEGIN IMMEDIATE;
                        UPDATE store_format SET sequence=2;
                        INSERT INTO pending VALUES(2,'2026-01-01T00:00:00.0050002Z',zeroblob(65536));
                        PRAGMA user_version=\(version);
                        """)
                    guard sqlite3_db_cacheflush(db) == SQLITE_OK else { Darwin._exit(90) }
                    if commit { try VaultDatabase.exec(db, "COMMIT;") }
                    Darwin._exit(87)
                }
            }
        }
        try #require((try f.stamps()["-wal"]?.size ?? 0) > 32)
    }

    @Test(arguments: [false, true]) func committedFramesOnly(_ commit: Bool) async throws {
        let f = try allocate()
        defer { TestDBFactory.removeTempDirectory(f.root) }
        try f.seed()
        try await crash(f, commit: commit)
        let expected = commit ? Self.latest : Self.original
        try unchanged(f) {
            let observed = try f.inspect()
            #expect(observed == expected)
        }
        try FileManager.default.removeItem(at: f.member("-shm"))
        try unchanged(f) {
            let observed = try f.inspect()
            #expect(observed == expected)
        }
        #expect(try f.recoverSelected(.init(minimumCommit: expected.commit)) == expected)
        #expect(try f.inspect() == expected)
        #expect(try f.recoverSelected(.init(minimumCommit: expected.commit)) == expected)
    }

    @Test func WALOverridesMainFileVersionInBothDirections() async throws {
        for (old, new) in [(11, 12), (12, 13)] {
            let f = try allocate()
            defer { TestDBFactory.removeTempDirectory(f.root) }
            try f.seed(version: old)
            try await crash(f, version: new)
            try FileManager.default.removeItem(at: f.member("-shm"))
            try unchanged(f) {
                let stale = try Fixture.connection(f.source, flags: SQLITE_OPEN_READONLY, immutable: true) { try Fixture.read($0) }
                #expect(stale == Fixture.Observation(version: old, commit: 1, pending: 1))
                if new == 12 {
                    #expect(try f.inspect() == Self.latest)
                } else {
                    #expect(throws: Refusal.wrongFormat) { _ = try f.recoverSelected(.init(minimumCommit: 1)) }
                }
            }
        }
    }

    @Test func anotherProcessCannotInspectWhileWriterOwnsSelection() async throws {
        let f = try allocate()
        defer { TestDBFactory.removeTempDirectory(f.root) }
        try f.seed()
        let owner = Darwin.open(f.lock.path, O_RDWR | O_CLOEXEC | O_NOFOLLOW)
        try #require(owner >= 0)
        defer { Darwin.close(owner) }
        try #require(flock(owner, LOCK_EX | LOCK_NB) == 0)
        _ = try await #require(processExitsWith: .exitCode(88)) { [root = f.root as URL] in
            do { _ = try Schema12AdmissionFixture(root: root).inspect() }
            catch Schema12AdmissionFixture.Refusal.busy { Darwin._exit(88) }
            Darwin._exit(91)
        }
        try #require(flock(owner, LOCK_UN) == 0)
        #expect(try f.inspect() == Self.original)
    }

    @Test(arguments: [false, true]) func interruptionAcrossCheckpoint(_ completed: Bool) async throws {
        let f = try allocate()
        defer { TestDBFactory.removeTempDirectory(f.root) }
        try f.seed()
        try await crash(f)
        _ = try await #require(processExitsWith: .exitCode(89)) { [root = f.root as URL, completed = completed as Bool] in
            let child = Schema12AdmissionFixture(root: root)
            _ = try child.recoverSelected(.init(minimumCommit: 2), beforeCheckpoint: {
                if !completed { Darwin._exit(89) }
            }, afterCheckpoint: { Darwin._exit(89) })
        }
        let walSize = try f.stamps()["-wal"]?.size ?? 0
        #expect(completed ? walSize == 0 : walSize > 0)
        try unchanged(f) {
            let state = try f.inspect(.init(minimumCommit: 2))
            #expect(state == Self.latest)
        }
        #expect(try f.recoverSelected(.init(minimumCommit: 2)) == Self.latest)
    }

    @Test func interruptedInspectionNeverSelectsAnIncompleteCopy() async throws {
        let f = try allocate()
        defer { TestDBFactory.removeTempDirectory(f.root) }
        try f.seed()
        try await crash(f)
        let original = try f.stamps()
        let contents = try original.keys.map { ($0, try Data(contentsOf: f.member($0))) }
        _ = try await #require(processExitsWith: .exitCode(92)) { [root = f.root as URL] in
            let child = Schema12AdmissionFixture(root: root)
            _ = try child.inspect(afterMain: { Darwin._exit(92) })
        }
        let leftovers = try FileManager.default.contentsOfDirectory(at: f.root, includingPropertiesForKeys: nil)
            .filter { $0.lastPathComponent.hasPrefix("probe-") }
        try #require(leftovers.count == 1)
        #expect(try f.stamps() == original)
        for (suffix, bytes) in contents {
            let same = try Data(contentsOf: f.member(suffix)) == bytes
            #expect(same)
        }
        // The orphan is not input to the retry. Only the test root owns its cleanup.
        try unchanged(f) {
            let observed = try f.inspect(.init(minimumCommit: 2))
            #expect(observed == Self.latest)
        }
        #expect(try f.recoverSelected(.init(minimumCommit: 2)) == Self.latest)
    }

    @Test func replacedWALAbortsBeforeCheckpoint() async throws {
        let f = try allocate()
        defer { TestDBFactory.removeTempDirectory(f.root) }
        try f.seed()
        try await crash(f)
        let previous = try f.stamps()
        let wal = f.member("-wal")
        let copy = f.root.appendingPathComponent("replacement")
        try FileManager.default.copyItem(at: wal, to: copy)
        #expect(throws: Refusal.changed) {
            _ = try f.recoverSelected(.init(minimumCommit: 2), beforeOpen: {
                guard Darwin.rename(copy.path, wal.path) == 0 else { throw Refusal.unreadable }
            })
        }
        let current = try f.stamps()
        #expect(previous[""] == current[""])
        #expect(previous["-wal"]?.inode != current["-wal"]?.inode)
        #expect(previous["-wal"]?.size == current["-wal"]?.size)
    }

    @Test func interruptedNextCommitKeepsThePreviouslyCommittedWALPrefix() async throws {
        let f = try allocate()
        defer { TestDBFactory.removeTempDirectory(f.root) }
        try f.seed()
        try await crash(f)
        let before = try #require(try f.stamps()["-wal"]?.size)
        _ = try await #require(processExitsWith: .exitCode(93)) { [root = f.root as URL] in
            let child = Schema12AdmissionFixture(root: root)
            try child.exclusive {
                try Schema12AdmissionFixture.connection(child.source, flags: SQLITE_OPEN_READWRITE) { db in
                    try VaultDatabase.exec(db, """
                        PRAGMA wal_autocheckpoint=0;
                        BEGIN IMMEDIATE;
                        UPDATE store_format SET sequence=3;
                        DELETE FROM pending;
                        INSERT INTO pending VALUES(3,'2026-01-01T00:00:01Z',zeroblob(131072));
                        """)
                    guard sqlite3_db_cacheflush(db) == SQLITE_OK else { Darwin._exit(90) }
                    Darwin._exit(93)
                }
            }
        }
        try #require((try f.stamps()["-wal"]?.size ?? 0) > before)
        try unchanged(f) {
            let result = try f.inspect(.init(minimumCommit: 2))
            #expect(result == Self.latest)
            #expect(throws: Refusal.stale) { _ = try f.inspect(.init(minimumCommit: 3)) }
        }
        #expect(try f.recoverSelected(.init(minimumCommit: 2)) == Self.latest)
    }

    @Test func invalidFinalFrameDoesNotCertifyFreshness() async throws {
        let f = try allocate()
        defer { TestDBFactory.removeTempDirectory(f.root) }
        try f.seed()
        try await crash(f)
        try #require(try f.inspect() == Self.latest)
        let size = try #require(try f.stamps()["-wal"]?.size)
        try #require(size > 4096)
        try FileManager.default.removeItem(at: f.member("-shm"))
        try #require(truncate(f.member("-wal").path, size - 1) == 0)
        try unchanged(f) {
            let old = try f.inspect()
            #expect(old == Self.original)
            #expect(throws: Refusal.stale) { _ = try f.recoverSelected(.init(minimumCommit: 2)) }
        }
    }

    // The witness is only a process-exit model. It is not a durable power-loss
    // protocol, a second store of commands or an instruction to log every write.
    @Test(arguments: ["before", "prepared", "committed", "recorded"])
    func witnessOrdering(_ stage: String) async throws {
        let f = try allocate()
        defer { TestDBFactory.removeTempDirectory(f.root) }
        try f.seed()
        let witness = f.root.appendingPathComponent("witness")
        try Data("clean:1".utf8).write(to: witness, options: .atomic)
        _ = try await #require(processExitsWith: .exitCode(94)) { [root = f.root as URL, stage = stage as String] in
            let child = Schema12AdmissionFixture(root: root)
            let file = root.appendingPathComponent("witness")
            try child.exclusive {
                if stage == "before" { Darwin._exit(94) }
                try Data("prepared:2".utf8).write(to: file, options: .atomic)
                if stage == "prepared" { Darwin._exit(94) }
                try Schema12AdmissionFixture.connection(child.source, flags: SQLITE_OPEN_READWRITE) { db in
                    try VaultDatabase.exec(db, """
                        PRAGMA wal_autocheckpoint=0; PRAGMA synchronous=FULL;
                        BEGIN IMMEDIATE;
                        UPDATE store_format SET sequence=2;
                        INSERT INTO pending VALUES(2,'2026-01-01T00:00:00.0050002Z',zeroblob(64));
                        COMMIT;
                        """)
                    if stage == "committed" { Darwin._exit(94) }
                    try Data("clean:2".utf8).write(to: file, options: .atomic)
                    Darwin._exit(94)
                }
            }
        }
        let marker = try String(contentsOf: witness, encoding: .utf8)
        let observed = try f.inspect()
        switch stage {
        case "before":
            #expect(marker == "clean:1" && observed == Self.original)
        case "prepared":
            #expect(marker == "prepared:2" && observed == Self.original)
            #expect(throws: Refusal.stale) { _ = try f.recoverSelected(.init(minimumCommit: 2)) }
        default:
            #expect(marker == (stage == "committed" ? "prepared:2" : "clean:2"))
            #expect(observed == Self.latest)
            try FileManager.default.removeItem(at: f.member("-shm"))
            try FileManager.default.removeItem(at: f.member("-wal"))
            // In the committed case this now looks identical to the prepared
            // case. Automatically cancelling the prepared record would be unsafe.
            #expect(try f.inspect() == Self.original)
            #expect(throws: Refusal.stale) { _ = try f.recoverSelected(.init(minimumCommit: 2)) }
        }
    }

    @Test func missingCommittedWALNeedsIndependentEvidence() async throws {
        let f = try allocate()
        defer { TestDBFactory.removeTempDirectory(f.root) }
        try f.seed()
        try await crash(f)
        try #require(try f.inspect() == Self.latest)
        try FileManager.default.removeItem(at: f.member("-shm"))
        try FileManager.default.removeItem(at: f.member("-wal"))
        try unchanged(f) {
            // A coherent earlier checkpoint still has the expected store ID and generation.
            let observed = try f.inspect()
            #expect(observed == Self.original)
            #expect(throws: Refusal.stale) { _ = try f.recoverSelected(.init(minimumCommit: 2)) }
        }
    }
    #endif
}
