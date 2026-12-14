import Darwin
import Foundation
import SQLCipher
@testable import VaultCore

/// Test-only admission protocol. Sources and scratch files are always under a
/// newly allocated test root. The marker tables are not the schema 12 manifest.
struct Schema12AdmissionFixture: Codable, Sendable {
    enum Refusal: Error, Equatable {
        case busy, missing, unsafeFamily, changed, wrongFormat, wrongIdentity, maintenance, stale, unreadable
    }

    struct Selection: Equatable, Sendable {
        let store: String
        let generation: Int
        // Synthetic, independently known commit floor, NOT the store generation.
        let minimumCommit: Int
        init(store: String = "selected", generation: Int = 7, minimumCommit: Int) {
            self.store = store
            self.generation = generation
            self.minimumCommit = minimumCommit
        }
    }

    struct Observation: Equatable {
        let version: Int
        let commit: Int
        let pending: Int
    }

    struct Stamp: Equatable {
        let device: dev_t
        let inode: ino_t
        let size: off_t
        let seconds: Int
        let nanos: Int
    }

    static let key = TestDBFactory.makePassphrase(0x39)
    let root: URL
    var source: URL { root.appendingPathComponent("source.sqlite") }
    var lock: URL { root.appendingPathComponent("selection.lock") }
    func member(_ suffix: String) -> URL { URL(fileURLWithPath: source.path + suffix) }

    static func allocate() throws -> Self {
        // Resolve the trusted system temp parent once, never the selected file.
        let directory = try TestDBFactory.makeTempDirectory()
        do {
            guard let path = realpath(directory.path, nil) else { throw Refusal.unreadable }
            defer { free(path) }
            let fixture = Self(root: URL(fileURLWithPath: String(cString: path), isDirectory: true))
            try Data().write(to: fixture.lock, options: .withoutOverwriting)
            return fixture
        } catch {
            TestDBFactory.removeTempDirectory(directory)
            throw error
        }
    }

    // This lock is provisioned separately from the database. All writers and
    // maintenance owners in the experiment participate; it is not a SQLite lock.
    func exclusive<T>(_ body: () throws -> T) throws -> T {
        let fd = Darwin.open(lock.path, O_RDWR | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw Refusal.missing }
        defer { Darwin.close(fd) }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else { throw Refusal.busy }
        defer { _ = flock(fd, LOCK_UN) }
        return try body()
    }

    func stamps() throws -> [String: Stamp] {
        var result: [String: Stamp] = [:]
        for suffix in ["", "-wal", "-shm", "-journal"] {
            var info = stat()
            if lstat(member(suffix).path, &info) != 0 {
                guard errno == ENOENT else { throw Refusal.unreadable }
                continue
            }
            guard suffix != "-journal", (info.st_mode & S_IFMT) == S_IFREG, info.st_nlink == 1 else {
                throw Refusal.unsafeFamily
            }
            result[suffix] = Stamp(device: info.st_dev, inode: info.st_ino, size: info.st_size,
                                   seconds: info.st_mtimespec.tv_sec, nanos: info.st_mtimespec.tv_nsec)
        }
        guard let main = result[""] else { throw Refusal.missing }
        guard main.size > 0, result["-shm"] == nil || result["-wal"] != nil else { throw Refusal.unsafeFamily }
        return result
    }

    static func connection<T>(_ url: URL, flags: Int32, key: Data = key, immutable: Bool = false,
                              _ body: (OpaquePointer) throws -> T) throws -> T {
        var raw: OpaquePointer?
        let name = immutable ? url.absoluteString + "?immutable=1" : url.path
        let options = flags | SQLITE_OPEN_FULLMUTEX | (immutable ? SQLITE_OPEN_URI : SQLITE_OPEN_NOFOLLOW)
        let rc = sqlite3_open_v2(name, &raw, options, nil)
        defer { if let raw { sqlite3_close_v2(raw) } }
        guard rc == SQLITE_OK, let handle = raw else { throw VaultStorageError.openFailed("Fixture open rc=\(rc)") }
        try VaultDatabase.applySQLCipherKey(db: handle, passphrase: key)
        try VaultDatabase.registerRevisionOrder(handle)
        return try body(handle)
    }

    static func scalar(_ db: OpaquePointer, _ sql: String) throws -> Int {
        let stmt = try SQLiteStatement(db: db, sql: sql)
        guard try stmt.step() == .row, let value = stmt.int(at: 0) else { throw Refusal.unreadable }
        return value
    }

    static func read(_ db: OpaquePointer) throws -> Observation {
        try Observation(version: SchemaMigrations.userVersion(of: db),
                        commit: scalar(db, "SELECT sequence FROM store_format;"),
                        pending: scalar(db, "SELECT count(*) FROM pending;"))
    }

    static func check(_ db: OpaquePointer, _ selection: Selection) throws -> Observation {
        guard try SchemaMigrations.userVersion(of: db) == 12,
              try scalar(db, "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN ('store_format','pending');") == 2,
              try scalar(db, "SELECT count(*) FROM sqlite_schema WHERE type='index' AND tbl_name='pending' AND name='pending_time';") == 1,
              try scalar(db, "SELECT count(*) FROM pragma_table_info('pending') WHERE name='body' AND type='BLOB';") == 1
        else { throw Refusal.wrongFormat }
        let meta = try SQLiteStatement(db: db, sql: "SELECT role, store_id, generation, codec, ordering FROM store_format;")
        guard try meta.step() == .row, meta.text(at: 0) == "host", meta.text(at: 1) == selection.store,
              meta.int(at: 2) == selection.generation else { throw Refusal.wrongIdentity }
        guard meta.int(at: 3) == 1 else { throw Refusal.wrongFormat }
        guard meta.int(at: 4) == 1 else { throw Refusal.maintenance }
        guard try meta.step() == .done else { throw Refusal.wrongFormat }
        let observation = try read(db)
        guard observation.commit >= selection.minimumCommit else { throw Refusal.stale }
        guard try scalar(db, "SELECT count(*) FROM pragma_integrity_check WHERE integrity_check <> 'ok';") == 0 else {
            throw Refusal.unreadable
        }
        return observation
    }

    func seed(version: Int = 12, extra: String = "") throws {
        try exclusive {
            guard try FileManager.default.contentsOfDirectory(atPath: root.path) == [lock.lastPathComponent] else {
                throw Refusal.unsafeFamily
            }
            let fd = Darwin.open(source.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
            guard fd >= 0 else { throw Refusal.unsafeFamily }
            Darwin.close(fd)
            try Self.connection(source, flags: SQLITE_OPEN_READWRITE) { db in
                try VaultDatabase.exec(db, """
                    PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
                    BEGIN IMMEDIATE;
                    CREATE TABLE store_format(role TEXT, store_id TEXT, generation INTEGER, codec INTEGER, ordering INTEGER, sequence INTEGER);
                    INSERT INTO store_format VALUES('host','selected',7,1,1,1);
                    CREATE TABLE pending(id INTEGER PRIMARY KEY, revision_date TEXT NOT NULL, body BLOB);
                    CREATE INDEX pending_time ON pending(revision_order(revision_date) DESC, id ASC);
                    INSERT INTO pending VALUES(1,'2026-01-01T00:00:00.0050001Z',zeroblob(64));
                    PRAGMA user_version=\(version);
                    \(extra)
                    COMMIT;
                    """)
                let mode = try SQLiteStatement(db: db, sql: "PRAGMA journal_mode;")
                guard try mode.step() == .row, mode.text(at: 0) == "wal" else { throw VaultStorageError.stepFailed("Fixture not in WAL mode") }
            }
        }
    }

    // Only the private copy can build SHM during inspection. Copy exactly the
    // encrypted main file and any WAL, never the transient WAL index.
    func inspectCopyLocked<T>(_ selection: Selection, key: Data = key,
                              afterMain: () throws -> Void = {}, afterCheck: () throws -> Void = {},
                              readCopy: (OpaquePointer, Observation) throws -> T) throws -> T {
        let initial = try stamps()
        let fm = FileManager.default
        let scratch = root.appendingPathComponent("probe-" + UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: scratch, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: scratch) }
        let copy = scratch.appendingPathComponent("copy.sqlite")
        try fm.copyItem(at: source, to: copy)
        try afterMain()
        if initial["-wal"] != nil {
            try fm.copyItem(at: member("-wal"), to: URL(fileURLWithPath: copy.path + "-wal"))
        }
        guard try stamps() == initial else { throw Refusal.changed }
        let result: T
        do {
            result = try Self.connection(copy, flags: SQLITE_OPEN_READONLY, key: key) { db in
                try readCopy(db, Self.check(db, selection))
            }
        } catch let refusal as Refusal { throw refusal }
        catch { throw Refusal.unreadable }
        try afterCheck()
        guard try stamps() == initial else { throw Refusal.changed }
        return result
    }

    func inspect(_ selection: Selection = .init(minimumCommit: 1), key: Data = key,
                 afterMain: () throws -> Void = {}, afterCheck: () throws -> Void = {}) throws -> Observation {
        try exclusive { try inspectCopyLocked(selection, key: key, afterMain: afterMain, afterCheck: afterCheck) { _, state in state } }
    }

    /// Exercise only a previously selected, quiescent test file. Opening the real
    /// handle is a distinct permission to maintain WAL sidecars, not to migrate.
    func recoverSelected(_ selection: Selection, beforeOpen: () throws -> Void = {},
                         afterOpen: () throws -> Void = {}, beforeCheckpoint: () -> Void = {},
                         afterCheckpoint: () -> Void = {}) throws -> Observation {
        try exclusive {
            let initial = try stamps()
            let expected = try inspectCopyLocked(selection) { _, state in state }
            try beforeOpen()
            guard try stamps() == initial else { throw Refusal.changed }
            return try Self.connection(source, flags: SQLITE_OPEN_READWRITE) { db in
                try afterOpen()
                var moved: Int32 = 0
                guard sqlite3_file_control(db, "main", SQLITE_FCNTL_HAS_MOVED, &moved) == SQLITE_OK,
                      moved == 0, try stamps() == initial else { throw Refusal.changed }
                let observed = try Self.check(db, selection)
                guard observed == expected else { throw Refusal.changed }
                // Only now may this owner perform an explicit recovery write.
                beforeCheckpoint()
                let checkpoint = sqlite3_wal_checkpoint_v2(db, "main", SQLITE_CHECKPOINT_TRUNCATE, nil, nil)
                guard checkpoint == SQLITE_OK else { throw Refusal.busy }
                afterCheckpoint()
                return observed
            }
        }
    }
}
