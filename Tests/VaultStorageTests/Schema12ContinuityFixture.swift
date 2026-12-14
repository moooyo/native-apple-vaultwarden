import CryptoKit
import Darwin
import Foundation
import SQLCipher
@testable import VaultCore

/// Synthetic, single-owner checkpoint protocol. No application paths or Keychain access.
enum Schema12Continuity {
    enum Policy: String, Codable, CaseIterable, Sendable {
        case baseline, lifecycle, post, paired
    }

    enum Phase: String, Codable, Sendable { case clean, dirty, prepared }
    enum Verdict: Equatable { case consistent, finishPublication, review, rollback, conflict, invalid }
    enum Fault: Error { case invalid, interrupted, stale, witnessIO }

    struct Tip: Codable, Equatable, Sendable {
        let sequence: Int
        let id: UUID
        let parent: UUID?

        static func initial() -> Self { Self(sequence: 1, id: UUID(), parent: nil) }
        func next() -> Self { Self(sequence: sequence + 1, id: UUID(), parent: id) }
        func follows(_ old: Self) -> Bool {
            old.sequence < Int.max && sequence == old.sequence + 1 && parent == old.id && id != old.id
        }
    }

    struct Record: Codable, Sendable {
        let format: Int
        let store: UUID
        let generation: Int
        let policy: Policy
        let phase: Phase
        let tip: Tip
    }

    /// A preallocated, single-record file. A short/torn write is a refusal,
    /// never a reason to silently fall back to an older slot. Its test-only MAC
    /// detects damage, not replay of an earlier valid file or a common rollback.
    struct Witness: Codable, Sendable {
        let file: URL
        let store: UUID
        let policy: Policy
        let generation: Int
        static let key = SymmetricKey(data: Data(repeating: 0x81, count: 32))
        static let payloadBytes = 480

        init(root: URL, store: UUID, policy: Policy, generation: Int = 7) {
            file = root.appendingPathComponent("continuity.bin")
            self.store = store
            self.policy = policy
            self.generation = generation
        }

        func openWriter() throws -> Int32 {
            let fd = Darwin.open(file.path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW)
            guard fd >= 0 else { throw Fault.witnessIO }
            return fd
        }

        func publish(_ tip: Tip, _ phase: Phase, create: Bool = false, tear: Bool = false,
                     using cached: Int32? = nil) throws {
            let record = Record(format: 1, store: store, generation: generation, policy: policy, phase: phase, tip: tip)
            var data = try JSONEncoder().encode(record)
            guard data.count <= Self.payloadBytes else { throw Fault.invalid }
            data.append(Data(repeating: 0x20, count: Self.payloadBytes - data.count))
            data.append(contentsOf: HMAC<SHA256>.authenticationCode(for: data, using: Self.key))
            let flags = O_WRONLY | O_CLOEXEC | O_NOFOLLOW | (create ? O_CREAT | O_EXCL : 0)
            let fd = cached ?? Darwin.open(file.path, flags, 0o600)
            guard fd >= 0 else { throw Fault.witnessIO }
            defer { if cached == nil { Darwin.close(fd) } }
            var info = stat()
            guard fstat(fd, &info) == 0, info.st_nlink == 1, (info.st_mode & S_IFMT) == S_IFREG,
                  info.st_size == (create ? 0 : data.count) else { throw Fault.invalid }
            let written = data.withUnsafeBytes { raw in
                pwrite(fd, raw.baseAddress, tear ? Self.payloadBytes : raw.count, 0)
            }
            guard written > 0, fsync(fd) == 0, written == data.count else { throw Fault.witnessIO }
            var current = stat()
            guard lstat(file.path, &current) == 0, current.st_dev == info.st_dev, current.st_ino == info.st_ino else {
                throw Fault.witnessIO
            }
        }

        func load() throws -> Record {
            let fd = Darwin.open(file.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
            guard fd >= 0 else { throw Fault.invalid }
            defer { Darwin.close(fd) }
            var info = stat()
            var data = Data(count: Self.payloadBytes + 32)
            guard fstat(fd, &info) == 0, info.st_nlink == 1, (info.st_mode & S_IFMT) == S_IFREG,
                  info.st_size == data.count else { throw Fault.invalid }
            let count = data.withUnsafeMutableBytes { raw in pread(fd, raw.baseAddress, raw.count, 0) }
            let payload = data.prefix(Self.payloadBytes)
            guard count == data.count,
                  HMAC<SHA256>.isValidAuthenticationCode(data.suffix(32), authenticating: payload, using: Self.key)
            else { throw Fault.invalid }
            let record = try JSONDecoder().decode(Record.self, from: payload)
            guard record.format == 1, record.store == store, record.generation == generation,
                  record.policy == policy, record.tip.sequence > 0 else { throw Fault.invalid }
            return record
        }

        func verdict(for database: Tip) -> Verdict {
            guard let record = try? load() else { return .invalid }
            switch record.phase {
            case .dirty:
                guard policy == .lifecycle else { return .invalid }
                return database.sequence < record.tip.sequence ? .rollback : .review
            case .prepared:
                guard policy == .paired else { return .invalid }
                if database == record.tip { return .finishPublication }
                if record.tip.follows(database) { return .review }
                return database.sequence < record.tip.sequence ? .rollback : .conflict
            case .clean:
                if database == record.tip { return .consistent }
                if database.sequence < record.tip.sequence { return .rollback }
                if policy == .post && database.follows(record.tip) { return .finishPublication }
                return .conflict
            }
        }
    }

    // Each step is an outer transaction, not a nested savepoint or a row in an import.
    // The caller must stop the writer on any failure before publishing any receipt.
    static func advance(_ db: OpaquePointer, store: UUID, from: Tip, to: Tip) throws {
        guard to.follows(from) else { throw Fault.stale }
        let stmt = try SQLiteStatement(db: db, sql: """
            UPDATE continuity SET seq=?1, parent=tip, tip=?2
            WHERE singleton=1 AND store=?3 AND seq=?4 AND tip=?5;
            """)
        try stmt.bind(to.sequence, at: 1)
        try stmt.bind(to.id.uuidString, at: 2)
        try stmt.bind(store.uuidString, at: 3)
        try stmt.bind(from.sequence, at: 4)
        try stmt.bind(from.id.uuidString, at: 5)
        try stmt.stepDone()
        guard sqlite3_changes(db) == 1 else { throw Fault.stale }
    }

    static func install(_ db: OpaquePointer, store: UUID, initial: Tip) throws {
        try VaultDatabase.exec(db, """
            CREATE TABLE continuity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                store TEXT NOT NULL, seq INTEGER NOT NULL CHECK(seq>0), tip TEXT NOT NULL, parent TEXT,
                CHECK((seq=1) = (parent IS NULL)));
            """)
        let stmt = try SQLiteStatement(db: db, sql: "INSERT INTO continuity VALUES(1,?1,1,?2,NULL);")
        try stmt.bind(store.uuidString, at: 1)
        try stmt.bind(initial.id.uuidString, at: 2)
        try stmt.stepDone()
    }

    static func read(_ db: OpaquePointer, store: UUID) throws -> Tip {
        let stmt = try SQLiteStatement(db: db, sql: "SELECT store,seq,tip,parent FROM continuity WHERE singleton=1;")
        guard try stmt.step() == .row, stmt.text(at: 0) == store.uuidString,
              let n = stmt.int(at: 1), let id = stmt.text(at: 2).flatMap(UUID.init(uuidString:)) else { throw Fault.invalid }
        let parent = stmt.text(at: 3).flatMap(UUID.init(uuidString:))
        guard (n == 1) == (parent == nil) else { throw Fault.invalid }
        return Tip(sequence: n, id: id, parent: parent)
    }
}
