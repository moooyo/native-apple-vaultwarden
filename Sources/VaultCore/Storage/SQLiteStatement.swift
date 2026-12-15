import Foundation
import os
import SQLite3

/// SQLite destructor sentinel telling SQLite to copy bound memory immediately.
private let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

/// Shared SQLite error classification helpers.
enum SQLiteError {
    static func message(_ db: OpaquePointer) -> String {
        guard let cString = sqlite3_errmsg(db) else {
            return "unknown SQLite error"
        }
        return String(cString: cString)
    }

    static func classify(rc: Int32, db: OpaquePointer) -> VaultStorageError {
        let primary = rc & 0xFF
        let msg = message(db)
        if primary == SQLITE_CONSTRAINT {
            return .constraintViolation(msg)
        }
        return .stepFailed(msg)
    }
}

/// Shared thread-safe liveness token owned by `SQLiteStatementCache` and referenced by every
/// borrowed cached `SQLiteStatement`. Marked finalized before `sqlite3_finalize` runs so a
/// borrowed `SQLiteStatement.deinit` never dereferences a finalized `sqlite3_stmt` pointer.
final class StatementCacheLiveness: Sendable {
    private let finalized = OSAllocatedUnfairLock(initialState: false)

    var isFinalized: Bool {
        finalized.withLock { $0 }
    }

    func markFinalized() {
        finalized.withLock { $0 = true }
    }
}

/// Per-connection LRU cache of prepared `sqlite3_stmt` handles keyed by SQL text.
///
/// Strictly owned by a single SQLite connection handle (never shared across concurrent callers).
/// Callers MUST invoke `finalizeAll()` before closing the owning `sqlite3` connection handle.
final class SQLiteStatementCache: @unchecked Sendable {
    static let defaultCapacity = 128

    private let db: OpaquePointer
    private let capacity: Int
    private var entries: [String: OpaquePointer] = [:]
    private var lruOrder: [String] = []
    private var checkedOut: Set<OpaquePointer> = []
    private var liveness = StatementCacheLiveness()

    init(db: OpaquePointer, capacity: Int = SQLiteStatementCache.defaultCapacity) {
        self.db = db
        self.capacity = max(1, capacity)
    }

    deinit {
        finalizeAll()
    }

    var count: Int {
        entries.count
    }

    /// Returns a reset, binding-cleared cached `sqlite3_stmt` for `sql`, preparing and caching it
    /// on miss (evicting the least-recently-used idle statement when at capacity).
    func prepare(sql: String) throws -> OpaquePointer {
        if let cached = entries[sql] {
            _ = sqlite3_reset(cached)
            _ = sqlite3_clear_bindings(cached)
            touchLRU(sql)
            return cached
        }

        evictIfNeeded()

        var raw: OpaquePointer?
        let rc = sqlite3_prepare_v2(db, sql, -1, &raw, nil)
        guard rc == SQLITE_OK, let raw else {
            throw VaultStorageError.prepareFailed(SQLiteError.message(db))
        }

        entries[sql] = raw
        lruOrder.append(sql)
        return raw
    }

    /// Checks out a `SQLiteStatement` backed by this cache. If the identical SQL statement is
    /// already checked out on this connection (nested query), returns an owned uncached statement
    /// so the active cursor is never disturbed.
    func statement(for sql: String) throws -> SQLiteStatement {
        if let cached = entries[sql], checkedOut.contains(cached) {
            return try SQLiteStatement(db: db, sql: sql)
        }
        let raw = try prepare(sql: sql)
        checkedOut.insert(raw)
        let token = liveness
        return SQLiteStatement(cachedStatement: raw, db: db, cacheLiveness: token) { [weak self] ptr in
            self?.checkedOut.remove(ptr)
        }
    }

    /// Finalizes every cached prepared statement and invalidates all borrowed `SQLiteStatement`
    /// handles via `StatementCacheLiveness`. Must be called before `sqlite3_close_v2`.
    func finalizeAll() {
        liveness.markFinalized()
        liveness = StatementCacheLiveness()
        guard !entries.isEmpty else {
            lruOrder.removeAll(keepingCapacity: false)
            checkedOut.removeAll(keepingCapacity: false)
            return
        }
        let statements = Array(entries.values)
        entries.removeAll(keepingCapacity: false)
        lruOrder.removeAll(keepingCapacity: false)
        checkedOut.removeAll(keepingCapacity: false)
        for stmt in statements {
            _ = sqlite3_reset(stmt)
            sqlite3_finalize(stmt)
        }
    }

    private func touchLRU(_ sql: String) {
        if let index = lruOrder.firstIndex(of: sql) {
            lruOrder.remove(at: index)
        }
        lruOrder.append(sql)
    }

    private func evictIfNeeded() {
        while entries.count >= capacity {
            guard let evictIndex = lruOrder.firstIndex(where: { key in
                guard let ptr = entries[key] else { return true }
                return !checkedOut.contains(ptr) && sqlite3_stmt_busy(ptr) == 0
            }) else {
                break
            }
            let key = lruOrder.remove(at: evictIndex)
            if let ptr = entries.removeValue(forKey: key) {
                _ = sqlite3_reset(ptr)
                sqlite3_finalize(ptr)
            }
        }
    }
}

/// Safe RAII wrapper over a prepared `sqlite3_stmt` with checked parameter bindings
/// and typed column accessors.
final class SQLiteStatement {
    enum StepResult: Equatable {
        case row
        case done
    }

    private let db: OpaquePointer
    private var rawHandle: OpaquePointer?
    private let ownsStatement: Bool
    private let cacheLiveness: StatementCacheLiveness?
    private let onRelease: ((OpaquePointer) -> Void)?

    private var stmt: OpaquePointer {
        guard let rawHandle, cacheLiveness?.isFinalized != true else {
            preconditionFailure("Attempted to use a finalized SQLiteStatement")
        }
        return rawHandle
    }

    init(db: OpaquePointer, sql: String) throws {
        var raw: OpaquePointer?
        let rc = sqlite3_prepare_v2(db, sql, -1, &raw, nil)
        guard rc == SQLITE_OK, let raw else {
            throw VaultStorageError.prepareFailed(SQLiteError.message(db))
        }
        self.db = db
        self.rawHandle = raw
        self.ownsStatement = true
        self.cacheLiveness = nil
        self.onRelease = nil
    }

    /// Wraps a cached `sqlite3_stmt` borrowed from `SQLiteStatementCache`.
    /// Resets and clears bindings in `deinit` instead of finalizing, unless the owning
    /// cache has already finalized its statements.
    init(
        cachedStatement: OpaquePointer,
        db: OpaquePointer,
        cacheLiveness: StatementCacheLiveness? = nil,
        onRelease: ((OpaquePointer) -> Void)? = nil
    ) {
        self.db = db
        self.rawHandle = cachedStatement
        self.ownsStatement = false
        self.cacheLiveness = cacheLiveness
        self.onRelease = onRelease
    }

    /// Detaches this wrapper from its underlying C handle so `deinit` becomes a no-op.
    func invalidate() {
        rawHandle = nil
    }

    deinit {
        guard let stmtPtr = rawHandle else { return }
        rawHandle = nil
        if ownsStatement {
            sqlite3_finalize(stmtPtr)
        } else {
            guard cacheLiveness?.isFinalized != true else { return }
            _ = sqlite3_reset(stmtPtr)
            _ = sqlite3_clear_bindings(stmtPtr)
            onRelease?(stmtPtr)
        }
    }

    // MARK: - Bindings (1-based parameter index)

    func bindNull(at index: Int32) throws {
        let rc = sqlite3_bind_null(stmt, index)
        guard rc == SQLITE_OK else {
            throw SQLiteError.classify(rc: rc, db: db)
        }
    }

    func bind(_ value: String?, at index: Int32) throws {
        let rc: Int32
        if let value {
            guard let length = Int32(exactly: value.utf8.count) else {
                throw VaultStorageError.stepFailed("Bound SQLite text exceeds Int32.max bytes")
            }
            if value.isEmpty {
                rc = sqlite3_bind_text(stmt, index, "", 0, sqliteTransient)
            } else {
                rc = value.utf8.withContiguousStorageIfAvailable { buffer in
                    buffer.withMemoryRebound(to: CChar.self) { cBuffer in
                        sqlite3_bind_text(stmt, index, cBuffer.baseAddress, length, sqliteTransient)
                    }
                } ?? Array(value.utf8).withUnsafeBufferPointer { buffer in
                    buffer.withMemoryRebound(to: CChar.self) { cBuffer in
                        sqlite3_bind_text(stmt, index, cBuffer.baseAddress, length, sqliteTransient)
                    }
                }
            }
        } else {
            rc = sqlite3_bind_null(stmt, index)
        }
        guard rc == SQLITE_OK else {
            throw SQLiteError.classify(rc: rc, db: db)
        }
    }

    func bind(_ value: Int64?, at index: Int32) throws {
        let rc: Int32
        if let value {
            rc = sqlite3_bind_int64(stmt, index, value)
        } else {
            rc = sqlite3_bind_null(stmt, index)
        }
        guard rc == SQLITE_OK else {
            throw SQLiteError.classify(rc: rc, db: db)
        }
    }

    func bind(_ value: Int?, at index: Int32) throws {
        try bind(value.map(Int64.init), at: index)
    }

    func bind(_ value: Bool?, at index: Int32) throws {
        try bind(value.map { $0 ? Int64(1) : Int64(0) }, at: index)
    }

    func bind(_ value: Double?, at index: Int32) throws {
        let rc: Int32
        if let value {
            rc = sqlite3_bind_double(stmt, index, value)
        } else {
            rc = sqlite3_bind_null(stmt, index)
        }
        guard rc == SQLITE_OK else {
            throw SQLiteError.classify(rc: rc, db: db)
        }
    }

    func bind(_ value: Date?, at index: Int32) throws {
        try bind(value?.timeIntervalSince1970, at: index)
    }

    func bind(_ value: Data?, at index: Int32) throws {
        let rc: Int32
        if let value {
            guard let length = Int32(exactly: value.count) else {
                throw VaultStorageError.stepFailed("Bound SQLite BLOB exceeds Int32.max bytes")
            }
            if value.isEmpty {
                rc = sqlite3_bind_blob(stmt, index, "", 0, sqliteTransient)
            } else {
                rc = value.withUnsafeBytes { raw in
                    sqlite3_bind_blob(stmt, index, raw.baseAddress, length, sqliteTransient)
                }
            }
        } else {
            rc = sqlite3_bind_null(stmt, index)
        }
        guard rc == SQLITE_OK else {
            throw SQLiteError.classify(rc: rc, db: db)
        }
    }

    // MARK: - Execution

    @discardableResult
    func step() throws -> StepResult {
        let rc = sqlite3_step(stmt)
        switch rc {
        case SQLITE_ROW:
            return .row
        case SQLITE_DONE:
            return .done
        default:
            throw SQLiteError.classify(rc: rc, db: db)
        }
    }

    func stepDone() throws {
        _ = try step()
    }

    func reset() throws {
        let rc = sqlite3_reset(stmt)
        guard rc == SQLITE_OK else {
            throw SQLiteError.classify(rc: rc, db: db)
        }
        let clearRC = sqlite3_clear_bindings(stmt)
        guard clearRC == SQLITE_OK else {
            throw SQLiteError.classify(rc: clearRC, db: db)
        }
    }

    // MARK: - Column Readers (0-based column index)

    func isNull(at index: Int32) -> Bool {
        sqlite3_column_type(stmt, index) == SQLITE_NULL
    }

    func text(at index: Int32) -> String? {
        guard sqlite3_column_type(stmt, index) != SQLITE_NULL else { return nil }
        let byteCount = Int(sqlite3_column_bytes(stmt, index))
        guard byteCount > 0 else { return "" }
        guard let ptr = sqlite3_column_text(stmt, index) else { return "" }
        return String(decoding: UnsafeBufferPointer(start: ptr, count: byteCount), as: UTF8.self)
    }

    func int64(at index: Int32) -> Int64? {
        guard sqlite3_column_type(stmt, index) != SQLITE_NULL else { return nil }
        return sqlite3_column_int64(stmt, index)
    }

    func int(at index: Int32) -> Int? {
        int64(at: index).map(Int.init)
    }

    func bool(at index: Int32) -> Bool? {
        int64(at: index).map { $0 != 0 }
    }

    func double(at index: Int32) -> Double? {
        guard sqlite3_column_type(stmt, index) != SQLITE_NULL else { return nil }
        return sqlite3_column_double(stmt, index)
    }

    func date(at index: Int32) -> Date? {
        double(at: index).map { Date(timeIntervalSince1970: $0) }
    }

    func data(at index: Int32) -> Data? {
        guard sqlite3_column_type(stmt, index) != SQLITE_NULL else { return nil }
        let byteCount = Int(sqlite3_column_bytes(stmt, index))
        guard byteCount > 0 else { return Data() }
        guard let ptr = sqlite3_column_blob(stmt, index) else { return Data() }
        return Data(bytes: ptr, count: byteCount)
    }
}
