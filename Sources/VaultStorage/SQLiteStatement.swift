import Foundation
import SQLCipher

/// SQLite destructor sentinel telling SQLite to copy bound memory immediately.
private let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

/// Shared SQLite error classification helpers.
enum SQLiteError {
    static func message(_ db: OpaquePointer) -> String {
        guard let cString = sqlite3_errmsg(db) else {
            return "unknown SQLCipher error"
        }
        return String(cString: cString)
    }

    static func classify(rc: Int32, db: OpaquePointer) -> VaultStorageError {
        let primary = rc & 0xFF
        let msg = message(db)
        if primary == SQLITE_CONSTRAINT {
            return .constraintViolation(msg)
        }
        if primary == SQLITE_READONLY {
            return .readOnlyDatabase
        }
        return .stepFailed(msg)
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
    private let stmt: OpaquePointer

    init(db: OpaquePointer, sql: String) throws {
        var raw: OpaquePointer?
        let rc = sqlite3_prepare_v2(db, sql, -1, &raw, nil)
        guard rc == SQLITE_OK, let raw else {
            throw VaultStorageError.prepareFailed(SQLiteError.message(db))
        }
        self.db = db
        self.stmt = raw
    }

    deinit {
        sqlite3_finalize(stmt)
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
