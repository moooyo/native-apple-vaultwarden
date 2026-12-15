import Foundation
import VaultPrimitives

extension VaultDatabase {
    static func fetchIsPasskeyImportCompleted(
        id: String,
        accountID: String,
        prepare: (String) throws -> SQLiteStatement
    ) throws -> Bool {
        let stmt = try prepare("""
        SELECT completed
        FROM passkey_import_receipt
        WHERE id = ?1 AND account_id = ?2
        LIMIT 1;
        """)
        try stmt.bind(id, at: 1)
        try stmt.bind(accountID, at: 2)
        guard try stmt.step() == .row else { return false }
        return stmt.bool(at: 0) ?? false
    }

    /// Returns `true` if an AutoFill handoff or import receipt has been durably completed for `accountID`.
    public nonisolated func isPasskeyImportCompleted(id: String, accountID: String) async throws -> Bool {
        try await performRead { prepare in
            try Self.fetchIsPasskeyImportCompleted(id: id, accountID: accountID, prepare: prepare)
        }
    }

    @_disfavoredOverload
    public func isPasskeyImportCompleted(id: String, accountID: String) throws -> Bool {
        try Self.fetchIsPasskeyImportCompleted(id: id, accountID: accountID, prepare: prepare)
    }

    /// Marks an AutoFill handoff or import receipt as completed.
    public func completePasskeyImport(id: String, accountID: String) throws {
        try transaction {
            let stmt = try prepareWrite("""
            INSERT INTO passkey_import_receipt (id, account_id, completed)
            VALUES (?1, ?2, 1)
            ON CONFLICT(account_id, id) DO UPDATE SET completed = 1;
            """)
            try stmt.bind(id, at: 1)
            try stmt.bind(accountID, at: 2)
            try stmt.stepDone()
        }
    }
}
