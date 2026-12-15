import Foundation
import SQLCipher

extension VaultDatabase {
    // MARK: - Accounts

    /// Atomically updates an existing account's KDF parameters and wrapped `UserKey`,
    /// explicitly overwriting nullable `kdf_memory` and `kdf_parallelism` (no `COALESCE`)
    /// while leaving unrelated metadata (`revision_date`, `security_stamp`, `enc_private_key`) intact.
    /// Returns the refreshed `AccountRow`, or `nil` if the account row was deleted (e.g. by sign-out).
    @discardableResult
    public func updateAccountCredentials(
        id: String,
        kdfType: Int,
        kdfIterations: Int,
        kdfMemory: Int?,
        kdfParallelism: Int?,
        encUserKey: String
    ) throws -> AccountRow? {
        try transaction {
            let sql = """
            UPDATE account
            SET kdf_type = ?2,
                kdf_iterations = ?3,
                kdf_memory = ?4,
                kdf_parallelism = ?5,
                enc_user_key = ?6
            WHERE id = ?1;
            """
            let stmt = try prepareWrite(sql)
            try stmt.bind(id, at: 1)
            try stmt.bind(kdfType, at: 2)
            try stmt.bind(kdfIterations, at: 3)
            try stmt.bind(kdfMemory, at: 4)
            try stmt.bind(kdfParallelism, at: 5)
            try stmt.bind(encUserKey, at: 6)
            try stmt.stepDone()
            return try account(id: id)
        }
    }

    /// Inserts or updates a single account row, preserving non-nil existing columns
    /// when incoming fields are `nil`.
    public func upsertAccount(_ row: AccountRow) throws {
        try transaction {
            try upsertAccountsInCurrentTransaction([row])
        }
    }

    /// Inserts or updates multiple account rows atomically.
    public func upsertAccounts(_ rows: [AccountRow]) throws {
        guard !rows.isEmpty else { return }
        try transaction {
            try upsertAccountsInCurrentTransaction(rows)
        }
    }

    func upsertAccountsInCurrentTransaction(_ rows: [AccountRow]) throws {
        guard !rows.isEmpty else { return }
        let sql = """
        INSERT INTO account (
            id, email, server_url, identity_url, api_url,
            kdf_type, kdf_iterations, kdf_memory, kdf_parallelism,
            revision_date, security_stamp, enc_user_key, enc_private_key
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
        ON CONFLICT(id) DO UPDATE SET
            email = COALESCE(excluded.email, account.email),
            server_url = COALESCE(excluded.server_url, account.server_url),
            identity_url = COALESCE(excluded.identity_url, account.identity_url),
            api_url = COALESCE(excluded.api_url, account.api_url),
            kdf_type = COALESCE(excluded.kdf_type, account.kdf_type),
            kdf_iterations = COALESCE(excluded.kdf_iterations, account.kdf_iterations),
            kdf_memory = CASE
                WHEN excluded.kdf_type = 0 THEN NULL
                ELSE COALESCE(excluded.kdf_memory, account.kdf_memory)
            END,
            kdf_parallelism = CASE
                WHEN excluded.kdf_type = 0 THEN NULL
                ELSE COALESCE(excluded.kdf_parallelism, account.kdf_parallelism)
            END,
            revision_date = COALESCE(excluded.revision_date, account.revision_date),
            security_stamp = COALESCE(excluded.security_stamp, account.security_stamp),
            enc_user_key = COALESCE(excluded.enc_user_key, account.enc_user_key),
            enc_private_key = COALESCE(excluded.enc_private_key, account.enc_private_key);
        """
        let stmt = try prepareWrite(sql)
        for row in rows {
            try stmt.bind(row.id, at: 1)
            try stmt.bind(row.email, at: 2)
            try stmt.bind(row.serverURL, at: 3)
            try stmt.bind(row.identityURL, at: 4)
            try stmt.bind(row.apiURL, at: 5)
            try stmt.bind(row.kdfType, at: 6)
            try stmt.bind(row.kdfIterations, at: 7)
            try stmt.bind(row.kdfMemory, at: 8)
            try stmt.bind(row.kdfParallelism, at: 9)
            try stmt.bind(row.revisionDate, at: 10)
            try stmt.bind(row.securityStamp, at: 11)
            try stmt.bind(row.encUserKey, at: 12)
            try stmt.bind(row.encPrivateKey, at: 13)
            try stmt.stepDone()
            try stmt.reset()
        }
    }

    static func fetchAccount(
        id: String,
        prepare: (String) throws -> SQLiteStatement
    ) throws -> AccountRow? {
        let sql = """
        SELECT id, email, server_url, identity_url, api_url,
               kdf_type, kdf_iterations, kdf_memory, kdf_parallelism,
               revision_date, security_stamp, enc_user_key, enc_private_key
        FROM account
        WHERE id = ?1
        LIMIT 1;
        """
        let stmt = try prepare(sql)
        try stmt.bind(id, at: 1)
        guard try stmt.step() == .row else { return nil }
        return readAccountRow(from: stmt)
    }

    /// Fetches a single account row by its stable identifier.
    public nonisolated func account(id: String) async throws -> AccountRow? {
        try await performRead { prepare in
            try Self.fetchAccount(id: id, prepare: prepare)
        }
    }

    /// Fetches a single account row within the writer actor's isolation (e.g. inside `inTransaction`).
    @_disfavoredOverload
    public func account(id: String) throws -> AccountRow? {
        try Self.fetchAccount(id: id, prepare: prepare)
    }

    static func fetchAllAccounts(
        prepare: (String) throws -> SQLiteStatement
    ) throws -> [AccountRow] {
        let sql = """
        SELECT id, email, server_url, identity_url, api_url,
               kdf_type, kdf_iterations, kdf_memory, kdf_parallelism,
               revision_date, security_stamp, enc_user_key, enc_private_key
        FROM account
        ORDER BY id ASC;
        """
        let stmt = try prepare(sql)
        var rows: [AccountRow] = []
        while try stmt.step() == .row {
            rows.append(readAccountRow(from: stmt))
        }
        return rows
    }

    /// Returns all persisted accounts ordered by identifier.
    public nonisolated func allAccounts() async throws -> [AccountRow] {
        try await performRead { prepare in
            try Self.fetchAllAccounts(prepare: prepare)
        }
    }

    @_disfavoredOverload
    public func allAccounts() throws -> [AccountRow] {
        try Self.fetchAllAccounts(prepare: prepare)
    }

    /// Deletes an account and cascades deletion to all account-scoped tables.
    public func deleteAccount(id: String) throws {
        try transaction {
            let stmt = try prepareWrite("DELETE FROM account WHERE id = ?1;")
            try stmt.bind(id, at: 1)
            try stmt.stepDone()
            if try changes() == 0 {
                throw VaultStorageError.notFound
            }
        }
    }

    private static func readAccountRow(from stmt: SQLiteStatement) -> AccountRow {
        AccountRow(
            id: stmt.text(at: 0) ?? "",
            email: stmt.text(at: 1),
            serverURL: stmt.text(at: 2),
            identityURL: stmt.text(at: 3),
            apiURL: stmt.text(at: 4),
            kdfType: stmt.int(at: 5),
            kdfIterations: stmt.int(at: 6),
            kdfMemory: stmt.int(at: 7),
            kdfParallelism: stmt.int(at: 8),
            revisionDate: stmt.text(at: 9),
            securityStamp: stmt.text(at: 10),
            encUserKey: stmt.text(at: 11),
            encPrivateKey: stmt.text(at: 12)
        )
    }

    // MARK: - Multi-Account Sessions

    /// Inserts or updates a session row for `row.accountID`.
    /// When `row.isActive` is `true`, any previously active session is deactivated atomically.
    public func upsertSession(_ row: AccountSessionRow) throws {
        try transaction {
            if row.isActive {
                let clearActive = try prepareWrite("""
                UPDATE account_session
                SET is_active = 0
                WHERE account_id <> ?1 AND is_active = 1;
                """)
                try clearActive.bind(row.accountID, at: 1)
                try clearActive.stepDone()
            }

            let stmt = try prepareWrite("""
            INSERT INTO account_session (
                account_id, session_id, is_active, updated_at
            ) VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(account_id) DO UPDATE SET
                session_id = excluded.session_id,
                is_active = excluded.is_active,
                updated_at = excluded.updated_at;
            """)
            try stmt.bind(row.accountID, at: 1)
            try stmt.bind(row.sessionID.uuidString, at: 2)
            try stmt.bind(row.isActive, at: 3)
            try stmt.bind(row.updatedAt, at: 4)
            try stmt.stepDone()
        }
    }

    static func fetchActiveSession(
        prepare: (String) throws -> SQLiteStatement
    ) throws -> AccountSessionRow? {
        let sql = """
        SELECT account_id, session_id, is_active, updated_at
        FROM account_session
        WHERE is_active = 1
        LIMIT 1;
        """
        let stmt = try prepare(sql)
        guard try stmt.step() == .row else { return nil }
        return try readSessionRow(from: stmt)
    }

    /// Returns the currently active account session, if one is marked active.
    public nonisolated func activeSession() async throws -> AccountSessionRow? {
        try await performRead { prepare in
            try Self.fetchActiveSession(prepare: prepare)
        }
    }

    @_disfavoredOverload
    public func activeSession() throws -> AccountSessionRow? {
        try Self.fetchActiveSession(prepare: prepare)
    }

    static func fetchSession(
        accountID: String,
        prepare: (String) throws -> SQLiteStatement
    ) throws -> AccountSessionRow? {
        let sql = """
        SELECT account_id, session_id, is_active, updated_at
        FROM account_session
        WHERE account_id = ?1
        LIMIT 1;
        """
        let stmt = try prepare(sql)
        try stmt.bind(accountID, at: 1)
        guard try stmt.step() == .row else { return nil }
        return try readSessionRow(from: stmt)
    }

    /// Fetches the session row for a specific account.
    public nonisolated func session(accountID: String) async throws -> AccountSessionRow? {
        try await performRead { prepare in
            try Self.fetchSession(accountID: accountID, prepare: prepare)
        }
    }

    @_disfavoredOverload
    public func session(accountID: String) throws -> AccountSessionRow? {
        try Self.fetchSession(accountID: accountID, prepare: prepare)
    }

    static func fetchAllSessions(
        prepare: (String) throws -> SQLiteStatement
    ) throws -> [AccountSessionRow] {
        let sql = """
        SELECT account_id, session_id, is_active, updated_at
        FROM account_session
        ORDER BY updated_at DESC, account_id ASC;
        """
        let stmt = try prepare(sql)
        var rows: [AccountSessionRow] = []
        while try stmt.step() == .row {
            rows.append(try readSessionRow(from: stmt))
        }
        return rows
    }

    /// Lists all persisted account sessions ordered by most recently updated first.
    public nonisolated func allSessions() async throws -> [AccountSessionRow] {
        try await performRead { prepare in
            try Self.fetchAllSessions(prepare: prepare)
        }
    }

    @_disfavoredOverload
    public func allSessions() throws -> [AccountSessionRow] {
        try Self.fetchAllSessions(prepare: prepare)
    }

    /// Atomically switches the active session to `accountID`.
    /// Throws `VaultStorageError.notFound` if no session exists for `accountID`.
    public func setActiveAccount(accountID: String) throws {
        try transaction {
            let exists = try prepare("SELECT 1 FROM account_session WHERE account_id = ?1 LIMIT 1;")
            try exists.bind(accountID, at: 1)
            guard try exists.step() == .row else {
                throw VaultStorageError.notFound
            }

            let deactivateOthers = try prepareWrite("""
            UPDATE account_session
            SET is_active = 0
            WHERE account_id <> ?1 AND is_active = 1;
            """)
            try deactivateOthers.bind(accountID, at: 1)
            try deactivateOthers.stepDone()

            let activate = try prepareWrite("""
            UPDATE account_session
            SET is_active = 1, updated_at = ?2
            WHERE account_id = ?1;
            """)
            try activate.bind(accountID, at: 1)
            try activate.bind(Date(), at: 2)
            try activate.stepDone()
        }
    }

    /// Removes the session for `accountID`. When `sessionID` is provided, removal is
    /// compare-and-swap fenced to that exact session incarnation.
    @discardableResult
    public func removeSession(accountID: String, sessionID: UUID? = nil) throws -> Bool {
        try transaction {
            if let sessionID {
                let stmt = try prepareWrite("""
                DELETE FROM account_session
                WHERE account_id = ?1 AND session_id = ?2;
                """)
                try stmt.bind(accountID, at: 1)
                try stmt.bind(sessionID.uuidString, at: 2)
                try stmt.stepDone()
            } else {
                let stmt = try prepareWrite("""
                DELETE FROM account_session
                WHERE account_id = ?1;
                """)
                try stmt.bind(accountID, at: 1)
                try stmt.stepDone()
            }
            return try changes() == 1
        }
    }

    private static func readSessionRow(from stmt: SQLiteStatement) throws -> AccountSessionRow {
        guard let accountID = stmt.text(at: 0),
              let rawSessionID = stmt.text(at: 1),
              let sessionID = UUID(uuidString: rawSessionID) else {
            throw VaultStorageError.stepFailed("Invalid account_session record")
        }
        return AccountSessionRow(
            accountID: accountID,
            sessionID: sessionID,
            isActive: stmt.bool(at: 2) ?? false,
            updatedAt: stmt.date(at: 3) ?? Date(timeIntervalSince1970: 0)
        )
    }
}
