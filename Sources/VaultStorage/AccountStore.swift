import Foundation
import SQLCipher

extension VaultDatabase {
    private static let maximumBiometricEnvelopeBytes = 8_192

    // MARK: - Accounts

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
            kdf_memory = COALESCE(excluded.kdf_memory, account.kdf_memory),
            kdf_parallelism = COALESCE(excluded.kdf_parallelism, account.kdf_parallelism),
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

    /// Fetches a single account row by its stable identifier.
    public func account(id: String) throws -> AccountRow? {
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

    /// Returns all persisted accounts ordered by identifier.
    public func allAccounts() throws -> [AccountRow] {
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

    private func readAccountRow(from stmt: SQLiteStatement) -> AccountRow {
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
        if let envelope = row.biometricEnvelope {
            guard !envelope.isEmpty, envelope.count <= Self.maximumBiometricEnvelopeBytes else {
                throw VaultStorageError.stepFailed("Invalid biometric envelope size")
            }
        }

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
                account_id, session_id, refresh_token, biometric_envelope, is_active, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(account_id) DO UPDATE SET
                session_id = excluded.session_id,
                refresh_token = excluded.refresh_token,
                biometric_envelope = excluded.biometric_envelope,
                is_active = excluded.is_active,
                updated_at = excluded.updated_at;
            """)
            try stmt.bind(row.accountID, at: 1)
            try stmt.bind(row.sessionID.uuidString, at: 2)
            try stmt.bind(row.refreshToken, at: 3)
            try stmt.bind(row.biometricEnvelope, at: 4)
            try stmt.bind(row.isActive, at: 5)
            try stmt.bind(row.updatedAt, at: 6)
            try stmt.stepDone()
        }
    }

    /// Returns the currently active account session, if one is marked active.
    public func activeSession() throws -> AccountSessionRow? {
        let sql = """
        SELECT account_id, session_id, refresh_token, biometric_envelope, is_active, updated_at
        FROM account_session
        WHERE is_active = 1
        LIMIT 1;
        """
        let stmt = try prepare(sql)
        guard try stmt.step() == .row else { return nil }
        return try readSessionRow(from: stmt)
    }

    /// Fetches the session row for a specific account.
    public func session(accountID: String) throws -> AccountSessionRow? {
        let sql = """
        SELECT account_id, session_id, refresh_token, biometric_envelope, is_active, updated_at
        FROM account_session
        WHERE account_id = ?1
        LIMIT 1;
        """
        let stmt = try prepare(sql)
        try stmt.bind(accountID, at: 1)
        guard try stmt.step() == .row else { return nil }
        return try readSessionRow(from: stmt)
    }

    /// Lists all persisted account sessions ordered by most recently updated first.
    public func allSessions() throws -> [AccountSessionRow] {
        let sql = """
        SELECT account_id, session_id, refresh_token, biometric_envelope, is_active, updated_at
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

    /// Updates the biometric unlock envelope for a specific session incarnation.
    @discardableResult
    public func setBiometricEnvelope(
        _ envelope: Data?,
        accountID: String,
        sessionID: UUID
    ) throws -> Bool {
        if let envelope {
            guard !envelope.isEmpty, envelope.count <= Self.maximumBiometricEnvelopeBytes else {
                throw VaultStorageError.stepFailed("Invalid biometric envelope size")
            }
        }
        return try transaction {
            let stmt = try prepareWrite("""
            UPDATE account_session
            SET biometric_envelope = ?1, updated_at = ?2
            WHERE account_id = ?3 AND session_id = ?4;
            """)
            try stmt.bind(envelope, at: 1)
            try stmt.bind(Date(), at: 2)
            try stmt.bind(accountID, at: 3)
            try stmt.bind(sessionID.uuidString, at: 4)
            try stmt.stepDone()
            return try changes() == 1
        }
    }

    /// Reads the biometric unlock envelope bound to `(accountID, sessionID)`.
    public func biometricEnvelope(accountID: String, sessionID: UUID) throws -> Data? {
        let stmt = try prepare("""
        SELECT biometric_envelope
        FROM account_session
        WHERE account_id = ?1 AND session_id = ?2
          AND typeof(biometric_envelope) = 'blob'
          AND length(biometric_envelope) BETWEEN 1 AND ?3
        LIMIT 1;
        """)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(sessionID.uuidString, at: 2)
        try stmt.bind(Self.maximumBiometricEnvelopeBytes, at: 3)
        guard try stmt.step() == .row else { return nil }
        return stmt.data(at: 0)
    }

    /// Compare-and-swap update of a session's refresh token fenced by `accountID`, `sessionID`,
    /// and `expectedToken`.
    @discardableResult
    public func updateRefreshToken(
        _ token: String?,
        accountID: String,
        sessionID: UUID,
        expectedToken: String?
    ) throws -> Bool {
        try transaction {
            let stmt = try prepareWrite("""
            UPDATE account_session
            SET refresh_token = ?1, updated_at = ?2
            WHERE account_id = ?3 AND session_id = ?4 AND refresh_token IS ?5;
            """)
            try stmt.bind(token, at: 1)
            try stmt.bind(Date(), at: 2)
            try stmt.bind(accountID, at: 3)
            try stmt.bind(sessionID.uuidString, at: 4)
            try stmt.bind(expectedToken, at: 5)
            try stmt.stepDone()
            return try changes() == 1
        }
    }

    private func readSessionRow(from stmt: SQLiteStatement) throws -> AccountSessionRow {
        guard let accountID = stmt.text(at: 0),
              let rawSessionID = stmt.text(at: 1),
              let sessionID = UUID(uuidString: rawSessionID) else {
            throw VaultStorageError.stepFailed("Invalid account_session record")
        }
        return AccountSessionRow(
            accountID: accountID,
            sessionID: sessionID,
            refreshToken: stmt.text(at: 2),
            biometricEnvelope: stmt.data(at: 3),
            isActive: stmt.bool(at: 4) ?? false,
            updatedAt: stmt.date(at: 5) ?? Date(timeIntervalSince1970: 0)
        )
    }

    // MARK: - Remembered Device

    /// Stores or removes the 2FA remembered-device token for `accountID`.
    public func setRememberedDevice(_ token: String?, accountID: String) throws {
        try transaction {
            if let token {
                let stmt = try prepareWrite("""
                INSERT INTO remembered_device (account_id, token)
                VALUES (?1, ?2)
                ON CONFLICT(account_id) DO UPDATE SET token = excluded.token;
                """)
                try stmt.bind(accountID, at: 1)
                try stmt.bind(token, at: 2)
                try stmt.stepDone()
            } else {
                let stmt = try prepareWrite("DELETE FROM remembered_device WHERE account_id = ?1;")
                try stmt.bind(accountID, at: 1)
                try stmt.stepDone()
            }
        }
    }

    /// Reads the 2FA remembered-device token for `accountID`, if stored.
    public func rememberedDevice(accountID: String) throws -> String? {
        let stmt = try prepare("SELECT token FROM remembered_device WHERE account_id = ?1 LIMIT 1;")
        try stmt.bind(accountID, at: 1)
        guard try stmt.step() == .row else { return nil }
        return stmt.text(at: 0)
    }
}
