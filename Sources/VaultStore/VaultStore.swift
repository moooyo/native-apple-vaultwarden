// VaultStore — SQLCipher-encrypted offline cache for the Tessera vault.

import Foundation
import SQLCipher
import CryptoCore
import VaultModels

// SQLITE_TRANSIENT tells SQLite to copy bound bytes (safe for Swift String/Data
// whose storage may move). The C macro casts -1 to a destructor function pointer.
private let SQLITE_TRANSIENT = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

package enum SendCacheUpdate {
    case completeListing, partialListing, mutation
}

/// Serialized (actor) access to the on-disk encrypted vault cache.
///
/// All values are bound via prepared statements — SQL strings never interpolate
/// caller-supplied values, so the store is not susceptible to SQL injection.
public actor VaultStore {
    private static let maximumLocalBiometricEnvelopeSize: Int64 = 8_192
    private nonisolated(unsafe) let db: OpaquePointer

    /// Opens (creating if needed) the database at `databaseURL`, applies its SQLCipher
    /// key, verifies that the key can read the database, enables WAL, and creates the
    /// schema if absent. The `passphrase` is the random DB key from the Keychain — not
    /// the master password.
    public init(databaseURL: URL, passphrase: Data) throws {
        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        guard sqlite3_open_v2(databaseURL.path, &handle, flags, nil) == SQLITE_OK,
              let handle else {
            if let handle { sqlite3_close(handle) }
            throw VaultStoreError.openFailed
        }
        do {
            // Wait up to 5s for concurrent app/AutoFill access under WAL.
            try VaultStore.exec(handle, "PRAGMA busy_timeout=5000;")
            try VaultStore.applyEncryption(db: handle, passphrase: passphrase)
            try VaultStore.exec(handle, "PRAGMA temp_store=MEMORY;")
            try VaultStore.exec(handle, "PRAGMA foreign_keys=ON;")
            try VaultStore.exec(handle, "PRAGMA journal_mode=WAL;")
            try VaultStore.createSchema(handle)
            self.db = handle
        } catch {
            sqlite3_close(handle)
            throw error
        }
    }

    deinit {
        sqlite3_close(db)
    }

    /// Applies the raw Keychain-supplied key and forces a page read so an incorrect key
    /// fails during initialization rather than on the first later query.
    private static func applyEncryption(db: OpaquePointer, passphrase: Data) throws {
        guard !passphrase.isEmpty, passphrase.count <= Int(Int32.max) else {
            throw VaultStoreError.invalidPassphrase
        }

        let keyResult = passphrase.withUnsafeBytes { bytes in
            sqlite3_key(db, bytes.baseAddress, Int32(bytes.count))
        }
        guard keyResult == SQLITE_OK else {
            throw VaultStoreError.keyFailed(errorMessage(db))
        }

        // An unknown PRAGMA returns no row under stock SQLite. Requiring a non-empty
        // value proves that this process linked and loaded SQLCipher, not libsqlite3.
        guard let cipherVersion = try scalarText(db, sql: "PRAGMA cipher_version;"),
              !cipherVersion.isEmpty else {
            throw VaultStoreError.encryptionUnavailable
        }

        // sqlite3_key only installs the key; it does not read an encrypted page. This
        // query forces validation now and reliably rejects a wrong key on reopen.
        do {
            _ = try scalarInt64(db, sql: "SELECT count(*) FROM sqlite_master;")
        } catch {
            throw VaultStoreError.keyValidationFailed(errorMessage(db))
        }
    }

    // MARK: - Accounts

    public func upsertAccounts(_ rows: [AccountRow]) throws {
        guard !rows.isEmpty else { return }
        try transaction {
            try upsertAccountsInCurrentTransaction(rows)
        }
    }

    private func upsertAccountsInCurrentTransaction(_ rows: [AccountRow]) throws {
        let sql = """
        INSERT INTO account
          (id, email, server_url, kdf_type, kdf_iters, revision_date,
           security_stamp, enc_user_key, enc_private_key)
        VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
        ON CONFLICT(id) DO UPDATE SET
          email=COALESCE(excluded.email, account.email),
          server_url=COALESCE(excluded.server_url, account.server_url),
          kdf_type=COALESCE(excluded.kdf_type, account.kdf_type),
          kdf_iters=COALESCE(excluded.kdf_iters, account.kdf_iters),
          revision_date=COALESCE(excluded.revision_date, account.revision_date),
          security_stamp=COALESCE(excluded.security_stamp, account.security_stamp),
          enc_user_key=COALESCE(excluded.enc_user_key, account.enc_user_key),
          enc_private_key=COALESCE(excluded.enc_private_key, account.enc_private_key);
        """
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        for row in rows {
            try bindText(stmt, 1, row.id)
            try bindText(stmt, 2, row.email)
            try bindText(stmt, 3, row.serverURL)
            try bindOptionalInt(stmt, 4, row.kdfType)
            try bindOptionalInt(stmt, 5, row.kdfIters)
            try bindText(stmt, 6, row.revisionDate)
            try bindText(stmt, 7, row.securityStamp)
            try bindText(stmt, 8, row.encUserKey)
            try bindText(stmt, 9, row.encPrivateKey)
            try step(stmt)
            sqlite3_reset(stmt)
        }
    }

    /// Fetch one account row by its stable id. Cold-start session restoration uses this
    /// scoped lookup so a Keychain marker can never select metadata from another account.
    public func account(id: String) throws -> AccountRow? {
        let sql = """
        SELECT id, email, server_url, kdf_type, kdf_iters, revision_date,
               security_stamp, enc_user_key, enc_private_key
        FROM account WHERE id=?1 LIMIT 1;
        """
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, id)

        let rc = sqlite3_step(stmt)
        if rc == SQLITE_DONE { return nil }
        guard rc == SQLITE_ROW else { throw VaultStoreError.stepFailed(lastErrorMessage()) }
        return AccountRow(
            id: textColumn(stmt, 0) ?? "",
            email: textColumn(stmt, 1),
            serverURL: textColumn(stmt, 2),
            kdfType: sqlite3_column_type(stmt, 3) == SQLITE_NULL
                ? nil : Int(sqlite3_column_int64(stmt, 3)),
            kdfIters: sqlite3_column_type(stmt, 4) == SQLITE_NULL
                ? nil : Int(sqlite3_column_int64(stmt, 4)),
            revisionDate: textColumn(stmt, 5),
            securityStamp: textColumn(stmt, 6),
            encUserKey: textColumn(stmt, 7),
            encPrivateKey: textColumn(stmt, 8)
        )
    }

    package func localVaultSession() throws -> LocalVaultSession? {
        let statement = try prepare("""
        SELECT account_id, session_id, refresh_token
        FROM local_vault_session WHERE singleton=1;
        """)
        defer { sqlite3_finalize(statement) }
        let status = sqlite3_step(statement)
        if status == SQLITE_DONE { return nil }
        guard status == SQLITE_ROW else { throw VaultStoreError.stepFailed(lastErrorMessage()) }
        guard let accountID = try localVaultTextColumn(statement, 0),
              let rawID = try localVaultTextColumn(statement, 1), let id = UUID(uuidString: rawID) else {
            throw VaultStoreError.stepFailed("Invalid standalone session record")
        }
        return LocalVaultSession(accountID: accountID, id: id,
                                 refreshToken: try localVaultTextColumn(statement, 2))
    }

    package func installLocalVaultSession(_ session: LocalVaultSession, rememberedDevice: String?, account: AccountRow? = nil) throws {
        if let account {
            guard account.id.utf8.elementsEqual(session.accountID.utf8) else {
                throw VaultStoreError.stepFailed("Standalone session account mismatch")
            }
            guard !account.id.utf8.contains(0) else {
                throw VaultStoreError.stepFailed("Invalid standalone session account")
            }
        }
        try transaction {
            if let account { try upsertAccountsInCurrentTransaction([account]) }
            let statement = try prepare("""
            INSERT INTO local_vault_session (singleton, account_id, session_id, refresh_token)
            VALUES (1,?1,?2,?3)
            ON CONFLICT(singleton) DO UPDATE SET account_id=excluded.account_id,
                session_id=excluded.session_id, refresh_token=excluded.refresh_token,
                biometric_envelope=NULL;
            """)
            defer { sqlite3_finalize(statement) }
            try bindText(statement, 1, session.accountID)
            try bindText(statement, 2, session.id.uuidString)
            try bindText(statement, 3, session.refreshToken)
            try step(statement)

            if let rememberedDevice {
                let remember = try prepare("""
                INSERT INTO local_vault_remembered_device (account_id, token) VALUES (?1,?2)
                ON CONFLICT(account_id) DO UPDATE SET token=excluded.token;
                """)
                defer { sqlite3_finalize(remember) }
                try bindText(remember, 1, session.accountID)
                try bindText(remember, 2, rememberedDevice)
                try step(remember)
            }
        }
    }

    package func updateLocalVaultRefreshToken(
        _ token: String,
        accountID: String,
        sessionID: UUID,
        expectedToken: String?
    ) throws -> Bool {
        let statement = try prepare("""
        UPDATE local_vault_session SET refresh_token=?1
        WHERE singleton=1 AND account_id=?2 AND session_id=?3 AND refresh_token IS ?4;
        """)
        defer { sqlite3_finalize(statement) }
        try bindText(statement, 1, token)
        try bindText(statement, 2, accountID)
        try bindText(statement, 3, sessionID.uuidString)
        try bindText(statement, 4, expectedToken)
        try step(statement)
        return sqlite3_changes(db) == 1
    }

    package func removeLocalVaultSession(accountID: String, sessionID: UUID) throws -> Bool {
        let statement = try prepare("""
        DELETE FROM local_vault_session WHERE singleton=1 AND account_id=?1 AND session_id=?2;
        """)
        defer { sqlite3_finalize(statement) }
        try bindText(statement, 1, accountID)
        try bindText(statement, 2, sessionID.uuidString)
        try step(statement)
        return sqlite3_changes(db) == 1
    }

    package func localBiometricEnvelope(accountID: String, sessionID: UUID) throws -> Data? {
        let statement = try prepare("""
        SELECT biometric_envelope FROM local_vault_session
        WHERE singleton=1 AND account_id=?1 AND session_id=?2
          AND typeof(biometric_envelope)='blob' AND length(biometric_envelope) BETWEEN 1 AND ?3;
        """)
        defer { sqlite3_finalize(statement) }
        try bindText(statement, 1, accountID)
        try bindText(statement, 2, sessionID.uuidString)
        try bindInt(statement, 3, Self.maximumLocalBiometricEnvelopeSize)
        let status = sqlite3_step(statement)
        if status == SQLITE_DONE { return nil }
        guard status == SQLITE_ROW, let bytes = sqlite3_column_blob(statement, 0) else {
            throw VaultStoreError.stepFailed(lastErrorMessage())
        }
        return Data(bytes: bytes, count: Int(sqlite3_column_bytes(statement, 0)))
    }

    package func setLocalBiometricEnvelope(_ envelope: Data?, accountID: String, sessionID: UUID) throws -> Bool {
        let statement = try prepare("""
        UPDATE local_vault_session SET biometric_envelope=?1
        WHERE singleton=1 AND account_id=?2 AND session_id=?3;
        """)
        defer { sqlite3_finalize(statement) }
        let status: Int32
        if let envelope {
            guard !envelope.isEmpty, envelope.count <= Self.maximumLocalBiometricEnvelopeSize else {
                throw VaultStoreError.stepFailed("Invalid standalone biometric envelope size")
            }
            status = envelope.withUnsafeBytes { bytes in
                sqlite3_bind_blob(statement, 1, bytes.baseAddress, Int32(bytes.count), SQLITE_TRANSIENT)
            }
        } else {
            status = sqlite3_bind_null(statement, 1)
        }
        guard status == SQLITE_OK else { throw VaultStoreError.stepFailed(lastErrorMessage()) }
        try bindText(statement, 2, accountID)
        try bindText(statement, 3, sessionID.uuidString)
        try step(statement)
        return sqlite3_changes(db) == 1
    }

    package func localVaultRememberedDevice(accountID: String) throws -> String? {
        let statement = try prepare("SELECT token FROM local_vault_remembered_device WHERE account_id=?1;")
        defer { sqlite3_finalize(statement) }
        try bindText(statement, 1, accountID)
        switch sqlite3_step(statement) {
        case SQLITE_ROW:
            guard let token = try localVaultTextColumn(statement, 0) else {
                throw VaultStoreError.stepFailed("Invalid standalone remembered device record")
            }
            return token
        case SQLITE_DONE: return nil
        default: throw VaultStoreError.stepFailed(lastErrorMessage())
        }
    }

    package func removeLocalVaultRememberedDevice(accountID: String) throws {
        let statement = try prepare("DELETE FROM local_vault_remembered_device WHERE account_id=?1;")
        defer { sqlite3_finalize(statement) }
        try bindText(statement, 1, accountID)
        try step(statement)
    }

    private func localVaultTextColumn(_ statement: OpaquePointer, _ index: Int32) throws -> String? {
        if sqlite3_column_type(statement, index) == SQLITE_NULL { return nil }
        guard let bytes = sqlite3_column_text(statement, index),
              let value = String(bytes: UnsafeBufferPointer(start: bytes, count: Int(sqlite3_column_bytes(statement, index))),
                                 encoding: .utf8) else {
            throw VaultStoreError.stepFailed("Invalid standalone session text")
        }
        return value
    }

    // MARK: - Ciphers

    public func upsertCiphers(_ rows: [CipherRow]) throws {
        guard !rows.isEmpty else { return }
        try transaction {
            try upsertCiphersInCurrentTransaction(rows)
        }
    }

    /// Inserts/updates cipher rows without opening a transaction. Callers must already
    /// hold this actor and, when combining the write with other state transitions, wrap
    /// it in `transaction` so no partially-visible state can escape.
    private func upsertCiphersInCurrentTransaction(_ rows: [CipherRow]) throws {
        guard !rows.isEmpty else { return }
        let sql = """
        INSERT INTO cipher
          (id, account_id, type, folder_id, organization_id, favorite, reprompt, edit,
           view_password, revision_date, creation_date, deleted_date,
           enc_name, enc_notes, enc_blob, enc_cipher_key, archived_date)
        VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)
        ON CONFLICT(account_id, id) DO UPDATE SET
          type=excluded.type, folder_id=excluded.folder_id,
          organization_id=excluded.organization_id, favorite=excluded.favorite,
          reprompt=excluded.reprompt, edit=excluded.edit, view_password=excluded.view_password,
          revision_date=excluded.revision_date, creation_date=excluded.creation_date,
          deleted_date=excluded.deleted_date, enc_name=excluded.enc_name,
          enc_notes=excluded.enc_notes, enc_blob=excluded.enc_blob,
          enc_cipher_key=excluded.enc_cipher_key, archived_date=excluded.archived_date;
        """
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        for row in rows {
            try bindText(stmt, 1, row.id)
            try bindText(stmt, 2, row.accountID)
            try bindInt(stmt, 3, Int64(row.type))
            try bindText(stmt, 4, row.folderID)
            try bindText(stmt, 5, row.organizationID)
            try bindInt(stmt, 6, row.favorite ? 1 : 0)
            try bindInt(stmt, 7, Int64(row.reprompt))
            try bindInt(stmt, 8, row.edit ? 1 : 0)
            try bindInt(stmt, 9, row.viewPassword ? 1 : 0)
            try bindText(stmt, 10, row.revisionDate)
            try bindText(stmt, 11, row.creationDate)
            try bindText(stmt, 12, row.deletedDate)
            try bindText(stmt, 13, row.encName)
            try bindText(stmt, 14, row.encNotes)
            try bindText(stmt, 15, row.encBlob)
            try bindText(stmt, 16, row.encCipherKey)
            try bindText(stmt, 17, row.archivedDate)
            try step(stmt)
            sqlite3_reset(stmt)
        }
    }

    public func allCiphers(accountID: String, scope: CipherScope = .active) throws -> [CipherRow] {
        let predicate = switch scope {
        case .active: "deleted_date IS NULL AND archived_date IS NULL"
        case .archived: "deleted_date IS NULL AND archived_date IS NOT NULL"
        case .trash: "deleted_date IS NOT NULL"
        case .all: "1"
        }
        let sql = "\(cipherSelectColumns) WHERE account_id=?1 AND \(predicate) ORDER BY revision_date DESC;"
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, accountID)
        return try collectCiphers(stmt)
    }

    private static let sshAgentCandidates = """
    SELECT id, account_id, type, folder_id, organization_id, favorite, reprompt, edit,
           view_password, revision_date, creation_date, deleted_date,
           enc_name, NULL, enc_blob, enc_cipher_key, archived_date
    FROM cipher
    WHERE account_id=?1 AND type=?2 AND deleted_date IS NULL AND archived_date IS NULL
      AND view_password=1 AND reprompt=0 AND (?3 IS NULL OR id=?3)
      AND length(CAST(id AS BLOB)) <= 512
      AND length(CAST(enc_blob AS BLOB)) <= 131072
      AND length(CAST(enc_name AS BLOB)) <= 16384
      AND length(CAST(COALESCE(enc_cipher_key, '') AS BLOB)) <= 16384
    ORDER BY revision_date DESC, id ASC
    LIMIT 100
    """

    package func sshAgentRows(accountID: String, id: String? = nil, missingPublicIndex: Bool = false) throws -> [CipherRow] {
        // Apply the same candidate limit before filtering out already indexed identities.
        let query = missingPublicIndex ? """
        SELECT candidate.* FROM (\(Self.sshAgentCandidates)) AS candidate
        WHERE NOT EXISTS (SELECT 1 FROM ssh_agent_public_identity AS idx
                          WHERE idx.account_id=candidate.account_id AND idx.cipher_id=candidate.id);
        """ : Self.sshAgentCandidates
        let stmt = try prepare(query)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, accountID)
        try bindInt(stmt, 2, Int64(CipherType.sshKey.rawValue))
        try bindText(stmt, 3, id)
        return try collectCiphers(stmt)
    }

    package func sshAgentItemCount(accountID: String) throws -> Int {
        let stmt = try prepare("""
        SELECT count(*) FROM cipher WHERE account_id=?1 AND type=?2 AND deleted_date IS NULL AND archived_date IS NULL;
        """)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, accountID)
        try bindInt(stmt, 2, Int64(CipherType.sshKey.rawValue))
        guard sqlite3_step(stmt) == SQLITE_ROW else { throw VaultStoreError.stepFailed(lastErrorMessage()) }
        return Int(sqlite3_column_int64(stmt, 0))
    }

    package func cachedSSHAgentPublicIdentities(accountID: String) throws -> [(id: String, name: String, publicKey: String, revision: String)] {
        let stmt = try prepare("""
        SELECT idx.cipher_id, idx.name, idx.public_key, candidate.revision_date
        FROM (\(Self.sshAgentCandidates)) AS candidate JOIN ssh_agent_public_identity AS idx
          ON candidate.account_id=idx.account_id AND candidate.id=idx.cipher_id
        ORDER BY candidate.revision_date DESC, candidate.id ASC;
        """)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, accountID)
        try bindInt(stmt, 2, Int64(CipherType.sshKey.rawValue))
        var entries: [(String, String, String, String)] = []
        while true {
            let status = sqlite3_step(stmt)
            if status == SQLITE_DONE { return entries }
            guard status == SQLITE_ROW, let id = textColumn(stmt, 0), let name = textColumn(stmt, 1),
                  let publicKey = textColumn(stmt, 2), let revision = textColumn(stmt, 3) else {
                throw VaultStoreError.stepFailed(lastErrorMessage())
            }
            entries.append((id, name, publicKey, revision))
        }
    }

    package func indexSSHAgentPublicIdentities(_ entries: [(source: CipherRow, name: String, publicKey: String)], accountID: String) throws {
        guard !entries.isEmpty else { return }
        try transaction {
            let current = Dictionary(uniqueKeysWithValues: try sshAgentRows(accountID: accountID, missingPublicIndex: true).map { ($0.id, $0) })
            let stmt = try prepare("""
            INSERT INTO ssh_agent_public_identity (account_id, cipher_id, name, public_key) VALUES (?1,?2,?3,?4);
            """)
            defer { sqlite3_finalize(stmt) }
            for entry in entries where current[entry.source.id] == entry.source {
                try Task.checkCancellation()
                try bindText(stmt, 1, accountID)
                try bindText(stmt, 2, entry.source.id)
                try bindText(stmt, 3, entry.name)
                try bindText(stmt, 4, entry.publicKey)
                try step(stmt)
                sqlite3_reset(stmt)
            }
        }
    }

    /// Returns a bounded slice of live login rows for memory-constrained consumers such
    /// as the AutoFill extension. The SQL `LIMIT` is applied before rows/blobs cross the
    /// actor boundary; callers never need to materialize the account's full vault.
    public func recentLoginCiphers(
        accountID: String,
        limit: Int,
        maximumBlobBytes: Int = 131_072
    ) throws -> [CipherRow] {
        let boundedLimit = min(max(limit, 0), 500)
        let boundedBlobBytes = min(max(maximumBlobBytes, 1), 1_048_576)
        guard boundedLimit > 0 else { return [] }
        let sql = """
        \(cipherSelectColumns)
        WHERE account_id=?1 AND type=?2 AND deleted_date IS NULL AND archived_date IS NULL
          AND length(CAST(COALESCE(enc_blob, '') AS BLOB)) <= ?4
          AND length(CAST(COALESCE(enc_name, '') AS BLOB)) <= 16384
          AND length(CAST(COALESCE(enc_cipher_key, '') AS BLOB)) <= 16384
        ORDER BY (SELECT MAX(u.rowid) FROM recent_use AS u
                  WHERE u.account_id=cipher.account_id AND u.cipher_id=cipher.id AND u.context<>'') DESC,
                 revision_date DESC, id ASC
        LIMIT ?3;
        """
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, accountID)
        try bindInt(stmt, 2, Int64(CipherType.login.rawValue))
        try bindInt(stmt, 3, Int64(boundedLimit))
        try bindInt(stmt, 4, Int64(boundedBlobBytes))
        return try collectCiphers(stmt)
    }

    public func cipher(id: String, accountID: String) throws -> CipherRow? {
        let sql = "\(cipherSelectColumns) WHERE id=?1 AND account_id=?2;"
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, id)
        try bindText(stmt, 2, accountID)
        return try collectCiphers(stmt).first
    }

    public func deleteCipher(id: String, accountID: String) throws {
        let stmt = try prepare("DELETE FROM cipher WHERE id=?1 AND account_id=?2;")
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, id)
        try bindText(stmt, 2, accountID)
        try step(stmt)
        if sqlite3_changes(db) == 0 { throw VaultStoreError.notFound }
    }

    public func setCipherVisibility(id: String, accountID: String, deletedDate: String?, archivedDate: String?) throws {
        let stmt = try prepare("UPDATE cipher SET deleted_date=?3, archived_date=?4 WHERE id=?1 AND account_id=?2;")
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, id)
        try bindText(stmt, 2, accountID)
        try bindText(stmt, 3, deletedDate)
        try bindText(stmt, 4, archivedDate)
        try step(stmt)
        if sqlite3_changes(db) == 0 { throw VaultStoreError.notFound }
    }

    public func setCipherClassification(id: String, accountID: String, folderID: String?, favorite: Bool) throws {
        let stmt = try prepare("UPDATE cipher SET folder_id=?3, favorite=?4 WHERE id=?1 AND account_id=?2;")
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, id)
        try bindText(stmt, 2, accountID)
        try bindText(stmt, 3, folderID)
        try bindInt(stmt, 4, favorite ? 1 : 0)
        try step(stmt)
    }

    /// Resolve an offline-create placeholder after the server assigns its real id.
    public func resolveCipherID(_ id: String, accountID: String) throws -> String {
        var current = id
        var visited = Set<String>()
        for _ in 0..<8 {
            guard visited.insert(current).inserted else {
                throw VaultStoreError.stepFailed("cipher id alias cycle")
            }
            let stmt = try prepare("""
            SELECT server_id FROM entity_id_alias
            WHERE account_id=?1 AND local_id=?2;
            """)
            try bindText(stmt, 1, accountID)
            try bindText(stmt, 2, current)
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_DONE {
                sqlite3_finalize(stmt)
                return current
            }
            guard rc == SQLITE_ROW, let next = textColumn(stmt, 0), !next.isEmpty else {
                sqlite3_finalize(stmt)
                throw VaultStoreError.stepFailed(lastErrorMessage())
            }
            sqlite3_finalize(stmt)
            current = next
        }
        throw VaultStoreError.stepFailed("cipher id alias chain too deep")
    }

    private let cipherSelectColumns = """
    SELECT id, account_id, type, folder_id, organization_id, favorite, reprompt, edit,
           view_password, revision_date, creation_date, deleted_date,
           enc_name, enc_notes, enc_blob, enc_cipher_key, archived_date
    FROM cipher
    """

    private func collectCiphers(_ stmt: OpaquePointer) throws -> [CipherRow] {
        var rows: [CipherRow] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_DONE { break }
            guard rc == SQLITE_ROW else { throw VaultStoreError.stepFailed(lastErrorMessage()) }
            rows.append(CipherRow(
                id: textColumn(stmt, 0) ?? "",
                accountID: textColumn(stmt, 1) ?? "",
                type: Int(sqlite3_column_int64(stmt, 2)),
                folderID: textColumn(stmt, 3),
                organizationID: textColumn(stmt, 4),
                favorite: sqlite3_column_int64(stmt, 5) != 0,
                reprompt: Int(sqlite3_column_int64(stmt, 6)),
                edit: sqlite3_column_int64(stmt, 7) != 0,
                viewPassword: sqlite3_column_int64(stmt, 8) != 0,
                revisionDate: textColumn(stmt, 9) ?? "",
                creationDate: textColumn(stmt, 10) ?? "",
                deletedDate: textColumn(stmt, 11),
                archivedDate: textColumn(stmt, 16),
                encName: textColumn(stmt, 12),
                encNotes: textColumn(stmt, 13),
                encBlob: textColumn(stmt, 14),
                encCipherKey: textColumn(stmt, 15)
            ))
        }
        return rows
    }

    // MARK: - Cipher URIs

    public func upsertCipherURIs(_ rows: [CipherURIRow]) throws {
        guard !rows.isEmpty else { return }
        let sql = """
        INSERT INTO cipher_uri (id, account_id, cipher_id, enc_uri, match_type)
        VALUES (?1,?2,?3,?4,?5)
        ON CONFLICT(account_id, id) DO UPDATE SET
          cipher_id=excluded.cipher_id, enc_uri=excluded.enc_uri, match_type=excluded.match_type;
        """
        try transaction {
            let stmt = try prepare(sql)
            defer { sqlite3_finalize(stmt) }
            for row in rows {
                try bindText(stmt, 1, row.id)
                try bindText(stmt, 2, row.accountID)
                try bindText(stmt, 3, row.cipherID)
                try bindText(stmt, 4, row.encURI)
                try bindOptionalInt(stmt, 5, row.matchType)
                try step(stmt)
                sqlite3_reset(stmt)
            }
        }
    }

    public func cipherURIs(cipherID: String, accountID: String) throws -> [CipherURIRow] {
        let sql = """
        SELECT id, account_id, cipher_id, enc_uri, match_type
        FROM cipher_uri WHERE cipher_id=?1 AND account_id=?2 ORDER BY id ASC;
        """
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, cipherID)
        try bindText(stmt, 2, accountID)
        var rows: [CipherURIRow] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_DONE { break }
            guard rc == SQLITE_ROW else { throw VaultStoreError.stepFailed(lastErrorMessage()) }
            rows.append(CipherURIRow(
                id: textColumn(stmt, 0) ?? "",
                accountID: textColumn(stmt, 1) ?? "",
                cipherID: textColumn(stmt, 2) ?? "",
                encURI: textColumn(stmt, 3),
                matchType: sqlite3_column_type(stmt, 4) == SQLITE_NULL ? nil : Int(sqlite3_column_int64(stmt, 4))
            ))
        }
        return rows
    }

    // MARK: - Folders

    public func upsertFolders(_ rows: [FolderRow]) throws {
        guard !rows.isEmpty else { return }
        let sql = """
        INSERT INTO folder (id, account_id, enc_name, revision_date)
        VALUES (?1,?2,?3,?4)
        ON CONFLICT(account_id, id) DO UPDATE SET
          enc_name=excluded.enc_name,
          revision_date=excluded.revision_date;
        """
        try transaction {
            let stmt = try prepare(sql)
            defer { sqlite3_finalize(stmt) }
            for row in rows {
                try bindText(stmt, 1, row.id)
                try bindText(stmt, 2, row.accountID)
                try bindText(stmt, 3, row.encName)
                try bindText(stmt, 4, row.revisionDate)
                try step(stmt)
                sqlite3_reset(stmt)
            }
        }
    }

    public func allFolders(accountID: String) throws -> [FolderRow] {
        let sql = "SELECT id, account_id, enc_name, revision_date FROM folder WHERE account_id=?1 ORDER BY revision_date DESC;"
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, accountID)
        var rows: [FolderRow] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_DONE { break }
            guard rc == SQLITE_ROW else { throw VaultStoreError.stepFailed(lastErrorMessage()) }
            rows.append(FolderRow(
                id: textColumn(stmt, 0) ?? "",
                accountID: textColumn(stmt, 1) ?? "",
                encName: textColumn(stmt, 2),
                revisionDate: textColumn(stmt, 3) ?? ""
            ))
        }
        return rows
    }

    package func transferSnapshot(accountID: String) throws -> (items: [CipherRow], folders: [FolderRow]) {
        try VaultStore.exec(db, "BEGIN DEFERRED TRANSACTION;")
        do {
            let items = try allCiphers(accountID: accountID, scope: .all)
            let folders = try allFolders(accountID: accountID)
            try VaultStore.exec(db, "COMMIT;")
            return (items, folders)
        } catch {
            try? VaultStore.exec(db, "ROLLBACK;")
            throw error
        }
    }

    public func folder(id: String, accountID: String) throws -> FolderRow? {
        let stmt = try prepare("""
        SELECT id, account_id, enc_name, revision_date
        FROM folder WHERE id=?1 AND account_id=?2;
        """)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, id)
        try bindText(stmt, 2, accountID)
        guard sqlite3_step(stmt) == SQLITE_ROW else { return nil }
        return FolderRow(
            id: textColumn(stmt, 0) ?? "",
            accountID: textColumn(stmt, 1) ?? "",
            encName: textColumn(stmt, 2),
            revisionDate: textColumn(stmt, 3) ?? ""
        )
    }

    public func deleteFolder(id: String, accountID: String) throws {
        try transaction {
            let remove = try prepare("DELETE FROM folder WHERE id=?1 AND account_id=?2;")
            defer { sqlite3_finalize(remove) }
            try bindText(remove, 1, id)
            try bindText(remove, 2, accountID)
            try step(remove)
            if sqlite3_changes(db) == 0 { throw VaultStoreError.notFound }
            let detach = try prepare("UPDATE cipher SET folder_id=NULL WHERE folder_id=?1 AND account_id=?2;")
            defer { sqlite3_finalize(detach) }
            try bindText(detach, 1, id)
            try bindText(detach, 2, accountID)
            try step(detach)
            let queued = try prepare("""
            UPDATE outbox SET payload_json=json_remove(payload_json, '$.folderID')
            WHERE account_id=?2 AND entity_type='cipher' AND op_type IN ('create','update')
              AND issue IS NULL
              AND CASE WHEN json_valid(payload_json) THEN json_extract(payload_json, '$.folderID') END=?1;
            """)
            defer { sqlite3_finalize(queued) }
            try bindText(queued, 1, id)
            try bindText(queued, 2, accountID)
            try step(queued)
        }
    }

    package func recordUse(of cipherID: String, accountID: String, context: String = "") throws {
        let resolvedID = try resolveCipherID(cipherID, accountID: accountID)
        try transaction {
            let insert = try prepare("""
                INSERT OR REPLACE INTO recent_use (account_id, cipher_id, context)
                SELECT account_id, id, ?3 FROM cipher
                WHERE account_id=?1 AND id=?2 AND deleted_date IS NULL AND archived_date IS NULL;
                """)
            defer { sqlite3_finalize(insert) }
            try bindText(insert, 1, accountID)
            try bindText(insert, 2, resolvedID)
            try bindText(insert, 3, context)
            try step(insert)
            let trim = try prepare("""
                DELETE FROM recent_use WHERE account_id=?1 AND rowid NOT IN
                    (SELECT rowid FROM recent_use WHERE account_id=?1 ORDER BY rowid DESC LIMIT 100);
                """)
            defer { sqlite3_finalize(trim) }
            try bindText(trim, 1, accountID)
            try step(trim)
        }
    }

    package func recentItemIDs(accountID: String, limit: Int) throws -> [String] {
        let statement = try prepare("""
            SELECT u.cipher_id FROM recent_use AS u JOIN cipher AS c
                ON c.account_id=u.account_id AND c.id=u.cipher_id
            WHERE u.account_id=?1 AND c.deleted_date IS NULL AND c.archived_date IS NULL
            GROUP BY u.cipher_id ORDER BY MAX(u.rowid) DESC LIMIT ?2;
            """)
        defer { sqlite3_finalize(statement) }
        try bindText(statement, 1, accountID)
        try bindInt(statement, 2, Int64(min(max(limit, 0), 100)))
        var ids: [String] = []
        while true {
            switch sqlite3_step(statement) {
            case SQLITE_ROW: if let id = textColumn(statement, 0) { ids.append(id) }
            case SQLITE_DONE: return ids
            default: throw VaultStoreError.stepFailed(lastErrorMessage())
            }
        }
    }

    package func recentCredentialUses(accountID: String) throws -> [RecentCredentialUse] {
        let statement = try prepare("""
            SELECT u.cipher_id, u.context FROM recent_use AS u JOIN cipher AS c
                ON c.account_id=u.account_id AND c.id=u.cipher_id
            WHERE u.account_id=?1 AND u.context<>'' AND c.deleted_date IS NULL AND c.archived_date IS NULL
            ORDER BY u.rowid DESC LIMIT 100;
            """)
        defer { sqlite3_finalize(statement) }
        try bindText(statement, 1, accountID)
        var uses: [RecentCredentialUse] = []
        while true {
            switch sqlite3_step(statement) {
            case SQLITE_ROW:
                if let id = textColumn(statement, 0), let context = textColumn(statement, 1) {
                    uses.append(RecentCredentialUse(cipherID: id, context: context))
                }
            case SQLITE_DONE: return uses
            default: throw VaultStoreError.stepFailed(lastErrorMessage())
            }
        }
    }

    package func encryptedGenerationHistory(accountID: String) throws -> [String] {
        let statement = try prepare("SELECT payload FROM generator_history WHERE account_id=?1 ORDER BY rowid DESC;")
        defer { sqlite3_finalize(statement) }
        try bindText(statement, 1, accountID)
        var payloads: [String] = []
        while true {
            switch sqlite3_step(statement) {
            case SQLITE_ROW:
                guard let value = textColumn(statement, 0) else { throw VaultStoreError.stepFailed("Missing generation") }
                payloads.append(value)
            case SQLITE_DONE: return payloads
            default: throw VaultStoreError.stepFailed(lastErrorMessage())
            }
        }
    }

    package func insertGeneration(_ payload: String, id: UUID, accountID: String, limit: Int) throws {
        try transaction {
            let insert = try prepare("INSERT OR IGNORE INTO generator_history (account_id, id, payload) VALUES (?1, ?2, ?3);")
            defer { sqlite3_finalize(insert) }
            try bindText(insert, 1, accountID)
            try bindText(insert, 2, id.uuidString)
            try bindText(insert, 3, payload)
            try step(insert)
            let trim = try prepare("""
                DELETE FROM generator_history WHERE account_id=?1 AND rowid NOT IN
                    (SELECT rowid FROM generator_history WHERE account_id=?1 ORDER BY rowid DESC LIMIT ?2);
                """)
            defer { sqlite3_finalize(trim) }
            try bindText(trim, 1, accountID)
            sqlite3_bind_int64(trim, 2, Int64(limit))
            try step(trim)
        }
    }

    package func clearGenerationHistory(accountID: String) throws {
        let statement = try prepare("DELETE FROM generator_history WHERE account_id=?1;")
        defer { sqlite3_finalize(statement) }
        try bindText(statement, 1, accountID)
        try step(statement)
    }

    package func sendCacheGeneration(accountID: String) throws -> Int64 {
        let statement = try prepare("SELECT generation FROM send_cache_state WHERE account_id=?1;")
        defer { sqlite3_finalize(statement) }
        try bindText(statement, 1, accountID)
        switch sqlite3_step(statement) {
        case SQLITE_ROW: return sqlite3_column_int64(statement, 0)
        case SQLITE_DONE: return 0
        default: throw VaultStoreError.stepFailed(lastErrorMessage())
        }
    }

    private func advanceSendCache(accountID: String, complete: Bool?) throws {
        let statement = try prepare("""
        INSERT INTO send_cache_state (account_id, generation, is_complete) VALUES (?1,1,COALESCE(?2,0))
        ON CONFLICT(account_id) DO UPDATE SET generation=generation+1, is_complete=COALESCE(?2,is_complete);
        """)
        defer { sqlite3_finalize(statement) }
        try bindText(statement, 1, accountID)
        try bindOptionalInt(statement, 2, complete.map { $0 ? 1 : 0 })
        try step(statement)
    }

    private func removeCachedSends(accountID: String) throws {
        let statement = try prepare("DELETE FROM send WHERE account_id=?1;")
        defer { sqlite3_finalize(statement) }
        try bindText(statement, 1, accountID)
        try step(statement)
    }

    package func clearSendCache(accountID: String) throws {
        try transaction {
            try removeCachedSends(accountID: accountID)
            let revoke = try prepare("""
            INSERT INTO send_cache_state (account_id, generation, is_complete) SELECT id,1,0 FROM account WHERE id=?1
            ON CONFLICT(account_id) DO UPDATE SET generation=generation+1, is_complete=0;
            """)
            defer { sqlite3_finalize(revoke) }
            try bindText(revoke, 1, accountID)
            try step(revoke)
        }
    }

    @discardableResult
    package func cacheSends(_ sends: [SendResponse], accountID: String, update: SendCacheUpdate,
                            ifUnchangedSince generation: Int64? = nil) throws -> Int64? {
        let encoder = JSONEncoder()
        var applied: Int64?
        try transaction {
            let previous = try sendCacheGeneration(accountID: accountID)
            if let generation, generation != previous { return }
            if update == .completeListing { try removeCachedSends(accountID: accountID) }
            let insert = try prepare("""
            INSERT INTO send (id, account_id, enc_blob) VALUES (?1,?2,?3)
            ON CONFLICT(account_id,id) DO UPDATE SET enc_blob=excluded.enc_blob;
            """)
            defer { sqlite3_finalize(insert) }
            for send in sends {
                let blob = String(decoding: try encoder.encode(send), as: UTF8.self)
                try bindText(insert, 1, send.id)
                try bindText(insert, 2, accountID)
                try bindText(insert, 3, blob)
                try step(insert)
                sqlite3_reset(insert)
            }
            try advanceSendCache(accountID: accountID, complete: update == .mutation ? nil : update == .completeListing)
            applied = previous + 1
        }
        return applied
    }

    package func completeCachedSends(accountID: String, ifUnchangedSince generation: Int64? = nil) throws -> [SendResponse]? {
        let statement = try prepare("""
        SELECT send.id, send.enc_blob FROM send_cache_state AS state LEFT JOIN send ON send.account_id=state.account_id
        WHERE state.account_id=?1 AND state.is_complete=1 AND (?2 IS NULL OR state.generation=?2);
        """)
        defer { sqlite3_finalize(statement) }
        try bindText(statement, 1, accountID)
        if let generation { sqlite3_bind_int64(statement, 2, generation) }
        let decoder = JSONDecoder()
        var complete = false
        var records: [SendResponse] = []
        while true {
            switch sqlite3_step(statement) {
            case SQLITE_ROW:
                complete = true
                guard sqlite3_column_type(statement, 0) != SQLITE_NULL else { continue }
                guard let blob = textColumn(statement, 1) else { throw VaultStoreError.stepFailed("Missing cached Send payload") }
                records.append(try decoder.decode(SendResponse.self, from: Data(blob.utf8)))
            case SQLITE_DONE: return complete ? records : nil
            default: throw VaultStoreError.stepFailed(lastErrorMessage())
            }
        }
    }

    public func evictSend(id: String, accountID: String) throws {
        try transaction {
            let statement = try prepare("DELETE FROM send WHERE id=?1 AND account_id=?2;")
            defer { sqlite3_finalize(statement) }
            try bindText(statement, 1, id)
            try bindText(statement, 2, accountID)
            try step(statement)
            try advanceSendCache(accountID: accountID, complete: nil)
        }
    }

    // MARK: - Sync state

    public func setSyncState(_ s: SyncStateRow) throws {
        let sql = """
        INSERT INTO sync_state (account_id, last_account_revision, last_full_sync_at)
        VALUES (?1,?2,?3)
        ON CONFLICT(account_id) DO UPDATE SET
          last_account_revision=excluded.last_account_revision,
          last_full_sync_at=excluded.last_full_sync_at;
        """
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, s.accountID)
        try bindText(stmt, 2, s.lastAccountRevision)
        try bindText(stmt, 3, s.lastFullSyncAt)
        try step(stmt)
    }

    public func syncState(accountID: String) throws -> SyncStateRow? {
        let sql = "SELECT account_id, last_account_revision, last_full_sync_at FROM sync_state WHERE account_id=?1;"
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, accountID)
        let rc = sqlite3_step(stmt)
        if rc == SQLITE_DONE { return nil }
        guard rc == SQLITE_ROW else { throw VaultStoreError.stepFailed(lastErrorMessage()) }
        return SyncStateRow(
            accountID: textColumn(stmt, 0) ?? "",
            lastAccountRevision: textColumn(stmt, 1),
            lastFullSyncAt: textColumn(stmt, 2)
        )
    }

    // MARK: - Outbox

    @discardableResult
    public func enqueueOutbox(_ op: OutboxDraft) throws -> Int64 {
        try insertOutboxInCurrentTransaction(op)
    }

    private func insertOutboxInCurrentTransaction(_ op: OutboxDraft) throws -> Int64 {
        let sql = """
        INSERT INTO outbox
          (account_id, op_type, entity_type, entity_id, payload_json, last_known_revision_date, issue)
        VALUES (?1,?2,?3,?4,?5,?6,?7);
        """
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, op.accountID)
        try bindText(stmt, 2, op.opType)
        try bindText(stmt, 3, op.entityType)
        try bindText(stmt, 4, op.entityID)
        try bindText(stmt, 5, op.payloadJSON)
        try bindText(stmt, 6, op.lastKnownRevisionDate)
        try bindText(stmt, 7, op.issue?.rawValue)
        try step(stmt)
        return sqlite3_last_insert_rowid(db)
    }

    package func hasUnblockedOutbox(accountID: String) throws -> Bool {
        let stmt = try prepare("""
        SELECT 1 FROM outbox WHERE account_id=?1 AND issue IS NULL LIMIT 1;
        """)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, accountID)
        switch sqlite3_step(stmt) {
        case SQLITE_ROW: return true
        case SQLITE_DONE: return false
        default: throw VaultStoreError.stepFailed(lastErrorMessage())
        }
    }

    /// Whether an entity already has durable work waiting. Repository mutations use this
    /// to append/coalesce locally instead of issuing PUT/DELETE against a create placeholder.
    public func hasPendingOutbox(
        accountID: String,
        entityType: String,
        entityID: String
    ) throws -> Bool {
        let stmt = try prepare("""
        SELECT 1 FROM outbox
        WHERE account_id=?1 AND entity_type=?2 AND entity_id=?3 LIMIT 1;
        """)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, accountID)
        try bindText(stmt, 2, entityType)
        try bindText(stmt, 3, entityID)
        switch sqlite3_step(stmt) {
        case SQLITE_ROW: return true
        case SQLITE_DONE: return false
        default: throw VaultStoreError.stepFailed(lastErrorMessage())
        }
    }

    /// Atomically persist an offline cipher mutation and its optimistic local result.
    /// Existing rows for the same entity are coalesced while the transaction is private:
    /// create+update replaces the create payload, create+delete cancels both, repeated updates
    /// retain the original server revision, and update+delete becomes one delete.
    public func persistOfflineCipherMutation(
        operation: OutboxDraft,
        localCipher: CipherRow?
    ) throws {
        let hasLocalCipher = localCipher != nil
        guard operation.entityType == "cipher",
              operation.opType == "create"
                || operation.opType == "update"
                || operation.opType == "delete",
              ((operation.opType == "delete" && !hasLocalCipher)
                || (operation.opType != "delete" && hasLocalCipher)),
              localCipher == nil
                || (localCipher?.accountID == operation.accountID
                    && localCipher?.id == operation.entityID) else {
            throw VaultStoreError.stepFailed("offline cipher mutation mismatch")
        }

        try transaction {
            let pendingReceipt = try prepare("""
            SELECT 1 FROM passkey_import_receipt AS r
            JOIN outbox AS o ON o.id=r.outbox_id
            WHERE r.account_id=?1 AND r.completed=0
              AND o.entity_type=?2 AND o.entity_id=?3
            LIMIT 1;
            """)
            defer { sqlite3_finalize(pendingReceipt) }
            try bindText(pendingReceipt, 1, operation.accountID)
            try bindText(pendingReceipt, 2, operation.entityType)
            try bindText(pendingReceipt, 3, operation.entityID)
            let receiptResult = sqlite3_step(pendingReceipt)
            guard receiptResult != SQLITE_ROW else {
                throw VaultStoreError.stepFailed(
                    "pending passkey import must recover before another mutation"
                )
            }
            guard receiptResult == SQLITE_DONE else {
                throw VaultStoreError.stepFailed(lastErrorMessage())
            }

            if operation.opType == "create" {
                let clearAlias = try prepare("""
                DELETE FROM entity_id_alias WHERE account_id=?1 AND local_id=?2;
                """)
                defer { sqlite3_finalize(clearAlias) }
                try bindText(clearAlias, 1, operation.accountID)
                try bindText(clearAlias, 2, operation.entityID)
                try step(clearAlias)
            }
            _ = try insertOutboxInCurrentTransaction(operation)
            if let localCipher {
                try upsertCiphersInCurrentTransaction([localCipher])
            } else {
                let remove = try prepare(
                    "DELETE FROM cipher WHERE account_id=?1 AND id=?2;"
                )
                defer { sqlite3_finalize(remove) }
                try bindText(remove, 1, operation.accountID)
                try bindText(remove, 2, operation.entityID)
                try step(remove)
            }
            try normalizeOutboxEntityInCurrentTransaction(
                accountID: operation.accountID,
                entityType: operation.entityType,
                entityID: operation.entityID
            )
        }
    }

    private struct OutboxEntityKey: Hashable {
        let entityType: String
        let entityID: String
    }

    /// Validates legacy/pre-fix queues before network work becomes visible to SyncEngine.
    public func outboxForFlush(accountID: String) throws -> [OutboxRow] {
        let rows = try outbox(accountID: accountID)
        let grouped = Dictionary(grouping: rows) {
            OutboxEntityKey(entityType: $0.entityType, entityID: $0.entityID)
        }
        for (key, group) in grouped where group.count > 1 {
            let linked = try prepare("""
            SELECT 1 FROM passkey_import_receipt AS r
            JOIN outbox AS o ON o.id=r.outbox_id
            WHERE r.account_id=?1 AND o.entity_type=?2 AND o.entity_id=?3
            LIMIT 1;
            """)
            defer { sqlite3_finalize(linked) }
            try bindText(linked, 1, accountID)
            try bindText(linked, 2, key.entityType)
            try bindText(linked, 3, key.entityID)
            let linkResult = sqlite3_step(linked)
            if linkResult == SQLITE_ROW {
                // A pre-fix, partially imported passkey cannot be losslessly merged from
                // encrypted payloads here. Fail closed and let the drainer/manual recovery
                // resolve it instead of silently dropping either the passkey or later edit.
                throw VaultStoreError.stepFailed(
                    "ambiguous receipt-linked outbox sequence requires recovery"
                )
            }
            guard linkResult == SQLITE_DONE else {
                throw VaultStoreError.stepFailed(lastErrorMessage())
            }
        }
        return rows
    }

    private func outboxRows(accountID: String, entityType: String, entityID: String) throws -> [OutboxRow] {
        let stmt = try prepare("""
        SELECT id, account_id, op_type, entity_type, entity_id, payload_json,
               last_known_revision_date, issue
        FROM outbox
        WHERE account_id=?1 AND entity_type=?2 AND entity_id=?3
        ORDER BY id ASC;
        """)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, accountID)
        try bindText(stmt, 2, entityType)
        try bindText(stmt, 3, entityID)
        return try collectOutbox(stmt)
    }

    private func normalizeOutboxEntityInCurrentTransaction(
        accountID: String,
        entityType: String,
        entityID: String
    ) throws {
        let rows = try outboxRows(accountID: accountID, entityType: entityType, entityID: entityID)
        guard let first = rows.first else { return }
        let firstID = first.id
        guard rows.count == 1 || rows.allSatisfy({ $0.issue == nil }) else {
            throw VaultStoreError.stepFailed("resolve the pending outbox issue before editing")
        }
        guard rows.allSatisfy({
            $0.opType == "create" || $0.opType == "update" || $0.opType == "delete"
        }) else {
            throw VaultStoreError.stepFailed("unknown outbox operation during coalescing")
        }

        let createRows = rows.filter { $0.opType == "create" }
        if !createRows.isEmpty {
            guard first.opType == "create", createRows.count == 1 else {
                throw VaultStoreError.stepFailed("ambiguous create sequence in outbox")
            }
            if rows.contains(where: { $0.opType == "delete" }) {
                try deleteOutboxEntityRowsInCurrentTransaction(
                    accountID: accountID,
                    entityType: entityType,
                    entityID: entityID,
                    keepingID: nil
                )
                if entityType == "cipher" {
                    let remove = try prepare(
                        "DELETE FROM cipher WHERE account_id=?1 AND id=?2;"
                    )
                    defer { sqlite3_finalize(remove) }
                    try bindText(remove, 1, accountID)
                    try bindText(remove, 2, entityID)
                    try step(remove)
                }
                return
            }
            let latest = rows[rows.count - 1]
            try updateOutboxRowInCurrentTransaction(
                id: firstID,
                accountID: accountID,
                opType: "create",
                payloadJSON: latest.payloadJSON,
                lastKnownRevisionDate: nil
            )
        } else if let deletion = rows.last(where: { $0.opType == "delete" }) {
            try updateOutboxRowInCurrentTransaction(
                id: firstID,
                accountID: accountID,
                opType: "delete",
                payloadJSON: deletion.payloadJSON,
                lastKnownRevisionDate: nil
            )
        } else if let latest = rows.last {
            try updateOutboxRowInCurrentTransaction(
                id: firstID,
                accountID: accountID,
                opType: "update",
                payloadJSON: latest.payloadJSON,
                lastKnownRevisionDate: first.lastKnownRevisionDate
            )
        }

        try deleteOutboxEntityRowsInCurrentTransaction(
            accountID: accountID,
            entityType: entityType,
            entityID: entityID,
            keepingID: firstID
        )
    }

    private func updateOutboxRowInCurrentTransaction(
        id: Int64,
        accountID: String,
        opType: String,
        payloadJSON: String,
        lastKnownRevisionDate: String?
    ) throws {
        let stmt = try prepare("""
        UPDATE outbox SET op_type=?1, payload_json=?2, last_known_revision_date=?3
        WHERE id=?4 AND account_id=?5;
        """)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, opType)
        try bindText(stmt, 2, payloadJSON)
        try bindText(stmt, 3, lastKnownRevisionDate)
        try bindInt(stmt, 4, id)
        try bindText(stmt, 5, accountID)
        try step(stmt)
    }

    private func deleteOutboxEntityRowsInCurrentTransaction(
        accountID: String,
        entityType: String,
        entityID: String,
        keepingID: Int64?
    ) throws {
        let sql: String
        if keepingID == nil {
            sql = """
            DELETE FROM outbox
            WHERE account_id=?1 AND entity_type=?2 AND entity_id=?3;
            """
        } else {
            sql = """
            DELETE FROM outbox
            WHERE account_id=?1 AND entity_type=?2 AND entity_id=?3 AND id<>?4;
            """
        }
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, accountID)
        try bindText(stmt, 2, entityType)
        try bindText(stmt, 3, entityID)
        if let keepingID { try bindInt(stmt, 4, keepingID) }
        try step(stmt)
    }

    /// Package-only diagnostic/migration view. Production callers must use the
    /// account-scoped overload below.
    package func outbox() throws -> [OutboxRow] {
        let sql = """
        SELECT id, account_id, op_type, entity_type, entity_id, payload_json,
               last_known_revision_date, issue
        FROM outbox ORDER BY id ASC;
        """
        return try collectOutbox(sql)
    }

    /// Pending writes for one authenticated account only. Production sync paths must
    /// always use this scoped query so another account's rows can never be sent with
    /// the current account's bearer token.
    public func outbox(accountID: String) throws -> [OutboxRow] {
        let sql = """
        SELECT id, account_id, op_type, entity_type, entity_id, payload_json,
               last_known_revision_date, issue
        FROM outbox WHERE account_id=?1 ORDER BY id ASC;
        """
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, accountID)
        return try collectOutbox(stmt)
    }

    private func collectOutbox(_ sql: String) throws -> [OutboxRow] {
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        return try collectOutbox(stmt)
    }

    private func collectOutbox(_ stmt: OpaquePointer) throws -> [OutboxRow] {
        var rows: [OutboxRow] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_DONE { break }
            guard rc == SQLITE_ROW else { throw VaultStoreError.stepFailed(lastErrorMessage()) }
            let rawIssue = textColumn(stmt, 7)
            let issue = rawIssue.flatMap(OutboxRow.Issue.init(rawValue:))
            guard rawIssue == nil || issue != nil else {
                throw VaultStoreError.stepFailed("unknown outbox issue")
            }
            rows.append(OutboxRow(
                id: sqlite3_column_int64(stmt, 0),
                accountID: textColumn(stmt, 1) ?? "",
                opType: textColumn(stmt, 2) ?? "",
                entityType: textColumn(stmt, 3) ?? "",
                entityID: textColumn(stmt, 4) ?? "",
                payloadJSON: textColumn(stmt, 5) ?? "",
                lastKnownRevisionDate: textColumn(stmt, 6),
                issue: issue
            ))
        }
        return rows
    }

    /// Package-only test/migration seam; production clear operations require accountID.
    package func clearOutbox(id: Int64) throws {
        let stmt = try prepare("DELETE FROM outbox WHERE id=?1;")
        defer { sqlite3_finalize(stmt) }
        try bindInt(stmt, 1, id)
        try step(stmt)
        if sqlite3_changes(db) == 0 { throw VaultStoreError.notFound }
    }

    public func clearOutbox(id: Int64, accountID: String) throws {
        try deleteOutboxInCurrentTransaction(id: id, accountID: accountID)
        if sqlite3_changes(db) == 0 { throw VaultStoreError.notFound }
    }

    private func deleteOutboxInCurrentTransaction(id: Int64, accountID: String) throws {
        let stmt = try prepare("DELETE FROM outbox WHERE id=?1 AND account_id=?2;")
        defer { sqlite3_finalize(stmt) }
        try bindInt(stmt, 1, id)
        try bindText(stmt, 2, accountID)
        try step(stmt)
    }

    package func parkOutboxForChangedAccountKey(accountID: String) throws {
        let statement = try prepare("UPDATE outbox SET issue = ?1 WHERE account_id = ?2;")
        defer { sqlite3_finalize(statement) }
        try bindText(statement, 1, OutboxRow.Issue.accountKeyChanged.rawValue)
        try bindText(statement, 2, accountID)
        try step(statement)
    }

    public func setOutboxIssue(id: Int64, accountID: String, issue: OutboxRow.Issue?) throws {
        let stmt = try prepare("UPDATE outbox SET issue=?3 WHERE id=?1 AND account_id=?2;")
        defer { sqlite3_finalize(stmt) }
        try bindInt(stmt, 1, id)
        try bindText(stmt, 2, accountID)
        try bindText(stmt, 3, issue?.rawValue)
        try step(stmt)
        if sqlite3_changes(db) == 0 { throw VaultStoreError.notFound }
    }

    package func setOutboxIssue(expected: OutboxRow, issue: OutboxRow.Issue?) throws -> Bool {
        let stmt = try prepare("""
        UPDATE outbox SET issue=?9
        WHERE id=?1 AND account_id=?2 AND op_type=?3 AND entity_type=?4
          AND entity_id=?5 AND payload_json=?6 AND last_known_revision_date IS ?7 AND issue IS ?8;
        """)
        defer { sqlite3_finalize(stmt) }
        try bindInt(stmt, 1, expected.id)
        try bindText(stmt, 2, expected.accountID)
        try bindText(stmt, 3, expected.opType)
        try bindText(stmt, 4, expected.entityType)
        try bindText(stmt, 5, expected.entityID)
        try bindText(stmt, 6, expected.payloadJSON)
        try bindText(stmt, 7, expected.lastKnownRevisionDate)
        try bindText(stmt, 8, expected.issue?.rawValue)
        try bindText(stmt, 9, issue?.rawValue)
        try step(stmt)
        return sqlite3_changes(db) == 1
    }

    public func resolveCipherOutbox(
        expected: OutboxRow,
        serverCipher: CipherRow?,
        copy: CipherRow? = nil,
        copyOperation: OutboxDraft? = nil
    ) throws {
        let operationID = expected.id
        guard expected.entityType == "cipher",
              ["create", "update", "delete"].contains(expected.opType),
              (copy == nil) == (copyOperation == nil),
              serverCipher == nil || (serverCipher?.id == expected.entityID
                  && serverCipher?.accountID == expected.accountID) else {
            throw VaultStoreError.stepFailed("outbox resolution mismatch")
        }

        try transaction {
            let accountID = expected.accountID
            let rows = try outboxRows(accountID: accountID, entityType: "cipher", entityID: expected.entityID)
            guard rows.contains(expected) else { throw VaultStoreError.notFound }
            guard rows.count == 1 else {
                throw VaultStoreError.stepFailed("ambiguous outbox resolution")
            }

            let newOutboxID: Int64?
            if let copy, let copyOperation {
                guard copy.id != expected.entityID, copy.accountID == accountID,
                      copyOperation.accountID == accountID,
                      copyOperation.opType == "create", copyOperation.entityType == "cipher",
                      copyOperation.entityID == copy.id, copyOperation.lastKnownRevisionDate == nil,
                      copyOperation.issue == nil,
                      try cipher(id: copy.id, accountID: accountID) == nil,
                      try resolveCipherID(copy.id, accountID: accountID) == copy.id,
                      try !hasPendingOutbox(accountID: accountID, entityType: "cipher", entityID: copy.id) else {
                    throw VaultStoreError.stepFailed("outbox copy does not use a new cipher id")
                }
                try upsertCiphersInCurrentTransaction([copy])
                newOutboxID = try insertOutboxInCurrentTransaction(copyOperation)
            } else {
                newOutboxID = nil
            }

            if let serverCipher {
                try upsertCiphersInCurrentTransaction([serverCipher])
            } else {
                do { try deleteCipher(id: expected.entityID, accountID: accountID) }
                catch VaultStoreError.notFound {}
            }

            let receipt = try prepare("""
            UPDATE passkey_import_receipt SET completed=1, outbox_id=?3
            WHERE outbox_id=?1 AND account_id=?2;
            """)
            defer { sqlite3_finalize(receipt) }
            try bindInt(receipt, 1, operationID)
            try bindText(receipt, 2, accountID)
            if let newOutboxID { try bindInt(receipt, 3, newOutboxID) }
            else if sqlite3_bind_null(receipt, 3) != SQLITE_OK { throw VaultStoreError.stepFailed(lastErrorMessage()) }
            try step(receipt)
            try deleteOutboxInCurrentTransaction(id: operationID, accountID: accountID)
        }
    }

    /// Atomically reconciles a successful create/update response with its queued write.
    ///
    /// A passkey handoff receipt may still be pending when `SyncEngine` wins the race to
    /// send its linked outbox row. Completing that receipt before deleting the outbox is
    /// load-bearing: the foreign key clears `outbox_id` on delete, and a pending receipt
    /// with a NULL link would otherwise enqueue the same server create again on replay.
    /// The local placeholder replacement is part of the same transaction so a drainer
    /// that observed stale receipt state cannot resurrect the placeholder afterwards.
    public func finalizeOutboxWrite(
        id: Int64,
        accountID: String,
        localEntityID: String,
        serverCipher: CipherRow
    ) throws {
        guard serverCipher.accountID == accountID else {
            throw VaultStoreError.stepFailed("outbox result account mismatch")
        }

        try transaction {
            let queued = try prepare("""
            SELECT op_type, entity_type, entity_id
            FROM outbox WHERE id=?1 AND account_id=?2;
            """)
            defer { sqlite3_finalize(queued) }
            try bindInt(queued, 1, id)
            try bindText(queued, 2, accountID)
            guard sqlite3_step(queued) == SQLITE_ROW else {
                throw VaultStoreError.notFound
            }
            let opType = textColumn(queued, 0)
            guard textColumn(queued, 1) == "cipher",
                  textColumn(queued, 2) == localEntityID,
                  opType == "create" || opType == "update" else {
                throw VaultStoreError.stepFailed("outbox result does not match queued write")
            }
            if serverCipher.id != localEntityID {
                guard opType == "create",
                      try !hasPendingOutbox(accountID: accountID, entityType: "cipher", entityID: serverCipher.id) else {
                    throw VaultStoreError.stepFailed("outbox result would replace other pending work")
                }
            }

            let later = try prepare("""
            SELECT 1 FROM outbox
            WHERE account_id=?1 AND entity_type='cipher' AND entity_id=?2 AND id<>?3
            LIMIT 1;
            """)
            defer { sqlite3_finalize(later) }
            try bindText(later, 1, accountID)
            try bindText(later, 2, localEntityID)
            try bindInt(later, 3, id)
            let hasLaterMutation: Bool
            switch sqlite3_step(later) {
            case SQLITE_ROW: hasLaterMutation = true
            case SQLITE_DONE: hasLaterMutation = false
            default: throw VaultStoreError.stepFailed(lastErrorMessage())
            }

            let rowToPersist: CipherRow
            if hasLaterMutation,
               let optimistic = try cipher(id: localEntityID, accountID: accountID) {
                // Preserve the latest local payload while advancing its server concurrency
                // base. The following queued mutation will send that payload using the
                // server response's real id/revision.
                rowToPersist = CipherRow(
                    id: serverCipher.id,
                    accountID: accountID,
                    type: optimistic.type,
                    folderID: optimistic.folderID,
                    organizationID: optimistic.organizationID,
                    favorite: optimistic.favorite,
                    reprompt: optimistic.reprompt,
                    edit: optimistic.edit,
                    viewPassword: optimistic.viewPassword,
                    revisionDate: serverCipher.revisionDate,
                    creationDate: serverCipher.creationDate,
                    deletedDate: optimistic.deletedDate,
                    archivedDate: optimistic.archivedDate,
                    encName: optimistic.encName,
                    encNotes: optimistic.encNotes,
                    encBlob: optimistic.encBlob,
                    encCipherKey: optimistic.encCipherKey
                )
            } else {
                rowToPersist = serverCipher
            }

            try upsertCiphersInCurrentTransaction([rowToPersist])
            if serverCipher.id != localEntityID {
                let alias = try prepare("""
                INSERT INTO entity_id_alias (account_id, local_id, server_id)
                VALUES (?1,?2,?3)
                ON CONFLICT(account_id, local_id) DO UPDATE SET
                  server_id=excluded.server_id, created_at=CURRENT_TIMESTAMP;
                """)
                defer { sqlite3_finalize(alias) }
                try bindText(alias, 1, accountID)
                try bindText(alias, 2, localEntityID)
                try bindText(alias, 3, serverCipher.id)
                try step(alias)

                let usages = try prepare("UPDATE OR IGNORE recent_use SET cipher_id=?1 WHERE account_id=?2 AND cipher_id=?3;")
                defer { sqlite3_finalize(usages) }
                try bindText(usages, 1, serverCipher.id)
                try bindText(usages, 2, accountID)
                try bindText(usages, 3, localEntityID)
                try step(usages)

                let removePlaceholder = try prepare(
                    "DELETE FROM cipher WHERE id=?1 AND account_id=?2;"
                )
                defer { sqlite3_finalize(removePlaceholder) }
                try bindText(removePlaceholder, 1, localEntityID)
                try bindText(removePlaceholder, 2, accountID)
                try step(removePlaceholder)
            }
            // A pre-fix queue may contain operations after a create/update. Remap them
            // atomically to the server id and revision, then SyncEngine reloads the queue
            // before issuing the next request.
            let remap = try prepare("""
            UPDATE outbox
            SET entity_id=?1,
                last_known_revision_date=CASE
                    WHEN op_type='update' THEN ?2
                    ELSE last_known_revision_date
                END
            WHERE account_id=?3 AND entity_type='cipher' AND entity_id=?4 AND id<>?5;
            """)
            defer { sqlite3_finalize(remap) }
            try bindText(remap, 1, serverCipher.id)
            try bindText(remap, 2, serverCipher.revisionDate)
            try bindText(remap, 3, accountID)
            try bindText(remap, 4, localEntityID)
            try bindInt(remap, 5, id)
            try step(remap)

            let completeReceipt = try prepare("""
            UPDATE passkey_import_receipt SET completed=1
            WHERE outbox_id=?1 AND account_id=?2;
            """)
            defer { sqlite3_finalize(completeReceipt) }
            try bindInt(completeReceipt, 1, id)
            try bindText(completeReceipt, 2, accountID)
            try step(completeReceipt)

            let clear = try prepare("DELETE FROM outbox WHERE id=?1 AND account_id=?2;")
            defer { sqlite3_finalize(clear) }
            try bindInt(clear, 1, id)
            try bindText(clear, 2, accountID)
            try step(clear)
        }
    }

    // MARK: - Passkey import receipts

    public func isPasskeyImportCompleted(id: String, accountID: String) throws -> Bool {
        let stmt = try prepare(
            "SELECT completed FROM passkey_import_receipt WHERE id=?1 AND account_id=?2;"
        )
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, id)
        try bindText(stmt, 2, accountID)
        let rc = sqlite3_step(stmt)
        if rc == SQLITE_DONE { return false }
        guard rc == SQLITE_ROW else { throw VaultStoreError.stepFailed(lastErrorMessage()) }
        return sqlite3_column_int64(stmt, 0) != 0
    }

    /// Package-visible seam used to reconstruct an interrupted pre-fix import in tests.
    /// Production imports use the overload that also persists `localCipher` atomically.
    @discardableResult
    package func enqueueOutboxForPasskeyImport(
        receiptID: String,
        accountID: String,
        operation: OutboxDraft
    ) throws -> Bool {
        guard operation.accountID == accountID else {
            throw VaultStoreError.stepFailed("passkey import outbox account mismatch")
        }
        var shouldContinue = false
        try transaction {
            shouldContinue = try ensurePasskeyImportOutbox(
                receiptID: receiptID,
                accountID: accountID,
                operation: operation,
                coalesceExistingEntity: false
            )
        }
        return shouldContinue
    }

    /// Crash-safe passkey-import commit. The receipt, unique linked outbox write,
    /// optimistic local row, and completion bit become visible together. A replay that
    /// raced with successful outbox finalization returns `false` and cannot recreate the
    /// local placeholder or enqueue a second create.
    @discardableResult
    public func enqueueOutboxForPasskeyImport(
        receiptID: String,
        accountID: String,
        operation: OutboxDraft,
        localCipher: CipherRow
    ) throws -> Bool {
        guard operation.accountID == accountID,
              localCipher.accountID == accountID,
              localCipher.id == operation.entityID else {
            throw VaultStoreError.stepFailed("passkey import persistence mismatch")
        }

        var shouldContinue = false
        try transaction {
            shouldContinue = try ensurePasskeyImportOutbox(
                receiptID: receiptID,
                accountID: accountID,
                operation: operation,
                coalesceExistingEntity: true
            )
            guard shouldContinue else { return }

            try upsertCiphersInCurrentTransaction([localCipher])
            let complete = try prepare("""
            UPDATE passkey_import_receipt SET completed=1
            WHERE id=?1 AND account_id=?2;
            """)
            defer { sqlite3_finalize(complete) }
            try bindText(complete, 1, receiptID)
            try bindText(complete, 2, accountID)
            try step(complete)
        }
        return shouldContinue
    }

    /// Ensures the receipt and its single outbox link while already inside a transaction.
    /// Existing links are validated against the stable account/op/entity tuple; payload
    /// ciphertext is intentionally not compared because a replay re-encrypts with a new IV.
    private func ensurePasskeyImportOutbox(
        receiptID: String,
        accountID: String,
        operation: OutboxDraft,
        coalesceExistingEntity: Bool
    ) throws -> Bool {
        let inserted: Bool
        do {
            let insertReceipt = try prepare("""
            INSERT INTO passkey_import_receipt (id, account_id, completed)
            VALUES (?1, ?2, 0) ON CONFLICT(account_id, id) DO NOTHING RETURNING id;
            """)
            defer { sqlite3_finalize(insertReceipt) }
            try bindText(insertReceipt, 1, receiptID)
            try bindText(insertReceipt, 2, accountID)
            switch sqlite3_step(insertReceipt) {
            case SQLITE_ROW: inserted = true
            case SQLITE_DONE: inserted = false
            default: throw VaultStoreError.stepFailed(lastErrorMessage())
            }
        }

        if !inserted {
            let receipt = try prepare("""
            SELECT outbox_id, completed
            FROM passkey_import_receipt WHERE id=?1 AND account_id=?2;
            """)
            defer { sqlite3_finalize(receipt) }
            try bindText(receipt, 1, receiptID)
            try bindText(receipt, 2, accountID)
            guard sqlite3_step(receipt) == SQLITE_ROW else {
                throw VaultStoreError.stepFailed("passkey import receipt account mismatch")
            }
            if sqlite3_column_int64(receipt, 1) != 0 { return false }

            if sqlite3_column_type(receipt, 0) != SQLITE_NULL {
                let outboxID = sqlite3_column_int64(receipt, 0)
                let linked = try prepare("""
                SELECT account_id, op_type, entity_type, entity_id, issue
                FROM outbox WHERE id=?1;
                """)
                defer { sqlite3_finalize(linked) }
                try bindInt(linked, 1, outboxID)
                guard sqlite3_step(linked) == SQLITE_ROW,
                      textColumn(linked, 0) == accountID else {
                    throw VaultStoreError.stepFailed("passkey import outbox link mismatch")
                }
                guard sqlite3_column_type(linked, 4) == SQLITE_NULL else {
                    throw VaultStoreError.stepFailed("resolve the pending outbox issue before importing a passkey")
                }
                let tupleMatches = textColumn(linked, 1) == operation.opType
                    && textColumn(linked, 2) == operation.entityType
                    && textColumn(linked, 3) == operation.entityID
                if !tupleMatches {
                    guard coalesceExistingEntity else {
                        throw VaultStoreError.stepFailed("passkey import outbox link mismatch")
                    }
                    let destinationRows = try outboxRows(accountID: accountID, entityType: operation.entityType,
                                                         entityID: operation.entityID)
                    guard destinationRows.allSatisfy({ $0.issue == nil }) else {
                        throw VaultStoreError.stepFailed("resolve the pending outbox issue before importing a passkey")
                    }
                    // Recover a pre-fix pending receipt whose selected target disappeared.
                    // The still-pending linked row is rewritten to the deterministic fallback
                    // create in the same transaction as its local row + completion bit.
                    let rewrite = try prepare("""
                    UPDATE outbox
                    SET op_type=?1, entity_type=?2, entity_id=?3,
                        payload_json=?4, last_known_revision_date=?5
                    WHERE id=?6 AND account_id=?7;
                    """)
                    defer { sqlite3_finalize(rewrite) }
                    try bindText(rewrite, 1, operation.opType)
                    try bindText(rewrite, 2, operation.entityType)
                    try bindText(rewrite, 3, operation.entityID)
                    try bindText(rewrite, 4, operation.payloadJSON)
                    try bindText(rewrite, 5, operation.lastKnownRevisionDate)
                    try bindInt(rewrite, 6, outboxID)
                    try bindText(rewrite, 7, accountID)
                    try step(rewrite)
                }
                return true
            }
        }

        if coalesceExistingEntity {
            let incompleteReceipt = try prepare("""
            SELECT 1 FROM passkey_import_receipt AS r
            JOIN outbox AS o ON o.id=r.outbox_id
            WHERE r.account_id=?1 AND r.completed=0
              AND o.entity_type=?2 AND o.entity_id=?3
            LIMIT 1;
            """)
            defer { sqlite3_finalize(incompleteReceipt) }
            try bindText(incompleteReceipt, 1, accountID)
            try bindText(incompleteReceipt, 2, operation.entityType)
            try bindText(incompleteReceipt, 3, operation.entityID)
            let incompleteResult = sqlite3_step(incompleteReceipt)
            guard incompleteResult != SQLITE_ROW else {
                throw VaultStoreError.stepFailed(
                    "older passkey import must recover before coalescing"
                )
            }
            guard incompleteResult == SQLITE_DONE else {
                throw VaultStoreError.stepFailed(lastErrorMessage())
            }

            let existing = try prepare("""
            SELECT 1 FROM outbox
            WHERE account_id=?1 AND entity_type=?2 AND entity_id=?3 LIMIT 1;
            """)
            defer { sqlite3_finalize(existing) }
            try bindText(existing, 1, accountID)
            try bindText(existing, 2, operation.entityType)
            try bindText(existing, 3, operation.entityID)
            let existingResult = sqlite3_step(existing)
            if existingResult == SQLITE_ROW {
                _ = try insertOutboxInCurrentTransaction(operation)
                try normalizeOutboxEntityInCurrentTransaction(
                    accountID: accountID,
                    entityType: operation.entityType,
                    entityID: operation.entityID
                )
                // This receipt is completed in the same transaction as the merged local
                // row below. It needs no unique outbox link; `completed=1` is sufficient
                // to make handoff replay a no-op while the retained entity row flushes.
                return true
            }
            guard existingResult == SQLITE_DONE else {
                throw VaultStoreError.stepFailed(lastErrorMessage())
            }
        }

        let outboxID = try insertOutboxInCurrentTransaction(operation)

        let link = try prepare("""
        UPDATE passkey_import_receipt SET outbox_id=?1
        WHERE id=?2 AND account_id=?3;
        """)
        defer { sqlite3_finalize(link) }
        try bindInt(link, 1, outboxID)
        try bindText(link, 2, receiptID)
        try bindText(link, 3, accountID)
        try step(link)
        return true
    }

    public func completePasskeyImport(id: String, accountID: String) throws {
        let stmt = try prepare("""
        INSERT INTO passkey_import_receipt (id, account_id, completed)
        VALUES (?1, ?2, 1)
        ON CONFLICT(account_id, id) DO UPDATE SET completed=1;
        """)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, 1, id)
        try bindText(stmt, 2, accountID)
        try step(stmt)
    }

    // MARK: - Low-level helpers

    private func prepare(_ sql: String) throws -> OpaquePointer {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            throw VaultStoreError.prepareFailed(lastErrorMessage())
        }
        return stmt
    }

    private func step(_ stmt: OpaquePointer) throws {
        let rc = sqlite3_step(stmt)
        guard rc == SQLITE_DONE || rc == SQLITE_ROW else {
            throw VaultStoreError.stepFailed(lastErrorMessage())
        }
    }

    private func transaction(_ body: () throws -> Void) throws {
        try VaultStore.exec(db, "BEGIN IMMEDIATE TRANSACTION;")
        do {
            try body()
            try VaultStore.exec(db, "COMMIT;")
        } catch {
            try? VaultStore.exec(db, "ROLLBACK;")
            throw error
        }
    }

    private func bindText(_ stmt: OpaquePointer, _ index: Int32, _ value: String?) throws {
        let status: Int32
        if let value {
            guard let length = Int32(exactly: value.utf8.count) else {
                throw VaultStoreError.stepFailed("Bound SQLite text value is too large")
            }
            status = sqlite3_bind_text(stmt, index, value, length, SQLITE_TRANSIENT)
        } else {
            status = sqlite3_bind_null(stmt, index)
        }
        guard status == SQLITE_OK else { throw VaultStoreError.stepFailed(lastErrorMessage()) }
    }

    private func bindInt(_ stmt: OpaquePointer, _ index: Int32, _ value: Int64) throws {
        guard sqlite3_bind_int64(stmt, index, value) == SQLITE_OK else {
            throw VaultStoreError.stepFailed(lastErrorMessage())
        }
    }

    private func bindOptionalInt(_ stmt: OpaquePointer, _ index: Int32, _ value: Int?) throws {
        let status: Int32 = if let value {
            sqlite3_bind_int64(stmt, index, Int64(value))
        } else {
            sqlite3_bind_null(stmt, index)
        }
        guard status == SQLITE_OK else { throw VaultStoreError.stepFailed(lastErrorMessage()) }
    }

    private func textColumn(_ stmt: OpaquePointer, _ index: Int32) -> String? {
        guard let c = sqlite3_column_text(stmt, index) else { return nil }
        return String(cString: c)
    }

    private func lastErrorMessage() -> String {
        guard let c = sqlite3_errmsg(db) else { return "unknown SQLite error" }
        return String(cString: c)
    }

    // MARK: - Static helpers (usable before `self.db` is assigned during init)

    private static func exec(_ db: OpaquePointer, _ sql: String) throws {
        var err: UnsafeMutablePointer<CChar>?
        if sqlite3_exec(db, sql, nil, nil, &err) != SQLITE_OK {
            let message = err.map { String(cString: $0) } ?? "unknown SQLite error"
            sqlite3_free(err)
            throw VaultStoreError.stepFailed(message)
        }
    }

    private static func scalarText(_ db: OpaquePointer, sql: String) throws -> String? {
        let statement = try prepare(db, sql: sql)
        defer { sqlite3_finalize(statement) }

        switch sqlite3_step(statement) {
        case SQLITE_ROW:
            guard let value = sqlite3_column_text(statement, 0) else { return nil }
            return String(cString: value)
        case SQLITE_DONE:
            return nil
        default:
            throw VaultStoreError.stepFailed(errorMessage(db))
        }
    }

    private static func scalarInt64(_ db: OpaquePointer, sql: String) throws -> Int64? {
        let statement = try prepare(db, sql: sql)
        defer { sqlite3_finalize(statement) }

        switch sqlite3_step(statement) {
        case SQLITE_ROW:
            return sqlite3_column_int64(statement, 0)
        case SQLITE_DONE:
            return nil
        default:
            throw VaultStoreError.stepFailed(errorMessage(db))
        }
    }

    private static func prepare(_ db: OpaquePointer, sql: String) throws -> OpaquePointer {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK,
              let statement else {
            throw VaultStoreError.prepareFailed(errorMessage(db))
        }
        return statement
    }

    private static func errorMessage(_ db: OpaquePointer) -> String {
        guard let message = sqlite3_errmsg(db) else { return "unknown SQLCipher error" }
        return String(cString: message)
    }

    private static func createSchema(_ db: OpaquePointer) throws {
        // enc_* columns are wire strings. Local queries and sync use metadata only.
        let schema = """
        CREATE TABLE IF NOT EXISTS account (
            id TEXT PRIMARY KEY,
            email TEXT,
            server_url TEXT,
            kdf_type INTEGER,
            kdf_iters INTEGER,
            revision_date TEXT,
            security_stamp TEXT,
            enc_user_key TEXT,
            enc_private_key TEXT
        );

        CREATE TABLE IF NOT EXISTS local_vault_session (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            session_id TEXT NOT NULL,
            refresh_token TEXT,
            biometric_envelope BLOB
        );

        CREATE TABLE IF NOT EXISTS local_vault_remembered_device (
            account_id TEXT PRIMARY KEY NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            token TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS cipher (
            id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            type INTEGER NOT NULL,
            folder_id TEXT,
            organization_id TEXT,
            favorite INTEGER NOT NULL DEFAULT 0,
            reprompt INTEGER NOT NULL DEFAULT 0,
            edit INTEGER NOT NULL DEFAULT 1,
            view_password INTEGER NOT NULL DEFAULT 1,
            revision_date TEXT NOT NULL,
            creation_date TEXT NOT NULL,
            deleted_date TEXT,
            enc_name TEXT,
            enc_notes TEXT,
            enc_blob TEXT,
            enc_cipher_key TEXT,
            archived_date TEXT,
            PRIMARY KEY(account_id, id),
            FOREIGN KEY(account_id) REFERENCES account(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS cipher_uri (
            id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            cipher_id TEXT NOT NULL,
            enc_uri TEXT,
            match_type INTEGER,
            PRIMARY KEY(account_id, id),
            FOREIGN KEY(account_id, cipher_id)
                REFERENCES cipher(account_id, id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS fido2_credential (
            id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            cipher_id TEXT NOT NULL,
            enc_blob TEXT,
            creation_date TEXT,
            PRIMARY KEY(account_id, id),
            FOREIGN KEY(account_id, cipher_id)
                REFERENCES cipher(account_id, id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS folder (
            id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            enc_name TEXT,
            revision_date TEXT NOT NULL,
            PRIMARY KEY(account_id, id),
            FOREIGN KEY(account_id) REFERENCES account(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS collection (
            id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            organization_id TEXT,
            enc_name TEXT,
            PRIMARY KEY(account_id, id),
            FOREIGN KEY(account_id) REFERENCES account(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS organization (
            id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            enc_org_key TEXT,
            name TEXT,
            PRIMARY KEY(account_id, id),
            FOREIGN KEY(account_id) REFERENCES account(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS send (
            id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            type INTEGER,
            enc_name TEXT,
            enc_blob TEXT,
            deletion_date TEXT,
            expiration_date TEXT,
            disabled INTEGER,
            max_access_count INTEGER,
            PRIMARY KEY(account_id, id),
            FOREIGN KEY(account_id) REFERENCES account(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS attachment (
            id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            cipher_id TEXT NOT NULL,
            enc_key TEXT,
            enc_file_name TEXT,
            file_size INTEGER,
            url TEXT,
            PRIMARY KEY(account_id, id),
            FOREIGN KEY(account_id, cipher_id)
                REFERENCES cipher(account_id, id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS generator_history (
            account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            id TEXT NOT NULL,
            payload TEXT NOT NULL,
            PRIMARY KEY (account_id, id)
        );

        CREATE TABLE IF NOT EXISTS sync_state (
            account_id TEXT PRIMARY KEY,
            last_account_revision TEXT,
            last_full_sync_at TEXT
        );

        CREATE TABLE IF NOT EXISTS entity_id_alias (
            account_id TEXT NOT NULL,
            local_id TEXT NOT NULL,
            server_id TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(account_id, local_id),
            FOREIGN KEY(account_id) REFERENCES account(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS outbox (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account_id TEXT NOT NULL,
            op_type TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            last_known_revision_date TEXT,
            issue TEXT,
            FOREIGN KEY(account_id) REFERENCES account(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS passkey_import_receipt (
            id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            outbox_id INTEGER,
            completed INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(account_id, id),
            UNIQUE(outbox_id),
            FOREIGN KEY(account_id) REFERENCES account(id) ON DELETE CASCADE,
            FOREIGN KEY(outbox_id) REFERENCES outbox(id) ON DELETE SET NULL
        );
        """
        try exec(db, schema)
        try exec(db, """
        CREATE INDEX IF NOT EXISTS idx_cipher_account ON cipher(account_id);
        CREATE INDEX IF NOT EXISTS idx_cipher_folder ON cipher(account_id, folder_id);
        CREATE INDEX IF NOT EXISTS idx_cipher_uri_cipher
            ON cipher_uri(account_id, cipher_id);
        CREATE INDEX IF NOT EXISTS idx_fido2_cipher
            ON fido2_credential(account_id, cipher_id);
        CREATE INDEX IF NOT EXISTS idx_folder_account ON folder(account_id);
        CREATE INDEX IF NOT EXISTS idx_attachment_cipher
            ON attachment(account_id, cipher_id);
        CREATE INDEX IF NOT EXISTS idx_outbox_account ON outbox(account_id, id);
        CREATE TABLE IF NOT EXISTS recent_use (
            account_id TEXT NOT NULL,
            cipher_id TEXT NOT NULL,
            context TEXT NOT NULL,
            UNIQUE(account_id, cipher_id, context),
            FOREIGN KEY(account_id, cipher_id) REFERENCES cipher(account_id, id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS send_cache_state (
            account_id TEXT NOT NULL PRIMARY KEY REFERENCES account(id) ON DELETE CASCADE,
            generation INTEGER NOT NULL,
            is_complete INTEGER NOT NULL CHECK(is_complete IN (0,1))
        );
        """)
        #if os(macOS)
        // SQLCipher protects this display-only index at rest. It never contains private keys.
        try exec(db, """
        CREATE TABLE IF NOT EXISTS ssh_agent_public_identity (
            account_id TEXT NOT NULL,
            cipher_id TEXT NOT NULL,
            name TEXT NOT NULL,
            public_key TEXT NOT NULL,
            PRIMARY KEY(account_id, cipher_id),
            FOREIGN KEY(account_id, cipher_id) REFERENCES cipher(account_id, id) ON DELETE CASCADE
        );
        CREATE TRIGGER IF NOT EXISTS ssh_agent_invalidate_cipher AFTER UPDATE ON cipher
        WHEN OLD.type=\(CipherType.sshKey.rawValue) AND (
            OLD.enc_blob IS NOT NEW.enc_blob OR OLD.enc_name IS NOT NEW.enc_name
            OR OLD.enc_cipher_key IS NOT NEW.enc_cipher_key OR OLD.revision_date IS NOT NEW.revision_date
            OR OLD.deleted_date IS NOT NEW.deleted_date OR OLD.archived_date IS NOT NEW.archived_date
            OR OLD.view_password IS NOT NEW.view_password OR OLD.reprompt IS NOT NEW.reprompt
            OR OLD.organization_id IS NOT NEW.organization_id OR OLD.type IS NOT NEW.type
        ) BEGIN
            DELETE FROM ssh_agent_public_identity WHERE account_id=OLD.account_id AND cipher_id=OLD.id;
        END;
        CREATE TRIGGER IF NOT EXISTS ssh_agent_invalidate_organization_update AFTER UPDATE ON organization
        WHEN OLD.enc_org_key IS NOT NEW.enc_org_key BEGIN
            DELETE FROM ssh_agent_public_identity WHERE account_id=OLD.account_id AND cipher_id IN (
                SELECT id FROM cipher WHERE account_id=OLD.account_id AND organization_id=OLD.id
            );
        END;
        CREATE TRIGGER IF NOT EXISTS ssh_agent_invalidate_organization_delete AFTER DELETE ON organization BEGIN
            DELETE FROM ssh_agent_public_identity WHERE account_id=OLD.account_id AND cipher_id IN (
                SELECT id FROM cipher WHERE account_id=OLD.account_id AND organization_id=OLD.id
            );
        END;
        """)
        #endif
    }
}
