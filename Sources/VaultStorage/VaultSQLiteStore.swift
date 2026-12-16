import Dispatch
import Foundation
import SQLite3
import VaultPrimitives

private let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

/// Native zero-dependency SQLite3 storage actor (`openvault.sqlite3`) backed by Apple's system
/// `libsqlite3`, running on a dedicated `DispatchSerialQueue` executor off Swift's cooperative pool.
///
/// Uses `PRAGMA journal_mode=DELETE` with short per-operation transactions and explicit
/// `closeConnection()` support on background/lock to eliminate iOS `0xdead10cc` termination hazards,
/// while delivering O(1) single-item writes, ACID offline `outbox_mutations`, and O(1) sealed
/// `display_index` lookups shared across host, AutoFill extension, and macOS SSH helper.
public actor VaultSQLiteStore {
    public nonisolated let rootDirectory: URL
    public nonisolated var databaseURL: URL {
        rootDirectory.appendingPathComponent("openvault.sqlite3", isDirectory: false)
    }

    private nonisolated let ioQueue = DispatchSerialQueue(label: "dev.moooyo.openvault.sqlite", qos: .userInitiated)

    public nonisolated var unownedExecutor: UnownedSerialExecutor {
        ioQueue.asUnownedSerialExecutor()
    }

    private var db: OpaquePointer?
    private let maxGeneratorHistoryCount = 100
    private let maxPasskeyReceiptsCount = 500
    private static let schemaVersion: Int32 = 1

    public init(rootDirectory: URL) throws {
        self.rootDirectory = rootDirectory
        try Self.ensurePrivateDirectory(rootDirectory)
    }

    isolated deinit {
        if let db {
            sqlite3_close_v2(db)
        }
    }

    // MARK: - Connection Lifecycle

    /// Explicitly closes the underlying `sqlite3` connection so zero file descriptors remain open
    /// while the app is locked or suspended in the background on iOS (`0xdead10cc` safety).
    public func closeConnection() {
        if let handle = db {
            sqlite3_close_v2(handle)
            db = nil
        }
    }

    /// Releases any open SQLite handle and page caches without modifying persisted data.
    public func evictMemoryCaches() {
        closeConnection()
    }

    private func ensureOpen() throws -> OpaquePointer {
        if let db { return db }

        try Self.ensurePrivateDirectory(rootDirectory)
        let path = databaseURL.path
        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        let rc = sqlite3_open_v2(path, &handle, flags, nil)
        guard rc == SQLITE_OK, let opened = handle else {
            let msg = handle.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "sqlite3_open_v2 returned \(rc)"
            if let handle { sqlite3_close_v2(handle) }
            throw VaultStorageError.databaseOpenFailed(msg)
        }

        do {
            try Self.hardenDatabaseFile(databaseURL)
            try exec(opened, sql: """
                PRAGMA busy_timeout = 5000;
                PRAGMA journal_mode = DELETE;
                PRAGMA synchronous = NORMAL;
                PRAGMA foreign_keys = ON;
                """)
            try initializeSchemaIfNeeded(opened)
        } catch {
            sqlite3_close_v2(opened)
            throw error
        }

        self.db = opened
        return opened
    }

    private func initializeSchemaIfNeeded(_ handle: OpaquePointer) throws {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(handle, "PRAGMA user_version;", -1, &stmt, nil) == SQLITE_OK else {
            throw Self.classifyError(handle, context: "PRAGMA user_version")
        }
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_step(stmt) == SQLITE_ROW else {
            throw Self.classifyError(handle, context: "read user_version")
        }
        let version = sqlite3_column_int(stmt, 0)
        if version >= Self.schemaVersion {
            return
        }

        try withTransaction(handle) {
            try exec(handle, sql: """
                CREATE TABLE IF NOT EXISTS accounts (
                    account_id TEXT PRIMARY KEY NOT NULL,
                    email TEXT NOT NULL,
                    name TEXT,
                    server_url TEXT NOT NULL,
                    identity_url TEXT,
                    api_url TEXT,
                    kdf_json TEXT NOT NULL,
                    kdf_salt TEXT,
                    protected_user_key TEXT NOT NULL,
                    security_stamp TEXT,
                    biometric_unlock_enabled INTEGER NOT NULL DEFAULT 0,
                    session_id TEXT NOT NULL,
                    session_status TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL,
                    last_sync_date REAL
                );

                CREATE TABLE IF NOT EXISTS preferences (
                    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                    policy_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ciphers (
                    account_id TEXT NOT NULL,
                    cipher_id TEXT NOT NULL,
                    type INTEGER NOT NULL,
                    folder_id TEXT,
                    favorite INTEGER NOT NULL DEFAULT 0,
                    reprompt INTEGER NOT NULL DEFAULT 0,
                    revision TEXT NOT NULL,
                    deleted_at REAL,
                    archived_at REAL,
                    enc_json TEXT NOT NULL,
                    PRIMARY KEY (account_id, cipher_id)
                );
                CREATE INDEX IF NOT EXISTS idx_ciphers_account_type ON ciphers(account_id, type);
                CREATE INDEX IF NOT EXISTS idx_ciphers_account_folder ON ciphers(account_id, folder_id);

                CREATE TABLE IF NOT EXISTS folders (
                    account_id TEXT NOT NULL,
                    folder_id TEXT NOT NULL,
                    revision TEXT,
                    enc_json TEXT NOT NULL,
                    PRIMARY KEY (account_id, folder_id)
                );

                CREATE TABLE IF NOT EXISTS local_state (
                    account_id TEXT PRIMARY KEY NOT NULL,
                    sync_state_json TEXT NOT NULL,
                    equivalent_domains_json TEXT NOT NULL,
                    local_state_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS display_index (
                    account_id TEXT NOT NULL,
                    cipher_id TEXT NOT NULL,
                    kind_flags INTEGER NOT NULL DEFAULT 0,
                    enc_index_blob BLOB NOT NULL,
                    updated_at REAL NOT NULL,
                    PRIMARY KEY (account_id, cipher_id)
                );

                CREATE TABLE IF NOT EXISTS display_index_tokens (
                    account_id TEXT NOT NULL,
                    token_kind INTEGER NOT NULL,
                    token_hash BLOB NOT NULL,
                    cipher_id TEXT NOT NULL,
                    PRIMARY KEY (account_id, token_kind, token_hash, cipher_id),
                    FOREIGN KEY (account_id, cipher_id)
                        REFERENCES display_index(account_id, cipher_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_display_tokens_lookup
                    ON display_index_tokens(account_id, token_kind, token_hash);

                CREATE TABLE IF NOT EXISTS outbox_mutations (
                    mutation_id TEXT PRIMARY KEY NOT NULL,
                    account_id TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    opened_revision TEXT,
                    enc_payload BLOB NOT NULL,
                    created_at REAL NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_outbox_account_created
                    ON outbox_mutations(account_id, created_at);

                PRAGMA user_version = \(Self.schemaVersion);
                """)
        }
    }

    // MARK: - Accounts Registry

    public func loadRegistry() throws -> AccountsRegistry {
        let handle = try ensureOpen()
        let sql = """
            SELECT account_id, email, name, server_url, identity_url, api_url,
                   kdf_json, kdf_salt, protected_user_key, security_stamp,
                   biometric_unlock_enabled, session_id, session_status, is_active,
                   created_at, last_sync_date
            FROM accounts;
            """
        let stmt = try prepare(handle, sql: sql)
        defer { sqlite3_finalize(stmt) }

        var accountsMap: [String: StoredAccount] = [:]
        var activeID: String?
        let decoder = BitwardenJSON.decoder()

        while true {
            let step = sqlite3_step(stmt)
            if step == SQLITE_DONE { break }
            guard step == SQLITE_ROW else {
                throw Self.classifyError(handle, context: "loadRegistry")
            }
            let account = try decodeAccountRow(stmt, decoder: decoder)
            accountsMap[account.id] = account
            if sqlite3_column_int(stmt, 13) != 0 {
                activeID = account.id
            }
        }
        return AccountsRegistry(activeAccountID: activeID, accounts: accountsMap)
    }

    public func accounts() throws -> [StoredAccount] {
        let registry = try loadRegistry()
        return registry.accounts.values.sorted {
            if $0.createdAt != $1.createdAt { return $0.createdAt < $1.createdAt }
            return $0.email.localizedCaseInsensitiveCompare($1.email) == .orderedAscending
        }
    }

    public func account(id: String) throws -> StoredAccount? {
        guard !id.isEmpty else { return nil }
        let handle = try ensureOpen()
        let sql = """
            SELECT account_id, email, name, server_url, identity_url, api_url,
                   kdf_json, kdf_salt, protected_user_key, security_stamp,
                   biometric_unlock_enabled, session_id, session_status, is_active,
                   created_at, last_sync_date
            FROM accounts WHERE account_id = ?1 LIMIT 1;
            """
        let stmt = try prepare(handle, sql: sql)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: id)
        let step = sqlite3_step(stmt)
        if step == SQLITE_DONE { return nil }
        guard step == SQLITE_ROW else {
            throw Self.classifyError(handle, context: "account(id:)")
        }
        return try decodeAccountRow(stmt, decoder: BitwardenJSON.decoder())
    }

    public func activeAccountID() throws -> String? {
        let handle = try ensureOpen()
        let stmt = try prepare(handle, sql: "SELECT account_id FROM accounts WHERE is_active = 1 LIMIT 1;")
        defer { sqlite3_finalize(stmt) }
        if sqlite3_step(stmt) == SQLITE_ROW, let id = columnText(stmt, index: 0) {
            return id
        }
        let fallback = try prepare(handle, sql: "SELECT account_id FROM accounts ORDER BY created_at ASC LIMIT 1;")
        defer { sqlite3_finalize(fallback) }
        if sqlite3_step(fallback) == SQLITE_ROW {
            return columnText(fallback, index: 0)
        }
        return nil
    }

    public func upsertAccount(_ account: StoredAccount, setActive: Bool = false) throws {
        guard !account.id.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        let kdfJSON = try encodeJSONString(account.kdfConfig)

        try withTransaction(handle) {
            let hasActive = try queryHasActiveAccount(handle)
            let shouldActivate = setActive || !hasActive
            if shouldActivate {
                try exec(handle, sql: "UPDATE accounts SET is_active = 0;")
            }

            let sql = """
                INSERT INTO accounts (
                    account_id, email, name, server_url, identity_url, api_url,
                    kdf_json, kdf_salt, protected_user_key, security_stamp,
                    biometric_unlock_enabled, session_id, session_status, is_active,
                    created_at, last_sync_date
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
                ON CONFLICT(account_id) DO UPDATE SET
                    email = excluded.email,
                    name = excluded.name,
                    server_url = excluded.server_url,
                    identity_url = excluded.identity_url,
                    api_url = excluded.api_url,
                    kdf_json = excluded.kdf_json,
                    kdf_salt = excluded.kdf_salt,
                    protected_user_key = excluded.protected_user_key,
                    security_stamp = excluded.security_stamp,
                    biometric_unlock_enabled = excluded.biometric_unlock_enabled,
                    session_id = excluded.session_id,
                    session_status = excluded.session_status,
                    is_active = CASE WHEN ?14 = 1 THEN 1 ELSE accounts.is_active END,
                    created_at = excluded.created_at,
                    last_sync_date = excluded.last_sync_date;
                """
            let stmt = try prepare(handle, sql: sql)
            defer { sqlite3_finalize(stmt) }
            bindText(stmt, index: 1, value: account.id)
            bindText(stmt, index: 2, value: account.email)
            bindOptionalText(stmt, index: 3, value: account.name)
            bindText(stmt, index: 4, value: account.serverURL)
            bindOptionalText(stmt, index: 5, value: account.identityURL)
            bindOptionalText(stmt, index: 6, value: account.apiURL)
            bindText(stmt, index: 7, value: kdfJSON)
            bindOptionalText(stmt, index: 8, value: account.kdfSalt)
            bindText(stmt, index: 9, value: account.protectedUserKey)
            bindOptionalText(stmt, index: 10, value: account.securityStamp)
            sqlite3_bind_int(stmt, 11, account.biometricUnlockEnabled ? 1 : 0)
            bindText(stmt, index: 12, value: account.sessionID.uuidString)
            bindText(stmt, index: 13, value: account.sessionStatus.rawValue)
            sqlite3_bind_int(stmt, 14, shouldActivate ? 1 : 0)
            sqlite3_bind_double(stmt, 15, account.createdAt.timeIntervalSince1970)
            bindOptionalDate(stmt, index: 16, value: account.lastSyncDate)
            try stepDone(handle, stmt: stmt, context: "upsertAccount")
        }
    }

    @discardableResult
    public func mutateAccount(
        id: String,
        _ body: (inout StoredAccount) -> Void
    ) throws -> StoredAccount? {
        guard var current = try account(id: id) else { return nil }
        let before = current
        body(&current)
        guard current != before else { return current }
        try upsertAccount(current, setActive: false)
        return current
    }

    public func setActiveAccount(id: String?) throws {
        let handle = try ensureOpen()
        if let id {
            guard try account(id: id) != nil else {
                throw VaultStorageError.invalidAccountID
            }
        }
        try withTransaction(handle) {
            try exec(handle, sql: "UPDATE accounts SET is_active = 0;")
            if let id {
                let stmt = try prepare(handle, sql: "UPDATE accounts SET is_active = 1 WHERE account_id = ?1;")
                defer { sqlite3_finalize(stmt) }
                bindText(stmt, index: 1, value: id)
                try stepDone(handle, stmt: stmt, context: "setActiveAccount")
            }
        }
    }

    public func deleteAccount(id: String) throws {
        guard !id.isEmpty else { return }
        let handle = try ensureOpen()
        try withTransaction(handle) {
            for table in ["outbox_mutations", "display_index_tokens", "display_index", "local_state", "folders", "ciphers", "accounts"] {
                let stmt = try prepare(handle, sql: "DELETE FROM \(table) WHERE account_id = ?1;")
                defer { sqlite3_finalize(stmt) }
                bindText(stmt, index: 1, value: id)
                try stepDone(handle, stmt: stmt, context: "deleteAccount(\(table))")
            }
            if try !queryHasActiveAccount(handle) {
                try exec(handle, sql: """
                    UPDATE accounts SET is_active = 1
                    WHERE account_id = (SELECT account_id FROM accounts ORDER BY created_at ASC LIMIT 1);
                    """)
            }
        }
    }

    // MARK: - Global Policy (`preferences`)

    public func loadPolicy() throws -> CorePolicySnapshot {
        let handle = try ensureOpen()
        let stmt = try prepare(handle, sql: "SELECT policy_json FROM preferences WHERE singleton_id = 1 LIMIT 1;")
        defer { sqlite3_finalize(stmt) }
        let step = sqlite3_step(stmt)
        if step == SQLITE_DONE { return CorePolicySnapshot() }
        guard step == SQLITE_ROW, let json = columnText(stmt, index: 0) else {
            throw Self.classifyError(handle, context: "loadPolicy")
        }
        return try decodeJSONString(CorePolicySnapshot.self, from: json)
    }

    public func savePolicy(_ policy: CorePolicySnapshot) throws {
        let handle = try ensureOpen()
        let json = try encodeJSONString(policy)
        let stmt = try prepare(handle, sql: """
            INSERT INTO preferences (singleton_id, policy_json) VALUES (1, ?1)
            ON CONFLICT(singleton_id) DO UPDATE SET policy_json = excluded.policy_json;
            """)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: json)
        try stepDone(handle, stmt: stmt, context: "savePolicy")
    }

    @discardableResult
    public func mutatePolicy(
        _ body: (inout CorePolicySnapshot) -> Void
    ) throws -> CorePolicySnapshot {
        var current = try loadPolicy()
        body(&current)
        try savePolicy(current)
        return current
    }

    // MARK: - O(1) Granular Cipher & Folder Operations

    public func cipher(accountID: String, id: String) throws -> CipherResponse? {
        guard !accountID.isEmpty, !id.isEmpty else { return nil }
        let handle = try ensureOpen()
        let stmt = try prepare(handle, sql: "SELECT enc_json FROM ciphers WHERE account_id = ?1 AND cipher_id = ?2 LIMIT 1;")
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: accountID)
        bindText(stmt, index: 2, value: id)
        let step = sqlite3_step(stmt)
        if step == SQLITE_DONE { return nil }
        guard step == SQLITE_ROW, let json = columnText(stmt, index: 0) else {
            throw Self.classifyError(handle, context: "cipher(accountID:id:)")
        }
        return try decodeJSONString(CipherResponse.self, from: json)
    }

    public func allCiphers(accountID: String) throws -> [CipherResponse] {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        let stmt = try prepare(handle, sql: "SELECT enc_json FROM ciphers WHERE account_id = ?1;")
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: accountID)

        var result: [CipherResponse] = []
        let decoder = BitwardenJSON.decoder()
        while true {
            let step = sqlite3_step(stmt)
            if step == SQLITE_DONE { break }
            guard step == SQLITE_ROW, let json = columnText(stmt, index: 0) else {
                throw Self.classifyError(handle, context: "allCiphers")
            }
            result.append(try decodeJSONString(CipherResponse.self, from: json, decoder: decoder))
        }
        return result
    }

    public func ciphers(accountID: String, type: CipherType) throws -> [CipherResponse] {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        let stmt = try prepare(handle, sql: "SELECT enc_json FROM ciphers WHERE account_id = ?1 AND type = ?2;")
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: accountID)
        sqlite3_bind_int(stmt, 2, Int32(type.rawValue))

        var result: [CipherResponse] = []
        let decoder = BitwardenJSON.decoder()
        while true {
            let step = sqlite3_step(stmt)
            if step == SQLITE_DONE { break }
            guard step == SQLITE_ROW, let json = columnText(stmt, index: 0) else {
                throw Self.classifyError(handle, context: "ciphers(accountID:type:)")
            }
            result.append(try decodeJSONString(CipherResponse.self, from: json, decoder: decoder))
        }
        return result
    }

    public func cipherCount(accountID: String) throws -> Int {
        guard !accountID.isEmpty else { return 0 }
        let handle = try ensureOpen()
        let stmt = try prepare(handle, sql: "SELECT COUNT(*) FROM ciphers WHERE account_id = ?1;")
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: accountID)
        guard sqlite3_step(stmt) == SQLITE_ROW else {
            throw Self.classifyError(handle, context: "cipherCount")
        }
        return Int(sqlite3_column_int64(stmt, 0))
    }

    public func folderCount(accountID: String) throws -> Int {
        guard !accountID.isEmpty else { return 0 }
        let handle = try ensureOpen()
        let stmt = try prepare(handle, sql: "SELECT COUNT(*) FROM folders WHERE account_id = ?1;")
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: accountID)
        guard sqlite3_step(stmt) == SQLITE_ROW else {
            throw Self.classifyError(handle, context: "folderCount")
        }
        return Int(sqlite3_column_int64(stmt, 0))
    }

    public func upsertCipher(_ cipher: CipherResponse, accountID: String) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        try insertOrReplaceCipher(handle, cipher: cipher, accountID: accountID, encoder: BitwardenJSON.encoder())
    }

    public func deleteCipher(id: String, accountID: String) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        try withTransaction(handle) {
            let stmt = try prepare(handle, sql: "DELETE FROM ciphers WHERE account_id = ?1 AND cipher_id = ?2;")
            defer { sqlite3_finalize(stmt) }
            bindText(stmt, index: 1, value: accountID)
            bindText(stmt, index: 2, value: id)
            try stepDone(handle, stmt: stmt, context: "deleteCipher")

            let idxStmt = try prepare(handle, sql: "DELETE FROM display_index WHERE account_id = ?1 AND cipher_id = ?2;")
            defer { sqlite3_finalize(idxStmt) }
            bindText(idxStmt, index: 1, value: accountID)
            bindText(idxStmt, index: 2, value: id)
            try stepDone(handle, stmt: idxStmt, context: "deleteCipherDisplayIndex")
        }
    }

    public func upsertFolder(_ folder: FolderResponse, accountID: String) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        try insertOrReplaceFolder(handle, folder: folder, accountID: accountID, encoder: BitwardenJSON.encoder())
    }

    public func deleteFolder(id: String, accountID: String) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        let decoder = BitwardenJSON.decoder()
        let encoder = BitwardenJSON.encoder()

        try withTransaction(handle) {
            let del = try prepare(handle, sql: "DELETE FROM folders WHERE account_id = ?1 AND folder_id = ?2;")
            defer { sqlite3_finalize(del) }
            bindText(del, index: 1, value: accountID)
            bindText(del, index: 2, value: id)
            try stepDone(handle, stmt: del, context: "deleteFolder")

            // Clear `folderId` only on ciphers referencing the deleted folder.
            let select = try prepare(handle, sql: "SELECT enc_json FROM ciphers WHERE account_id = ?1 AND folder_id = ?2;")
            defer { sqlite3_finalize(select) }
            bindText(select, index: 1, value: accountID)
            bindText(select, index: 2, value: id)

            var affected: [CipherResponse] = []
            while true {
                let step = sqlite3_step(select)
                if step == SQLITE_DONE { break }
                guard step == SQLITE_ROW, let json = columnText(select, index: 0) else {
                    throw Self.classifyError(handle, context: "deleteFolder.selectAffected")
                }
                var c = try decodeJSONString(CipherResponse.self, from: json, decoder: decoder)
                c.folderId = nil
                affected.append(c)
            }
            for updated in affected {
                try insertOrReplaceCipher(handle, cipher: updated, accountID: accountID, encoder: encoder)
            }
        }
    }

    // MARK: - Vault Cache & Atomic Full Sync

    public func loadSyncMetadata(accountID: String) throws -> (syncState: VaultSyncState, equivalentDomains: [[String]]) {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        let stmt = try prepare(handle, sql: "SELECT sync_state_json, equivalent_domains_json FROM local_state WHERE account_id = ?1 LIMIT 1;")
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: accountID)
        let step = sqlite3_step(stmt)
        if step == SQLITE_DONE {
            return (VaultSyncState(), [])
        }
        guard step == SQLITE_ROW,
              let syncJSON = columnText(stmt, index: 0),
              let eqJSON = columnText(stmt, index: 1) else {
            throw Self.classifyError(handle, context: "loadSyncMetadata")
        }
        let decoder = BitwardenJSON.decoder()
        let syncState = try decodeJSONString(VaultSyncState.self, from: syncJSON, decoder: decoder)
        let eqDomains = try decodeJSONString([[String]].self, from: eqJSON, decoder: decoder)
        return (syncState, eqDomains)
    }

    /// Updates `lastSyncDate` atomically in BOTH `accounts` and `local_state.sync_state_json`,
    /// eliminating cross-file timestamp drift on unchanged revision checks.
    public func touchLastSyncDate(_ date: Date, accountID: String) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        try withTransaction(handle) {
            let accStmt = try prepare(handle, sql: "UPDATE accounts SET last_sync_date = ?1 WHERE account_id = ?2;")
            defer { sqlite3_finalize(accStmt) }
            sqlite3_bind_double(accStmt, 1, date.timeIntervalSince1970)
            bindText(accStmt, index: 2, value: accountID)
            try stepDone(handle, stmt: accStmt, context: "touchLastSyncDate.account")

            let existing = (try? loadLocalStateRow(handle, accountID: accountID))
                ?? (VaultSyncState(), [], AccountLocalState())
            var nextSync = existing.0
            nextSync.lastSyncDate = date
            try saveLocalStateRow(handle, accountID: accountID, syncState: nextSync, equivalentDomains: existing.1, localState: existing.2)
        }
    }

    public func loadVaultCache(accountID: String) throws -> VaultCache {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        let decoder = BitwardenJSON.decoder()

        var ciphersMap: [String: CipherResponse] = [:]
        let cStmt = try prepare(handle, sql: "SELECT enc_json FROM ciphers WHERE account_id = ?1;")
        defer { sqlite3_finalize(cStmt) }
        bindText(cStmt, index: 1, value: accountID)
        while true {
            let step = sqlite3_step(cStmt)
            if step == SQLITE_DONE { break }
            guard step == SQLITE_ROW, let json = columnText(cStmt, index: 0) else {
                throw Self.classifyError(handle, context: "loadVaultCache.ciphers")
            }
            let c = try decodeJSONString(CipherResponse.self, from: json, decoder: decoder)
            ciphersMap[c.id] = c
        }

        var foldersMap: [String: FolderResponse] = [:]
        let fStmt = try prepare(handle, sql: "SELECT enc_json FROM folders WHERE account_id = ?1;")
        defer { sqlite3_finalize(fStmt) }
        bindText(fStmt, index: 1, value: accountID)
        while true {
            let step = sqlite3_step(fStmt)
            if step == SQLITE_DONE { break }
            guard step == SQLITE_ROW, let json = columnText(fStmt, index: 0) else {
                throw Self.classifyError(handle, context: "loadVaultCache.folders")
            }
            let f = try decodeJSONString(FolderResponse.self, from: json, decoder: decoder)
            foldersMap[f.id] = f
        }

        let (syncState, eqDomains) = try loadSyncMetadata(accountID: accountID)
        return VaultCache(
            ciphers: ciphersMap,
            folders: foldersMap,
            syncState: syncState,
            equivalentDomains: eqDomains
        )
    }

    /// Replaces the entire server mirror for `accountID` in one atomic SQLite transaction
    /// and synchronizes `accounts.last_sync_date`.
    public func saveVaultCache(_ cache: VaultCache, accountID: String) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        let encoder = BitwardenJSON.encoder()

        try withTransaction(handle) {
            let delCiphers = try prepare(handle, sql: "DELETE FROM ciphers WHERE account_id = ?1;")
            defer { sqlite3_finalize(delCiphers) }
            bindText(delCiphers, index: 1, value: accountID)
            try stepDone(handle, stmt: delCiphers, context: "saveVaultCache.deleteCiphers")

            for cipher in cache.ciphers.values {
                try insertOrReplaceCipher(handle, cipher: cipher, accountID: accountID, encoder: encoder)
            }

            let delFolders = try prepare(handle, sql: "DELETE FROM folders WHERE account_id = ?1;")
            defer { sqlite3_finalize(delFolders) }
            bindText(delFolders, index: 1, value: accountID)
            try stepDone(handle, stmt: delFolders, context: "saveVaultCache.deleteFolders")

            for folder in cache.folders.values {
                try insertOrReplaceFolder(handle, folder: folder, accountID: accountID, encoder: encoder)
            }

            let existingLocal = (try? loadLocalStateRow(handle, accountID: accountID).2) ?? AccountLocalState()
            try saveLocalStateRow(
                handle,
                accountID: accountID,
                syncState: cache.syncState,
                equivalentDomains: cache.equivalentDomains,
                localState: existingLocal
            )

            if let syncDate = cache.syncState.lastSyncDate {
                let accStmt = try prepare(handle, sql: "UPDATE accounts SET last_sync_date = ?1 WHERE account_id = ?2;")
                defer { sqlite3_finalize(accStmt) }
                sqlite3_bind_double(accStmt, 1, syncDate.timeIntervalSince1970)
                bindText(accStmt, index: 2, value: accountID)
                try stepDone(handle, stmt: accStmt, context: "saveVaultCache.updateAccountLastSync")
            }
        }
    }

    @discardableResult
    public func mutateVaultCache<T: Sendable>(
        accountID: String,
        _ body: (inout VaultCache) throws -> T
    ) throws -> T {
        var cache = try loadVaultCache(accountID: accountID)
        let result = try body(&cache)
        try saveVaultCache(cache, accountID: accountID)
        return result
    }

    public func clearVaultCache(accountID: String) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        try withTransaction(handle) {
            for table in ["ciphers", "folders", "display_index"] {
                let stmt = try prepare(handle, sql: "DELETE FROM \(table) WHERE account_id = ?1;")
                defer { sqlite3_finalize(stmt) }
                bindText(stmt, index: 1, value: accountID)
                try stepDone(handle, stmt: stmt, context: "clearVaultCache(\(table))")
            }
            if let existing = try? loadLocalStateRow(handle, accountID: accountID) {
                try saveLocalStateRow(
                    handle,
                    accountID: accountID,
                    syncState: VaultSyncState(),
                    equivalentDomains: [],
                    localState: existing.2
                )
            }
        }
    }

    // MARK: - Per-Account Local State (`local_state`)

    public func loadLocalState(accountID: String) throws -> AccountLocalState {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        return try loadLocalStateRow(handle, accountID: accountID).2
    }

    public func saveLocalState(_ state: AccountLocalState, accountID: String) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        var bounded = state
        if bounded.generatorHistory.count > maxGeneratorHistoryCount {
            bounded.generatorHistory = Array(bounded.generatorHistory.prefix(maxGeneratorHistoryCount))
        }
        if bounded.passkeyImportReceipts.count > maxPasskeyReceiptsCount {
            let kept = bounded.passkeyImportReceipts
                .sorted { $0.value > $1.value }
                .prefix(maxPasskeyReceiptsCount)
            bounded.passkeyImportReceipts = Dictionary(uniqueKeysWithValues: kept.map { ($0.key, $0.value) })
        }

        let handle = try ensureOpen()
        try withTransaction(handle) {
            let existing = (try? loadLocalStateRow(handle, accountID: accountID))
                ?? (VaultSyncState(), [], AccountLocalState())
            try saveLocalStateRow(
                handle,
                accountID: accountID,
                syncState: existing.0,
                equivalentDomains: existing.1,
                localState: bounded
            )
        }
    }

    @discardableResult
    public func mutateLocalState<T: Sendable>(
        accountID: String,
        _ body: (inout AccountLocalState) throws -> T
    ) throws -> T {
        var state = try loadLocalState(accountID: accountID)
        let result = try body(&state)
        try saveLocalState(state, accountID: accountID)
        return result
    }

    // MARK: - Offline Outbox Queue (`outbox_mutations`)

    public func enqueueOutboxMutation(_ mutation: OutboxMutation) throws {
        guard !mutation.accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        try insertOrReplaceOutboxMutation(handle, mutation: mutation)
    }

    /// Atomically applies an optimistic local cipher write/delete, updates its sealed display index,
    /// AND enqueues its offline outbox mutation in a single SQLite transaction.
    public func applyOptimisticCipherMutation(
        accountID: String,
        upsertedCipher: CipherResponse? = nil,
        deletedCipherID: String? = nil,
        displayIndexEntry: (row: SealedDisplayIndexRow, tokens: [DisplayIndexToken])? = nil,
        mutation: OutboxMutation
    ) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        let encoder = BitwardenJSON.encoder()
        try withTransaction(handle) {
            if let upsertedCipher {
                try insertOrReplaceCipher(handle, cipher: upsertedCipher, accountID: accountID, encoder: encoder)
            }
            if let deletedCipherID {
                let del = try prepare(handle, sql: "DELETE FROM ciphers WHERE account_id = ?1 AND cipher_id = ?2;")
                defer { sqlite3_finalize(del) }
                bindText(del, index: 1, value: accountID)
                bindText(del, index: 2, value: deletedCipherID)
                try stepDone(handle, stmt: del, context: "optimisticDeleteCipher")

                let delIdx = try prepare(handle, sql: "DELETE FROM display_index WHERE account_id = ?1 AND cipher_id = ?2;")
                defer { sqlite3_finalize(delIdx) }
                bindText(delIdx, index: 1, value: accountID)
                bindText(delIdx, index: 2, value: deletedCipherID)
                try stepDone(handle, stmt: delIdx, context: "optimisticDeleteDisplayIndex")
            }
            if let displayIndexEntry {
                try writeDisplayIndexRow(handle, row: displayIndexEntry.row, tokens: displayIndexEntry.tokens, accountID: accountID)
            }
            try insertOrReplaceOutboxMutation(handle, mutation: mutation)
        }
    }

    public func pendingOutboxMutations(
        accountID: String,
        entityType: OutboxEntityType? = nil
    ) throws -> [OutboxMutation] {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        let sql: String
        if entityType != nil {
            sql = """
                SELECT mutation_id, account_id, entity_type, entity_id, operation,
                       opened_revision, enc_payload, created_at, attempts, last_error
                FROM outbox_mutations
                WHERE account_id = ?1 AND entity_type = ?2
                ORDER BY created_at ASC;
                """
        } else {
            sql = """
                SELECT mutation_id, account_id, entity_type, entity_id, operation,
                       opened_revision, enc_payload, created_at, attempts, last_error
                FROM outbox_mutations
                WHERE account_id = ?1
                ORDER BY created_at ASC;
                """
        }
        let stmt = try prepare(handle, sql: sql)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: accountID)
        if let entityType {
            bindText(stmt, index: 2, value: entityType.rawValue)
        }

        var result: [OutboxMutation] = []
        while true {
            let step = sqlite3_step(stmt)
            if step == SQLITE_DONE { break }
            guard step == SQLITE_ROW else {
                throw Self.classifyError(handle, context: "pendingOutboxMutations")
            }
            guard let mutationID = columnText(stmt, index: 0),
                  let acct = columnText(stmt, index: 1),
                  let entityRaw = columnText(stmt, index: 2),
                  let entityType = OutboxEntityType(rawValue: entityRaw),
                  let entityID = columnText(stmt, index: 3),
                  let opRaw = columnText(stmt, index: 4),
                  let operation = OutboxOperation(rawValue: opRaw) else {
                throw VaultStorageError.decodingFailed("Invalid outbox_mutations row.")
            }
            result.append(
                OutboxMutation(
                    mutationID: mutationID,
                    accountID: acct,
                    entityType: entityType,
                    entityID: entityID,
                    operation: operation,
                    openedRevision: columnText(stmt, index: 5),
                    encPayload: columnBlob(stmt, index: 6),
                    createdAt: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 7)),
                    attempts: Int(sqlite3_column_int(stmt, 8)),
                    lastError: columnText(stmt, index: 9)
                )
            )
        }
        return result
    }

    public func pendingOutboxCount(accountID: String) throws -> Int {
        guard !accountID.isEmpty else { return 0 }
        let handle = try ensureOpen()
        let stmt = try prepare(handle, sql: "SELECT COUNT(*) FROM outbox_mutations WHERE account_id = ?1;")
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: accountID)
        guard sqlite3_step(stmt) == SQLITE_ROW else {
            throw Self.classifyError(handle, context: "pendingOutboxCount")
        }
        return Int(sqlite3_column_int64(stmt, 0))
    }

    public func recordOutboxAttempt(mutationID: String, error: String?) throws {
        let handle = try ensureOpen()
        let stmt = try prepare(handle, sql: """
            UPDATE outbox_mutations
            SET attempts = attempts + 1, last_error = ?1
            WHERE mutation_id = ?2;
            """)
        defer { sqlite3_finalize(stmt) }
        bindOptionalText(stmt, index: 1, value: error)
        bindText(stmt, index: 2, value: mutationID)
        try stepDone(handle, stmt: stmt, context: "recordOutboxAttempt")
    }

    /// Atomically removes a drained outbox mutation and commits the authoritative server cipher
    /// (and optional updated sealed display index entry).
    public func completeOutboxMutation(
        mutationID: String,
        committedCipher: CipherResponse? = nil,
        replacedTemporaryCipherID: String? = nil,
        displayIndexEntry: (row: SealedDisplayIndexRow, tokens: [DisplayIndexToken])? = nil,
        accountID: String
    ) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        let encoder = BitwardenJSON.encoder()
        try withTransaction(handle) {
            if let tempID = replacedTemporaryCipherID, tempID != committedCipher?.id {
                let delTemp = try prepare(handle, sql: "DELETE FROM ciphers WHERE account_id = ?1 AND cipher_id = ?2;")
                defer { sqlite3_finalize(delTemp) }
                bindText(delTemp, index: 1, value: accountID)
                bindText(delTemp, index: 2, value: tempID)
                try stepDone(handle, stmt: delTemp, context: "completeOutbox.deleteTempCipher")

                let delTempIdx = try prepare(handle, sql: "DELETE FROM display_index WHERE account_id = ?1 AND cipher_id = ?2;")
                defer { sqlite3_finalize(delTempIdx) }
                bindText(delTempIdx, index: 1, value: accountID)
                bindText(delTempIdx, index: 2, value: tempID)
                try stepDone(handle, stmt: delTempIdx, context: "completeOutbox.deleteTempDisplayIndex")

                if let realID = committedCipher?.id {
                    let remap = try prepare(handle, sql: """
                        UPDATE outbox_mutations
                        SET entity_id = ?1
                        WHERE account_id = ?2 AND entity_id = ?3 AND mutation_id != ?4;
                        """)
                    defer { sqlite3_finalize(remap) }
                    bindText(remap, index: 1, value: realID)
                    bindText(remap, index: 2, value: accountID)
                    bindText(remap, index: 3, value: tempID)
                    bindText(remap, index: 4, value: mutationID)
                    try stepDone(handle, stmt: remap, context: "completeOutbox.remapTempEntityID")
                }
            }
            if let committedCipher {
                try insertOrReplaceCipher(handle, cipher: committedCipher, accountID: accountID, encoder: encoder)
            }
            if let displayIndexEntry {
                try writeDisplayIndexRow(handle, row: displayIndexEntry.row, tokens: displayIndexEntry.tokens, accountID: accountID)
            }
            let del = try prepare(handle, sql: "DELETE FROM outbox_mutations WHERE mutation_id = ?1;")
            defer { sqlite3_finalize(del) }
            bindText(del, index: 1, value: mutationID)
            try stepDone(handle, stmt: del, context: "completeOutbox.deleteMutation")
        }
    }

    public func removeOutboxMutation(mutationID: String) throws {
        let handle = try ensureOpen()
        let stmt = try prepare(handle, sql: "DELETE FROM outbox_mutations WHERE mutation_id = ?1;")
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: mutationID)
        try stepDone(handle, stmt: stmt, context: "removeOutboxMutation")
    }

    public func removeOutboxMutations(ids: [String]) throws {
        guard !ids.isEmpty else { return }
        let handle = try ensureOpen()
        try withTransaction(handle) {
            let stmt = try prepare(handle, sql: "DELETE FROM outbox_mutations WHERE mutation_id = ?1;")
            defer { sqlite3_finalize(stmt) }
            for id in ids {
                sqlite3_reset(stmt)
                sqlite3_clear_bindings(stmt)
                bindText(stmt, index: 1, value: id)
                try stepDone(handle, stmt: stmt, context: "removeOutboxMutations")
            }
        }
    }

    // MARK: - Sealed AutoFill Display Index (`display_index`)

    public func upsertDisplayIndexRow(
        _ row: SealedDisplayIndexRow,
        tokens: [DisplayIndexToken],
        accountID: String
    ) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        try withTransaction(handle) {
            try writeDisplayIndexRow(handle, row: row, tokens: tokens, accountID: accountID)
        }
    }

    public func deleteDisplayIndexRow(cipherID: String, accountID: String) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        let stmt = try prepare(handle, sql: "DELETE FROM display_index WHERE account_id = ?1 AND cipher_id = ?2;")
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: accountID)
        bindText(stmt, index: 2, value: cipherID)
        try stepDone(handle, stmt: stmt, context: "deleteDisplayIndexRow")
    }

    public func displayIndexRow(cipherID: String, accountID: String) throws -> SealedDisplayIndexRow? {
        guard !accountID.isEmpty else { return nil }
        let handle = try ensureOpen()
        let stmt = try prepare(handle, sql: """
            SELECT cipher_id, kind_flags, enc_index_blob, updated_at
            FROM display_index
            WHERE account_id = ?1 AND cipher_id = ?2
            LIMIT 1;
            """)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: accountID)
        bindText(stmt, index: 2, value: cipherID)
        let step = sqlite3_step(stmt)
        if step == SQLITE_DONE { return nil }
        guard step == SQLITE_ROW, let cid = columnText(stmt, index: 0) else {
            throw Self.classifyError(handle, context: "displayIndexRow")
        }
        return SealedDisplayIndexRow(
            cipherID: cid,
            kindFlags: Int(sqlite3_column_int(stmt, 1)),
            encIndexBlob: columnBlob(stmt, index: 2),
            updatedAt: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 3))
        )
    }

    public func allDisplayIndexRows(
        accountID: String,
        requiredKindMask: Int = 0
    ) throws -> [SealedDisplayIndexRow] {
        guard !accountID.isEmpty else { return [] }
        let handle = try ensureOpen()
        let sql: String
        if requiredKindMask != 0 {
            sql = """
                SELECT cipher_id, kind_flags, enc_index_blob, updated_at
                FROM display_index
                WHERE account_id = ?1 AND (kind_flags & ?2) != 0;
                """
        } else {
            sql = """
                SELECT cipher_id, kind_flags, enc_index_blob, updated_at
                FROM display_index
                WHERE account_id = ?1;
                """
        }
        let stmt = try prepare(handle, sql: sql)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: accountID)
        if requiredKindMask != 0 {
            sqlite3_bind_int(stmt, 2, Int32(requiredKindMask))
        }
        var rows: [SealedDisplayIndexRow] = []
        while true {
            let step = sqlite3_step(stmt)
            if step == SQLITE_DONE { break }
            guard step == SQLITE_ROW, let cid = columnText(stmt, index: 0) else {
                throw Self.classifyError(handle, context: "allDisplayIndexRows")
            }
            rows.append(
                SealedDisplayIndexRow(
                    cipherID: cid,
                    kindFlags: Int(sqlite3_column_int(stmt, 1)),
                    encIndexBlob: columnBlob(stmt, index: 2),
                    updatedAt: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 3))
                )
            )
        }
        return rows
    }

    public func replaceAllDisplayIndex(
        accountID: String,
        entries: [(row: SealedDisplayIndexRow, tokens: [DisplayIndexToken])]
    ) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        try withTransaction(handle) {
            let del = try prepare(handle, sql: "DELETE FROM display_index WHERE account_id = ?1;")
            defer { sqlite3_finalize(del) }
            bindText(del, index: 1, value: accountID)
            try stepDone(handle, stmt: del, context: "replaceAllDisplayIndex.delete")

            for entry in entries {
                try writeDisplayIndexRow(handle, row: entry.row, tokens: entry.tokens, accountID: accountID)
            }
        }
    }

    public func lookupDisplayIndexRows(
        accountID: String,
        tokenKind: DisplayIndexTokenKind,
        tokenHash: Data
    ) throws -> [SealedDisplayIndexRow] {
        guard !accountID.isEmpty else { return [] }
        let handle = try ensureOpen()
        let sql = """
            SELECT d.cipher_id, d.kind_flags, d.enc_index_blob, d.updated_at
            FROM display_index d
            INNER JOIN display_index_tokens t
                ON d.account_id = t.account_id AND d.cipher_id = t.cipher_id
            WHERE t.account_id = ?1 AND t.token_kind = ?2 AND t.token_hash = ?3;
            """
        let stmt = try prepare(handle, sql: sql)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: accountID)
        sqlite3_bind_int(stmt, 2, Int32(tokenKind.rawValue))
        bindBlob(stmt, index: 3, value: tokenHash)

        var rows: [SealedDisplayIndexRow] = []
        while true {
            let step = sqlite3_step(stmt)
            if step == SQLITE_DONE { break }
            guard step == SQLITE_ROW, let cipherID = columnText(stmt, index: 0) else {
                throw Self.classifyError(handle, context: "lookupDisplayIndexRows")
            }
            rows.append(
                SealedDisplayIndexRow(
                    cipherID: cipherID,
                    kindFlags: Int(sqlite3_column_int(stmt, 1)),
                    encIndexBlob: columnBlob(stmt, index: 2),
                    updatedAt: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 3))
                )
            )
        }
        return rows
    }

    // MARK: - Private Row Helpers

    private func insertOrReplaceCipher(
        _ handle: OpaquePointer,
        cipher: CipherResponse,
        accountID: String,
        encoder: JSONEncoder
    ) throws {
        let json = try encodeJSONString(cipher, encoder: encoder)
        let sql = """
            INSERT OR REPLACE INTO ciphers (
                account_id, cipher_id, type, folder_id, favorite, reprompt,
                revision, deleted_at, archived_at, enc_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);
            """
        let stmt = try prepare(handle, sql: sql)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: accountID)
        bindText(stmt, index: 2, value: cipher.id)
        sqlite3_bind_int(stmt, 3, Int32(cipher.type.rawValue))
        bindOptionalText(stmt, index: 4, value: cipher.folderId)
        sqlite3_bind_int(stmt, 5, cipher.favorite ? 1 : 0)
        sqlite3_bind_int(stmt, 6, Int32(cipher.reprompt))
        bindText(stmt, index: 7, value: cipher.revision.rawValue)
        bindOptionalDate(stmt, index: 8, value: cipher.deletedDate)
        bindOptionalDate(stmt, index: 9, value: cipher.archivedDate)
        bindText(stmt, index: 10, value: json)
        try stepDone(handle, stmt: stmt, context: "insertOrReplaceCipher")
    }

    private func insertOrReplaceFolder(
        _ handle: OpaquePointer,
        folder: FolderResponse,
        accountID: String,
        encoder: JSONEncoder
    ) throws {
        let json = try encodeJSONString(folder, encoder: encoder)
        let sql = """
            INSERT OR REPLACE INTO folders (account_id, folder_id, revision, enc_json)
            VALUES (?1, ?2, ?3, ?4);
            """
        let stmt = try prepare(handle, sql: sql)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: accountID)
        bindText(stmt, index: 2, value: folder.id)
        bindText(stmt, index: 3, value: BitwardenJSON.formatISO8601Date(folder.revisionDate))
        bindText(stmt, index: 4, value: json)
        try stepDone(handle, stmt: stmt, context: "insertOrReplaceFolder")
    }

    private func insertOrReplaceOutboxMutation(
        _ handle: OpaquePointer,
        mutation: OutboxMutation
    ) throws {
        let sql = """
            INSERT OR REPLACE INTO outbox_mutations (
                mutation_id, account_id, entity_type, entity_id, operation,
                opened_revision, enc_payload, created_at, attempts, last_error
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);
            """
        let stmt = try prepare(handle, sql: sql)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: mutation.mutationID)
        bindText(stmt, index: 2, value: mutation.accountID)
        bindText(stmt, index: 3, value: mutation.entityType.rawValue)
        bindText(stmt, index: 4, value: mutation.entityID)
        bindText(stmt, index: 5, value: mutation.operation.rawValue)
        bindOptionalText(stmt, index: 6, value: mutation.openedRevision)
        bindBlob(stmt, index: 7, value: mutation.encPayload)
        sqlite3_bind_double(stmt, 8, mutation.createdAt.timeIntervalSince1970)
        sqlite3_bind_int(stmt, 9, Int32(mutation.attempts))
        bindOptionalText(stmt, index: 10, value: mutation.lastError)
        try stepDone(handle, stmt: stmt, context: "insertOrReplaceOutboxMutation")
    }

    private func writeDisplayIndexRow(
        _ handle: OpaquePointer,
        row: SealedDisplayIndexRow,
        tokens: [DisplayIndexToken],
        accountID: String
    ) throws {
        let delTokens = try prepare(handle, sql: "DELETE FROM display_index_tokens WHERE account_id = ?1 AND cipher_id = ?2;")
        defer { sqlite3_finalize(delTokens) }
        bindText(delTokens, index: 1, value: accountID)
        bindText(delTokens, index: 2, value: row.cipherID)
        try stepDone(handle, stmt: delTokens, context: "writeDisplayIndexRow.clearTokens")

        let upsert = try prepare(handle, sql: """
            INSERT OR REPLACE INTO display_index (account_id, cipher_id, kind_flags, enc_index_blob, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5);
            """)
        defer { sqlite3_finalize(upsert) }
        bindText(upsert, index: 1, value: accountID)
        bindText(upsert, index: 2, value: row.cipherID)
        sqlite3_bind_int(upsert, 3, Int32(row.kindFlags))
        bindBlob(upsert, index: 4, value: row.encIndexBlob)
        sqlite3_bind_double(upsert, 5, row.updatedAt.timeIntervalSince1970)
        try stepDone(handle, stmt: upsert, context: "writeDisplayIndexRow.upsert")

        let tokStmt = try prepare(handle, sql: """
            INSERT OR IGNORE INTO display_index_tokens (account_id, token_kind, token_hash, cipher_id)
            VALUES (?1, ?2, ?3, ?4);
            """)
        defer { sqlite3_finalize(tokStmt) }
        for token in tokens {
            sqlite3_reset(tokStmt)
            sqlite3_clear_bindings(tokStmt)
            bindText(tokStmt, index: 1, value: accountID)
            sqlite3_bind_int(tokStmt, 2, Int32(token.kind.rawValue))
            bindBlob(tokStmt, index: 3, value: token.hash)
            bindText(tokStmt, index: 4, value: row.cipherID)
            try stepDone(handle, stmt: tokStmt, context: "writeDisplayIndexRow.token")
        }
    }

    private func loadLocalStateRow(
        _ handle: OpaquePointer,
        accountID: String
    ) throws -> (VaultSyncState, [[String]], AccountLocalState) {
        let stmt = try prepare(handle, sql: """
            SELECT sync_state_json, equivalent_domains_json, local_state_json
            FROM local_state WHERE account_id = ?1 LIMIT 1;
            """)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: accountID)
        let step = sqlite3_step(stmt)
        if step == SQLITE_DONE {
            return (VaultSyncState(), [], AccountLocalState())
        }
        guard step == SQLITE_ROW,
              let syncJSON = columnText(stmt, index: 0),
              let eqJSON = columnText(stmt, index: 1),
              let localJSON = columnText(stmt, index: 2) else {
            throw Self.classifyError(handle, context: "loadLocalStateRow")
        }
        let decoder = BitwardenJSON.decoder()
        return (
            try decodeJSONString(VaultSyncState.self, from: syncJSON, decoder: decoder),
            try decodeJSONString([[String]].self, from: eqJSON, decoder: decoder),
            try decodeJSONString(AccountLocalState.self, from: localJSON, decoder: decoder)
        )
    }

    private func saveLocalStateRow(
        _ handle: OpaquePointer,
        accountID: String,
        syncState: VaultSyncState,
        equivalentDomains: [[String]],
        localState: AccountLocalState
    ) throws {
        let encoder = BitwardenJSON.encoder()
        let syncJSON = try encodeJSONString(syncState, encoder: encoder)
        let eqJSON = try encodeJSONString(equivalentDomains, encoder: encoder)
        let localJSON = try encodeJSONString(localState, encoder: encoder)
        let stmt = try prepare(handle, sql: """
            INSERT OR REPLACE INTO local_state (account_id, sync_state_json, equivalent_domains_json, local_state_json)
            VALUES (?1, ?2, ?3, ?4);
            """)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: accountID)
        bindText(stmt, index: 2, value: syncJSON)
        bindText(stmt, index: 3, value: eqJSON)
        bindText(stmt, index: 4, value: localJSON)
        try stepDone(handle, stmt: stmt, context: "saveLocalStateRow")
    }

    private func decodeAccountRow(_ stmt: OpaquePointer, decoder: JSONDecoder) throws -> StoredAccount {
        guard let id = columnText(stmt, index: 0),
              let email = columnText(stmt, index: 1),
              let serverURL = columnText(stmt, index: 3),
              let kdfJSON = columnText(stmt, index: 6),
              let protectedUserKey = columnText(stmt, index: 8),
              let sessionIDRaw = columnText(stmt, index: 11),
              let sessionID = UUID(uuidString: sessionIDRaw),
              let statusRaw = columnText(stmt, index: 12),
              let status = AccountSessionStatus(rawValue: statusRaw) else {
            throw VaultStorageError.decodingFailed("Corrupt accounts row.")
        }
        let kdfConfig = try decodeJSONString(KdfParameters.self, from: kdfJSON, decoder: decoder)
        return StoredAccount(
            id: id,
            email: email,
            name: columnText(stmt, index: 2),
            serverURL: serverURL,
            identityURL: columnText(stmt, index: 4),
            apiURL: columnText(stmt, index: 5),
            kdfConfig: kdfConfig,
            kdfSalt: columnText(stmt, index: 7),
            protectedUserKey: protectedUserKey,
            securityStamp: columnText(stmt, index: 9),
            biometricUnlockEnabled: sqlite3_column_int(stmt, 10) != 0,
            sessionID: sessionID,
            sessionStatus: status,
            createdAt: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 14)),
            lastSyncDate: columnOptionalDate(stmt, index: 15)
        )
    }

    private func queryHasActiveAccount(_ handle: OpaquePointer) throws -> Bool {
        let stmt = try prepare(handle, sql: "SELECT 1 FROM accounts WHERE is_active = 1 LIMIT 1;")
        defer { sqlite3_finalize(stmt) }
        return sqlite3_step(stmt) == SQLITE_ROW
    }

    // MARK: - Low-Level SQLite3 Helpers

    private func withTransaction<T>(_ handle: OpaquePointer, _ body: () throws -> T) throws -> T {
        try exec(handle, sql: "BEGIN IMMEDIATE;")
        do {
            let value = try body()
            try exec(handle, sql: "COMMIT;")
            return value
        } catch {
            _ = sqlite3_exec(handle, "ROLLBACK;", nil, nil, nil)
            throw error
        }
    }

    private func exec(_ handle: OpaquePointer, sql: String) throws {
        var errPtr: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(handle, sql, nil, nil, &errPtr)
        defer { if let errPtr { sqlite3_free(errPtr) } }
        guard rc == SQLITE_OK else {
            let msg = errPtr.map { String(cString: $0) } ?? String(cString: sqlite3_errmsg(handle))
            if rc == SQLITE_CORRUPT || rc == SQLITE_NOTADB {
                throw VaultStorageError.corruptDatabase(msg)
            }
            throw VaultStorageError.queryFailed(msg)
        }
    }

    private func prepare(_ handle: OpaquePointer, sql: String) throws -> OpaquePointer {
        var stmt: OpaquePointer?
        let rc = sqlite3_prepare_v2(handle, sql, -1, &stmt, nil)
        guard rc == SQLITE_OK, let prepared = stmt else {
            throw Self.classifyError(handle, context: "prepare", code: rc)
        }
        return prepared
    }

    private func stepDone(_ handle: OpaquePointer, stmt: OpaquePointer, context: String) throws {
        let rc = sqlite3_step(stmt)
        guard rc == SQLITE_DONE else {
            throw Self.classifyError(handle, context: context, code: rc)
        }
    }

    private static func classifyError(
        _ handle: OpaquePointer,
        context: String,
        code: Int32? = nil
    ) -> VaultStorageError {
        let rc = code ?? sqlite3_errcode(handle)
        let msg = "\(context): \(String(cString: sqlite3_errmsg(handle))) (code \(rc))"
        if rc == SQLITE_CORRUPT || rc == SQLITE_NOTADB {
            return .corruptDatabase(msg)
        }
        return .queryFailed(msg)
    }

    private func bindText(_ stmt: OpaquePointer, index: Int32, value: String) {
        _ = value.withCString { cstr in
            sqlite3_bind_text(stmt, index, cstr, -1, sqliteTransient)
        }
    }

    private func bindOptionalText(_ stmt: OpaquePointer, index: Int32, value: String?) {
        if let value {
            bindText(stmt, index: index, value: value)
        } else {
            sqlite3_bind_null(stmt, index)
        }
    }

    private func bindOptionalDate(_ stmt: OpaquePointer, index: Int32, value: Date?) {
        if let value {
            sqlite3_bind_double(stmt, index, value.timeIntervalSince1970)
        } else {
            sqlite3_bind_null(stmt, index)
        }
    }

    private func bindBlob(_ stmt: OpaquePointer, index: Int32, value: Data) {
        if value.isEmpty {
            sqlite3_bind_zeroblob(stmt, index, 0)
        } else {
            _ = value.withUnsafeBytes { raw in
                sqlite3_bind_blob(stmt, index, raw.baseAddress, Int32(raw.count), sqliteTransient)
            }
        }
    }

    private func columnText(_ stmt: OpaquePointer, index: Int32) -> String? {
        guard sqlite3_column_type(stmt, index) != SQLITE_NULL,
              let ptr = sqlite3_column_text(stmt, index) else {
            return nil
        }
        return String(cString: ptr)
    }

    private func columnBlob(_ stmt: OpaquePointer, index: Int32) -> Data {
        guard sqlite3_column_type(stmt, index) != SQLITE_NULL,
              let ptr = sqlite3_column_blob(stmt, index) else {
            return Data()
        }
        let count = Int(sqlite3_column_bytes(stmt, index))
        return count > 0 ? Data(bytes: ptr, count: count) : Data()
    }

    private func columnOptionalDate(_ stmt: OpaquePointer, index: Int32) -> Date? {
        guard sqlite3_column_type(stmt, index) != SQLITE_NULL else { return nil }
        return Date(timeIntervalSince1970: sqlite3_column_double(stmt, index))
    }

    private func encodeJSONString<T: Encodable>(_ value: T, encoder: JSONEncoder = BitwardenJSON.encoder()) throws -> String {
        do {
            let data = try encoder.encode(value)
            guard let string = String(data: data, encoding: .utf8) else {
                throw VaultStorageError.encodingFailed("Non-UTF8 JSON payload.")
            }
            return string
        } catch let error as VaultStorageError {
            throw error
        } catch {
            throw VaultStorageError.encodingFailed(error.localizedDescription)
        }
    }

    private func decodeJSONString<T: Decodable>(
        _ type: T.Type,
        from json: String,
        decoder: JSONDecoder = BitwardenJSON.decoder()
    ) throws -> T {
        do {
            return try decoder.decode(type, from: Data(json.utf8))
        } catch {
            throw VaultStorageError.decodingFailed("\(T.self): \(error.localizedDescription)")
        }
    }

    // MARK: - Filesystem Hardening

    private static func ensurePrivateDirectory(_ url: URL) throws {
        do {
            var attrs: [FileAttributeKey: Any] = [.posixPermissions: NSNumber(value: 0o700)]
            #if os(iOS)
            attrs[.protectionKey] = FileProtectionType.completeUntilFirstUserAuthentication
            #endif
            try FileManager.default.createDirectory(
                at: url,
                withIntermediateDirectories: true,
                attributes: attrs
            )
            try? FileManager.default.setAttributes(attrs, ofItemAtPath: url.path)
            var mutableURL = url
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? mutableURL.setResourceValues(values)
        } catch {
            throw VaultStorageError.directoryCreationFailed(error.localizedDescription)
        }
    }

    private static func hardenDatabaseFile(_ url: URL) throws {
        var attrs: [FileAttributeKey: Any] = [.posixPermissions: NSNumber(value: 0o600)]
        #if os(iOS)
        attrs[.protectionKey] = FileProtectionType.completeUntilFirstUserAuthentication
        #endif
        try? FileManager.default.setAttributes(attrs, ofItemAtPath: url.path)
        var mutableURL = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(values)
    }
}
