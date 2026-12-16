import Dispatch
import Foundation
import SQLite3
import VaultPrimitives

private let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

/// Typed SQLite parameter value for concise prepared-statement binding.
private enum SQLValue {
    case text(String)
    case optionalText(String?)
    case int(Int32)
    case double(Double)
    case optionalDate(Date?)
    case blob(Data)
}

/// Native zero-dependency SQLite3 storage actor (`openvault.sqlite3`) backed by Apple's system
/// `libsqlite3`, running on a dedicated `DispatchSerialQueue` executor off Swift's cooperative pool.
///
/// Key invariants:
/// - Reuses cached `sqlite3_stmt` handles and finalizes all of them before `sqlite3_close_v2` so
///   `closeConnection()` releases every file descriptor immediately (eliminating iOS `0xdead10cc`).
/// - Opens existing databases read-only (`SQLITE_OPEN_READONLY`) for read queries and upgrades to
///   read-write on demand, never executing write-locking `PRAGMA journal_mode` on routine opens.
/// - Wraps all read-modify-write mutations (`mutateAccount`, `mutatePolicy`, `mutateLocalState`,
///   etc.) in `BEGIN IMMEDIATE` transactions and never silently swallows read/decode failures.
public actor VaultSQLiteStore {
    public nonisolated let rootDirectory: URL
    public nonisolated var databaseURL: URL {
        rootDirectory.appendingPathComponent("openvault.sqlite3", isDirectory: false)
    }

    private nonisolated let ioQueue = DispatchSerialQueue(label: "dev.moooyo.openvault.sqlite", qos: .userInitiated)
    public nonisolated var unownedExecutor: UnownedSerialExecutor { ioQueue.asUnownedSerialExecutor() }

    private var db: OpaquePointer?
    private var isReadOnlyHandle: Bool = false
    private var statementCache: [String: OpaquePointer] = [:]

    private let maxGeneratorHistoryCount = 100
    private let maxPasskeyReceiptsCount = 500
    private static let schemaVersion: Int32 = 1

    public init(rootDirectory: URL) throws {
        self.rootDirectory = rootDirectory
        try Self.ensurePrivateDirectory(rootDirectory)
    }

    isolated deinit {
        for stmt in statementCache.values {
            sqlite3_finalize(stmt)
        }
        statementCache.removeAll()
        if let db {
            sqlite3_close_v2(db)
        }
    }

    // MARK: - Connection Lifecycle

    /// Finalizes all cached statements and closes the underlying `sqlite3` handle immediately so
    /// zero file descriptors or locks remain open while locked or backgrounded on iOS (`0xdead10cc`).
    public func closeConnection() {
        for stmt in statementCache.values {
            sqlite3_finalize(stmt)
        }
        statementCache.removeAll()
        if let handle = db {
            sqlite3_close_v2(handle)
            db = nil
        }
        isReadOnlyHandle = false
    }

    /// Releases any open SQLite handle and page caches without modifying persisted data.
    public func evictMemoryCaches() {
        closeConnection()
    }

    /// Returns whether the actor currently holds an open SQLite handle (diagnostic/test helper).
    public var hasOpenConnection: Bool { db != nil }

    private func ensureOpen(readOnly: Bool = false) throws -> OpaquePointer {
        if let db {
            if readOnly || !isReadOnlyHandle {
                return db
            }
            // Upgrade an active read-only handle to read-write.
            closeConnection()
        }

        let path = databaseURL.path
        let fileExists = FileManager.default.fileExists(atPath: path)

        // Read-only fast path when database already exists and is initialized.
        if readOnly && fileExists {
            var roHandle: OpaquePointer?
            let rc = sqlite3_open_v2(path, &roHandle, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX, nil)
            if rc == SQLITE_OK, let opened = roHandle {
                do {
                    try exec(opened, sql: "PRAGMA busy_timeout = 5000;")
                    if try readUserVersion(opened) >= Self.schemaVersion {
                        self.db = opened
                        self.isReadOnlyHandle = true
                        return opened
                    }
                    // Schema needs initialization; fall through to read-write open.
                    sqlite3_close_v2(opened)
                } catch {
                    sqlite3_close_v2(opened)
                    throw error
                }
            } else if let roHandle {
                sqlite3_close_v2(roHandle)
            }
        }

        try Self.ensurePrivateDirectory(rootDirectory)
        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX
        let rc = sqlite3_open_v2(path, &handle, flags, nil)
        guard rc == SQLITE_OK, let opened = handle else {
            let msg = handle.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "sqlite3_open_v2 returned \(rc)"
            if let handle { sqlite3_close_v2(handle) }
            throw VaultStorageError.databaseOpenFailed(msg)
        }

        do {
            if !fileExists {
                Self.hardenDatabaseFile(databaseURL)
            }
            // Connection-local pragmas only (no write lock acquired on routine open).
            try exec(opened, sql: """
                PRAGMA busy_timeout = 5000;
                PRAGMA synchronous = NORMAL;
                PRAGMA foreign_keys = ON;
                """)
            try initializeSchemaIfNeeded(opened)
        } catch {
            sqlite3_close_v2(opened)
            throw error
        }

        self.db = opened
        self.isReadOnlyHandle = false
        return opened
    }

    private func readUserVersion(_ handle: OpaquePointer) throws -> Int32 {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(handle, "PRAGMA user_version;", -1, &stmt, nil) == SQLITE_OK else {
            throw Self.classifyError(handle, context: "PRAGMA user_version")
        }
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_step(stmt) == SQLITE_ROW else {
            throw Self.classifyError(handle, context: "read user_version")
        }
        return sqlite3_column_int(stmt, 0)
    }

    private func initializeSchemaIfNeeded(_ handle: OpaquePointer) throws {
        if try readUserVersion(handle) >= Self.schemaVersion {
            return
        }
        // Set DELETE journal mode once during schema initialization (eliminates WAL -shm mmap locks).
        try exec(handle, sql: "PRAGMA journal_mode = DELETE;")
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
        Self.hardenDatabaseFile(databaseURL)
    }

    // MARK: - Accounts Registry

    private static let selectAccountColumns = """
        account_id, email, name, server_url, identity_url, api_url,
        kdf_json, kdf_salt, protected_user_key, security_stamp,
        biometric_unlock_enabled, session_id, session_status, is_active,
        created_at, last_sync_date
        """

    public func loadRegistry() throws -> AccountsRegistry {
        let handle = try ensureOpen(readOnly: true)
        let decoder = BitwardenJSON.decoder()
        var accountsMap: [String: StoredAccount] = [:]
        var activeID: String?
        try query(handle, sql: "SELECT \(Self.selectAccountColumns) FROM accounts;", context: "loadRegistry") { stmt in
            let account = try decodeAccountRow(stmt, decoder: decoder)
            accountsMap[account.id] = account
            if sqlite3_column_int(stmt, 13) != 0 { activeID = account.id }
        }
        return AccountsRegistry(activeAccountID: activeID, accounts: accountsMap)
    }

    public func accounts() throws -> [StoredAccount] {
        try loadRegistry().accounts.values.sorted {
            if $0.createdAt != $1.createdAt { return $0.createdAt < $1.createdAt }
            return $0.email.localizedCaseInsensitiveCompare($1.email) == .orderedAscending
        }
    }

    public func account(id: String) throws -> StoredAccount? {
        guard !id.isEmpty else { return nil }
        let handle = try ensureOpen(readOnly: true)
        return try loadAccountRow(handle, id: id)
    }

    public func activeAccountID() throws -> String? {
        let handle = try ensureOpen(readOnly: true)
        if let active: String = try queryOne(
            handle,
            sql: "SELECT account_id FROM accounts WHERE is_active = 1 LIMIT 1;",
            context: "activeAccountID",
            map: { columnText($0, index: 0) }
        ) {
            return active
        }
        return try queryOne(
            handle,
            sql: "SELECT account_id FROM accounts ORDER BY created_at ASC LIMIT 1;",
            context: "activeAccountID.fallback",
            map: { columnText($0, index: 0) }
        )
    }

    public func upsertAccount(_ account: StoredAccount, setActive: Bool = false) throws {
        guard !account.id.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        try withTransaction(handle) {
            try writeAccountRow(handle, account: account, setActive: setActive)
        }
    }

    @discardableResult
    public func mutateAccount(
        id: String,
        _ body: (inout StoredAccount) -> Void
    ) throws -> StoredAccount? {
        guard !id.isEmpty else { return nil }
        let handle = try ensureOpen()
        return try withTransaction(handle) {
            guard var current = try loadAccountRow(handle, id: id) else { return nil }
            let before = current
            body(&current)
            guard current != before else { return current }
            try writeAccountRow(handle, account: current, setActive: false)
            return current
        }
    }

    public func setActiveAccount(id: String?) throws {
        let handle = try ensureOpen()
        try withTransaction(handle) {
            if let id, try loadAccountRow(handle, id: id) == nil {
                throw VaultStorageError.invalidAccountID
            }
            try run(handle, sql: "UPDATE accounts SET is_active = 0;", context: "setActiveAccount.clear")
            if let id {
                try run(
                    handle,
                    sql: "UPDATE accounts SET is_active = 1 WHERE account_id = ?1;",
                    bindings: [.text(id)],
                    context: "setActiveAccount.set"
                )
            }
        }
    }

    public func deleteAccount(id: String) throws {
        guard !id.isEmpty else { return }
        let handle = try ensureOpen()
        try withTransaction(handle) {
            let statements = [
                "DELETE FROM outbox_mutations WHERE account_id = ?1;",
                "DELETE FROM display_index_tokens WHERE account_id = ?1;",
                "DELETE FROM display_index WHERE account_id = ?1;",
                "DELETE FROM local_state WHERE account_id = ?1;",
                "DELETE FROM folders WHERE account_id = ?1;",
                "DELETE FROM ciphers WHERE account_id = ?1;",
                "DELETE FROM accounts WHERE account_id = ?1;",
            ]
            for sql in statements {
                try run(handle, sql: sql, bindings: [.text(id)], context: "deleteAccount")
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
        let handle = try ensureOpen(readOnly: true)
        return try loadPolicyRow(handle)
    }

    public func savePolicy(_ policy: CorePolicySnapshot) throws {
        let handle = try ensureOpen()
        try withTransaction(handle) {
            try writePolicyRow(handle, policy: policy)
        }
    }

    @discardableResult
    public func mutatePolicy(_ body: (inout CorePolicySnapshot) -> Void) throws -> CorePolicySnapshot {
        let handle = try ensureOpen()
        return try withTransaction(handle) {
            var current = try loadPolicyRow(handle)
            body(&current)
            try writePolicyRow(handle, policy: current)
            return current
        }
    }

    // MARK: - O(1) Granular Cipher & Folder Operations

    public func cipher(accountID: String, id: String) throws -> CipherResponse? {
        guard !accountID.isEmpty, !id.isEmpty else { return nil }
        let handle = try ensureOpen(readOnly: true)
        return try queryOne(
            handle,
            sql: "SELECT enc_json FROM ciphers WHERE account_id = ?1 AND cipher_id = ?2 LIMIT 1;",
            bindings: [.text(accountID), .text(id)],
            context: "cipher(accountID:id:)"
        ) { stmt in
            guard let json = columnText(stmt, index: 0) else {
                throw VaultStorageError.decodingFailed("Missing enc_json in ciphers row.")
            }
            return try decodeJSONString(CipherResponse.self, from: json)
        }
    }

    public func allCiphers(accountID: String) throws -> [CipherResponse] {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen(readOnly: true)
        let decoder = BitwardenJSON.decoder()
        return try queryRows(
            handle,
            sql: "SELECT enc_json FROM ciphers WHERE account_id = ?1;",
            bindings: [.text(accountID)],
            context: "allCiphers"
        ) { stmt in
            guard let json = columnText(stmt, index: 0) else {
                throw VaultStorageError.decodingFailed("Missing enc_json in ciphers row.")
            }
            return try decodeJSONString(CipherResponse.self, from: json, decoder: decoder)
        }
    }

    public func ciphers(accountID: String, type: CipherType) throws -> [CipherResponse] {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen(readOnly: true)
        let decoder = BitwardenJSON.decoder()
        return try queryRows(
            handle,
            sql: "SELECT enc_json FROM ciphers WHERE account_id = ?1 AND type = ?2;",
            bindings: [.text(accountID), .int(Int32(type.rawValue))],
            context: "ciphers(accountID:type:)"
        ) { stmt in
            guard let json = columnText(stmt, index: 0) else {
                throw VaultStorageError.decodingFailed("Missing enc_json in ciphers row.")
            }
            return try decodeJSONString(CipherResponse.self, from: json, decoder: decoder)
        }
    }

    public func cipherCount(accountID: String) throws -> Int {
        guard !accountID.isEmpty else { return 0 }
        let handle = try ensureOpen(readOnly: true)
        return try queryInt(
            handle,
            sql: "SELECT COUNT(*) FROM ciphers WHERE account_id = ?1;",
            bindings: [.text(accountID)],
            context: "cipherCount"
        )
    }

    public func folderCount(accountID: String) throws -> Int {
        guard !accountID.isEmpty else { return 0 }
        let handle = try ensureOpen(readOnly: true)
        return try queryInt(
            handle,
            sql: "SELECT COUNT(*) FROM folders WHERE account_id = ?1;",
            bindings: [.text(accountID)],
            context: "folderCount"
        )
    }

    public func upsertCipher(_ cipher: CipherResponse, accountID: String) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        try withTransaction(handle) {
            try insertOrReplaceCipher(handle, cipher: cipher, accountID: accountID, encoder: BitwardenJSON.encoder())
        }
    }

    public func deleteCipher(id: String, accountID: String) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        try withTransaction(handle) {
            try run(
                handle,
                sql: "DELETE FROM ciphers WHERE account_id = ?1 AND cipher_id = ?2;",
                bindings: [.text(accountID), .text(id)],
                context: "deleteCipher"
            )
            try run(
                handle,
                sql: "DELETE FROM display_index WHERE account_id = ?1 AND cipher_id = ?2;",
                bindings: [.text(accountID), .text(id)],
                context: "deleteCipherDisplayIndex"
            )
        }
    }

    public func upsertFolder(_ folder: FolderResponse, accountID: String) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        try withTransaction(handle) {
            try insertOrReplaceFolder(handle, folder: folder, accountID: accountID, encoder: BitwardenJSON.encoder())
        }
    }

    public func deleteFolder(id: String, accountID: String) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        let decoder = BitwardenJSON.decoder()
        let encoder = BitwardenJSON.encoder()

        try withTransaction(handle) {
            try run(
                handle,
                sql: "DELETE FROM folders WHERE account_id = ?1 AND folder_id = ?2;",
                bindings: [.text(accountID), .text(id)],
                context: "deleteFolder"
            )
            let affected: [CipherResponse] = try queryRows(
                handle,
                sql: "SELECT enc_json FROM ciphers WHERE account_id = ?1 AND folder_id = ?2;",
                bindings: [.text(accountID), .text(id)],
                context: "deleteFolder.selectAffected"
            ) { stmt in
                guard let json = columnText(stmt, index: 0) else {
                    throw VaultStorageError.decodingFailed("Missing enc_json in ciphers row.")
                }
                var c = try decodeJSONString(CipherResponse.self, from: json, decoder: decoder)
                c.folderId = nil
                return c
            }
            for updated in affected {
                try insertOrReplaceCipher(handle, cipher: updated, accountID: accountID, encoder: encoder)
            }
        }
    }

    // MARK: - Vault Cache & Atomic Full Sync

    public func loadSyncMetadata(accountID: String) throws -> (syncState: VaultSyncState, equivalentDomains: [[String]]) {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen(readOnly: true)
        let row = try loadLocalStateRow(handle, accountID: accountID)
        return (row.0, row.1)
    }

    public func touchLastSyncDate(_ date: Date, accountID: String) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        try withTransaction(handle) {
            try run(
                handle,
                sql: "UPDATE accounts SET last_sync_date = ?1 WHERE account_id = ?2;",
                bindings: [.double(date.timeIntervalSince1970), .text(accountID)],
                context: "touchLastSyncDate.account"
            )
            var existing = try loadLocalStateRow(handle, accountID: accountID)
            existing.0.lastSyncDate = date
            try saveLocalStateRow(
                handle,
                accountID: accountID,
                syncState: existing.0,
                equivalentDomains: existing.1,
                localState: existing.2
            )
        }
    }

    public func loadVaultCache(accountID: String) throws -> VaultCache {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen(readOnly: true)
        let decoder = BitwardenJSON.decoder()

        var ciphersMap: [String: CipherResponse] = [:]
        try query(
            handle,
            sql: "SELECT enc_json FROM ciphers WHERE account_id = ?1;",
            bindings: [.text(accountID)],
            context: "loadVaultCache.ciphers"
        ) { stmt in
            guard let json = columnText(stmt, index: 0) else {
                throw VaultStorageError.decodingFailed("Missing enc_json in ciphers row.")
            }
            let c = try decodeJSONString(CipherResponse.self, from: json, decoder: decoder)
            ciphersMap[c.id] = c
        }

        var foldersMap: [String: FolderResponse] = [:]
        try query(
            handle,
            sql: "SELECT enc_json FROM folders WHERE account_id = ?1;",
            bindings: [.text(accountID)],
            context: "loadVaultCache.folders"
        ) { stmt in
            guard let json = columnText(stmt, index: 0) else {
                throw VaultStorageError.decodingFailed("Missing enc_json in folders row.")
            }
            let f = try decodeJSONString(FolderResponse.self, from: json, decoder: decoder)
            foldersMap[f.id] = f
        }

        let meta = try loadLocalStateRow(handle, accountID: accountID)
        return VaultCache(
            ciphers: ciphersMap,
            folders: foldersMap,
            syncState: meta.0,
            equivalentDomains: meta.1
        )
    }

    public func saveVaultCache(_ cache: VaultCache, accountID: String) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        let encoder = BitwardenJSON.encoder()

        try withTransaction(handle) {
            try run(handle, sql: "DELETE FROM ciphers WHERE account_id = ?1;", bindings: [.text(accountID)], context: "saveVaultCache.deleteCiphers")
            for cipher in cache.ciphers.values {
                try insertOrReplaceCipher(handle, cipher: cipher, accountID: accountID, encoder: encoder)
            }

            try run(handle, sql: "DELETE FROM folders WHERE account_id = ?1;", bindings: [.text(accountID)], context: "saveVaultCache.deleteFolders")
            for folder in cache.folders.values {
                try insertOrReplaceFolder(handle, folder: folder, accountID: accountID, encoder: encoder)
            }

            let existingLocal = try loadLocalStateRow(handle, accountID: accountID).2
            try saveLocalStateRow(
                handle,
                accountID: accountID,
                syncState: cache.syncState,
                equivalentDomains: cache.equivalentDomains,
                localState: existingLocal
            )

            if let syncDate = cache.syncState.lastSyncDate {
                try run(
                    handle,
                    sql: "UPDATE accounts SET last_sync_date = ?1 WHERE account_id = ?2;",
                    bindings: [.double(syncDate.timeIntervalSince1970), .text(accountID)],
                    context: "saveVaultCache.updateAccountLastSync"
                )
            }
        }
    }

    public func clearVaultCache(accountID: String) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        let emptySyncJSON = try encodeJSONString(VaultSyncState())
        let emptyEqJSON = try encodeJSONString([[String]]())
        try withTransaction(handle) {
            try run(handle, sql: "DELETE FROM ciphers WHERE account_id = ?1;", bindings: [.text(accountID)], context: "clearVaultCache.ciphers")
            try run(handle, sql: "DELETE FROM folders WHERE account_id = ?1;", bindings: [.text(accountID)], context: "clearVaultCache.folders")
            try run(handle, sql: "DELETE FROM display_index WHERE account_id = ?1;", bindings: [.text(accountID)], context: "clearVaultCache.displayIndex")
            try run(
                handle,
                sql: "UPDATE local_state SET sync_state_json = ?1, equivalent_domains_json = ?2 WHERE account_id = ?3;",
                bindings: [.text(emptySyncJSON), .text(emptyEqJSON), .text(accountID)],
                context: "clearVaultCache.resetSyncMeta"
            )
        }
    }

    // MARK: - Per-Account Local State (`local_state`)

    public func loadLocalState(accountID: String) throws -> AccountLocalState {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen(readOnly: true)
        return try loadLocalStateRow(handle, accountID: accountID).2
    }

    public func saveLocalState(_ state: AccountLocalState, accountID: String) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let bounded = boundLocalState(state)
        let handle = try ensureOpen()
        try withTransaction(handle) {
            let existing = try loadLocalStateRow(handle, accountID: accountID)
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
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        return try withTransaction(handle) {
            let existing = try loadLocalStateRow(handle, accountID: accountID)
            var state = existing.2
            let result = try body(&state)
            try saveLocalStateRow(
                handle,
                accountID: accountID,
                syncState: existing.0,
                equivalentDomains: existing.1,
                localState: boundLocalState(state)
            )
            return result
        }
    }

    private func boundLocalState(_ state: AccountLocalState) -> AccountLocalState {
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
        return bounded
    }

    // MARK: - Outbox Queue (`outbox_mutations`)

    public func enqueueOutboxMutation(_ mutation: OutboxMutation) throws {
        guard !mutation.accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        try withTransaction(handle) {
            try insertOrReplaceOutboxMutation(handle, mutation: mutation)
        }
    }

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
                try run(handle, sql: "DELETE FROM ciphers WHERE account_id = ?1 AND cipher_id = ?2;", bindings: [.text(accountID), .text(deletedCipherID)], context: "optimisticDeleteCipher")
                try run(handle, sql: "DELETE FROM display_index WHERE account_id = ?1 AND cipher_id = ?2;", bindings: [.text(accountID), .text(deletedCipherID)], context: "optimisticDeleteDisplayIndex")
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
        let handle = try ensureOpen(readOnly: true)
        let sql: String
        let bindings: [SQLValue]
        if let entityType {
            sql = """
                SELECT mutation_id, account_id, entity_type, entity_id, operation,
                       opened_revision, enc_payload, created_at, attempts, last_error
                FROM outbox_mutations
                WHERE account_id = ?1 AND entity_type = ?2
                ORDER BY created_at ASC;
                """
            bindings = [.text(accountID), .text(entityType.rawValue)]
        } else {
            sql = """
                SELECT mutation_id, account_id, entity_type, entity_id, operation,
                       opened_revision, enc_payload, created_at, attempts, last_error
                FROM outbox_mutations
                WHERE account_id = ?1
                ORDER BY created_at ASC;
                """
            bindings = [.text(accountID)]
        }
        return try queryRows(handle, sql: sql, bindings: bindings, context: "pendingOutboxMutations") { stmt in
            guard let mutationID = columnText(stmt, index: 0),
                  let acct = columnText(stmt, index: 1),
                  let entityRaw = columnText(stmt, index: 2),
                  let entityType = OutboxEntityType(rawValue: entityRaw),
                  let entityID = columnText(stmt, index: 3),
                  let opRaw = columnText(stmt, index: 4),
                  let operation = OutboxOperation(rawValue: opRaw) else {
                throw VaultStorageError.decodingFailed("Invalid outbox_mutations row.")
            }
            return OutboxMutation(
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
        }
    }

    public func pendingOutboxCount(accountID: String) throws -> Int {
        guard !accountID.isEmpty else { return 0 }
        let handle = try ensureOpen(readOnly: true)
        return try queryInt(
            handle,
            sql: "SELECT COUNT(*) FROM outbox_mutations WHERE account_id = ?1;",
            bindings: [.text(accountID)],
            context: "pendingOutboxCount"
        )
    }

    public func recordOutboxAttempt(mutationID: String, error: String?) throws {
        let handle = try ensureOpen()
        try run(
            handle,
            sql: "UPDATE outbox_mutations SET attempts = attempts + 1, last_error = ?1 WHERE mutation_id = ?2;",
            bindings: [.optionalText(error), .text(mutationID)],
            context: "recordOutboxAttempt"
        )
    }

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
                try run(handle, sql: "DELETE FROM ciphers WHERE account_id = ?1 AND cipher_id = ?2;", bindings: [.text(accountID), .text(tempID)], context: "completeOutbox.deleteTempCipher")
                try run(handle, sql: "DELETE FROM display_index WHERE account_id = ?1 AND cipher_id = ?2;", bindings: [.text(accountID), .text(tempID)], context: "completeOutbox.deleteTempDisplayIndex")
                if let realID = committedCipher?.id {
                    try run(
                        handle,
                        sql: "UPDATE outbox_mutations SET entity_id = ?1 WHERE account_id = ?2 AND entity_id = ?3 AND mutation_id != ?4;",
                        bindings: [.text(realID), .text(accountID), .text(tempID), .text(mutationID)],
                        context: "completeOutbox.remapTempEntityID"
                    )
                }
            }
            if let committedCipher {
                try insertOrReplaceCipher(handle, cipher: committedCipher, accountID: accountID, encoder: encoder)
            }
            if let displayIndexEntry {
                try writeDisplayIndexRow(handle, row: displayIndexEntry.row, tokens: displayIndexEntry.tokens, accountID: accountID)
            }
            try run(handle, sql: "DELETE FROM outbox_mutations WHERE mutation_id = ?1;", bindings: [.text(mutationID)], context: "completeOutbox.deleteMutation")
        }
    }

    public func removeOutboxMutation(mutationID: String) throws {
        let handle = try ensureOpen()
        try run(handle, sql: "DELETE FROM outbox_mutations WHERE mutation_id = ?1;", bindings: [.text(mutationID)], context: "removeOutboxMutation")
    }

    public func removeOutboxMutations(ids: [String]) throws {
        guard !ids.isEmpty else { return }
        let handle = try ensureOpen()
        try withTransaction(handle) {
            for id in ids {
                try run(handle, sql: "DELETE FROM outbox_mutations WHERE mutation_id = ?1;", bindings: [.text(id)], context: "removeOutboxMutations")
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
        try run(
            handle,
            sql: "DELETE FROM display_index WHERE account_id = ?1 AND cipher_id = ?2;",
            bindings: [.text(accountID), .text(cipherID)],
            context: "deleteDisplayIndexRow"
        )
    }

    public func displayIndexRow(cipherID: String, accountID: String) throws -> SealedDisplayIndexRow? {
        guard !accountID.isEmpty else { return nil }
        let handle = try ensureOpen(readOnly: true)
        return try queryOne(
            handle,
            sql: "SELECT cipher_id, kind_flags, enc_index_blob, updated_at FROM display_index WHERE account_id = ?1 AND cipher_id = ?2 LIMIT 1;",
            bindings: [.text(accountID), .text(cipherID)],
            context: "displayIndexRow",
            map: decodeDisplayIndexRow
        )
    }

    public func allDisplayIndexRows(
        accountID: String,
        requiredKindMask: Int = 0
    ) throws -> [SealedDisplayIndexRow] {
        guard !accountID.isEmpty else { return [] }
        let handle = try ensureOpen(readOnly: true)
        if requiredKindMask != 0 {
            return try queryRows(
                handle,
                sql: "SELECT cipher_id, kind_flags, enc_index_blob, updated_at FROM display_index WHERE account_id = ?1 AND (kind_flags & ?2) != 0;",
                bindings: [.text(accountID), .int(Int32(requiredKindMask))],
                context: "allDisplayIndexRows",
                map: decodeDisplayIndexRow
            )
        }
        return try queryRows(
            handle,
            sql: "SELECT cipher_id, kind_flags, enc_index_blob, updated_at FROM display_index WHERE account_id = ?1;",
            bindings: [.text(accountID)],
            context: "allDisplayIndexRows",
            map: decodeDisplayIndexRow
        )
    }

    public func replaceAllDisplayIndex(
        accountID: String,
        entries: [(row: SealedDisplayIndexRow, tokens: [DisplayIndexToken])]
    ) throws {
        guard !accountID.isEmpty else { throw VaultStorageError.invalidAccountID }
        let handle = try ensureOpen()
        try withTransaction(handle) {
            try run(handle, sql: "DELETE FROM display_index WHERE account_id = ?1;", bindings: [.text(accountID)], context: "replaceAllDisplayIndex.delete")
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
        let handle = try ensureOpen(readOnly: true)
        let sql = """
            SELECT d.cipher_id, d.kind_flags, d.enc_index_blob, d.updated_at
            FROM display_index d
            INNER JOIN display_index_tokens t
                ON d.account_id = t.account_id AND d.cipher_id = t.cipher_id
            WHERE t.account_id = ?1 AND t.token_kind = ?2 AND t.token_hash = ?3;
            """
        return try queryRows(
            handle,
            sql: sql,
            bindings: [.text(accountID), .int(Int32(tokenKind.rawValue)), .blob(tokenHash)],
            context: "lookupDisplayIndexRows",
            map: decodeDisplayIndexRow
        )
    }

    // MARK: - Private Row Helpers

    private func loadAccountRow(_ handle: OpaquePointer, id: String) throws -> StoredAccount? {
        let decoder = BitwardenJSON.decoder()
        return try queryOne(
            handle,
            sql: "SELECT \(Self.selectAccountColumns) FROM accounts WHERE account_id = ?1 LIMIT 1;",
            bindings: [.text(id)],
            context: "account(id:)"
        ) { try decodeAccountRow($0, decoder: decoder) }
    }

    private func writeAccountRow(_ handle: OpaquePointer, account: StoredAccount, setActive: Bool) throws {
        let kdfJSON = try encodeJSONString(account.kdfConfig)
        let shouldActivate = try setActive || !queryHasActiveAccount(handle)
        if shouldActivate {
            try run(handle, sql: "UPDATE accounts SET is_active = 0;", context: "upsertAccount.clearActive")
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
        try run(
            handle,
            sql: sql,
            bindings: [
                .text(account.id),
                .text(account.email),
                .optionalText(account.name),
                .text(account.serverURL),
                .optionalText(account.identityURL),
                .optionalText(account.apiURL),
                .text(kdfJSON),
                .optionalText(account.kdfSalt),
                .text(account.protectedUserKey),
                .optionalText(account.securityStamp),
                .int(account.biometricUnlockEnabled ? 1 : 0),
                .text(account.sessionID.uuidString),
                .text(account.sessionStatus.rawValue),
                .int(shouldActivate ? 1 : 0),
                .double(account.createdAt.timeIntervalSince1970),
                .optionalDate(account.lastSyncDate),
            ],
            context: "upsertAccount"
        )
    }

    private func loadPolicyRow(_ handle: OpaquePointer) throws -> CorePolicySnapshot {
        try queryOne(
            handle,
            sql: "SELECT policy_json FROM preferences WHERE singleton_id = 1 LIMIT 1;",
            context: "loadPolicy"
        ) { stmt in
            guard let json = columnText(stmt, index: 0) else {
                throw VaultStorageError.decodingFailed("Missing policy_json in preferences row.")
            }
            return try decodeJSONString(CorePolicySnapshot.self, from: json)
        } ?? CorePolicySnapshot()
    }

    private func writePolicyRow(_ handle: OpaquePointer, policy: CorePolicySnapshot) throws {
        let json = try encodeJSONString(policy)
        let sql = """
            INSERT INTO preferences (singleton_id, policy_json) VALUES (1, ?1)
            ON CONFLICT(singleton_id) DO UPDATE SET policy_json = excluded.policy_json;
            """
        try run(handle, sql: sql, bindings: [.text(json)], context: "savePolicy")
    }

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
        try run(
            handle,
            sql: sql,
            bindings: [
                .text(accountID),
                .text(cipher.id),
                .int(Int32(cipher.type.rawValue)),
                .optionalText(cipher.folderId),
                .int(cipher.favorite ? 1 : 0),
                .int(Int32(cipher.reprompt)),
                .text(cipher.revision.rawValue),
                .optionalDate(cipher.deletedDate),
                .optionalDate(cipher.archivedDate),
                .text(json),
            ],
            context: "insertOrReplaceCipher"
        )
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
        try run(
            handle,
            sql: sql,
            bindings: [
                .text(accountID),
                .text(folder.id),
                .text(BitwardenJSON.formatISO8601Date(folder.revisionDate)),
                .text(json),
            ],
            context: "insertOrReplaceFolder"
        )
    }

    private func insertOrReplaceOutboxMutation(_ handle: OpaquePointer, mutation: OutboxMutation) throws {
        let sql = """
            INSERT OR REPLACE INTO outbox_mutations (
                mutation_id, account_id, entity_type, entity_id, operation,
                opened_revision, enc_payload, created_at, attempts, last_error
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);
            """
        try run(
            handle,
            sql: sql,
            bindings: [
                .text(mutation.mutationID),
                .text(mutation.accountID),
                .text(mutation.entityType.rawValue),
                .text(mutation.entityID),
                .text(mutation.operation.rawValue),
                .optionalText(mutation.openedRevision),
                .blob(mutation.encPayload),
                .double(mutation.createdAt.timeIntervalSince1970),
                .int(Int32(mutation.attempts)),
                .optionalText(mutation.lastError),
            ],
            context: "insertOrReplaceOutboxMutation"
        )
    }

    private func writeDisplayIndexRow(
        _ handle: OpaquePointer,
        row: SealedDisplayIndexRow,
        tokens: [DisplayIndexToken],
        accountID: String
    ) throws {
        let upsertSQL = """
            INSERT INTO display_index (account_id, cipher_id, kind_flags, enc_index_blob, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(account_id, cipher_id) DO UPDATE SET
                kind_flags = excluded.kind_flags,
                enc_index_blob = excluded.enc_index_blob,
                updated_at = excluded.updated_at;
            """
        try run(
            handle,
            sql: upsertSQL,
            bindings: [
                .text(accountID),
                .text(row.cipherID),
                .int(Int32(row.kindFlags)),
                .blob(row.encIndexBlob),
                .double(row.updatedAt.timeIntervalSince1970),
            ],
            context: "writeDisplayIndexRow.upsert"
        )
        try run(
            handle,
            sql: "DELETE FROM display_index_tokens WHERE account_id = ?1 AND cipher_id = ?2;",
            bindings: [.text(accountID), .text(row.cipherID)],
            context: "writeDisplayIndexRow.clearTokens"
        )
        let tokSQL = """
            INSERT OR IGNORE INTO display_index_tokens (account_id, token_kind, token_hash, cipher_id)
            VALUES (?1, ?2, ?3, ?4);
            """
        for token in tokens {
            try run(
                handle,
                sql: tokSQL,
                bindings: [.text(accountID), .int(Int32(token.kind.rawValue)), .blob(token.hash), .text(row.cipherID)],
                context: "writeDisplayIndexRow.token"
            )
        }
    }

    private func loadLocalStateRow(
        _ handle: OpaquePointer,
        accountID: String
    ) throws -> (VaultSyncState, [[String]], AccountLocalState) {
        let decoder = BitwardenJSON.decoder()
        return try queryOne(
            handle,
            sql: "SELECT sync_state_json, equivalent_domains_json, local_state_json FROM local_state WHERE account_id = ?1 LIMIT 1;",
            bindings: [.text(accountID)],
            context: "loadLocalStateRow"
        ) { stmt in
            guard let syncJSON = columnText(stmt, index: 0),
                  let eqJSON = columnText(stmt, index: 1),
                  let localJSON = columnText(stmt, index: 2) else {
                throw VaultStorageError.decodingFailed("Corrupt local_state row.")
            }
            return (
                try decodeJSONString(VaultSyncState.self, from: syncJSON, decoder: decoder),
                try decodeJSONString([[String]].self, from: eqJSON, decoder: decoder),
                try decodeJSONString(AccountLocalState.self, from: localJSON, decoder: decoder)
            )
        } ?? (VaultSyncState(), [], AccountLocalState())
    }

    private func saveLocalStateRow(
        _ handle: OpaquePointer,
        accountID: String,
        syncState: VaultSyncState,
        equivalentDomains: [[String]],
        localState: AccountLocalState
    ) throws {
        let encoder = BitwardenJSON.encoder()
        try run(
            handle,
            sql: "INSERT OR REPLACE INTO local_state (account_id, sync_state_json, equivalent_domains_json, local_state_json) VALUES (?1, ?2, ?3, ?4);",
            bindings: [
                .text(accountID),
                .text(try encodeJSONString(syncState, encoder: encoder)),
                .text(try encodeJSONString(equivalentDomains, encoder: encoder)),
                .text(try encodeJSONString(localState, encoder: encoder)),
            ],
            context: "saveLocalStateRow"
        )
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
        return StoredAccount(
            id: id,
            email: email,
            name: columnText(stmt, index: 2),
            serverURL: serverURL,
            identityURL: columnText(stmt, index: 4),
            apiURL: columnText(stmt, index: 5),
            kdfConfig: try decodeJSONString(KdfParameters.self, from: kdfJSON, decoder: decoder),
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

    private func decodeDisplayIndexRow(_ stmt: OpaquePointer) throws -> SealedDisplayIndexRow {
        guard let cipherID = columnText(stmt, index: 0) else {
            throw VaultStorageError.decodingFailed("Missing cipher_id in display_index row.")
        }
        return SealedDisplayIndexRow(
            cipherID: cipherID,
            kindFlags: Int(sqlite3_column_int(stmt, 1)),
            encIndexBlob: columnBlob(stmt, index: 2),
            updatedAt: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 3))
        )
    }

    private func queryHasActiveAccount(_ handle: OpaquePointer) throws -> Bool {
        try queryOne(handle, sql: "SELECT 1 FROM accounts WHERE is_active = 1 LIMIT 1;", context: "hasActiveAccount") { _ in true } ?? false
    }

    // MARK: - Cached Statement Engine & Low-Level SQLite3 Helpers

    private func cachedStatement(_ handle: OpaquePointer, sql: String) throws -> OpaquePointer {
        if let existing = statementCache[sql] {
            sqlite3_reset(existing)
            sqlite3_clear_bindings(existing)
            return existing
        }
        var stmt: OpaquePointer?
        let rc = sqlite3_prepare_v2(handle, sql, -1, &stmt, nil)
        guard rc == SQLITE_OK, let prepared = stmt else {
            throw Self.classifyError(handle, context: "prepare", code: rc)
        }
        statementCache[sql] = prepared
        return prepared
    }

    private func bind(_ values: [SQLValue], to stmt: OpaquePointer) {
        for (offset, value) in values.enumerated() {
            let index = Int32(offset + 1)
            switch value {
            case .text(let s):
                _ = s.withCString { sqlite3_bind_text(stmt, index, $0, -1, sqliteTransient) }
            case .optionalText(let s):
                if let s {
                    _ = s.withCString { sqlite3_bind_text(stmt, index, $0, -1, sqliteTransient) }
                } else {
                    sqlite3_bind_null(stmt, index)
                }
            case .int(let n):
                sqlite3_bind_int(stmt, index, n)
            case .double(let d):
                sqlite3_bind_double(stmt, index, d)
            case .optionalDate(let d):
                if let d {
                    sqlite3_bind_double(stmt, index, d.timeIntervalSince1970)
                } else {
                    sqlite3_bind_null(stmt, index)
                }
            case .blob(let data):
                if data.isEmpty {
                    sqlite3_bind_zeroblob(stmt, index, 0)
                } else {
                    _ = data.withUnsafeBytes { raw in
                        sqlite3_bind_blob(stmt, index, raw.baseAddress, Int32(raw.count), sqliteTransient)
                    }
                }
            }
        }
    }

    private func run(
        _ handle: OpaquePointer,
        sql: String,
        bindings: [SQLValue] = [],
        context: String
    ) throws {
        let stmt = try cachedStatement(handle, sql: sql)
        defer { sqlite3_reset(stmt) }
        bind(bindings, to: stmt)
        let rc = sqlite3_step(stmt)
        guard rc == SQLITE_DONE else {
            throw Self.classifyError(handle, context: context, code: rc)
        }
    }

    private func query(
        _ handle: OpaquePointer,
        sql: String,
        bindings: [SQLValue] = [],
        context: String,
        each: (OpaquePointer) throws -> Void
    ) throws {
        let stmt = try cachedStatement(handle, sql: sql)
        defer { sqlite3_reset(stmt) }
        bind(bindings, to: stmt)
        while true {
            let step = sqlite3_step(stmt)
            if step == SQLITE_DONE { return }
            guard step == SQLITE_ROW else {
                throw Self.classifyError(handle, context: context, code: step)
            }
            try each(stmt)
        }
    }

    private func queryRows<T>(
        _ handle: OpaquePointer,
        sql: String,
        bindings: [SQLValue] = [],
        context: String,
        map: (OpaquePointer) throws -> T
    ) throws -> [T] {
        var rows: [T] = []
        try query(handle, sql: sql, bindings: bindings, context: context) { stmt in
            rows.append(try map(stmt))
        }
        return rows
    }

    private func queryOne<T>(
        _ handle: OpaquePointer,
        sql: String,
        bindings: [SQLValue] = [],
        context: String,
        map: (OpaquePointer) throws -> T?
    ) throws -> T? {
        let stmt = try cachedStatement(handle, sql: sql)
        defer { sqlite3_reset(stmt) }
        bind(bindings, to: stmt)
        let step = sqlite3_step(stmt)
        if step == SQLITE_DONE { return nil }
        guard step == SQLITE_ROW else {
            throw Self.classifyError(handle, context: context, code: step)
        }
        return try map(stmt)
    }

    private func queryInt(
        _ handle: OpaquePointer,
        sql: String,
        bindings: [SQLValue] = [],
        context: String
    ) throws -> Int {
        try queryOne(handle, sql: sql, bindings: bindings, context: context) {
            Int(sqlite3_column_int64($0, 0))
        } ?? 0
    }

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

    private static func hardenDatabaseFile(_ url: URL) {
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
