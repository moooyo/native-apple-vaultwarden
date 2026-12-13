import CryptoKit
import Darwin
import Foundation
import SQLCipher
import VaultPrimitives

/// Shared deterministic text-folding helper for search indexing and short-token matching.
public enum SearchTextFolding {
    private static let posixLocale = Locale(identifier: "en_US_POSIX")

    /// Folds `value` case- and diacritic-insensitively using a stable locale.
    public static func fold(_ value: String) -> String {
        value.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: posixLocale)
    }
}

/// Encrypted-at-rest full-field search document persisted into the per-account
/// `HKDF(UserKey)`-encrypted `VaultSearchIndexDatabase` (`cipher_fts` + `cipher_search_meta`).
///
/// Only strictly allowlisted non-secret fields may populate this struct; passwords, TOTP seeds,
/// CVVs, full card numbers, SSNs, passport/license numbers, private keys, hidden custom fields,
/// password history, and `reprompt != 0` notes/fields MUST NEVER be included.
public struct CipherSearchIndexEntry: Sendable, Equatable {
    public let cipherID: String
    public let contentHash: Data
    public let scope: VaultScope
    public let cipherType: CipherType
    public let folderID: String?
    public let favorite: Bool
    public let collectionIDs: [String]
    public let name: String
    public let subtitle: String
    public let uris: String
    public let folder: String
    public let fields: String
    public let notes: String
    public let nameFolded: String
    public let subtitleFolded: String
    public let domainsFolded: String

    public init(
        cipherID: String,
        contentHash: Data,
        scope: VaultScope = .active,
        cipherType: CipherType = .login,
        folderID: String? = nil,
        favorite: Bool = false,
        collectionIDs: [String] = [],
        name: String,
        subtitle: String = "",
        uris: String = "",
        folder: String = "",
        fields: String = "",
        notes: String = "",
        nameFolded: String? = nil,
        subtitleFolded: String? = nil,
        domainsFolded: String = ""
    ) {
        self.cipherID = cipherID
        self.contentHash = contentHash
        self.scope = scope
        self.cipherType = cipherType
        self.folderID = folderID
        self.favorite = favorite
        self.collectionIDs = collectionIDs
        self.name = name
        self.subtitle = subtitle
        self.uris = uris
        self.folder = folder
        self.fields = fields
        self.notes = notes
        self.nameFolded = nameFolded ?? SearchTextFolding.fold(name)
        self.subtitleFolded = subtitleFolded ?? SearchTextFolding.fold(subtitle)
        self.domainsFolded = domainsFolded
    }
}

/// Per-account derived SQLCipher database (`index-<acctTag>.sqlite`) encrypted strictly under
/// `HKDF(UserKey, "OpenVault.SearchIndexDB.v1")`.
///
/// Security boundary:
/// - Decrypted titles, usernames, normalized URIs, folder names, non-hidden fields, and
///   `reprompt == 0` notes NEVER reside in the device-Keychain-keyed main `openvault.sqlite`.
/// - This database can only be opened after Master Password or biometric unlock unwraps `UserKey`,
///   and is closed immediately on lock or background suspension and deleted on sign-out.
/// - Because it is a pure derived projection of `openvault.sqlite`, corrupt or schema-mismatched
///   files can always be safely discarded and rebuilt from `content_hash`.
public actor VaultSearchIndexDatabase {
    public static let schemaVersion = 1

    public let databaseURL: URL

    private nonisolated(unsafe) var db: OpaquePointer?
    private nonisolated(unsafe) var statementCache: SQLiteStatementCache?
    private let readPool: VaultReadConnectionPool?
    private let isInMemory: Bool
    private let resolvedParentDirectory: URL
    private let resolvedDatabasePath: String
    private var isInTransaction: Bool = false
    private var sidecarsProtected: Bool = false

    public var isOpen: Bool {
        db != nil
    }

    var hasReadPool: Bool {
        readPool != nil
    }

    // MARK: - Path & File Cleanup Helpers

    public static func accountTagHex(for accountID: String) -> String {
        let digest = SHA256.hash(data: Data("OpenVault.SearchIndexDB.AccountTag.v1:\(accountID)".utf8))
        return digest.prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    public static func databaseURL(for accountID: String, in directory: URL) -> URL {
        directory.appendingPathComponent("index-\(accountTagHex(for: accountID)).sqlite", isDirectory: false)
    }

    /// Safely unlinks the derived index database and its WAL/SHM sidecars without following symlinks.
    public static func removeFiles(at databaseURL: URL) {
        guard !VaultDatabase.isInMemoryPath(databaseURL) else { return }
        let path = databaseURL.path
        for candidate in [path, path + "-wal", path + "-shm"] {
            var st = stat()
            if Darwin.lstat(candidate, &st) == 0, (st.st_mode & S_IFMT) != S_IFLNK {
                _ = Darwin.unlink(candidate)
            }
        }
    }

    /// Safely unlinks the derived index database for `accountID` inside `directory`.
    public static func removeFiles(for accountID: String, in directory: URL) {
        removeFiles(at: databaseURL(for: accountID, in: directory))
    }

    // MARK: - Initialization & Lifecycle

    /// Opens or creates the per-account `UserKey`-encrypted SQLCipher search index database.
    /// Fails closed on wrong key (`VaultStorageError.keyValidationFailed`) or symlinked paths.
    public init(databaseURL: URL, key: Data) throws {
        guard key.count == 32 else {
            throw VaultStorageError.invalidPassphrase
        }
        self.databaseURL = databaseURL
        let inMemory = VaultDatabase.isInMemoryPath(databaseURL)
        self.isInMemory = inMemory
        if !inMemory {
            let parent = databaseURL.deletingLastPathComponent()
            try FileManager.default.createDirectory(
                at: parent,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: NSNumber(value: Int(0o700))]
            )
        }
        let location = VaultDatabase.resolveDatabaseLocation(databaseURL, isInMemory: inMemory)
        self.resolvedParentDirectory = location.parentDirectory
        self.resolvedDatabasePath = location.openPath

        let opened = try Self.openHandle(
            resolvedParent: location.parentDirectory,
            openPath: location.openPath,
            key: key,
            isInMemory: inMemory
        )
        let cache = SQLiteStatementCache(db: opened.handle)
        let pool: VaultReadConnectionPool?
        if !inMemory {
            do {
                pool = try VaultReadConnectionPool(
                    openPath: location.openPath,
                    passphrase: key
                )
            } catch {
                cache.finalizeAll()
                sqlite3_close_v2(opened.handle)
                throw error
            }
        } else {
            pool = nil
        }

        self.db = opened.handle
        self.statementCache = cache
        self.readPool = pool
        if !inMemory && !opened.sidecarsProtected {
            self.sidecarsProtected = VaultDatabase.applyFileProtectionIfNeeded(
                openPath: location.openPath,
                parentDirectory: location.parentDirectory
            )
        } else {
            self.sidecarsProtected = opened.sidecarsProtected
        }
    }

    /// Convenience initializer accepting an `ErasableBuffer` 32-byte derived key.
    public init(databaseURL: URL, key: ErasableBuffer) throws {
        var keyCopy = try key.withLiveBytes { raw -> Data in
            guard raw.count == 32 else {
                throw VaultStorageError.invalidPassphrase
            }
            return Data(raw)
        }
        defer { keyCopy.withUnsafeMutableBytes(SecureBytes.erase) }
        try self.init(databaseURL: databaseURL, key: keyCopy)
    }

    /// Opens the derived index database, automatically deleting and recreating it if an existing
    /// on-disk cache file is corrupt or has an incompatible schema version.
    public static func openOrRecreate(
        databaseURL: URL,
        key: ErasableBuffer
    ) throws -> VaultSearchIndexDatabase {
        do {
            return try VaultSearchIndexDatabase(databaseURL: databaseURL, key: key)
        } catch {
            guard !VaultDatabase.isInMemoryPath(databaseURL) else {
                throw error
            }
            removeFiles(at: databaseURL)
            return try VaultSearchIndexDatabase(databaseURL: databaseURL, key: key)
        }
    }

    deinit {
        readPool?.suspendAndClose()
        statementCache?.finalizeAll()
        if let db {
            sqlite3_close_v2(db)
        }
    }

    /// Closes pooled WAL readers, finalizes statements, checkpoints WAL, and closes the SQLCipher handle.
    public func suspendAndClose() throws {
        guard let handle = db else { return }
        readPool?.suspendAndClose()

        if isInTransaction {
            try? VaultDatabase.exec(handle, "ROLLBACK;")
            isInTransaction = false
        }

        statementCache?.finalizeAll()
        statementCache = nil

        if !isInMemory {
            _ = try? VaultDatabase.exec(handle, "PRAGMA wal_checkpoint(TRUNCATE);")
        }

        sqlite3_close_v2(handle)
        db = nil
        sidecarsProtected = false
    }

    /// Executes `body` inside an atomic `BEGIN IMMEDIATE` transaction.
    public func inTransaction<T: Sendable>(
        _ body: @Sendable (isolated VaultSearchIndexDatabase) throws -> T
    ) throws -> T {
        let handle = try requireOpenHandle()
        guard !isInTransaction else {
            return try body(self)
        }
        try VaultDatabase.exec(handle, "BEGIN IMMEDIATE TRANSACTION;")
        isInTransaction = true
        do {
            let result = try body(self)
            try VaultDatabase.exec(handle, "COMMIT;")
            isInTransaction = false
            ensureSidecarProtectionIfNeeded()
            return result
        } catch {
            try? VaultDatabase.exec(handle, "ROLLBACK;")
            isInTransaction = false
            throw error
        }
    }

    // MARK: - Search Index Persistence

    /// Returns all persisted `(cipherID -> contentHash)` pairs from `cipher_search_meta`.
    public func contentHashes() throws -> [String: Data] {
        let stmt = try prepare("""
        SELECT cipher_id, content_hash
        FROM cipher_search_meta;
        """)
        var hashes: [String: Data] = [:]
        while try stmt.step() == .row {
            if let cipherID = stmt.text(at: 0), let hash = stmt.data(at: 1) {
                hashes[cipherID] = hash
            }
        }
        return hashes
    }

    /// Atomically upserts `entries` and removes `removingCipherIDs` from both `cipher_fts` and
    /// `cipher_search_meta` in a single transaction, synchronizing `rowid` across both tables.
    public func upsertEntries(
        _ entries: [CipherSearchIndexEntry],
        removingCipherIDs: [String] = []
    ) throws {
        _ = try requireOpenHandle()
        guard !entries.isEmpty || !removingCipherIDs.isEmpty else { return }

        try inTransaction { isolatedDB in
            let lookupRowID = try isolatedDB.prepare("""
            SELECT rowid
            FROM cipher_search_meta
            WHERE cipher_id = ?1
            LIMIT 1;
            """)
            let deleteFTSByRowID = try isolatedDB.prepare("""
            DELETE FROM cipher_fts WHERE rowid = ?1;
            """)
            let deleteMetaByRowID = try isolatedDB.prepare("""
            DELETE FROM cipher_search_meta WHERE rowid = ?1;
            """)

            for cipherID in removingCipherIDs {
                try lookupRowID.bind(cipherID, at: 1)
                let existingRowID: Int64?
                if try lookupRowID.step() == .row {
                    existingRowID = lookupRowID.int64(at: 0)
                } else {
                    existingRowID = nil
                }
                try lookupRowID.reset()

                if let existingRowID {
                    try deleteFTSByRowID.bind(existingRowID, at: 1)
                    try deleteFTSByRowID.stepDone()
                    try deleteFTSByRowID.reset()

                    try deleteMetaByRowID.bind(existingRowID, at: 1)
                    try deleteMetaByRowID.stepDone()
                    try deleteMetaByRowID.reset()
                }
            }

            guard !entries.isEmpty else { return }

            let upsertMeta = try isolatedDB.prepare("""
            INSERT INTO cipher_search_meta (
                cipher_id, content_hash, scope_code, cipher_type, folder_id,
                favorite, collection_ids_json, name_folded, subtitle_folded, domains_folded
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ON CONFLICT(cipher_id) DO UPDATE SET
                content_hash = excluded.content_hash,
                scope_code = excluded.scope_code,
                cipher_type = excluded.cipher_type,
                folder_id = excluded.folder_id,
                favorite = excluded.favorite,
                collection_ids_json = excluded.collection_ids_json,
                name_folded = excluded.name_folded,
                subtitle_folded = excluded.subtitle_folded,
                domains_folded = excluded.domains_folded
            RETURNING rowid;
            """)
            let insertFTS = try isolatedDB.prepare("""
            INSERT INTO cipher_fts (
                rowid, cipher_id, name, subtitle, uris, folder, fields, notes
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);
            """)

            let encoder = JSONEncoder()
            for entry in entries {
                try lookupRowID.bind(entry.cipherID, at: 1)
                let existingRowID: Int64?
                if try lookupRowID.step() == .row {
                    existingRowID = lookupRowID.int64(at: 0)
                } else {
                    existingRowID = nil
                }
                try lookupRowID.reset()

                if let existingRowID {
                    try deleteFTSByRowID.bind(existingRowID, at: 1)
                    try deleteFTSByRowID.stepDone()
                    try deleteFTSByRowID.reset()
                }

                let collectionJSON: String?
                if entry.collectionIDs.isEmpty {
                    collectionJSON = nil
                } else if let data = try? encoder.encode(entry.collectionIDs),
                          let str = String(data: data, encoding: .utf8) {
                    collectionJSON = str
                } else {
                    collectionJSON = nil
                }

                try upsertMeta.bind(entry.cipherID, at: 1)
                try upsertMeta.bind(entry.contentHash, at: 2)
                try upsertMeta.bind(Self.scopeCode(for: entry.scope), at: 3)
                try upsertMeta.bind(entry.cipherType.rawValue, at: 4)
                try upsertMeta.bind(entry.folderID, at: 5)
                try upsertMeta.bind(entry.favorite, at: 6)
                try upsertMeta.bind(collectionJSON, at: 7)
                try upsertMeta.bind(entry.nameFolded, at: 8)
                try upsertMeta.bind(entry.subtitleFolded, at: 9)
                try upsertMeta.bind(entry.domainsFolded, at: 10)
                guard try upsertMeta.step() == .row, let metaRowID = upsertMeta.int64(at: 0) else {
                    try? upsertMeta.reset()
                    throw VaultStorageError.stepFailed("Failed to obtain rowid for cipher_search_meta")
                }
                try upsertMeta.reset()

                if existingRowID == nil {
                    try deleteFTSByRowID.bind(metaRowID, at: 1)
                    try deleteFTSByRowID.stepDone()
                    try deleteFTSByRowID.reset()
                }

                try insertFTS.bind(metaRowID, at: 1)
                try insertFTS.bind(entry.cipherID, at: 2)
                try insertFTS.bind(entry.name, at: 3)
                try insertFTS.bind(entry.subtitle, at: 4)
                try insertFTS.bind(entry.uris, at: 5)
                try insertFTS.bind(entry.folder, at: 6)
                try insertFTS.bind(entry.fields, at: 7)
                try insertFTS.bind(entry.notes, at: 8)
                try insertFTS.stepDone()
                try insertFTS.reset()
            }
        }
    }

    /// Wipes all `cipher_fts` and `cipher_search_meta` rows inside a single atomic transaction
    /// under `PRAGMA secure_delete = ON`.
    public func clear() throws {
        try inTransaction { isolatedDB in
            let deleteFTS = try isolatedDB.prepare("DELETE FROM cipher_fts;")
            try deleteFTS.stepDone()
            let deleteMeta = try isolatedDB.prepare("DELETE FROM cipher_search_meta;")
            try deleteMeta.stepDone()
        }
    }

    // MARK: - Concurrent WAL Full-Field Search

    /// Searches indexed ciphers using FTS5 trigram BM25 ranking (when all query tokens have
    /// length >= 3) or folded `cipher_search_meta` fallback (when any token has length 1–2).
    /// Executes on the concurrent WAL read-connection pool when available so searches never
    /// block behind writer transactions.
    nonisolated public func searchCipherIDs(
        query: String,
        scope: VaultScope,
        typeFilter: CipherType?,
        folderID: String?,
        unfiledOnly: Bool = false,
        collectionID: String? = nil,
        limit: Int = 200
    ) async throws -> [String] {
        let boundedLimit = min(max(limit, 0), 1_000)
        guard boundedLimit > 0 else { return [] }

        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let rawTokens = trimmed
            .split(whereSeparator: \.isWhitespace)
            .map { String($0).replacingOccurrences(of: "\0", with: "") }
            .filter { !$0.isEmpty }
        guard !rawTokens.isEmpty else { return [] }

        let foldedTokens = rawTokens
            .map(SearchTextFolding.fold)
            .filter { !$0.isEmpty }
        guard !foldedTokens.isEmpty else { return [] }

        let canUseFTS5Trigram = rawTokens.count == foldedTokens.count
            && zip(rawTokens, foldedTokens).allSatisfy { raw, folded in
                raw.count >= 3 && folded.count >= 3 && folded.unicodeScalars.count >= 3
            }

        let foldedFullQuery = SearchTextFolding.fold(trimmed)

        return try await withReadConnection { _, stmtCache in
            if canUseFTS5Trigram {
                return try Self.executeFTS5TrigramSearch(
                    statementCache: stmtCache,
                    rawTokens: rawTokens,
                    scope: scope,
                    typeFilter: typeFilter,
                    folderID: folderID,
                    unfiledOnly: unfiledOnly,
                    collectionID: collectionID,
                    limit: boundedLimit
                )
            } else {
                return try Self.executeShortTokenMetaSearch(
                    statementCache: stmtCache,
                    foldedTokens: foldedTokens,
                    foldedFullQuery: foldedFullQuery,
                    scope: scope,
                    typeFilter: typeFilter,
                    folderID: folderID,
                    unfiledOnly: unfiledOnly,
                    collectionID: collectionID,
                    limit: boundedLimit
                )
            }
        }
    }

    // MARK: - Internal Helpers

    func prepare(_ sql: String) throws -> SQLiteStatement {
        _ = try requireOpenHandle()
        guard let statementCache else {
            throw VaultStorageError.suspended
        }
        return try statementCache.statement(for: sql)
    }

    private func requireOpenHandle() throws -> OpaquePointer {
        guard let db else {
            throw VaultStorageError.suspended
        }
        return db
    }

    private func ensureSidecarProtectionIfNeeded() {
        guard !isInMemory, !sidecarsProtected else { return }
        sidecarsProtected = VaultDatabase.applyFileProtectionIfNeeded(
            openPath: resolvedDatabasePath,
            parentDirectory: resolvedParentDirectory
        )
    }

    nonisolated func withReadConnection<T: Sendable>(
        _ body: @escaping @Sendable (OpaquePointer, SQLiteStatementCache) throws -> T
    ) async throws -> T {
        if let readPool {
            return try await readPool.withReadConnection(body)
        }
        return try await withWriterConnection(body)
    }

    private func withWriterConnection<T: Sendable>(
        _ body: @Sendable (OpaquePointer, SQLiteStatementCache) throws -> T
    ) throws -> T {
        let handle = try requireOpenHandle()
        guard let statementCache else {
            throw VaultStorageError.suspended
        }
        return try body(handle, statementCache)
    }

    private static func openHandle(
        resolvedParent: URL,
        openPath: String,
        key: Data,
        isInMemory: Bool
    ) throws -> (handle: OpaquePointer, sidecarsProtected: Bool) {
        if !isInMemory {
            for candidatePath in [openPath, openPath + "-wal", openPath + "-shm"] {
                var st = stat()
                if Darwin.lstat(candidatePath, &st) == 0, (st.st_mode & S_IFMT) == S_IFLNK {
                    throw VaultStorageError.openFailed("Refusing to open symlinked search index database path.")
                }
            }
        }

        var handle: OpaquePointer?
        let flags: Int32 = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        let openRC = sqlite3_open_v2(openPath, &handle, flags, nil)
        guard openRC == SQLITE_OK, let handle else {
            let message: String
            if let handle {
                message = SQLiteError.message(handle)
                sqlite3_close_v2(handle)
            } else if let errStr = sqlite3_errstr(openRC) {
                message = String(cString: errStr)
            } else {
                message = "sqlite3_open_v2 failed with code \(openRC)"
            }
            throw VaultStorageError.openFailed(message)
        }

        do {
            try VaultDatabase.applyEncryption(db: handle, passphrase: key)
            try VaultDatabase.exec(handle, "PRAGMA temp_store = MEMORY;")
            try VaultDatabase.exec(handle, "PRAGMA cache_size = -4000;")
            try VaultDatabase.exec(handle, "PRAGMA journal_mode = WAL;")
            try VaultDatabase.exec(handle, "PRAGMA synchronous = FULL;")
            try VaultDatabase.exec(handle, "PRAGMA wal_autocheckpoint = 1000;")
            try VaultDatabase.exec(handle, "PRAGMA secure_delete = ON;")
            try migrateSchema(handle)
            var sidecarsProtected = false
            if !isInMemory {
                sidecarsProtected = VaultDatabase.applyFileProtectionIfNeeded(
                    openPath: openPath,
                    parentDirectory: resolvedParent
                )
            }
            return (handle, sidecarsProtected)
        } catch {
            sqlite3_close_v2(handle)
            throw error
        }
    }

    private static func migrateSchema(_ db: OpaquePointer) throws {
        let existing = try SchemaMigrations.userVersion(of: db)
        if existing == schemaVersion {
            return
        }
        if existing != 0 {
            throw VaultStorageError.migrationFailed(
                existing,
                "Unexpected search index schema version \(existing) (expected \(schemaVersion))"
            )
        }

        try VaultDatabase.exec(db, "BEGIN IMMEDIATE TRANSACTION;")
        do {
            try VaultDatabase.exec(db, """
            CREATE TABLE IF NOT EXISTS cipher_search_meta (
                cipher_id TEXT PRIMARY KEY NOT NULL,
                content_hash BLOB NOT NULL,
                scope_code INTEGER NOT NULL DEFAULT 0,
                cipher_type INTEGER NOT NULL DEFAULT 1,
                folder_id TEXT,
                favorite INTEGER NOT NULL DEFAULT 0,
                collection_ids_json TEXT,
                name_folded TEXT NOT NULL,
                subtitle_folded TEXT NOT NULL,
                domains_folded TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_search_meta_scope_type_folder
                ON cipher_search_meta(scope_code, cipher_type, folder_id);

            CREATE VIRTUAL TABLE IF NOT EXISTS cipher_fts USING fts5(
                cipher_id UNINDEXED,
                name,
                subtitle,
                uris,
                folder,
                fields,
                notes,
                tokenize = 'trigram case_sensitive 0 remove_diacritics 1'
            );
            """)
            try VaultDatabase.exec(db, "PRAGMA user_version = \(schemaVersion);")
            try VaultDatabase.exec(db, "COMMIT;")
        } catch {
            try? VaultDatabase.exec(db, "ROLLBACK;")
            throw error
        }
    }

    // MARK: - Private Search Executors

    private enum BindValue {
        case text(String)
        case int(Int)
    }

    nonisolated static func scopeCode(for scope: VaultScope) -> Int {
        switch scope {
        case .active: return 0
        case .archived: return 1
        case .trashed: return 2
        case .all: return 0
        }
    }

    private nonisolated static func appendFilterPredicates(
        to clauses: inout [String],
        bindings: inout [BindValue],
        scope: VaultScope,
        typeFilter: CipherType?,
        folderID: String?,
        unfiledOnly: Bool,
        collectionID: String?
    ) {
        if scope != .all {
            clauses.append("m.scope_code = ?")
            bindings.append(.int(scopeCode(for: scope)))
        }

        if let typeFilter {
            clauses.append("m.cipher_type = ?")
            bindings.append(.int(typeFilter.rawValue))
        }

        if let folderID {
            clauses.append("m.folder_id = ?")
            bindings.append(.text(folderID))
        } else if unfiledOnly {
            clauses.append("(m.folder_id IS NULL OR m.folder_id = '')")
        }

        if let collectionID {
            clauses.append("""
            m.collection_ids_json IS NOT NULL
            AND json_valid(m.collection_ids_json)
            AND EXISTS (
                SELECT 1
                FROM json_each(m.collection_ids_json)
                WHERE value = ?
            )
            """)
            bindings.append(.text(collectionID))
        }
    }

    private nonisolated static func bindValues(
        _ values: [BindValue],
        to stmt: SQLiteStatement
    ) throws {
        for (offset, value) in values.enumerated() {
            let index = Int32(offset + 1)
            switch value {
            case .text(let string):
                try stmt.bind(string, at: index)
            case .int(let intValue):
                try stmt.bind(intValue, at: index)
            }
        }
    }

    private nonisolated static func buildSafeFTS5Query(tokens: [String]) -> String {
        tokens.map { token in
            let escaped = token.replacingOccurrences(of: "\"", with: "\"\"")
            return "\"\(escaped)\""
        }.joined(separator: " AND ")
    }

    private nonisolated static func executeFTS5TrigramSearch(
        statementCache: SQLiteStatementCache,
        rawTokens: [String],
        scope: VaultScope,
        typeFilter: CipherType?,
        folderID: String?,
        unfiledOnly: Bool,
        collectionID: String?,
        limit: Int
    ) throws -> [String] {
        let ftsQuery = buildSafeFTS5Query(tokens: rawTokens)

        var clauses: [String] = [
            "cipher_fts MATCH ?",
        ]
        var bindings: [BindValue] = [
            .text(ftsQuery),
        ]

        appendFilterPredicates(
            to: &clauses,
            bindings: &bindings,
            scope: scope,
            typeFilter: typeFilter,
            folderID: folderID,
            unfiledOnly: unfiledOnly,
            collectionID: collectionID
        )
        bindings.append(.int(limit))

        // Column order in cipher_fts: (cipher_id, name, subtitle, uris, folder, fields, notes).
        let sql = """
        SELECT m.cipher_id
        FROM cipher_fts
        JOIN cipher_search_meta AS m
          ON m.rowid = cipher_fts.rowid
        WHERE \(clauses.joined(separator: " AND "))
        ORDER BY (bm25(cipher_fts, 0.0, 10.0, 6.0, 5.0, 3.0, 2.0, 1.0)
                  - (CASE WHEN m.favorite != 0 THEN 2.0 ELSE 0.0 END)) ASC,
                 m.cipher_id ASC
        LIMIT ?;
        """

        let stmt = try statementCache.statement(for: sql)
        try bindValues(bindings, to: stmt)

        var ids: [String] = []
        while try stmt.step() == .row {
            if let id = stmt.text(at: 0) {
                ids.append(id)
            }
        }
        return ids
    }

    private nonisolated static func executeShortTokenMetaSearch(
        statementCache: SQLiteStatementCache,
        foldedTokens: [String],
        foldedFullQuery: String,
        scope: VaultScope,
        typeFilter: CipherType?,
        folderID: String?,
        unfiledOnly: Bool,
        collectionID: String?,
        limit: Int
    ) throws -> [String] {
        var clauses: [String] = []
        var bindings: [BindValue] = []

        appendFilterPredicates(
            to: &clauses,
            bindings: &bindings,
            scope: scope,
            typeFilter: typeFilter,
            folderID: folderID,
            unfiledOnly: unfiledOnly,
            collectionID: collectionID
        )

        for token in foldedTokens {
            clauses.append("(instr(m.name_folded, ?) > 0 OR instr(m.subtitle_folded, ?) > 0 OR instr(m.domains_folded, ?) > 0)")
            bindings.append(.text(token))
            bindings.append(.text(token))
            bindings.append(.text(token))
        }

        let whereClause = clauses.isEmpty ? "1 = 1" : clauses.joined(separator: " AND ")
        let sql = """
        SELECT m.cipher_id, m.name_folded, m.subtitle_folded, m.domains_folded, m.favorite
        FROM cipher_search_meta AS m
        WHERE \(whereClause);
        """

        let stmt = try statementCache.statement(for: sql)
        try bindValues(bindings, to: stmt)

        var scored: [(id: String, nameFolded: String, rank: Int)] = []
        while try stmt.step() == .row {
            guard let cipherID = stmt.text(at: 0) else { continue }
            let nameFolded = stmt.text(at: 1) ?? ""
            let subtitleFolded = stmt.text(at: 2) ?? ""
            let domainsFolded = stmt.text(at: 3) ?? ""
            let favorite = stmt.bool(at: 4) ?? false

            var rank = 0
            if nameFolded == foldedFullQuery {
                rank += 100
            } else if nameFolded.hasPrefix(foldedFullQuery) {
                rank += 60
            } else if nameFolded.contains(foldedFullQuery) {
                rank += 40
            } else if foldedTokens.allSatisfy({ nameFolded.contains($0) }) {
                rank += 30
            }

            let domainParts = domainsFolded.split(separator: " ").map(String.init)
            if domainParts.contains(where: { $0 == foldedFullQuery }) {
                rank += 35
            } else if domainParts.contains(where: { $0.hasPrefix(foldedFullQuery) }) {
                rank += 25
            } else if domainsFolded.contains(foldedFullQuery) {
                rank += 15
            }

            if subtitleFolded == foldedFullQuery {
                rank += 25
            } else if subtitleFolded.hasPrefix(foldedFullQuery) {
                rank += 18
            } else if subtitleFolded.contains(foldedFullQuery) {
                rank += 12
            }

            if favorite {
                rank += 5
            }

            scored.append((cipherID, nameFolded, rank))
        }

        scored.sort { lhs, rhs in
            if lhs.rank != rhs.rank {
                return lhs.rank > rhs.rank
            }
            if lhs.nameFolded != rhs.nameFolded {
                return lhs.nameFolded < rhs.nameFolded
            }
            return lhs.id < rhs.id
        }

        return Array(scored.prefix(limit).map(\.id))
    }
}
