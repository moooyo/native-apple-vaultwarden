import CryptoKit
import Darwin
import Foundation
import SQLCipher
import VaultCoreAPI
import VaultPrimitives

/// Shared deterministic text-folding helper for search indexing, sorting, and short-token matching.
public enum SearchTextFolding {
    private static let posixLocale = Locale(identifier: "en_US_POSIX")

    /// Folds `value` case- and diacritic-insensitively using a stable locale.
    public static func fold(_ value: String) -> String {
        value.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: posixLocale)
    }
}

/// Encrypted-at-rest full-field summary + search document persisted into the per-account
/// `HKDF(UserKey)`-encrypted `VaultSearchIndexDatabase` (`cipher_summary` + `cipher_fts`).
///
/// Only strictly allowlisted non-secret fields may populate this struct; passwords, TOTP seeds,
/// CVVs, full card numbers, SSNs, passport/license numbers, private keys, hidden custom fields,
/// password history, and `reprompt != 0` notes/fields MUST NEVER be included.
public struct CipherSearchIndexEntry: Sendable, Equatable {
    public let cipherID: String
    public let accountID: String
    public let contentHash: Data
    public let scope: VaultScope
    public let cipherType: CipherType
    public let folderID: String?
    public let organizationID: String?
    public let favorite: Bool
    public let reprompt: Int
    public let hasTOTP: Bool
    public let hasPasskey: Bool
    public let hasAttachments: Bool
    public let collectionIDs: [String]
    public let domains: [String]
    public let iconDomain: String?
    public let revisionDate: Date
    public let creationDate: Date?
    public let deletedDate: Date?
    public let archivedDate: Date?
    public let hasPendingChanges: Bool
    public let pendingIssue: OutboxIssue?
    public let name: String
    public let subtitle: String
    public let displaySubtitle: String?
    public let uris: String
    public let folder: String
    public let fields: String
    public let notes: String
    public let nameFolded: String
    public let subtitleFolded: String
    public let domainsFolded: String
    public let urisFolded: String
    public let folderFolded: String
    public let fieldsFolded: String
    public let notesFolded: String

    public init(
        cipherID: String,
        accountID: String = "",
        contentHash: Data,
        scope: VaultScope = .active,
        cipherType: CipherType = .login,
        folderID: String? = nil,
        organizationID: String? = nil,
        favorite: Bool = false,
        reprompt: Int = 0,
        hasTOTP: Bool = false,
        hasPasskey: Bool = false,
        hasAttachments: Bool = false,
        collectionIDs: [String] = [],
        domains: [String] = [],
        iconDomain: String? = nil,
        revisionDate: Date = Date(timeIntervalSince1970: 0),
        creationDate: Date? = nil,
        deletedDate: Date? = nil,
        archivedDate: Date? = nil,
        hasPendingChanges: Bool = false,
        pendingIssue: OutboxIssue? = nil,
        name: String,
        subtitle: String = "",
        displaySubtitle: String? = nil,
        uris: String = "",
        folder: String = "",
        fields: String = "",
        notes: String = "",
        nameFolded: String? = nil,
        subtitleFolded: String? = nil,
        domainsFolded: String = ""
    ) {
        self.cipherID = cipherID
        self.accountID = accountID
        self.contentHash = contentHash
        self.scope = scope
        self.cipherType = cipherType
        self.folderID = folderID
        self.organizationID = organizationID
        self.favorite = favorite
        self.reprompt = reprompt
        self.hasTOTP = hasTOTP
        self.hasPasskey = hasPasskey
        self.hasAttachments = hasAttachments
        self.collectionIDs = collectionIDs
        self.domains = domains
        self.iconDomain = iconDomain
        self.revisionDate = revisionDate
        self.creationDate = creationDate
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
        self.hasPendingChanges = hasPendingChanges
        self.pendingIssue = pendingIssue
        self.name = name
        self.subtitle = subtitle
        self.displaySubtitle = displaySubtitle ?? (subtitle.isEmpty ? nil : subtitle)
        self.uris = uris
        self.folder = folder
        self.fields = fields
        self.notes = notes
        self.nameFolded = nameFolded ?? SearchTextFolding.fold(name)
        self.subtitleFolded = subtitleFolded ?? SearchTextFolding.fold(subtitle)
        self.domainsFolded = domainsFolded
        self.urisFolded = SearchTextFolding.fold(uris)
        self.folderFolded = SearchTextFolding.fold(folder)
        self.fieldsFolded = SearchTextFolding.fold(fields)
        self.notesFolded = SearchTextFolding.fold(notes)
    }
}

/// SQL-aggregated counts and top pinned/recent previews returned by `VaultSearchIndexDatabase`.
public struct SearchIndexOverviewStats: Sendable, Equatable {
    public let totalActiveCount: Int
    public let pinnedCount: Int
    public let codesCount: Int
    public let unfiledCount: Int
    public let archivedCount: Int
    public let trashedCount: Int
    public let typeCounts: [CipherType: Int]
    public let activeCountByFolder: [String: Int]
    public let pinnedSummaries: [CipherSummary]
    public let recentActiveSummaries: [CipherSummary]
}

/// Per-account derived SQLCipher database (`index-<acctTag>.sqlite`) encrypted strictly under
/// `HKDF(UserKey, "OpenVault.SearchIndexDB.v1")`.
///
/// Serves as the single encrypted query engine for:
/// - Materialized UI-safe `CipherSummary` browsing with O(log N) keyset cursor pagination
/// - Instant SQL-aggregated sidebar/overview counts (`overviewStats`)
/// - Dual-path FTS5 trigram BM25 (`>= 3` chars) and folded short-token (`1–2` chars) search
///
/// Security boundary:
/// - Decrypted titles, usernames, normalized URIs, folder names, non-hidden fields, and
///   `reprompt == 0` notes NEVER reside in the device-Keychain-keyed main `openvault.sqlite`.
/// - This database can only be opened after Master Password or biometric unlock unwraps `UserKey`,
///   and is closed immediately on lock or background suspension and deleted on sign-out.
public actor VaultSearchIndexDatabase {
    public static let schemaVersion = 3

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
            // Only unlink & rebuild on key mismatch or corruption; never delete a live DB on
            // transient lock contention (`database is locked` / `busy`) or suspension.
            switch error {
            case VaultStorageError.suspended,
                 VaultStorageError.readOnlyDatabase,
                 VaultStorageError.encryptionUnavailable:
                throw error
            case VaultStorageError.openFailed(let message),
                 VaultStorageError.prepareFailed(let message),
                 VaultStorageError.stepFailed(let message),
                 VaultStorageError.migrationFailed(_, let message):
                let lower = message.lowercased()
                if lower.contains("locked") || lower.contains("busy") {
                    throw error
                }
            default:
                break
            }
            removeFiles(at: databaseURL)
            return try VaultSearchIndexDatabase(databaseURL: databaseURL, key: key)
        }
    }

    deinit {
        readPool?.closeSynchronouslyForDeinit()
        statementCache?.finalizeAll()
        if let db {
            sqlite3_close_v2(db)
        }
    }

    /// Asynchronously drains pooled WAL readers, finalizes statements, checkpoints WAL, and closes the SQLCipher handle.
    public func suspendAndClose() async throws {
        guard let handle = db else { return }
        if let readPool {
            await readPool.suspendAndClose()
        }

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

    // MARK: - Materialized Summary & FTS5 Persistence

    /// Returns all persisted `(cipherID -> contentHash)` pairs from `cipher_summary`.
    public func contentHashes() throws -> [String: Data] {
        let stmt = try prepare("""
        SELECT cipher_id, content_hash
        FROM cipher_summary;
        """)
        var hashes: [String: Data] = [:]
        while try stmt.step() == .row {
            if let cipherID = stmt.text(at: 0), let hash = stmt.data(at: 1) {
                hashes[cipherID] = hash
            }
        }
        return hashes
    }

    /// Atomically upserts `entries` and removes `removingCipherIDs` from both `cipher_summary`
    /// and `cipher_fts` in a single transaction, synchronizing `rowid` across both tables.
    public func upsertEntries(
        _ entries: [CipherSearchIndexEntry],
        removingCipherIDs: [String] = []
    ) throws {
        _ = try requireOpenHandle()
        guard !entries.isEmpty || !removingCipherIDs.isEmpty else { return }

        try inTransaction { isolatedDB in
            let lookupRowID = try isolatedDB.prepare("""
            SELECT rowid
            FROM cipher_summary
            WHERE cipher_id = ?1
            LIMIT 1;
            """)
            let deleteFTSByRowID = try isolatedDB.prepare("""
            DELETE FROM cipher_fts WHERE rowid = ?1;
            """)
            let deleteSummaryByRowID = try isolatedDB.prepare("""
            DELETE FROM cipher_summary WHERE rowid = ?1;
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

                    try deleteSummaryByRowID.bind(existingRowID, at: 1)
                    try deleteSummaryByRowID.stepDone()
                    try deleteSummaryByRowID.reset()
                }
            }

            guard !entries.isEmpty else { return }

            let upsertSummary = try isolatedDB.prepare("""
            INSERT INTO cipher_summary (
                cipher_id, content_hash, scope_code, cipher_type,
                name, name_folded, subtitle, subtitle_folded,
                folder_id, organization_id, collection_ids_json,
                favorite, reprompt, has_totp, has_passkey, has_attachments,
                domains_json, domains_folded, icon_domain,
                revision_date, creation_date, deleted_date, archived_date,
                has_pending_changes, pending_issue,
                uris_folded, folder_folded, fields_folded, notes_folded
            ) VALUES (
                ?1, ?2, ?3, ?4,
                ?5, ?6, ?7, ?8,
                ?9, ?10, ?11,
                ?12, ?13, ?14, ?15, ?16,
                ?17, ?18, ?19,
                ?20, ?21, ?22, ?23,
                ?24, ?25,
                ?26, ?27, ?28, ?29
            )
            ON CONFLICT(cipher_id) DO UPDATE SET
                content_hash = excluded.content_hash,
                scope_code = excluded.scope_code,
                cipher_type = excluded.cipher_type,
                name = excluded.name,
                name_folded = excluded.name_folded,
                subtitle = excluded.subtitle,
                subtitle_folded = excluded.subtitle_folded,
                folder_id = excluded.folder_id,
                organization_id = excluded.organization_id,
                collection_ids_json = excluded.collection_ids_json,
                favorite = excluded.favorite,
                reprompt = excluded.reprompt,
                has_totp = excluded.has_totp,
                has_passkey = excluded.has_passkey,
                has_attachments = excluded.has_attachments,
                domains_json = excluded.domains_json,
                domains_folded = excluded.domains_folded,
                icon_domain = excluded.icon_domain,
                revision_date = excluded.revision_date,
                creation_date = excluded.creation_date,
                deleted_date = excluded.deleted_date,
                archived_date = excluded.archived_date,
                has_pending_changes = excluded.has_pending_changes,
                pending_issue = excluded.pending_issue,
                uris_folded = excluded.uris_folded,
                folder_folded = excluded.folder_folded,
                fields_folded = excluded.fields_folded,
                notes_folded = excluded.notes_folded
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

                let collectionJSON = Self.encodeStringArrayJSON(entry.collectionIDs, encoder: encoder)
                let domainsJSON = Self.encodeStringArrayJSON(entry.domains, encoder: encoder)

                try upsertSummary.bind(entry.cipherID, at: 1)
                try upsertSummary.bind(entry.contentHash, at: 2)
                try upsertSummary.bind(Self.scopeCode(for: entry.scope), at: 3)
                try upsertSummary.bind(entry.cipherType.rawValue, at: 4)
                try upsertSummary.bind(entry.name, at: 5)
                try upsertSummary.bind(entry.nameFolded, at: 6)
                try upsertSummary.bind(entry.displaySubtitle, at: 7)
                try upsertSummary.bind(entry.subtitleFolded, at: 8)
                try upsertSummary.bind(entry.folderID, at: 9)
                try upsertSummary.bind(entry.organizationID, at: 10)
                try upsertSummary.bind(collectionJSON, at: 11)
                try upsertSummary.bind(entry.favorite, at: 12)
                try upsertSummary.bind(entry.reprompt, at: 13)
                try upsertSummary.bind(entry.hasTOTP, at: 14)
                try upsertSummary.bind(entry.hasPasskey, at: 15)
                try upsertSummary.bind(entry.hasAttachments, at: 16)
                try upsertSummary.bind(domainsJSON, at: 17)
                try upsertSummary.bind(entry.domainsFolded, at: 18)
                try upsertSummary.bind(entry.iconDomain, at: 19)
                try upsertSummary.bind(entry.revisionDate.timeIntervalSince1970, at: 20)
                try upsertSummary.bind(entry.creationDate?.timeIntervalSince1970, at: 21)
                try upsertSummary.bind(entry.deletedDate?.timeIntervalSince1970, at: 22)
                try upsertSummary.bind(entry.archivedDate?.timeIntervalSince1970, at: 23)
                try upsertSummary.bind(entry.hasPendingChanges, at: 24)
                try upsertSummary.bind(entry.pendingIssue?.rawValue, at: 25)
                try upsertSummary.bind(entry.urisFolded, at: 26)
                try upsertSummary.bind(entry.folderFolded, at: 27)
                try upsertSummary.bind(entry.fieldsFolded, at: 28)
                try upsertSummary.bind(entry.notesFolded, at: 29)

                guard try upsertSummary.step() == .row, let metaRowID = upsertSummary.int64(at: 0) else {
                    try? upsertSummary.reset()
                    throw VaultStorageError.stepFailed("Failed to obtain rowid for cipher_summary")
                }
                try upsertSummary.reset()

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

    /// Wipes all `cipher_fts` and `cipher_summary` rows inside a single atomic transaction
    /// under `PRAGMA secure_delete = ON`.
    public func clear() throws {
        try inTransaction { isolatedDB in
            let deleteFTS = try isolatedDB.prepare("DELETE FROM cipher_fts;")
            try deleteFTS.stepDone()
            let deleteSummary = try isolatedDB.prepare("DELETE FROM cipher_summary;")
            try deleteSummary.stepDone()
        }
    }

    // MARK: - Concurrent WAL Overview Aggregation & Cursor-Paginated Queries

    /// Computes sidebar/overview counts plus top pinned & recent active summaries in one WAL read pass.
    nonisolated public func overviewStats(
        accountID: String,
        previewLimit: Int = 20
    ) async throws -> SearchIndexOverviewStats {
        let boundedPreview = min(max(previewLimit, 1), 100)
        return try await withReadSnapshot { _, stmtCache in
            var totalActive = 0
            var pinned = 0
            var codes = 0
            var unfiled = 0
            var archived = 0
            var trashed = 0

            let summaryCountsStmt = try stmtCache.statement(for: """
            SELECT
                SUM(CASE WHEN scope_code = 0 THEN 1 ELSE 0 END),
                SUM(CASE WHEN scope_code = 0 AND favorite != 0 THEN 1 ELSE 0 END),
                SUM(CASE WHEN scope_code = 0 AND has_totp != 0 THEN 1 ELSE 0 END),
                SUM(CASE WHEN scope_code = 0 AND (folder_id IS NULL OR folder_id = '') THEN 1 ELSE 0 END),
                SUM(CASE WHEN scope_code = 1 THEN 1 ELSE 0 END),
                SUM(CASE WHEN scope_code = 2 THEN 1 ELSE 0 END)
            FROM cipher_summary;
            """)
            if try summaryCountsStmt.step() == .row {
                totalActive = summaryCountsStmt.int(at: 0) ?? 0
                pinned = summaryCountsStmt.int(at: 1) ?? 0
                codes = summaryCountsStmt.int(at: 2) ?? 0
                unfiled = summaryCountsStmt.int(at: 3) ?? 0
                archived = summaryCountsStmt.int(at: 4) ?? 0
                trashed = summaryCountsStmt.int(at: 5) ?? 0
            }

            var typeCounts: [CipherType: Int] = [:]
            let typeCountsStmt = try stmtCache.statement(for: """
            SELECT cipher_type, count(*)
            FROM cipher_summary
            WHERE scope_code = 0
            GROUP BY cipher_type;
            """)
            while try typeCountsStmt.step() == .row {
                if let rawType = typeCountsStmt.int(at: 0),
                   let cipherType = CipherType(rawValue: rawType),
                   let count = typeCountsStmt.int(at: 1) {
                    typeCounts[cipherType] = count
                }
            }

            var activeCountByFolder: [String: Int] = [:]
            let folderCountsStmt = try stmtCache.statement(for: """
            SELECT folder_id, count(*)
            FROM cipher_summary
            WHERE scope_code = 0 AND folder_id IS NOT NULL AND folder_id != ''
            GROUP BY folder_id;
            """)
            while try folderCountsStmt.step() == .row {
                if let folderID = folderCountsStmt.text(at: 0),
                   let count = folderCountsStmt.int(at: 1) {
                    activeCountByFolder[folderID] = count
                }
            }

            let pinnedStmt = try stmtCache.statement(for: """
            SELECT \(Self.summarySelectColumns)
            FROM cipher_summary AS m
            WHERE m.scope_code = 0 AND m.favorite != 0
            ORDER BY m.name_folded ASC, m.cipher_id ASC
            LIMIT ?1;
            """)
            try pinnedStmt.bind(boundedPreview, at: 1)
            var pinnedSummaries: [CipherSummary] = []
            while try pinnedStmt.step() == .row {
                if let summary = Self.readSummary(from: pinnedStmt, accountID: accountID) {
                    pinnedSummaries.append(summary)
                }
            }

            let recentStmt = try stmtCache.statement(for: """
            SELECT \(Self.summarySelectColumns)
            FROM cipher_summary AS m
            WHERE m.scope_code = 0
            ORDER BY m.revision_date DESC, m.name_folded ASC, m.cipher_id ASC
            LIMIT ?1;
            """)
            try recentStmt.bind(boundedPreview, at: 1)
            var recentSummaries: [CipherSummary] = []
            while try recentStmt.step() == .row {
                if let summary = Self.readSummary(from: recentStmt, accountID: accountID) {
                    recentSummaries.append(summary)
                }
            }

            return SearchIndexOverviewStats(
                totalActiveCount: totalActive,
                pinnedCount: pinned,
                codesCount: codes,
                unfiledCount: unfiled,
                archivedCount: archived,
                trashedCount: trashed,
                typeCounts: typeCounts,
                activeCountByFolder: activeCountByFolder,
                pinnedSummaries: pinnedSummaries,
                recentActiveSummaries: recentSummaries
            )
        }
    }

    /// Executes a bounded filter/sort/search query against `cipher_summary` (+ `cipher_fts` for
    /// full-field search) on the concurrent WAL read pool, returning a cursor-paginated page of
    /// `CipherSummary` values with zero plaintext re-decryption.
    nonisolated public func querySummaries(
        accountID: String,
        request: SummaryQueryRequest
    ) async throws -> SummaryPageResponse {
        let boundedLimit = min(max(request.limit, 1), SummaryQueryRequest.maximumPageSize)
        let trimmedQuery = request.searchQuery?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        if !trimmedQuery.isEmpty {
            let rawTokens = trimmedQuery
                .split(whereSeparator: \.isWhitespace)
                .map { String($0).replacingOccurrences(of: "\0", with: "") }
                .filter { !$0.isEmpty }
            let foldedTokens = rawTokens
                .map(SearchTextFolding.fold)
                .filter { !$0.isEmpty }

            if !rawTokens.isEmpty, !foldedTokens.isEmpty {
                let offset: Int
                if case .searchOffset(let rawOffset) = request.cursor {
                    offset = max(0, rawOffset)
                } else {
                    offset = 0
                }

                let canUseFTS5Trigram = rawTokens.count == foldedTokens.count
                    && zip(rawTokens, foldedTokens).allSatisfy { raw, folded in
                        raw.count >= 3 && folded.count >= 3 && folded.unicodeScalars.count >= 3
                    }
                let foldedFullQuery = SearchTextFolding.fold(trimmedQuery)

                return try await withReadSnapshot { _, stmtCache in
                    if canUseFTS5Trigram {
                        return try Self.executeFTS5TrigramSummarySearch(
                            statementCache: stmtCache,
                            accountID: accountID,
                            rawTokens: rawTokens,
                            request: request,
                            offset: offset,
                            limit: boundedLimit
                        )
                    } else {
                        return try Self.executeShortTokenSummarySearch(
                            statementCache: stmtCache,
                            accountID: accountID,
                            foldedTokens: foldedTokens,
                            foldedFullQuery: foldedFullQuery,
                            request: request,
                            offset: offset,
                            limit: boundedLimit
                        )
                    }
                }
            }
        }

        return try await withReadSnapshot { _, stmtCache in
            try Self.executeKeysetBrowseQuery(
                statementCache: stmtCache,
                accountID: accountID,
                request: request,
                limit: boundedLimit
            )
        }
    }

    /// Searches indexed ciphers and returns ranked cipher IDs using FTS5 trigram BM25 (when all
    /// query tokens have length >= 3) or folded `cipher_summary` fallback (1–2 chars).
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
        guard !trimmed.isEmpty else { return [] }

        let page = try await querySummaries(
            accountID: "",
            request: SummaryQueryRequest(
                scope: scope,
                typeFilter: typeFilter,
                folderID: folderID,
                unfiledOnly: unfiledOnly,
                collectionID: collectionID,
                searchQuery: trimmed,
                limit: min(boundedLimit, SummaryQueryRequest.maximumPageSize)
            )
        )
        return page.items.map(\.id)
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

    /// Executes a multi-statement read query inside a single `BEGIN DEFERRED ... COMMIT` WAL
    /// snapshot so counts, aggregations, and paginated rows are always mutually consistent.
    nonisolated func withReadSnapshot<T: Sendable>(
        _ body: @escaping @Sendable (OpaquePointer, SQLiteStatementCache) throws -> T
    ) async throws -> T {
        try await withReadConnection { handle, stmtCache in
            try VaultDatabase.exec(handle, "BEGIN DEFERRED;")
            do {
                let result = try body(handle, stmtCache)
                try VaultDatabase.exec(handle, "COMMIT;")
                return result
            } catch {
                try? VaultDatabase.exec(handle, "ROLLBACK;")
                throw error
            }
        }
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
            CREATE TABLE IF NOT EXISTS cipher_summary (
                cipher_id TEXT PRIMARY KEY NOT NULL,
                content_hash BLOB NOT NULL,
                scope_code INTEGER NOT NULL DEFAULT 0,
                cipher_type INTEGER NOT NULL DEFAULT 1,
                name TEXT NOT NULL,
                name_folded TEXT NOT NULL,
                subtitle TEXT,
                subtitle_folded TEXT NOT NULL,
                folder_id TEXT,
                organization_id TEXT,
                collection_ids_json TEXT,
                favorite INTEGER NOT NULL DEFAULT 0,
                reprompt INTEGER NOT NULL DEFAULT 0,
                has_totp INTEGER NOT NULL DEFAULT 0,
                has_passkey INTEGER NOT NULL DEFAULT 0,
                has_attachments INTEGER NOT NULL DEFAULT 0,
                domains_json TEXT,
                domains_folded TEXT NOT NULL,
                icon_domain TEXT,
                revision_date REAL NOT NULL DEFAULT 0,
                creation_date REAL,
                deleted_date REAL,
                archived_date REAL,
                has_pending_changes INTEGER NOT NULL DEFAULT 0,
                pending_issue TEXT,
                uris_folded TEXT NOT NULL DEFAULT '',
                folder_folded TEXT NOT NULL DEFAULT '',
                fields_folded TEXT NOT NULL DEFAULT '',
                notes_folded TEXT NOT NULL DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_summary_scope_name
                ON cipher_summary(scope_code, favorite DESC, name_folded ASC, cipher_id ASC);
            CREATE INDEX IF NOT EXISTS idx_summary_scope_rev
                ON cipher_summary(scope_code, favorite DESC, revision_date DESC, name_folded ASC, cipher_id ASC);
            CREATE INDEX IF NOT EXISTS idx_summary_scope_type
                ON cipher_summary(scope_code, cipher_type ASC, name_folded ASC, cipher_id ASC);
            CREATE INDEX IF NOT EXISTS idx_summary_scope_folder
                ON cipher_summary(scope_code, folder_id, name_folded ASC, cipher_id ASC);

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

    // MARK: - Private Query & Decoding Helpers

    private nonisolated static let summarySelectColumns = """
    m.cipher_id, m.cipher_type, m.name, m.subtitle, m.folder_id, m.organization_id,
    m.collection_ids_json, m.favorite, m.reprompt, m.has_totp, m.has_passkey, m.has_attachments,
    m.domains_json, m.icon_domain, m.revision_date, m.creation_date, m.deleted_date, m.archived_date,
    m.has_pending_changes, m.pending_issue, m.name_folded
    """

    private enum BindValue {
        case text(String)
        case int(Int)
        case double(Double)
    }

    nonisolated static func scopeCode(for scope: VaultScope) -> Int {
        switch scope {
        case .active: return 0
        case .archived: return 1
        case .trashed: return 2
        case .all: return 0
        }
    }

    private nonisolated static func encodeStringArrayJSON(_ values: [String], encoder: JSONEncoder) -> String? {
        guard !values.isEmpty,
              let data = try? encoder.encode(values),
              let text = String(data: data, encoding: .utf8) else {
            return nil
        }
        return text
    }

    private nonisolated static func decodeStringArrayJSON(_ raw: String?) -> [String] {
        guard let raw, !raw.isEmpty, let data = raw.data(using: .utf8),
              let decoded = try? JSONDecoder().decode([String].self, from: data) else {
            return []
        }
        return decoded
    }

    private nonisolated static func readSummary(
        from stmt: SQLiteStatement,
        accountID: String
    ) -> CipherSummary? {
        guard let cipherID = stmt.text(at: 0),
              let rawType = stmt.int(at: 1),
              let cipherType = CipherType(rawValue: rawType) else {
            return nil
        }
        let name = stmt.text(at: 2) ?? ""
        let subtitle = stmt.text(at: 3)
        let folderID = stmt.text(at: 4)
        let organizationID = stmt.text(at: 5)
        let collectionIDs = decodeStringArrayJSON(stmt.text(at: 6))
        let favorite = stmt.bool(at: 7) ?? false
        let reprompt = stmt.int(at: 8) ?? 0
        let hasTOTP = stmt.bool(at: 9) ?? false
        let hasPasskey = stmt.bool(at: 10) ?? false
        let hasAttachments = stmt.bool(at: 11) ?? false
        let domains = decodeStringArrayJSON(stmt.text(at: 12))
        let iconDomain = stmt.text(at: 13)
        let revisionEpoch = stmt.double(at: 14) ?? 0
        let creationDate = stmt.double(at: 15).map { Date(timeIntervalSince1970: $0) }
        let deletedDate = stmt.double(at: 16).map { Date(timeIntervalSince1970: $0) }
        let archivedDate = stmt.double(at: 17).map { Date(timeIntervalSince1970: $0) }
        let hasPendingChanges = stmt.bool(at: 18) ?? false
        let pendingIssue = stmt.text(at: 19).flatMap { OutboxIssue(rawValue: $0) }

        return CipherSummary(
            id: cipherID,
            accountID: accountID,
            type: cipherType,
            name: name,
            subtitle: subtitle,
            folderID: folderID,
            organizationID: organizationID,
            collectionIDs: collectionIDs,
            favorite: favorite,
            reprompt: reprompt,
            hasTOTP: hasTOTP,
            hasPasskey: hasPasskey,
            hasAttachments: hasAttachments,
            domains: domains,
            iconDomain: iconDomain,
            revisionDate: Date(timeIntervalSince1970: revisionEpoch),
            creationDate: creationDate,
            deletedDate: deletedDate,
            archivedDate: archivedDate,
            hasPendingChanges: hasPendingChanges,
            pendingIssue: pendingIssue
        )
    }

    private nonisolated static func appendFilterPredicates(
        to clauses: inout [String],
        bindings: inout [BindValue],
        request: SummaryQueryRequest
    ) {
        if request.scope != .all {
            clauses.append("m.scope_code = ?")
            bindings.append(.int(scopeCode(for: request.scope)))
        }

        if let typeFilter = request.typeFilter {
            clauses.append("m.cipher_type = ?")
            bindings.append(.int(typeFilter.rawValue))
        }

        if let folderID = request.folderID {
            clauses.append("m.folder_id = ?")
            bindings.append(.text(folderID))
        } else if request.unfiledOnly {
            clauses.append("(m.folder_id IS NULL OR m.folder_id = '')")
        }

        if request.favoritesOnly {
            clauses.append("m.favorite != 0")
        }

        if request.codesOnly {
            clauses.append("m.has_totp != 0")
        }

        if let organizationID = request.organizationID {
            clauses.append("m.organization_id = ?")
            bindings.append(.text(organizationID))
        }

        if let collectionID = request.collectionID {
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
            case .double(let doubleValue):
                try stmt.bind(doubleValue, at: index)
            }
        }
    }

    private nonisolated static func buildSafeFTS5Query(tokens: [String]) -> String {
        tokens.map { token in
            let escaped = token.replacingOccurrences(of: "\"", with: "\"\"")
            return "\"\(escaped)\""
        }.joined(separator: " AND ")
    }

    private nonisolated static func executeKeysetBrowseQuery(
        statementCache: SQLiteStatementCache,
        accountID: String,
        request: SummaryQueryRequest,
        limit: Int
    ) throws -> SummaryPageResponse {
        var filterClauses: [String] = []
        var filterBindings: [BindValue] = []
        appendFilterPredicates(to: &filterClauses, bindings: &filterBindings, request: request)

        let baseWhere = filterClauses.isEmpty ? "1 = 1" : filterClauses.joined(separator: " AND ")
        let countSQL = "SELECT count(*) FROM cipher_summary AS m WHERE \(baseWhere);"
        let countStmt = try statementCache.statement(for: countSQL)
        try bindValues(filterBindings, to: countStmt)
        let totalCount: Int
        if try countStmt.step() == .row {
            totalCount = countStmt.int(at: 0) ?? 0
        } else {
            totalCount = 0
        }
        guard totalCount > 0 else {
            return SummaryPageResponse(items: [], nextCursor: nil, totalMatchedCount: 0, isSearchResult: false)
        }

        var pageClauses = filterClauses
        var pageBindings = filterBindings

        let orderBySQL: String
        switch (request.sortPinnedFirst, request.sortOrder) {
        case (false, .name):
            orderBySQL = "m.name_folded ASC, m.cipher_id ASC"
        case (true, .name):
            orderBySQL = "m.favorite DESC, m.name_folded ASC, m.cipher_id ASC"
        case (false, .modifiedDate):
            orderBySQL = "m.revision_date DESC, m.name_folded ASC, m.cipher_id ASC"
        case (true, .modifiedDate):
            orderBySQL = "m.favorite DESC, m.revision_date DESC, m.name_folded ASC, m.cipher_id ASC"
        case (false, .type):
            orderBySQL = "m.cipher_type ASC, m.name_folded ASC, m.cipher_id ASC"
        case (true, .type):
            orderBySQL = "m.favorite DESC, m.cipher_type ASC, m.name_folded ASC, m.cipher_id ASC"
        }

        if case .keyset(let fav, let nameFolded, let revEpoch, let typeRaw, let cipherID) = request.cursor {
            let favInt = fav ? 1 : 0
            switch (request.sortPinnedFirst, request.sortOrder) {
            case (false, .name):
                pageClauses.append("(m.name_folded > ? OR (m.name_folded = ? AND m.cipher_id > ?))")
                pageBindings.append(contentsOf: [.text(nameFolded), .text(nameFolded), .text(cipherID)])
            case (true, .name):
                pageClauses.append("(m.favorite < ? OR (m.favorite = ? AND (m.name_folded > ? OR (m.name_folded = ? AND m.cipher_id > ?))))")
                pageBindings.append(contentsOf: [.int(favInt), .int(favInt), .text(nameFolded), .text(nameFolded), .text(cipherID)])
            case (false, .modifiedDate):
                pageClauses.append("(m.revision_date < ? OR (m.revision_date = ? AND (m.name_folded > ? OR (m.name_folded = ? AND m.cipher_id > ?))))")
                pageBindings.append(contentsOf: [.double(revEpoch), .double(revEpoch), .text(nameFolded), .text(nameFolded), .text(cipherID)])
            case (true, .modifiedDate):
                pageClauses.append("(m.favorite < ? OR (m.favorite = ? AND (m.revision_date < ? OR (m.revision_date = ? AND (m.name_folded > ? OR (m.name_folded = ? AND m.cipher_id > ?))))))")
                pageBindings.append(contentsOf: [.int(favInt), .int(favInt), .double(revEpoch), .double(revEpoch), .text(nameFolded), .text(nameFolded), .text(cipherID)])
            case (false, .type):
                pageClauses.append("(m.cipher_type > ? OR (m.cipher_type = ? AND (m.name_folded > ? OR (m.name_folded = ? AND m.cipher_id > ?))))")
                pageBindings.append(contentsOf: [.int(typeRaw), .int(typeRaw), .text(nameFolded), .text(nameFolded), .text(cipherID)])
            case (true, .type):
                pageClauses.append("(m.favorite < ? OR (m.favorite = ? AND (m.cipher_type > ? OR (m.cipher_type = ? AND (m.name_folded > ? OR (m.name_folded = ? AND m.cipher_id > ?))))))")
                pageBindings.append(contentsOf: [.int(favInt), .int(favInt), .int(typeRaw), .int(typeRaw), .text(nameFolded), .text(nameFolded), .text(cipherID)])
            }
        }

        pageBindings.append(.int(limit + 1))
        let pageWhere = pageClauses.isEmpty ? "1 = 1" : pageClauses.joined(separator: " AND ")
        let pageSQL = """
        SELECT \(summarySelectColumns)
        FROM cipher_summary AS m
        WHERE \(pageWhere)
        ORDER BY \(orderBySQL)
        LIMIT ?;
        """

        let stmt = try statementCache.statement(for: pageSQL)
        try bindValues(pageBindings, to: stmt)

        var rows: [(summary: CipherSummary, nameFolded: String)] = []
        rows.reserveCapacity(limit + 1)
        while try stmt.step() == .row {
            if let summary = readSummary(from: stmt, accountID: accountID) {
                let nameFolded = stmt.text(at: 20) ?? SearchTextFolding.fold(summary.name)
                rows.append((summary, nameFolded))
            }
        }

        let hasMore = rows.count > limit
        let pageRows = hasMore ? Array(rows.prefix(limit)) : rows
        let nextCursor: SummaryPageCursor?
        if hasMore, let last = pageRows.last {
            nextCursor = .keyset(
                favorite: last.summary.favorite,
                nameFolded: last.nameFolded,
                revisionEpoch: last.summary.revisionDate.timeIntervalSince1970,
                cipherTypeRaw: last.summary.type.rawValue,
                cipherID: last.summary.id
            )
        } else {
            nextCursor = nil
        }

        return SummaryPageResponse(
            items: pageRows.map(\.summary),
            nextCursor: nextCursor,
            totalMatchedCount: totalCount,
            isSearchResult: false
        )
    }

    private nonisolated static func executeFTS5TrigramSummarySearch(
        statementCache: SQLiteStatementCache,
        accountID: String,
        rawTokens: [String],
        request: SummaryQueryRequest,
        offset: Int,
        limit: Int
    ) throws -> SummaryPageResponse {
        let ftsQuery = buildSafeFTS5Query(tokens: rawTokens)

        var clauses: [String] = [
            "cipher_fts MATCH ?",
        ]
        var bindings: [BindValue] = [
            .text(ftsQuery),
        ]

        appendFilterPredicates(to: &clauses, bindings: &bindings, request: request)
        let whereClause = clauses.joined(separator: " AND ")

        let countSQL = """
        SELECT count(*)
        FROM cipher_fts
        JOIN cipher_summary AS m
          ON m.rowid = cipher_fts.rowid
        WHERE \(whereClause);
        """
        let countStmt = try statementCache.statement(for: countSQL)
        try bindValues(bindings, to: countStmt)
        let totalCount: Int
        if try countStmt.step() == .row {
            totalCount = countStmt.int(at: 0) ?? 0
        } else {
            totalCount = 0
        }
        guard totalCount > 0 else {
            return SummaryPageResponse(items: [], nextCursor: nil, totalMatchedCount: 0, isSearchResult: true)
        }

        var pageBindings = bindings
        pageBindings.append(.int(limit + 1))
        pageBindings.append(.int(offset))

        // Column order in cipher_fts: (cipher_id, name, subtitle, uris, folder, fields, notes).
        let sql = """
        SELECT \(summarySelectColumns)
        FROM cipher_fts
        JOIN cipher_summary AS m
          ON m.rowid = cipher_fts.rowid
        WHERE \(whereClause)
        ORDER BY (bm25(cipher_fts, 0.0, 10.0, 6.0, 5.0, 3.0, 2.0, 1.0)
                  - (CASE WHEN m.favorite != 0 THEN 2.0 ELSE 0.0 END)) ASC,
                 m.cipher_id ASC
        LIMIT ? OFFSET ?;
        """

        let stmt = try statementCache.statement(for: sql)
        try bindValues(pageBindings, to: stmt)

        var items: [CipherSummary] = []
        items.reserveCapacity(limit + 1)
        while try stmt.step() == .row {
            if let summary = readSummary(from: stmt, accountID: accountID) {
                items.append(summary)
            }
        }

        let hasMore = items.count > limit
        let pageItems = hasMore ? Array(items.prefix(limit)) : items
        let nextCursor: SummaryPageCursor? = hasMore ? .searchOffset(offset + pageItems.count) : nil

        return SummaryPageResponse(
            items: pageItems,
            nextCursor: nextCursor,
            totalMatchedCount: totalCount,
            isSearchResult: true
        )
    }

    private nonisolated static func executeShortTokenSummarySearch(
        statementCache: SQLiteStatementCache,
        accountID: String,
        foldedTokens: [String],
        foldedFullQuery: String,
        request: SummaryQueryRequest,
        offset: Int,
        limit: Int
    ) throws -> SummaryPageResponse {
        var clauses: [String] = []
        var bindings: [BindValue] = []

        appendFilterPredicates(to: &clauses, bindings: &bindings, request: request)

        for token in foldedTokens {
            clauses.append("""
            (instr(m.name_folded, ?) > 0
             OR instr(m.subtitle_folded, ?) > 0
             OR instr(m.domains_folded, ?) > 0
             OR instr(m.uris_folded, ?) > 0
             OR instr(m.folder_folded, ?) > 0
             OR instr(m.fields_folded, ?) > 0
             OR instr(m.notes_folded, ?) > 0)
            """)
            for _ in 0..<7 {
                bindings.append(.text(token))
            }
        }

        let whereClause = clauses.isEmpty ? "1 = 1" : clauses.joined(separator: " AND ")
        let sql = """
        SELECT \(summarySelectColumns),
               m.subtitle_folded, m.domains_folded,
               m.uris_folded, m.folder_folded, m.fields_folded, m.notes_folded
        FROM cipher_summary AS m
        WHERE \(whereClause);
        """

        let stmt = try statementCache.statement(for: sql)
        try bindValues(bindings, to: stmt)

        var scored: [(summary: CipherSummary, nameFolded: String, rank: Int)] = []
        while try stmt.step() == .row {
            guard let summary = readSummary(from: stmt, accountID: accountID) else { continue }
            let nameFolded = stmt.text(at: 20) ?? SearchTextFolding.fold(summary.name)
            let subtitleFolded = stmt.text(at: 21) ?? ""
            let domainsFolded = stmt.text(at: 22) ?? ""
            let urisFolded = stmt.text(at: 23) ?? ""
            let folderFolded = stmt.text(at: 24) ?? ""
            let fieldsFolded = stmt.text(at: 25) ?? ""
            let notesFolded = stmt.text(at: 26) ?? ""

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

            if urisFolded.contains(foldedFullQuery) {
                rank += 16
            } else if foldedTokens.allSatisfy({ urisFolded.contains($0) }) {
                rank += 10
            }

            if folderFolded == foldedFullQuery {
                rank += 14
            } else if folderFolded.contains(foldedFullQuery) {
                rank += 8
            }

            if fieldsFolded.contains(foldedFullQuery) {
                rank += 10
            } else if foldedTokens.allSatisfy({ fieldsFolded.contains($0) }) {
                rank += 6
            }

            if notesFolded.contains(foldedFullQuery) || foldedTokens.allSatisfy({ notesFolded.contains($0) }) {
                rank += 4
            }

            if summary.favorite {
                rank += 5
            }

            scored.append((summary, nameFolded, rank))
        }

        scored.sort { lhs, rhs in
            if lhs.rank != rhs.rank {
                return lhs.rank > rhs.rank
            }
            if lhs.nameFolded != rhs.nameFolded {
                return lhs.nameFolded < rhs.nameFolded
            }
            return lhs.summary.id < rhs.summary.id
        }

        let totalCount = scored.count
        guard offset < totalCount else {
            return SummaryPageResponse(items: [], nextCursor: nil, totalMatchedCount: totalCount, isSearchResult: true)
        }
        let end = min(offset + limit, totalCount)
        let pageItems = Array(scored[offset..<end].map(\.summary))
        let nextCursor: SummaryPageCursor? = end < totalCount ? .searchOffset(end) : nil

        return SummaryPageResponse(
            items: pageItems,
            nextCursor: nextCursor,
            totalMatchedCount: totalCount,
            isSearchResult: true
        )
    }
}
