import CryptoKit
import Darwin
import Foundation
import os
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

/// Compact CJK bigram & unigram extractor and integer codec for the rebuildable
/// `cipher_cjk_bigram` candidate posting index.
///
/// Key space partitioning (strictly disjoint):
/// - CJK unigrams: `Int64(scalar.value)` (`0x3040...0x323AF`, upper 43 bits are 0)
/// - CJK bigrams: `(Int64(first.value) << 21) | Int64(second.value)` (`>= 0x3040 << 21`)
enum SearchCJKBigram {
    static func isCJKScalar(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.value {
        case 0x3400...0x4DBF,   // CJK Unified Ideographs Extension A
             0x4E00...0x9FFF,   // CJK Unified Ideographs
             0xF900...0xFAFF,   // CJK Compatibility Ideographs
             0x20000...0x2A6DF, // CJK Unified Ideographs Extension B
             0x2A700...0x2B73F, // CJK Unified Ideographs Extension C
             0x2B740...0x2B81F, // CJK Unified Ideographs Extension D
             0x2B820...0x2CEAF, // CJK Unified Ideographs Extension E
             0x2CEB0...0x2EBEF, // CJK Unified Ideographs Extension F
             0x30000...0x3134F, // CJK Unified Ideographs Extension G
             0x31350...0x323AF, // CJK Unified Ideographs Extension H/I
             0x2F800...0x2FA1F, // CJK Compatibility Ideographs Supplement
             0x3040...0x309F,   // Hiragana
             0x30A0...0x30FF,   // Katakana
             0x31F0...0x31FF,   // Katakana Phonetic Extensions
             0xAC00...0xD7AF:   // Hangul Syllables
            return true
        default:
            return false
        }
    }

    static func encodeUnigram(_ scalar: Unicode.Scalar) -> Int64 {
        Int64(scalar.value)
    }

    static func encode(_ first: Unicode.Scalar, _ second: Unicode.Scalar) -> Int64 {
        (Int64(first.value) << 21) | Int64(second.value)
    }

    static func extractKeys(from text: String, into output: inout Set<Int64>) {
        guard !text.isEmpty else { return }
        var previous: Unicode.Scalar?
        for scalar in text.unicodeScalars {
            if isCJKScalar(scalar) {
                output.insert(encodeUnigram(scalar))
                if let prev = previous {
                    output.insert(encode(prev, scalar))
                }
                previous = scalar
            } else {
                previous = nil
            }
        }
    }

    static func extractBigrams(
        nameFolded: String,
        subtitleFolded: String,
        domainsFolded: String,
        urisFolded: String,
        folderFolded: String,
        fieldsFolded: String,
        notesFolded: String
    ) -> Set<Int64> {
        var keys = Set<Int64>()
        extractKeys(from: nameFolded, into: &keys)
        extractKeys(from: subtitleFolded, into: &keys)
        extractKeys(from: domainsFolded, into: &keys)
        extractKeys(from: urisFolded, into: &keys)
        extractKeys(from: folderFolded, into: &keys)
        extractKeys(from: fieldsFolded, into: &keys)
        extractKeys(from: notesFolded, into: &keys)
        return keys
    }

    /// Extracts selective candidate keys for a short (`< 3` scalar) query token:
    /// prefers adjacent CJK bigram keys when present, otherwise falls back to CJK unigram keys
    /// for 1-char CJK or mixed CJK+ASCII 2-char tokens (e.g. `"银"`, `"银1"`).
    static func extractQueryKeys(from token: String) -> [Int64] {
        guard !token.isEmpty else { return [] }
        var bigrams: [Int64] = []
        var seenBigrams = Set<Int64>()
        var unigrams: [Int64] = []
        var seenUnigrams = Set<Int64>()
        var previous: Unicode.Scalar?

        for scalar in token.unicodeScalars {
            if isCJKScalar(scalar) {
                let uKey = encodeUnigram(scalar)
                if seenUnigrams.insert(uKey).inserted {
                    unigrams.append(uKey)
                }
                if let prev = previous {
                    let bKey = encode(prev, scalar)
                    if seenBigrams.insert(bKey).inserted {
                        bigrams.append(bKey)
                    }
                }
                previous = scalar
            } else {
                previous = nil
            }
        }
        return bigrams.isEmpty ? unigrams : bigrams
    }
}

/// Pagination cursor bound to a deterministic query/filter/sort fingerprint and search index revision.
public struct BoundSummaryPageCursor: Codable, Sendable, Equatable, Hashable {
    public let queryFingerprint: String
    public let indexRevision: Int64
    public let cursor: SummaryPageCursor

    public init(queryFingerprint: String, indexRevision: Int64, cursor: SummaryPageCursor) {
        self.queryFingerprint = queryFingerprint
        self.indexRevision = indexRevision
        self.cursor = cursor
    }
}

/// Paginated search/browse response paired with its WAL-snapshot index revision and bound next cursor.
public struct BoundSummaryPageResponse: Sendable, Equatable {
    public let page: SummaryPageResponse
    public let indexRevision: Int64
    public let nextBoundCursor: BoundSummaryPageCursor?
    public let didRestartPagination: Bool

    public init(
        page: SummaryPageResponse,
        indexRevision: Int64,
        nextBoundCursor: BoundSummaryPageCursor?,
        didRestartPagination: Bool
    ) {
        self.page = page
        self.indexRevision = indexRevision
        self.nextBoundCursor = nextBoundCursor
        self.didRestartPagination = didRestartPagination
    }
}

/// Execution strategy selected for a search or browse query (used by verification tests and benchmarks).
enum SearchCandidateStrategy: String, Sendable, Equatable {
    case keysetBrowse
    case fts5Trigram
    case cjkBigram
    case mixedFTSDriving
    case mixedBigramDriving
    case boundedScan
    case emptyEarlyExit
}

/// Observable bounded-materialization diagnostics for a single `querySummaries` execution.
struct SearchQueryExecutionMetrics: Sendable, Equatable {
    let strategy: SearchCandidateStrategy
    let indexRevision: Int64
    let candidatesEvaluated: Int
    let peakRetainedCandidates: Int
    let summariesMaterialized: Int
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
/// - FTS5 trigram BM25 (`>= 3` chars), compact rebuildable CJK bigram candidate postings
///   (`cipher_cjk_bigram`), selectivity-driven mixed-query candidate intersection, and bounded
///   top-K ranked pagination without full-hit-set Swift materialization
///
/// Security boundary:
/// - Decrypted titles, usernames, normalized URIs, folder names, non-hidden fields, and
///   `reprompt == 0` notes NEVER reside in the device-Keychain-keyed main `openvault.sqlite`.
/// - This database can only be opened after Master Password or biometric unlock unwraps `UserKey`,
///   and is closed immediately on lock or background suspension and deleted on sign-out.
public actor VaultSearchIndexDatabase {
    public static let schemaVersion = 5

    public let databaseURL: URL
    nonisolated let cursorNamespace = UUID().uuidString

    private nonisolated(unsafe) var db: OpaquePointer?
    private nonisolated(unsafe) var statementCache: SQLiteStatementCache?
    private let readPool: VaultReadConnectionPool?
    private let configuredReadConnections = OSAllocatedUnfairLock<Set<UInt>>(initialState: [])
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
                    passphrase: key,
                    poolSize: 2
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
            case VaultStorageError.migrationFailed(_, let message)
                where message.hasPrefix("Unexpected search index schema") || message == "Incomplete derived index":
                break
            case VaultStorageError.keyValidationFailed(let message),
                 VaultStorageError.prepareFailed(let message),
                 VaultStorageError.stepFailed(let message):
                let lower = message.lowercased()
                guard ["not a database", "malformed", "corrupt", "no such table", "no such column"]
                    .contains(where: lower.contains) else { throw error }
            default:
                throw error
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

    /// Returns the monotonic index revision committed inside `search_index_meta`.
    public func indexRevision() throws -> Int64 {
        let stmt = try prepare("""
        SELECT index_revision
        FROM search_index_meta
        WHERE id = 1
        LIMIT 1;
        """)
        if try stmt.step() == .row {
            return stmt.int64(at: 0) ?? 0
        }
        return 0
    }

    /// Allocates a fresh non-zero 31-bit materialization identity stored in `PRAGMA application_id`.
    static func nextMaterializationID(excluding prior: UInt32) -> UInt32 {
        var candidate = UInt32.random(in: 1...UInt32(Int32.max))
        if candidate == prior {
            candidate = candidate == UInt32(Int32.max) ? 1 : candidate + 1
        }
        return candidate
    }

    /// Reads the current derived `(materializationID, indexRevision, sourceRevision)` stamp.
    public func currentStamp() throws -> SearchIndexStamp {
        _ = try requireOpenHandle()
        return try currentStampInCurrentTransaction()
    }

    private func currentStampInCurrentTransaction() throws -> SearchIndexStamp {
        let appStmt = try prepare("PRAGMA application_id;")
        let rawAppID: Int32
        if try appStmt.step() == .row {
            rawAppID = Int32(truncatingIfNeeded: appStmt.int64(at: 0) ?? 0)
        } else {
            rawAppID = 0
        }
        try appStmt.reset()
        let materializationID: UInt32 = rawAppID > 0 ? UInt32(rawAppID) : 0

        let metaStmt = try prepare("""
        SELECT index_revision, source_revision
        FROM search_index_meta
        WHERE id = 1
        LIMIT 1;
        """)
        let indexRev: Int64
        let sourceRev: UInt64?
        if try metaStmt.step() == .row {
            indexRev = metaStmt.int64(at: 0) ?? 0
            if metaStmt.isNull(at: 1) {
                sourceRev = nil
            } else {
                sourceRev = UInt64(max(0, metaStmt.int64(at: 1) ?? 0))
            }
        } else {
            indexRev = 0
            sourceRev = nil
        }
        try metaStmt.reset()
        return SearchIndexStamp(
            materializationID: materializationID,
            indexRevision: indexRev,
            sourceRevision: sourceRev
        )
    }

    /// Partial batches advance pagination but are never a completed materialization.
    /// Certifies a full rebuild only after verifying exact `cipher_id` membership parity
    /// (not merely equal row counts) across `cipher_summary` and `cipher_fts`.
    @discardableResult
    func finishBackfill(
        sourceRevision: UInt64,
        materializationID: UInt32,
        expectedCount: Int,
        expectedMembershipDigest: Data
    ) throws -> SearchIndexStamp {
        guard materializationID > 0, materializationID <= UInt32(Int32.max) else {
            throw VaultStorageError.constraintViolation("Invalid search materialization identity")
        }
        return try inTransaction { db in
            let scanIDs = try db.prepare("""
            SELECT cipher_id
            FROM cipher_summary
            ORDER BY cipher_id ASC;
            """)
            var membership = SearchMembershipDigest()
            while try scanIDs.step() == .row {
                guard let cipherID = scanIDs.text(at: 0) else {
                    try scanIDs.reset()
                    throw VaultStorageError.constraintViolation("Missing cipher_id during search certification")
                }
                membership.append(cipherID: cipherID)
            }
            try scanIDs.reset()
            guard membership.count == expectedCount,
                  membership.finalize() == expectedMembershipDigest else {
                throw VaultStorageError.constraintViolation("Search membership mismatch during backfill certification")
            }

            let parity = try db.prepare("""
            SELECT (SELECT count(*) FROM cipher_fts),
                   (SELECT count(*) FROM cipher_summary AS s
                    JOIN cipher_fts AS f ON f.rowid = s.rowid AND f.cipher_id = s.cipher_id);
            """)
            guard try parity.step() == .row,
                  parity.int(at: 0) == expectedCount,
                  parity.int(at: 1) == expectedCount else {
                try parity.reset()
                throw VaultStorageError.constraintViolation("Incomplete search FTS membership")
            }
            try parity.reset()

            let handle = try db.requireOpenHandle()
            try VaultDatabase.exec(handle, "PRAGMA application_id = \(Int32(materializationID));")

            let stamp = try db.prepare("""
            UPDATE search_index_meta
            SET index_revision = index_revision + 1,
                source_revision = ?1,
                posting_count = (SELECT count(*) FROM cipher_cjk_bigram)
            WHERE id = 1
            RETURNING index_revision;
            """)
            try stamp.bind(Int64(bitPattern: sourceRevision), at: 1)
            guard try stamp.step() == .row, let newIndexRevision = stamp.int64(at: 0) else {
                try? stamp.reset()
                throw VaultStorageError.stepFailed("Failed to certify search index revision")
            }
            while try stamp.step() == .row {}
            try stamp.reset()
            return SearchIndexStamp(
                materializationID: materializationID,
                indexRevision: newIndexRevision,
                sourceRevision: sourceRevision
            )
        }
    }

    /// Atomically verifies `expectedStamp`, applies a bounded certified delta across
    /// `cipher_summary`, `cipher_fts`, and `cipher_cjk_bigram`, and persists `targetSourceRevision`
    /// together with the updated `index_revision` and `posting_count` in one transaction.
    @discardableResult
    func applyCertifiedDelta(
        entries: [CipherSearchIndexEntry],
        removingCipherIDs: [String],
        expectedStamp: SearchIndexStamp,
        targetSourceRevision: UInt64
    ) throws -> SearchIndexStamp {
        _ = try requireOpenHandle()
        guard expectedStamp.materializationID > 0,
              expectedStamp.materializationID <= UInt32(Int32.max),
              expectedStamp.sourceRevision != nil else {
            throw VaultStorageError.constraintViolation("Uncertified base search stamp for delta")
        }
        return try inTransaction { isolatedDB in
            let actualStamp = try isolatedDB.currentStampInCurrentTransaction()
            guard actualStamp == expectedStamp else {
                throw VaultStorageError.constraintViolation("Search index stamp mismatch during delta commit")
            }

            if !entries.isEmpty || !removingCipherIDs.isEmpty {
                try isolatedDB.applyEntriesInCurrentTransaction(entries, removingCipherIDs: removingCipherIDs)
            }

            let parity = try isolatedDB.prepare("""
            SELECT (SELECT count(*) FROM cipher_summary), (SELECT count(*) FROM cipher_fts);
            """)
            guard try parity.step() == .row, parity.int(at: 0) == parity.int(at: 1) else {
                try parity.reset()
                throw VaultStorageError.constraintViolation("Search FTS count mismatch after delta")
            }
            try parity.reset()

            let stamp = try isolatedDB.prepare("""
            UPDATE search_index_meta
            SET index_revision = index_revision + 1,
                source_revision = ?1,
                posting_count = (SELECT count(*) FROM cipher_cjk_bigram)
            WHERE id = 1
            RETURNING index_revision;
            """)
            try stamp.bind(Int64(bitPattern: targetSourceRevision), at: 1)
            guard try stamp.step() == .row, let newIndexRevision = stamp.int64(at: 0) else {
                try? stamp.reset()
                throw VaultStorageError.stepFailed("Failed to certify search delta revision")
            }
            while try stamp.step() == .row {}
            try stamp.reset()

            return SearchIndexStamp(
                materializationID: expectedStamp.materializationID,
                indexRevision: newIndexRevision,
                sourceRevision: targetSourceRevision
            )
        }
    }

    /// Returns the number of rows currently stored in `cipher_cjk_bigram`.
    func bigramPostingCount() throws -> Int {
        let stmt = try prepare("SELECT count(*) FROM cipher_cjk_bigram;")
        if try stmt.step() == .row {
            return stmt.int(at: 0) ?? 0
        }
        return 0
    }

    /// Atomically upserts `entries` and removes `removingCipherIDs` across `cipher_summary`,
    /// `cipher_fts`, and `cipher_cjk_bigram` in a single transaction, synchronizing `rowid`
    /// across all tables and advancing `index_revision`.
    public func upsertEntries(
        _ entries: [CipherSearchIndexEntry],
        removingCipherIDs: [String] = []
    ) throws {
        _ = try requireOpenHandle()
        guard !entries.isEmpty || !removingCipherIDs.isEmpty else { return }

        try inTransaction { isolatedDB in
            try isolatedDB.applyEntriesInCurrentTransaction(entries, removingCipherIDs: removingCipherIDs)
            try isolatedDB.bumpIndexRevision()
        }
    }

    private func applyEntriesInCurrentTransaction(
        _ entries: [CipherSearchIndexEntry],
        removingCipherIDs: [String]
    ) throws {
        let lookupRowIDAndFolded = try prepare("""
        SELECT rowid,
               name_folded, subtitle_folded, domains_folded,
               uris_folded, folder_folded, fields_folded, notes_folded
        FROM cipher_summary
        WHERE cipher_id = ?1
        LIMIT 1;
        """)
        let deleteFTSByRowID = try prepare("""
        DELETE FROM cipher_fts WHERE rowid = ?1;
        """)
        let deleteSummaryByRowID = try prepare("""
        DELETE FROM cipher_summary WHERE rowid = ?1;
        """)
        let deleteBigram = try prepare("""
        DELETE FROM cipher_cjk_bigram WHERE bigram = ?1 AND doc_rowid = ?2;
        """)
        let insertBigram = try prepare("""
        INSERT OR IGNORE INTO cipher_cjk_bigram (bigram, doc_rowid) VALUES (?1, ?2);
        """)

        for cipherID in removingCipherIDs {
            try lookupRowIDAndFolded.bind(cipherID, at: 1)
            let existingRowID: Int64?
            let oldBigrams: Set<Int64>
            if try lookupRowIDAndFolded.step() == .row {
                existingRowID = lookupRowIDAndFolded.int64(at: 0)
                oldBigrams = SearchCJKBigram.extractBigrams(
                    nameFolded: lookupRowIDAndFolded.text(at: 1) ?? "",
                    subtitleFolded: lookupRowIDAndFolded.text(at: 2) ?? "",
                    domainsFolded: lookupRowIDAndFolded.text(at: 3) ?? "",
                    urisFolded: lookupRowIDAndFolded.text(at: 4) ?? "",
                    folderFolded: lookupRowIDAndFolded.text(at: 5) ?? "",
                    fieldsFolded: lookupRowIDAndFolded.text(at: 6) ?? "",
                    notesFolded: lookupRowIDAndFolded.text(at: 7) ?? ""
                )
            } else {
                existingRowID = nil
                oldBigrams = []
            }
            try lookupRowIDAndFolded.reset()

            if let existingRowID {
                for bigram in oldBigrams {
                    try deleteBigram.bind(bigram, at: 1)
                    try deleteBigram.bind(existingRowID, at: 2)
                    try deleteBigram.stepDone()
                    try deleteBigram.reset()
                }

                try deleteFTSByRowID.bind(existingRowID, at: 1)
                try deleteFTSByRowID.stepDone()
                try deleteFTSByRowID.reset()

                try deleteSummaryByRowID.bind(existingRowID, at: 1)
                try deleteSummaryByRowID.stepDone()
                try deleteSummaryByRowID.reset()
            }
        }

        if !entries.isEmpty {
            let upsertSummary = try prepare("""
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
            let insertFTS = try prepare("""
            INSERT INTO cipher_fts (
                rowid, cipher_id, name, subtitle, uris, folder, fields, notes
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);
            """)

            let encoder = JSONEncoder()
            for entry in entries {
                try lookupRowIDAndFolded.bind(entry.cipherID, at: 1)
                let existingRowID: Int64?
                let oldBigrams: Set<Int64>
                if try lookupRowIDAndFolded.step() == .row {
                    existingRowID = lookupRowIDAndFolded.int64(at: 0)
                    oldBigrams = SearchCJKBigram.extractBigrams(
                        nameFolded: lookupRowIDAndFolded.text(at: 1) ?? "",
                        subtitleFolded: lookupRowIDAndFolded.text(at: 2) ?? "",
                        domainsFolded: lookupRowIDAndFolded.text(at: 3) ?? "",
                        urisFolded: lookupRowIDAndFolded.text(at: 4) ?? "",
                        folderFolded: lookupRowIDAndFolded.text(at: 5) ?? "",
                        fieldsFolded: lookupRowIDAndFolded.text(at: 6) ?? "",
                        notesFolded: lookupRowIDAndFolded.text(at: 7) ?? ""
                    )
                } else {
                    existingRowID = nil
                    oldBigrams = []
                }
                try lookupRowIDAndFolded.reset()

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
                // Drain `RETURNING` cursor to SQLITE_DONE before resetting per SQLite DML contract.
                while try upsertSummary.step() == .row {}
                try upsertSummary.reset()

                if existingRowID == nil {
                    try deleteFTSByRowID.bind(metaRowID, at: 1)
                    try deleteFTSByRowID.stepDone()
                    try deleteFTSByRowID.reset()
                }

                let newBigrams = SearchCJKBigram.extractBigrams(
                    nameFolded: entry.nameFolded,
                    subtitleFolded: entry.subtitleFolded,
                    domainsFolded: entry.domainsFolded,
                    urisFolded: entry.urisFolded,
                    folderFolded: entry.folderFolded,
                    fieldsFolded: entry.fieldsFolded,
                    notesFolded: entry.notesFolded
                )

                if existingRowID == metaRowID {
                    for obsolete in oldBigrams where !newBigrams.contains(obsolete) {
                        try deleteBigram.bind(obsolete, at: 1)
                        try deleteBigram.bind(metaRowID, at: 2)
                        try deleteBigram.stepDone()
                        try deleteBigram.reset()
                    }
                    for added in newBigrams where !oldBigrams.contains(added) {
                        try insertBigram.bind(added, at: 1)
                        try insertBigram.bind(metaRowID, at: 2)
                        try insertBigram.stepDone()
                        try insertBigram.reset()
                    }
                } else {
                    if let existingRowID {
                        for obsolete in oldBigrams {
                            try deleteBigram.bind(obsolete, at: 1)
                            try deleteBigram.bind(existingRowID, at: 2)
                            try deleteBigram.stepDone()
                            try deleteBigram.reset()
                        }
                    }
                    for added in newBigrams {
                        try insertBigram.bind(added, at: 1)
                        try insertBigram.bind(metaRowID, at: 2)
                        try insertBigram.stepDone()
                        try insertBigram.reset()
                    }
                }

                let ftsURIs = Self.ftsURIsFolded(
                    urisFolded: entry.urisFolded,
                    domainsFolded: entry.domainsFolded
                )
                try insertFTS.bind(metaRowID, at: 1)
                try insertFTS.bind(entry.cipherID, at: 2)
                try insertFTS.bind(entry.nameFolded, at: 3)
                try insertFTS.bind(entry.subtitleFolded, at: 4)
                try insertFTS.bind(ftsURIs, at: 5)
                try insertFTS.bind(entry.folderFolded, at: 6)
                try insertFTS.bind(entry.fieldsFolded, at: 7)
                try insertFTS.bind(entry.notesFolded, at: 8)
                try insertFTS.stepDone()
                try insertFTS.reset()
            }
        }
    }

    /// Rebuilds the derived `cipher_cjk_bigram` candidate posting table deterministically from
    /// the authoritative folded columns in `cipher_summary`, advancing `index_revision`.
    public func rebuildBigramIndex() throws {
        _ = try requireOpenHandle()
        try inTransaction { isolatedDB in
            let clearBigrams = try isolatedDB.prepare("DELETE FROM cipher_cjk_bigram;")
            try clearBigrams.stepDone()

            let scanSummary = try isolatedDB.prepare("""
            SELECT rowid,
                   name_folded, subtitle_folded, domains_folded,
                   uris_folded, folder_folded, fields_folded, notes_folded
            FROM cipher_summary;
            """)
            let insertBigram = try isolatedDB.prepare("""
            INSERT OR IGNORE INTO cipher_cjk_bigram (bigram, doc_rowid) VALUES (?1, ?2);
            """)

            while try scanSummary.step() == .row {
                guard let rowID = scanSummary.int64(at: 0) else { continue }
                let bigrams = SearchCJKBigram.extractBigrams(
                    nameFolded: scanSummary.text(at: 1) ?? "",
                    subtitleFolded: scanSummary.text(at: 2) ?? "",
                    domainsFolded: scanSummary.text(at: 3) ?? "",
                    urisFolded: scanSummary.text(at: 4) ?? "",
                    folderFolded: scanSummary.text(at: 5) ?? "",
                    fieldsFolded: scanSummary.text(at: 6) ?? "",
                    notesFolded: scanSummary.text(at: 7) ?? ""
                )
                for bigram in bigrams {
                    try insertBigram.bind(bigram, at: 1)
                    try insertBigram.bind(rowID, at: 2)
                    try insertBigram.stepDone()
                    try insertBigram.reset()
                }
            }

            try isolatedDB.bumpIndexRevision()
        }
    }

    /// Rebuilds both derived secondary search indexes (`cipher_fts` and `cipher_cjk_bigram`)
    /// deterministically from `cipher_summary` in a single atomic transaction.
    public func rebuildSearchIndexes() throws {
        _ = try requireOpenHandle()
        try inTransaction { isolatedDB in
            let clearBigrams = try isolatedDB.prepare("DELETE FROM cipher_cjk_bigram;")
            try clearBigrams.stepDone()
            let clearFTS = try isolatedDB.prepare("DELETE FROM cipher_fts;")
            try clearFTS.stepDone()

            let scanSummary = try isolatedDB.prepare("""
            SELECT rowid, cipher_id,
                   name_folded, subtitle_folded, domains_folded,
                   uris_folded, folder_folded, fields_folded, notes_folded
            FROM cipher_summary;
            """)
            let insertBigram = try isolatedDB.prepare("""
            INSERT OR IGNORE INTO cipher_cjk_bigram (bigram, doc_rowid) VALUES (?1, ?2);
            """)
            let insertFTS = try isolatedDB.prepare("""
            INSERT INTO cipher_fts (
                rowid, cipher_id, name, subtitle, uris, folder, fields, notes
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);
            """)

            while try scanSummary.step() == .row {
                guard let rowID = scanSummary.int64(at: 0),
                      let cipherID = scanSummary.text(at: 1) else { continue }
                let nameFolded = scanSummary.text(at: 2) ?? ""
                let subtitleFolded = scanSummary.text(at: 3) ?? ""
                let domainsFolded = scanSummary.text(at: 4) ?? ""
                let urisFolded = scanSummary.text(at: 5) ?? ""
                let folderFolded = scanSummary.text(at: 6) ?? ""
                let fieldsFolded = scanSummary.text(at: 7) ?? ""
                let notesFolded = scanSummary.text(at: 8) ?? ""

                let bigrams = SearchCJKBigram.extractBigrams(
                    nameFolded: nameFolded,
                    subtitleFolded: subtitleFolded,
                    domainsFolded: domainsFolded,
                    urisFolded: urisFolded,
                    folderFolded: folderFolded,
                    fieldsFolded: fieldsFolded,
                    notesFolded: notesFolded
                )
                for bigram in bigrams {
                    try insertBigram.bind(bigram, at: 1)
                    try insertBigram.bind(rowID, at: 2)
                    try insertBigram.stepDone()
                    try insertBigram.reset()
                }

                let ftsURIs = Self.ftsURIsFolded(
                    urisFolded: urisFolded,
                    domainsFolded: domainsFolded
                )
                try insertFTS.bind(rowID, at: 1)
                try insertFTS.bind(cipherID, at: 2)
                try insertFTS.bind(nameFolded, at: 3)
                try insertFTS.bind(subtitleFolded, at: 4)
                try insertFTS.bind(ftsURIs, at: 5)
                try insertFTS.bind(folderFolded, at: 6)
                try insertFTS.bind(fieldsFolded, at: 7)
                try insertFTS.bind(notesFolded, at: 8)
                try insertFTS.stepDone()
                try insertFTS.reset()
            }

            try isolatedDB.bumpIndexRevision()
        }
    }

    /// Wipes all `cipher_cjk_bigram`, `cipher_fts`, and `cipher_summary` rows inside a single
    /// atomic transaction under `PRAGMA secure_delete = ON` and advances `index_revision`.
    public func clear() throws {
        try inTransaction { isolatedDB in
            let deleteBigrams = try isolatedDB.prepare("DELETE FROM cipher_cjk_bigram;")
            try deleteBigrams.stepDone()
            let deleteFTS = try isolatedDB.prepare("DELETE FROM cipher_fts;")
            try deleteFTS.stepDone()
            let deleteSummary = try isolatedDB.prepare("DELETE FROM cipher_summary;")
            try deleteSummary.stepDone()
            let handle = try isolatedDB.requireOpenHandle()
            try VaultDatabase.exec(handle, "PRAGMA application_id = 0;")
            try isolatedDB.bumpIndexRevision()
        }
    }

    private func bumpIndexRevision() throws {
        let stmt = try prepare("""
        UPDATE search_index_meta
        SET index_revision = index_revision + 1, source_revision = NULL
        WHERE id = 1;
        """)
        try stmt.stepDone()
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

    /// Executes a bounded filter/sort/search query against `cipher_summary` (+ `cipher_fts` and
    /// `cipher_cjk_bigram` for full-field search) on the concurrent WAL read pool, returning a
    /// cursor-paginated page of `CipherSummary` values with zero plaintext re-decryption.
    nonisolated public func querySummaries(
        accountID: String,
        request: SummaryQueryRequest
    ) async throws -> SummaryPageResponse {
        let outcome = try await executeQuerySummaries(
            accountID: accountID,
            request: request,
            boundCursor: nil
        )
        return outcome.boundResponse.page
    }

    /// Executes a query with pagination bound to `(queryFingerprint, indexRevision)`.
    /// If `boundCursor` does not match the current query/filters/sort order or the WAL snapshot's
    /// `index_revision`, pagination restarts from the first page (`didRestartPagination == true`).
    nonisolated public func queryBoundSummaries(
        accountID: String,
        request: SummaryQueryRequest,
        boundCursor: BoundSummaryPageCursor? = nil
    ) async throws -> BoundSummaryPageResponse {
        let outcome = try await executeQuerySummaries(
            accountID: accountID,
            request: request,
            boundCursor: boundCursor
        )
        return outcome.boundResponse
    }

    /// Internal test/benchmark entry point exposing bounded-materialization execution metrics
    /// alongside the exact `SummaryPageResponse` returned by `querySummaries`.
    nonisolated func querySummariesWithMetrics(
        accountID: String,
        request: SummaryQueryRequest
    ) async throws -> (response: SummaryPageResponse, metrics: SearchQueryExecutionMetrics) {
        let outcome = try await executeQuerySummaries(
            accountID: accountID,
            request: request,
            boundCursor: nil
        )
        return (outcome.boundResponse.page, outcome.metrics)
    }

    /// Searches indexed ciphers and returns ranked cipher IDs using FTS5 trigram BM25 (when all
    /// query tokens have length >= 3) or CJK bigram / mixed / bounded-scan ranked search.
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

    private final class QueryCancellationFlag: Sendable {
        private let state = OSAllocatedUnfairLock(initialState: false)

        var isCancelled: Bool {
            state.withLock { $0 }
        }

        func cancel() {
            state.withLock { $0 = true }
        }

        func check() throws {
            if isCancelled {
                throw CancellationError()
            }
        }
    }

    private struct ExecutedQueryOutcome: Sendable {
        let boundResponse: BoundSummaryPageResponse
        let metrics: SearchQueryExecutionMetrics
    }

    private nonisolated func executeQuerySummaries(
        accountID: String,
        request: SummaryQueryRequest,
        boundCursor: BoundSummaryPageCursor?
    ) async throws -> ExecutedQueryOutcome {
        try Task.checkCancellation()
        let cancellationFlag = QueryCancellationFlag()
        if Task.isCancelled {
            cancellationFlag.cancel()
            throw CancellationError()
        }

        let boundedLimit = min(max(request.limit, 1), SummaryQueryRequest.maximumPageSize)
        let trimmedQuery = request.searchQuery?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let fingerprint = cursorNamespace + Self.queryFingerprint(for: request, trimmedQuery: trimmedQuery)

        return try await withTaskCancellationHandler {
            try await withReadSnapshot { _, stmtCache in
                try cancellationFlag.check()

                let currentRevision = try Self.readIndexRevision(statementCache: stmtCache)
                let effectiveCursor: SummaryPageCursor?
                let didRestartPagination: Bool
                if let boundCursor {
                    if boundCursor.queryFingerprint == fingerprint
                        && boundCursor.indexRevision == currentRevision {
                        effectiveCursor = boundCursor.cursor
                        didRestartPagination = false
                    } else {
                        effectiveCursor = nil
                        didRestartPagination = true
                    }
                } else {
                    effectiveCursor = request.cursor
                    didRestartPagination = false
                }

                let page: SummaryPageResponse
                let strategy: SearchCandidateStrategy
                let candidatesEvaluated: Int
                let peakRetainedCandidates: Int
                let summariesMaterialized: Int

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
                        if case .searchOffset(let rawOffset) = effectiveCursor {
                            offset = max(0, rawOffset)
                        } else {
                            offset = 0
                        }

                        let canUseFTS5Trigram = rawTokens.count == foldedTokens.count
                            && zip(rawTokens, foldedTokens).allSatisfy { raw, folded in
                                raw.count >= 3 && folded.count >= 3 && folded.unicodeScalars.count >= 3
                            }

                        if canUseFTS5Trigram {
                            let result = try Self.executeFTS5TrigramSummarySearch(
                                statementCache: stmtCache,
                                accountID: accountID,
                                foldedTokens: foldedTokens,
                                request: request,
                                offset: offset,
                                limit: boundedLimit,
                                cancellationFlag: cancellationFlag
                            )
                            page = result.page
                            strategy = result.strategy
                            candidatesEvaluated = result.candidatesEvaluated
                            peakRetainedCandidates = result.peakRetainedCandidates
                            summariesMaterialized = result.summariesMaterialized
                        } else {
                            let foldedFullQuery = SearchTextFolding.fold(trimmedQuery)
                            let result = try Self.executeShortTokenOrMixedSummarySearch(
                                statementCache: stmtCache,
                                accountID: accountID,
                                foldedTokens: foldedTokens,
                                foldedFullQuery: foldedFullQuery,
                                request: request,
                                offset: offset,
                                limit: boundedLimit,
                                cancellationFlag: cancellationFlag
                            )
                            page = result.page
                            strategy = result.strategy
                            candidatesEvaluated = result.candidatesEvaluated
                            peakRetainedCandidates = result.peakRetainedCandidates
                            summariesMaterialized = result.summariesMaterialized
                        }
                    } else {
                        let browse = try Self.executeKeysetBrowseQuery(
                            statementCache: stmtCache,
                            accountID: accountID,
                            request: request,
                            cursor: effectiveCursor,
                            limit: boundedLimit,
                            cancellationFlag: cancellationFlag
                        )
                        page = browse
                        strategy = .keysetBrowse
                        candidatesEvaluated = browse.items.count
                        peakRetainedCandidates = browse.items.count
                        summariesMaterialized = browse.items.count
                    }
                } else {
                    let browse = try Self.executeKeysetBrowseQuery(
                        statementCache: stmtCache,
                        accountID: accountID,
                        request: request,
                        cursor: effectiveCursor,
                        limit: boundedLimit,
                        cancellationFlag: cancellationFlag
                    )
                    page = browse
                    strategy = .keysetBrowse
                    candidatesEvaluated = browse.items.count
                    peakRetainedCandidates = browse.items.count
                    summariesMaterialized = browse.items.count
                }

                let nextBoundCursor: BoundSummaryPageCursor? = page.nextCursor.map { cursor in
                    BoundSummaryPageCursor(
                        queryFingerprint: fingerprint,
                        indexRevision: currentRevision,
                        cursor: cursor
                    )
                }

                let boundResponse = BoundSummaryPageResponse(
                    page: page,
                    indexRevision: currentRevision,
                    nextBoundCursor: nextBoundCursor,
                    didRestartPagination: didRestartPagination
                )
                let metrics = SearchQueryExecutionMetrics(
                    strategy: strategy,
                    indexRevision: currentRevision,
                    candidatesEvaluated: candidatesEvaluated,
                    peakRetainedCandidates: peakRetainedCandidates,
                    summariesMaterialized: summariesMaterialized
                )
                return ExecutedQueryOutcome(boundResponse: boundResponse, metrics: metrics)
            }
        } onCancel: {
            cancellationFlag.cancel()
        }
    }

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
            self.configureReadConnectionIfNeeded(handle)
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

    private nonisolated func configureReadConnectionIfNeeded(_ handle: OpaquePointer) {
        let key = UInt(bitPattern: handle)
        let shouldConfigure = configuredReadConnections.withLock { seen in
            seen.insert(key).inserted
        }
        if shouldConfigure {
            // Host-only search index DB (closed immediately on lock/background): size each pooled
            // reader's page cache to hold a 20k summary working set without AES-CBC re-decryption thrash.
            try? VaultDatabase.exec(handle, "PRAGMA cache_size = -12000;")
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
            // A schema number alone does not establish that all derived tables
            // survived. Reject missing metadata or interrupted FTS coverage.
            let check = try SQLiteStatement(db: db, sql: """
                SELECT schema_version, source_revision, (SELECT count(*) FROM cipher_summary),
                       (SELECT count(*) FROM cipher_fts), posting_count, (SELECT count(*) FROM cipher_cjk_bigram)
                FROM search_index_meta WHERE id = 1;
                """)
            guard try check.step() == .row, check.int(at: 0) == schemaVersion,
                  check.int(at: 2) == check.int(at: 3),
                  check.isNull(at: 1) || check.int(at: 4) == check.int(at: 5) else {
                throw VaultStorageError.migrationFailed(existing, "Incomplete derived index")
            }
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
            CREATE TABLE IF NOT EXISTS search_index_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                index_revision INTEGER NOT NULL DEFAULT 0,
                source_revision INTEGER,
                posting_count INTEGER,
                schema_version INTEGER NOT NULL
            );

            INSERT OR IGNORE INTO search_index_meta (id, index_revision, schema_version)
            VALUES (1, 0, \(schemaVersion));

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

            CREATE TABLE IF NOT EXISTS cipher_cjk_bigram (
                bigram INTEGER NOT NULL,
                doc_rowid INTEGER NOT NULL,
                PRIMARY KEY (bigram, doc_rowid)
            ) WITHOUT ROWID;

            CREATE VIRTUAL TABLE IF NOT EXISTS cipher_fts USING fts5(
                cipher_id UNINDEXED,
                name,
                subtitle,
                uris,
                folder,
                fields,
                notes,
                tokenize = 'trigram case_sensitive 1'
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

    private nonisolated static let maxIndexedBigramJoins = 8
    private nonisolated static let bigramDirectDriverThreshold = 128
    private nonisolated static let maxSwiftTopKCapacity = 4_096
    private nonisolated static let cancellationCheckStride = 256

    private nonisolated static let summarySelectColumns = """
    m.cipher_id, m.cipher_type, m.name, m.subtitle, m.folder_id, m.organization_id,
    m.collection_ids_json, m.favorite, m.reprompt, m.has_totp, m.has_passkey, m.has_attachments,
    m.domains_json, m.icon_domain, m.revision_date, m.creation_date, m.deleted_date, m.archived_date,
    m.has_pending_changes, m.pending_issue, m.name_folded
    """

    private enum BindValue {
        case text(String)
        case int(Int)
        case int64(Int64)
        case double(Double)
    }

    private struct SQLParamBuilder {
        private(set) var values: [BindValue] = []

        mutating func append(_ value: BindValue) -> String {
            values.append(value)
            return "?\(values.count)"
        }
    }

    private struct ScoredRowIDCandidate {
        let rowID: Int64
        let rank: Int
        let nameFolded: String
        let cipherID: String
    }

    /// Bounded top-K selector retaining at most `capacity` best candidates in a binary heap
    /// whose root is the current worst retained candidate (`O(N log K)` worst-case, `O(K)` memory).
    private struct BoundedTopKHeap {
        let capacity: Int
        private(set) var elements: [ScoredRowIDCandidate] = []
        private(set) var peakCount: Int = 0

        init(capacity: Int) {
            self.capacity = max(1, capacity)
            self.elements.reserveCapacity(min(self.capacity, 512))
        }

        var isFull: Bool {
            elements.count >= capacity
        }

        var worstRank: Int {
            elements[0].rank
        }

        var worstNameFolded: String {
            elements[0].nameFolded
        }

        var worstCipherID: String {
            elements[0].cipherID
        }

        static func isBetter(_ lhs: ScoredRowIDCandidate, _ rhs: ScoredRowIDCandidate) -> Bool {
            if lhs.rank != rhs.rank {
                return lhs.rank > rhs.rank
            }
            if lhs.nameFolded != rhs.nameFolded {
                return lhs.nameFolded < rhs.nameFolded
            }
            return lhs.cipherID < rhs.cipherID
        }

        private static func isWorse(_ lhs: ScoredRowIDCandidate, _ rhs: ScoredRowIDCandidate) -> Bool {
            isBetter(rhs, lhs)
        }

        mutating func insert(_ candidate: ScoredRowIDCandidate) {
            if elements.count < capacity {
                elements.append(candidate)
                if elements.count > peakCount {
                    peakCount = elements.count
                }
                siftUp(elements.count - 1)
            } else if Self.isBetter(candidate, elements[0]) {
                elements[0] = candidate
                siftDown(0)
            }
        }

        mutating func sortedDescending() -> [ScoredRowIDCandidate] {
            elements.sort(by: Self.isBetter)
            return elements
        }

        private mutating func siftUp(_ startIndex: Int) {
            var child = startIndex
            while child > 0 {
                let parent = (child - 1) / 2
                if Self.isWorse(elements[child], elements[parent]) {
                    elements.swapAt(child, parent)
                    child = parent
                } else {
                    break
                }
            }
        }

        private mutating func siftDown(_ startIndex: Int) {
            var parent = startIndex
            let count = elements.count
            while true {
                let left = parent * 2 + 1
                guard left < count else { break }
                let right = left + 1
                var worst = left
                if right < count && Self.isWorse(elements[right], elements[worst]) {
                    worst = right
                }
                if Self.isWorse(elements[worst], elements[parent]) {
                    elements.swapAt(parent, worst)
                    parent = worst
                } else {
                    break
                }
            }
        }
    }

    private struct SearchExecutionResult {
        let page: SummaryPageResponse
        let strategy: SearchCandidateStrategy
        let candidatesEvaluated: Int
        let peakRetainedCandidates: Int
        let summariesMaterialized: Int
    }

    nonisolated static func scopeCode(for scope: VaultScope) -> Int {
        switch scope {
        case .active: return 0
        case .archived: return 1
        case .trashed: return 2
        case .all: return 0
        }
    }

    private nonisolated static func ftsURIsFolded(urisFolded: String, domainsFolded: String) -> String {
        guard !domainsFolded.isEmpty else { return urisFolded }
        guard !urisFolded.isEmpty else { return domainsFolded }
        if urisFolded.contains(domainsFolded) {
            return urisFolded
        }
        return "\(urisFolded) \(domainsFolded)"
    }

    private nonisolated static func readIndexRevision(statementCache: SQLiteStatementCache) throws -> Int64 {
        let stmt = try statementCache.statement(for: """
        SELECT index_revision
        FROM search_index_meta
        WHERE id = 1
        LIMIT 1;
        """)
        let value: Int64
        if try stmt.step() == .row {
            value = stmt.int64(at: 0) ?? 0
        } else {
            value = 0
        }
        try stmt.reset()
        return value
    }

    nonisolated static func queryFingerprint(
        for request: SummaryQueryRequest,
        trimmedQuery: String
    ) -> String {
        var hasher = SHA256()
        func feed(_ value: String) {
            let utf8 = Data(value.utf8)
            var lengthLE = UInt64(utf8.count).littleEndian
            withUnsafeBytes(of: &lengthLE) { hasher.update(bufferPointer: $0) }
            hasher.update(data: utf8)
        }
        func feedOptional(_ value: String?) {
            if let value {
                feed("1")
                feed(value)
            } else {
                feed("0")
            }
        }
        feed("ov-search-page-v1")
        feed(request.scope.rawValue)
        feedOptional(request.typeFilter.map { String($0.rawValue) })
        feedOptional(request.folderID)
        feed(request.unfiledOnly ? "1" : "0")
        feed(request.favoritesOnly ? "1" : "0")
        feed(request.codesOnly ? "1" : "0")
        feedOptional(request.organizationID)
        feedOptional(request.collectionID)
        feed(trimmedQuery)
        feed(request.sortOrder.rawValue)
        feed(request.sortPinnedFirst ? "1" : "0")
        let digest = hasher.finalize()
        return digest.prefix(16).map { String(format: "%02x", $0) }.joined()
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

    private nonisolated static func fetchSummariesByRowIDs(
        _ rowIDs: [Int64],
        statementCache: SQLiteStatementCache,
        accountID: String,
        cancellationFlag: QueryCancellationFlag
    ) throws -> [CipherSummary] {
        guard !rowIDs.isEmpty else { return [] }
        let stmt = try statementCache.statement(for: """
        SELECT \(summarySelectColumns)
        FROM cipher_summary AS m
        WHERE m.rowid = ?1
        LIMIT 1;
        """)
        var summaries: [CipherSummary] = []
        summaries.reserveCapacity(rowIDs.count)
        for (idx, rowID) in rowIDs.enumerated() {
            if idx % cancellationCheckStride == 0 {
                try cancellationFlag.check()
            }
            try stmt.bind(rowID, at: 1)
            if try stmt.step() == .row, let summary = readSummary(from: stmt, accountID: accountID) {
                summaries.append(summary)
            }
            try stmt.reset()
        }
        return summaries
    }

    private nonisolated static func appendFilterPredicates(
        to clauses: inout [String],
        params: inout SQLParamBuilder,
        request: SummaryQueryRequest
    ) {
        if request.scope != .all {
            let p = params.append(.int(scopeCode(for: request.scope)))
            clauses.append("m.scope_code = \(p)")
        }

        if let typeFilter = request.typeFilter {
            let p = params.append(.int(typeFilter.rawValue))
            clauses.append("m.cipher_type = \(p)")
        }

        if let folderID = request.folderID {
            let p = params.append(.text(folderID))
            clauses.append("m.folder_id = \(p)")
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
            let p = params.append(.text(organizationID))
            clauses.append("m.organization_id = \(p)")
        }

        if let collectionID = request.collectionID {
            let p = params.append(.text(collectionID))
            clauses.append("""
            m.collection_ids_json IS NOT NULL
            AND json_valid(m.collection_ids_json)
            AND EXISTS (
                SELECT 1
                FROM json_each(m.collection_ids_json)
                WHERE value = \(p)
            )
            """)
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
            case .int64(let int64Value):
                try stmt.bind(int64Value, at: index)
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
        cursor: SummaryPageCursor?,
        limit: Int,
        cancellationFlag: QueryCancellationFlag
    ) throws -> SummaryPageResponse {
        var filterClauses: [String] = []
        var filterParams = SQLParamBuilder()
        appendFilterPredicates(to: &filterClauses, params: &filterParams, request: request)

        let baseWhere = filterClauses.isEmpty ? "1 = 1" : filterClauses.joined(separator: " AND ")
        let countSQL = "SELECT count(*) FROM cipher_summary AS m WHERE \(baseWhere);"
        let countStmt = try statementCache.statement(for: countSQL)
        try bindValues(filterParams.values, to: countStmt)
        let totalCount: Int
        if try countStmt.step() == .row {
            totalCount = countStmt.int(at: 0) ?? 0
        } else {
            totalCount = 0
        }
        guard totalCount > 0 else {
            return SummaryPageResponse(items: [], nextCursor: nil, totalMatchedCount: 0, isSearchResult: false)
        }

        try cancellationFlag.check()

        var pageClauses = filterClauses
        var pageParams = filterParams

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

        if case .keyset(let fav, let nameFolded, let revEpoch, let typeRaw, let cipherID) = cursor {
            let favInt = fav ? 1 : 0
            switch (request.sortPinnedFirst, request.sortOrder) {
            case (false, .name):
                let pName = pageParams.append(.text(nameFolded))
                let pID = pageParams.append(.text(cipherID))
                pageClauses.append("(m.name_folded > \(pName) OR (m.name_folded = \(pName) AND m.cipher_id > \(pID)))")
            case (true, .name):
                let pFav = pageParams.append(.int(favInt))
                let pName = pageParams.append(.text(nameFolded))
                let pID = pageParams.append(.text(cipherID))
                pageClauses.append("(m.favorite < \(pFav) OR (m.favorite = \(pFav) AND (m.name_folded > \(pName) OR (m.name_folded = \(pName) AND m.cipher_id > \(pID)))))")
            case (false, .modifiedDate):
                let pRev = pageParams.append(.double(revEpoch))
                let pName = pageParams.append(.text(nameFolded))
                let pID = pageParams.append(.text(cipherID))
                pageClauses.append("(m.revision_date < \(pRev) OR (m.revision_date = \(pRev) AND (m.name_folded > \(pName) OR (m.name_folded = \(pName) AND m.cipher_id > \(pID)))))")
            case (true, .modifiedDate):
                let pFav = pageParams.append(.int(favInt))
                let pRev = pageParams.append(.double(revEpoch))
                let pName = pageParams.append(.text(nameFolded))
                let pID = pageParams.append(.text(cipherID))
                pageClauses.append("(m.favorite < \(pFav) OR (m.favorite = \(pFav) AND (m.revision_date < \(pRev) OR (m.revision_date = \(pRev) AND (m.name_folded > \(pName) OR (m.name_folded = \(pName) AND m.cipher_id > \(pID)))))))")
            case (false, .type):
                let pType = pageParams.append(.int(typeRaw))
                let pName = pageParams.append(.text(nameFolded))
                let pID = pageParams.append(.text(cipherID))
                pageClauses.append("(m.cipher_type > \(pType) OR (m.cipher_type = \(pType) AND (m.name_folded > \(pName) OR (m.name_folded = \(pName) AND m.cipher_id > \(pID)))))")
            case (true, .type):
                let pFav = pageParams.append(.int(favInt))
                let pType = pageParams.append(.int(typeRaw))
                let pName = pageParams.append(.text(nameFolded))
                let pID = pageParams.append(.text(cipherID))
                pageClauses.append("(m.favorite < \(pFav) OR (m.favorite = \(pFav) AND (m.cipher_type > \(pType) OR (m.cipher_type = \(pType) AND (m.name_folded > \(pName) OR (m.name_folded = \(pName) AND m.cipher_id > \(pID)))))))")
            }
        }

        let pLimit = pageParams.append(.int(limit + 1))
        let pageWhere = pageClauses.isEmpty ? "1 = 1" : pageClauses.joined(separator: " AND ")
        let pageSQL = """
        SELECT \(summarySelectColumns)
        FROM cipher_summary AS m
        WHERE \(pageWhere)
        ORDER BY \(orderBySQL)
        LIMIT \(pLimit);
        """

        let stmt = try statementCache.statement(for: pageSQL)
        try bindValues(pageParams.values, to: stmt)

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

    private struct FTSScoredRowIDCandidate {
        let rowID: Int64
        let score: Double
        let cipherID: String
    }

    /// Bounded top-K selector for FTS5 BM25 search (`score ASC, cipherID ASC`), retaining at most
    /// `capacity` best candidates so count + top-K ranking finish in a single SQLite pass.
    private struct FTSBoundedTopKHeap {
        let capacity: Int
        private(set) var elements: [FTSScoredRowIDCandidate] = []
        private(set) var peakCount: Int = 0

        init(capacity: Int) {
            self.capacity = max(1, capacity)
            self.elements.reserveCapacity(min(self.capacity, 512))
        }

        var isFull: Bool {
            elements.count >= capacity
        }

        var worstScore: Double {
            elements[0].score
        }

        var worstCipherID: String {
            elements[0].cipherID
        }

        static func isBetter(_ lhs: FTSScoredRowIDCandidate, _ rhs: FTSScoredRowIDCandidate) -> Bool {
            if lhs.score != rhs.score {
                return lhs.score < rhs.score
            }
            return lhs.cipherID < rhs.cipherID
        }

        private static func isWorse(_ lhs: FTSScoredRowIDCandidate, _ rhs: FTSScoredRowIDCandidate) -> Bool {
            isBetter(rhs, lhs)
        }

        mutating func insert(_ candidate: FTSScoredRowIDCandidate) {
            if elements.count < capacity {
                elements.append(candidate)
                if elements.count > peakCount {
                    peakCount = elements.count
                }
                siftUp(elements.count - 1)
            } else if Self.isBetter(candidate, elements[0]) {
                elements[0] = candidate
                siftDown(0)
            }
        }

        mutating func sortedAscending() -> [FTSScoredRowIDCandidate] {
            elements.sort(by: Self.isBetter)
            return elements
        }

        private mutating func siftUp(_ startIndex: Int) {
            var child = startIndex
            while child > 0 {
                let parent = (child - 1) / 2
                if Self.isWorse(elements[child], elements[parent]) {
                    elements.swapAt(child, parent)
                    child = parent
                } else {
                    break
                }
            }
        }

        private mutating func siftDown(_ startIndex: Int) {
            var parent = startIndex
            let count = elements.count
            while true {
                let left = parent * 2 + 1
                guard left < count else { break }
                let right = left + 1
                var worst = left
                if right < count && Self.isWorse(elements[right], elements[worst]) {
                    worst = right
                }
                if Self.isWorse(elements[worst], elements[parent]) {
                    elements.swapAt(parent, worst)
                    parent = worst
                } else {
                    break
                }
            }
        }
    }

    private nonisolated static func executeFTS5TrigramSummarySearch(
        statementCache: SQLiteStatementCache,
        accountID: String,
        foldedTokens: [String],
        request: SummaryQueryRequest,
        offset: Int,
        limit: Int,
        cancellationFlag: QueryCancellationFlag
    ) throws -> SearchExecutionResult {
        let ftsQuery = buildSafeFTS5Query(tokens: foldedTokens)

        var params = SQLParamBuilder()
        let pMatch = params.append(.text(ftsQuery))
        var clauses: [String] = [
            "cipher_fts MATCH \(pMatch)",
        ]
        appendFilterPredicates(to: &clauses, params: &params, request: request)
        let whereClause = clauses.joined(separator: " AND ")

        let topKCapacity = offset + limit
        if topKCapacity <= maxSwiftTopKCapacity {
            // Single-pass count + bounded top-K ranking avoids reading cipher_summary pages twice.
            // Column order in cipher_fts: (cipher_id, name, subtitle, uris, folder, fields, notes).
            let sql = """
            SELECT m.rowid,
                   (bm25(cipher_fts, 0.0, 10.0, 6.0, 5.0, 3.0, 2.0, 1.0)
                    - (CASE WHEN m.favorite != 0 THEN 2.0 ELSE 0.0 END)) AS bm25_score,
                   m.cipher_id
            FROM cipher_fts
            JOIN cipher_summary AS m
              ON m.rowid = cipher_fts.rowid
            WHERE \(whereClause);
            """
            let stmt = try statementCache.statement(for: sql)
            try bindValues(params.values, to: stmt)

            var heap = FTSBoundedTopKHeap(capacity: topKCapacity)
            var totalCount = 0
            while try stmt.step() == .row {
                if totalCount % cancellationCheckStride == 0 {
                    try cancellationFlag.check()
                }
                totalCount += 1

                guard let rowID = stmt.int64(at: 0) else { continue }
                let score = stmt.double(at: 1) ?? 0.0

                if heap.isFull {
                    if score > heap.worstScore {
                        continue
                    }
                    let cipherID = stmt.text(at: 2) ?? ""
                    if score == heap.worstScore && cipherID >= heap.worstCipherID {
                        continue
                    }
                    heap.insert(FTSScoredRowIDCandidate(rowID: rowID, score: score, cipherID: cipherID))
                } else {
                    let cipherID = stmt.text(at: 2) ?? ""
                    heap.insert(FTSScoredRowIDCandidate(rowID: rowID, score: score, cipherID: cipherID))
                }
            }
            try stmt.reset()

            guard totalCount > 0, offset < totalCount else {
                return SearchExecutionResult(
                    page: SummaryPageResponse(
                        items: [],
                        nextCursor: nil,
                        totalMatchedCount: totalCount,
                        isSearchResult: true
                    ),
                    strategy: .fts5Trigram,
                    candidatesEvaluated: totalCount,
                    peakRetainedCandidates: heap.peakCount,
                    summariesMaterialized: 0
                )
            }

            let rankedTopK = heap.sortedAscending()
            let end = min(offset + limit, rankedTopK.count)
            let pageRowIDs = rankedTopK[offset..<end].map(\.rowID)
            let pageItems = try fetchSummariesByRowIDs(
                pageRowIDs,
                statementCache: statementCache,
                accountID: accountID,
                cancellationFlag: cancellationFlag
            )
            let nextEnd = offset + pageItems.count
            let nextCursor: SummaryPageCursor? = nextEnd < totalCount ? .searchOffset(nextEnd) : nil

            return SearchExecutionResult(
                page: SummaryPageResponse(
                    items: pageItems,
                    nextCursor: nextCursor,
                    totalMatchedCount: totalCount,
                    isSearchResult: true
                ),
                strategy: .fts5Trigram,
                candidatesEvaluated: totalCount,
                peakRetainedCandidates: heap.peakCount,
                summariesMaterialized: pageItems.count
            )
        }

        let countSQL = """
        SELECT count(*)
        FROM cipher_fts
        JOIN cipher_summary AS m
          ON m.rowid = cipher_fts.rowid
        WHERE \(whereClause);
        """
        let countStmt = try statementCache.statement(for: countSQL)
        try bindValues(params.values, to: countStmt)
        let totalCount: Int
        if try countStmt.step() == .row {
            totalCount = countStmt.int(at: 0) ?? 0
        } else {
            totalCount = 0
        }
        try countStmt.reset()
        guard totalCount > 0, offset < totalCount else {
            return SearchExecutionResult(
                page: SummaryPageResponse(
                    items: [],
                    nextCursor: nil,
                    totalMatchedCount: totalCount,
                    isSearchResult: true
                ),
                strategy: .fts5Trigram,
                candidatesEvaluated: totalCount,
                peakRetainedCandidates: 0,
                summariesMaterialized: 0
            )
        }

        try cancellationFlag.check()

        var pageParams = params
        let pLimit = pageParams.append(.int(limit))
        let pOffset = pageParams.append(.int(offset))

        // Column order in cipher_fts: (cipher_id, name, subtitle, uris, folder, fields, notes).
        // Rank and page rowids in SQLite first; materialize full CipherSummary rows only for the page.
        let sql = """
        SELECT m.rowid
        FROM cipher_fts
        JOIN cipher_summary AS m
          ON m.rowid = cipher_fts.rowid
        WHERE \(whereClause)
        ORDER BY (bm25(cipher_fts, 0.0, 10.0, 6.0, 5.0, 3.0, 2.0, 1.0)
                  - (CASE WHEN m.favorite != 0 THEN 2.0 ELSE 0.0 END)) ASC,
                 m.cipher_id ASC
        LIMIT \(pLimit) OFFSET \(pOffset);
        """

        let stmt = try statementCache.statement(for: sql)
        try bindValues(pageParams.values, to: stmt)

        var pageRowIDs: [Int64] = []
        pageRowIDs.reserveCapacity(limit)
        while try stmt.step() == .row {
            if let rowID = stmt.int64(at: 0) {
                pageRowIDs.append(rowID)
            }
        }
        try stmt.reset()

        let pageItems = try fetchSummariesByRowIDs(
            pageRowIDs,
            statementCache: statementCache,
            accountID: accountID,
            cancellationFlag: cancellationFlag
        )
        let end = offset + pageItems.count
        let nextCursor: SummaryPageCursor? = end < totalCount ? .searchOffset(end) : nil

        return SearchExecutionResult(
            page: SummaryPageResponse(
                items: pageItems,
                nextCursor: nextCursor,
                totalMatchedCount: totalCount,
                isSearchResult: true
            ),
            strategy: .fts5Trigram,
            candidatesEvaluated: totalCount,
            peakRetainedCandidates: pageRowIDs.count,
            summariesMaterialized: pageItems.count
        )
    }

    private nonisolated static func buildShortTokenRankSQL(
        foldedFullQuery: String,
        foldedTokens: [String],
        params: inout SQLParamBuilder,
        tokenParams: [String]
    ) -> String {
        let pFull = params.append(.text(foldedFullQuery))
        let needsAllTokensCheck = !(foldedTokens.count == 1 && foldedTokens[0] == foldedFullQuery)

        let nameRank: String
        if needsAllTokensCheck {
            let allName = tokenParams.map { "instr(m.name_folded, \($0)) > 0" }.joined(separator: " AND ")
            nameRank = """
            (CASE
                WHEN m.name_folded = \(pFull) THEN 100
                WHEN instr(m.name_folded, \(pFull)) = 1 THEN 60
                WHEN instr(m.name_folded, \(pFull)) > 0 THEN 40
                WHEN (\(allName)) THEN 30
                ELSE 0
            END)
            """
        } else {
            nameRank = """
            (CASE
                WHEN m.name_folded = \(pFull) THEN 100
                WHEN instr(m.name_folded, \(pFull)) = 1 THEN 60
                WHEN instr(m.name_folded, \(pFull)) > 0 THEN 40
                ELSE 0
            END)
            """
        }

        let domainsRank: String
        if foldedFullQuery.contains(" ") {
            domainsRank = "(CASE WHEN instr(m.domains_folded, \(pFull)) > 0 THEN 15 ELSE 0 END)"
        } else {
            let pDomainExact = params.append(.text(" \(foldedFullQuery) "))
            let pDomainPrefix = params.append(.text(" \(foldedFullQuery)"))
            domainsRank = """
            (CASE
                WHEN instr(' ' || m.domains_folded || ' ', \(pDomainExact)) > 0 THEN 35
                WHEN instr(' ' || m.domains_folded, \(pDomainPrefix)) > 0 THEN 25
                WHEN instr(m.domains_folded, \(pFull)) > 0 THEN 15
                ELSE 0
            END)
            """
        }

        let subtitleRank = """
        (CASE
            WHEN m.subtitle_folded = \(pFull) THEN 25
            WHEN instr(m.subtitle_folded, \(pFull)) = 1 THEN 18
            WHEN instr(m.subtitle_folded, \(pFull)) > 0 THEN 12
            ELSE 0
        END)
        """

        let urisRank: String
        if needsAllTokensCheck {
            let allUris = tokenParams.map { "instr(m.uris_folded, \($0)) > 0" }.joined(separator: " AND ")
            urisRank = """
            (CASE
                WHEN instr(m.uris_folded, \(pFull)) > 0 THEN 16
                WHEN (\(allUris)) THEN 10
                ELSE 0
            END)
            """
        } else {
            urisRank = "(CASE WHEN instr(m.uris_folded, \(pFull)) > 0 THEN 16 ELSE 0 END)"
        }

        let folderRank = """
        (CASE
            WHEN m.folder_folded = \(pFull) THEN 14
            WHEN instr(m.folder_folded, \(pFull)) > 0 THEN 8
            ELSE 0
        END)
        """

        let fieldsRank: String
        if needsAllTokensCheck {
            let allFields = tokenParams.map { "instr(m.fields_folded, \($0)) > 0" }.joined(separator: " AND ")
            fieldsRank = """
            (CASE
                WHEN instr(m.fields_folded, \(pFull)) > 0 THEN 10
                WHEN (\(allFields)) THEN 6
                ELSE 0
            END)
            """
        } else {
            fieldsRank = "(CASE WHEN instr(m.fields_folded, \(pFull)) > 0 THEN 10 ELSE 0 END)"
        }

        let notesRank: String
        if needsAllTokensCheck {
            let allNotes = tokenParams.map { "instr(m.notes_folded, \($0)) > 0" }.joined(separator: " AND ")
            notesRank = "(CASE WHEN instr(m.notes_folded, \(pFull)) > 0 OR (\(allNotes)) THEN 4 ELSE 0 END)"
        } else {
            notesRank = "(CASE WHEN instr(m.notes_folded, \(pFull)) > 0 THEN 4 ELSE 0 END)"
        }

        let favoriteRank = "(CASE WHEN m.favorite != 0 THEN 5 ELSE 0 END)"

        return "(\(nameRank) + \(domainsRank) + \(subtitleRank) + \(urisRank) + \(folderRank) + \(fieldsRank) + \(notesRank) + \(favoriteRank))"
    }

    private nonisolated static func executeShortTokenOrMixedSummarySearch(
        statementCache: SQLiteStatementCache,
        accountID: String,
        foldedTokens: [String],
        foldedFullQuery: String,
        request: SummaryQueryRequest,
        offset: Int,
        limit: Int,
        cancellationFlag: QueryCancellationFlag
    ) throws -> SearchExecutionResult {
        var uniqueFTSTokens: [String] = []
        var seenFTSTokens = Set<String>()
        var uniqueCJKBigramKeys: [Int64] = []
        var seenCJKBigramKeys = Set<Int64>()

        for token in foldedTokens {
            if token.unicodeScalars.count >= 3 {
                if seenFTSTokens.insert(token).inserted {
                    uniqueFTSTokens.append(token)
                }
            } else {
                for key in SearchCJKBigram.extractQueryKeys(from: token) {
                    if seenCJKBigramKeys.insert(key).inserted {
                        uniqueCJKBigramKeys.append(key)
                    }
                }
            }
        }

        var rankedBigrams: [(bigram: Int64, count: Int)] = []
        if !uniqueCJKBigramKeys.isEmpty {
            let bigramCountStmt = try statementCache.statement(for: """
            SELECT count(*)
            FROM cipher_cjk_bigram
            WHERE bigram = ?1;
            """)
            rankedBigrams.reserveCapacity(uniqueCJKBigramKeys.count)
            for bigram in uniqueCJKBigramKeys {
                try cancellationFlag.check()
                try bigramCountStmt.bind(bigram, at: 1)
                let count: Int
                if try bigramCountStmt.step() == .row {
                    count = bigramCountStmt.int(at: 0) ?? 0
                } else {
                    count = 0
                }
                try bigramCountStmt.reset()

                if count == 0 {
                    return SearchExecutionResult(
                        page: SummaryPageResponse(
                            items: [],
                            nextCursor: nil,
                            totalMatchedCount: 0,
                            isSearchResult: true
                        ),
                        strategy: .emptyEarlyExit,
                        candidatesEvaluated: 0,
                        peakRetainedCandidates: 0,
                        summariesMaterialized: 0
                    )
                }
                rankedBigrams.append((bigram, count))
            }
            rankedBigrams.sort { lhs, rhs in
                if lhs.count != rhs.count {
                    return lhs.count < rhs.count
                }
                return lhs.bigram < rhs.bigram
            }
        }

        let indexedBigrams = Array(rankedBigrams.prefix(maxIndexedBigramJoins).map(\.bigram))
        let minBigramCount = rankedBigrams.first?.count ?? 0
        let ftsQuery: String? = uniqueFTSTokens.isEmpty ? nil : buildSafeFTS5Query(tokens: uniqueFTSTokens)

        let strategy: SearchCandidateStrategy
        if !indexedBigrams.isEmpty, let ftsQuery {
            if minBigramCount <= bigramDirectDriverThreshold {
                strategy = .mixedBigramDriving
            } else {
                let probeStmt = try statementCache.statement(for: """
                SELECT count(*)
                FROM (
                    SELECT rowid
                    FROM cipher_fts
                    WHERE cipher_fts MATCH ?1
                    LIMIT ?2
                );
                """)
                try probeStmt.bind(ftsQuery, at: 1)
                try probeStmt.bind(minBigramCount + 1, at: 2)
                let ftsProbeCount: Int
                if try probeStmt.step() == .row {
                    ftsProbeCount = probeStmt.int(at: 0) ?? 0
                } else {
                    ftsProbeCount = 0
                }
                try probeStmt.reset()

                if ftsProbeCount == 0 {
                    return SearchExecutionResult(
                        page: SummaryPageResponse(
                            items: [],
                            nextCursor: nil,
                            totalMatchedCount: 0,
                            isSearchResult: true
                        ),
                        strategy: .emptyEarlyExit,
                        candidatesEvaluated: 0,
                        peakRetainedCandidates: 0,
                        summariesMaterialized: 0
                    )
                }
                strategy = ftsProbeCount <= minBigramCount ? .mixedFTSDriving : .mixedBigramDriving
            }
        } else if !indexedBigrams.isEmpty {
            strategy = .cjkBigram
        } else if ftsQuery != nil {
            strategy = .mixedFTSDriving
        } else {
            strategy = .boundedScan
        }

        try cancellationFlag.check()

        var params = SQLParamBuilder()
        var fromSQL: String
        var clauses: [String] = []

        switch strategy {
        case .cjkBigram, .mixedBigramDriving:
            let pFirst = params.append(.int64(indexedBigrams[0]))
            var joins = ["cipher_cjk_bigram AS b0"]
            for idx in 1..<indexedBigrams.count {
                let pNext = params.append(.int64(indexedBigrams[idx]))
                joins.append("CROSS JOIN cipher_cjk_bigram AS b\(idx) ON b\(idx).bigram = \(pNext) AND b\(idx).doc_rowid = b0.doc_rowid")
            }
            joins.append("CROSS JOIN cipher_summary AS m ON m.rowid = b0.doc_rowid")
            fromSQL = joins.joined(separator: "\n")
            clauses.append("b0.bigram = \(pFirst)")

        case .mixedFTSDriving:
            guard let ftsQuery else {
                fromSQL = "cipher_summary AS m"
                break
            }
            let pMatch = params.append(.text(ftsQuery))
            var joins = ["cipher_fts"]
            for (idx, bigram) in indexedBigrams.enumerated() {
                let pBigram = params.append(.int64(bigram))
                joins.append("CROSS JOIN cipher_cjk_bigram AS b\(idx) ON b\(idx).bigram = \(pBigram) AND b\(idx).doc_rowid = cipher_fts.rowid")
            }
            joins.append("CROSS JOIN cipher_summary AS m ON m.rowid = cipher_fts.rowid")
            fromSQL = joins.joined(separator: "\n")
            clauses.append("cipher_fts MATCH \(pMatch)")

        case .boundedScan, .emptyEarlyExit, .fts5Trigram, .keysetBrowse:
            fromSQL = "cipher_summary AS m"
        }

        appendFilterPredicates(to: &clauses, params: &params, request: request)

        // Verify every query token against all 7 allowlisted normalized fields.
        var tokenParams: [String] = []
        tokenParams.reserveCapacity(foldedTokens.count)
        for token in foldedTokens {
            let pToken = params.append(.text(token))
            tokenParams.append(pToken)
            clauses.append("""
            (instr(m.name_folded, \(pToken)) > 0
             OR instr(m.subtitle_folded, \(pToken)) > 0
             OR instr(m.domains_folded, \(pToken)) > 0
             OR instr(m.uris_folded, \(pToken)) > 0
             OR instr(m.folder_folded, \(pToken)) > 0
             OR instr(m.fields_folded, \(pToken)) > 0
             OR instr(m.notes_folded, \(pToken)) > 0)
            """)
        }

        let whereClause = clauses.isEmpty ? "1 = 1" : clauses.joined(separator: " AND ")
        let topKCapacity = offset + limit

        if topKCapacity <= maxSwiftTopKCapacity {
            let rankExpr = buildShortTokenRankSQL(
                foldedFullQuery: foldedFullQuery,
                foldedTokens: foldedTokens,
                params: &params,
                tokenParams: tokenParams
            )
            let sql = """
            SELECT m.rowid,
                   \(rankExpr) AS rank_score,
                   m.name_folded,
                   m.cipher_id
            FROM \(fromSQL)
            WHERE \(whereClause);
            """

            let stmt = try statementCache.statement(for: sql)
            try bindValues(params.values, to: stmt)

            var heap = BoundedTopKHeap(capacity: topKCapacity)
            var totalCount = 0
            while try stmt.step() == .row {
                if totalCount % cancellationCheckStride == 0 {
                    try cancellationFlag.check()
                }
                totalCount += 1

                guard let rowID = stmt.int64(at: 0) else { continue }
                let rank = stmt.int(at: 1) ?? 0

                if heap.isFull {
                    if rank < heap.worstRank {
                        continue
                    }
                    let nameFolded = stmt.text(at: 2) ?? ""
                    if rank == heap.worstRank {
                        if nameFolded > heap.worstNameFolded {
                            continue
                        }
                        let cipherID = stmt.text(at: 3) ?? ""
                        if nameFolded == heap.worstNameFolded && cipherID >= heap.worstCipherID {
                            continue
                        }
                        heap.insert(ScoredRowIDCandidate(
                            rowID: rowID,
                            rank: rank,
                            nameFolded: nameFolded,
                            cipherID: cipherID
                        ))
                    } else {
                        let cipherID = stmt.text(at: 3) ?? ""
                        heap.insert(ScoredRowIDCandidate(
                            rowID: rowID,
                            rank: rank,
                            nameFolded: nameFolded,
                            cipherID: cipherID
                        ))
                    }
                } else {
                    let nameFolded = stmt.text(at: 2) ?? ""
                    let cipherID = stmt.text(at: 3) ?? ""
                    heap.insert(ScoredRowIDCandidate(
                        rowID: rowID,
                        rank: rank,
                        nameFolded: nameFolded,
                        cipherID: cipherID
                    ))
                }
            }

            guard offset < totalCount else {
                return SearchExecutionResult(
                    page: SummaryPageResponse(
                        items: [],
                        nextCursor: nil,
                        totalMatchedCount: totalCount,
                        isSearchResult: true
                    ),
                    strategy: strategy,
                    candidatesEvaluated: totalCount,
                    peakRetainedCandidates: heap.peakCount,
                    summariesMaterialized: 0
                )
            }

            let rankedTopK = heap.sortedDescending()
            let end = min(offset + limit, rankedTopK.count)
            let pageRowIDs = rankedTopK[offset..<end].map(\.rowID)
            let pageItems = try fetchSummariesByRowIDs(
                pageRowIDs,
                statementCache: statementCache,
                accountID: accountID,
                cancellationFlag: cancellationFlag
            )
            let nextEnd = offset + pageItems.count
            let nextCursor: SummaryPageCursor? = nextEnd < totalCount ? .searchOffset(nextEnd) : nil

            return SearchExecutionResult(
                page: SummaryPageResponse(
                    items: pageItems,
                    nextCursor: nextCursor,
                    totalMatchedCount: totalCount,
                    isSearchResult: true
                ),
                strategy: strategy,
                candidatesEvaluated: totalCount,
                peakRetainedCandidates: heap.peakCount,
                summariesMaterialized: pageItems.count
            )
        } else {
            // Deep offset fallback: count and rank/page rowids directly in SQLite,
            // then materialize full CipherSummary structs only for the requested page.
            let countSQL = """
            SELECT count(*)
            FROM \(fromSQL)
            WHERE \(whereClause);
            """
            let countStmt = try statementCache.statement(for: countSQL)
            try bindValues(params.values, to: countStmt)
            let totalCount: Int
            if try countStmt.step() == .row {
                totalCount = countStmt.int(at: 0) ?? 0
            } else {
                totalCount = 0
            }
            guard totalCount > 0, offset < totalCount else {
                return SearchExecutionResult(
                    page: SummaryPageResponse(
                        items: [],
                        nextCursor: nil,
                        totalMatchedCount: totalCount,
                        isSearchResult: true
                    ),
                    strategy: strategy,
                    candidatesEvaluated: totalCount,
                    peakRetainedCandidates: 0,
                    summariesMaterialized: 0
                )
            }

            try cancellationFlag.check()

            var pageParams = params
            let rankExpr = buildShortTokenRankSQL(
                foldedFullQuery: foldedFullQuery,
                foldedTokens: foldedTokens,
                params: &pageParams,
                tokenParams: tokenParams
            )
            let pLimit = pageParams.append(.int(limit))
            let pOffset = pageParams.append(.int(offset))
            let pageSQL = """
            SELECT m.rowid
            FROM \(fromSQL)
            WHERE \(whereClause)
            ORDER BY \(rankExpr) DESC, m.name_folded ASC, m.cipher_id ASC
            LIMIT \(pLimit) OFFSET \(pOffset);
            """

            let pageStmt = try statementCache.statement(for: pageSQL)
            try bindValues(pageParams.values, to: pageStmt)
            var pageRowIDs: [Int64] = []
            pageRowIDs.reserveCapacity(limit)
            while try pageStmt.step() == .row {
                if let rowID = pageStmt.int64(at: 0) {
                    pageRowIDs.append(rowID)
                }
            }

            let pageItems = try fetchSummariesByRowIDs(
                pageRowIDs,
                statementCache: statementCache,
                accountID: accountID,
                cancellationFlag: cancellationFlag
            )
            let nextEnd = offset + pageItems.count
            let nextCursor: SummaryPageCursor? = nextEnd < totalCount ? .searchOffset(nextEnd) : nil

            return SearchExecutionResult(
                page: SummaryPageResponse(
                    items: pageItems,
                    nextCursor: nextCursor,
                    totalMatchedCount: totalCount,
                    isSearchResult: true
                ),
                strategy: strategy,
                candidatesEvaluated: totalCount,
                peakRetainedCandidates: pageRowIDs.count,
                summariesMaterialized: pageItems.count
            )
        }
    }
}
