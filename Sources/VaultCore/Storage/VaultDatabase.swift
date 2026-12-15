import Dispatch
import Foundation
import os
import SQLite3

/// Serialized actor encapsulating a single-connection system `SQLite3` local vault cache.
///
/// The actor runs on a dedicated non-cooperative `DispatchSerialQueue` (`writerQueue`) so all
/// SQLite C calls, WAL checkpoints, and `busy_timeout` waits stay completely off Swift's
/// cooperative thread pool. All sensitive vault fields remain Bitwarden end-to-end encrypted
/// (`EncString` ciphertexts) at rest, while Apple Data Protection (`NSFileProtectionComplete`
/// on iOS, `0600` + `isExcludedFromBackup` across platforms) protects the cache files.
public actor VaultDatabase {
    public let databaseURL: URL

    private let writerQueue: DispatchSerialQueue

    public nonisolated var unownedExecutor: UnownedSerialExecutor {
        writerQueue.asUnownedSerialExecutor()
    }

    private nonisolated(unsafe) var db: OpaquePointer?
    private nonisolated(unsafe) var statementCache: SQLiteStatementCache?
    private let isInMemory: Bool
    private let resolvedParentDirectory: URL
    private let resolvedDatabasePath: String
    var isInTransaction: Bool = false
    private var savepointDepth: Int = 0
    private var isSuspending: Bool = false
    private var lifecycleInFlight: Bool = false
    private var lifecycleWaiters: [CheckedContinuation<Void, Never>] = []
    // Scoped to the outer transaction, including nested repository calls.
    var transactionRevisions: [String: UInt64] = [:]
    var transactionSearchRevisions: [String: UInt64] = [:]
    // Publish only committed revision numbers, never item data. A warm read on
    // account B should not wait behind account A's import or sync transaction.
    private nonisolated let committedRevisions = OSAllocatedUnfairLock<[String: UInt64]>(initialState: [:])
    private nonisolated let committedSearchRevisions = OSAllocatedUnfairLock<[String: UInt64]>(initialState: [:])

    nonisolated func committedRevisionSync(accountID: String) -> UInt64 {
        committedRevisions.withLock { $0[accountID] ?? 0 }
    }

    nonisolated func committedRevision(accountID: String) async throws -> UInt64 {
        committedRevisionSync(accountID: accountID)
    }

    nonisolated func committedSearchRevision(accountID: String) async throws -> UInt64 {
        committedSearchRevisions.withLock { $0[accountID] ?? 0 }
    }

    /// Reads the in-memory committed vault revision for `accountID` (returns 0 before first write).
    public func currentRevision(accountID: String) -> UInt64 {
        if let pending = transactionRevisions[accountID] {
            return pending
        }
        return committedRevisions.withLock { $0[accountID] ?? 0 }
    }

    /// Reads the in-memory committed search revision for `accountID` (returns 0 before first write).
    public func searchRequiredRevision(accountID: String) -> UInt64 {
        if let pending = transactionSearchRevisions[accountID] {
            return pending
        }
        return committedSearchRevisions.withLock { $0[accountID] ?? 0 }
    }

    /// Advances the per-account monotonic in-memory revision for the active write transaction.
    @discardableResult
    func bumpRevisionInCurrentTransaction(
        accountID: String,
        affectsSearch: Bool = true
    ) -> UInt64 {
        guard !accountID.isEmpty else { return 0 }
        let current = committedRevisions.withLock { $0[accountID] ?? 0 }
        let next = transactionRevisions[accountID] ?? (current + 1)
        transactionRevisions[accountID] = next
        if affectsSearch {
            let currentSearch = committedSearchRevisions.withLock { $0[accountID] ?? 0 }
            let nextSearch = transactionSearchRevisions[accountID] ?? (currentSearch + 1)
            transactionSearchRevisions[accountID] = nextSearch
        }
        return next
    }

    func clearCommittedRevision(accountID: String) {
        transactionRevisions.removeValue(forKey: accountID)
        transactionSearchRevisions.removeValue(forKey: accountID)
        _ = committedRevisions.withLock { $0.removeValue(forKey: accountID) }
        _ = committedSearchRevisions.withLock { $0.removeValue(forKey: accountID) }
    }

    private var sidecarsProtected: Bool = false

    /// Returns `true` when the underlying SQLite connection is currently open.
    public var isOpen: Bool {
        db != nil && !isSuspending
    }

    /// Returns `true` when this database uses `:memory:` storage.
    public nonisolated var isInMemoryDatabase: Bool {
        isInMemory
    }

    /// Opens the local SQLite vault database at `databaseURL`.
    ///
    /// If an existing file-backed database is unreadable by stock `SQLite3` (`SQLITE_NOTADB`,
    /// such as a legacy pre-Phase-4 SQLCipher cache), the obsolete file and its `-wal`/`-shm`
    /// sidecars are deleted and rebuilt cleanly with the baseline schema.
    public init(databaseURL: URL) throws {
        self.writerQueue = DispatchSerialQueue(
            label: "dev.moooyo.openvault.db.writer",
            qos: .userInitiated
        )
        self.databaseURL = databaseURL
        let inMemory = Self.isInMemoryPath(databaseURL)
        self.isInMemory = inMemory
        let location = Self.resolveDatabaseLocation(databaseURL, isInMemory: inMemory)
        self.resolvedParentDirectory = location.parentDirectory
        self.resolvedDatabasePath = location.openPath
        let opened = try Self.openHandle(
            resolvedParent: location.parentDirectory,
            openPath: location.openPath,
            isInMemory: inMemory,
            allowCreate: true,
            allowLegacyRebuild: true
        )
        self.db = opened.handle
        self.statementCache = SQLiteStatementCache(db: opened.handle)
        self.sidecarsProtected = opened.sidecarsProtected
    }

    deinit {
        let cache = statementCache
        let handle = db
        statementCache = nil
        db = nil
        cache?.finalizeAll()
        if let handle {
            sqlite3_close_v2(handle)
        }
    }

    private func acquireLifecycleSlot() async {
        if !lifecycleInFlight {
            lifecycleInFlight = true
            return
        }
        await withCheckedContinuation { continuation in
            lifecycleWaiters.append(continuation)
        }
    }

    private func releaseLifecycleSlot() {
        if !lifecycleWaiters.isEmpty {
            let next = lifecycleWaiters.removeFirst()
            next.resume()
        } else {
            lifecycleInFlight = false
        }
    }

    /// Checkpoints WAL and closes the underlying SQLite handle.
    /// Designed for iOS backgrounding to release shared-container file locks and prevent `0xdead10cc`.
    public func suspendAndClose() async throws {
        await acquireLifecycleSlot()
        defer { releaseLifecycleSlot() }
        try suspendAndCloseLocked()
    }

    private func suspendAndCloseLocked() throws {
        guard let handle = db else { return }

        isSuspending = true
        defer { isSuspending = false }

        let hadOpenTransaction = isInTransaction
        let cacheToFinalize = statementCache
        let shouldCheckpoint = !isInMemory

        isInTransaction = false
        savepointDepth = 0
        transactionRevisions.removeAll(keepingCapacity: true)
        transactionSearchRevisions.removeAll(keepingCapacity: true)
        statementCache = nil
        db = nil
        committedRevisions.withLock { $0.removeAll() }
        committedSearchRevisions.withLock { $0.removeAll() }
        sidecarsProtected = false

        if hadOpenTransaction {
            try? Self.exec(handle, "ROLLBACK;")
        }
        cacheToFinalize?.finalizeAll()
        if shouldCheckpoint {
            _ = try? Self.exec(handle, "PRAGMA wal_checkpoint(TRUNCATE);")
        }
        sqlite3_close_v2(handle)
    }

    /// Reopens a previously suspended database connection.
    public func reopen() async throws {
        await acquireLifecycleSlot()
        defer { releaseLifecycleSlot() }

        if db != nil {
            try suspendAndCloseLocked()
        }

        let opened = try Self.openHandle(
            resolvedParent: resolvedParentDirectory,
            openPath: resolvedDatabasePath,
            isInMemory: isInMemory,
            allowCreate: false,
            allowLegacyRebuild: false
        )

        db = opened.handle
        statementCache = SQLiteStatementCache(db: opened.handle)
        sidecarsProtected = opened.sidecarsProtected
    }

    /// Returns the database's current `PRAGMA user_version`.
    public func schemaVersion() throws -> Int {
        let handle = try requireOpenHandle()
        return try SchemaMigrations.userVersion(of: handle)
    }

    /// Executes a multi-query read synchronously inside a single actor turn on `writerQueue`,
    /// guaranteeing that no concurrent writes can interleave between queries in `body`.
    public func readSnapshot<T: Sendable>(
        _ body: @Sendable (isolated VaultDatabase) throws -> T
    ) throws -> T {
        _ = try requireOpenHandle()
        return try body(self)
    }

    /// Executes `body` inside an atomic `BEGIN IMMEDIATE` transaction (or nested savepoint).
    public func inTransaction<T: Sendable>(_ body: @Sendable () throws -> T) throws -> T {
        try transaction(body)
    }

    /// Executes `body` with isolated access to `self` inside an atomic `BEGIN IMMEDIATE` transaction.
    public func inTransaction<T: Sendable>(
        _ body: @Sendable (isolated VaultDatabase) throws -> T
    ) throws -> T {
        try transaction {
            try body(self)
        }
    }

    // MARK: - Internal Connection Helpers

    func requireOpenHandle() throws -> OpaquePointer {
        guard let db, !isSuspending else {
            throw VaultStorageError.suspended
        }
        return db
    }

    func prepare(_ sql: String) throws -> SQLiteStatement {
        let handle = try requireOpenHandle()
        if let statementCache {
            return try statementCache.statement(for: sql)
        }
        return try SQLiteStatement(db: handle, sql: sql)
    }

    func changes() throws -> Int32 {
        let handle = try requireOpenHandle()
        return sqlite3_changes(handle)
    }

    func lastInsertRowID() throws -> Int64 {
        let handle = try requireOpenHandle()
        return sqlite3_last_insert_rowid(handle)
    }

    func transaction<T>(_ body: () throws -> T) throws -> T {
        let handle = try requireOpenHandle()

        if isInTransaction {
            let priorRevisions = transactionRevisions
            let priorSearchRevisions = transactionSearchRevisions
            let savepoint = "ov_sp_\(savepointDepth)"
            try Self.exec(handle, "SAVEPOINT \(savepoint);")
            savepointDepth += 1
            do {
                let value = try body()
                try Self.exec(handle, "RELEASE SAVEPOINT \(savepoint);")
                savepointDepth -= 1
                return value
            } catch {
                transactionRevisions = priorRevisions
                transactionSearchRevisions = priorSearchRevisions
                try? Self.exec(handle, "ROLLBACK TO SAVEPOINT \(savepoint);")
                try? Self.exec(handle, "RELEASE SAVEPOINT \(savepoint);")
                savepointDepth -= 1
                throw error
            }
        }

        try Self.exec(handle, "BEGIN IMMEDIATE TRANSACTION;")
        isInTransaction = true
        defer {
            transactionRevisions.removeAll(keepingCapacity: true)
            transactionSearchRevisions.removeAll(keepingCapacity: true)
        }
        do {
            let value = try body()
            try Self.exec(handle, "COMMIT;")
            if !transactionRevisions.isEmpty {
                let updates = transactionRevisions
                committedRevisions.withLock { $0.merge(updates) { _, next in next } }
            }
            if !transactionSearchRevisions.isEmpty {
                let searchUpdates = transactionSearchRevisions
                committedSearchRevisions.withLock { $0.merge(searchUpdates) { _, next in next } }
            }
            isInTransaction = false
            ensureSidecarProtectionIfNeeded()
            return value
        } catch {
            try? Self.exec(handle, "ROLLBACK;")
            isInTransaction = (sqlite3_get_autocommit(handle) == 0)
            throw error
        }
    }

    /// Protects any newly created `-wal`/`-shm` sidecar files after WAL-creating writes or migrations.
    func ensureSidecarProtectionIfNeeded() {
        guard !isInMemory, !sidecarsProtected else { return }
        sidecarsProtected = Self.applyFileProtectionIfNeeded(
            openPath: resolvedDatabasePath,
            parentDirectory: resolvedParentDirectory
        )
    }

    /// Executes a SQL statement (single or multi-statement script) via `sqlite3_exec`.
    static func exec(_ db: OpaquePointer, _ sql: String) throws {
        var errMsg: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(db, sql, nil, nil, &errMsg)
        if rc != SQLITE_OK {
            let message = errMsg.map { String(cString: $0) } ?? SQLiteError.message(db)
            sqlite3_free(errMsg)
            let primary = rc & 0xFF
            if primary == SQLITE_CONSTRAINT {
                throw VaultStorageError.constraintViolation(message)
            }
            throw VaultStorageError.stepFailed(message)
        }
    }

    // MARK: - Open & SQLite Setup

    static func isInMemoryPath(_ databaseURL: URL) -> Bool {
        databaseURL.path == ":memory:"
            || databaseURL.absoluteString == ":memory:"
            || databaseURL.lastPathComponent == ":memory:"
    }

    static func resolveDatabaseLocation(
        _ databaseURL: URL,
        isInMemory: Bool
    ) -> (parentDirectory: URL, openPath: String) {
        if isInMemory {
            return (databaseURL.deletingLastPathComponent(), ":memory:")
        }
        let resolvedParent = databaseURL.deletingLastPathComponent().resolvingSymlinksInPath()
        let openPath = resolvedParent.appendingPathComponent(databaseURL.lastPathComponent).path
        return (resolvedParent, openPath)
    }

    private static func probeHeader(db: OpaquePointer) -> Int32 {
        var stmt: OpaquePointer?
        let prepareRC = sqlite3_prepare_v2(db, "SELECT count(*) FROM sqlite_master;", -1, &stmt, nil)
        guard prepareRC == SQLITE_OK, let stmt else {
            return prepareRC
        }
        defer { sqlite3_finalize(stmt) }
        let stepRC = sqlite3_step(stmt)
        if stepRC == SQLITE_ROW || stepRC == SQLITE_DONE {
            return SQLITE_OK
        }
        return stepRC
    }

    private static func removeDatabaseFiles(openPath: String) throws {
        let fm = FileManager.default
        for path in [openPath, openPath + "-wal", openPath + "-shm"] where fm.fileExists(atPath: path) {
            do {
                try fm.removeItem(atPath: path)
            } catch {
                throw VaultStorageError.openFailed(
                    "Failed to remove legacy database file at \(path): \(error.localizedDescription)"
                )
            }
        }
    }

    private static func openHandle(
        resolvedParent: URL,
        openPath: String,
        isInMemory: Bool,
        allowCreate: Bool,
        allowLegacyRebuild: Bool
    ) throws -> (handle: OpaquePointer, sidecarsProtected: Bool) {
        if !isInMemory {
            for candidatePath in [openPath, openPath + "-wal", openPath + "-shm"] {
                var st = stat()
                if Darwin.lstat(candidatePath, &st) == 0, (st.st_mode & S_IFMT) == S_IFLNK {
                    throw VaultStorageError.openFailed("Refusing to open symlinked database path.")
                }
            }
            if !allowCreate && !FileManager.default.fileExists(atPath: openPath) {
                throw VaultStorageError.openFailed("Database file does not exist.")
            }
        }

        var handle: OpaquePointer?
        let flags: Int32 = if allowCreate || isInMemory {
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX
        } else {
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX
        }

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

        var activeHandle: OpaquePointer? = handle
        do {
            try exec(handle, "PRAGMA busy_timeout = 5000;")

            if !isInMemory {
                let probeRC = probeHeader(db: handle)
                if probeRC != SQLITE_OK {
                    if (probeRC & 0xFF) == SQLITE_NOTADB && allowCreate && allowLegacyRebuild {
                        activeHandle = nil
                        sqlite3_close_v2(handle)
                        try removeDatabaseFiles(openPath: openPath)
                        return try openHandle(
                            resolvedParent: resolvedParent,
                            openPath: openPath,
                            isInMemory: false,
                            allowCreate: true,
                            allowLegacyRebuild: false
                        )
                    }
                    throw VaultStorageError.openFailed(SQLiteError.message(handle))
                }
            }

            // Validate schema version BEFORE running persistent PRAGMAs (such as WAL) or migrations.
            let existingVersion = try SchemaMigrations.userVersion(of: handle)
            if existingVersion > SchemaMigrations.currentVersion {
                throw VaultStorageError.migrationFailed(
                    existingVersion,
                    "Database schema version \(existingVersion) is newer than supported version \(SchemaMigrations.currentVersion)"
                )
            }
            if !allowCreate && !isInMemory && existingVersion == 0 {
                throw VaultStorageError.migrationFailed(
                    0,
                    "Refusing to reopen an uninitialized database."
                )
            }

            try exec(handle, "PRAGMA temp_store = MEMORY;")
            try exec(handle, "PRAGMA cache_size = -4000;")
            try exec(handle, "PRAGMA foreign_keys = ON;")
            try exec(handle, "PRAGMA journal_mode = WAL;")
            try exec(handle, "PRAGMA synchronous = NORMAL;")
            try exec(handle, "PRAGMA wal_autocheckpoint = 1000;")
            try exec(handle, "PRAGMA secure_delete = ON;")
            try SchemaMigrations.migrate(handle)

            var sidecarsProtected = false
            if !isInMemory {
                sidecarsProtected = applyFileProtectionIfNeeded(
                    openPath: openPath,
                    parentDirectory: resolvedParent
                )
            }
            return (handle, sidecarsProtected)
        } catch {
            if let activeHandle {
                sqlite3_close_v2(activeHandle)
            }
            throw error
        }
    }

    @discardableResult
    static func applyFileProtectionIfNeeded(
        openPath: String,
        parentDirectory: URL
    ) -> Bool {
        let walPath = openPath + "-wal"
        let shmPath = openPath + "-shm"
        let paths = [openPath, walPath, shmPath]
        #if os(iOS)
        let attributes: [FileAttributeKey: Any] = [
            .protectionKey: FileProtectionType.complete,
            .posixPermissions: 0o600,
        ]
        #else
        let attributes: [FileAttributeKey: Any] = [
            .posixPermissions: 0o600,
        ]
        #endif
        let fm = FileManager.default

        if fm.fileExists(atPath: parentDirectory.path) {
            var dirURL = parentDirectory
            var dirValues = URLResourceValues()
            dirValues.isExcludedFromBackup = true
            try? dirURL.setResourceValues(dirValues)
        }

        for path in paths where fm.fileExists(atPath: path) {
            try? fm.setAttributes(attributes, ofItemAtPath: path)
            var fileURL = URL(fileURLWithPath: path)
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? fileURL.setResourceValues(values)
        }

        return fm.fileExists(atPath: walPath) && fm.fileExists(atPath: shmPath)
    }
}
