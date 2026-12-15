import Dispatch
import Foundation
import os
import SQLCipher
import VaultPrimitives

/// Explicit SQLCipher key format separating pre-derived 256-bit cryptographic keys (which use
/// SQLCipher raw hex syntax `x'<64-hex>'` to skip redundant PBKDF2-SHA512 iterations) from
/// variable-length passphrases.
public enum SQLCipherKeyMaterial: Sendable {
    case raw256Bit(Data)
    case passphrase(Data)
}

/// Access mode for opening a SQLCipher `VaultDatabase`.
public enum DatabaseOpenMode: Sendable, Equatable {
    /// Full read-write mode used by the main app.
    /// Configures WAL journal mode, applies file protection, and runs migrations.
    case readWrite
    /// Strict read-only mode used by least-privilege extensions.
    /// Opens with `SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX` and never executes
    /// write PRAGMAs or DDL.
    case readOnly
}

/// Serialized actor encapsulating a SQLCipher-encrypted local vault database.
///
/// The writer actor runs on a dedicated non-cooperative `DispatchSerialQueue` (`writerQueue`)
/// so all SQLCipher C calls, WAL checkpoints, `PRAGMA synchronous = FULL`, and `busy_timeout`
/// waits stay completely off Swift's cooperative thread pool. Pure reads on file-backed
/// `.readWrite` WAL databases bypass the writer actor via `SQLiteReadPool`.
public actor VaultDatabase {
    public let databaseURL: URL
    public let mode: DatabaseOpenMode

    private let writerQueue: DispatchSerialQueue
    private nonisolated let readPool: SQLiteReadPool?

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

    /// Returns `true` when the underlying SQLCipher connection is currently open.
    public var isOpen: Bool {
        db != nil && !isSuspending
    }

    /// Returns `true` when this database uses `:memory:` storage.
    public nonisolated var isInMemoryDatabase: Bool {
        isInMemory
    }

    /// Debug snapshot of the WAL read connection pool (`nil` for `:memory:` or `.readOnly` databases).
    nonisolated func debugReadPoolSnapshot() -> SQLiteReadPool.DebugSnapshot? {
        readPool?.debugSnapshot()
    }

    /// Executes a raw read closure on the WAL `SQLiteReadPool` when available (used by tests to
    /// hold a reader slot deterministically without touching the writer actor).
    nonisolated func debugWithReader<T: Sendable>(
        _ body: @escaping @Sendable (ReaderConnection) throws -> T
    ) async throws -> T {
        guard let readPool else {
            throw VaultStorageError.readOnlyDatabase
        }
        return try await readPool.withReader(body)
    }

    /// Opens the SQLCipher database at `databaseURL` with `passphrase` and `mode`.
    public init(databaseURL: URL, passphrase: Data, mode: DatabaseOpenMode = .readWrite) throws {
        self.writerQueue = DispatchSerialQueue(
            label: "dev.moooyo.openvault.db.writer",
            qos: .userInitiated
        )
        self.databaseURL = databaseURL
        self.mode = mode
        let inMemory = Self.isInMemoryPath(databaseURL)
        self.isInMemory = inMemory
        let location = Self.resolveDatabaseLocation(databaseURL, isInMemory: inMemory)
        self.resolvedParentDirectory = location.parentDirectory
        self.resolvedDatabasePath = location.openPath
        let opened = try Self.openHandle(
            resolvedParent: location.parentDirectory,
            openPath: location.openPath,
            passphrase: passphrase,
            mode: mode,
            isInMemory: inMemory,
            allowCreate: mode == .readWrite
        )
        let pool: SQLiteReadPool?
        if mode == .readWrite && !inMemory {
            do {
                pool = try SQLiteReadPool(
                    openPath: location.openPath,
                    passphrase: passphrase
                )
            } catch {
                SQLCipherProcessExitGuard.performUnlessExiting {
                    sqlite3_close_v2(opened.handle)
                }
                throw error
            }
        } else {
            pool = nil
        }
        let cache = SQLiteStatementCache(db: opened.handle)

        self.readPool = pool
        self.db = opened.handle
        self.statementCache = cache
        if mode == .readWrite && !inMemory {
            self.sidecarsProtected = Self.applyFileProtectionIfNeeded(
                openPath: location.openPath,
                parentDirectory: location.parentDirectory
            )
        } else {
            self.sidecarsProtected = opened.sidecarsProtected
        }
    }

    deinit {
        let cache = statementCache
        let handle = db
        statementCache = nil
        db = nil
        guard cache != nil || handle != nil else { return }
        SQLCipherProcessExitGuard.performUnlessExiting {
            cache?.finalizeAllUnchecked()
            if let handle {
                sqlite3_close_v2(handle)
            }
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

    /// Drains and closes all WAL reader connections, checkpoints WAL (in `.readWrite` mode),
    /// and closes the underlying SQLCipher writer handle.
    /// Designed for iOS backgrounding to release shared-container file locks and prevent `0xdead10cc`.
    public func suspendAndClose() async throws {
        await acquireLifecycleSlot()
        defer { releaseLifecycleSlot() }
        try await suspendAndCloseLocked()
    }

    private func suspendAndCloseLocked() async throws {
        guard db != nil else {
            if let readPool, !readPool.beginSuspendAndCloseIdle() {
                await readPool.waitUntilDrained()
            }
            return
        }

        isSuspending = true
        defer { isSuspending = false }

        // 1. Drain and close 100% of WAL reader connections before touching the writer handle
        //    so `PRAGMA wal_checkpoint(TRUNCATE)` can acquire an exclusive checkpoint lock.
        //    Idle readers close synchronously on `writerQueue` (never on Swift's cooperative pool).
        if let readPool, !readPool.beginSuspendAndCloseIdle() {
            await readPool.waitUntilDrained()
        }

        guard let handle = db else { return }
        let hadOpenTransaction = isInTransaction
        let cacheToFinalize = statementCache
        let shouldCheckpoint = mode == .readWrite && !isInMemory

        isInTransaction = false
        savepointDepth = 0
        transactionRevisions.removeAll(keepingCapacity: true)
        transactionSearchRevisions.removeAll(keepingCapacity: true)
        statementCache = nil
        db = nil
        committedRevisions.withLock { $0.removeAll() }
        committedSearchRevisions.withLock { $0.removeAll() }
        sidecarsProtected = false

        SQLCipherProcessExitGuard.performUnlessExiting {
            if hadOpenTransaction {
                try? Self.exec(handle, "ROLLBACK;")
            }
            // 2. Finalize every cached prepared statement on the writer handle before closing.
            cacheToFinalize?.finalizeAllUnchecked()

            // 3. Truncate WAL frames into the main encrypted database file.
            if shouldCheckpoint {
                _ = try? Self.exec(handle, "PRAGMA wal_checkpoint(TRUNCATE);")
            }

            // 4. Close the writer connection cleanly.
            sqlite3_close_v2(handle)
        }
    }

    /// Reopens a previously suspended database connection and its WAL read pool using `passphrase`.
    public func reopen(passphrase: Data) async throws {
        await acquireLifecycleSlot()
        defer { releaseLifecycleSlot() }

        if db != nil {
            try await suspendAndCloseLocked()
        } else if let readPool, !readPool.beginSuspendAndCloseIdle() {
            await readPool.waitUntilDrained()
        }

        let opened = try Self.openHandle(
            resolvedParent: resolvedParentDirectory,
            openPath: resolvedDatabasePath,
            passphrase: passphrase,
            mode: mode,
            isInMemory: isInMemory,
            allowCreate: false
        )

        if let readPool {
            do {
                try readPool.reopen(openPath: resolvedDatabasePath, passphrase: passphrase)
            } catch {
                SQLCipherProcessExitGuard.performUnlessExiting {
                    sqlite3_close_v2(opened.handle)
                }
                throw error
            }
        }

        let newCache = SQLiteStatementCache(db: opened.handle)
        db = opened.handle
        statementCache = newCache
        if mode == .readWrite && !isInMemory {
            sidecarsProtected = Self.applyFileProtectionIfNeeded(
                openPath: resolvedDatabasePath,
                parentDirectory: resolvedParentDirectory
            )
        } else {
            sidecarsProtected = opened.sidecarsProtected
        }
    }

    /// Returns the database's current `PRAGMA user_version`.
    public nonisolated func schemaVersion() async throws -> Int {
        if let readPool {
            return try await readPool.withReader { conn in
                try SchemaMigrations.userVersion(of: conn.requireHandle())
            }
        }
        return try await isolatedSchemaVersion()
    }

    @_disfavoredOverload
    public func schemaVersion() throws -> Int {
        try isolatedSchemaVersion()
    }

    private func isolatedSchemaVersion() throws -> Int {
        let handle = try requireOpenHandle()
        return try SchemaMigrations.userVersion(of: handle)
    }

    /// Executes `body` inside an atomic `BEGIN IMMEDIATE` transaction (or nested savepoint).
    /// Always rejected with `VaultStorageError.readOnlyDatabase` when opened in `.readOnly` mode.
    public func inTransaction<T: Sendable>(_ body: @Sendable () throws -> T) throws -> T {
        try transaction(body)
    }

    /// Executes `body` with isolated access to `self` inside an atomic `BEGIN IMMEDIATE` transaction.
    /// Always rejected with `VaultStorageError.readOnlyDatabase` when opened in `.readOnly` mode.
    public func inTransaction<T: Sendable>(
        _ body: @Sendable (isolated VaultDatabase) throws -> T
    ) throws -> T {
        try transaction {
            try body(self)
        }
    }

    // MARK: - Internal Connection & Read Pool Helpers

    /// Routes a single-query pure read through `SQLiteReadPool` when available, falling back
    /// to the writer actor for `:memory:` or `.readOnly` databases.
    nonisolated func performRead<T: Sendable>(
        _ body: @escaping @Sendable ((String) throws -> SQLiteStatement) throws -> T
    ) async throws -> T {
        if let readPool {
            return try await readPool.withReader { conn in
                try body { sql in try conn.prepare(sql) }
            }
        }
        return try await runIsolatedRead(body)
    }

    /// Routes a multi-query consistent read through `SQLiteReadPool` inside
    /// `BEGIN DEFERRED TRANSACTION; ... COMMIT;` when available, falling back to a single
    /// synchronous turn on the writer actor for `:memory:` or `.readOnly` databases.
    nonisolated func performConsistentRead<T: Sendable>(
        _ body: @escaping @Sendable ((String) throws -> SQLiteStatement) throws -> T
    ) async throws -> T {
        if let readPool {
            return try await readPool.withConsistentRead { conn in
                try body { sql in try conn.prepare(sql) }
            }
        }
        return try await runIsolatedRead(body)
    }

    private func runIsolatedRead<T: Sendable>(
        _ body: @Sendable ((String) throws -> SQLiteStatement) throws -> T
    ) throws -> T {
        _ = try requireOpenHandle()
        return try body { sql in try self.prepare(sql) }
    }

    func requireOpenHandle() throws -> OpaquePointer {
        guard let db, !isSuspending else {
            throw VaultStorageError.suspended
        }
        return db
    }

    func requireReadWrite() throws {
        guard mode == .readWrite else {
            throw VaultStorageError.readOnlyDatabase
        }
    }

    func prepare(_ sql: String) throws -> SQLiteStatement {
        let handle = try requireOpenHandle()
        if let statementCache {
            return try statementCache.statement(for: sql)
        }
        return try SQLiteStatement(db: handle, sql: sql)
    }

    func prepareWrite(_ sql: String) throws -> SQLiteStatement {
        try requireReadWrite()
        return try prepare(sql)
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
        try requireReadWrite()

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
        guard mode == .readWrite, !isInMemory, !sidecarsProtected else { return }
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
            if primary == SQLITE_READONLY {
                throw VaultStorageError.readOnlyDatabase
            }
            throw VaultStorageError.stepFailed(message)
        }
    }

    // MARK: - Open & SQLCipher Setup

    /// Applies the SQLCipher encryption key and pins `PRAGMA cipher_compatibility = 4`.
    ///
    /// When `passphrase` is a uniform 32-byte (256-bit) key, formats SQLCipher raw-key syntax
    /// `x'<64-lowercase-hex>'` directly into an erasable stack buffer so SQLCipher skips 256,000
    /// redundant PBKDF2-HMAC-SHA512 iterations on every open and resume. Non-32-byte passphrases
    /// continue to pass raw bytes directly to `sqlite3_key`.
    public static func applySQLCipherKey(db: OpaquePointer, keyMaterial: SQLCipherKeyMaterial) throws {
        let keyRC: Int32
        switch keyMaterial {
        case .raw256Bit(let keyBytes):
            guard keyBytes.count == 32 else {
                throw VaultStorageError.invalidPassphrase
            }
            let hexDigits: [UInt8] = Array("0123456789abcdef".utf8)
            var rawKeyBuffer = [UInt8](repeating: 0, count: 67)
            defer {
                rawKeyBuffer.withUnsafeMutableBytes(SecureBytes.erase)
            }
            rawKeyBuffer[0] = UInt8(ascii: "x")
            rawKeyBuffer[1] = UInt8(ascii: "'")
            keyBytes.withUnsafeBytes { source in
                for index in 0..<32 {
                    let byte = source[index]
                    rawKeyBuffer[2 + index * 2] = hexDigits[Int(byte >> 4)]
                    rawKeyBuffer[2 + index * 2 + 1] = hexDigits[Int(byte & 0x0F)]
                }
            }
            rawKeyBuffer[66] = UInt8(ascii: "'")
            keyRC = rawKeyBuffer.withUnsafeBytes { raw in
                sqlite3_key(db, raw.baseAddress, Int32(raw.count))
            }

        case .passphrase(let passphrase):
            guard !passphrase.isEmpty, passphrase.count <= Int(Int32.max) else {
                throw VaultStorageError.invalidPassphrase
            }
            keyRC = passphrase.withUnsafeBytes { raw in
                sqlite3_key(db, raw.baseAddress, Int32(raw.count))
            }
        }

        guard keyRC == SQLITE_OK else {
            throw VaultStorageError.keyFailed(SQLiteError.message(db))
        }

        try exec(db, "PRAGMA cipher_compatibility = 4;")
    }

    public static func applySQLCipherKey(db: OpaquePointer, passphrase: Data) throws {
        guard !passphrase.isEmpty, passphrase.count <= Int(Int32.max) else {
            throw VaultStorageError.invalidPassphrase
        }
        let material: SQLCipherKeyMaterial = passphrase.count == 32
            ? .raw256Bit(passphrase)
            : .passphrase(passphrase)
        try applySQLCipherKey(db: db, keyMaterial: material)
    }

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

    private static func openHandle(
        resolvedParent: URL,
        openPath: String,
        passphrase: Data,
        mode: DatabaseOpenMode,
        isInMemory: Bool,
        allowCreate: Bool
    ) throws -> (handle: OpaquePointer, sidecarsProtected: Bool) {
        guard !passphrase.isEmpty, passphrase.count <= Int(Int32.max) else {
            throw VaultStorageError.invalidPassphrase
        }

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
        let flags: Int32 = switch mode {
        case .readWrite:
            if allowCreate || isInMemory {
                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX
            } else {
                SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX
            }
        case .readOnly:
            SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX
        }

        let openRC = sqlite3_open_v2(openPath, &handle, flags, nil)
        guard openRC == SQLITE_OK, let handle else {
            let message: String
            if let handle {
                message = SQLiteError.message(handle)
                SQLCipherProcessExitGuard.performUnlessExiting {
                    sqlite3_close_v2(handle)
                }
            } else if let errStr = sqlite3_errstr(openRC) {
                message = String(cString: errStr)
            } else {
                message = "sqlite3_open_v2 failed with code \(openRC)"
            }
            throw VaultStorageError.openFailed(message)
        }

        do {
            // SQLCipher requires `sqlite3_key` (and `cipher_compatibility`) to execute immediately
            // after `sqlite3_open_v2`, before any PRAGMA (including `busy_timeout`) or SQL statement.
            try applyEncryption(db: handle, passphrase: passphrase)

            // Validate schema version BEFORE running persistent PRAGMAs (such as WAL) or migrations.
            let existingVersion = try SchemaMigrations.userVersion(of: handle)
            if existingVersion > SchemaMigrations.currentVersion {
                throw VaultStorageError.migrationFailed(
                    existingVersion,
                    "Database schema version \(existingVersion) is newer than supported version \(SchemaMigrations.currentVersion)"
                )
            }
            if mode == .readOnly && existingVersion != SchemaMigrations.currentVersion {
                throw VaultStorageError.migrationFailed(
                    existingVersion,
                    "Read-only open requires schema version \(SchemaMigrations.currentVersion), found \(existingVersion)"
                )
            }
            if !allowCreate && !isInMemory && existingVersion == 0 {
                throw VaultStorageError.migrationFailed(
                    0,
                    "Refusing to reopen an uninitialized database."
                )
            }

            try exec(handle, "PRAGMA temp_store = MEMORY;")
            // Cap SQLite page cache at ~4 MB to keep AutoFill extensions well within 120 MB limit.
            try exec(handle, "PRAGMA cache_size = -4000;")
            try exec(handle, "PRAGMA foreign_keys = ON;")

            var sidecarsProtected = false
            if mode == .readWrite {
                try exec(handle, "PRAGMA journal_mode = WAL;")
                try exec(handle, "PRAGMA synchronous = FULL;")
                try exec(handle, "PRAGMA wal_autocheckpoint = 1000;")
                try exec(handle, "PRAGMA secure_delete = ON;")
                try SchemaMigrations.migrate(handle)
                if !isInMemory {
                    sidecarsProtected = applyFileProtectionIfNeeded(
                        openPath: openPath,
                        parentDirectory: resolvedParent
                    )
                }
            }
            return (handle, sidecarsProtected)
        } catch {
            SQLCipherProcessExitGuard.performUnlessExiting {
                sqlite3_close_v2(handle)
            }
            throw error
        }
    }

    static func applyEncryption(db: OpaquePointer, passphrase: Data) throws {
        try applySQLCipherKey(db: db, passphrase: passphrase)

        // Configure busy_timeout strictly after `sqlite3_key` so page-1 validation tolerates concurrent checkpoints.
        try exec(db, "PRAGMA busy_timeout = 5000;")

        // Verify SQLCipher is actually linked (stock libsqlite3 returns no row for cipher_version).
        let versionStmt = try SQLiteStatement(db: db, sql: "PRAGMA cipher_version;")
        guard try versionStmt.step() == .row,
              let version = versionStmt.text(at: 0),
              !version.isEmpty else {
            throw VaultStorageError.encryptionUnavailable
        }

        // Force reading page 1 to immediately validate the passphrase.
        do {
            let checkStmt = try SQLiteStatement(db: db, sql: "SELECT count(*) FROM sqlite_master;")
            _ = try checkStmt.step()
        } catch {
            throw VaultStorageError.keyValidationFailed(SQLiteError.message(db))
        }

        SQLCipherProcessExitGuard.ensureRegisteredAfterSQLCipherInit()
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
