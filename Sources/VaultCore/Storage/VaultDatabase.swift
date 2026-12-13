import Foundation
import SQLCipher
import VaultPrimitives

/// Access mode for opening a SQLCipher `VaultDatabase`.
public enum DatabaseOpenMode: Sendable, Equatable {
    /// Full read-write mode used by the main app / XPC core service.
    /// Configures WAL journal mode, applies file protection, and runs migrations.
    case readWrite
    /// Strict read-only mode used by least-privilege extensions (e.g. AutoFill).
    /// Opens with `SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX` and never executes
    /// write PRAGMAs or DDL.
    case readOnly
}

/// Serialized actor encapsulating a SQLCipher-encrypted local vault database.
public actor VaultDatabase {
    public let databaseURL: URL
    public let mode: DatabaseOpenMode

    private nonisolated(unsafe) var db: OpaquePointer?
    private nonisolated(unsafe) var statementCache: SQLiteStatementCache?
    private let readPool: VaultReadConnectionPool?
    private let isInMemory: Bool
    private let resolvedParentDirectory: URL
    private let resolvedDatabasePath: String
    private var isInTransaction: Bool = false
    private var savepointDepth: Int = 0
    private var sidecarsProtected: Bool = false

    /// Returns `true` when the underlying SQLCipher connection is currently open.
    public var isOpen: Bool {
        db != nil
    }

    /// Returns `true` when this database uses `:memory:` storage.
    public nonisolated var isInMemoryDatabase: Bool {
        isInMemory
    }

    /// Sibling directory for per-account `HKDF(UserKey)`-encrypted `VaultSearchIndexDatabase` files,
    /// or `nil` when the main database is in-memory.
    public nonisolated var searchIndexDirectoryURL: URL? {
        guard !isInMemory else { return nil }
        return resolvedParentDirectory.appendingPathComponent("search-indexes", isDirectory: true)
    }

    /// Returns `true` when this database instance uses a bounded WAL read-connection pool.
    var hasReadPool: Bool {
        readPool != nil
    }

    /// Opens the SQLCipher database at `databaseURL` with `passphrase` and `mode`.
    public init(databaseURL: URL, passphrase: Data, mode: DatabaseOpenMode = .readWrite) throws {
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
            isInMemory: inMemory
        )
        let cache = SQLiteStatementCache(db: opened.handle)
        let pool: VaultReadConnectionPool?
        if mode == .readWrite && !inMemory {
            do {
                pool = try VaultReadConnectionPool(
                    openPath: location.openPath,
                    passphrase: passphrase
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
        if mode == .readWrite && !inMemory && !opened.sidecarsProtected {
            self.sidecarsProtected = Self.applyFileProtectionIfNeeded(
                openPath: location.openPath,
                parentDirectory: location.parentDirectory
            )
        } else {
            self.sidecarsProtected = opened.sidecarsProtected
        }
    }

    deinit {
        readPool?.suspendAndClose()
        statementCache?.finalizeAll()
        if let db {
            sqlite3_close_v2(db)
        }
    }

    /// Checkpoints WAL (in `.readWrite` mode) and closes the underlying SQLCipher handles.
    /// Designed for iOS backgrounding to release shared-container file locks and prevent `0xdead10cc`.
    public func suspendAndClose() throws {
        guard let handle = db else { return }
        // 1. Close pooled WAL readers first so no open reader blocks `wal_checkpoint(TRUNCATE)`.
        readPool?.suspendAndClose()

        if isInTransaction {
            try? Self.exec(handle, "ROLLBACK;")
            isInTransaction = false
            savepointDepth = 0
        }

        // 2. Finalize every cached prepared statement on the writer handle before closing.
        statementCache?.finalizeAll()
        statementCache = nil

        // 3. Truncate WAL frames into the main encrypted database file.
        if mode == .readWrite && !isInMemory {
            _ = try? Self.exec(handle, "PRAGMA wal_checkpoint(TRUNCATE);")
        }

        // 4. Close the writer connection cleanly.
        sqlite3_close_v2(handle)
        db = nil
        sidecarsProtected = false
    }

    /// Reopens a previously suspended database connection (and its WAL read pool) using `passphrase`.
    public func reopen(passphrase: Data) throws {
        if db != nil {
            try suspendAndClose()
        }
        let opened = try Self.openHandle(
            resolvedParent: resolvedParentDirectory,
            openPath: resolvedDatabasePath,
            passphrase: passphrase,
            mode: mode,
            isInMemory: isInMemory
        )
        let newCache = SQLiteStatementCache(db: opened.handle)
        if let readPool {
            do {
                try readPool.reopen(openPath: resolvedDatabasePath, passphrase: passphrase)
            } catch {
                newCache.finalizeAll()
                sqlite3_close_v2(opened.handle)
                throw error
            }
        }
        db = opened.handle
        statementCache = newCache
        sidecarsProtected = opened.sidecarsProtected
    }

    /// Returns the database's current `PRAGMA user_version`.
    public func schemaVersion() throws -> Int {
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

    /// Executes a read-only query closure on the concurrent WAL read-connection pool when available
    /// (bypassing writer actor serialization), falling back to the primary connection for `:memory:`
    /// or `.readOnly` databases.
    nonisolated func withReadConnection<T: Sendable>(
        _ body: @escaping @Sendable (OpaquePointer, SQLiteStatementCache) throws -> T
    ) async throws -> T {
        if let readPool {
            return try await readPool.withReadConnection(body)
        }
        return try await runOnPrimaryConnection(body)
    }

    // MARK: - Internal Connection Helpers

    private func runOnPrimaryConnection<T: Sendable>(
        _ body: @Sendable (OpaquePointer, SQLiteStatementCache) throws -> T
    ) throws -> T {
        let handle = try requireOpenHandle()
        let cache = statementCache ?? {
            let created = SQLiteStatementCache(db: handle)
            self.statementCache = created
            return created
        }()
        return try body(handle, cache)
    }

    func requireOpenHandle() throws -> OpaquePointer {
        guard let db else {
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
            let savepoint = "ov_sp_\(savepointDepth)"
            savepointDepth += 1
            try Self.exec(handle, "SAVEPOINT \(savepoint);")
            do {
                let value = try body()
                try Self.exec(handle, "RELEASE SAVEPOINT \(savepoint);")
                savepointDepth -= 1
                return value
            } catch {
                try? Self.exec(handle, "ROLLBACK TO SAVEPOINT \(savepoint);")
                try? Self.exec(handle, "RELEASE SAVEPOINT \(savepoint);")
                savepointDepth -= 1
                throw error
            }
        }

        try Self.exec(handle, "BEGIN IMMEDIATE TRANSACTION;")
        isInTransaction = true
        do {
            let value = try body()
            try Self.exec(handle, "COMMIT;")
            isInTransaction = false
            ensureSidecarProtectionIfNeeded()
            return value
        } catch {
            try? Self.exec(handle, "ROLLBACK;")
            isInTransaction = false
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
    public static func applySQLCipherKey(db: OpaquePointer, passphrase: Data) throws {
        guard !passphrase.isEmpty, passphrase.count <= Int(Int32.max) else {
            throw VaultStorageError.invalidPassphrase
        }

        let keyRC: Int32
        if passphrase.count == 32 {
            let hexDigits: [UInt8] = Array("0123456789abcdef".utf8)
            var rawKeyBuffer = [UInt8](repeating: 0, count: 67)
            defer {
                rawKeyBuffer.withUnsafeMutableBytes(SecureBytes.erase)
            }
            rawKeyBuffer[0] = UInt8(ascii: "x")
            rawKeyBuffer[1] = UInt8(ascii: "'")
            passphrase.withUnsafeBytes { source in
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
        } else {
            keyRC = passphrase.withUnsafeBytes { raw in
                sqlite3_key(db, raw.baseAddress, Int32(raw.count))
            }
        }

        guard keyRC == SQLITE_OK else {
            throw VaultStorageError.keyFailed(SQLiteError.message(db))
        }

        try exec(db, "PRAGMA cipher_compatibility = 4;")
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
        isInMemory: Bool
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
        }

        var handle: OpaquePointer?
        let flags: Int32 = switch mode {
        case .readWrite:
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        case .readOnly:
            SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX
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

        do {
            // SQLCipher requires `sqlite3_key` (and `cipher_compatibility`) to execute immediately
            // after `sqlite3_open_v2`, before any PRAGMA (including `busy_timeout`) or SQL statement.
            try applyEncryption(db: handle, passphrase: passphrase)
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
            sqlite3_close_v2(handle)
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
