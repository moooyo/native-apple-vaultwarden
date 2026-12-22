import Darwin
import Foundation
import GRDB
import VaultBase

/// Minimal 3-table (`kv`, `ciphers`, `folders`) single-account App Group SQLite store on GRDB.
///
/// Uses `PRAGMA journal_mode = DELETE` + `PRAGMA synchronous = FULL` + `PRAGMA secure_delete = ON`,
/// versioned `PRAGMA user_version` migrations with indexed cipher metadata columns, and explicit
/// `closeConnection()` / `suspendForBackground()` to prevent iOS `0xdead10cc`.
public actor VaultDatabase {
    public static let databaseFileName = "openvault.sqlite3"
    public static let maxGeneratorHistoryCount = 100
    public static let maxRecentUseCount = 500
    private static let currentSchemaVersion: Int32 = 2
    private static let streamBatchSize = 64

    private enum KVKey {
        static let account = "account"
        static let policy = "policy"
        static let localState = "local_state"
        static let localMutationRevision = "local_rev"
        static let sends = "sends"
        static let recentServers = "recent_servers"
    }

    /// Reusable JSON codecs serialized by `VaultDatabase`'s single-threaded `ioQueue` (with a lock for formal safety).
    private final class ReusableCodecs: @unchecked Sendable {
        private let lock = NSLock()
        private let kvEncoder = JSONEncoder()
        private let kvDecoder = JSONDecoder()
        private let bwEncoder = BitwardenJSON.encoder()
        private let bwDecoder = BitwardenJSON.localDecoder()

        func encodeKV<T: Encodable>(_ value: T) throws -> Data {
            try lock.withLock { try kvEncoder.encode(value) }
        }

        func decodeKV<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
            try lock.withLock { try kvDecoder.decode(type, from: data) }
        }

        func encodeBitwarden<T: Encodable>(_ value: T) throws -> Data {
            try lock.withLock { try bwEncoder.encode(value) }
        }

        func decodeBitwarden<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
            try lock.withLock { try bwDecoder.decode(type, from: data) }
        }
    }

    public nonisolated let databaseURL: URL
    private let ioQueue: DispatchSerialQueue
    public nonisolated var unownedExecutor: UnownedSerialExecutor { ioQueue.asUnownedSerialExecutor() }
    private nonisolated let codecs = ReusableCodecs()

    private var dbQueue: DatabaseQueue?
    private var didVerifySchema = false
    private var didHardenFile = false
    private var isSuspended = false

    public init(directoryURL: URL) {
        self.databaseURL = directoryURL.appendingPathComponent(Self.databaseFileName, isDirectory: false)
        self.ioQueue = DispatchSerialQueue(label: "dev.moooyo.openvault.database", qos: .userInitiated)
    }

    public init(databaseURL: URL) {
        self.databaseURL = databaseURL
        self.ioQueue = DispatchSerialQueue(label: "dev.moooyo.openvault.database", qos: .userInitiated)
    }

    // MARK: - Lifecycle (iOS 0xdead10cc Prevention)

    public func closeConnection() {
        if let queue = dbQueue {
            try? queue.close()
            dbQueue = nil
        }
    }

    /// Closes SQLite and blocks any late in-flight task from reopening the database while the app is
    /// transitioning to background suspension on iOS (`0xdead10cc` prevention).
    public func suspendForBackground() {
        isSuspended = true
        closeConnection()
    }

    /// Lifts the background suspension gate so subsequent queries may reopen SQLite.
    public func resumeFromBackground() {
        isSuspended = false
    }

    private func openQueue() throws -> DatabaseQueue {
        if isSuspended {
            throw VaultStorageError.databaseSuspended
        }
        if let existing = dbQueue { return existing }

        let directory = databaseURL.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(
                at: directory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            throw VaultStorageError.directoryCreationFailed(error.localizedDescription)
        }

        // Atomically create the database file with 0600 permissions if absent, rejecting symlinks
        // (eliminates `fileExists` + `createFile` TOCTOU truncation and symlink-follow races).
        let fd = Darwin.open(databaseURL.path, O_CREAT | O_EXCL | O_NOFOLLOW | O_RDWR, 0o600)
        let createdNewFile: Bool
        if fd >= 0 {
            Darwin.close(fd)
            createdNewFile = true
            didVerifySchema = false
        } else {
            let err = errno
            if err == EEXIST {
                var st = stat()
                guard lstat(databaseURL.path, &st) == 0 else {
                    throw VaultStorageError.databaseOpenFailed("Unable to inspect vault database file (errno \(errno)).")
                }
                if (st.st_mode & S_IFMT) == S_IFLNK {
                    throw VaultStorageError.databaseOpenFailed("Refusing to open symlinked vault database file.")
                }
                createdNewFile = false
            } else if err == ELOOP {
                throw VaultStorageError.databaseOpenFailed("Refusing to open symlinked vault database file.")
            } else {
                throw VaultStorageError.databaseOpenFailed("Unable to prepare vault database file (errno \(err)).")
            }
        }

        var config = Configuration()
        config.busyMode = .timeout(5.0)
        config.prepareDatabase { db in
            try db.execute(sql: "PRAGMA synchronous = FULL")
            try db.execute(sql: "PRAGMA secure_delete = ON")
        }

        let queue: DatabaseQueue
        do {
            queue = try DatabaseQueue(path: databaseURL.path, configuration: config)
            if !didVerifySchema {
                let alreadyInitialized = try !createdNewFile && Self.isSchemaInitialized(in: queue)
                if !alreadyInitialized {
                    try Self.ensureSchemaAndMigrate(in: queue, codecs: codecs)
                    let currentMode = try queue.read { db in
                        try String.fetchOne(db, sql: "PRAGMA journal_mode")?.lowercased()
                    }
                    if currentMode != "delete" {
                        try queue.writeWithoutTransaction { db in
                            try db.execute(sql: "PRAGMA journal_mode = DELETE")
                        }
                    }
                }
                didVerifySchema = true
            }
            if !didHardenFile || createdNewFile {
                Self.hardenDatabaseFile(at: databaseURL)
                didHardenFile = true
            }
        } catch let storageError as VaultStorageError {
            throw storageError
        } catch {
            throw VaultStorageError.databaseOpenFailed(error.localizedDescription)
        }

        self.dbQueue = queue
        return queue
    }

    /// Lightweight read-only check so cold AutoFill opens and post-lock reopens on an already-migrated
    /// database avoid taking an exclusive SQLite write lock (`CREATE TABLE` / `PRAGMA journal_mode`).
    private static func isSchemaInitialized(in queue: DatabaseQueue) throws -> Bool {
        try queue.read { db in
            let mode = try String.fetchOne(db, sql: "PRAGMA journal_mode")?.lowercased()
            guard mode == "delete" else { return false }
            let version = try Int32.fetchOne(db, sql: "PRAGMA user_version") ?? 0
            guard version == currentSchemaVersion else { return false }
            let tableCount = try Int.fetchOne(
                db,
                sql: "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('kv', 'ciphers', 'folders')"
            ) ?? 0
            return tableCount == 3
        }
    }

    private static func ensureSchemaAndMigrate(in queue: DatabaseQueue, codecs: ReusableCodecs) throws {
        try queue.write { db in
            let currentVersion = try Int32.fetchOne(db, sql: "PRAGMA user_version") ?? 0

            try db.create(table: "kv", ifNotExists: true) { t in
                t.column("key", .text).primaryKey()
                t.column("value", .blob).notNull()
            }

            let ciphersExisted = try db.tableExists("ciphers")
            try db.create(table: "ciphers", ifNotExists: true) { t in
                t.column("id", .text).primaryKey()
                t.column("type", .integer).notNull()
                t.column("enc_json", .blob).notNull()
                t.column("folder_id", .text)
                t.column("is_active", .integer).notNull().defaults(to: 1)
                t.column("reprompt", .integer).notNull().defaults(to: 0)
                t.column("has_passkeys", .integer).notNull().defaults(to: 0)
            }

            try db.create(table: "folders", ifNotExists: true) { t in
                t.column("id", .text).primaryKey()
                t.column("revision", .text)
                t.column("enc_name", .text).notNull()
            }

            if currentVersion < 2 {
                var needsBackfill = false
                if ciphersExisted {
                    let existingColumns = Set(try db.columns(in: "ciphers").map(\.name))
                    if !existingColumns.contains("folder_id") {
                        try db.execute(sql: "ALTER TABLE ciphers ADD COLUMN folder_id TEXT")
                        needsBackfill = true
                    }
                    if !existingColumns.contains("is_active") {
                        try db.execute(sql: "ALTER TABLE ciphers ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1")
                        needsBackfill = true
                    }
                    if !existingColumns.contains("reprompt") {
                        try db.execute(sql: "ALTER TABLE ciphers ADD COLUMN reprompt INTEGER NOT NULL DEFAULT 0")
                        needsBackfill = true
                    }
                    if !existingColumns.contains("has_passkeys") {
                        try db.execute(sql: "ALTER TABLE ciphers ADD COLUMN has_passkeys INTEGER NOT NULL DEFAULT 0")
                        needsBackfill = true
                    }
                }

                if needsBackfill {
                    let rows = try Row.fetchAll(db, sql: "SELECT id, enc_json FROM ciphers")
                    for row in rows {
                        let id: String = row["id"]
                        let encJSON: Data = row["enc_json"]
                        guard let cipher = try? codecs.decodeBitwarden(CipherResponse.self, from: encJSON) else {
                            continue
                        }
                        let isActive = (cipher.organizationId == nil && cipher.deletedDate == nil && cipher.archivedDate == nil) ? 1 : 0
                        let hasPasskeys = !(cipher.login?.fido2Credentials?.isEmpty ?? true) ? 1 : 0
                        try db.execute(
                            sql: "UPDATE ciphers SET folder_id = ?, is_active = ?, reprompt = ?, has_passkeys = ? WHERE id = ?",
                            arguments: [cipher.folderId, isActive, cipher.reprompt, hasPasskeys, id]
                        )
                    }
                }

                try db.create(index: "idx_ciphers_type", on: "ciphers", columns: ["type"], ifNotExists: true)
                try db.create(index: "idx_ciphers_folder_id", on: "ciphers", columns: ["folder_id"], ifNotExists: true)
                try db.create(index: "idx_ciphers_autofill", on: "ciphers", columns: ["type", "is_active", "reprompt"], ifNotExists: true)
                try db.execute(sql: "PRAGMA user_version = \(currentSchemaVersion)")
            } else {
                try db.create(index: "idx_ciphers_type", on: "ciphers", columns: ["type"], ifNotExists: true)
                try db.create(index: "idx_ciphers_folder_id", on: "ciphers", columns: ["folder_id"], ifNotExists: true)
                try db.create(index: "idx_ciphers_autofill", on: "ciphers", columns: ["type", "is_active", "reprompt"], ifNotExists: true)
            }
        }
    }

    private static func hardenDatabaseFile(at url: URL) {
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        var mutableURL = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(values)
    }

    // MARK: - Internal GRDB Record Types

    private struct KVRecord: Codable, FetchableRecord, PersistableRecord {
        static let databaseTableName = "kv"
        var key: String
        var value: Data
    }

    private struct CipherRecord: Codable, FetchableRecord, PersistableRecord, Equatable {
        static let databaseTableName = "ciphers"
        var id: String
        var type: Int
        var enc_json: Data
        var folder_id: String?
        var is_active: Int
        var reprompt: Int
        var has_passkeys: Int

        init(cipher: CipherResponse, encJSON: Data) {
            self.id = cipher.id
            self.type = cipher.type.rawValue
            self.enc_json = encJSON
            self.folder_id = cipher.folderId
            self.is_active = (cipher.organizationId == nil && cipher.deletedDate == nil && cipher.archivedDate == nil) ? 1 : 0
            self.reprompt = cipher.reprompt
            self.has_passkeys = !(cipher.login?.fido2Credentials?.isEmpty ?? true) ? 1 : 0
        }
    }

    private struct FolderRecord: Codable, FetchableRecord, PersistableRecord, Equatable {
        static let databaseTableName = "folders"
        var id: String
        var revision: String?
        var enc_name: String

        func toDomain() throws -> FolderResponse {
            let encName = try EncString(parsing: enc_name)
            let revDate = revision.flatMap(BitwardenJSON.parseISO8601Date) ?? Date(timeIntervalSince1970: 0)
            return FolderResponse(id: id, name: encName, revisionDate: revDate)
        }
    }

    // MARK: - Cross-Process Mutation Revision

    /// Monotonic counter incremented on every vault content write (shared between host app and AutoFill).
    public func localMutationRevision() throws -> UInt64 {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in try self.readMutationRevision(db) }
        }
    }

    // MARK: - Account & Preferences

    public func loadAccount() throws -> StoredAccount? {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in try self.readKV(StoredAccount.self, key: KVKey.account, db: db) }
        }
    }

    public func saveAccount(_ account: StoredAccount) throws {
        let queue = try openQueue()
        try mapError {
            try queue.write { db in try self.writeKV(account, key: KVKey.account, db: db) }
        }
    }

    @discardableResult
    public func mutateAccount(_ transform: @Sendable (inout StoredAccount) -> Void) throws -> StoredAccount? {
        let queue = try openQueue()
        return try mapError {
            try queue.write { db in
                guard var account = try self.readKV(StoredAccount.self, key: KVKey.account, db: db) else {
                    return nil
                }
                transform(&account)
                try self.writeKV(account, key: KVKey.account, db: db)
                return account
            }
        }
    }

    public func clearAccountAndVault() throws {
        let queue = try openQueue()
        try mapError {
            try queue.write { db in
                try KVRecord.deleteOne(db, key: KVKey.account)
                try KVRecord.deleteOne(db, key: KVKey.localState)
                try KVRecord.deleteOne(db, key: KVKey.sends)
                try CipherRecord.deleteAll(db)
                try FolderRecord.deleteAll(db)
                try self.bumpMutationRevision(db)
            }
            // Scrub freed B-tree pages outside the write transaction.
            try queue.writeWithoutTransaction { db in
                try db.execute(sql: "VACUUM")
            }
        }
    }

    // MARK: - Recent Servers (Persisted Across Sign-Out)

    public func recentServers() throws -> [RecentServerRecord] {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                try self.readKV([RecentServerRecord].self, key: KVKey.recentServers, db: db) ?? []
            }
        }
    }

    @discardableResult
    public func recordRecentServer(url rawURL: String, now: Date = Date()) throws -> [RecentServerRecord] {
        let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !trimmed.isEmpty else { return try recentServers() }
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"

        let normalizedURL: String
        let host: String
        if var comps = URLComponents(string: candidate), let rawHost = comps.host, !rawHost.isEmpty {
            let scheme = (comps.scheme ?? "https").lowercased()
            var cleanHost = rawHost.lowercased()
            while cleanHost.hasSuffix(".") { cleanHost.removeLast() }
            comps.scheme = scheme
            comps.host = cleanHost
            if (scheme == "https" && comps.port == 443) || (scheme == "http" && comps.port == 80) {
                comps.port = nil
            }
            var path = comps.percentEncodedPath
            while path.hasSuffix("/") { path.removeLast() }
            comps.percentEncodedPath = path
            normalizedURL = comps.string ?? candidate
            if let port = comps.port {
                host = "\(cleanHost):\(port)"
            } else {
                host = cleanHost
            }
        } else {
            normalizedURL = candidate
            host = trimmed
                .replacingOccurrences(of: "https://", with: "")
                .replacingOccurrences(of: "http://", with: "")
        }

        let queue = try openQueue()
        return try mapError {
            try queue.write { db in
                var list = try self.readKV([RecentServerRecord].self, key: KVKey.recentServers, db: db) ?? []
                // Deduplicate by normalized URL so subpath deployments on the same host coexist.
                list.removeAll { $0.url.caseInsensitiveCompare(normalizedURL) == .orderedSame }
                list.insert(RecentServerRecord(url: normalizedURL, host: host, lastUsedAt: now), at: 0)
                if list.count > 8 { list = Array(list.prefix(8)) }
                try self.writeKV(list, key: KVKey.recentServers, db: db)
                return list
            }
        }
    }

    // MARK: - Encrypted Sends (Stored in `kv` as E2EE `SendResponse` array)

    public func allSends() throws -> [SendResponse] {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in try self.readSends(db) }
        }
    }

    @discardableResult
    public func saveSends(_ sends: [SendResponse]) throws -> UInt64 {
        let queue = try openQueue()
        return try mapError {
            try queue.write { db in
                try self.writeSends(sends, db: db)
                return try self.bumpMutationRevision(db)
            }
        }
    }

    @discardableResult
    public func upsertSend(_ send: SendResponse) throws -> UInt64 {
        let queue = try openQueue()
        return try mapError {
            try queue.write { db in
                var current = try self.readSends(db)
                current.removeAll { $0.id == send.id }
                current.append(send)
                try self.writeSends(current, db: db)
                return try self.bumpMutationRevision(db)
            }
        }
    }

    @discardableResult
    public func deleteSend(id: String) throws -> UInt64 {
        let queue = try openQueue()
        return try mapError {
            try queue.write { db in
                var current = try self.readSends(db)
                let beforeCount = current.count
                current.removeAll { $0.id == id }
                guard current.count != beforeCount else {
                    return try self.readMutationRevision(db)
                }
                try self.writeSends(current, db: db)
                return try self.bumpMutationRevision(db)
            }
        }
    }

    public func loadPolicy() throws -> CorePolicySnapshot {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                try self.readKV(CorePolicySnapshot.self, key: KVKey.policy, db: db) ?? CorePolicySnapshot()
            }
        }
    }

    public func savePolicy(_ policy: CorePolicySnapshot) throws {
        let queue = try openQueue()
        try mapError {
            try queue.write { db in try self.writeKV(policy, key: KVKey.policy, db: db) }
        }
    }

    // MARK: - Ciphers & Folders

    public func allCiphers() throws -> [CipherResponse] {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                try CipherRecord.fetchAll(db).map { try self.decodeCipher($0.enc_json) }
            }
        }
    }

    public func ciphers(ofType type: CipherType) throws -> [CipherResponse] {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                try CipherRecord
                    .filter(Column("type") == type.rawValue)
                    .fetchAll(db)
                    .map { try self.decodeCipher($0.enc_json) }
            }
        }
    }

    /// Streams ciphers of a given type in bounded keyset-paginated batches, releasing the SQLite
    /// read lock between batches so decryption never starves concurrent writers and peak RAM stays low.
    public func mapCiphers<T: Sendable>(
        ofType type: CipherType,
        _ transform: @Sendable (CipherResponse) throws -> T?
    ) throws -> [T] {
        let queue = try openQueue()
        var results: [T] = []
        var lastID: String?
        while true {
            let batch: [(id: String, encJSON: Data)] = try mapError {
                try queue.read { db in
                    let rows: [Row]
                    if let lastID {
                        rows = try Row.fetchAll(
                            db,
                            sql: "SELECT id, enc_json FROM ciphers WHERE type = ? AND id > ? ORDER BY id ASC LIMIT ?",
                            arguments: [type.rawValue, lastID, Self.streamBatchSize]
                        )
                    } else {
                        rows = try Row.fetchAll(
                            db,
                            sql: "SELECT id, enc_json FROM ciphers WHERE type = ? ORDER BY id ASC LIMIT ?",
                            arguments: [type.rawValue, Self.streamBatchSize]
                        )
                    }
                    return rows.map { ($0["id"], $0["enc_json"]) }
                }
            }
            guard !batch.isEmpty else { break }
            lastID = batch.last?.id
            for entry in batch {
                let mapped: T? = try autoreleasepool {
                    let cipher = try self.decodeCipher(entry.encJSON)
                    return try transform(cipher)
                }
                if let mapped {
                    results.append(mapped)
                }
            }
            if batch.count < Self.streamBatchSize { break }
        }
        return results
    }

    /// Streams active personal login ciphers using the indexed `(type, is_active, reprompt)` columns
    /// in bounded 64-row batches, skipping trashed/archived/reprompt rows directly in SQLite and
    /// releasing the SQLite read lock before decrypting each batch.
    public func mapActiveAutoFillLogins<T: Sendable>(
        requirePasskeys: Bool = false,
        includeReprompt: Bool = false,
        _ transform: @Sendable (CipherResponse) throws -> T?
    ) throws -> [T] {
        let queue = try openQueue()
        var results: [T] = []
        var lastID: String?
        while true {
            let batch: [(id: String, encJSON: Data)] = try mapError {
                try queue.read { db in
                    var clauses = ["type = ?", "is_active = 1"]
                    var args: [any DatabaseValueConvertible] = [CipherType.login.rawValue]
                    if !includeReprompt {
                        clauses.append("reprompt = 0")
                    }
                    if requirePasskeys {
                        clauses.append("has_passkeys = 1")
                    }
                    if let lastID {
                        clauses.append("id > ?")
                        args.append(lastID)
                    }
                    args.append(Self.streamBatchSize)
                    let sql = "SELECT id, enc_json FROM ciphers WHERE \(clauses.joined(separator: " AND ")) ORDER BY id ASC LIMIT ?"
                    let rows = try Row.fetchAll(db, sql: sql, arguments: StatementArguments(args))
                    return rows.map { ($0["id"], $0["enc_json"]) }
                }
            }
            guard !batch.isEmpty else { break }
            lastID = batch.last?.id
            for entry in batch {
                let mapped: T? = try autoreleasepool {
                    let cipher = try self.decodeCipher(entry.encJSON)
                    return try transform(cipher)
                }
                if let mapped {
                    results.append(mapped)
                }
            }
            if batch.count < Self.streamBatchSize { break }
        }
        return results
    }

    public func ciphers(ids: [String]) throws -> [CipherResponse] {
        guard !ids.isEmpty else { return [] }
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                try CipherRecord
                    .filter(ids.contains(Column("id")))
                    .fetchAll(db)
                    .map { try self.decodeCipher($0.enc_json) }
            }
        }
    }

    public func cipher(id: String) throws -> CipherResponse? {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                guard let rec = try CipherRecord.fetchOne(db, key: id) else { return nil }
                return try self.decodeCipher(rec.enc_json)
            }
        }
    }

    public func allFolders() throws -> [FolderResponse] {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                try FolderRecord.fetchAll(db).map { try $0.toDomain() }
            }
        }
    }

    @discardableResult
    public func upsertFolder(_ folder: FolderResponse) throws -> UInt64 {
        let queue = try openQueue()
        return try mapError {
            try queue.write { db in
                try FolderRecord(
                    id: folder.id,
                    revision: BitwardenJSON.formatISO8601Date(folder.revisionDate),
                    enc_name: folder.name.stringValue
                ).save(db)
                return try self.bumpMutationRevision(db)
            }
        }
    }

    @discardableResult
    public func deleteFolder(id: String) throws -> UInt64 {
        let queue = try openQueue()
        return try mapError {
            try queue.write { db in
                try FolderRecord.deleteOne(db, key: id)
                // Use indexed `folder_id` so deleting a folder only decodes ciphers in that folder.
                let affected = try CipherRecord
                    .filter(Column("folder_id") == id)
                    .fetchAll(db)
                for var rec in affected {
                    var cipher = try self.decodeCipher(rec.enc_json)
                    cipher.folderId = nil
                    rec.folder_id = nil
                    rec.enc_json = try self.encodeCipher(cipher)
                    try rec.save(db)
                }
                return try self.bumpMutationRevision(db)
            }
        }
    }

    @discardableResult
    public func upsertCipher(_ cipher: CipherResponse) throws -> UInt64 {
        let encJSON = try encodeCipher(cipher)
        let record = CipherRecord(cipher: cipher, encJSON: encJSON)
        let queue = try openQueue()
        return try mapError {
            try queue.write { db in
                try record.save(db)
                return try self.bumpMutationRevision(db)
            }
        }
    }

    @discardableResult
    public func upsertCiphers(_ ciphers: [CipherResponse]) throws -> UInt64 {
        guard !ciphers.isEmpty else { return try localMutationRevision() }
        let records = try ciphers.map { CipherRecord(cipher: $0, encJSON: try encodeCipher($0)) }
        let queue = try openQueue()
        return try mapError {
            try queue.write { db in
                for record in records {
                    try record.save(db)
                }
                return try self.bumpMutationRevision(db)
            }
        }
    }

    @discardableResult
    public func deleteCipher(id: String) throws -> UInt64 {
        try deleteCiphers(ids: [id])
    }

    @discardableResult
    public func deleteCiphers(ids: [String]) throws -> UInt64 {
        guard !ids.isEmpty else { return try localMutationRevision() }
        let queue = try openQueue()
        return try mapError {
            try queue.write { db in
                try CipherRecord.deleteAll(db, keys: ids)
                var state = try self.readLocalState(db)
                var didModify = false
                for id in ids {
                    if state.recentUse.removeValue(forKey: id) != nil {
                        didModify = true
                    }
                }
                if didModify {
                    try self.writeKV(state, key: KVKey.localState, db: db)
                }
                return try self.bumpMutationRevision(db)
            }
        }
    }

    /// Atomically replaces all personal ciphers, folders, local equivalent domains, and account sync metadata.
    @discardableResult
    public func saveVaultSync(
        ciphers: [CipherResponse],
        folders: [FolderResponse],
        sends: [SendResponse]? = nil,
        equivalentDomains: [[String]],
        lastSyncDate: Date? = nil,
        lastRevisionDate: String? = nil,
        accountName: String? = nil,
        securityStamp: String? = nil
    ) throws -> (account: StoredAccount?, mutationRevision: UInt64) {
        var encodedCiphers: [CipherRecord] = []
        encodedCiphers.reserveCapacity(ciphers.count)
        var newIndexByID: [String: Int] = Dictionary(minimumCapacity: ciphers.count)
        for cipher in ciphers {
            let rec = CipherRecord(cipher: cipher, encJSON: try encodeCipher(cipher))
            if let existingIdx = newIndexByID[cipher.id] {
                encodedCiphers[existingIdx] = rec
            } else {
                newIndexByID[cipher.id] = encodedCiphers.count
                encodedCiphers.append(rec)
            }
        }

        let encodedFolders: [FolderRecord] = folders.map { folder in
            FolderRecord(
                id: folder.id,
                revision: BitwardenJSON.formatISO8601Date(folder.revisionDate),
                enc_name: folder.name.stringValue
            )
        }
        let encodedSends: Data? = try sends.map { try encodeBitwarden($0) }
        let liveIDs = Set(newIndexByID.keys)
        let liveFolderIDs = Set(encodedFolders.map(\.id))
        let queue = try openQueue()
        return try mapError {
            try queue.write { db in
                // Stream-diff existing cipher rows one at a time against `newIndexByID` so we
                // never duplicate the entire cipher table in memory during sync.
                var unchanged = Array(repeating: false, count: encodedCiphers.count)
                var staleCipherIDs: [String] = []
                let cipherCursor = try CipherRecord.fetchCursor(db)
                while let existingRow = try cipherCursor.next() {
                    if let idx = newIndexByID[existingRow.id] {
                        if existingRow == encodedCiphers[idx] {
                            unchanged[idx] = true
                        }
                    } else {
                        staleCipherIDs.append(existingRow.id)
                    }
                }
                if !staleCipherIDs.isEmpty {
                    try CipherRecord.deleteAll(db, keys: staleCipherIDs)
                }
                for idx in encodedCiphers.indices where !unchanged[idx] {
                    try encodedCiphers[idx].save(db)
                }

                // Diff-based folder persistence.
                var existingFolders: [String: FolderRecord] = [:]
                for row in try FolderRecord.fetchAll(db) {
                    existingFolders[row.id] = row
                }
                let staleFolderIDs = existingFolders.keys.filter { !liveFolderIDs.contains($0) }
                if !staleFolderIDs.isEmpty {
                    try FolderRecord.deleteAll(db, keys: staleFolderIDs)
                }
                for rec in encodedFolders {
                    if existingFolders[rec.id] == rec {
                        continue
                    }
                    try rec.save(db)
                }

                if let encodedSends {
                    try KVRecord(key: KVKey.sends, value: encodedSends).save(db)
                }

                var updatedAccount: StoredAccount?
                if var account = try self.readKV(StoredAccount.self, key: KVKey.account, db: db) {
                    account.lastSyncDate = lastSyncDate
                    account.lastRevisionDate = lastRevisionDate
                    if let accountName { account.name = accountName }
                    if let securityStamp { account.securityStamp = securityStamp }
                    try self.writeKV(account, key: KVKey.account, db: db)
                    updatedAccount = account
                }

                var state = try self.readLocalState(db)
                state.equivalentDomains = equivalentDomains
                state.recentUse = Self.boundRecentUse(state.recentUse.filter { liveIDs.contains($0.key) })
                try self.writeKV(state, key: KVKey.localState, db: db)

                let rev = try self.bumpMutationRevision(db)
                return (updatedAccount, rev)
            }
        }
    }

    // MARK: - Local State

    public func loadLocalState() throws -> AccountLocalState {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in try self.readLocalState(db) }
        }
    }

    @discardableResult
    public func mutateLocalState(_ transform: @Sendable (inout AccountLocalState) -> Void) throws -> AccountLocalState {
        let queue = try openQueue()
        return try mapError {
            try queue.write { db in
                var state = try self.readLocalState(db)
                transform(&state)
                state.recentUse = Self.boundRecentUse(state.recentUse)
                if state.generatorHistory.count > Self.maxGeneratorHistoryCount {
                    state.generatorHistory = Array(state.generatorHistory.prefix(Self.maxGeneratorHistoryCount))
                }
                try self.writeKV(state, key: KVKey.localState, db: db)
                return state
            }
        }
    }

    // MARK: - Helpers

    private nonisolated func readMutationRevision(_ db: Database) throws -> UInt64 {
        guard let rec = try KVRecord.fetchOne(db, key: KVKey.localMutationRevision) else { return 0 }
        if let str = String(data: rec.value, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
           let parsed = UInt64(str) {
            return parsed
        }
        throw VaultStorageError.decodingFailed("Corrupted local mutation revision counter.")
    }

    @discardableResult
    private nonisolated func bumpMutationRevision(_ db: Database) throws -> UInt64 {
        let next = try readMutationRevision(db) &+ 1
        try KVRecord(key: KVKey.localMutationRevision, value: Data(String(next).utf8)).save(db)
        return next
    }

    private nonisolated func readSends(_ db: Database) throws -> [SendResponse] {
        guard let rec = try KVRecord.fetchOne(db, key: KVKey.sends) else { return [] }
        do {
            return try codecs.decodeBitwarden([SendResponse].self, from: rec.value)
        } catch {
            throw VaultStorageError.decodingFailed(error.localizedDescription)
        }
    }

    private nonisolated func writeSends(_ sends: [SendResponse], db: Database) throws {
        let data = try encodeBitwarden(sends)
        try KVRecord(key: KVKey.sends, value: data).save(db)
    }

    private nonisolated func readKV<T: Decodable>(_ type: T.Type, key: String, db: Database) throws -> T? {
        guard let rec = try KVRecord.fetchOne(db, key: key) else { return nil }
        do {
            return try codecs.decodeKV(T.self, from: rec.value)
        } catch {
            throw VaultStorageError.decodingFailed(error.localizedDescription)
        }
    }

    private nonisolated func writeKV<T: Encodable>(_ value: T, key: String, db: Database) throws {
        let data: Data
        do {
            data = try codecs.encodeKV(value)
        } catch {
            throw VaultStorageError.encodingFailed(error.localizedDescription)
        }
        try KVRecord(key: key, value: data).save(db)
    }

    private nonisolated func readLocalState(_ db: Database) throws -> AccountLocalState {
        try readKV(AccountLocalState.self, key: KVKey.localState, db: db) ?? AccountLocalState()
    }

    private static func boundRecentUse(_ input: [String: Date]) -> [String: Date] {
        guard input.count > maxRecentUseCount else { return input }
        let sorted = input.sorted { $0.value > $1.value }.prefix(maxRecentUseCount)
        return Dictionary(uniqueKeysWithValues: sorted.map { ($0.key, $0.value) })
    }

    private nonisolated func encodeBitwarden<T: Encodable>(_ value: T) throws -> Data {
        do { return try codecs.encodeBitwarden(value) }
        catch { throw VaultStorageError.encodingFailed(error.localizedDescription) }
    }

    private nonisolated func encodeCipher(_ cipher: CipherResponse) throws -> Data {
        try encodeBitwarden(cipher)
    }

    private nonisolated func decodeCipher(_ data: Data) throws -> CipherResponse {
        do { return try codecs.decodeBitwarden(CipherResponse.self, from: data) }
        catch { throw VaultStorageError.decodingFailed(error.localizedDescription) }
    }

    private nonisolated func mapError<T>(_ body: () throws -> T) throws -> T {
        do { return try body() }
        catch let storageError as VaultStorageError { throw storageError }
        catch { throw VaultStorageError.queryFailed(error.localizedDescription) }
    }
}
