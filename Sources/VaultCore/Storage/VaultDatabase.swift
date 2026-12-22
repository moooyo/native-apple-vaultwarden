import Foundation
import GRDB
import VaultBase

/// Minimal 3-table (`kv`, `ciphers`, `folders`) single-account App Group SQLite store on GRDB.
///
/// Uses `PRAGMA journal_mode = DELETE` + `PRAGMA synchronous = FULL` and explicit `closeConnection()`
/// on lock and iOS background entry to prevent `0xdead10cc`.
public actor VaultDatabase {
    public static let databaseFileName = "openvault.sqlite3"
    public static let maxGeneratorHistoryCount = 100
    public static let maxRecentUseCount = 500

    private enum KVKey {
        static let account = "account"
        static let policy = "policy"
        static let localState = "local_state"
        static let localMutationRevision = "local_rev"
        static let sends = "sends"
        static let recentServers = "recent_servers"
    }

    public nonisolated let databaseURL: URL
    private let ioQueue: DispatchSerialQueue
    public nonisolated var unownedExecutor: UnownedSerialExecutor { ioQueue.asUnownedSerialExecutor() }

    private var dbQueue: DatabaseQueue?
    private var didVerifySchema = false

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

    private func openQueue() throws -> DatabaseQueue {
        if let existing = dbQueue { return existing }

        let fileExists = FileManager.default.fileExists(atPath: databaseURL.path)
        if !fileExists {
            didVerifySchema = false
            let directory = databaseURL.deletingLastPathComponent()
            do {
                try FileManager.default.createDirectory(
                    at: directory,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
                // Pre-create with 0600 permissions before SQLite opens it so there is no umask window.
                _ = FileManager.default.createFile(
                    atPath: databaseURL.path,
                    contents: nil,
                    attributes: [.posixPermissions: 0o600]
                )
            } catch {
                throw VaultStorageError.directoryCreationFailed(error.localizedDescription)
            }
        }

        var config = Configuration()
        config.busyMode = .timeout(5.0)
        config.prepareDatabase { db in
            try db.execute(sql: "PRAGMA synchronous = FULL")
        }

        let queue: DatabaseQueue
        do {
            queue = try DatabaseQueue(path: databaseURL.path, configuration: config)
            if !didVerifySchema {
                let alreadyInitialized = try fileExists && Self.isSchemaInitialized(in: queue)
                if !alreadyInitialized {
                    try Self.ensureSchema(in: queue)
                    try queue.writeWithoutTransaction { db in
                        try db.execute(sql: "PRAGMA journal_mode = DELETE")
                    }
                    Self.hardenDatabaseFile(at: databaseURL)
                }
                didVerifySchema = true
            }
        } catch {
            throw VaultStorageError.databaseOpenFailed(error.localizedDescription)
        }

        self.dbQueue = queue
        return queue
    }

    /// Lightweight read-only check so cold AutoFill opens and post-lock reopens on an already-initialized
    /// database avoid taking an exclusive SQLite write lock (`CREATE TABLE` / `PRAGMA journal_mode`).
    private static func isSchemaInitialized(in queue: DatabaseQueue) throws -> Bool {
        try queue.read { db in
            let mode = try String.fetchOne(db, sql: "PRAGMA journal_mode")?.lowercased()
            guard mode == "delete" else { return false }
            let tableCount = try Int.fetchOne(
                db,
                sql: "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('kv', 'ciphers', 'folders')"
            ) ?? 0
            guard tableCount == 3 else { return false }
            let indexCount = try Int.fetchOne(
                db,
                sql: "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_ciphers_type'"
            ) ?? 0
            return indexCount == 1
        }
    }

    private static func ensureSchema(in queue: DatabaseQueue) throws {
        try queue.write { db in
            try db.create(table: "kv", ifNotExists: true) { t in
                t.column("key", .text).primaryKey()
                t.column("value", .blob).notNull()
            }

            try db.create(table: "ciphers", ifNotExists: true) { t in
                t.column("id", .text).primaryKey()
                t.column("type", .integer).notNull()
                t.column("enc_json", .blob).notNull()
            }
            try db.create(index: "idx_ciphers_type", on: "ciphers", columns: ["type"], ifNotExists: true)

            try db.create(table: "folders", ifNotExists: true) { t in
                t.column("id", .text).primaryKey()
                t.column("revision", .text)
                t.column("enc_name", .text).notNull()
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

    private struct CipherRecord: Codable, FetchableRecord, PersistableRecord {
        static let databaseTableName = "ciphers"
        var id: String
        var type: Int
        var enc_json: Data
    }

    private struct FolderRecord: Codable, FetchableRecord, PersistableRecord {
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
            try queue.read { db in self.readMutationRevision(db) }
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
        }
    }

    // MARK: - Recent Servers (Persisted Across Sign-Out)

    public func recentServers() throws -> [RecentServerRecord] {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                (try? self.readKV([RecentServerRecord].self, key: KVKey.recentServers, db: db)) ?? []
            }
        }
    }

    @discardableResult
    public func recordRecentServer(url rawURL: String, now: Date = Date()) throws -> [RecentServerRecord] {
        let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !trimmed.isEmpty else { return try recentServers() }
        let normalizedURL = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        let host: String = {
            if let comps = URLComponents(string: normalizedURL), let h = comps.host, !h.isEmpty {
                if let port = comps.port { return "\(h):\(port)" }
                return h
            }
            return trimmed
                .replacingOccurrences(of: "https://", with: "")
                .replacingOccurrences(of: "http://", with: "")
        }()
        let queue = try openQueue()
        return try mapError {
            try queue.write { db in
                var list = (try? self.readKV([RecentServerRecord].self, key: KVKey.recentServers, db: db)) ?? []
                list.removeAll { $0.url.caseInsensitiveCompare(normalizedURL) == .orderedSame || $0.host.caseInsensitiveCompare(host) == .orderedSame }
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
            try queue.read { db in
                guard let rec = try KVRecord.fetchOne(db, key: KVKey.sends) else { return [] }
                return (try? BitwardenJSON.localDecoder().decode([SendResponse].self, from: rec.value)) ?? []
            }
        }
    }

    public func saveSends(_ sends: [SendResponse]) throws {
        let data = try BitwardenJSON.encoder().encode(sends)
        let queue = try openQueue()
        try mapError {
            try queue.write { db in
                try KVRecord(key: KVKey.sends, value: data).save(db)
                try self.bumpMutationRevision(db)
            }
        }
    }

    public func upsertSend(_ send: SendResponse) throws {
        let queue = try openQueue()
        try mapError {
            try queue.write { db in
                var current: [SendResponse] = []
                if let rec = try KVRecord.fetchOne(db, key: KVKey.sends) {
                    current = (try? BitwardenJSON.localDecoder().decode([SendResponse].self, from: rec.value)) ?? []
                }
                current.removeAll { $0.id == send.id }
                current.append(send)
                let data = try BitwardenJSON.encoder().encode(current)
                try KVRecord(key: KVKey.sends, value: data).save(db)
                try self.bumpMutationRevision(db)
            }
        }
    }

    public func deleteSend(id: String) throws {
        let queue = try openQueue()
        try mapError {
            try queue.write { db in
                guard let rec = try KVRecord.fetchOne(db, key: KVKey.sends) else { return }
                var current = (try? BitwardenJSON.localDecoder().decode([SendResponse].self, from: rec.value)) ?? []
                current.removeAll { $0.id == id }
                let data = try BitwardenJSON.encoder().encode(current)
                try KVRecord(key: KVKey.sends, value: data).save(db)
                try self.bumpMutationRevision(db)
            }
        }
    }

    public func loadPolicy() throws -> CorePolicySnapshot {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                (try? self.readKV(CorePolicySnapshot.self, key: KVKey.policy, db: db)) ?? CorePolicySnapshot()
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
                let decoder = BitwardenJSON.localDecoder()
                return try CipherRecord.fetchAll(db).map { try self.decodeCipher($0.enc_json, using: decoder) }
            }
        }
    }

    public func ciphers(ofType type: CipherType) throws -> [CipherResponse] {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                let decoder = BitwardenJSON.localDecoder()
                return try CipherRecord
                    .filter(Column("type") == type.rawValue)
                    .fetchAll(db)
                    .map { try self.decodeCipher($0.enc_json, using: decoder) }
            }
        }
    }

    /// Streams ciphers of a given type one row at a time via a SQLite cursor inside per-row
    /// `autoreleasepool` scopes, avoiding peak memory spikes from holding all raw JSON blobs
    /// and decoded `CipherResponse` models simultaneously (critical in iOS AutoFill extensions).
    public func mapCiphers<T: Sendable>(
        ofType type: CipherType,
        _ transform: @Sendable (CipherResponse) throws -> T?
    ) throws -> [T] {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                let decoder = BitwardenJSON.localDecoder()
                let cursor = try CipherRecord
                    .filter(Column("type") == type.rawValue)
                    .fetchCursor(db)
                var results: [T] = []
                while let record = try cursor.next() {
                    let mapped: T? = try autoreleasepool {
                        let cipher = try self.decodeCipher(record.enc_json, using: decoder)
                        return try transform(cipher)
                    }
                    if let mapped {
                        results.append(mapped)
                    }
                }
                return results
            }
        }
    }

    public func ciphers(ids: [String]) throws -> [CipherResponse] {
        guard !ids.isEmpty else { return [] }
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                let decoder = BitwardenJSON.localDecoder()
                return try CipherRecord
                    .filter(ids.contains(Column("id")))
                    .fetchAll(db)
                    .map { try self.decodeCipher($0.enc_json, using: decoder) }
            }
        }
    }

    public func cipher(id: String) throws -> CipherResponse? {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                guard let rec = try CipherRecord.fetchOne(db, key: id) else { return nil }
                return try self.decodeCipher(rec.enc_json, using: BitwardenJSON.localDecoder())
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

    public func upsertFolder(_ folder: FolderResponse) throws {
        let queue = try openQueue()
        try mapError {
            try queue.write { db in
                try FolderRecord(
                    id: folder.id,
                    revision: BitwardenJSON.formatISO8601Date(folder.revisionDate),
                    enc_name: folder.name.stringValue
                ).save(db)
                try self.bumpMutationRevision(db)
            }
        }
    }

    public func deleteFolder(id: String) throws {
        let queue = try openQueue()
        try mapError {
            try queue.write { db in
                try FolderRecord.deleteOne(db, key: id)
                let decoder = BitwardenJSON.localDecoder()
                let encoder = BitwardenJSON.encoder()
                var updatedRecords: [CipherRecord] = []
                let cursor = try CipherRecord.fetchCursor(db)
                while var rec = try cursor.next() {
                    var cipher = try self.decodeCipher(rec.enc_json, using: decoder)
                    guard cipher.folderId == id else { continue }
                    cipher.folderId = nil
                    rec.enc_json = try self.encodeCipher(cipher, using: encoder)
                    updatedRecords.append(rec)
                }
                for rec in updatedRecords {
                    try rec.save(db)
                }
                try self.bumpMutationRevision(db)
            }
        }
    }

    @discardableResult
    public func upsertCipher(_ cipher: CipherResponse) throws -> UInt64 {
        let encJSON = try encodeCipher(cipher, using: BitwardenJSON.encoder())
        let queue = try openQueue()
        return try mapError {
            try queue.write { db in
                try CipherRecord(
                    id: cipher.id,
                    type: cipher.type.rawValue,
                    enc_json: encJSON
                ).save(db)
                return try self.bumpMutationRevision(db)
            }
        }
    }

    @discardableResult
    public func deleteCipher(id: String) throws -> UInt64 {
        let queue = try openQueue()
        return try mapError {
            try queue.write { db in
                try CipherRecord.deleteOne(db, key: id)
                var state = try self.readLocalState(db)
                if state.recentUse.removeValue(forKey: id) != nil {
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
        let encoder = BitwardenJSON.encoder()
        let encodedCiphers: [CipherRecord] = try ciphers.map { cipher in
            CipherRecord(
                id: cipher.id,
                type: cipher.type.rawValue,
                enc_json: try encodeCipher(cipher, using: encoder)
            )
        }
        let encodedFolders: [FolderRecord] = folders.map { folder in
            FolderRecord(
                id: folder.id,
                revision: BitwardenJSON.formatISO8601Date(folder.revisionDate),
                enc_name: folder.name.stringValue
            )
        }
        let encodedSends: Data? = try sends.map { try encoder.encode($0) }
        let liveIDs = Set(encodedCiphers.map(\.id))
        let liveFolderIDs = Set(encodedFolders.map(\.id))
        let queue = try openQueue()
        return try mapError {
            try queue.write { db in
                // Diff-based cipher persistence: only write rows that were added/modified
                // and delete rows that were removed, avoiding full-table rewrites & index rebuilds.
                var existingCiphers: [String: CipherRecord] = [:]
                let cipherCursor = try CipherRecord.fetchCursor(db)
                while let row = try cipherCursor.next() {
                    existingCiphers[row.id] = row
                }
                let staleCipherIDs = existingCiphers.keys.filter { !liveIDs.contains($0) }
                if !staleCipherIDs.isEmpty {
                    try CipherRecord.deleteAll(db, keys: staleCipherIDs)
                }
                for rec in encodedCiphers {
                    if let old = existingCiphers[rec.id],
                       old.type == rec.type,
                       old.enc_json == rec.enc_json {
                        continue
                    }
                    try rec.save(db)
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
                    if let old = existingFolders[rec.id],
                       old.revision == rec.revision,
                       old.enc_name == rec.enc_name {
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

    private nonisolated func readMutationRevision(_ db: Database) -> UInt64 {
        (try? readKV(UInt64.self, key: KVKey.localMutationRevision, db: db)) ?? 0
    }

    @discardableResult
    private nonisolated func bumpMutationRevision(_ db: Database) throws -> UInt64 {
        let next = readMutationRevision(db) &+ 1
        try writeKV(next, key: KVKey.localMutationRevision, db: db)
        return next
    }

    private nonisolated func readKV<T: Decodable>(_ type: T.Type, key: String, db: Database) throws -> T? {
        guard let rec = try KVRecord.fetchOne(db, key: key) else { return nil }
        do {
            return try JSONDecoder().decode(T.self, from: rec.value)
        } catch {
            throw VaultStorageError.decodingFailed(error.localizedDescription)
        }
    }

    private nonisolated func writeKV<T: Encodable>(_ value: T, key: String, db: Database) throws {
        let data: Data
        do {
            data = try JSONEncoder().encode(value)
        } catch {
            throw VaultStorageError.encodingFailed(error.localizedDescription)
        }
        try KVRecord(key: key, value: data).save(db)
    }

    private nonisolated func readLocalState(_ db: Database) throws -> AccountLocalState {
        (try? readKV(AccountLocalState.self, key: KVKey.localState, db: db)) ?? AccountLocalState()
    }

    private static func boundRecentUse(_ input: [String: Date]) -> [String: Date] {
        guard input.count > maxRecentUseCount else { return input }
        let sorted = input.sorted { $0.value > $1.value }.prefix(maxRecentUseCount)
        return Dictionary(uniqueKeysWithValues: sorted.map { ($0.key, $0.value) })
    }

    private nonisolated func encodeCipher(_ cipher: CipherResponse, using encoder: JSONEncoder) throws -> Data {
        do { return try encoder.encode(cipher) }
        catch { throw VaultStorageError.encodingFailed(error.localizedDescription) }
    }

    private nonisolated func decodeCipher(_ data: Data, using decoder: JSONDecoder) throws -> CipherResponse {
        do { return try decoder.decode(CipherResponse.self, from: data) }
        catch { throw VaultStorageError.decodingFailed(error.localizedDescription) }
    }

    private nonisolated func mapError<T>(_ body: () throws -> T) throws -> T {
        do { return try body() }
        catch let storageError as VaultStorageError { throw storageError }
        catch { throw VaultStorageError.queryFailed(error.localizedDescription) }
    }
}
