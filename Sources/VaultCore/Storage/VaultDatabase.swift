import Foundation
import GRDB
import VaultBase

/// Minimal 3-table (`kv`, `ciphers`, `folders`) single-account App Group SQLite store on GRDB.
///
/// Uses `PRAGMA journal_mode = DELETE` + `PRAGMA synchronous = FULL` and explicit `closeConnection()`
/// on lock and iOS background entry to prevent `0xdead10cc`.
public actor VaultDatabase {
    public static let databaseFileName = "openvault-v10.sqlite3"
    public static let maxGeneratorHistoryCount = 100
    public static let maxRecentUseCount = 500

    private enum KVKey {
        static let account = "account"
        static let policy = "policy"
        static let localState = "local_state"
    }

    public nonisolated let databaseURL: URL
    private let ioQueue: DispatchSerialQueue
    public nonisolated var unownedExecutor: UnownedSerialExecutor { ioQueue.asUnownedSerialExecutor() }

    private var dbQueue: DatabaseQueue?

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

        var config = Configuration()
        config.busyMode = .timeout(5.0)
        config.prepareDatabase { db in
            try db.execute(sql: "PRAGMA synchronous = FULL")
        }

        let queue: DatabaseQueue
        do {
            queue = try DatabaseQueue(path: databaseURL.path, configuration: config)
            try Self.migrator.migrate(queue)
            try queue.writeWithoutTransaction { db in
                try db.execute(sql: "PRAGMA journal_mode = DELETE")
            }
        } catch {
            throw VaultStorageError.databaseOpenFailed(error.localizedDescription)
        }

        Self.hardenDatabaseFile(at: databaseURL)
        self.dbQueue = queue
        return queue
    }

    private static var migrator: DatabaseMigrator {
        var migrator = DatabaseMigrator()
        migrator.registerMigration("v10_three_table_schema") { db in
            try db.create(table: "kv", ifNotExists: true) { t in
                t.column("key", .text).primaryKey()
                t.column("value", .blob).notNull()
            }

            try db.create(table: "ciphers", ifNotExists: true) { t in
                t.column("id", .text).primaryKey()
                t.column("type", .integer).notNull()
                t.column("folder_id", .text)
                t.column("enc_json", .blob).notNull()
            }
            try db.create(index: "idx_ciphers_type", on: "ciphers", columns: ["type"], ifNotExists: true)
            try db.create(index: "idx_ciphers_folder", on: "ciphers", columns: ["folder_id"], ifNotExists: true)

            try db.create(table: "folders", ifNotExists: true) { t in
                t.column("id", .text).primaryKey()
                t.column("revision", .text)
                t.column("enc_name", .text).notNull()
            }
        }
        return migrator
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
        var folder_id: String?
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
                try CipherRecord.deleteAll(db)
                try FolderRecord.deleteAll(db)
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

    public func upsertFolder(_ folder: FolderResponse) throws {
        let queue = try openQueue()
        try mapError {
            try queue.write { db in
                try FolderRecord(
                    id: folder.id,
                    revision: BitwardenJSON.formatISO8601Date(folder.revisionDate),
                    enc_name: folder.name.stringValue
                ).save(db)
            }
        }
    }

    public func deleteFolder(id: String) throws {
        let queue = try openQueue()
        try mapError {
            try queue.write { db in
                try FolderRecord.deleteOne(db, key: id)
                let affected = try CipherRecord.filter(Column("folder_id") == id).fetchAll(db)
                for var rec in affected {
                    var cipher = try self.decodeCipher(rec.enc_json)
                    cipher.folderId = nil
                    rec.folder_id = nil
                    rec.enc_json = try self.encodeCipher(cipher)
                    try rec.save(db)
                }
            }
        }
    }

    public func upsertCipher(_ cipher: CipherResponse) throws {
        let encJSON = try encodeCipher(cipher)
        let queue = try openQueue()
        try mapError {
            try queue.write { db in
                try CipherRecord(
                    id: cipher.id,
                    type: cipher.type.rawValue,
                    folder_id: cipher.folderId,
                    enc_json: encJSON
                ).save(db)
            }
        }
    }

    public func deleteCipher(id: String) throws {
        let queue = try openQueue()
        try mapError {
            try queue.write { db in
                try CipherRecord.deleteOne(db, key: id)
                var state = try self.readLocalState(db)
                if state.recentUse.removeValue(forKey: id) != nil {
                    try self.writeKV(state, key: KVKey.localState, db: db)
                }
            }
        }
    }

    public func saveVaultSync(
        ciphers: [CipherResponse],
        folders: [FolderResponse],
        equivalentDomains: [[String]],
        syncState: VaultSyncState
    ) throws {
        let encodedCiphers: [CipherRecord] = try ciphers.map { cipher in
            CipherRecord(
                id: cipher.id,
                type: cipher.type.rawValue,
                folder_id: cipher.folderId,
                enc_json: try encodeCipher(cipher)
            )
        }
        let liveIDs = Set(ciphers.map(\.id))
        let queue = try openQueue()
        try mapError {
            try queue.write { db in
                try CipherRecord.deleteAll(db)
                for rec in encodedCiphers { try rec.insert(db) }

                try FolderRecord.deleteAll(db)
                for folder in folders {
                    try FolderRecord(
                        id: folder.id,
                        revision: BitwardenJSON.formatISO8601Date(folder.revisionDate),
                        enc_name: folder.name.stringValue
                    ).insert(db)
                }

                if var account = try self.readKV(StoredAccount.self, key: KVKey.account, db: db) {
                    account.lastSyncDate = syncState.lastSyncDate
                    account.lastRevisionDate = syncState.lastRevisionDate
                    try self.writeKV(account, key: KVKey.account, db: db)
                }

                var state = try self.readLocalState(db)
                state.equivalentDomains = equivalentDomains
                state.recentUse = Self.boundRecentUse(state.recentUse.filter { liveIDs.contains($0.key) })
                try self.writeKV(state, key: KVKey.localState, db: db)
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

    private nonisolated func encodeCipher(_ cipher: CipherResponse) throws -> Data {
        do { return try BitwardenJSON.encoder().encode(cipher) }
        catch { throw VaultStorageError.encodingFailed(error.localizedDescription) }
    }

    private nonisolated func decodeCipher(_ data: Data) throws -> CipherResponse {
        do { return try BitwardenJSON.decoder().decode(CipherResponse.self, from: data) }
        catch { throw VaultStorageError.decodingFailed(error.localizedDescription) }
    }

    private nonisolated func mapError<T>(_ body: () throws -> T) throws -> T {
        do { return try body() }
        catch let storageError as VaultStorageError { throw storageError }
        catch { throw VaultStorageError.queryFailed(error.localizedDescription) }
    }
}
