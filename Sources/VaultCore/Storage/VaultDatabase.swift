import Foundation
import GRDB
import VaultBase

/// Single-account shared App Group SQLite store built on GRDB `DatabaseQueue`.
///
/// Uses `PRAGMA journal_mode = DELETE` + `PRAGMA synchronous = FULL` (no `-shm` WAL mmap files)
/// and supports explicit `closeConnection()` on lock and iOS background entry to prevent `0xdead10cc`.
public actor VaultDatabase {
    public static let databaseFileName = "openvault-v9.sqlite3"
    public static let maxGeneratorHistoryCount = 100
    public static let maxRecentUseCount = 500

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
        if let existing = dbQueue {
            return existing
        }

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
        migrator.registerMigration("v9_initial_single_account") { db in
            try db.create(table: "account", ifNotExists: true) { t in
                t.column("id", .integer).primaryKey().check { $0 == 1 }
                t.column("user_id", .text).notNull()
                t.column("email", .text).notNull()
                t.column("name", .text)
                t.column("server_url", .text).notNull()
                t.column("identity_url", .text)
                t.column("api_url", .text)
                t.column("kdf_type", .integer).notNull()
                t.column("kdf_iterations", .integer).notNull()
                t.column("kdf_memory", .integer)
                t.column("kdf_parallelism", .integer)
                t.column("kdf_salt", .text)
                t.column("protected_user_key", .text).notNull()
                t.column("security_stamp", .text)
                t.column("biometric_enabled", .boolean).notNull().defaults(to: false)
                t.column("session_id", .text).notNull()
                t.column("session_status", .text).notNull().defaults(to: "active")
                t.column("created_at", .double).notNull()
                t.column("last_sync_date", .double)
                t.column("last_revision_date", .text)
            }

            try db.create(table: "preferences", ifNotExists: true) { t in
                t.column("id", .integer).primaryKey().check { $0 == 1 }
                t.column("policy_json", .blob).notNull()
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

            try db.create(table: "item_index", ifNotExists: true) { t in
                t.column("cipher_id", .text).primaryKey()
                t.column("kind_flags", .integer).notNull()
                t.column("sealed_blob", .blob).notNull()
                t.column("updated_at", .double).notNull()
            }
            try db.create(index: "idx_item_index_kind", on: "item_index", columns: ["kind_flags"], ifNotExists: true)

            try db.create(table: "local_state", ifNotExists: true) { t in
                t.column("id", .integer).primaryKey().check { $0 == 1 }
                t.column("equivalent_domains_json", .blob).notNull()
                t.column("recent_use_json", .blob).notNull()
                t.column("generator_history_json", .blob).notNull()
                t.column("ssh_identities_json", .blob).notNull()
            }

            try db.create(table: "headless_events", ifNotExists: true) { t in
                t.column("id", .text).primaryKey()
                t.column("created_at", .double).notNull()
                t.column("kind", .text).notNull()
                t.column("sealed_blob", .blob).notNull()
            }
            try db.create(index: "idx_headless_events_created", on: "headless_events", columns: ["created_at"], ifNotExists: true)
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

    private struct AccountRecord: Codable, FetchableRecord, PersistableRecord {
        static let databaseTableName = "account"
        var id: Int = 1
        var user_id: String
        var email: String
        var name: String?
        var server_url: String
        var identity_url: String?
        var api_url: String?
        var kdf_type: Int
        var kdf_iterations: Int
        var kdf_memory: Int?
        var kdf_parallelism: Int?
        var kdf_salt: String?
        var protected_user_key: String
        var security_stamp: String?
        var biometric_enabled: Bool
        var session_id: String
        var session_status: String
        var created_at: Double
        var last_sync_date: Double?
        var last_revision_date: String?

        init(from account: StoredAccount) {
            self.user_id = account.id
            self.email = account.email
            self.name = account.name
            self.server_url = account.serverURL
            self.identity_url = account.identityURL
            self.api_url = account.apiURL
            self.kdf_type = account.kdfConfig.kdfType
            self.kdf_iterations = account.kdfConfig.iterations
            self.kdf_memory = account.kdfConfig.memoryMiB
            self.kdf_parallelism = account.kdfConfig.parallelism
            self.kdf_salt = account.kdfSalt
            self.protected_user_key = account.protectedUserKey
            self.security_stamp = account.securityStamp
            self.biometric_enabled = account.biometricUnlockEnabled
            self.session_id = account.sessionID.uuidString
            self.session_status = account.sessionStatus.rawValue
            self.created_at = account.createdAt.timeIntervalSince1970
            self.last_sync_date = account.lastSyncDate?.timeIntervalSince1970
            self.last_revision_date = account.lastRevisionDate
        }

        func toDomain() -> StoredAccount {
            let kdf = KdfParameters.fromWire(
                kdf: kdf_type,
                iterations: kdf_iterations,
                memory: kdf_memory,
                parallelism: kdf_parallelism
            ) ?? .pbkdf2(iterations: kdf_iterations)
            return StoredAccount(
                id: user_id,
                email: email,
                name: name,
                serverURL: server_url,
                identityURL: identity_url,
                apiURL: api_url,
                kdfConfig: kdf,
                kdfSalt: kdf_salt,
                protectedUserKey: protected_user_key,
                securityStamp: security_stamp,
                biometricUnlockEnabled: biometric_enabled,
                sessionID: UUID(uuidString: session_id) ?? UUID(),
                sessionStatus: AccountSessionStatus(rawValue: session_status) ?? .active,
                createdAt: Date(timeIntervalSince1970: created_at),
                lastSyncDate: last_sync_date.map(Date.init(timeIntervalSince1970:)),
                lastRevisionDate: last_revision_date
            )
        }
    }

    private struct PreferencesRecord: Codable, FetchableRecord, PersistableRecord {
        static let databaseTableName = "preferences"
        var id: Int = 1
        var policy_json: Data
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
    }

    private struct ItemIndexRecord: Codable, FetchableRecord, PersistableRecord {
        static let databaseTableName = "item_index"
        var cipher_id: String
        var kind_flags: Int
        var sealed_blob: Data
        var updated_at: Double

        init(from row: SealedItemIndexRow) {
            self.cipher_id = row.cipherID
            self.kind_flags = row.kindFlags
            self.sealed_blob = row.sealedBlob
            self.updated_at = row.updatedAt.timeIntervalSince1970
        }

        func toDomain() -> SealedItemIndexRow {
            SealedItemIndexRow(
                cipherID: cipher_id,
                kindFlags: kind_flags,
                sealedBlob: sealed_blob,
                updatedAt: Date(timeIntervalSince1970: updated_at)
            )
        }
    }

    private struct LocalStateRecord: Codable, FetchableRecord, PersistableRecord {
        static let databaseTableName = "local_state"
        var id: Int = 1
        var equivalent_domains_json: Data
        var recent_use_json: Data
        var generator_history_json: Data
        var ssh_identities_json: Data
    }

    private struct HeadlessEventRecord: Codable, FetchableRecord, PersistableRecord {
        static let databaseTableName = "headless_events"
        var id: String
        var created_at: Double
        var kind: String
        var sealed_blob: Data

        init(from row: HeadlessEventRow) {
            self.id = row.id
            self.created_at = row.createdAt.timeIntervalSince1970
            self.kind = row.kind
            self.sealed_blob = row.sealedBlob
        }

        func toDomain() -> HeadlessEventRow {
            HeadlessEventRow(
                id: id,
                createdAt: Date(timeIntervalSince1970: created_at),
                kind: kind,
                sealedBlob: sealed_blob
            )
        }
    }

    // MARK: - Account Operations

    public func loadAccount() throws -> StoredAccount? {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                try AccountRecord.fetchOne(db, key: 1)?.toDomain()
            }
        }
    }

    public func saveAccount(_ account: StoredAccount) throws {
        let queue = try openQueue()
        try mapError {
            try queue.write { db in
                try AccountRecord(from: account).save(db)
            }
        }
    }

    @discardableResult
    public func mutateAccount(_ transform: @Sendable (inout StoredAccount) -> Void) throws -> StoredAccount? {
        let queue = try openQueue()
        return try mapError {
            try queue.write { db in
                guard var account = try AccountRecord.fetchOne(db, key: 1)?.toDomain() else {
                    return nil
                }
                transform(&account)
                try AccountRecord(from: account).save(db)
                return account
            }
        }
    }

    /// Wipes the signed-in account and all vault/index/local/headless rows atomically.
    public func clearAccountAndVault() throws {
        let queue = try openQueue()
        try mapError {
            try queue.write { db in
                try AccountRecord.deleteAll(db)
                try CipherRecord.deleteAll(db)
                try FolderRecord.deleteAll(db)
                try ItemIndexRecord.deleteAll(db)
                try LocalStateRecord.deleteAll(db)
                try HeadlessEventRecord.deleteAll(db)
            }
        }
    }

    // MARK: - Preferences

    public func loadPolicy() throws -> CorePolicySnapshot {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                guard let rec = try PreferencesRecord.fetchOne(db, key: 1) else {
                    return CorePolicySnapshot()
                }
                return (try? JSONDecoder().decode(CorePolicySnapshot.self, from: rec.policy_json)) ?? CorePolicySnapshot()
            }
        }
    }

    public func savePolicy(_ policy: CorePolicySnapshot) throws {
        let data = try encodeJSON(policy)
        let queue = try openQueue()
        try mapError {
            try queue.write { db in
                try PreferencesRecord(id: 1, policy_json: data).save(db)
            }
        }
    }

    // MARK: - Ciphers, Folders & Atomic Item Index

    public func allCiphers() throws -> [CipherResponse] {
        let queue = try openQueue()
        let records = try mapError {
            try queue.read { db in try CipherRecord.fetchAll(db) }
        }
        return try records.map { try decodeCipher($0.enc_json) }
    }

    public func ciphers(ofType type: CipherType) throws -> [CipherResponse] {
        let queue = try openQueue()
        let records = try mapError {
            try queue.read { db in
                try CipherRecord.filter(Column("type") == type.rawValue).fetchAll(db)
            }
        }
        return try records.map { try decodeCipher($0.enc_json) }
    }

    public func cipher(id: String) throws -> CipherResponse? {
        let queue = try openQueue()
        let record = try mapError {
            try queue.read { db in try CipherRecord.fetchOne(db, key: id) }
        }
        return try record.map { try decodeCipher($0.enc_json) }
    }

    public func allFolders() throws -> [FolderResponse] {
        let queue = try openQueue()
        let records = try mapError {
            try queue.read { db in try FolderRecord.fetchAll(db) }
        }
        return records.compactMap { rec in
            guard let encName = try? EncString(parsing: rec.enc_name) else { return nil }
            let revDate = rec.revision.flatMap(BitwardenJSON.parseISO8601Date) ?? .distantPast
            return FolderResponse(id: rec.id, name: encName, revisionDate: revDate)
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
                // Clear folder_id on ciphers previously belonging to this folder.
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

    /// Atomically commits a single cipher and its sealed `VaultItemIndex` row.
    public func upsertCipher(_ cipher: CipherResponse, indexRow: SealedItemIndexRow?) throws {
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
                if let indexRow {
                    try ItemIndexRecord(from: indexRow).save(db)
                } else {
                    try ItemIndexRecord.deleteOne(db, key: cipher.id)
                }
            }
        }
    }

    /// Atomically deletes a cipher, its `item_index` row, and its `recentUse` timestamp.
    public func deleteCipher(id: String) throws {
        let queue = try openQueue()
        try mapError {
            try queue.write { db in
                try CipherRecord.deleteOne(db, key: id)
                try ItemIndexRecord.deleteOne(db, key: id)
                var state = try self.readLocalState(db)
                if state.recentUse.removeValue(forKey: id) != nil {
                    try self.writeLocalState(state, db: db)
                }
            }
        }
    }

    /// Atomically replaces the entire vault cache, sealed item index, sync cursor, and equivalent domains.
    /// Prunes stale cipher IDs from `recentUse` in the same transaction.
    public func saveVaultSync(
        ciphers: [CipherResponse],
        folders: [FolderResponse],
        indexRows: [SealedItemIndexRow],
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

                try ItemIndexRecord.deleteAll(db)
                for row in indexRows {
                    try ItemIndexRecord(from: row).insert(db)
                }

                if var accountRec = try AccountRecord.fetchOne(db, key: 1) {
                    accountRec.last_sync_date = syncState.lastSyncDate?.timeIntervalSince1970
                    accountRec.last_revision_date = syncState.lastRevisionDate
                    try accountRec.save(db)
                }

                var state = try self.readLocalState(db)
                state.equivalentDomains = equivalentDomains
                state.recentUse = Self.boundRecentUse(state.recentUse.filter { liveIDs.contains($0.key) })
                try self.writeLocalState(state, db: db)
            }
        }
    }

    public func replaceItemIndex(_ rows: [SealedItemIndexRow]) throws {
        let queue = try openQueue()
        try mapError {
            try queue.write { db in
                try ItemIndexRecord.deleteAll(db)
                for row in rows {
                    try ItemIndexRecord(from: row).insert(db)
                }
            }
        }
    }

    public func itemIndexRows(matchingKindMask mask: Int? = nil) throws -> [SealedItemIndexRow] {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                let records: [ItemIndexRecord]
                if let mask {
                    records = try ItemIndexRecord.fetchAll(
                        db,
                        sql: "SELECT * FROM item_index WHERE (kind_flags & ?) != 0",
                        arguments: [mask]
                    )
                } else {
                    records = try ItemIndexRecord.fetchAll(db)
                }
                return records.map { $0.toDomain() }
            }
        }
    }

    public func itemIndexRow(cipherID: String) throws -> SealedItemIndexRow? {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                try ItemIndexRecord.fetchOne(db, key: cipherID)?.toDomain()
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
                try self.writeLocalState(state, db: db)
                return state
            }
        }
    }

    // MARK: - Minimal Headless Safari Event Queue

    public func enqueueHeadlessEvent(_ row: HeadlessEventRow) throws {
        let queue = try openQueue()
        try mapError {
            try queue.write { db in
                try HeadlessEventRecord(from: row).save(db)
            }
        }
    }

    public func pendingHeadlessEvents() throws -> [HeadlessEventRow] {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                try HeadlessEventRecord
                    .order(Column("created_at").asc)
                    .fetchAll(db)
                    .map { $0.toDomain() }
            }
        }
    }

    public func pendingHeadlessEventCount() throws -> Int {
        let queue = try openQueue()
        return try mapError {
            try queue.read { db in
                try HeadlessEventRecord.fetchCount(db)
            }
        }
    }

    public func deleteHeadlessEvents(ids: [String]) throws {
        guard !ids.isEmpty else { return }
        let queue = try openQueue()
        try mapError {
            try queue.write { db in
                _ = try HeadlessEventRecord.deleteAll(db, keys: ids)
            }
        }
    }

    // MARK: - Helpers

    private nonisolated func readLocalState(_ db: Database) throws -> AccountLocalState {
        guard let rec = try LocalStateRecord.fetchOne(db, key: 1) else {
            return AccountLocalState()
        }
        let decoder = JSONDecoder()
        let eq = (try? decoder.decode([[String]].self, from: rec.equivalent_domains_json)) ?? []
        let recent = (try? decoder.decode([String: Date].self, from: rec.recent_use_json)) ?? [:]
        let hist = (try? decoder.decode([EncryptedGeneratorHistoryItem].self, from: rec.generator_history_json)) ?? []
        let ssh = (try? decoder.decode([SSHPublicIdentityRecord].self, from: rec.ssh_identities_json)) ?? []
        return AccountLocalState(
            equivalentDomains: eq,
            recentUse: recent,
            generatorHistory: hist,
            sshPublicIdentities: ssh
        )
    }

    private nonisolated func writeLocalState(_ state: AccountLocalState, db: Database) throws {
        let encoder = JSONEncoder()
        let rec = LocalStateRecord(
            id: 1,
            equivalent_domains_json: try encoder.encode(state.equivalentDomains),
            recent_use_json: try encoder.encode(state.recentUse),
            generator_history_json: try encoder.encode(state.generatorHistory),
            ssh_identities_json: try encoder.encode(state.sshPublicIdentities)
        )
        try rec.save(db)
    }

    private static func boundRecentUse(_ input: [String: Date]) -> [String: Date] {
        guard input.count > maxRecentUseCount else { return input }
        let sorted = input.sorted { $0.value > $1.value }.prefix(maxRecentUseCount)
        return Dictionary(uniqueKeysWithValues: sorted.map { ($0.key, $0.value) })
    }

    private nonisolated func encodeCipher(_ cipher: CipherResponse) throws -> Data {
        do {
            return try BitwardenJSON.encoder().encode(cipher)
        } catch {
            throw VaultStorageError.encodingFailed(error.localizedDescription)
        }
    }

    private nonisolated func decodeCipher(_ data: Data) throws -> CipherResponse {
        do {
            return try BitwardenJSON.decoder().decode(CipherResponse.self, from: data)
        } catch {
            throw VaultStorageError.decodingFailed(error.localizedDescription)
        }
    }

    private nonisolated func encodeJSON<T: Encodable>(_ value: T) throws -> Data {
        do {
            return try JSONEncoder().encode(value)
        } catch {
            throw VaultStorageError.encodingFailed(error.localizedDescription)
        }
    }

    private nonisolated func mapError<T>(_ body: () throws -> T) throws -> T {
        do {
            return try body()
        } catch let storageError as VaultStorageError {
            throw storageError
        } catch {
            throw VaultStorageError.queryFailed(error.localizedDescription)
        }
    }
}
