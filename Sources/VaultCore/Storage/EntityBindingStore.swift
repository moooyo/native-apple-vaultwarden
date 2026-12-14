import Foundation
import VaultPrimitives

struct LocalEntityID: RawRepresentable, Sendable, Hashable { let rawValue: String }
struct RemoteEntityID: RawRepresentable, Sendable, Hashable { let rawValue: String }

/// Carry both kind and namespace as types until the DTO boundary. The
/// account travels with the key so resolution cannot borrow a sibling's map.
protocol EntityKind: Sendable { static var type: OutboxEntityType { get } }
enum ItemKind: EntityKind { static let type = OutboxEntityType.cipher }
enum FolderKind: EntityKind { static let type = OutboxEntityType.folder }
enum SendKind: EntityKind { static let type = OutboxEntityType.send }

struct EntityKey<Kind: EntityKind, Namespace: Sendable & Hashable>: Sendable, Hashable {
    let account: LocalAccountID
    let id: Namespace
}

typealias LocalItemKey = EntityKey<ItemKind, LocalEntityID>
typealias RemoteItemKey = EntityKey<ItemKind, RemoteEntityID>

extension EntityKey where Namespace == LocalEntityID {
    init(_ id: String, accountID: String) {
        self.init(account: LocalAccountID(rawValue: accountID), id: LocalEntityID(rawValue: id))
    }
}

/// Remote-origin records use their original ID as an implicit identity mapping.
/// Local creates get a single, immutable edge, never a chain of replacements.
struct IncomingEntityMap: Sendable, Equatable {
    var ciphers: [String: String] = [:]
    var folders: [String: String] = [:]
    var reservedCiphers: Set<String> = []
    var reservedFolders: Set<String> = []

    func folder(_ remote: String) throws -> String {
        if let local = folders[remote] { return local }
        guard !remote.isEmpty, !reservedFolders.contains(remote) else {
            throw VaultStorageError.constraintViolation("Ambiguous remote folder identity")
        }
        return remote
    }

    func cipher(_ response: CipherResponse) throws -> CipherResponse {
        var local = response
        if let id = ciphers[response.id] { local.id = id }
        else if response.id.isEmpty || reservedCiphers.contains(response.id) {
            throw VaultStorageError.constraintViolation("Ambiguous remote cipher identity")
        }
        local.folderId = try response.folderId.map(folder)
        return local
    }
}

extension VaultDatabase {
    /// Call inside the acknowledgement transaction. Both namespaces must be
    /// unambiguous even when the server returns another local object's key.
    func bindEntity(accountID: String, kind: OutboxEntityType, localID: String, remoteID: String) throws {
        guard !localID.isEmpty, !remoteID.isEmpty else { throw VaultStorageError.constraintViolation("Empty entity ID") }
        let check = try prepare("""
            SELECT local_id, server_id FROM entity_binding WHERE account_id = ?1 AND entity_type = ?4
            AND local_id IN (?2, ?3)
            UNION ALL SELECT local_id, server_id FROM entity_binding WHERE account_id = ?1 AND entity_type = ?4
            AND server_id IN (?2, ?3);
            """)
        try check.bind(accountID, at: 1)
        try check.bind(localID, at: 2)
        try check.bind(remoteID, at: 3)
        try check.bind(kind.rawValue, at: 4)
        if try check.step() == .row {
            guard check.text(at: 0) == localID, check.text(at: 1) == remoteID else {
                throw VaultStorageError.constraintViolation("Conflicting entity binding")
            }
            return
        }
        if localID != remoteID {
            let occupied = try prepare("""
                SELECT 1 FROM \(kind.rawValue) WHERE account_id = ?1 AND id = ?2
                UNION ALL SELECT 1 FROM outbox WHERE account_id = ?1 AND entity_type = ?3 AND entity_id = ?2 LIMIT 1;
                """)
            try occupied.bind(accountID, at: 1)
            try occupied.bind(remoteID, at: 2)
            try occupied.bind(kind.rawValue, at: 3)
            guard try occupied.step() == .done else { throw VaultStorageError.constraintViolation("Remote identity already in use") }
        }
        let insert = try prepareWrite("INSERT INTO entity_binding(account_id, local_id, server_id, entity_type) VALUES (?, ?, ?, ?);")
        try insert.bind(accountID, at: 1)
        try insert.bind(localID, at: 2)
        try insert.bind(remoteID, at: 3)
        try insert.bind(kind.rawValue, at: 4)
        try insert.stepDone()
    }

    private func binding(for id: String, accountID: String, kind: OutboxEntityType) throws -> (local: LocalEntityID, remote: RemoteEntityID)? {
        guard !id.isEmpty else { throw VaultStorageError.constraintViolation("Empty entity ID") }
        let stmt = try prepare("""
            SELECT local_id, server_id FROM entity_binding WHERE account_id = ?1 AND local_id = ?2 AND entity_type = ?3
            UNION ALL SELECT local_id, server_id FROM entity_binding WHERE account_id = ?1 AND server_id = ?2 AND entity_type = ?3;
            """)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(id, at: 2)
        try stmt.bind(kind.rawValue, at: 3)
        guard try stmt.step() == .row else { return nil }
        guard let local = stmt.text(at: 0), let remote = stmt.text(at: 1) else { throw VaultStorageError.notFound }
        return (LocalEntityID(rawValue: local), RemoteEntityID(rawValue: remote))
    }

    func requireNewLocalID(_ id: String, accountID: String, kind: OutboxEntityType) throws {
        guard try binding(for: id, accountID: accountID, kind: kind) == nil else {
            throw VaultStorageError.constraintViolation("A bound identity cannot be created again")
        }
    }

    func validateCommandIdentity(_ command: OutboxDraft, folderID: String?) throws {
        if command.opType == .create {
            try requireNewLocalID(command.entityID, accountID: command.accountID, kind: command.entityType)
        } else if let pair = try binding(for: command.entityID, accountID: command.accountID, kind: command.entityType),
                  pair.local.rawValue != command.entityID {
            throw VaultStorageError.constraintViolation("Command target must be a local ID")
        }
        if let folderID, let pair = try binding(for: folderID, accountID: command.accountID, kind: .folder),
           pair.local.rawValue != folderID {
            throw VaultStorageError.constraintViolation("Command folder must be a local ID")
        }
    }

    func wire<K>(_ key: EntityKey<K, LocalEntityID>) throws -> EntityKey<K, RemoteEntityID> {
        let pair = try binding(for: key.id.rawValue, accountID: key.account.rawValue, kind: K.type)
        guard pair == nil || pair?.local == key.id else { throw VaultStorageError.constraintViolation("Expected a local entity ID") }
        return EntityKey(account: key.account, id: pair?.remote ?? RemoteEntityID(rawValue: key.id.rawValue))
    }

    /// Wire targets are resolved only for the claimed account and kind, on
    /// the same writer turn as the last route check before an update/delete.
    func dispatchID<K: EntityKind>(for kind: K.Type, row: OutboxRow, attempt: CommandAttempt) throws -> String {
        try requireSyncPermit(attempt.permit)
        guard row.entityType == kind.type, row.accountID == attempt.permit.accountID,
              row.id == attempt.commandID else { throw VaultStorageError.constraintViolation("Unexpected command target") }
        return try wire(EntityKey<K, LocalEntityID>(row.entityID, accountID: row.accountID)).id.rawValue
    }

    public func resolveCipherID(_ id: String, accountID: String) throws -> String {
        try wire(LocalItemKey(id, accountID: accountID)).id.rawValue
    }

    package func resolveFolderID(_ id: String?, accountID: String) throws -> String? {
        try id.map { try wire(EntityKey<FolderKind, LocalEntityID>($0, accountID: accountID)).id.rawValue }
    }

    package func resolveSendID(_ id: String, accountID: String) throws -> String {
        try wire(EntityKey<SendKind, LocalEntityID>(id, accountID: accountID)).id.rawValue
    }

    private func incomingID(_ remote: RemoteEntityID, accountID: String, kind: OutboxEntityType) throws -> LocalEntityID {
        guard let pair = try binding(for: remote.rawValue, accountID: accountID, kind: kind) else {
            return LocalEntityID(rawValue: remote.rawValue)
        }
        guard pair.remote == remote else { throw VaultStorageError.constraintViolation("Ambiguous remote identity") }
        return pair.local
    }

    func localSendID(_ id: String, accountID: String) throws -> String {
        try incomingID(.init(rawValue: id), accountID: accountID, kind: .send).rawValue
    }

    /// A file reservation is the first Send record (the pre-reservation UUID
    /// identifies only the upload job). It cannot take a text draft's binding.
    func validateFileSendIdentity(_ send: SendResponse, accountID: String) throws {
        try requireNewLocalID(send.id, accountID: accountID, kind: .send)
        guard try !hasPendingOutbox(accountID: accountID, entityType: .send, entityID: send.id) else {
            throw VaultStorageError.constraintViolation("A pending command owns this Send")
        }
        if let existing = try cachedSend(id: send.id, accountID: accountID),
           existing.type != .file || existing.key != send.key {
            throw VaultStorageError.constraintViolation("A different Send owns this reservation")
        }
    }

    func hasUnconfirmedCreates(accountID: String) throws -> Bool {
        let stmt = try prepare("""
            SELECT 1 FROM outbox WHERE account_id = ? AND op_type = 'create'
                AND entity_type IN ('cipher','folder') AND issue = 'unconfirmedCreate' LIMIT 1;
            """)
        try stmt.bind(accountID, at: 1)
        return try stmt.step() == .row
    }

    func hasPendingCreate(accountID: String, kind: OutboxEntityType, localID: String) throws -> Bool {
        let stmt = try prepare("SELECT 1 FROM outbox WHERE account_id = ? AND entity_type = ? AND entity_id = ? AND op_type = 'create' LIMIT 1;")
        try stmt.bind(accountID, at: 1)
        try stmt.bind(kind.rawValue, at: 2)
        try stmt.bind(localID, at: 3)
        return try stmt.step() == .row
    }

    func incomingFolderID(_ remote: String?, accountID: String) throws -> String? {
        guard let remote else { return nil }
        let local = try incomingID(.init(rawValue: remote), accountID: accountID, kind: .folder).rawValue
        if local == remote, try hasPendingCreate(accountID: accountID, kind: .folder, localID: local) {
            throw VaultStorageError.constraintViolation("Pending local folder cannot be a remote reference")
        }
        return local
    }

    func incomingEntities(accountID: String) throws -> IncomingEntityMap {
        var map = IncomingEntityMap()
        let rows = try prepare("""
            SELECT entity_type, local_id, server_id FROM entity_binding WHERE account_id = ?1 AND entity_type IN ('cipher', 'folder')
            UNION ALL SELECT entity_type, entity_id, NULL FROM outbox
                WHERE account_id = ?1 AND op_type = 'create' AND entity_type IN ('cipher', 'folder');
            """)
        try rows.bind(accountID, at: 1)
        while try rows.step() == .row {
            guard let local = rows.text(at: 1) else { throw VaultStorageError.notFound }
            if rows.text(at: 0) == "cipher" {
                map.reservedCiphers.insert(local)
                if let remote = rows.text(at: 2) { map.ciphers[remote] = local }
            } else {
                map.reservedFolders.insert(local)
                if let remote = rows.text(at: 2) { map.folders[remote] = local }
            }
        }
        return map
    }

    func localCipherResponse(_ response: CipherResponse, accountID: String) throws -> CipherResponse {
        var local = response
        local.id = try incomingID(.init(rawValue: response.id), accountID: accountID, kind: .cipher).rawValue
        if local.id == response.id, try hasPendingCreate(accountID: accountID, kind: .cipher, localID: local.id) {
            throw VaultStorageError.constraintViolation("Pending local cipher cannot be a remote reference")
        }
        local.folderId = try incomingFolderID(response.folderId, accountID: accountID)
        return local
    }

    package func resolvedCipher(_ id: String, accountID: String) throws -> CipherRow? {
        try cipher(id: id, accountID: accountID)
    }

    func committedSendState(id: String, accountID: String) throws -> (SendResponse, [OutboxRow], SendLocalCommitReceipt) {
        guard let send = try cachedSend(id: id, accountID: accountID) else { throw VaultStorageError.notFound }
        let rows = try outboxRowsForEntity(accountID: accountID, entityType: .send, entityID: id)
        let derived = Self.deriveSendPublicationState(send: send, outboxRows: rows)
        let receipt = SendLocalCommitReceipt(
            accountID: accountID, sendID: id,
            cacheGeneration: try sendCacheGeneration(accountID: accountID), outboxRowID: rows.first?.id,
            publicationState: derived.state, pendingIssue: derived.issue
        )
        return (send, rows, receipt)
    }

    func committedCipherState(id: String, accountID: String) throws -> (CipherRow, OutboxRow?)? {
        guard let row = try resolvedCipher(id, accountID: accountID) else { return nil }
        let pending = try outboxRowsForEntity(accountID: accountID, entityType: .cipher, entityID: row.id)
        return (row, pending.first)
    }
}
