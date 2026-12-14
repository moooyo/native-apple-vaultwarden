import Foundation
import VaultPrimitives

struct LocalEntityID: RawRepresentable, Sendable, Hashable { let rawValue: String }
struct RemoteEntityID: RawRepresentable, Sendable, Hashable { let rawValue: String }

extension VaultDatabase {
    // A remotely discovered item starts with its wire key as its local key. A locally
    // created item retains its original key across confirmation, restart and resync.
    // Keep wire-keyed indexes private and translate only the bounded result page.
    func localCipherID(_ id: String, accountID: String) throws -> String {
        try localID(for: RemoteEntityID(rawValue: id), accountID: accountID, folder: false).rawValue
    }

    func localFolderID(_ id: String?, accountID: String) throws -> String? {
        try id.map { try localID(for: RemoteEntityID(rawValue: $0), accountID: accountID, folder: true).rawValue }
    }

    private func localID(for remote: RemoteEntityID, accountID: String, folder: Bool) throws -> LocalEntityID {
        let stmt = try prepare(folder
            ? "SELECT local_id FROM folder_alias WHERE account_id = ? AND server_id = ?;"
            : "SELECT local_id FROM entity_id_alias WHERE account_id = ? AND server_id = ?;")
        try stmt.bind(accountID, at: 1)
        try stmt.bind(remote.rawValue, at: 2)
        guard try stmt.step() == .row, let id = stmt.text(at: 0) else {
            return LocalEntityID(rawValue: remote.rawValue)
        }
        return LocalEntityID(rawValue: id)
    }

    func localSummaries(_ items: [CipherSummary]) throws -> [CipherSummary] {
        try items.map { item in
            var result = item
            result.id = try localCipherID(item.id, accountID: item.accountID)
            result.folderID = try localFolderID(item.folderID, accountID: item.accountID)
            return result
        }
    }

    func localFolders(_ folders: [FolderSummary]) throws -> [FolderSummary] {
        try folders.map { folder in
            FolderSummary(id: try localFolderID(folder.id, accountID: folder.accountID) ?? folder.id,
                          accountID: folder.accountID, name: folder.name, itemCount: folder.itemCount,
                          revisionDate: folder.revisionDate)
        }
    }

    package func resolvedCipher(_ id: String, accountID: String) throws -> CipherRow? {
        try cipher(id: resolveCipherID(id, accountID: accountID), accountID: accountID)
    }

    package func resolveSendID(_ id: String, accountID: String) throws -> String {
        let stmt = try prepare("SELECT server_id FROM send_alias WHERE account_id = ? AND local_id = ?;")
        try stmt.bind(accountID, at: 1)
        try stmt.bind(id, at: 2)
        return try stmt.step() == .row ? stmt.text(at: 0) ?? id : id
    }

    func localSendID(_ id: String, accountID: String) throws -> String {
        let stmt = try prepare("SELECT local_id FROM send_alias WHERE account_id = ? AND server_id = ?;")
        try stmt.bind(accountID, at: 1)
        try stmt.bind(id, at: 2)
        return try stmt.step() == .row ? stmt.text(at: 0) ?? id : id
    }

    func committedSendState(id: String, accountID: String) throws -> (SendResponse, [OutboxRow], SendLocalCommitReceipt) {
        let remote = try resolveSendID(id, accountID: accountID)
        guard let send = try cachedSend(id: remote, accountID: accountID) else { throw VaultStorageError.notFound }
        let rows = try outboxRowsForEntity(accountID: accountID, entityType: .send, entityID: remote)
        let derived = Self.deriveSendPublicationState(send: send, outboxRows: rows)
        let receipt = try SendLocalCommitReceipt(
            accountID: accountID, sendID: localSendID(remote, accountID: accountID),
            cacheGeneration: sendCacheGeneration(accountID: accountID), outboxRowID: rows.first?.id,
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
