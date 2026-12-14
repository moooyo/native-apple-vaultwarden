import Foundation
import VaultPrimitives

extension VaultContainer {
    public func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        try await saveFolder(accountID: accountID, folderID: nil, name: name)
    }

    public func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary {
        try await saveFolder(accountID: accountID, folderID: folderID, name: name)
    }

    func saveFolder(accountID: String, folderID: String?, name: String, receipt: String? = nil,
                    expectedLease: AccountSessionLease? = nil) async throws -> FolderSummary {
        let lease = try await activeLease(for: accountID)
        if let expectedLease, !lease.matches(expectedLease) { throw VaultCoreError.notAuthenticated }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw VaultCoreError.invalidInput("Folder name cannot be empty.") }
        let encrypted = try await keyring.encryptString(trimmed, accountID: accountID)
        let localID = folderID ?? UUID().uuidString.lowercased()
        let timestamp = now()
        let payload = try Self.encodeOutboxFolderPayload(OutboxFolderPayload(name: encrypted))
        let committedID = try await mutationCoordinator(for: accountID).run { [database] in
            try await database.inTransaction { db -> String in
                guard try db.accepts(lease) else {
                    throw VaultCoreError.notAuthenticated
                }
                if let receipt {
                    let entry = try db.prepareWrite("""
                        INSERT INTO import_folder_receipt(account_id, receipt_id, local_id) VALUES (?, ?, ?)
                        ON CONFLICT(account_id, receipt_id) DO UPDATE SET receipt_id = excluded.receipt_id
                        RETURNING local_id;
                        """)
                    try entry.bind(accountID, at: 1)
                    try entry.bind(receipt, at: 2)
                    try entry.bind(localID, at: 3)
                    guard try entry.step() == .row, let saved = entry.text(at: 0) else { throw VaultStorageError.notFound }
                    try entry.stepDone()
                    if saved != localID { return saved }
                }
                let id = try db.resolveFolderID(localID, accountID: accountID) ?? localID
                let existing = try db.folder(id: id, accountID: accountID)
                guard folderID == nil || existing != nil else { throw VaultStorageError.notFound }
                try db.upsertFolders([FolderRow(
                    id: id, accountID: accountID, encName: encrypted.stringValue,
                    revisionDate: BitwardenJSON.formatISO8601Date(timestamp)
                )])
                try db.enqueueAndCoalesceOutbox(OutboxDraft(
                    accountID: accountID, opType: folderID == nil ? .create : .update,
                    entityType: .folder, entityID: id, payloadJSON: payload,
                    lastKnownRevisionDate: existing?.revisionDate
                ))
                return id
            }
        }
        if receipt == nil { await startDelivery(lease: lease, kind: .folder, entityID: committedID) }
        else { await scheduleDelivery(lease: lease) }
        await invalidateMetadataCache(accountID: accountID)
        emit(.vaultChanged(accountID: accountID))
        let id = folderID ?? committedID
        return FolderSummary(id: id, accountID: accountID, name: trimmed, itemCount: 0, revisionDate: timestamp)
    }

    public func deleteFolder(accountID: String, folderID: String) async throws {
        let lease = try await activeLease(for: accountID)
        let target = try await mutationCoordinator(for: accountID).run { [database] in
            try await database.inTransaction { db in
                guard try db.accepts(lease) else {
                    throw VaultCoreError.notAuthenticated
                }
                let id = try db.resolveFolderID(folderID, accountID: accountID) ?? folderID
                try db.deleteFolderInCurrentTransaction(id: id, accountID: accountID, requireExisting: false)
                try db.enqueueAndCoalesceOutbox(OutboxDraft(
                    accountID: accountID, opType: .delete, entityType: .folder, entityID: id, payloadJSON: "{}"
                ))
                return id
            }
        }
        await startDelivery(lease: lease, kind: .folder, entityID: target)
        await invalidateMetadataCache(accountID: accountID)
        emit(.vaultChanged(accountID: accountID))
    }
}
