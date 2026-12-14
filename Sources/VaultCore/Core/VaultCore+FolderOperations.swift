import Foundation
import VaultPrimitives

extension VaultContainer {
    /// Creates a folder directly on Vaultwarden (online-only) and caches the confirmed row.
    public func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        let lease = try await activeLease(for: accountID)
        let permit = SyncWritePermit.host(lease, try await database.syncRoute(accountID: accountID))
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw VaultCoreError.invalidInput("Folder name cannot be empty.") }

        let client = try await apiClient(for: accountID)
        let encrypted = try await keyring.encryptString(trimmed, accountID: accountID)
        let response: FolderResponse
        do {
            response = try await client.createFolder(
                FolderRequest(name: encrypted),
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        let row = FolderRow(
            id: response.id,
            accountID: accountID,
            encName: response.name.stringValue,
            revisionDate: response.revision.rawValue
        )
        try await mutationCoordinator(for: accountID).run { [database] in
            try await database.withSyncPermit(permit) { db in
                try db.upsertFolders([row])
            }
        }
        await invalidateMetadataCache(accountID: accountID)
        emit(.vaultChanged(accountID: accountID))
        return FolderSummary(
            id: response.id,
            accountID: accountID,
            name: trimmed,
            itemCount: 0,
            revisionDate: response.revision.date
        )
    }

    /// Renames a folder directly on Vaultwarden (online-only) and updates the local cache.
    public func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary {
        let lease = try await activeLease(for: accountID)
        let permit = SyncWritePermit.host(lease, try await database.syncRoute(accountID: accountID))
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw VaultCoreError.invalidInput("Folder name cannot be empty.") }
        guard try await database.folder(id: folderID, accountID: accountID) != nil else {
            throw VaultCoreError.invalidInput("Folder not found.")
        }

        let client = try await apiClient(for: accountID)
        let encrypted = try await keyring.encryptString(trimmed, accountID: accountID)
        let remoteID = (try? await database.wire(
            EntityKey<FolderKind, LocalEntityID>(account: LocalAccountID(rawValue: accountID), id: LocalEntityID(rawValue: folderID))
        ).id.rawValue) ?? folderID
        let response: FolderResponse
        do {
            response = try await client.updateFolder(
                id: remoteID,
                request: FolderRequest(name: encrypted),
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        let row = FolderRow(
            id: folderID,
            accountID: accountID,
            encName: response.name.stringValue,
            revisionDate: response.revision.rawValue
        )
        try await mutationCoordinator(for: accountID).run { [database] in
            try await database.withSyncPermit(permit) { db in
                try db.upsertFolders([row])
            }
        }
        await invalidateMetadataCache(accountID: accountID)
        emit(.vaultChanged(accountID: accountID))
        return FolderSummary(
            id: folderID,
            accountID: accountID,
            name: trimmed,
            itemCount: 0,
            revisionDate: response.revision.date
        )
    }

    /// Deletes a folder directly on Vaultwarden (online-only) and removes it from the local cache.
    public func deleteFolder(accountID: String, folderID: String) async throws {
        let lease = try await activeLease(for: accountID)
        let permit = SyncWritePermit.host(lease, try await database.syncRoute(accountID: accountID))
        let client = try await apiClient(for: accountID)
        let remoteID = (try? await database.wire(
            EntityKey<FolderKind, LocalEntityID>(account: LocalAccountID(rawValue: accountID), id: LocalEntityID(rawValue: folderID))
        ).id.rawValue) ?? folderID

        do {
            try await client.deleteFolder(id: remoteID, accountID: accountID, lease: lease)
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        try await mutationCoordinator(for: accountID).run { [database] in
            try await database.withSyncPermit(permit) { db in
                try db.deleteFolderInCurrentTransaction(id: folderID, accountID: accountID, requireExisting: false)
            }
        }
        await invalidateMetadataCache(accountID: accountID)
        emit(.vaultChanged(accountID: accountID))
    }

    /// Replay-safe local folder creation used strictly by bulk transfer imports (`VaultCore+Transfers`)
    /// so offline CSV/JSON imports can still stage folder structure and deliver it on reconnect.
    func saveFolder(
        accountID: String,
        folderID: String?,
        name: String,
        receipt: String? = nil,
        expectedLease: AccountSessionLease? = nil
    ) async throws -> FolderSummary {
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
                let existing = try db.folder(id: localID, accountID: accountID)
                guard folderID == nil || existing != nil else { throw VaultStorageError.notFound }
                try db.upsertFolders([FolderRow(
                    id: localID, accountID: accountID, encName: encrypted.stringValue,
                    revisionDate: BitwardenJSON.formatISO8601Date(timestamp)
                )])
                try db.enqueueAndCoalesceOutbox(OutboxDraft(
                    accountID: accountID, opType: folderID == nil ? .create : .update,
                    entityType: .folder, entityID: localID, payloadJSON: payload,
                    lastKnownRevisionDate: existing?.revisionDate
                ))
                return localID
            }
        }
        await scheduleDelivery(lease: lease)
        await invalidateMetadataCache(accountID: accountID)
        emit(.vaultChanged(accountID: accountID))
        return FolderSummary(id: committedID, accountID: accountID, name: trimmed, itemCount: 0, revisionDate: timestamp)
    }
}
