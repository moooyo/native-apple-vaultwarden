import Foundation
import VaultPrimitives

extension VaultContainer {
    /// Creates a folder directly on Vaultwarden (online-only) and caches the confirmed row.
    public func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        let lease = try await activeLease(for: accountID)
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

        try await requireActiveLease(lease)
        let row = FolderRow(
            id: response.id,
            accountID: accountID,
            encName: response.name.stringValue,
            revisionDate: response.revision.rawValue
        )
        try await withPinnedEngineIfPresent(for: accountID) { runtime in
            try await runtime.mutationCoordinator.run { [database] in
                try await self.requireActiveLease(lease)
                let applied = try await database.inTransaction { db in
                    try db.upsertFoldersInCurrentTransaction([row])
                }
                for folder in applied {
                    runtime.mutationLedger.recordFolderUpsert(
                        id: folder.id,
                        revisionOrderKey: RevisionTimestamp.orderingKey(folder.revisionDate)
                    )
                }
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
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw VaultCoreError.invalidInput("Folder name cannot be empty.") }
        guard try await database.folder(id: folderID, accountID: accountID) != nil else {
            throw VaultCoreError.invalidInput("Folder not found.")
        }

        let client = try await apiClient(for: accountID)
        let encrypted = try await keyring.encryptString(trimmed, accountID: accountID)
        let response: FolderResponse
        do {
            response = try await client.updateFolder(
                id: folderID,
                request: FolderRequest(name: encrypted),
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        try await requireActiveLease(lease)
        let row = FolderRow(
            id: folderID,
            accountID: accountID,
            encName: response.name.stringValue,
            revisionDate: response.revision.rawValue
        )
        try await withPinnedEngineIfPresent(for: accountID) { runtime in
            try await runtime.mutationCoordinator.run { [database] in
                try await self.requireActiveLease(lease)
                let applied = try await database.inTransaction { db in
                    try db.upsertFoldersInCurrentTransaction([row])
                }
                for folder in applied {
                    runtime.mutationLedger.recordFolderUpsert(
                        id: folder.id,
                        revisionOrderKey: RevisionTimestamp.orderingKey(folder.revisionDate)
                    )
                }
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
        let client = try await apiClient(for: accountID)

        do {
            try await client.deleteFolder(id: folderID, accountID: accountID, lease: lease)
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        try await withPinnedEngineIfPresent(for: accountID) { runtime in
            try await runtime.mutationCoordinator.run { [database] in
                try await self.requireActiveLease(lease)
                let didBump = try await database.inTransaction { db -> Bool in
                    let prev = db.searchRequiredRevision(accountID: accountID)
                    try db.deleteFolderInCurrentTransaction(id: folderID, accountID: accountID, requireExisting: false)
                    return db.searchRequiredRevision(accountID: accountID) != prev
                }
                runtime.mutationLedger.recordFolderDelete(id: folderID, countsAsCommit: didBump)
            }
        }
        await invalidateMetadataCache(accountID: accountID)
        emit(.vaultChanged(accountID: accountID))
    }
}
