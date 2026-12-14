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

        do {
            try await client.deleteFolder(id: folderID, accountID: accountID, lease: lease)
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

    /// Replay-safe online folder creation used by bulk transfer imports (`VaultCore+Transfers`).
    /// Reuses an existing `import_folder_receipt` on resume; otherwise creates the folder directly
    /// on Vaultwarden and caches both the server folder row and its durable import receipt.
    func createImportedFolder(
        accountID: String,
        name: String,
        receipt: String,
        expectedLease: AccountSessionLease? = nil
    ) async throws -> FolderSummary {
        let lease = try await activeLease(for: accountID)
        if let expectedLease, !lease.matches(expectedLease) { throw VaultCoreError.notAuthenticated }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw VaultCoreError.invalidInput("Folder name cannot be empty.") }

        if let existingID = try await database.existingImportFolderReceipts(
            accountID: accountID,
            receiptIDs: [receipt]
        )[receipt] {
            let revisionDate = (try? await database.folder(id: existingID, accountID: accountID))
                .flatMap { BitwardenJSON.parseISO8601Date($0.revisionDate) } ?? now()
            return FolderSummary(
                id: existingID,
                accountID: accountID,
                name: trimmed,
                itemCount: 0,
                revisionDate: revisionDate
            )
        }

        let permit = SyncWritePermit.host(lease, try await database.syncRoute(accountID: accountID))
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
        let committedID = try await mutationCoordinator(for: accountID).run { [database] in
            try await database.withSyncPermit(permit) { db -> String in
                let entry = try db.prepareWrite("""
                    INSERT INTO import_folder_receipt(account_id, receipt_id, local_id) VALUES (?, ?, ?)
                    ON CONFLICT(account_id, receipt_id) DO UPDATE SET receipt_id = excluded.receipt_id
                    RETURNING local_id;
                    """)
                try entry.bind(accountID, at: 1)
                try entry.bind(receipt, at: 2)
                try entry.bind(response.id, at: 3)
                guard try entry.step() == .row, let saved = entry.text(at: 0) else { throw VaultStorageError.notFound }
                try entry.stepDone()
                try db.upsertFolders([row])
                return saved
            }
        }
        await invalidateMetadataCache(accountID: accountID)
        emit(.vaultChanged(accountID: accountID))
        return FolderSummary(
            id: committedID,
            accountID: accountID,
            name: trimmed,
            itemCount: 0,
            revisionDate: response.revision.date
        )
    }
}
