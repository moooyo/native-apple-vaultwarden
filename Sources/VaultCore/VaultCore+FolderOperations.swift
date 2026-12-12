import Foundation
import VaultCrypto
import VaultGenerators
import VaultKeyring
import VaultNetwork
import VaultProtocol
import VaultSecurityBridge
import VaultStorage
import VaultSync

extension VaultContainer {
    // MARK: - Folders

    public func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        try await requireUnlocked(accountID: accountID)
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw VaultCoreError.invalidInput("Folder name cannot be empty.")
        }

        let encName: EncString
        do {
            encName = try await keyring.encryptString(trimmed, accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }

        if let lease = try? await activeLease(for: accountID),
           let client = try? await apiClient(for: accountID) {
            do {
                let response = try await client.createFolder(
                    FolderRequest(name: encName),
                    accountID: accountID,
                    lease: lease
                )
                let row = FolderRow(
                    id: response.id,
                    accountID: accountID,
                    encName: response.name.stringValue,
                    revisionDate: BitwardenJSON.formatISO8601Date(response.revisionDate)
                )
                try await mutationCoordinator.run { [database] in
                    try await database.upsertFolders([row])
                }
                invalidateMetadataCache(accountID: accountID)
                emit(.vaultChanged(accountID: accountID))
                return FolderSummary(
                    id: response.id,
                    accountID: accountID,
                    name: trimmed,
                    itemCount: 0,
                    revisionDate: response.revisionDate
                )
            } catch let error as NetworkingError {
                if !Self.shouldQueueOffline(error) {
                    throw VaultCoreError.mapNetworkingError(error)
                }
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        // Offline folder creation.
        let localID = UUID().uuidString.lowercased()
        let timestamp = now()
        let row = FolderRow(
            id: localID,
            accountID: accountID,
            encName: encName.stringValue,
            revisionDate: BitwardenJSON.formatISO8601Date(timestamp)
        )
        let payloadJSON = try Self.encodeOutboxFolderPayload(OutboxFolderPayload(name: encName))
        let op = OutboxDraft(
            accountID: accountID,
            opType: .create,
            entityType: .folder,
            entityID: localID,
            payloadJSON: payloadJSON
        )
        do {
            try await mutationCoordinator.run { [database] in
                try await database.upsertFolders([row])
                try await database.enqueueAndCoalesceOutbox(op)
            }
        } catch {
            throw VaultCoreError.map(error)
        }
        invalidateMetadataCache(accountID: accountID)
        emit(.vaultChanged(accountID: accountID))
        return FolderSummary(
            id: localID,
            accountID: accountID,
            name: trimmed,
            itemCount: 0,
            revisionDate: timestamp
        )
    }

    public func renameFolder(
        accountID: String,
        folderID: String,
        name: String
    ) async throws -> FolderSummary {
        try await requireUnlocked(accountID: accountID)
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw VaultCoreError.invalidInput("Folder name cannot be empty.")
        }

        let encName: EncString
        do {
            encName = try await keyring.encryptString(trimmed, accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }

        let hasPending = (try? await database.hasPendingOutbox(
            accountID: accountID,
            entityType: .folder,
            entityID: folderID
        )) ?? false

        if !hasPending,
           let lease = try? await activeLease(for: accountID),
           let client = try? await apiClient(for: accountID) {
            do {
                let response = try await client.updateFolder(
                    id: folderID,
                    request: FolderRequest(name: encName),
                    accountID: accountID,
                    lease: lease
                )
                let row = FolderRow(
                    id: response.id,
                    accountID: accountID,
                    encName: response.name.stringValue,
                    revisionDate: BitwardenJSON.formatISO8601Date(response.revisionDate)
                )
                try await mutationCoordinator.run { [database] in
                    try await database.upsertFolders([row])
                }
                invalidateMetadataCache(accountID: accountID)
                emit(.vaultChanged(accountID: accountID))
                return FolderSummary(
                    id: response.id,
                    accountID: accountID,
                    name: trimmed,
                    itemCount: 0,
                    revisionDate: response.revisionDate
                )
            } catch let error as NetworkingError {
                if !Self.shouldQueueOffline(error) {
                    throw VaultCoreError.mapNetworkingError(error)
                }
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        let timestamp = now()
        let row = FolderRow(
            id: folderID,
            accountID: accountID,
            encName: encName.stringValue,
            revisionDate: BitwardenJSON.formatISO8601Date(timestamp)
        )
        let payloadJSON = try Self.encodeOutboxFolderPayload(OutboxFolderPayload(name: encName))
        let op = OutboxDraft(
            accountID: accountID,
            opType: .update,
            entityType: .folder,
            entityID: folderID,
            payloadJSON: payloadJSON
        )
        do {
            try await mutationCoordinator.run { [database] in
                try await database.upsertFolders([row])
                try await database.enqueueAndCoalesceOutbox(op)
            }
        } catch {
            throw VaultCoreError.map(error)
        }
        invalidateMetadataCache(accountID: accountID)
        emit(.vaultChanged(accountID: accountID))
        return FolderSummary(
            id: folderID,
            accountID: accountID,
            name: trimmed,
            itemCount: 0,
            revisionDate: timestamp
        )
    }

    public func deleteFolder(accountID: String, folderID: String) async throws {
        try await requireUnlocked(accountID: accountID)

        let hasPending = (try? await database.hasPendingOutbox(
            accountID: accountID,
            entityType: .folder,
            entityID: folderID
        )) ?? false

        if !hasPending,
           let lease = try? await activeLease(for: accountID),
           let client = try? await apiClient(for: accountID) {
            do {
                try await client.deleteFolder(id: folderID, accountID: accountID, lease: lease)
                try await mutationCoordinator.run { [database] in
                    do {
                        try await database.deleteFolder(id: folderID, accountID: accountID)
                    } catch VaultStorageError.notFound {}
                }
                await postFolderDeleteRefresh(accountID: accountID, deletedFolderID: folderID)
                return
            } catch let error as NetworkingError {
                if case .httpStatus(404, _, _) = error {
                    try? await mutationCoordinator.run { [database] in
                        try? await database.deleteFolder(id: folderID, accountID: accountID)
                    }
                    await postFolderDeleteRefresh(accountID: accountID, deletedFolderID: folderID)
                    return
                }
                if !Self.shouldQueueOffline(error) {
                    throw VaultCoreError.mapNetworkingError(error)
                }
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        let op = OutboxDraft(
            accountID: accountID,
            opType: .delete,
            entityType: .folder,
            entityID: folderID,
            payloadJSON: "{}"
        )
        do {
            try await mutationCoordinator.run { [database] in
                do {
                    try await database.deleteFolder(id: folderID, accountID: accountID)
                } catch VaultStorageError.notFound {}
                try await database.enqueueAndCoalesceOutbox(op)
            }
        } catch {
            throw VaultCoreError.map(error)
        }
        await postFolderDeleteRefresh(accountID: accountID, deletedFolderID: folderID)
    }

    // MARK: - Internal Helpers

    private func postFolderDeleteRefresh(
        accountID: String,
        deletedFolderID: String
    ) async {
        invalidateMetadataCache(accountID: accountID)
        if let cached = summaryCache[accountID] {
            let affectedCipherIDs = cached
                .filter { $0.folderID == deletedFolderID }
                .map(\.id)
            if !affectedCipherIDs.isEmpty {
                await patchSummaryCache(accountID: accountID, changedCipherIDs: affectedCipherIDs)
            }
        }
        emit(.vaultChanged(accountID: accountID))
    }

    func hasPendingFolderCreate(accountID: String, folderID: String?) async -> Bool {
        guard let folderID, !folderID.isEmpty else { return false }
        guard let rows = try? await database.outbox(accountID: accountID) else { return false }
        return rows.contains {
            $0.entityType == .folder && $0.entityID == folderID && $0.opType == .create
        }
    }
}
