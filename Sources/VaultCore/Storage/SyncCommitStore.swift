import Foundation
import VaultPrimitives

/// Visibility update applied to an existing cipher during a `SyncBatch` commit.
public struct SyncCipherVisibilityUpdate: Sendable, Equatable {
    public let id: String
    public let deletedDate: String?
    public let archivedDate: String?

    public init(id: String, deletedDate: String?, archivedDate: String?) {
        self.id = id
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
    }
}

/// Classification update applied to an existing cipher during a `SyncBatch` commit.
public struct SyncCipherClassificationUpdate: Sendable, Equatable {
    public let id: String
    public let folderID: String?
    public let favorite: Bool

    public init(id: String, folderID: String?, favorite: Bool) {
        self.id = id
        self.folderID = folderID
        self.favorite = favorite
    }
}

/// Reconciliation descriptor matching a previously unconfirmed offline create to its
/// server-returned cipher inside an atomic `SyncBatch`.
public struct SyncUnconfirmedCreateReconciliation: Sendable, Equatable {
    public let outboxID: Int64
    public let localEntityID: String
    public let serverCipher: CipherRow

    public init(outboxID: Int64, localEntityID: String, serverCipher: CipherRow) {
        self.outboxID = outboxID
        self.localEntityID = localEntityID
        self.serverCipher = serverCipher
    }
}

/// Complete, self-contained sync diff committed inside a single atomic `BEGIN IMMEDIATE`
/// SQLite transaction via `VaultDatabase.applySyncBatch(_:)`.
public struct SyncBatch: Sendable, Equatable {
    public let accountID: String
    public let account: AccountRow?
    /// When non-nil, replaces the account's full organization membership set.
    public let organizations: [OrganizationRow]?
    /// When non-nil, replaces the account's full collection set.
    public let collections: [CollectionRow]?
    public let upsertFolders: [FolderRow]
    public let deleteFolderIDs: [String]
    public let unconfirmedCreateReconciliations: [SyncUnconfirmedCreateReconciliation]
    public let upsertCiphers: [CipherRow]
    public let visibilityUpdates: [SyncCipherVisibilityUpdate]
    public let classificationUpdates: [SyncCipherClassificationUpdate]
    public let deleteCipherIDs: [String]
    public let attachmentsByCipherID: [String: [AttachmentRow]]
    public let blindIndexesByCipherID: [String: [BlindIndexEntry]]
    /// When non-nil, replaces the account's complete Send listing cache.
    public let sends: [SendResponse]?
    /// When non-nil, replaces the account's persisted Bitwarden equivalent-domain groups.
    public let equivalentDomains: [[String]]?
    public let syncState: SyncStateRow?

    public init(
        accountID: String,
        account: AccountRow? = nil,
        organizations: [OrganizationRow]? = nil,
        collections: [CollectionRow]? = nil,
        upsertFolders: [FolderRow] = [],
        deleteFolderIDs: [String] = [],
        unconfirmedCreateReconciliations: [SyncUnconfirmedCreateReconciliation] = [],
        upsertCiphers: [CipherRow] = [],
        visibilityUpdates: [SyncCipherVisibilityUpdate] = [],
        classificationUpdates: [SyncCipherClassificationUpdate] = [],
        deleteCipherIDs: [String] = [],
        attachmentsByCipherID: [String: [AttachmentRow]] = [:],
        blindIndexesByCipherID: [String: [BlindIndexEntry]] = [:],
        sends: [SendResponse]? = nil,
        equivalentDomains: [[String]]? = nil,
        syncState: SyncStateRow? = nil
    ) {
        self.accountID = accountID
        self.account = account
        self.organizations = organizations
        self.collections = collections
        self.upsertFolders = upsertFolders
        self.deleteFolderIDs = deleteFolderIDs
        self.unconfirmedCreateReconciliations = unconfirmedCreateReconciliations
        self.upsertCiphers = upsertCiphers
        self.visibilityUpdates = visibilityUpdates
        self.classificationUpdates = classificationUpdates
        self.deleteCipherIDs = deleteCipherIDs
        self.attachmentsByCipherID = attachmentsByCipherID
        self.blindIndexesByCipherID = blindIndexesByCipherID
        self.sends = sends
        self.equivalentDomains = equivalentDomains
        self.syncState = syncState
    }
}

/// Missing arrays never become replacement authority. Incremental fetches
/// provide no inventory evidence, even if their individual item is valid.
struct InventoryCoverage: Sendable {
    private let complete: Set<SyncResponse.Scope>
    private let accountID: String
    private let supportsDomains: Bool

    init(accountID: String, response: SyncResponse, itemsReady: Bool, collectionsReady: Bool) {
        self.accountID = accountID
        var scopes = Set<SyncResponse.Scope>()
        if response.enumerated(.organizations) { scopes.insert(.organizations) }
        if scopes.contains(.organizations), response.enumerated(.collections), collectionsReady,
           response.droppedCollectionErrors.isEmpty { scopes.insert(.collections) }
        if scopes.contains(.collections), response.enumerated(.folders), response.droppedFolderErrors.isEmpty,
           response.hasCompleteCiphers, itemsReady { scopes.formUnion([.ciphers, .folders]) }
        if response.hasCompleteSends { scopes.insert(.sends) }
        self.complete = scopes
        self.supportsDomains = !response.hasContinuation && response.domains != nil
    }

    func validate(_ batch: SyncBatch) throws {
        guard batch.accountID == accountID,
              batch.organizations == nil || complete.contains(.organizations),
              batch.collections == nil || complete.contains(.collections),
              batch.sends == nil || complete.contains(.sends),
              batch.equivalentDomains == nil || supportsDomains,
              batch.deleteFolderIDs.isEmpty || complete.contains(.folders),
              (batch.deleteCipherIDs.isEmpty && batch.unconfirmedCreateReconciliations.isEmpty) || complete.contains(.ciphers),
              batch.syncState?.lastRevisionDate == nil || complete.isSuperset(of: [.ciphers, .folders, .organizations, .collections, .sends]) else {
            throw VaultStorageError.constraintViolation("Inventory coverage does not authorize this change")
        }
    }
}

extension VaultDatabase {
    /// Commits an entire `SyncBatch` (account, organizations, collections, folders,
    /// unconfirmed create reconciliations, ciphers, visibility/classification updates,
    /// attachments, blind indexes, sends, and sync watermark) inside a single atomic
    /// `BEGIN IMMEDIATE` transaction. Any failure rolls back the entire batch cleanly.
    func applySyncBatch(_ batch: SyncBatch, permit: SyncWritePermit, coverage: InventoryCoverage?) throws {
        try requireSyncPermit(permit)
        guard permit.accountID == batch.accountID else { throw VaultCoreError.locked }
        if let coverage {
            try coverage.validate(batch)
        } else {
            guard batch.account == nil, batch.syncState == nil, batch.organizations == nil,
                  batch.collections == nil, batch.sends == nil, batch.equivalentDomains == nil,
                  batch.deleteFolderIDs.isEmpty, batch.deleteCipherIDs.isEmpty,
                  batch.unconfirmedCreateReconciliations.isEmpty else {
                throw VaultStorageError.constraintViolation("Incremental changes cannot replace an inventory")
            }
        }
        try commitSyncRows(batch)
    }

    /// Isolated storage fixtures cannot mutate a signed-in store.
    package func applySyncBatch(_ batch: SyncBatch) throws {
        try requireSyncPermit(.isolatedStore(batch.accountID))
        try commitSyncRows(batch)
    }

    private func commitSyncRows(_ batch: SyncBatch) throws {
        try validateSyncBatchOwnership(batch)
        try transaction {
            if let account = batch.account {
                try upsertAccountsInCurrentTransaction([account])
            }

            if let organizations = batch.organizations {
                try syncOrganizationsInCurrentTransaction(
                    organizations,
                    accountID: batch.accountID
                )
            }

            if let collections = batch.collections {
                try syncCollectionsInCurrentTransaction(
                    collections,
                    accountID: batch.accountID
                )
            }

            if !batch.upsertFolders.isEmpty {
                try upsertFoldersInCurrentTransaction(batch.upsertFolders)
            }
            for folderID in batch.deleteFolderIDs {
                try deleteFolderInCurrentTransaction(
                    id: folderID,
                    accountID: batch.accountID,
                    requireExisting: false, remoteOmission: true
                )
            }

            for reconciliation in batch.unconfirmedCreateReconciliations {
                try finalizeOutboxWriteInCurrentTransaction(
                    id: reconciliation.outboxID,
                    accountID: batch.accountID,
                    localEntityID: reconciliation.localEntityID,
                    serverCipher: reconciliation.serverCipher,
                    blindIndexes: nil
                )
            }

            if !batch.upsertCiphers.isEmpty {
                try upsertCiphersInCurrentTransaction(batch.upsertCiphers)
            }

            for update in batch.visibilityUpdates {
                try setCipherVisibilityInCurrentTransaction(
                    id: update.id,
                    accountID: batch.accountID,
                    deletedDate: update.deletedDate,
                    archivedDate: update.archivedDate
                )
            }

            for update in batch.classificationUpdates {
                try setCipherClassificationInCurrentTransaction(
                    id: update.id,
                    accountID: batch.accountID,
                    folderID: update.folderID,
                    favorite: update.favorite
                )
            }

            if !batch.deleteCipherIDs.isEmpty {
                let recent = try recentUseCipherIDsInCurrentTransaction(accountID: batch.accountID)
                if !recent.isDisjoint(with: batch.deleteCipherIDs) {
                    try bumpVaultRevisionInCurrentTransaction(accountID: batch.accountID, dirtyTargets: [.autofillRecents])
                }
                let deleteCipherStmt = try prepareWrite("""
                DELETE FROM cipher WHERE account_id = ?1 AND id = ?2;
                """)
                for cipherID in batch.deleteCipherIDs {
                    try deleteCipherStmt.bind(batch.accountID, at: 1)
                    try deleteCipherStmt.bind(cipherID, at: 2)
                    try deleteCipherStmt.stepDone()
                    try deleteCipherStmt.reset()
                }
            }

            if !batch.attachmentsByCipherID.isEmpty {
                let clearAttachments = try prepareWrite("""
                DELETE FROM attachment WHERE account_id = ?1 AND cipher_id = ?2;
                """)
                for (cipherID, rows) in batch.attachmentsByCipherID {
                    try clearAttachments.bind(batch.accountID, at: 1)
                    try clearAttachments.bind(cipherID, at: 2)
                    try clearAttachments.stepDone()
                    try clearAttachments.reset()
                    if !rows.isEmpty {
                        try upsertAttachmentsInCurrentTransaction(rows)
                    }
                }
            }

            for (cipherID, entries) in batch.blindIndexesByCipherID {
                try replaceBlindIndexesInCurrentTransaction(
                    accountID: batch.accountID,
                    cipherID: cipherID,
                    entries: entries
                )
            }

            if let sends = batch.sends {
                _ = try cacheSendsInCurrentTransaction(
                    sends,
                    accountID: batch.accountID,
                    update: .completeListing,
                    ifUnchangedSince: nil
                )
            }

            if let equivalentDomains = batch.equivalentDomains {
                try setEquivalentDomainsInCurrentTransaction(
                    accountID: batch.accountID,
                    equivalentDomains: equivalentDomains
                )
            }

            if let syncState = batch.syncState {
                try setSyncStateInCurrentTransaction(syncState)
            }

            let touchedProjectionData = !batch.upsertCiphers.isEmpty
                || !batch.deleteCipherIDs.isEmpty
                || !batch.unconfirmedCreateReconciliations.isEmpty
                || !batch.visibilityUpdates.isEmpty
                || !batch.classificationUpdates.isEmpty
                || !batch.blindIndexesByCipherID.isEmpty
                || batch.organizations != nil
            if !touchedProjectionData && (!batch.attachmentsByCipherID.isEmpty || batch.collections != nil) {
                try bumpSourceRevisionInCurrentTransaction(accountID: batch.accountID)
            }
            if touchedProjectionData {
                try bumpVaultRevisionInCurrentTransaction(
                    accountID: batch.accountID,
                    dirtyTargets: .allCipherProjections
                )
            }
        }
    }

    /// Omission checks need keys, not another copy of every encrypted body
    /// inside the writer transaction. Only enum-backed table names are used.
    func inventoryIDs(accountID: String, kind: OutboxEntityType) throws -> Set<String> {
        let query = try prepare("SELECT id FROM \(kind.rawValue) WHERE account_id = ?;")
        try query.bind(accountID, at: 1)
        var result = Set<String>()
        while try query.step() == .row {
            guard let id = query.text(at: 0) else { throw VaultStorageError.notFound }
            result.insert(id)
        }
        return result
    }

    private func validateSyncBatchOwnership(_ batch: SyncBatch) throws {
        let accountID = batch.accountID
        if let account = batch.account, account.id != accountID {
            throw VaultStorageError.stepFailed("SyncBatch account ID mismatch")
        }
        if let orgs = batch.organizations, orgs.contains(where: { $0.accountID != accountID }) {
            throw VaultStorageError.stepFailed("SyncBatch organization account ID mismatch")
        }
        if let cols = batch.collections, cols.contains(where: { $0.accountID != accountID }) {
            throw VaultStorageError.stepFailed("SyncBatch collection account ID mismatch")
        }
        if batch.upsertFolders.contains(where: { $0.accountID != accountID }) {
            throw VaultStorageError.stepFailed("SyncBatch folder account ID mismatch")
        }
        if batch.unconfirmedCreateReconciliations.contains(where: { $0.serverCipher.accountID != accountID }) {
            throw VaultStorageError.stepFailed("SyncBatch reconciliation account ID mismatch")
        }
        if batch.upsertCiphers.contains(where: { $0.accountID != accountID }) {
            throw VaultStorageError.stepFailed("SyncBatch cipher account ID mismatch")
        }
        for (cipherID, rows) in batch.attachmentsByCipherID {
            if rows.contains(where: { $0.accountID != accountID || $0.cipherID != cipherID }) {
                throw VaultStorageError.stepFailed("SyncBatch attachment ownership mismatch")
            }
        }
        if let syncState = batch.syncState, syncState.accountID != accountID {
            throw VaultStorageError.stepFailed("SyncBatch syncState account ID mismatch")
        }
    }

    private func syncOrganizationsInCurrentTransaction(
        _ organizations: [OrganizationRow],
        accountID: String
    ) throws {
        // Revocation is positive evidence, unlike an incomplete item list.
        // Preserve accepted encrypted intents but block their dispatch before
        // the next delivery pass; no stale snapshot may carry a usable key.
        let active = Set(organizations.filter { $0.enabled && $0.status == 2 }.map(\.id))
        let previous = try self.organizations(accountID: accountID)
        let revoked = Set(previous.map(\.id)).union(organizations.map(\.id)).subtracting(active)
        if !revoked.isEmpty {
            let park = try prepareWrite("""
                UPDATE outbox SET issue = 'validationRejected' WHERE account_id = ?1 AND entity_type = 'cipher'
                AND issue IS NULL AND entity_id IN (SELECT id FROM cipher WHERE account_id = ?1 AND organization_id = ?2);
                """)
            for id in revoked {
                try park.bind(accountID, at: 1)
                try park.bind(id, at: 2)
                try park.stepDone()
                try park.reset()
            }
        }
        let keepIDs = Set(organizations.map(\.id))
        let existingIDs = previous.map(\.id)
        let removeIDs = existingIDs.filter { !keepIDs.contains($0) }

        if !removeIDs.isEmpty {
            let deleteStmt = try prepareWrite("""
            DELETE FROM organization WHERE account_id = ?1 AND id = ?2;
            """)
            for orgID in removeIDs {
                try deleteStmt.bind(accountID, at: 1)
                try deleteStmt.bind(orgID, at: 2)
                try deleteStmt.stepDone()
                try deleteStmt.reset()
            }
        }

        if !organizations.isEmpty {
            try upsertOrganizationsInCurrentTransaction(organizations)
        }
    }

    private func syncCollectionsInCurrentTransaction(
        _ collections: [CollectionRow],
        accountID: String
    ) throws {
        let keepIDs = Set(collections.map(\.id))
        let existingIDs = try self.collections(accountID: accountID).map(\.id)
        let removeIDs = existingIDs.filter { !keepIDs.contains($0) }

        if !removeIDs.isEmpty {
            let deleteStmt = try prepareWrite("""
            DELETE FROM collection WHERE account_id = ?1 AND id = ?2;
            """)
            for colID in removeIDs {
                try deleteStmt.bind(accountID, at: 1)
                try deleteStmt.bind(colID, at: 2)
                try deleteStmt.stepDone()
                try deleteStmt.reset()
            }
        }

        if !collections.isEmpty {
            try upsertCollectionsInCurrentTransaction(collections)
        }
    }
}
