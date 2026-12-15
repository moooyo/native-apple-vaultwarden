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
    public let upsertCiphers: [CipherRow]
    public let visibilityUpdates: [SyncCipherVisibilityUpdate]
    public let classificationUpdates: [SyncCipherClassificationUpdate]
    public let deleteCipherIDs: [String]
    public let attachmentsByCipherID: [String: [AttachmentRow]]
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
        upsertCiphers: [CipherRow] = [],
        visibilityUpdates: [SyncCipherVisibilityUpdate] = [],
        classificationUpdates: [SyncCipherClassificationUpdate] = [],
        deleteCipherIDs: [String] = [],
        attachmentsByCipherID: [String: [AttachmentRow]] = [:],
        equivalentDomains: [[String]]? = nil,
        syncState: SyncStateRow? = nil
    ) {
        self.accountID = accountID
        self.account = account
        self.organizations = organizations
        self.collections = collections
        self.upsertFolders = upsertFolders
        self.deleteFolderIDs = deleteFolderIDs
        self.upsertCiphers = upsertCiphers
        self.visibilityUpdates = visibilityUpdates
        self.classificationUpdates = classificationUpdates
        self.deleteCipherIDs = deleteCipherIDs
        self.attachmentsByCipherID = attachmentsByCipherID
        self.equivalentDomains = equivalentDomains
        self.syncState = syncState
    }
}

enum InventoryTable: String, Sendable {
    case cipher
    case folder
}

/// Missing arrays never become replacement authority.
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
        self.complete = scopes
        self.supportsDomains = !response.hasContinuation && response.domains != nil
    }

    func validate(_ batch: SyncBatch) throws {
        guard batch.accountID == accountID,
              batch.organizations == nil || complete.contains(.organizations),
              batch.collections == nil || complete.contains(.collections),
              batch.equivalentDomains == nil || supportsDomains,
              batch.deleteFolderIDs.isEmpty || complete.contains(.folders),
              batch.deleteCipherIDs.isEmpty || complete.contains(.ciphers),
              batch.syncState?.lastRevisionDate == nil || complete.isSuperset(of: [.ciphers, .folders, .organizations, .collections]) else {
            throw VaultStorageError.constraintViolation("Inventory coverage does not authorize this change")
        }
    }
}

/// Rows actually applied during `VaultDatabase.applySyncBatch`, excluding stale writes rejected by
/// the SQL `revision_order_key` guard.
package struct SyncBatchApplyResult: Sendable, Equatable {
    package let appliedCiphers: [CipherRow]
    package let appliedFolders: [FolderRow]
    package let deletedCipherIDs: [String]
    package let deletedFolderIDs: [String]
}

extension VaultDatabase {
    /// Commits an entire `SyncBatch` (account, organizations, collections, folders,
    /// ciphers, visibility/classification updates, attachments, equivalent domains,
    /// and sync watermark) inside a single atomic `BEGIN IMMEDIATE` transaction.
    @discardableResult
    func applySyncBatch(_ batch: SyncBatch, coverage: InventoryCoverage?) throws -> SyncBatchApplyResult {
        if let coverage {
            try coverage.validate(batch)
        } else {
            guard batch.account == nil, batch.syncState == nil, batch.organizations == nil,
                  batch.collections == nil, batch.equivalentDomains == nil,
                  batch.deleteFolderIDs.isEmpty, batch.deleteCipherIDs.isEmpty else {
                throw VaultStorageError.constraintViolation("Incremental changes cannot replace an inventory")
            }
        }
        return try commitSyncRows(batch)
    }

    /// Commits a `SyncBatch` directly without inventory coverage validation (for isolated tests).
    @discardableResult
    package func applySyncBatch(_ batch: SyncBatch) throws -> SyncBatchApplyResult {
        try commitSyncRows(batch)
    }

    private func commitSyncRows(_ batch: SyncBatch) throws -> SyncBatchApplyResult {
        try validateSyncBatchOwnership(batch)
        return try transaction {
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

            let appliedFolders: [FolderRow]
            if !batch.upsertFolders.isEmpty {
                appliedFolders = try upsertFoldersInCurrentTransaction(batch.upsertFolders)
            } else {
                appliedFolders = []
            }
            for folderID in batch.deleteFolderIDs {
                try deleteFolderInCurrentTransaction(
                    id: folderID,
                    accountID: batch.accountID,
                    requireExisting: false, remoteOmission: true
                )
            }

            let appliedCiphers: [CipherRow]
            if !batch.upsertCiphers.isEmpty {
                appliedCiphers = try upsertCiphersInCurrentTransaction(batch.upsertCiphers)
            } else {
                appliedCiphers = []
            }
            let appliedCipherIDs = Set(appliedCiphers.map(\.id))
            let attemptedCipherIDs = Set(batch.upsertCiphers.map(\.id))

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

            var updatedAnyAttachments = false
            if !batch.attachmentsByCipherID.isEmpty {
                let clearAttachments = try prepareWrite("""
                DELETE FROM attachment WHERE account_id = ?1 AND cipher_id = ?2;
                """)
                for (cipherID, rows) in batch.attachmentsByCipherID {
                    // Only replace attachments when the corresponding cipher upsert was accepted
                    // by the SQL revision guard (or when no cipher upsert was attempted for it).
                    if attemptedCipherIDs.contains(cipherID) && !appliedCipherIDs.contains(cipherID) {
                        continue
                    }
                    try clearAttachments.bind(batch.accountID, at: 1)
                    try clearAttachments.bind(cipherID, at: 2)
                    try clearAttachments.stepDone()
                    let cleared = try changes()
                    try clearAttachments.reset()
                    if !rows.isEmpty {
                        try upsertAttachmentsInCurrentTransaction(rows)
                        updatedAnyAttachments = true
                    } else if cleared > 0 {
                        updatedAnyAttachments = true
                    }
                }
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

            let touchedSearchData = !appliedCiphers.isEmpty
                || !batch.deleteCipherIDs.isEmpty
                || !batch.visibilityUpdates.isEmpty
                || !batch.classificationUpdates.isEmpty
                || updatedAnyAttachments
                || batch.organizations != nil
                || batch.collections != nil
            if touchedSearchData {
                bumpRevisionInCurrentTransaction(accountID: batch.accountID, affectsSearch: true)
            }

            return SyncBatchApplyResult(
                appliedCiphers: appliedCiphers,
                appliedFolders: appliedFolders,
                deletedCipherIDs: batch.deleteCipherIDs,
                deletedFolderIDs: batch.deleteFolderIDs
            )
        }
    }

    /// Omission checks need keys, not another copy of every encrypted body
    /// inside the writer transaction. Only enum-backed table names are used.
    func inventoryIDs(accountID: String, kind: InventoryTable) throws -> Set<String> {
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
        let previous = try self.organizations(accountID: accountID)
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
