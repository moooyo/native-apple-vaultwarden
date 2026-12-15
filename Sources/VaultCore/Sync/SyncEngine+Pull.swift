import Foundation
import VaultPrimitives
import VaultAutoFillEngine

extension SyncEngine {
    /// Pulls server inventory and commits it atomically into the local SQLCipher cache.
    func pull(accountID: String, lease: AccountSessionLease, forceFullSync: Bool) async throws -> SyncOutcome {
        try validateLease(lease, for: accountID)
        try Task.checkCancellation()

        let keyGeneration = await keyring.generation(for: accountID)
        try await requireActiveSession(lease)
        let existingSyncState = try await database.syncState(accountID: accountID)

        var knownRevisionString: String?

        if !forceFullSync,
           let cachedRevision = existingSyncState?.lastRevisionDate,
           !cachedRevision.isEmpty {
            let revisionResponse = try await api.revisionDate(accountID: accountID, lease: lease)
            let serverRevision = Self.canonicalRevisionString(from: revisionResponse)
            knownRevisionString = serverRevision

            if Self.revisionDatesMatch(serverRevision, cachedRevision) {
                try await requireActiveSession(lease)
                return SyncOutcome(
                    skippedUnchanged: true,
                    revisionDate: serverRevision ?? cachedRevision
                )
            }
        }

        if knownRevisionString == nil {
            if let revisionResponse = try? await api.revisionDate(accountID: accountID, lease: lease) {
                knownRevisionString = Self.canonicalRevisionString(from: revisionResponse)
            }
        }

        try Task.checkCancellation()
        try await requireActiveSession(lease)

        try await mutationCoordinator.run { [database] in
            try await self.requireActiveSession(lease)
            try await database.inTransaction { db in
                let state = try db.syncState(accountID: accountID)
                if try (state == nil && db.account(id: accountID) != nil) || state?.lastRevisionDate != nil {
                    try db.setSyncStateInCurrentTransaction(SyncStateRow(
                        accountID: accountID, lastRevisionDate: nil,
                        lastSecurityStamp: state?.lastSecurityStamp, lastFullSyncAt: state?.lastFullSyncAt
                    ))
                }
            }
        }
        let preSyncRevision = try await database.committedRevision(accountID: accountID)
        let syncResponse = try await api.sync(
            accountID: accountID,
            lease: lease,
            excludeDomains: false
        )

        try await requireActiveSession(lease)
        let remoteSubject = try await protocolSubject(for: accountID)
        guard syncResponse.profile.id == remoteSubject else {
            throw SyncError.profileAccountMismatch(
                expected: remoteSubject,
                actual: syncResponse.profile.id
            )
        }

        let existingAccount = try await database.account(id: accountID)
        if Self.didAccountKeyChange(
            storedKey: existingAccount?.encUserKey,
            remoteKey: syncResponse.profile.key?.stringValue
        ) {
            return SyncOutcome(
                skippedUnchanged: false,
                droppedMessages: Self.collectRawDecodeDrops(from: syncResponse),
                accountKeyChanged: true,
                revisionDate: knownRevisionString
            )
        }

        var droppedMessages = Self.collectRawDecodeDrops(from: syncResponse)
        if existingAccount?.encUserKey != nil, syncResponse.profile.key == nil {
            droppedMessages.append("Missing account key evidence")
            return SyncOutcome(skippedUnchanged: false, droppedMessages: droppedMessages)
        }

        try syncResponse.validateInventoryIdentities()
        let allowedOrganizations = Set(syncResponse.profile.organizations.compactMap {
            $0.enabled && $0.status == 2 ? $0.id : nil
        })
        var validCiphers: [CipherResponse] = []
        validCiphers.reserveCapacity(syncResponse.ciphers.count)
        var hadUnsupportedCipher = false
        for cipher in syncResponse.ciphers {
            if let organization = cipher.organizationId, !allowedOrganizations.contains(organization) {
                droppedMessages.append("Item has no confirmed organization membership")
                hadUnsupportedCipher = true
            } else if let invalidType = Self.firstNonType2EncryptionType(in: cipher) {
                hadUnsupportedCipher = true
                droppedMessages.append(
                    "Dropped cipher \(LogRedaction.redact(cipher.id)): unsupported encryption type \(invalidType.rawValue)"
                )
            } else {
                validCiphers.append(cipher)
            }
        }

        var validFolders: [FolderResponse] = []
        validFolders.reserveCapacity(syncResponse.folders.count)
        var hadNonType2Folder = false
        for folder in syncResponse.folders {
            if folder.name.type != .aesCbc256_HmacSha256_B64 {
                hadNonType2Folder = true
                droppedMessages.append(
                    "Dropped folder \(LogRedaction.redact(folder.id)): unsupported encryption type \(folder.name.type.rawValue)"
                )
            } else {
                validFolders.append(folder)
            }
        }

        var validCollections: [CollectionResponse] = []
        validCollections.reserveCapacity(syncResponse.collections.count)
        var hadNonType2Collection = false
        for collection in syncResponse.collections {
            if collection.name.type != .aesCbc256_HmacSha256_B64 {
                hadNonType2Collection = true
                droppedMessages.append(
                    "Dropped collection \(LogRedaction.redact(collection.id)): unsupported encryption type \(collection.name.type.rawValue)"
                )
            } else {
                validCollections.append(collection)
            }
        }

        let cleanFolderListing = syncResponse.enumerated(.folders) && syncResponse.droppedFolderErrors.isEmpty && !hadNonType2Folder
        let cleanMemberships = syncResponse.enumerated(.organizations)
        let cleanCollectionListing = cleanMemberships && syncResponse.enumerated(.collections) && syncResponse.droppedCollectionErrors.isEmpty && !hadNonType2Collection

        let orgKeyDrops = cleanMemberships ? await installOrganizationKeysIfUnlocked(
            accountID: accountID, profile: syncResponse.profile, generation: keyGeneration
        ) : []
        droppedMessages.append(contentsOf: orgKeyDrops)

        guard Set(validFolders.map(\.id)).count == validFolders.count,
              Set(validCiphers.map(\.id)).count == validCiphers.count else {
            throw VaultStorageError.constraintViolation("Duplicate entity in sync inventory")
        }

        var preparedCiphersByID: [String: CipherRow] = [:]
        preparedCiphersByID.reserveCapacity(validCiphers.count)
        var attachmentsByCipherID: [String: [AttachmentRow]] = [:]
        var hadCipherEncodeFailure = false

        for cipher in validCiphers {
            let payload = CipherPayload(from: cipher)
            let row: CipherRow
            do {
                row = try Self.makeCipherRow(from: cipher, payload: payload, accountID: accountID)
            } catch {
                hadCipherEncodeFailure = true
                droppedMessages.append(
                    "Dropped cipher \(LogRedaction.redact(cipher.id)): failed to encode payload"
                )
                continue
            }

            preparedCiphersByID[cipher.id] = row
            attachmentsByCipherID[cipher.id] = Self.makeAttachmentRows(from: cipher, accountID: accountID)
        }

        let cleanCipherListing = cleanFolderListing && cleanCollectionListing && orgKeyDrops.isEmpty
            && !syncResponse.droppedPolicies
            && syncResponse.hasCompleteCiphers
            && !hadUnsupportedCipher
            && !hadCipherEncodeFailure
        let suppressOmissionDeletes = !cleanCipherListing
        let coverage = InventoryCoverage(
            accountID: accountID,
            response: syncResponse,
            itemsReady: cleanCipherListing,
            collectionsReady: cleanCollectionListing
        )

        let revisionDateString = knownRevisionString ?? Self.latestRevisionString(
            ciphers: validCiphers,
            folders: validFolders
        )

        let accountRow = AccountRow(
            id: accountID,
            email: syncResponse.profile.email,
            revisionDate: revisionDateString,
            securityStamp: syncResponse.profile.securityStamp,
            encUserKey: syncResponse.profile.key?.stringValue,
            encPrivateKey: syncResponse.profile.privateKey?.stringValue
        )

        let organizationRows = syncResponse.profile.organizations.map { org in
            OrganizationRow(
                id: org.id,
                accountID: accountID,
                name: org.name,
                encOrgKey: org.key?.stringValue,
                status: org.status,
                enabled: org.enabled && org.status == 2
            )
        }

        let collectionRows: [CollectionRow]? = cleanCollectionListing
            ? validCollections.map { col in
                CollectionRow(
                    id: col.id,
                    accountID: accountID,
                    organizationID: col.organizationId,
                    encName: col.name.stringValue
                )
            }
            : nil

        let folderRowsByID: [String: FolderRow] = Dictionary(
            uniqueKeysWithValues: validFolders.map { folder in
                (
                    folder.id,
                    FolderRow(
                        id: folder.id,
                        accountID: accountID,
                        encName: folder.name.stringValue,
                        revisionDate: folder.revision.rawValue
                    )
                )
            }
        )

        let syncStateRow = SyncStateRow(
            accountID: accountID,
            lastRevisionDate: droppedMessages.isEmpty ? knownRevisionString : nil,
            lastSecurityStamp: syncResponse.profile.securityStamp,
            lastFullSyncAt: droppedMessages.isEmpty ? BitwardenJSON.formatISO8601Date(nowProvider()) : existingSyncState?.lastFullSyncAt
        )

        try await requireActiveSession(lease)
        let commitMetrics = try await mutationCoordinator.run { [
            database,
            preSyncRevision,
            preparedCiphersByID,
            attachmentsByCipherID,
            folderRowsByID,
            organizationRows,
            collectionRows,
            accountRow,
            syncStateRow,
            suppressOmissionDeletes,
            remoteKey = syncResponse.profile.key?.stringValue
        ] () async throws -> (
            accountKeyChanged: Bool,
            syncedCiphers: Int,
            deletedCiphers: Int,
            syncedFolders: Int
        ) in
            try await database.inTransaction { db in
                let latestAccount = try db.account(id: accountID)
                if Self.didAccountKeyChange(
                    storedKey: latestAccount?.encUserKey,
                    remoteKey: remoteKey
                ) {
                    return (true, 0, 0, 0)
                }

                let hadConcurrentLocalMutations = db.currentRevision(accountID: accountID) != preSyncRevision

                let existingCipherIDs = try db.inventoryIDs(accountID: accountID, kind: .cipher)
                let existingFolderIDs = try db.inventoryIDs(accountID: accountID, kind: .folder)

                let upsertCiphers: [CipherRow]
                let filteredAttachmentsByCipherID: [String: [AttachmentRow]]
                if hadConcurrentLocalMutations {
                    var keptCiphers: [CipherRow] = []
                    keptCiphers.reserveCapacity(preparedCiphersByID.count)
                    var keptAttachments: [String: [AttachmentRow]] = [:]
                    for (cipherID, remoteRow) in preparedCiphersByID {
                        if let localRow = try db.cipher(id: cipherID, accountID: accountID),
                           RevisionTimestamp.orderingKey(localRow.revisionDate) > RevisionTimestamp.orderingKey(remoteRow.revisionDate) {
                            continue
                        }
                        keptCiphers.append(remoteRow)
                        if let attachments = attachmentsByCipherID[cipherID] {
                            keptAttachments[cipherID] = attachments
                        }
                    }
                    upsertCiphers = keptCiphers
                    filteredAttachmentsByCipherID = keptAttachments
                } else {
                    upsertCiphers = Array(preparedCiphersByID.values)
                    filteredAttachmentsByCipherID = attachmentsByCipherID
                }

                let deleteCipherIDs: [String]
                if suppressOmissionDeletes || hadConcurrentLocalMutations {
                    deleteCipherIDs = []
                } else {
                    let serverCipherIDs = Set(preparedCiphersByID.keys)
                    deleteCipherIDs = existingCipherIDs.filter { !serverCipherIDs.contains($0) }.sorted()
                }

                let upsertFolders: [FolderRow]
                if hadConcurrentLocalMutations {
                    var keptFolders: [FolderRow] = []
                    keptFolders.reserveCapacity(folderRowsByID.count)
                    for (folderID, remoteFolder) in folderRowsByID {
                        if let localFolder = try db.folder(id: folderID, accountID: accountID),
                           RevisionTimestamp.orderingKey(localFolder.revisionDate) > RevisionTimestamp.orderingKey(remoteFolder.revisionDate) {
                            continue
                        }
                        keptFolders.append(remoteFolder)
                    }
                    upsertFolders = keptFolders
                } else {
                    upsertFolders = Array(folderRowsByID.values)
                }

                let deleteFolderIDs: [String]
                if suppressOmissionDeletes || hadConcurrentLocalMutations {
                    deleteFolderIDs = []
                } else {
                    let serverFolderIDs = Set(folderRowsByID.keys)
                    deleteFolderIDs = existingFolderIDs.filter { !serverFolderIDs.contains($0) }.sorted()
                }

                let effectiveSyncState: SyncStateRow
                if hadConcurrentLocalMutations {
                    effectiveSyncState = SyncStateRow(
                        accountID: syncStateRow.accountID,
                        lastRevisionDate: nil,
                        lastSecurityStamp: syncStateRow.lastSecurityStamp,
                        lastFullSyncAt: syncStateRow.lastFullSyncAt
                    )
                } else {
                    effectiveSyncState = syncStateRow
                }

                let equivalentDomains: [[String]]? = (syncResponse.hasContinuation ? nil : syncResponse.domains).map { domains in
                    EquivalentDomainMatcher(domainsResponse: domains).groups.map { Array($0).sorted() }
                }

                let batch = SyncBatch(
                    accountID: accountID,
                    account: accountRow,
                    organizations: cleanMemberships ? organizationRows : nil,
                    collections: collectionRows,
                    upsertFolders: upsertFolders,
                    deleteFolderIDs: deleteFolderIDs,
                    upsertCiphers: upsertCiphers,
                    deleteCipherIDs: deleteCipherIDs,
                    attachmentsByCipherID: filteredAttachmentsByCipherID,
                    equivalentDomains: equivalentDomains,
                    syncState: effectiveSyncState
                )

                try db.applySyncBatch(batch, coverage: coverage)

                return (false, upsertCiphers.count, deleteCipherIDs.count, upsertFolders.count)
            }
        }

        if commitMetrics.accountKeyChanged {
            return SyncOutcome(
                skippedUnchanged: false,
                droppedMessages: droppedMessages,
                accountKeyChanged: true,
                revisionDate: revisionDateString
            )
        }

        return SyncOutcome(
            skippedUnchanged: false,
            syncedCiphers: commitMetrics.syncedCiphers,
            deletedCiphers: commitMetrics.deletedCiphers,
            syncedFolders: commitMetrics.syncedFolders,
            syncedOrganizations: cleanMemberships ? organizationRows.count : 0,
            syncedCollections: collectionRows?.count ?? 0,
            droppedMessages: droppedMessages,
            accountKeyChanged: false,
            revisionDate: syncStateRow.lastRevisionDate
        )
    }
}
