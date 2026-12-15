import Foundation
import VaultPrimitives
import VaultAutoFillEngine

extension SyncEngine {
    /// Maximum `api.sync()` attempts in a single pull when concurrent local online mutations
    /// advance `searchRequiredRevision` while a pull is in flight (1 initial + 2 retries).
    private static let maxPullAttempts = 3

    private enum PullCommitOutcome: Sendable {
        case stalePull
        case accountKeyChanged
        case committed(
            syncedCiphers: Int,
            deletedCiphers: Int,
            syncedFolders: Int,
            committedRevisionDate: String?
        )
    }

    /// Pulls server inventory and commits it atomically into the local SQLite cache.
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

        let requirePersistedSession = sessionValidator != nil

        for attempt in 0..<Self.maxPullAttempts {
            if attempt > 0 {
                if let revisionResponse = try? await api.revisionDate(accountID: accountID, lease: lease) {
                    knownRevisionString = Self.canonicalRevisionString(from: revisionResponse)
                } else {
                    knownRevisionString = nil
                }
            } else if knownRevisionString == nil {
                if let revisionResponse = try? await api.revisionDate(accountID: accountID, lease: lease) {
                    knownRevisionString = Self.canonicalRevisionString(from: revisionResponse)
                }
            }

            try Task.checkCancellation()
            try await requireActiveSession(lease)

            let preSyncSearchRevision: UInt64 = try await mutationCoordinator.run { [database, requirePersistedSession] in
                try Task.checkCancellation()
                try await self.requireActiveSession(lease)
                return try await database.inTransaction { db in
                    let persistedSession = try db.session(accountID: accountID)
                    if requirePersistedSession {
                        guard persistedSession?.sessionID == lease.sessionID else {
                            throw VaultCoreError.locked
                        }
                    } else if let persistedSession, persistedSession.sessionID != lease.sessionID {
                        throw VaultCoreError.locked
                    }
                    let state = try db.syncState(accountID: accountID)
                    if try (state == nil && db.account(id: accountID) != nil) || state?.lastRevisionDate != nil {
                        try db.setSyncStateInCurrentTransaction(SyncStateRow(
                            accountID: accountID, lastRevisionDate: nil,
                            lastSecurityStamp: state?.lastSecurityStamp, lastFullSyncAt: state?.lastFullSyncAt
                        ))
                    }
                    return db.searchRequiredRevision(accountID: accountID)
                }
            }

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

            let equivalentDomains: [[String]]? = (syncResponse.hasContinuation ? nil : syncResponse.domains).map { domains in
                EquivalentDomainMatcher(domainsResponse: domains).groups.map { Array($0).sorted() }
            }

            try Task.checkCancellation()
            try await requireActiveSession(lease)
            let commitOutcome = try await mutationCoordinator.run { [
                database,
                preSyncSearchRevision,
                requirePersistedSession,
                preparedCiphersByID,
                attachmentsByCipherID,
                folderRowsByID,
                organizationRows,
                collectionRows,
                accountRow,
                syncStateRow,
                equivalentDomains,
                suppressOmissionDeletes,
                remoteKey = syncResponse.profile.key?.stringValue
            ] () async throws -> PullCommitOutcome in
                try Task.checkCancellation()
                try await self.requireActiveSession(lease)
                return try await database.inTransaction { db in
                    let persistedSession = try db.session(accountID: accountID)
                    if requirePersistedSession {
                        guard persistedSession?.sessionID == lease.sessionID else {
                            throw VaultCoreError.locked
                        }
                    } else if let persistedSession, persistedSession.sessionID != lease.sessionID {
                        throw VaultCoreError.locked
                    }

                    let latestAccount = try db.account(id: accountID)
                    if Self.didAccountKeyChange(
                        storedKey: latestAccount?.encUserKey,
                        remoteKey: remoteKey
                    ) {
                        return .accountKeyChanged
                    }

                    // A local online mutation committed while GET /api/sync was in flight.
                    // Abort this stale commit so newer local state is never overwritten or deleted.
                    if db.searchRequiredRevision(accountID: accountID) != preSyncSearchRevision {
                        return .stalePull
                    }

                    let existingCipherIDs = try db.inventoryIDs(accountID: accountID, kind: .cipher)
                    let existingFolderIDs = try db.inventoryIDs(accountID: accountID, kind: .folder)

                    let deleteCipherIDs: [String]
                    if suppressOmissionDeletes {
                        deleteCipherIDs = []
                    } else {
                        let serverCipherIDs = Set(preparedCiphersByID.keys)
                        deleteCipherIDs = existingCipherIDs.filter { !serverCipherIDs.contains($0) }.sorted()
                    }

                    let deleteFolderIDs: [String]
                    if suppressOmissionDeletes {
                        deleteFolderIDs = []
                    } else {
                        let serverFolderIDs = Set(folderRowsByID.keys)
                        deleteFolderIDs = existingFolderIDs.filter { !serverFolderIDs.contains($0) }.sorted()
                    }

                    let batch = SyncBatch(
                        accountID: accountID,
                        account: accountRow,
                        organizations: cleanMemberships ? organizationRows : nil,
                        collections: collectionRows,
                        upsertFolders: Array(folderRowsByID.values),
                        deleteFolderIDs: deleteFolderIDs,
                        upsertCiphers: Array(preparedCiphersByID.values),
                        deleteCipherIDs: deleteCipherIDs,
                        attachmentsByCipherID: attachmentsByCipherID,
                        equivalentDomains: equivalentDomains,
                        syncState: syncStateRow
                    )

                    let applyResult = try db.applySyncBatch(batch, coverage: coverage)
                    return .committed(
                        syncedCiphers: applyResult.appliedCiphers.count,
                        deletedCiphers: applyResult.deletedCipherIDs.count,
                        syncedFolders: applyResult.appliedFolders.count,
                        committedRevisionDate: syncStateRow.lastRevisionDate
                    )
                }
            }

            switch commitOutcome {
            case .stalePull:
                if attempt + 1 < Self.maxPullAttempts {
                    continue
                }
                // Exhausted retries under continuous concurrent local mutations: skip commit
                // without throwing or clobbering local state; lastRevisionDate stays cleared.
                return SyncOutcome(
                    skippedUnchanged: false,
                    droppedMessages: droppedMessages,
                    accountKeyChanged: false,
                    revisionDate: nil
                )
            case .accountKeyChanged:
                return SyncOutcome(
                    skippedUnchanged: false,
                    droppedMessages: droppedMessages,
                    accountKeyChanged: true,
                    revisionDate: revisionDateString
                )
            case .committed(let syncedCiphers, let deletedCiphers, let syncedFolders, let committedRevisionDate):
                return SyncOutcome(
                    skippedUnchanged: false,
                    syncedCiphers: syncedCiphers,
                    deletedCiphers: deletedCiphers,
                    syncedFolders: syncedFolders,
                    syncedOrganizations: cleanMemberships ? organizationRows.count : 0,
                    syncedCollections: collectionRows?.count ?? 0,
                    droppedMessages: droppedMessages,
                    accountKeyChanged: false,
                    revisionDate: committedRevisionDate
                )
            }
        }

        return SyncOutcome(skippedUnchanged: false, revisionDate: nil)
    }
}
