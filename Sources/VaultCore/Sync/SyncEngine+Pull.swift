import Foundation
import VaultPrimitives
import VaultAutoFillEngine

extension SyncEngine {
    /// Capture the remote watermark before fetching. Neither delivery nor
    /// projection results can retroactively advance the committed pull prefix.
    func pull(accountID: String, lease: AccountSessionLease, forceFullSync: Bool) async throws -> (SyncOutcome, DeliveryEvidence) {
        try validateLease(lease, for: accountID)
        try Task.checkCancellation()

        let permit = writerPermit(lease)
        let keyGeneration = await keyring.generation(for: accountID)
        try await database.requireSyncPermit(permit)
        let existingSyncState = try await database.syncState(accountID: accountID)

        var knownRevisionString: String?

        if !forceFullSync,
           let cachedRevision = existingSyncState?.lastRevisionDate,
           !cachedRevision.isEmpty {
            let revisionResponse = try await api.revisionDate(accountID: accountID, lease: lease)
            let serverRevision = Self.canonicalRevisionString(from: revisionResponse)
            knownRevisionString = serverRevision

            if Self.revisionDatesMatch(serverRevision, cachedRevision),
               try await database.outbox(accountID: accountID).isEmpty {
                try await database.requireSyncPermit(permit)
                return (SyncOutcome(
                    skippedUnchanged: true,
                    revisionDate: serverRevision ?? cachedRevision
                ), .direct)
            }
        }

        // Capture server revision watermark before GET /api/sync if not already polled,
        // ensuring concurrent remote edits are never missed by a future poll.
        if knownRevisionString == nil {
            if let revisionResponse = try? await api.revisionDate(accountID: accountID, lease: lease) {
                knownRevisionString = Self.canonicalRevisionString(from: revisionResponse)
            }
        }

        try Task.checkCancellation()

        // Leave a durable rescan obligation if the body is rejected or the
        // process dies during preparation. No network operation holds the writer.
        let sendGeneration = try await database.withSyncPermit(permit) { db in
            let state = try db.syncState(accountID: accountID)
            // An empty bootstrap store has no account FK or local work yet.
            if try (state == nil && db.account(id: accountID) != nil) || state?.lastRevisionDate != nil {
                try db.setSyncStateInCurrentTransaction(SyncStateRow(
                    accountID: accountID, lastRevisionDate: nil,
                    lastSecurityStamp: state?.lastSecurityStamp, lastFullSyncAt: state?.lastFullSyncAt
                ))
            }
            return try db.sendCacheGeneration(accountID: accountID)
        }
        let syncResponse = try await api.sync(
            accountID: accountID,
            lease: lease,
            excludeDomains: false
        )

        try await database.requireSyncPermit(permit)
        let remoteSubject = try await protocolSubject(for: accountID)
        guard syncResponse.profile.id == remoteSubject else {
            throw SyncError.profileAccountMismatch(
                expected: remoteSubject,
                actual: syncResponse.profile.id
            )
        }

        // Detect account user key rotation before modifying local data or flushing outbox.
        let existingAccount = try await database.account(id: accountID)
        if Self.didAccountKeyChange(
            storedKey: existingAccount?.encUserKey,
            remoteKey: syncResponse.profile.key?.stringValue
        ) {
            try await mutationCoordinator.run { [database] in
                try await database.withSyncPermit(permit) { db in
                    try db.parkOutboxForChangedAccountKey(accountID: accountID)
                }
            }
            return (SyncOutcome(
                skippedUnchanged: false,
                droppedMessages: Self.collectRawDecodeDrops(from: syncResponse),
                accountKeyChanged: true,
                revisionDate: knownRevisionString
            ), .direct)
        }

        // Collect soft-failed items and filter non-Type-2 ciphertexts.
        var droppedMessages = Self.collectRawDecodeDrops(from: syncResponse)
        if existingAccount?.encUserKey != nil, syncResponse.profile.key == nil {
            // Leave the rescan marker in place. Missing key evidence must not
            // replace local data, resolve creates or authorize a mutation.
            droppedMessages.append("Missing account key evidence")
            return (SyncOutcome(skippedUnchanged: false, droppedMessages: droppedMessages), .unverified)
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
        let cleanSendListing = syncResponse.hasCompleteSends

        // Install organization keys into VaultKeyring so organization ciphers can be
        // blind-indexed and decrypted for AutoFill.
        let orgKeyDrops = cleanMemberships ? await installOrganizationKeysIfUnlocked(
            accountID: accountID, profile: syncResponse.profile, generation: keyGeneration
        ) : []
        droppedMessages.append(contentsOf: orgKeyDrops)

        // Convert the incoming inventory once, before comparing it with local
        // pending work or computing omission-based deletes. A uniquely matched
        // folder may already be referenced by an item in this same pull.
        let bindings = try await database.incomingEntities(accountID: accountID)
        var incoming = bindings
        let (folderMatches, deferredFolders) = try await database.folderCreateMatches(
            accountID: accountID, remote: validFolders, clean: cleanFolderListing, bindings: bindings
        )
        if !deferredFolders.isEmpty {
            // A dependent item cannot be committed with an unresolved wire folder key.
            validFolders.removeAll { deferredFolders.contains($0.id) }
            validCiphers.removeAll { $0.folderId.map(deferredFolders.contains) == true }
            droppedMessages.append("Deferred ambiguous folder creation echoes and their dependent items.")
        }
        for (command, folder) in folderMatches {
            guard incoming.folders[folder.id] == nil else { throw VaultStorageError.constraintViolation("Folder already bound") }
            incoming.folders[folder.id] = command.entityID
        }
        validFolders = try validFolders.map {
            var folder = $0
            folder.id = try incoming.folder(folder.id)
            return folder
        }
        validCiphers = try validCiphers.map(incoming.cipher)
        guard Set(validFolders.map(\.id)).count == validFolders.count,
              Set(validCiphers.map(\.id)).count == validCiphers.count else {
            throw VaultStorageError.constraintViolation("Duplicate entity in sync inventory")
        }
        let previouslyBound = Set(bindings.ciphers.values)

        // Prepare storage rows, attachments, and blind indexes in memory outside DB locks.
        var isUnlocked = await keyring.isUnlocked(accountID: accountID)
        let existingCiphersByID: [String: CipherRow]
        if isUnlocked {
            let existingRows = (try? await database.ciphers(accountID: accountID, scope: .all)) ?? []
            existingCiphersByID = Dictionary(uniqueKeysWithValues: existingRows.map { ($0.id, $0) })
        } else {
            existingCiphersByID = [:]
        }

        var preparedCiphersByID: [String: (response: CipherResponse, row: CipherRow, payload: CipherPayload)] = [:]
        preparedCiphersByID.reserveCapacity(validCiphers.count)
        var attachmentsByCipherID: [String: [AttachmentRow]] = [:]
        var blindIndexesByCipherID: [String: [BlindIndexEntry]] = [:]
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

            preparedCiphersByID[cipher.id] = (cipher, row, payload)
            attachmentsByCipherID[cipher.id] = Self.makeAttachmentRows(from: cipher, accountID: accountID)

            // Skip blind-index recomputation when all indexed encrypted fields and revisionDate
            // match the existing SQLCipher row, avoiding redundant decryption on large vaults.
            let unchanged = Self.isCipherUnchangedForBlindIndex(
                existing: existingCiphersByID[cipher.id],
                incoming: row
            )
            if isUnlocked && !unchanged {
                do {
                    let entries = try await keyring.computeCipherBlindIndexes(
                        accountID: accountID,
                        payload: payload,
                        encCipherKey: cipher.key,
                        organizationID: cipher.organizationId
                    )
                    blindIndexesByCipherID[cipher.id] = entries.map {
                        BlindIndexEntry(scope: $0.scope, tokenHash: $0.tokenHash)
                    }
                } catch VaultKeyringError.locked {
                    // Keyring locked mid-sync: stop writing blind indexes so existing SQLCipher
                    // blind indexes are preserved rather than wiped to empty.
                    isUnlocked = false
                } catch {
                    // Preserve existing blind indexes if a transient or missing-key error occurs.
                }
            }
        }

        // Compute listing cleanliness AFTER encoding all ciphers so any payload encoding failure
        // suppresses omission-based deletions and `.unconfirmedCreate` reconciliation.
        let cleanCipherListing = cleanFolderListing && cleanCollectionListing && orgKeyDrops.isEmpty
            && !syncResponse.droppedPolicies
            && deferredFolders.isEmpty && syncResponse.hasCompleteCiphers
            && !hadUnsupportedCipher
            && !hadCipherEncodeFailure
        let suppressOmissionDeletes = !cleanCipherListing
        let coverage = InventoryCoverage(accountID: accountID, response: syncResponse,
                                         itemsReady: cleanCipherListing, collectionsReady: cleanCollectionListing)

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

        let sendsToCache: [SendResponse]? = cleanSendListing ? syncResponse.sends : nil

        struct MergeCandidate: Sendable {
            let row: OutboxRow
            let authoritativeFolderID: String?
            let localDeletedDate: Date?
            let localArchivedDate: Date?
            let remoteResponse: CipherResponse
            let remotePayload: CipherPayload
            let remoteRow: CipherRow
        }

        // Scope evidence for dispatch is independent of replacement authority.
        // Never project an unverified membership or unknown permission onto a personal item.
        let partial = !droppedMessages.isEmpty
        let allowItemEvidence = syncResponse.hasCompleteCiphers && !syncResponse.droppedPolicies
            && !hadCipherEncodeFailure
        let grantsForSends = cleanSendListing ? Dictionary(uniqueKeysWithValues: syncResponse.sends.map { ($0.id, $0) }) : nil

        // Short Read-Execute-CAS commit via VaultMutationCoordinator into ONE atomic transaction.
        let commitMetrics = try await mutationCoordinator.run { [
            database,
            preparedCiphersByID,
            attachmentsByCipherID,
            blindIndexesByCipherID,
            folderRowsByID,
            organizationRows,
            collectionRows,
            accountRow,
            sendsToCache,
            syncStateRow,
            cleanCipherListing,
            suppressOmissionDeletes,
            isUnlocked,
            existingSyncState,
            remoteKey = syncResponse.profile.key?.stringValue
        ] () async throws -> (
            accountKeyChanged: Bool,
            syncedCiphers: Int,
            deletedCiphers: Int,
            syncedFolders: Int,
            reconciledCreates: Int,
            mergeCandidates: [MergeCandidate],
            evidence: DeliveryEvidence
        ) in
            try await database.withSyncPermit(permit) { db in
                // Re-verify account key inside CAS section in case of concurrent rotation.
                let latestAccount = try db.account(id: accountID)
                if Self.didAccountKeyChange(
                    storedKey: latestAccount?.encUserKey,
                    remoteKey: remoteKey
                ) {
                    try db.parkOutboxForChangedAccountKey(accountID: accountID)
                    return (true, 0, 0, 0, 0, [], .direct)
                }

                let liveOutbox = try db.outbox(accountID: accountID)
                let pendingCipherIDs = try db.pendingEntityIDs(
                    accountID: accountID,
                    entityType: .cipher
                )
                let pendingFolderIDs = try db.pendingEntityIDs(
                    accountID: accountID,
                    entityType: .folder
                )
                let existingCipherIDs = try db.inventoryIDs(accountID: accountID, kind: .cipher)
                let existingFolderIDs = try db.inventoryIDs(accountID: accountID, kind: .folder)

                // Reconcile `.unconfirmedCreate` outbox rows only on a clean full listing
                // with a unique exact-ciphertext match.
                var reconciliations: [SyncUnconfirmedCreateReconciliation] = []
                var reconciledLocalIDs = Set<String>()

                // Never install a second working row for a possible echo. A later
                // complete pull may disambiguate it; previously known records are
                // never candidates for an unrelated local create.
                var candidateIDs: Set<String> = []
                let matches = Self.computeUniqueUnconfirmedCreateReconciliations(
                    outbox: liveOutbox,
                    pendingCipherIDs: pendingCipherIDs.union(previouslyBound).union(existingCipherIDs),
                    candidateIDs: &candidateIDs,
                    preparedCiphersByID: preparedCiphersByID
                )
                if cleanCipherListing {
                    reconciliations = matches
                    reconciledLocalIDs = Set(matches.map(\.localEntityID))
                }

                var upsertCiphers: [CipherRow] = []
                upsertCiphers.reserveCapacity(preparedCiphersByID.count)
                var batchAttachments: [String: [AttachmentRow]] = [:]
                var batchBlindIndexes: [String: [BlindIndexEntry]] = [:]

                let successors = Set(liveOutbox.filter { $0.entityType == .cipher && $0.opType == .update }.map(\.entityID))
                let tombstones = Set(liveOutbox.filter { $0.entityType == .cipher && $0.opType == .delete }.map(\.entityID))
                let sourceByServerID = Dictionary(uniqueKeysWithValues: reconciliations.map { ($0.serverCipher.id, $0.localEntityID) })
                for (cipherID, entry) in preparedCiphersByID {
                    if let source = sourceByServerID[cipherID] {
                        // The create can confirm after local deletion. Do not recreate its
                        // indexes or attachments when only a tombstone remains.
                        guard !tombstones.contains(source) else { continue }
                        batchAttachments[source] = attachmentsByCipherID[cipherID]?.map { attachment in
                            AttachmentRow(id: attachment.id, accountID: accountID, cipherID: source,
                                          encKey: attachment.encKey, encFileName: attachment.encFileName,
                                          fileSize: attachment.fileSize, url: attachment.url)
                        }
                        if !successors.contains(source) { batchBlindIndexes[source] = blindIndexesByCipherID[cipherID] }
                        continue
                    }
                    if pendingCipherIDs.contains(cipherID) || candidateIDs.contains(cipherID) {
                        // Preserve local pending/conflicted mutation until resolved.
                        continue
                    }
                    upsertCiphers.append(entry.row)
                    if let att = attachmentsByCipherID[cipherID] {
                        batchAttachments[cipherID] = att
                    }
                    if let indexes = blindIndexesByCipherID[cipherID] {
                        batchBlindIndexes[cipherID] = indexes
                    }
                }

                let deleteCipherIDs: [String]
                if suppressOmissionDeletes {
                    deleteCipherIDs = []
                } else {
                    let serverCipherIDs = Set(preparedCiphersByID.keys)
                    deleteCipherIDs = existingCipherIDs.filter { localID in
                        !serverCipherIDs.contains(localID)
                            && !pendingCipherIDs.contains(localID)
                            && !reconciledLocalIDs.contains(localID)
                    }.sorted()
                }

                let upsertFolders = folderRowsByID.values.filter { !pendingFolderIDs.contains($0.id) }
                let deleteFolderIDs: [String]
                if suppressOmissionDeletes {
                    deleteFolderIDs = []
                } else {
                    let serverFolderIDs = Set(folderRowsByID.keys)
                    deleteFolderIDs = existingFolderIDs.filter { localID in
                        !serverFolderIDs.contains(localID) && !pendingFolderIDs.contains(localID)
                    }.sorted()
                }

                let equivalentDomains: [[String]]? = (syncResponse.hasContinuation ? nil : syncResponse.domains).map { domains in
                    EquivalentDomainMatcher(domainsResponse: domains).groups.map { Array($0).sorted() }
                }

                let cacheUnchanged = try db.sendCacheGeneration(accountID: accountID) == sendGeneration
                let effectiveSendsToCache = cacheUnchanged ? sendsToCache : nil

                let batch = SyncBatch(
                    accountID: accountID,
                    account: accountRow,
                    organizations: cleanMemberships ? organizationRows : nil,
                    collections: collectionRows,
                    upsertFolders: upsertFolders,
                    deleteFolderIDs: deleteFolderIDs,
                    unconfirmedCreateReconciliations: reconciliations,
                    upsertCiphers: upsertCiphers,
                    deleteCipherIDs: deleteCipherIDs,
                    attachmentsByCipherID: batchAttachments,
                    blindIndexesByCipherID: batchBlindIndexes,
                    sends: effectiveSendsToCache,
                    equivalentDomains: equivalentDomains,
                    syncState: syncStateRow
                )

                // A different runtime can commit a binding while this pull is
                // preparing encrypted rows. Never apply a stale translation.
                guard try db.incomingEntities(accountID: accountID) == bindings else {
                    throw VaultCoreError.conflict("Local identities changed during sync. Sync again.")
                }
                for (command, folder) in folderMatches {
                    guard try db.outboxRowsForEntity(accountID: accountID, entityType: .folder, entityID: command.entityID)
                        .contains(command) else { throw VaultCoreError.conflict("Folder changed during reconciliation.") }
                    try db.finalizeFolderOutboxWrite(expected: command, serverFolder: folder)
                }
                try db.applySyncBatch(batch, permit: permit, coverage: coverage)

                if cleanCipherListing {
                    for row in liveOutbox where row.entityType == .cipher
                        && row.opType == .create
                        && row.issue == .unconfirmedCreate
                        && !reconciledLocalIDs.contains(row.entityID) {
                        try db.recordUnconfirmedCreateVerificationMiss(
                            commandID: row.id,
                            now: self.nowProvider(),
                            jitterFraction: DeliveryBackoffPolicy.currentJitterFraction()
                        )
                    }
                }

                if !partial, let grantsForSends, !liveOutbox.isEmpty {
                    try db.checkMetadataHeads(liveOutbox, folders: folderRowsByID, sends: grantsForSends)
                }

                // Detect concurrent remote edits, revoked edit permissions, lifecycle transitions
                // (trash/restore or archive/unarchive), or remote deletion BEFORE flushing queued
                // updates or deletes. Vaultwarden does not always enforce `lastKnownRevisionDate`
                // server-side, so comparing against the fresh `/api/sync` snapshot prevents silent
                // last-write-wins overwrites or destructive deletes of another device's newer changes.
                //
                // When the vault is unlocked and a common-ancestor `basePayloadJSON` was captured,
                // defer pure revision-advance conflicts to field-level 3-way merge outside the DB lock.
                var mergeCandidates: [MergeCandidate] = []
                // Only the head has a remote ancestor. Successors must wait for
                // their predecessor's receipt before comparing versions.
                var seen = Set<String>()
                let heads = liveOutbox.filter { $0.entityType == .cipher && seen.insert($0.entityID).inserted }
                for row in heads where row.opType == .update && row.issue == nil {
                    let authoritativeFolderID = try db.outboxFolderID(
                        id: row.id,
                        accountID: accountID
                    )
                    if let remote = preparedCiphersByID[row.entityID] {
                        let remoteAdvanced = Self.isRemoteAdvanced(
                            lastKnownRevisionDate: row.lastKnownRevisionDate,
                            remoteRevision: remote.response.revision
                        )
                        let localRow = try db.cipher(id: row.entityID, accountID: accountID)
                        let mustFailClosed = Self.mustFailClosedOnRemoteState(
                            localRow: localRow,
                            expectedBasePayloadJSON: row.basePayloadJSON,
                            remoteResponse: remote.response
                        )

                        if mustFailClosed {
                            _ = try db.setOutboxIssue(
                                expected: row,
                                expectedFolderID: authoritativeFolderID,
                                issue: .updateConflict
                            )
                        } else if remoteAdvanced {
                            if isUnlocked, row.basePayloadJSON != nil, try !db.hasAttempt(commandID: row.id) {
                                mergeCandidates.append(
                                    MergeCandidate(
                                        row: row,
                                        authoritativeFolderID: authoritativeFolderID,
                                        localDeletedDate: localRow?.deletedDate.flatMap(BitwardenJSON.parseISO8601Date),
                                        localArchivedDate: localRow?.archivedDate.flatMap(BitwardenJSON.parseISO8601Date),
                                        remoteResponse: remote.response,
                                        remotePayload: remote.payload,
                                        remoteRow: remote.row
                                    )
                                )
                            } else {
                                _ = try db.setOutboxIssue(
                                    expected: row,
                                    expectedFolderID: authoritativeFolderID,
                                    issue: .updateConflict
                                )
                            }
                        }
                    } else if !suppressOmissionDeletes {
                        _ = try db.setOutboxIssue(
                            expected: row,
                            expectedFolderID: authoritativeFolderID,
                            issue: .updateConflict
                        )
                    }
                }

                // An absent or read-only target cannot authorize a lifecycle
                // change, even on an otherwise complete response.
                for row in heads where row.issue == nil && ![.create, .update].contains(row.opType) {
                    guard let target = preparedCiphersByID[row.entityID] else {
                        if !suppressOmissionDeletes {
                            _ = try db.setOutboxIssue(expected: row, issue: row.opType == .delete ? .deleteConflict : .updateConflict)
                        }
                        continue
                    }
                    if target.response.edit == false {
                        _ = try db.setOutboxIssue(expected: row, issue: .validationRejected)
                    } else if row.opType == .updateCollections, !partial,
                              try !db.validateCollectionChange(row, target: target.response, memberships: organizationRows,
                                                               collections: syncResponse.collections) {
                        _ = try db.setOutboxIssue(expected: row, issue: .updateConflict)
                    }
                }

                // Guard queued `.delete` operations: if another device edited the cipher while we
                // deleted it offline (`remoteAdvanced == true`), park `.updateConflict` instead of
                // silently destroying the remote edits.
                for row in heads where row.opType == .delete && row.issue == nil {
                    if let remote = preparedCiphersByID[row.entityID] {
                        let referenceRevision = row.lastKnownRevisionDate ?? existingSyncState?.lastRevisionDate
                        if Self.isRemoteAdvanced(
                            lastKnownRevisionDate: referenceRevision,
                            remoteRevision: remote.response.revision
                        ) {
                            _ = try db.setOutboxIssue(expected: row, issue: .updateConflict)
                        }
                    }
                }

                var parents = [Int64: String]()
                var targets = [String: CipherRow]()
                if partial, allowItemEvidence {
                    for head in heads {
                        if head.opType == .create || head.opType == .update {
                            parents[head.id] = try db.outboxFolderID(id: head.id, accountID: accountID)
                        }
                        if let target = preparedCiphersByID[head.entityID], target.response.edit == true,
                           target.response.organizationId == nil, target.response.collectionIds?.isEmpty != false {
                            targets[head.entityID] = target.row
                        }
                    }
                }
                return (
                    false,
                    upsertCiphers.count + reconciliations.count,
                    deleteCipherIDs.count,
                    upsertFolders.count,
                    reconciliations.count,
                    mergeCandidates,
                    partial ? .partial(PartialInventory(
                        permit: permit, commands: Dictionary(uniqueKeysWithValues: liveOutbox.map { ($0.id, $0) }),
                        parents: parents, items: allowItemEvidence ? targets : nil, folders: cleanFolderListing ? folderRowsByID : nil,
                        sends: cacheUnchanged ? grantsForSends : nil,
                        protectedKey: !syncResponse.hasContinuation && !syncResponse.droppedPolicies ? remoteKey : nil
                    )) : .complete(permit, key: remoteKey, commands: Dictionary(uniqueKeysWithValues: liveOutbox.map { ($0.id, $0) }))
                )
            }
        }

        if commitMetrics.accountKeyChanged {
            return (SyncOutcome(
                skippedUnchanged: false,
                droppedMessages: droppedMessages,
                accountKeyChanged: true,
                revisionDate: revisionDateString
            ), .direct)
        }

        // Resolve eligible offline cipher update conflicts via field-level 3-way merge outside
        // `mutationCoordinator` so crypto runs lock-free, committing each merged update via CAS.
        var merged = [Int64: OutboxRow]()
        for candidate in commitMetrics.mergeCandidates {
            try Task.checkCancellation()
            let applied = try await attemptThreeWayMerge(
                permit: permit, accountID: accountID,
                row: candidate.row,
                authoritativeFolderID: candidate.authoritativeFolderID,
                localDeletedDate: candidate.localDeletedDate,
                localArchivedDate: candidate.localArchivedDate,
                remoteResponse: candidate.remoteResponse,
                remotePayload: candidate.remotePayload,
                remoteRow: candidate.remoteRow
            )
            if let applied { merged[applied.id] = applied }
        }
        var evidence = commitMetrics.evidence
        if !merged.isEmpty, case .complete(let origin, let key, let commands) = evidence {
            evidence = .complete(origin, key: key, commands: commands.merging(merged) { _, latest in latest })
        }

        return (SyncOutcome(
            skippedUnchanged: false,
            syncedCiphers: commitMetrics.syncedCiphers,
            deletedCiphers: commitMetrics.deletedCiphers,
            syncedFolders: commitMetrics.syncedFolders,
            syncedOrganizations: cleanMemberships ? organizationRows.count : 0,
            syncedCollections: collectionRows?.count ?? 0,
            reconciledCreates: commitMetrics.reconciledCreates,
            mergedConflicts: merged.count,
            droppedMessages: droppedMessages,
            accountKeyChanged: false,
            revisionDate: syncStateRow.lastRevisionDate
        ), evidence)
    }
}
