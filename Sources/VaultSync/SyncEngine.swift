import Foundation
import VaultCrypto
import VaultKeyring
import VaultNetwork
import VaultProtocol
import VaultStorage

/// Multi-account vault synchronization, outbox flushing, SignalR push handling,
/// and incremental AutoFill credential identity publishing engine.
public actor SyncEngine {
    let api: any VaultSyncAPI
    let database: VaultDatabase
    let keyring: VaultKeyring
    let mutationCoordinator: VaultMutationCoordinator
    let identityPublisher: any CredentialIdentityPublishing
    private let nowProvider: @Sendable () -> Date

    /// Serializes calls to `identityPublisher` and cache updates without blocking
    /// unrelated database mutations or network I/O.
    let identityPublishCoordinator = VaultMutationCoordinator()

    /// Per-account single-flight coordinators serializing `syncIfNeeded` and `flushOutbox`
    /// across actor suspension points so overlapping manual syncs and SignalR pushes never
    /// issue duplicate full syncs or race on outbox row flushes.
    private var accountSyncCoordinators: [String: VaultMutationCoordinator] = [:]

    func syncCoordinator(for accountID: String) -> VaultMutationCoordinator {
        if let existing = accountSyncCoordinators[accountID] {
            return existing
        }
        let created = VaultMutationCoordinator()
        accountSyncCoordinators[accountID] = created
        return created
    }

    /// Tracks the last published AutoFill credential identities per account and cipher.
    var publishedIdentitiesByCipher: [String: [String: Set<PublishedCredentialIdentity>]] = [:]
    /// Accounts whose OS credential store has been initialized via `replaceAll` in this process.
    var initializedIdentityAccounts: Set<String> = []
    /// Monotonic ABA-fencing generation counter incremented on every identity write attempt.
    var identityWriteGenerations: [String: UInt64] = [:]
    /// Per-account epoch bumped on full syncs and account clears to fence stale incremental diffs.
    var accountIdentityEpochs: [String: UInt64] = [:]
    /// Per-(account, cipher) generation bumped on targeted incremental updates.
    var cipherIdentityGenerations: [String: [String: UInt64]] = [:]

    public init(
        api: any VaultSyncAPI,
        database: VaultDatabase,
        keyring: VaultKeyring,
        mutationCoordinator: VaultMutationCoordinator = VaultMutationCoordinator(),
        identityPublisher: any CredentialIdentityPublishing = NoopCredentialIdentityPublisher(),
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.api = api
        self.database = database
        self.keyring = keyring
        self.mutationCoordinator = mutationCoordinator
        self.identityPublisher = identityPublisher
        self.nowProvider = now
    }

    // MARK: - Public Inspection

    /// Returns the currently tracked AutoFill credential identities published for `accountID`.
    public func publishedIdentities(for accountID: String) -> Set<PublishedCredentialIdentity> {
        guard let byCipher = publishedIdentitiesByCipher[accountID] else {
            return []
        }
        var combined = Set<PublishedCredentialIdentity>()
        for set in byCipher.values {
            combined.formUnion(set)
        }
        return combined
    }

    /// Returns the current monotonic AutoFill identity write generation for `accountID`.
    public func identityWriteGeneration(for accountID: String) -> UInt64 {
        identityWriteGenerations[accountID] ?? 0
    }

    // MARK: - Sync Entry Points

    /// Synchronizes `accountID` with the server.
    ///
    /// - When `!forceFullSync` and `sync_state.lastRevisionDate` is present, polls
    ///   `GET /api/accounts/revision-date` first; if unchanged and the local outbox is empty,
    ///   returns immediately with `skippedUnchanged: true` without invoking `GET /api/sync`.
    /// - Network I/O executes completely outside `VaultMutationCoordinator`; local commits
    ///   execute atomically via `VaultDatabase.applySyncBatch(_:)`.
    public func syncIfNeeded(
        accountID: String,
        lease: AccountSessionLease,
        forceFullSync: Bool = false
    ) async throws -> SyncOutcome {
        try validateLease(lease, for: accountID)
        try Task.checkCancellation()
        let coordinator = syncCoordinator(for: accountID)
        return try await coordinator.run {
            try await self.performSyncIfNeeded(
                accountID: accountID,
                lease: lease,
                forceFullSync: forceFullSync
            )
        }
    }

    private func performSyncIfNeeded(
        accountID: String,
        lease: AccountSessionLease,
        forceFullSync: Bool
    ) async throws -> SyncOutcome {
        try validateLease(lease, for: accountID)
        try Task.checkCancellation()

        let existingSyncState = try await database.syncState(accountID: accountID)
        let initialOutbox = try await database.outbox(accountID: accountID)

        var knownRevisionString: String?

        if !forceFullSync,
           let cachedRevision = existingSyncState?.lastRevisionDate,
           !cachedRevision.isEmpty {
            let revisionResponse = try await api.revisionDate(accountID: accountID, lease: lease)
            let serverRevision = Self.canonicalRevisionString(from: revisionResponse)
            knownRevisionString = serverRevision

            if initialOutbox.isEmpty,
               Self.revisionDatesMatch(serverRevision, cachedRevision) {
                return SyncOutcome(
                    skippedUnchanged: true,
                    revisionDate: serverRevision ?? cachedRevision
                )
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

        // Fetch full vault snapshot outside any database or coordinator lock.
        let syncResponse = try await api.sync(
            accountID: accountID,
            lease: lease,
            excludeDomains: true
        )

        guard syncResponse.profile.id == accountID else {
            throw SyncError.profileAccountMismatch(
                expected: accountID,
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
                try await database.parkOutboxForChangedAccountKey(accountID: accountID)
            }
            return SyncOutcome(
                skippedUnchanged: false,
                droppedMessages: Self.collectRawDecodeDrops(from: syncResponse),
                accountKeyChanged: true,
                revisionDate: knownRevisionString
            )
        }

        // Collect soft-failed items and filter non-Type-2 ciphertexts.
        var droppedMessages = Self.collectRawDecodeDrops(from: syncResponse)

        var validCiphers: [CipherResponse] = []
        validCiphers.reserveCapacity(syncResponse.ciphers.count)
        var hadNonType2Cipher = false
        for cipher in syncResponse.ciphers {
            if let invalidType = Self.firstNonType2EncryptionType(in: cipher) {
                hadNonType2Cipher = true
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

        let cleanFolderListing = syncResponse.droppedFolderErrors.isEmpty && !hadNonType2Folder
        let cleanCollectionListing = syncResponse.droppedCollectionErrors.isEmpty && !hadNonType2Collection
        let cleanSendListing = syncResponse.droppedSendErrors.isEmpty

        // Install organization keys into VaultKeyring so organization ciphers can be
        // blind-indexed and decrypted for AutoFill.
        let orgKeyDrops = await installOrganizationKeysIfUnlocked(
            accountID: accountID,
            profile: syncResponse.profile
        )
        droppedMessages.append(contentsOf: orgKeyDrops)

        // Prepare storage rows, attachments, and blind indexes in memory outside DB locks.
        var isUnlocked = await keyring.isUnlocked(accountID: accountID)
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

            if isUnlocked {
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
        let cleanCipherListing = syncResponse.droppedCipherErrors.isEmpty
            && !hadNonType2Cipher
            && !hadCipherEncodeFailure
        let suppressOmissionDeletes = !cleanCipherListing || !cleanFolderListing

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
                enabled: org.enabled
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
                        revisionDate: BitwardenJSON.formatISO8601Date(folder.revisionDate)
                    )
                )
            }
        )

        let syncStateRow = SyncStateRow(
            accountID: accountID,
            lastRevisionDate: revisionDateString,
            lastSecurityStamp: syncResponse.profile.securityStamp,
            lastFullSyncAt: BitwardenJSON.formatISO8601Date(nowProvider())
        )

        let sendsToCache: [SendResponse]? = cleanSendListing ? syncResponse.sends : nil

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
            remoteKey = syncResponse.profile.key?.stringValue
        ] () async throws -> (
            accountKeyChanged: Bool,
            syncedCiphers: Int,
            deletedCiphers: Int,
            syncedFolders: Int,
            reconciledCreates: Int
        ) in
            // Re-verify account key inside CAS section in case of concurrent rotation.
            let latestAccount = try await database.account(id: accountID)
            if Self.didAccountKeyChange(
                storedKey: latestAccount?.encUserKey,
                remoteKey: remoteKey
            ) {
                try await database.parkOutboxForChangedAccountKey(accountID: accountID)
                return (true, 0, 0, 0, 0)
            }

            let liveOutbox = try await database.outbox(accountID: accountID)
            let pendingCipherIDs = try await database.pendingEntityIDs(
                accountID: accountID,
                entityType: .cipher
            )
            let pendingFolderIDs = try await database.pendingEntityIDs(
                accountID: accountID,
                entityType: .folder
            )
            let existingCipherIDs = Set(
                try await database.ciphers(accountID: accountID, scope: .all).map(\.id)
            )
            let existingFolderIDs = Set(
                try await database.folders(accountID: accountID).map(\.id)
            )

            // Reconcile `.unconfirmedCreate` outbox rows only on a clean full listing
            // with a unique exact-ciphertext match.
            var reconciliations: [SyncUnconfirmedCreateReconciliation] = []
            var reconciledServerIDs = Set<String>()
            var reconciledLocalIDs = Set<String>()

            if cleanCipherListing {
                let matches = Self.computeUniqueUnconfirmedCreateReconciliations(
                    outbox: liveOutbox,
                    pendingCipherIDs: pendingCipherIDs,
                    preparedCiphersByID: preparedCiphersByID
                )
                reconciliations = matches
                for match in matches {
                    reconciledServerIDs.insert(match.serverCipher.id)
                    reconciledLocalIDs.insert(match.localEntityID)
                }
            }

            var upsertCiphers: [CipherRow] = []
            upsertCiphers.reserveCapacity(preparedCiphersByID.count)
            var batchAttachments: [String: [AttachmentRow]] = [:]
            var batchBlindIndexes: [String: [BlindIndexEntry]] = [:]

            for (cipherID, entry) in preparedCiphersByID {
                if reconciledServerIDs.contains(cipherID) {
                    // Reconciled ciphers are upserted by `finalizeOutboxWriteInCurrentTransaction`;
                    // attach their server attachments and blind indexes in the same transaction.
                    if let att = attachmentsByCipherID[cipherID] {
                        batchAttachments[cipherID] = att
                    }
                    if let indexes = blindIndexesByCipherID[cipherID] {
                        batchBlindIndexes[cipherID] = indexes
                    }
                    continue
                }
                if pendingCipherIDs.contains(cipherID) {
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

            let batch = SyncBatch(
                accountID: accountID,
                account: accountRow,
                organizations: organizationRows,
                collections: collectionRows,
                upsertFolders: upsertFolders,
                deleteFolderIDs: deleteFolderIDs,
                unconfirmedCreateReconciliations: reconciliations,
                upsertCiphers: upsertCiphers,
                deleteCipherIDs: deleteCipherIDs,
                attachmentsByCipherID: batchAttachments,
                blindIndexesByCipherID: batchBlindIndexes,
                sends: sendsToCache,
                syncState: syncStateRow
            )

            try await database.applySyncBatch(batch)

            // Detect concurrent remote edits, remote trash/archive, or remote deletion BEFORE
            // flushing queued updates. Vaultwarden does not always enforce `lastKnownRevisionDate`
            // server-side, so comparing against the fresh `/api/sync` snapshot prevents silent
            // last-write-wins overwrites of another device's newer changes.
            for row in liveOutbox where row.entityType == .cipher && row.opType == .update && row.issue == nil {
                if let remote = preparedCiphersByID[row.entityID] {
                    let remoteAdvanced: Bool
                    if let knownRaw = row.lastKnownRevisionDate,
                       let knownDate = BitwardenJSON.parseISO8601Date(knownRaw) {
                        remoteAdvanced = remote.response.revisionDate.timeIntervalSince(knownDate) > 0.001
                    } else {
                        remoteAdvanced = false
                    }
                    // Only treat remote trash/archive as a conflict when the cipher was NOT already
                    // trashed/archived locally before the offline edit.
                    let localRow = try? await database.cipher(id: row.entityID, accountID: accountID)
                    let remoteBecameDeleted = remote.response.deletedDate != nil && localRow?.deletedDate == nil
                    let remoteBecameArchived = remote.response.archivedDate != nil && localRow?.archivedDate == nil
                    if remoteAdvanced || remoteBecameDeleted || remoteBecameArchived {
                        _ = try await database.setOutboxIssue(expected: row, issue: .updateConflict)
                    }
                } else if !suppressOmissionDeletes {
                    _ = try await database.setOutboxIssue(expected: row, issue: .updateConflict)
                }
            }

            return (
                false,
                upsertCiphers.count + reconciliations.count,
                deleteCipherIDs.count,
                upsertFolders.count,
                reconciliations.count
            )
        }

        if commitMetrics.accountKeyChanged {
            return SyncOutcome(
                skippedUnchanged: false,
                droppedMessages: droppedMessages,
                accountKeyChanged: true,
                revisionDate: revisionDateString
            )
        }

        // Flush any unblocked outbox mutations after verifying account key and applying server state.
        // Intentionally keep `sync_state.lastRevisionDate` at the `/api/sync` watermark (`revisionDateString`)
        // rather than advancing to a post-flush `revisionDate`, so concurrent remote edits from other
        // devices between `/api/sync` and flush completion are never silently skipped.
        var flushedOperations = 0
        do {
            flushedOperations = try await flushOutboxInternal(
                accountID: accountID,
                lease: lease,
                publishIdentities: false
            )
        } catch {
            // Ensure AutoFill reflects the committed sync batch even if a subsequent flush fails.
            await publishAllIdentities(accountID: accountID)
            throw error
        }

        // Publish AutoFill credential identities (replaceAll on first init, incremental diff thereafter).
        await publishAllIdentities(accountID: accountID)

        return SyncOutcome(
            skippedUnchanged: false,
            syncedCiphers: commitMetrics.syncedCiphers,
            deletedCiphers: commitMetrics.deletedCiphers,
            syncedFolders: commitMetrics.syncedFolders,
            syncedOrganizations: organizationRows.count,
            syncedCollections: collectionRows?.count ?? 0,
            reconciledCreates: commitMetrics.reconciledCreates,
            flushedOutboxOperations: flushedOperations,
            droppedMessages: droppedMessages,
            accountKeyChanged: false,
            revisionDate: revisionDateString
        )
    }

    // MARK: - SignalR Push Integration

    /// Handles a parsed SignalR `PushNotification` by triggering a full sync for vault/cipher/folder/send
    /// updates, clearing AutoFill identities on `.logOut`, or ignoring non-sync events like `.authRequest`.
    @discardableResult
    public func handlePushNotification(
        _ notification: PushNotification,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> SyncOutcome? {
        try validateLease(lease, for: accountID)

        switch notification {
        case .syncCipherUpdate,
             .syncCipherCreate,
             .syncCipherDelete,
             .syncFolderUpdate,
             .syncFolderDelete,
             .syncVault,
             .syncCiphers,
             .syncSettings,
             .syncSendCreate,
             .syncSendUpdate,
             .syncSendDelete:
            return try await syncIfNeeded(
                accountID: accountID,
                lease: lease,
                forceFullSync: true
            )

        case .logOut:
            await clearPublishedIdentities(accountID: accountID)
            return nil

        case .authRequest:
            return nil
        }
    }
}
