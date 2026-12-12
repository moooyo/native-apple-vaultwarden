import Foundation
import VaultCrypto
import VaultFido2
import VaultGenerators
import VaultKeyring
import VaultNetwork
import VaultProtocol
import VaultStorage

/// Multi-account vault synchronization, outbox flushing, SignalR push handling,
/// and incremental AutoFill credential identity publishing engine.
public actor SyncEngine {
    private let api: any VaultSyncAPI
    private let database: VaultDatabase
    private let keyring: VaultKeyring
    private let mutationCoordinator: VaultMutationCoordinator
    private let identityPublisher: any CredentialIdentityPublishing
    private let nowProvider: @Sendable () -> Date

    /// Serializes calls to `identityPublisher` and cache updates without blocking
    /// unrelated database mutations or network I/O.
    private let identityPublishCoordinator = VaultMutationCoordinator()

    /// Per-account single-flight coordinators serializing `syncIfNeeded` and `flushOutbox`
    /// across actor suspension points so overlapping manual syncs and SignalR pushes never
    /// issue duplicate full syncs or race on outbox row flushes.
    private var accountSyncCoordinators: [String: VaultMutationCoordinator] = [:]

    private func syncCoordinator(for accountID: String) -> VaultMutationCoordinator {
        if let existing = accountSyncCoordinators[accountID] {
            return existing
        }
        let created = VaultMutationCoordinator()
        accountSyncCoordinators[accountID] = created
        return created
    }

    /// Tracks the last published AutoFill credential identities per account and cipher.
    private var publishedIdentitiesByCipher: [String: [String: Set<PublishedCredentialIdentity>]] = [:]
    /// Accounts whose OS credential store has been initialized via `replaceAll` in this process.
    private var initializedIdentityAccounts: Set<String> = []
    /// Monotonic ABA-fencing generation counter incremented on every identity write attempt.
    private var identityWriteGenerations: [String: UInt64] = [:]
    /// Per-account epoch bumped on full syncs and account clears to fence stale incremental diffs.
    private var accountIdentityEpochs: [String: UInt64] = [:]
    /// Per-(account, cipher) generation bumped on targeted incremental updates.
    private var cipherIdentityGenerations: [String: [String: UInt64]] = [:]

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

        let cleanCipherListing = syncResponse.droppedCipherErrors.isEmpty && !hadNonType2Cipher
        let cleanFolderListing = syncResponse.droppedFolderErrors.isEmpty && !hadNonType2Folder
        let cleanCollectionListing = syncResponse.droppedCollectionErrors.isEmpty && !hadNonType2Collection
        let cleanSendListing = syncResponse.droppedSendErrors.isEmpty
        // Suppress omission-based deletions whenever any cipher or folder failed to decode.
        let suppressOmissionDeletes = !cleanCipherListing || !cleanFolderListing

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

        for cipher in validCiphers {
            let payload = CipherPayload(from: cipher)
            let row: CipherRow
            do {
                row = try Self.makeCipherRow(from: cipher, payload: payload, accountID: accountID)
            } catch {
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

    // MARK: - Lock-Free Outbox Flush

    /// Flushes all unblocked (`issue == nil`) outbox operations for `accountID` in FIFO order.
    ///
    /// Network calls execute strictly outside `VaultMutationCoordinator`; local state transitions
    /// (such as claim-before-POST and atomic finalization) use brief CAS commits.
    @discardableResult
    public func flushOutbox(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> Int {
        try validateLease(lease, for: accountID)
        let coordinator = syncCoordinator(for: accountID)
        return try await coordinator.run {
            try await self.flushOutboxInternal(
                accountID: accountID,
                lease: lease,
                publishIdentities: true
            )
        }
    }

    private func flushOutboxInternal(
        accountID: String,
        lease: AccountSessionLease,
        publishIdentities: Bool
    ) async throws -> Int {
        let rows = try await database.outbox(accountID: accountID)
        guard !rows.isEmpty else { return 0 }

        // Topological ordering: flush `.folder` `.create` operations strictly before `.cipher`
        // operations so a coalesced `cipher.create` referencing a later-created offline folder
        // never reaches the server with an unmapped local folder UUID.
        let orderedRows = rows.sorted { lhs, rhs in
            let lhsPriority = (lhs.entityType == .folder && lhs.opType == .create) ? 0 : 1
            let rhsPriority = (rhs.entityType == .folder && rhs.opType == .create) ? 0 : 1
            if lhsPriority != rhsPriority {
                return lhsPriority < rhsPriority
            }
            return lhs.id < rhs.id
        }

        var flushedCount = 0
        var changedCipherIDs = Set<String>()

        for row in orderedRows {
            try Task.checkCancellation()
            guard row.issue == nil else { continue }

            switch (row.entityType, row.opType) {
            case (.cipher, .create):
                if let affectedIDs = try await flushCipherCreate(
                    row: row,
                    accountID: accountID,
                    lease: lease
                ) {
                    flushedCount += 1
                    changedCipherIDs.formUnion(affectedIDs)
                }

            case (.cipher, .update):
                if let affectedID = try await flushCipherUpdate(
                    row: row,
                    accountID: accountID,
                    lease: lease
                ) {
                    flushedCount += 1
                    changedCipherIDs.insert(affectedID)
                }

            case (.cipher, .delete):
                if let affectedIDs = try await flushCipherDelete(
                    row: row,
                    accountID: accountID,
                    lease: lease
                ) {
                    flushedCount += 1
                    changedCipherIDs.formUnion(affectedIDs)
                }

            case (.folder, .create):
                if try await flushFolderCreate(row: row, accountID: accountID, lease: lease) {
                    flushedCount += 1
                }

            case (.folder, .update):
                if try await flushFolderUpdate(row: row, accountID: accountID, lease: lease) {
                    flushedCount += 1
                }

            case (.folder, .delete):
                if try await flushFolderDelete(row: row, accountID: accountID, lease: lease) {
                    flushedCount += 1
                }
            }
        }

        if publishIdentities, !changedCipherIDs.isEmpty {
            await publishIncrementalDiff(
                accountID: accountID,
                changedCipherIDs: Array(changedCipherIDs)
            )
        }

        return flushedCount
    }

    private func flushCipherCreate(
        row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> [String]? {
        let decodedPayload: OutboxCipherPayload
        do {
            decodedPayload = try OutboxCipherPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await mutationCoordinator.run { [database] in
                try await database.setOutboxIssue(expected: row, issue: .validationRejected)
            }
            return nil
        }

        let authoritativeFolderID: String?
        do {
            authoritativeFolderID = try await database.outboxFolderID(
                id: row.id,
                accountID: accountID
            )
        } catch VaultStorageError.notFound {
            return nil
        }
        var effectivePayload = decodedPayload
        effectivePayload.folderId = authoritativeFolderID

        let request = effectivePayload.toCipherRequest(
            lastKnownRevisionDate: nil,
            encryptedFor: accountID
        )
        let collectionIDs = effectivePayload.payload.collectionIds ?? []

        // Claim-before-POST: mark `.unconfirmedCreate` atomically before any network I/O.
        let claimed = try await mutationCoordinator.run { [database] in
            try await database.setOutboxIssue(expected: row, issue: .unconfirmedCreate)
        }
        guard claimed else {
            return nil
        }

        let claimedRow = OutboxRow(
            id: row.id,
            accountID: row.accountID,
            opType: row.opType,
            entityType: row.entityType,
            entityID: row.entityID,
            payloadJSON: row.payloadJSON,
            lastKnownRevisionDate: row.lastKnownRevisionDate,
            issue: .unconfirmedCreate,
            createdAt: row.createdAt
        )

        // Perform network POST outside VaultMutationCoordinator.
        let response: CipherResponse
        do {
            if !collectionIDs.isEmpty {
                let body = CipherCreateWithCollectionsRequest(
                    cipher: request,
                    collectionIds: collectionIDs
                )
                response = try await api.createCipherWithCollections(
                    body,
                    accountID: accountID,
                    lease: lease
                )
            } else {
                response = try await api.createCipher(
                    request,
                    accountID: accountID,
                    lease: lease
                )
            }
        } catch let error as NetworkingError {
            if Self.isPreConnectError(error) {
                // Request never reached the server: safely revert `.unconfirmedCreate` -> `nil`.
                _ = try? await mutationCoordinator.run { [database] in
                    try await database.setOutboxIssue(expected: claimedRow, issue: nil)
                }
                throw error
            }
            if case .httpStatus(let code, _, _) = error,
               code == 400 || code == 403 || code == 404 || code == 422 {
                // Server explicitly rejected creation; no remote cipher was created.
                _ = try? await mutationCoordinator.run { [database] in
                    try await database.setOutboxIssue(expected: claimedRow, issue: .validationRejected)
                }
                return nil
            }
            // `.cipherCreateUnconfirmed`, 5xx, transport drop, or decoding error:
            // leave `.unconfirmedCreate` parked for reconciliation on the next clean sync.
            throw error
        }

        let serverPayload = CipherPayload(from: response)
        let serverRow = try Self.makeCipherRow(
            from: response,
            payload: serverPayload,
            accountID: accountID
        )
        let blindIndexes = await computeBlindIndexesIfUnlocked(
            accountID: accountID,
            payload: serverPayload,
            encCipherKey: response.key,
            organizationID: response.organizationId
        )

        try await mutationCoordinator.run { [database] in
            try await database.finalizeOutboxWrite(
                id: row.id,
                accountID: accountID,
                localEntityID: row.entityID,
                serverCipher: serverRow,
                blindIndexes: blindIndexes,
                expectedPayloadJSON: row.payloadJSON
            )
        }

        if serverRow.id != row.entityID {
            return [row.entityID, serverRow.id]
        }
        return [serverRow.id]
    }

    private func flushCipherUpdate(
        row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> String? {
        let decodedPayload: OutboxCipherPayload
        do {
            decodedPayload = try OutboxCipherPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await mutationCoordinator.run { [database] in
                try await database.setOutboxIssue(expected: row, issue: .validationRejected)
            }
            return nil
        }

        let authoritativeFolderID: String?
        do {
            authoritativeFolderID = try await database.outboxFolderID(
                id: row.id,
                accountID: accountID
            )
        } catch VaultStorageError.notFound {
            return nil
        }
        var effectivePayload = decodedPayload
        effectivePayload.folderId = authoritativeFolderID

        let lastKnownRevisionDate = row.lastKnownRevisionDate.flatMap(BitwardenJSON.parseISO8601Date)
        let request = effectivePayload.toCipherRequest(
            lastKnownRevisionDate: lastKnownRevisionDate,
            encryptedFor: accountID
        )
        let resolvedID = try await database.resolveCipherID(row.entityID, accountID: accountID)

        let response: CipherResponse
        do {
            response = try await api.updateCipher(
                id: resolvedID,
                request: request,
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            if case .httpStatus(let code, let message, _) = error {
                switch code {
                case 404, 409:
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: .updateConflict)
                    }
                    return nil
                case 400:
                    let issue = Self.classifyUpdateHTTP400(message: message)
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: issue)
                    }
                    return nil
                case 403, 422:
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: .validationRejected)
                    }
                    return nil
                default:
                    throw error
                }
            }
            throw error
        }

        let serverPayload = CipherPayload(from: response)
        let serverRow = try Self.makeCipherRow(
            from: response,
            payload: serverPayload,
            accountID: accountID
        )
        let blindIndexes = await computeBlindIndexesIfUnlocked(
            accountID: accountID,
            payload: serverPayload,
            encCipherKey: response.key,
            organizationID: response.organizationId
        )

        try await mutationCoordinator.run { [database] in
            try await database.finalizeOutboxWrite(
                id: row.id,
                accountID: accountID,
                localEntityID: row.entityID,
                serverCipher: serverRow,
                blindIndexes: blindIndexes,
                expectedPayloadJSON: row.payloadJSON
            )
        }

        return serverRow.id
    }

    private func flushCipherDelete(
        row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> [String]? {
        let resolvedID = try await database.resolveCipherID(row.entityID, accountID: accountID)

        do {
            try await api.deleteCipher(id: resolvedID, accountID: accountID, lease: lease)
        } catch let error as NetworkingError {
            if case .httpStatus(let code, _, _) = error {
                switch code {
                case 404:
                    // Idempotent delete: server item already gone.
                    break
                case 403, 409:
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: .deleteConflict)
                    }
                    return nil
                default:
                    throw error
                }
            } else {
                throw error
            }
        }

        try await mutationCoordinator.run { [database] in
            try await database.inTransaction { db in
                do {
                    try db.deleteCipher(id: resolvedID, accountID: accountID)
                } catch VaultStorageError.notFound {
                    // Already removed locally.
                }
                if resolvedID != row.entityID {
                    do {
                        try db.deleteCipher(id: row.entityID, accountID: accountID)
                    } catch VaultStorageError.notFound {}
                }
                do {
                    try db.clearOutbox(id: row.id, accountID: accountID)
                } catch VaultStorageError.notFound {}
            }
        }

        if resolvedID != row.entityID {
            return [row.entityID, resolvedID]
        }
        return [resolvedID]
    }

    private func flushFolderCreate(
        row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> Bool {
        let payload: OutboxFolderPayload
        do {
            payload = try OutboxFolderPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await mutationCoordinator.run { [database] in
                try await database.setOutboxIssue(expected: row, issue: .validationRejected)
            }
            return false
        }

        let response: FolderResponse
        do {
            response = try await api.createFolder(
                payload.toFolderRequest(),
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            if case .httpStatus(let code, _, _) = error,
               code == 400 || code == 403 || code == 422 {
                _ = try await mutationCoordinator.run { [database] in
                    try await database.setOutboxIssue(expected: row, issue: .validationRejected)
                }
                return false
            }
            throw error
        }

        let folderRow = FolderRow(
            id: response.id,
            accountID: accountID,
            encName: response.name.stringValue,
            revisionDate: BitwardenJSON.formatISO8601Date(response.revisionDate)
        )

        try await mutationCoordinator.run { [database] in
            try await database.finalizeFolderOutboxWrite(
                expected: row,
                serverFolder: folderRow
            )
        }
        return true
    }

    private func flushFolderUpdate(
        row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> Bool {
        let payload: OutboxFolderPayload
        do {
            payload = try OutboxFolderPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await mutationCoordinator.run { [database] in
                try await database.setOutboxIssue(expected: row, issue: .validationRejected)
            }
            return false
        }

        let response: FolderResponse
        do {
            response = try await api.updateFolder(
                id: row.entityID,
                request: payload.toFolderRequest(),
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            if case .httpStatus(let code, let message, _) = error {
                switch code {
                case 404, 409:
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: .updateConflict)
                    }
                    return false
                case 400:
                    let issue = Self.classifyUpdateHTTP400(message: message)
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: issue)
                    }
                    return false
                case 403, 422:
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: .validationRejected)
                    }
                    return false
                default:
                    throw error
                }
            }
            throw error
        }

        let folderRow = FolderRow(
            id: response.id,
            accountID: accountID,
            encName: response.name.stringValue,
            revisionDate: BitwardenJSON.formatISO8601Date(response.revisionDate)
        )

        try await mutationCoordinator.run { [database] in
            try await database.finalizeFolderOutboxWrite(
                expected: row,
                serverFolder: folderRow
            )
        }
        return true
    }

    private func flushFolderDelete(
        row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> Bool {
        do {
            try await api.deleteFolder(id: row.entityID, accountID: accountID, lease: lease)
        } catch let error as NetworkingError {
            if case .httpStatus(let code, _, _) = error {
                switch code {
                case 404:
                    break
                case 403, 409:
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: .deleteConflict)
                    }
                    return false
                default:
                    throw error
                }
            } else {
                throw error
            }
        }

        try await mutationCoordinator.run { [database] in
            try await database.inTransaction { db in
                do {
                    try db.deleteFolder(id: row.entityID, accountID: accountID)
                } catch VaultStorageError.notFound {}
                do {
                    try db.clearOutbox(id: row.id, accountID: accountID)
                } catch VaultStorageError.notFound {}
            }
        }
        return true
    }

    // MARK: - Incremental AutoFill Identity Publishing

    /// Recomputes and publishes AutoFill credential identities for ONLY `changedCipherIDs`
    /// without decrypting unrelated vault items.
    ///
    /// Uses monotonic generation counters (`accountIdentityEpochs`, `cipherIdentityGenerations`,
    /// `identityWriteGenerations`) for ABA fencing so stale async reads never overwrite newer writes.
    public func publishIncrementalDiff(
        accountID: String,
        changedCipherIDs: [String]
    ) async {
        let uniqueIDs = Array(Set(changedCipherIDs))
        guard !uniqueIDs.isEmpty else { return }
        guard await keyring.isUnlocked(accountID: accountID) else { return }

        let capturedEpoch = accountIdentityEpochs[accountID] ?? 0
        _ = bumpIdentityWriteGeneration(for: accountID)

        var capturedCipherGens: [String: UInt64] = [:]
        var accountCipherGens = cipherIdentityGenerations[accountID] ?? [:]
        for cipherID in uniqueIDs {
            let next = (accountCipherGens[cipherID] ?? 0) &+ 1
            accountCipherGens[cipherID] = next
            capturedCipherGens[cipherID] = next
        }
        cipherIdentityGenerations[accountID] = accountCipherGens

        // Read and decrypt ONLY the changed ciphers outside the publisher serialization lock.
        var computedByCipher: [String: Set<PublishedCredentialIdentity>] = [:]
        computedByCipher.reserveCapacity(uniqueIDs.count)

        for cipherID in uniqueIDs {
            guard let row = try? await database.cipher(id: cipherID, accountID: accountID) else {
                computedByCipher[cipherID] = []
                continue
            }
            computedByCipher[cipherID] = await extractCredentialIdentities(
                accountID: accountID,
                row: row
            )
        }

        try? await identityPublishCoordinator.run { [self, computedByCipher, capturedEpoch, capturedCipherGens] in
            await self.commitIncrementalIdentities(
                accountID: accountID,
                capturedEpoch: capturedEpoch,
                capturedCipherGens: capturedCipherGens,
                computedByCipher: computedByCipher
            )
        }
    }

    /// Recomputes AutoFill credential identities for all active login ciphers of `accountID`,
    /// calling `replaceAll` on first initialization and `applyIncremental` on subsequent syncs.
    public func publishAllIdentities(accountID: String) async {
        guard await keyring.isUnlocked(accountID: accountID) else { return }

        let capturedEpoch = bumpAccountIdentityEpoch(for: accountID)
        _ = bumpIdentityWriteGeneration(for: accountID)
        cipherIdentityGenerations[accountID] = [:]

        let activeCiphers = (try? await database.ciphers(accountID: accountID, scope: .active)) ?? []
        var newByCipher: [String: Set<PublishedCredentialIdentity>] = [:]

        for row in activeCiphers where row.type == CipherType.login.rawValue {
            let identities = await extractCredentialIdentities(accountID: accountID, row: row)
            if !identities.isEmpty {
                newByCipher[row.id] = identities
            }
        }

        try? await identityPublishCoordinator.run { [self, newByCipher, capturedEpoch] in
            await self.commitFullIdentities(
                accountID: accountID,
                capturedEpoch: capturedEpoch,
                newByCipher: newByCipher
            )
        }
    }

    /// Removes all published AutoFill credential identities for `accountID` (e.g., on lock or logout)
    /// and advances the ABA fencing epoch so in-flight publishes for `accountID` are discarded.
    public func clearPublishedIdentities(accountID: String) async {
        let capturedEpoch = bumpAccountIdentityEpoch(for: accountID)
        _ = bumpIdentityWriteGeneration(for: accountID)
        cipherIdentityGenerations.removeValue(forKey: accountID)

        try? await identityPublishCoordinator.run { [self, capturedEpoch] in
            await self.commitClearIdentities(
                accountID: accountID,
                capturedEpoch: capturedEpoch
            )
        }
    }

    /// Removes all published AutoFill credential identities across every account.
    public func removeAllPublishedIdentities() async {
        for accountID in Set(publishedIdentitiesByCipher.keys).union(accountIdentityEpochs.keys) {
            _ = bumpAccountIdentityEpoch(for: accountID)
            _ = bumpIdentityWriteGeneration(for: accountID)
        }
        cipherIdentityGenerations.removeAll()

        try? await identityPublishCoordinator.run { [self] in
            await self.commitRemoveAllIdentities()
        }
    }

    private func commitIncrementalIdentities(
        accountID: String,
        capturedEpoch: UInt64,
        capturedCipherGens: [String: UInt64],
        computedByCipher: [String: Set<PublishedCredentialIdentity>]
    ) async {
        guard (accountIdentityEpochs[accountID] ?? 0) == capturedEpoch else {
            return
        }

        var currentMap = publishedIdentitiesByCipher[accountID] ?? [:]
        var addedSet = Set<PublishedCredentialIdentity>()
        var removedSet = Set<PublishedCredentialIdentity>()

        for (cipherID, capturedGen) in capturedCipherGens {
            guard cipherIdentityGenerations[accountID]?[cipherID] == capturedGen else {
                continue
            }
            let oldForCipher = currentMap[cipherID] ?? []
            let newForCipher = computedByCipher[cipherID] ?? []

            removedSet.formUnion(oldForCipher.subtracting(newForCipher))
            addedSet.formUnion(newForCipher.subtracting(oldForCipher))

            if newForCipher.isEmpty {
                currentMap.removeValue(forKey: cipherID)
            } else {
                currentMap[cipherID] = newForCipher
            }
        }

        let finalAdded = addedSet.subtracting(removedSet)
        let finalRemoved = removedSet.subtracting(addedSet)

        publishedIdentitiesByCipher[accountID] = currentMap

        guard !finalAdded.isEmpty || !finalRemoved.isEmpty else { return }

        await identityPublisher.applyIncremental(
            add: Self.sortedIdentities(finalAdded),
            remove: Self.sortedIdentities(finalRemoved)
        )
    }

    private func commitFullIdentities(
        accountID: String,
        capturedEpoch: UInt64,
        newByCipher: [String: Set<PublishedCredentialIdentity>]
    ) async {
        guard (accountIdentityEpochs[accountID] ?? 0) == capturedEpoch else {
            return
        }

        let isFirstInit = !initializedIdentityAccounts.contains(accountID)
        let hadOtherAccounts = publishedIdentitiesByCipher.keys.contains { $0 != accountID }
        let oldByCipher = publishedIdentitiesByCipher[accountID] ?? [:]

        publishedIdentitiesByCipher[accountID] = newByCipher
        initializedIdentityAccounts.insert(accountID)

        let newSet = Set(newByCipher.values.flatMap { $0 })

        if isFirstInit && !hadOtherAccounts {
            await identityPublisher.replaceAll(Self.sortedIdentities(newSet))
            return
        }

        let oldSet = Set(oldByCipher.values.flatMap { $0 })
        let added = newSet.subtracting(oldSet)
        let removed = oldSet.subtracting(newSet)

        guard !added.isEmpty || !removed.isEmpty else { return }

        await identityPublisher.applyIncremental(
            add: Self.sortedIdentities(added),
            remove: Self.sortedIdentities(removed)
        )
    }

    private func commitClearIdentities(
        accountID: String,
        capturedEpoch: UInt64
    ) async {
        guard (accountIdentityEpochs[accountID] ?? 0) == capturedEpoch else {
            return
        }

        let previous = publishedIdentitiesByCipher.removeValue(forKey: accountID) ?? [:]
        initializedIdentityAccounts.remove(accountID)

        if publishedIdentitiesByCipher.isEmpty {
            await identityPublisher.removeAll()
        } else {
            let removed = Set(previous.values.flatMap { $0 })
            if !removed.isEmpty {
                await identityPublisher.applyIncremental(
                    add: [],
                    remove: Self.sortedIdentities(removed)
                )
            }
        }
    }

    private func commitRemoveAllIdentities() async {
        publishedIdentitiesByCipher.removeAll()
        initializedIdentityAccounts.removeAll()
        await identityPublisher.removeAll()
    }

    private func bumpIdentityWriteGeneration(for accountID: String) -> UInt64 {
        let next = (identityWriteGenerations[accountID] ?? 0) &+ 1
        identityWriteGenerations[accountID] = next
        return next
    }

    private func bumpAccountIdentityEpoch(for accountID: String) -> UInt64 {
        let next = (accountIdentityEpochs[accountID] ?? 0) &+ 1
        accountIdentityEpochs[accountID] = next
        return next
    }

    // MARK: - Credential Identity Extraction

    private func extractCredentialIdentities(
        accountID: String,
        row: CipherRow
    ) async -> Set<PublishedCredentialIdentity> {
        // Strictly exclude trashed, archived, or non-login items from AutoFill suggestions.
        guard row.deletedDate == nil,
              row.archivedDate == nil,
              let cipherType = CipherType(rawValue: row.type),
              cipherType == .login,
              let rawEncName = row.encName,
              let encName = try? EncString(parsing: rawEncName) else {
            return []
        }

        let encNotes: EncString?
        if let rawNotes = row.encNotes {
            guard let parsed = try? EncString(parsing: rawNotes) else { return [] }
            encNotes = parsed
        } else {
            encNotes = nil
        }

        let encCipherKey: EncString?
        if let rawKey = row.encCipherKey {
            guard let parsed = try? EncString(parsing: rawKey) else { return [] }
            encCipherKey = parsed
        } else {
            encCipherKey = nil
        }

        let record = CipherRecordInput(
            id: row.id,
            accountID: row.accountID,
            type: cipherType,
            folderID: row.folderID,
            organizationID: row.organizationID,
            favorite: row.favorite,
            reprompt: row.reprompt,
            edit: row.edit,
            viewPassword: row.viewPassword,
            revisionDate: BitwardenJSON.parseISO8601Date(row.revisionDate) ?? Date(timeIntervalSince1970: 0),
            creationDate: BitwardenJSON.parseISO8601Date(row.creationDate),
            deletedDate: nil,
            archivedDate: nil,
            encName: encName,
            encNotes: encNotes,
            encBlob: row.encBlob,
            encCipherKey: encCipherKey
        )

        // Excludes organization ciphers whose org key is not unlocked or ciphers that fail decryption.
        guard let detail = try? await keyring.decryptDetail(accountID: accountID, record: record),
              let login = detail.login else {
            return []
        }

        let rank = row.favorite ? 10 : 0
        let fallbackUser: String = {
            if let username = login.username?.trimmingCharacters(in: .whitespacesAndNewlines),
               !username.isEmpty {
                return username
            }
            return detail.name
        }()

        var identities = Set<PublishedCredentialIdentity>()

        // Collect unique normalized hosts eligible for AutoFill (excluding `.never` match URIs).
        var hosts: [String] = []
        var seenHosts = Set<String>()
        for uriEntry in login.uris {
            if uriEntry.match == .never { continue }
            guard let normalized = BlindIndex.normalizeDomain(uriEntry.uri) else { continue }
            if seenHosts.insert(normalized.host).inserted {
                hosts.append(normalized.host)
            }
        }

        let hasPassword = !(login.password?.isEmpty ?? true)
        if hasPassword {
            for host in hosts {
                let recordID = CredentialRecordIdentifier.encode(
                    accountID: accountID,
                    cipherID: row.id,
                    kind: .password,
                    serviceIdentifier: host,
                    user: fallbackUser
                )
                identities.insert(
                    PublishedCredentialIdentity(
                        recordIdentifier: recordID,
                        kind: .password,
                        serviceIdentifier: host,
                        user: fallbackUser,
                        rank: rank
                    )
                )
            }
        }

        // Publish one-time code identities when the TOTP configuration parses cleanly.
        if let rawTOTP = login.totp,
           !rawTOTP.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           (try? TOTP.parse(rawTOTP)) != nil {
            for host in hosts {
                let recordID = CredentialRecordIdentifier.encode(
                    accountID: accountID,
                    cipherID: row.id,
                    kind: .oneTimeCode,
                    serviceIdentifier: host,
                    user: fallbackUser
                )
                identities.insert(
                    PublishedCredentialIdentity(
                        recordIdentifier: recordID,
                        kind: .oneTimeCode,
                        serviceIdentifier: host,
                        user: fallbackUser,
                        rank: rank
                    )
                )
            }
        }

        // Publish discoverable FIDO2 passkey identities with valid private keys.
        for passkey in login.passkeys {
            if passkey.discoverable?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "false" {
                continue
            }
            guard let rawRPID = passkey.rpID,
                  let normalizedRPID = BlindIndex.normalizeRPID(rawRPID),
                  let rawCredID = passkey.credentialID,
                  let credentialIDData = Self.decodeCredentialIDBytes(rawCredID),
                  !credentialIDData.isEmpty,
                  let rawUserHandle = passkey.userHandle,
                  let userHandleData = Self.decodeBinaryField(rawUserHandle),
                  let rawKeyValue = passkey.keyValue,
                  let keyDER = Self.decodeBinaryField(rawKeyValue),
                  (try? CredentialKey(pkcs8Representation: keyDER)) != nil else {
                continue
            }

            let passkeyUser: String = {
                for candidate in [passkey.userName, passkey.userDisplayName, login.username] {
                    if let trimmed = candidate?.trimmingCharacters(in: .whitespacesAndNewlines),
                       !trimmed.isEmpty {
                        return trimmed
                    }
                }
                return detail.name
            }()

            let recordID = CredentialRecordIdentifier.encode(
                accountID: accountID,
                cipherID: row.id,
                kind: .passkey,
                serviceIdentifier: normalizedRPID,
                user: passkeyUser
            )

            identities.insert(
                PublishedCredentialIdentity(
                    recordIdentifier: recordID,
                    kind: .passkey,
                    serviceIdentifier: normalizedRPID,
                    user: passkeyUser,
                    rpID: normalizedRPID,
                    credentialID: credentialIDData,
                    userHandle: userHandleData,
                    rank: rank
                )
            )
        }

        return identities
    }

    // MARK: - Keyring & Blind Index Helpers

    private func installOrganizationKeysIfUnlocked(
        accountID: String,
        profile: ProfileResponse
    ) async -> [String] {
        guard await keyring.isUnlocked(accountID: accountID) else {
            return []
        }

        var protectedOrgKeys: [String: EncString] = [:]
        for org in profile.organizations where org.enabled {
            if let key = org.key {
                protectedOrgKeys[org.id] = key
            }
        }

        guard profile.privateKey != nil || !protectedOrgKeys.isEmpty else {
            return []
        }

        do {
            try await keyring.installOrganizationKeys(
                accountID: accountID,
                protectedPrivateKey: profile.privateKey,
                protectedOrgKeys: protectedOrgKeys,
                replaceExisting: true
            )
            return []
        } catch {
            // Fall back to installing private key first and then each organization key individually
            // so one malformed organization key never blocks valid organizations.
            var warnings: [String] = []
            if let privateKey = profile.privateKey {
                do {
                    try await keyring.installOrganizationKeys(
                        accountID: accountID,
                        protectedPrivateKey: privateKey,
                        protectedOrgKeys: [:],
                        replaceExisting: true
                    )
                } catch {
                    warnings.append("Failed to unwrap account private key for organization decryption")
                    return warnings
                }
            }

            for (orgID, encOrgKey) in protectedOrgKeys {
                do {
                    try await keyring.installOrganizationKeys(
                        accountID: accountID,
                        protectedPrivateKey: nil,
                        protectedOrgKeys: [orgID: encOrgKey],
                        replaceExisting: false
                    )
                } catch {
                    warnings.append("Failed to unwrap organization key for \(LogRedaction.redact(orgID))")
                }
            }
            return warnings
        }
    }

    private func computeBlindIndexesIfUnlocked(
        accountID: String,
        payload: CipherPayload,
        encCipherKey: EncString?,
        organizationID: String?
    ) async -> [BlindIndexEntry]? {
        guard await keyring.isUnlocked(accountID: accountID) else {
            return nil
        }
        do {
            let rawEntries = try await keyring.computeCipherBlindIndexes(
                accountID: accountID,
                payload: payload,
                encCipherKey: encCipherKey,
                organizationID: organizationID
            )
            return rawEntries.map { BlindIndexEntry(scope: $0.scope, tokenHash: $0.tokenHash) }
        } catch {
            // Return `nil` (rather than `[]`) on lock/missing-key errors so existing blind indexes
            // in SQLCipher are preserved rather than wiped.
            return nil
        }
    }

    // MARK: - Static Classification, Conversion & Reconciliation Helpers

    private func validateLease(_ lease: AccountSessionLease, for accountID: String) throws {
        guard lease.accountID == accountID else {
            throw SyncError.leaseAccountMismatch(expected: accountID, actual: lease.accountID)
        }
    }

    static func canonicalRevisionString(from response: RevisionDateResponse) -> String? {
        if let date = response.revisionDate {
            return BitwardenJSON.formatISO8601Date(date)
        }
        if let ms = response.rawMilliseconds {
            return BitwardenJSON.formatISO8601Date(Date(timeIntervalSince1970: Double(ms) / 1000.0))
        }
        return nil
    }

    static func revisionDatesMatch(_ lhs: String?, _ rhs: String?) -> Bool {
        guard let lhs, let rhs, !lhs.isEmpty, !rhs.isEmpty else { return false }
        if lhs == rhs { return true }
        if let d1 = BitwardenJSON.parseISO8601Date(lhs),
           let d2 = BitwardenJSON.parseISO8601Date(rhs) {
            return Int64((d1.timeIntervalSince1970 * 1000.0).rounded())
                == Int64((d2.timeIntervalSince1970 * 1000.0).rounded())
        }
        return false
    }

    static func didAccountKeyChange(storedKey: String?, remoteKey: String?) -> Bool {
        guard let storedKey, !storedKey.isEmpty,
              let remoteKey, !remoteKey.isEmpty else {
            return false
        }
        return storedKey != remoteKey
    }

    static func isPreConnectError(_ error: NetworkingError) -> Bool {
        switch error {
        case .offline,
             .accessTokenUnavailable,
             .unauthorized,
             .pinningFailed,
             .redirectBlocked,
             .invalidServerURL,
             .insecureScheme,
             .invalidPathComponent,
             .encodingFailed:
            return true
        case .transport(let code, _):
            return HTTPTransport.isDefinitePreConnectURLErrorCode(code)
        case .cipherCreateUnconfirmed,
             .httpStatus,
             .twoFactorRequired,
             .decodingFailed,
             .cancelled,
             .paginationUnsupported:
            return false
        }
    }

    static func classifyUpdateHTTP400(message: String?) -> OutboxIssue {
        guard let raw = message?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return .updateConflict
        }
        let lower = raw.lowercased()
        let concurrencyKeywords = [
            "revision",
            "outdated",
            "conflict",
            "modified",
            "stale",
            "concurrent",
            "newer",
            "lastknownrevisiondate",
            "not found",
            "does not exist",
        ]
        if concurrencyKeywords.contains(where: { lower.contains($0) }) {
            return .updateConflict
        }

        let validationKeywords = [
            "validation",
            "invalid",
            "required",
            "too long",
            "exceeds",
            "maximum",
            "cannot be empty",
            "must be",
            "malformed",
            "unsupported",
            "length",
            "field",
        ]
        if validationKeywords.contains(where: { lower.contains($0) }) {
            return .validationRejected
        }

        return .updateConflict
    }

    private static func collectRawDecodeDrops(from response: SyncResponse) -> [String] {
        var drops: [String] = []
        for err in response.droppedCipherErrors {
            drops.append("Dropped cipher: \(LogRedaction.redact(err))")
        }
        for err in response.droppedFolderErrors {
            drops.append("Dropped folder: \(LogRedaction.redact(err))")
        }
        for err in response.droppedCollectionErrors {
            drops.append("Dropped collection: \(LogRedaction.redact(err))")
        }
        for err in response.droppedSendErrors {
            drops.append("Dropped send: \(LogRedaction.redact(err))")
        }
        return drops
    }

    private static func latestRevisionString(
        ciphers: [CipherResponse],
        folders: [FolderResponse]
    ) -> String? {
        var latest: Date?
        for cipher in ciphers {
            if latest == nil || cipher.revisionDate > latest! {
                latest = cipher.revisionDate
            }
        }
        for folder in folders {
            if latest == nil || folder.revisionDate > latest! {
                latest = folder.revisionDate
            }
        }
        return latest.map(BitwardenJSON.formatISO8601Date)
    }

    private static func firstNonType2EncryptionType(in cipher: CipherResponse) -> EncryptionType? {
        func check(_ enc: EncString?) -> EncryptionType? {
            guard let enc, enc.type != .aesCbc256_HmacSha256_B64 else { return nil }
            return enc.type
        }

        if let bad = check(cipher.name) { return bad }
        if let bad = check(cipher.notes) { return bad }
        if let bad = check(cipher.key) { return bad }

        if let login = cipher.login {
            if let bad = check(login.username) { return bad }
            if let bad = check(login.password) { return bad }
            if let bad = check(login.totp) { return bad }
            for uri in login.uris ?? [] {
                if let bad = check(uri.uri) { return bad }
                if let bad = check(uri.uriChecksum) { return bad }
            }
            for pk in login.fido2Credentials ?? [] {
                for enc in [
                    pk.credentialId, pk.keyType, pk.keyAlgorithm, pk.keyCurve, pk.keyValue,
                    pk.rpId, pk.rpName, pk.userHandle, pk.userName, pk.userDisplayName,
                    pk.counter, pk.discoverable,
                ] {
                    if let bad = check(enc) { return bad }
                }
            }
        }

        if let card = cipher.card {
            for enc in [
                card.cardholderName, card.brand, card.number,
                card.expMonth, card.expYear, card.code,
            ] {
                if let bad = check(enc) { return bad }
            }
        }

        if let identity = cipher.identity {
            for enc in [
                identity.title, identity.firstName, identity.middleName, identity.lastName,
                identity.address1, identity.address2, identity.address3,
                identity.city, identity.state, identity.postalCode, identity.country,
                identity.company, identity.email, identity.phone, identity.ssn,
                identity.username, identity.passportNumber, identity.licenseNumber,
            ] {
                if let bad = check(enc) { return bad }
            }
        }

        if let sshKey = cipher.sshKey {
            for enc in [sshKey.privateKey, sshKey.publicKey, sshKey.keyFingerprint] {
                if let bad = check(enc) { return bad }
            }
        }

        for field in cipher.fields ?? [] {
            if let bad = check(field.name) { return bad }
            if let bad = check(field.value) { return bad }
        }

        for attachment in cipher.attachments ?? [] {
            if let bad = check(attachment.fileName) { return bad }
            if let bad = check(attachment.key) { return bad }
        }

        for history in cipher.passwordHistory ?? [] {
            if let bad = check(history.password) { return bad }
        }

        return nil
    }

    private static func computeUniqueUnconfirmedCreateReconciliations(
        outbox: [OutboxRow],
        pendingCipherIDs: Set<String>,
        preparedCiphersByID: [String: (response: CipherResponse, row: CipherRow, payload: CipherPayload)]
    ) -> [SyncUnconfirmedCreateReconciliation] {
        let unconfirmedCreates = outbox.filter {
            $0.entityType == .cipher
                && $0.opType == .create
                && $0.issue == .unconfirmedCreate
        }
        guard !unconfirmedCreates.isEmpty else { return [] }

        // Pre-normalize server payloads once.
        let serverCandidates: [(
            id: String,
            type: CipherType,
            encName: EncString,
            encNotes: EncString?,
            encCipherKey: EncString?,
            normalizedPayload: CipherPayload,
            row: CipherRow
        )] = preparedCiphersByID.values.compactMap { entry in
            // Do not match a server cipher that already has unrelated pending outbox work.
            if pendingCipherIDs.contains(entry.response.id) {
                return nil
            }
            return (
                id: entry.response.id,
                type: entry.response.type,
                encName: entry.response.name,
                encNotes: entry.response.notes,
                encCipherKey: entry.response.key,
                normalizedPayload: entry.payload.normalizedForCreateConfirmation(),
                row: entry.row
            )
        }

        var provisionalMatches: [(outboxRow: OutboxRow, serverRow: CipherRow)] = []
        var serverMatchCounts: [String: Int] = [:]

        for outboxRow in unconfirmedCreates {
            guard let localDraft = try? OutboxCipherPayload
                .decode(from: outboxRow.payloadJSON)
                .normalizedForCreateConfirmation() else {
                continue
            }

            let matchingServerRows = serverCandidates.filter { candidate in
                candidate.type == localDraft.type
                    && candidate.encName == localDraft.name
                    && candidate.encNotes == localDraft.notes
                    && candidate.encCipherKey == localDraft.key
                    && candidate.normalizedPayload == localDraft.payload
            }

            // Reconcile strictly when there is a UNIQUE single server match.
            guard matchingServerRows.count == 1, let uniqueMatch = matchingServerRows.first else {
                continue
            }

            provisionalMatches.append((outboxRow, uniqueMatch.row))
            serverMatchCounts[uniqueMatch.id, default: 0] += 1
        }

        // Also reject ambiguity if two distinct outbox rows matched the same server cipher.
        var reconciliations: [SyncUnconfirmedCreateReconciliation] = []
        for match in provisionalMatches where serverMatchCounts[match.serverRow.id] == 1 {
            reconciliations.append(
                SyncUnconfirmedCreateReconciliation(
                    outboxID: match.outboxRow.id,
                    localEntityID: match.outboxRow.entityID,
                    serverCipher: match.serverRow
                )
            )
        }
        return reconciliations
    }

    private static func makeCipherRow(
        from response: CipherResponse,
        payload: CipherPayload,
        accountID: String
    ) throws -> CipherRow {
        let encBlob = try payload.encodedJSON()
        return CipherRow(
            id: response.id,
            accountID: accountID,
            type: response.type.rawValue,
            folderID: response.folderId,
            organizationID: response.organizationId,
            favorite: response.favorite,
            reprompt: response.reprompt,
            edit: response.edit ?? true,
            viewPassword: response.viewPassword ?? true,
            revisionDate: BitwardenJSON.formatISO8601Date(response.revisionDate),
            creationDate: BitwardenJSON.formatISO8601Date(response.creationDate ?? response.revisionDate),
            deletedDate: response.deletedDate.map(BitwardenJSON.formatISO8601Date),
            archivedDate: response.archivedDate.map(BitwardenJSON.formatISO8601Date),
            encName: response.name.stringValue,
            encNotes: response.notes?.stringValue,
            encBlob: encBlob,
            encCipherKey: response.key?.stringValue
        )
    }

    private static func makeAttachmentRows(
        from response: CipherResponse,
        accountID: String
    ) -> [AttachmentRow] {
        (response.attachments ?? []).compactMap { att in
            guard let id = att.id, !id.isEmpty else { return nil }
            return AttachmentRow(
                id: id,
                accountID: accountID,
                cipherID: response.id,
                encKey: att.key?.stringValue,
                encFileName: att.fileName?.stringValue,
                fileSize: att.size.flatMap(Int64.init),
                url: att.url
            )
        }
    }

    private static func decodeCredentialIDBytes(_ raw: String) -> Data? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        // Bitwarden stores some WebAuthn credential IDs as hyphenated UUID strings (16 bytes).
        if trimmed.count == 36, trimmed.contains("-"), let uuid = UUID(uuidString: trimmed) {
            return withUnsafeBytes(of: uuid.uuid) { Data($0) }
        }
        return decodeBinaryField(trimmed)
    }

    private static func decodeBinaryField(_ raw: String) -> Data? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let decoded = Base64URL.decode(trimmed) {
            return decoded
        }
        if let decoded = Data(base64Encoded: trimmed) {
            return decoded
        }
        return nil
    }

    private static func sortedIdentities(
        _ set: Set<PublishedCredentialIdentity>
    ) -> [PublishedCredentialIdentity] {
        set.sorted { lhs, rhs in
            if lhs.rank != rhs.rank { return lhs.rank > rhs.rank }
            if lhs.serviceIdentifier != rhs.serviceIdentifier {
                return lhs.serviceIdentifier < rhs.serviceIdentifier
            }
            if lhs.kind.rawValue != rhs.kind.rawValue {
                return lhs.kind.rawValue < rhs.kind.rawValue
            }
            if lhs.user != rhs.user {
                return lhs.user < rhs.user
            }
            return lhs.recordIdentifier < rhs.recordIdentifier
        }
    }
}
