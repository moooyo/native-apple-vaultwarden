import Foundation
import VaultPrimitives
import VaultAutoFillEngine

/// Optional capability protocol for API clients supporting single-cipher incremental fetch
/// (`GET /api/ciphers/{id}`). `BitwardenAPIClient` conforms automatically.
public protocol SingleCipherFetchingAPI: Sendable {
    func fetchCipher(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse
}

extension BitwardenAPIClient: SingleCipherFetchingAPI {}

/// Coalesced SignalR sync work item emitted by `PushNotificationCoalescer` after its debounce window.
public enum CoalescedPushAction: Sendable, Equatable {
    /// Incremental sync for `1...maxIncrementalCipherCount` unique cipher IDs.
    case incrementalCiphers([String])
    /// Single collapsed full sync for bursts exceeding `maxIncrementalCipherCount` or non-cipher events.
    case fullSync
}

/// Debounced SignalR push notification coalescer collapsing rapid push bursts into either
/// incremental single-cipher fetches (1...8 unique cipher IDs) or one single full sync.
public actor PushNotificationCoalescer {
    public static let defaultDebounceDuration: Duration = .milliseconds(300)
    public static let defaultMaxIncrementalCipherCount = 8

    private let debounceDuration: Duration
    private let maxIncrementalCipherCount: Int
    private let onFlush: @Sendable (CoalescedPushAction) async -> Void

    private var orderedCipherIDs: [String] = []
    private var seenCipherIDs: Set<String> = []
    private var requiresFullSync: Bool = false
    private var debounceTask: Task<Void, Never>?
    private var inFlightFlushTask: Task<Void, Never>?

    public init(
        debounceDuration: Duration = PushNotificationCoalescer.defaultDebounceDuration,
        maxIncrementalCipherCount: Int = PushNotificationCoalescer.defaultMaxIncrementalCipherCount,
        onFlush: @escaping @Sendable (CoalescedPushAction) async -> Void
    ) {
        self.debounceDuration = debounceDuration
        self.maxIncrementalCipherCount = max(1, maxIncrementalCipherCount)
        self.onFlush = onFlush
    }

    deinit {
        debounceTask?.cancel()
    }

    /// Records a sync-triggering push notification and resets the trailing debounce timer.
    public func enqueue(_ notification: PushNotification) {
        switch notification {
        case .syncCipherCreate(let id), .syncCipherUpdate(let id):
            if !requiresFullSync {
                if seenCipherIDs.insert(id).inserted {
                    orderedCipherIDs.append(id)
                }
                if orderedCipherIDs.count > maxIncrementalCipherCount {
                    requiresFullSync = true
                    orderedCipherIDs.removeAll(keepingCapacity: false)
                    seenCipherIDs.removeAll(keepingCapacity: false)
                }
            }

        case .syncCipherDelete,
             .syncFolderUpdate,
             .syncFolderDelete,
             .syncVault,
             .syncCiphers,
             .syncSettings:
            requiresFullSync = true
            orderedCipherIDs.removeAll(keepingCapacity: false)
            seenCipherIDs.removeAll(keepingCapacity: false)

        case .logOut, .authRequest, .syncSendCreate, .syncSendUpdate, .syncSendDelete:
            return
        }

        scheduleDebounce()
    }

    /// Cancels any pending debounce timer without flushing buffered notifications.
    public func cancel() {
        debounceTask?.cancel()
        debounceTask = nil
        orderedCipherIDs.removeAll(keepingCapacity: false)
        seenCipherIDs.removeAll(keepingCapacity: false)
        requiresFullSync = false
    }

    /// Flushes any pending coalesced action immediately and awaits completion of in-flight flushes.
    public func flushNow() async {
        debounceTask?.cancel()
        debounceTask = nil
        await triggerFlush()
    }

    private func scheduleDebounce() {
        debounceTask?.cancel()
        let delay = debounceDuration
        debounceTask = Task<Void, Never> { [weak self] in
            do {
                try await Task.sleep(for: delay)
            } catch {
                return
            }
            guard !Task.isCancelled else { return }
            await self?.triggerFlush()
        }
    }

    private func triggerFlush() async {
        debounceTask = nil
        let action: CoalescedPushAction?
        if requiresFullSync {
            action = .fullSync
        } else if !orderedCipherIDs.isEmpty {
            action = .incrementalCiphers(orderedCipherIDs)
        } else {
            action = nil
        }

        orderedCipherIDs.removeAll(keepingCapacity: false)
        seenCipherIDs.removeAll(keepingCapacity: false)
        requiresFullSync = false

        guard let action else {
            if let existing = inFlightFlushTask {
                await existing.value
            }
            return
        }

        let previous = inFlightFlushTask
        let callback = onFlush
        let flushTask = Task<Void, Never> {
            if let previous {
                await previous.value
            }
            guard !Task.isCancelled else { return }
            await callback(action)
        }
        inFlightFlushTask = flushTask
        await flushTask.value
    }
}

/// Circuit breaker stopping SignalR reconnect loops cleanly when permanent authentication
/// failures (HTTP 401 / revoked refresh grant / missing session lease) are observed.
public struct PushAuthCircuitBreaker: Sendable, Equatable {
    public private(set) var consecutiveUnauthorizedDisconnects: Int = 0
    public private(set) var isTripped: Bool = false

    public init() {}

    /// Returns `true` when `error` indicates a permanent authentication failure that should
    /// not be retried indefinitely.
    public static func isPermanentAuthError(_ error: Error) -> Bool {
        if let netError = error as? NetworkingError {
            switch netError {
            case .unauthorized, .accessTokenUnavailable:
                return true
            default:
                return false
            }
        }
        return false
    }

    /// Records an error from `AuthMiddleware.validBearer` (token fetch / refresh).
    /// Any permanent auth failure immediately trips the circuit breaker.
    @discardableResult
    public mutating func recordTokenFetchFailure(_ error: Error) -> Bool {
        if Self.isPermanentAuthError(error) {
            isTripped = true
            return true
        }
        return false
    }

    /// Records an HTTP 401 rejection from SignalR `/negotiate` or WebSocket upgrade.
    /// Allows at most one forced token refresh retry before tripping permanently.
    @discardableResult
    public mutating func recordSignalRUnauthorized() -> Bool {
        consecutiveUnauthorizedDisconnects += 1
        if consecutiveUnauthorizedDisconnects >= 2 {
            isTripped = true
            return true
        }
        return false
    }

    /// Resets transient unauthorized count once a SignalR connection establishes and receives frames.
    public mutating func recordHealthyActivity() {
        consecutiveUnauthorizedDisconnects = 0
    }
}

/// Multi-account vault synchronization, outbox flushing, SignalR push handling,
/// and incremental AutoFill credential identity publishing engine.
public actor SyncEngine {
    let api: any VaultSyncAPI
    let database: VaultDatabase
    let keyring: VaultKeyring
    let mutationCoordinator: VaultMutationCoordinator
    let identityPublisher: any CredentialIdentityPublishing
    let managedProjections: Bool
    private let boundSubject: String?

    /// Standalone engines use the wire subject directly. The host injects its
    /// profile-scoped binding before creating a managed engine.
    func protocolSubject(for accountID: String) async throws -> String {
        if let boundSubject { return boundSubject }
        if managedProjections { return try await database.remoteUserID(for: accountID) }
        return accountID
    }
    let nowProvider: @Sendable () -> Date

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

    /// Runs `operation` mutually exclusively with all `syncIfNeeded` / `flushOutbox` / SignalR
    /// coalesced sync runs for `accountID` so credential rotations cannot race with an in-flight
    /// full sync returning the pre-rotation `profile.key`.
    public func runExclusiveWithSync<T: Sendable>(
        accountID: String,
        _ operation: @Sendable () async throws -> T
    ) async throws -> T {
        try await syncCoordinator(for: accountID).run(operation)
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
    /// Internal test-only hook invoked immediately before `applyMergedCipherOutbox` CAS commit.
    var onBeforeApplyThreeWayMergeForTesting: (@Sendable (OutboxRow) async -> Void)?

    func setBeforeApplyThreeWayMergeHookForTesting(
        _ hook: (@Sendable (OutboxRow) async -> Void)?
    ) {
        onBeforeApplyThreeWayMergeForTesting = hook
    }

    public init(
        api: any VaultSyncAPI,
        database: VaultDatabase,
        keyring: VaultKeyring,
        mutationCoordinator: VaultMutationCoordinator = VaultMutationCoordinator(),
        identityPublisher: any CredentialIdentityPublishing = NoopCredentialIdentityPublisher(),
        managedProjections: Bool = false,
        boundSubject: String? = nil,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.api = api
        self.database = database
        self.keyring = keyring
        self.mutationCoordinator = mutationCoordinator
        self.identityPublisher = identityPublisher
        self.managedProjections = managedProjections
        self.boundSubject = boundSubject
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

        // Fetch full vault snapshot (including equivalent domains for AutoFill v3)
        // outside any database or coordinator lock.
        let syncResponse = try await api.sync(
            accountID: accountID,
            lease: lease,
            excludeDomains: false
        )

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
            FolderResponse(id: try incoming.folder($0.id), name: $0.name, revisionDate: $0.revisionDate)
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
        let cleanCipherListing = deferredFolders.isEmpty && syncResponse.droppedCipherErrors.isEmpty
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
            lastRevisionDate: droppedMessages.isEmpty ? revisionDateString : nil,
            lastSecurityStamp: syncResponse.profile.securityStamp,
            lastFullSyncAt: BitwardenJSON.formatISO8601Date(nowProvider())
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

        // Short Read-Execute-CAS commit via VaultMutationCoordinator into ONE atomic transaction.
        let expectedSessionID = managedProjections ? lease.sessionID : nil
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
            mergeCandidates: [MergeCandidate]
        ) in
            // Re-verify account key inside CAS section in case of concurrent rotation.
            let latestAccount = try await database.account(id: accountID)
            if Self.didAccountKeyChange(
                storedKey: latestAccount?.encUserKey,
                remoteKey: remoteKey
            ) {
                try await database.parkOutboxForChangedAccountKey(accountID: accountID)
                return (true, 0, 0, 0, 0, [])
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

            let equivalentDomains: [[String]]? = syncResponse.domains.map { domains in
                EquivalentDomainMatcher(domainsResponse: domains).groups.map { Array($0).sorted() }
            }

            let hasPendingSendOutbox = liveOutbox.contains { $0.entityType == .send }
            let effectiveSendsToCache: [SendResponse]? = hasPendingSendOutbox ? nil : sendsToCache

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
                sends: effectiveSendsToCache,
                equivalentDomains: equivalentDomains,
                syncState: syncStateRow
            )

            try await database.inTransaction { db in
                if expectedSessionID != nil, try !db.accepts(lease) { throw VaultCoreError.locked }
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
                try db.applySyncBatch(batch, expectedSessionID: expectedSessionID)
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
            let waitingForCreate = Set(liveOutbox.compactMap { row in
                row.entityType == .cipher && row.opType == .create ? row.entityID : nil
            })
            for row in liveOutbox where row.entityType == .cipher && row.opType == .update && row.issue == nil {
                guard !waitingForCreate.contains(row.entityID) else { continue }
                let authoritativeFolderID = try? await database.outboxFolderID(
                    id: row.id,
                    accountID: accountID
                )
                if let remote = preparedCiphersByID[row.entityID] {
                    let remoteAdvanced = Self.isRemoteAdvanced(
                        lastKnownRevisionDate: row.lastKnownRevisionDate,
                        remoteRevisionDate: remote.response.revisionDate
                    )
                    let localRow = try? await database.cipher(id: row.entityID, accountID: accountID)
                    let mustFailClosed = Self.mustFailClosedOnRemoteState(
                        localRow: localRow,
                        remoteResponse: remote.response
                    )

                    if mustFailClosed {
                        _ = try await database.setOutboxIssue(
                            expected: row,
                            expectedFolderID: authoritativeFolderID,
                            issue: .updateConflict
                        )
                    } else if remoteAdvanced {
                        if isUnlocked, row.basePayloadJSON != nil {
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
                            _ = try await database.setOutboxIssue(
                                expected: row,
                                expectedFolderID: authoritativeFolderID,
                                issue: .updateConflict
                            )
                        }
                    }
                } else if !suppressOmissionDeletes {
                    _ = try await database.setOutboxIssue(
                        expected: row,
                        expectedFolderID: authoritativeFolderID,
                        issue: .updateConflict
                    )
                }
            }

            // Guard queued `.delete` operations: if another device edited the cipher while we
            // deleted it offline (`remoteAdvanced == true`), park `.updateConflict` instead of
            // silently destroying the remote edits.
            for row in liveOutbox where row.entityType == .cipher && row.opType == .delete && row.issue == nil {
                if let remote = preparedCiphersByID[row.entityID] {
                    let referenceRevision = row.lastKnownRevisionDate ?? existingSyncState?.lastRevisionDate
                    if let referenceRevision,
                       Self.isRemoteAdvanced(
                           lastKnownRevisionDate: referenceRevision,
                           remoteRevisionDate: remote.response.revisionDate
                       ) {
                        _ = try await database.setOutboxIssue(expected: row, issue: .updateConflict)
                    }
                }
            }

            return (
                false,
                upsertCiphers.count + reconciliations.count,
                deleteCipherIDs.count,
                upsertFolders.count,
                reconciliations.count,
                mergeCandidates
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

        // Resolve eligible offline cipher update conflicts via field-level 3-way merge outside
        // `mutationCoordinator` so crypto runs lock-free, committing each merged update via CAS.
        var mergedConflicts = 0
        for candidate in commitMetrics.mergeCandidates {
            try Task.checkCancellation()
            let didMerge = try await attemptThreeWayMerge(
                accountID: accountID,
                row: candidate.row,
                authoritativeFolderID: candidate.authoritativeFolderID,
                localDeletedDate: candidate.localDeletedDate,
                localArchivedDate: candidate.localArchivedDate,
                remoteResponse: candidate.remoteResponse,
                remotePayload: candidate.remotePayload,
                remoteRow: candidate.remoteRow
            )
            if didMerge {
                mergedConflicts += 1
            }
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
            if !managedProjections { await publishAllIdentities(accountID: accountID) }
            throw error
        }

        // Publish AutoFill credential identities (replaceAll on first init, incremental diff thereafter).
        if !managedProjections { await publishAllIdentities(accountID: accountID) }

        return SyncOutcome(
            skippedUnchanged: false,
            syncedCiphers: commitMetrics.syncedCiphers,
            deletedCiphers: commitMetrics.deletedCiphers,
            syncedFolders: commitMetrics.syncedFolders,
            syncedOrganizations: organizationRows.count,
            syncedCollections: collectionRows?.count ?? 0,
            reconciledCreates: commitMetrics.reconciledCreates,
            mergedConflicts: mergedConflicts,
            flushedOutboxOperations: flushedOperations,
            droppedMessages: droppedMessages,
            accountKeyChanged: false,
            revisionDate: revisionDateString
        )
    }

    /// Incrementally fetches and commits a single cipher (`GET /api/ciphers/{id}`) along with
    /// its attachments and blind indexes in one atomic SQLCipher transaction, respecting any
    /// pending local outbox mutation via the same conflict/merge checks as full sync, and
    /// publishes an incremental AutoFill identity diff for that single cipher.
    ///
    /// - Returns: `true` if the single cipher was fetched and processed; `false` if the API client
    ///   does not support single-cipher fetch or the remote cipher uses an unsupported encryption
    ///   type (signaling callers to fall back to a full sync).
    public func syncSingleCipher(
        accountID: String,
        lease: AccountSessionLease,
        cipherID: String
    ) async throws -> Bool {
        try validateLease(lease, for: accountID)
        try Task.checkCancellation()
        let coordinator = syncCoordinator(for: accountID)
        return try await coordinator.run {
            try await self.performSyncSingleCipher(
                accountID: accountID,
                lease: lease,
                cipherID: cipherID
            )
        }
    }

    private func performSyncSingleCipher(
        accountID: String,
        lease: AccountSessionLease,
        cipherID: String
    ) async throws -> Bool {
        try validateLease(lease, for: accountID)
        try Task.checkCancellation()

        guard let fetcher = api as? any SingleCipherFetchingAPI else {
            return false
        }

        let remote = try await fetcher.fetchCipher(
            id: cipherID,
            accountID: accountID,
            lease: lease
        )
        try Task.checkCancellation()
        guard remote.id == cipherID else { return false }
        // Only a complete pull can prove uniqueness for an uncertain create.
        // Do not materialize its push echo as a second local object.
        if try await database.hasUnconfirmedCreates(accountID: accountID) { return false }
        let cipher = try await database.localCipherResponse(remote, accountID: accountID)

        if Self.firstNonType2EncryptionType(in: cipher) != nil {
            return false
        }

        let payload = CipherPayload(from: cipher)
        let row = try Self.makeCipherRow(from: cipher, payload: payload, accountID: accountID)
        let attachments = Self.makeAttachmentRows(from: cipher, accountID: accountID)

        let isUnlocked = await keyring.isUnlocked(accountID: accountID)
        let existingRow = try? await database.cipher(id: cipher.id, accountID: accountID)
        let existingSyncState = try? await database.syncState(accountID: accountID)

        let blindIndexes: [BlindIndexEntry]?
        if isUnlocked && !Self.isCipherUnchangedForBlindIndex(existing: existingRow, incoming: row) {
            blindIndexes = await computeBlindIndexesIfUnlocked(
                accountID: accountID,
                payload: payload,
                encCipherKey: cipher.key,
                organizationID: cipher.organizationId
            )
        } else {
            blindIndexes = nil
        }

        struct SingleMergeCandidate: Sendable {
            let row: OutboxRow
            let authoritativeFolderID: String?
            let localDeletedDate: Date?
            let localArchivedDate: Date?
        }

        let expectedSessionID = managedProjections ? lease.sessionID : nil
        let mergeCandidate: SingleMergeCandidate? = try await mutationCoordinator.run { [
            database,
            row,
            attachments,
            blindIndexes,
            isUnlocked,
            existingSyncState
        ] () async throws -> SingleMergeCandidate? in
            let liveOutbox = try await database.outbox(accountID: accountID)
            let pendingForCipher = liveOutbox.filter {
                $0.entityType == .cipher && $0.entityID == cipher.id
            }

            if pendingForCipher.isEmpty {
                let batch = SyncBatch(
                    accountID: accountID,
                    upsertCiphers: [row],
                    attachmentsByCipherID: [cipher.id: attachments],
                    blindIndexesByCipherID: blindIndexes.map { [cipher.id: $0] } ?? [:]
                )
                try await database.inTransaction { db in
                    if expectedSessionID != nil, try !db.accepts(lease) { throw VaultCoreError.locked }
                    try db.applySyncBatch(batch, expectedSessionID: expectedSessionID)
                }
                return nil
            }

            // Preserve pending local mutations while applying the same fail-closed conflict /
            // 3-way merge detection used during full sync.
            let localRow = try? await database.cipher(id: cipher.id, accountID: accountID)
            for outboxRow in pendingForCipher where outboxRow.issue == nil {
                if outboxRow.opType == .update {
                    let authoritativeFolderID = try? await database.outboxFolderID(
                        id: outboxRow.id,
                        accountID: accountID
                    )
                    let mustFailClosed = Self.mustFailClosedOnRemoteState(
                        localRow: localRow,
                        remoteResponse: cipher
                    )
                    if mustFailClosed {
                        _ = try await database.setOutboxIssue(
                            expected: outboxRow,
                            expectedFolderID: authoritativeFolderID,
                            issue: .updateConflict
                        )
                    } else if Self.isRemoteAdvanced(
                        lastKnownRevisionDate: outboxRow.lastKnownRevisionDate,
                        remoteRevisionDate: cipher.revisionDate
                    ) {
                        if isUnlocked, outboxRow.basePayloadJSON != nil {
                            return SingleMergeCandidate(
                                row: outboxRow,
                                authoritativeFolderID: authoritativeFolderID,
                                localDeletedDate: localRow?.deletedDate.flatMap(BitwardenJSON.parseISO8601Date),
                                localArchivedDate: localRow?.archivedDate.flatMap(BitwardenJSON.parseISO8601Date)
                            )
                        } else {
                            _ = try await database.setOutboxIssue(
                                expected: outboxRow,
                                expectedFolderID: authoritativeFolderID,
                                issue: .updateConflict
                            )
                        }
                    }
                } else if outboxRow.opType == .delete {
                    let referenceRevision = outboxRow.lastKnownRevisionDate ?? existingSyncState?.lastRevisionDate
                    if let referenceRevision,
                       Self.isRemoteAdvanced(
                           lastKnownRevisionDate: referenceRevision,
                           remoteRevisionDate: cipher.revisionDate
                       ) {
                        _ = try await database.setOutboxIssue(expected: outboxRow, issue: .updateConflict)
                    }
                }
            }
            return nil
        }

        if let candidate = mergeCandidate {
            _ = try await attemptThreeWayMerge(
                accountID: accountID,
                row: candidate.row,
                authoritativeFolderID: candidate.authoritativeFolderID,
                localDeletedDate: candidate.localDeletedDate,
                localArchivedDate: candidate.localArchivedDate,
                remoteResponse: cipher,
                remotePayload: payload,
                remoteRow: row
            )
        }

        if !managedProjections {
            await publishIncrementalDiff(accountID: accountID, changedCipherIDs: [cipher.id])
        }

        return true
    }

    /// Returns `true` when all blind-indexed encrypted fields and `revisionDate` are identical
    /// to the persisted SQLCipher row, allowing full sync to skip redundant decryption & HMAC work.
    static func isCipherUnchangedForBlindIndex(
        existing: CipherRow?,
        incoming: CipherRow
    ) -> Bool {
        guard let existing else { return false }
        return existing.revisionDate == incoming.revisionDate
            && existing.encName == incoming.encName
            && existing.encNotes == incoming.encNotes
            && existing.encBlob == incoming.encBlob
            && existing.encCipherKey == incoming.encCipherKey
            && existing.organizationID == incoming.organizationID
    }

    /// Returns `true` when a remote cipher state cannot be safely merged automatically:
    /// revoked edit permission (`remote.edit == false`) or any forward/reverse trash or archive
    /// lifecycle divergence between local and remote states.
    private static func mustFailClosedOnRemoteState(
        localRow: CipherRow?,
        remoteResponse: CipherResponse
    ) -> Bool {
        if remoteResponse.edit == false {
            return true
        }
        let localDeleted = (localRow?.deletedDate != nil)
        let remoteDeleted = (remoteResponse.deletedDate != nil)
        if localDeleted != remoteDeleted {
            return true
        }
        let localArchived = (localRow?.archivedDate != nil)
        let remoteArchived = (remoteResponse.archivedDate != nil)
        if localArchived != remoteArchived {
            return true
        }
        return false
    }

    /// Compares a queued outbox row's `lastKnownRevisionDate` against the fresh remote cipher's
    /// `revisionDate`. Fails closed (`true`) when `lastKnownRevisionDate` is missing or unparseable
    /// so stale updates can never silently overwrite newer remote edits.
    private static func isRemoteAdvanced(
        lastKnownRevisionDate: String?,
        remoteRevisionDate: Date
    ) -> Bool {
        guard let knownRaw = lastKnownRevisionDate,
              let knownDate = BitwardenJSON.parseISO8601Date(knownRaw) else {
            return true
        }
        return remoteRevisionDate.timeIntervalSince(knownDate) > 0.001
    }

    private func attemptThreeWayMerge(
        accountID: String,
        row initialRow: OutboxRow,
        authoritativeFolderID initialFolderID: String?,
        localDeletedDate initialDeletedDate: Date?,
        localArchivedDate initialArchivedDate: Date?,
        remoteResponse: CipherResponse,
        remotePayload: CipherPayload,
        remoteRow: CipherRow
    ) async throws -> Bool {
        struct ReloadedMergeRow: Sendable {
            let row: OutboxRow
            let folderID: String?
            let localDeletedDate: Date?
            let localArchivedDate: Date?
        }

        let maxAttempts = 3
        var currentRow = initialRow
        var currentFolderID = initialFolderID
        var currentLocalDeletedDate = initialDeletedDate
        var currentLocalArchivedDate = initialArchivedDate

        func reloadOrParkAfterCASFailure(attempt: Int) async throws -> ReloadedMergeRow? {
            try await mutationCoordinator.run { [database, keyring] () async throws -> ReloadedMergeRow? in
                let liveRows = try await database.outbox(accountID: accountID)
                guard let liveRow = liveRows.first(where: {
                    $0.entityType == .cipher && $0.entityID == initialRow.entityID
                }) else {
                    return nil
                }
                guard liveRow.opType == .update, liveRow.issue == nil else {
                    return nil
                }
                guard Self.isRemoteAdvanced(
                    lastKnownRevisionDate: liveRow.lastKnownRevisionDate,
                    remoteRevisionDate: remoteResponse.revisionDate
                ) else {
                    return nil
                }

                let localRow = try? await database.cipher(id: liveRow.entityID, accountID: accountID)
                let mustFailClosed = Self.mustFailClosedOnRemoteState(
                    localRow: localRow,
                    remoteResponse: remoteResponse
                )
                let liveFolderID = try? await database.outboxFolderID(
                    id: liveRow.id,
                    accountID: accountID
                )

                let isUnlocked = await keyring.isUnlocked(accountID: accountID)
                let canRetry = attempt + 1 < maxAttempts
                    && !mustFailClosed
                    && liveRow.basePayloadJSON != nil
                    && isUnlocked

                if canRetry {
                    return ReloadedMergeRow(
                        row: liveRow,
                        folderID: liveFolderID,
                        localDeletedDate: localRow?.deletedDate.flatMap(BitwardenJSON.parseISO8601Date),
                        localArchivedDate: localRow?.archivedDate.flatMap(BitwardenJSON.parseISO8601Date)
                    )
                }

                // Fail closed: park the live unblocked update row so `flushOutboxInternal`
                // cannot overwrite newer remote changes with a stale local payload.
                let parked = try await database.setOutboxIssue(
                    expected: liveRow,
                    expectedFolderID: liveFolderID,
                    issue: .updateConflict
                )
                if !parked {
                    try? await database.setOutboxIssue(
                        id: liveRow.id,
                        accountID: accountID,
                        issue: .updateConflict
                    )
                }
                return nil
            }
        }

        func parkOrReload(
            expectedRow: OutboxRow,
            expectedFolderID: String?,
            attempt: Int
        ) async throws -> ReloadedMergeRow? {
            let parked = try await mutationCoordinator.run { [database, expectedRow, expectedFolderID] in
                try await database.setOutboxIssue(
                    expected: expectedRow,
                    expectedFolderID: expectedFolderID,
                    issue: .updateConflict
                )
            }
            if parked {
                return nil
            }
            return try await reloadOrParkAfterCASFailure(attempt: attempt)
        }

        for attempt in 0..<maxAttempts {
            try Task.checkCancellation()

            guard let basePayloadJSON = currentRow.basePayloadJSON,
                  let baseOutbox = try? OutboxCipherPayload.decode(from: basePayloadJSON),
                  var localOutbox = try? OutboxCipherPayload.decode(from: currentRow.payloadJSON) else {
                if let reloaded = try await parkOrReload(expectedRow: currentRow, expectedFolderID: currentFolderID, attempt: attempt) {
                    currentRow = reloaded.row
                    currentFolderID = reloaded.folderID
                    currentLocalDeletedDate = reloaded.localDeletedDate
                    currentLocalArchivedDate = reloaded.localArchivedDate
                    continue
                }
                return false
            }
            localOutbox.folderId = currentFolderID

            let baseRecord: CipherRecordInput
            let localRecord: CipherRecordInput
            let remoteRecord: CipherRecordInput
            do {
                let baseRevDate = currentRow.lastKnownRevisionDate.flatMap(BitwardenJSON.parseISO8601Date)
                    ?? remoteResponse.revisionDate
                baseRecord = try Self.makeRecordInput(
                    id: currentRow.entityID,
                    accountID: accountID,
                    outboxPayload: baseOutbox,
                    revisionDate: baseRevDate,
                    creationDate: remoteResponse.creationDate,
                    deletedDate: currentLocalDeletedDate,
                    archivedDate: currentLocalArchivedDate,
                    edit: remoteResponse.edit ?? true,
                    viewPassword: remoteResponse.viewPassword ?? true
                )
                localRecord = try Self.makeRecordInput(
                    id: currentRow.entityID,
                    accountID: accountID,
                    outboxPayload: localOutbox,
                    revisionDate: nowProvider(),
                    creationDate: remoteResponse.creationDate,
                    deletedDate: currentLocalDeletedDate,
                    archivedDate: currentLocalArchivedDate,
                    edit: remoteResponse.edit ?? true,
                    viewPassword: remoteResponse.viewPassword ?? true
                )
                remoteRecord = try CipherRecordInput(accountID: accountID, response: remoteResponse)
            } catch {
                if let reloaded = try await parkOrReload(expectedRow: currentRow, expectedFolderID: currentFolderID, attempt: attempt) {
                    currentRow = reloaded.row
                    currentFolderID = reloaded.folderID
                    currentLocalDeletedDate = reloaded.localDeletedDate
                    currentLocalArchivedDate = reloaded.localArchivedDate
                    continue
                }
                return false
            }

            let basePlaintext: PlaintextCipher
            let localPlaintext: PlaintextCipher
            let remotePlaintext: PlaintextCipher
            do {
                basePlaintext = try await keyring.decryptDetail(accountID: accountID, record: baseRecord)
                localPlaintext = try await keyring.decryptDetail(accountID: accountID, record: localRecord)
                remotePlaintext = try await keyring.decryptDetail(accountID: accountID, record: remoteRecord)
            } catch {
                if let reloaded = try await parkOrReload(expectedRow: currentRow, expectedFolderID: currentFolderID, attempt: attempt) {
                    currentRow = reloaded.row
                    currentFolderID = reloaded.folderID
                    currentLocalDeletedDate = reloaded.localDeletedDate
                    currentLocalArchivedDate = reloaded.localArchivedDate
                    continue
                }
                return false
            }

            let mergeResult = CipherThreeWayMerger.merge(
                base: basePlaintext,
                local: localPlaintext,
                remote: remotePlaintext
            )

            guard case .merged(let mergedPlaintext) = mergeResult else {
                if let reloaded = try await parkOrReload(expectedRow: currentRow, expectedFolderID: currentFolderID, attempt: attempt) {
                    currentRow = reloaded.row
                    currentFolderID = reloaded.folderID
                    currentLocalDeletedDate = reloaded.localDeletedDate
                    currentLocalArchivedDate = reloaded.localArchivedDate
                    continue
                }
                return false
            }

            // Re-encrypt using the remote cipher's key envelope and server-authoritative attachments
            // so server-side attachments on `remoteResponse` are never orphaned.
            let encrypted: EncryptedCipherResult
            let mergedBlindIndexes: [BlindIndexEntry]?
            do {
                encrypted = try await keyring.encryptCipher(
                    accountID: accountID,
                    plaintext: mergedPlaintext,
                    generatePerItemKey: true,
                    existingEncCipherKey: remoteResponse.key,
                    existingAttachments: remotePayload.attachments
                )
                mergedBlindIndexes = await computeBlindIndexesIfUnlocked(
                    accountID: accountID,
                    payload: encrypted.payload,
                    encCipherKey: encrypted.encCipherKey,
                    organizationID: mergedPlaintext.organizationID
                )
            } catch {
                if let reloaded = try await parkOrReload(expectedRow: currentRow, expectedFolderID: currentFolderID, attempt: attempt) {
                    currentRow = reloaded.row
                    currentFolderID = reloaded.folderID
                    currentLocalDeletedDate = reloaded.localDeletedDate
                    currentLocalArchivedDate = reloaded.localArchivedDate
                    continue
                }
                return false
            }

            let mergedOutboxPayload = OutboxCipherPayload(
                type: mergedPlaintext.type,
                name: encrypted.encName,
                notes: encrypted.encNotes,
                folderId: mergedPlaintext.folderID,
                organizationId: mergedPlaintext.organizationID,
                favorite: mergedPlaintext.favorite,
                reprompt: mergedPlaintext.reprompt,
                key: encrypted.encCipherKey,
                payload: encrypted.payload
            )
            let remoteBasePayload = OutboxCipherPayload(
                type: remoteResponse.type,
                name: remoteResponse.name,
                notes: remoteResponse.notes,
                folderId: remoteResponse.folderId,
                organizationId: remoteResponse.organizationId,
                favorite: remoteResponse.favorite,
                reprompt: remoteResponse.reprompt,
                key: remoteResponse.key,
                payload: remotePayload
            )

            let mergedPayloadJSON: String
            let remoteBasePayloadJSON: String
            let mergedBlob: String
            do {
                mergedPayloadJSON = try mergedOutboxPayload.encodedJSON()
                remoteBasePayloadJSON = try remoteBasePayload.encodedJSON()
                mergedBlob = try encrypted.payload.encodedJSON()
            } catch {
                if let reloaded = try await parkOrReload(expectedRow: currentRow, expectedFolderID: currentFolderID, attempt: attempt) {
                    currentRow = reloaded.row
                    currentFolderID = reloaded.folderID
                    currentLocalDeletedDate = reloaded.localDeletedDate
                    currentLocalArchivedDate = reloaded.localArchivedDate
                    continue
                }
                return false
            }

            let mergedRow = CipherRow(
                id: remoteRow.id,
                accountID: accountID,
                type: mergedPlaintext.type.rawValue,
                folderID: mergedPlaintext.folderID,
                organizationID: mergedPlaintext.organizationID,
                favorite: mergedPlaintext.favorite,
                reprompt: mergedPlaintext.reprompt,
                edit: remoteRow.edit,
                viewPassword: remoteRow.viewPassword,
                revisionDate: remoteRow.revisionDate,
                creationDate: remoteRow.creationDate,
                deletedDate: remoteRow.deletedDate,
                archivedDate: remoteRow.archivedDate,
                encName: encrypted.encName.stringValue,
                encNotes: encrypted.encNotes?.stringValue,
                encBlob: mergedBlob,
                encCipherKey: encrypted.encCipherKey?.stringValue
            )

            if let hook = onBeforeApplyThreeWayMergeForTesting {
                await hook(currentRow)
            }

            let rowSnapshot = currentRow
            let folderSnapshot = currentFolderID
            let applied = try await mutationCoordinator.run { [database, rowSnapshot, folderSnapshot] in
                try await database.applyMergedCipherOutbox(
                    expected: rowSnapshot,
                    expectedFolderID: folderSnapshot,
                    mergedPayloadJSON: mergedPayloadJSON,
                    mergedFolderID: mergedPlaintext.folderID,
                    newLastKnownRevisionDate: remoteRow.revisionDate,
                    newBasePayloadJSON: remoteBasePayloadJSON,
                    mergedCipherRow: mergedRow,
                    blindIndexes: mergedBlindIndexes
                )
            }
            if applied {
                return true
            }

            // CAS failed because a concurrent local edit modified the outbox row while merging.
            // Reload and retry if still eligible, or fail-closed by parking `.updateConflict` so
            // `flushOutboxInternal` cannot silently overwrite remote changes.
            if let reloaded = try await reloadOrParkAfterCASFailure(attempt: attempt) {
                currentRow = reloaded.row
                currentFolderID = reloaded.folderID
                currentLocalDeletedDate = reloaded.localDeletedDate
                currentLocalArchivedDate = reloaded.localArchivedDate
                continue
            }
            return false
        }

        return false
    }

    private static func makeRecordInput(
        id: String,
        accountID: String,
        outboxPayload: OutboxCipherPayload,
        revisionDate: Date,
        creationDate: Date?,
        deletedDate: Date?,
        archivedDate: Date?,
        edit: Bool,
        viewPassword: Bool
    ) throws -> CipherRecordInput {
        let blob = try outboxPayload.payload.encodedJSON()
        return CipherRecordInput(
            id: id,
            accountID: accountID,
            type: outboxPayload.type,
            folderID: outboxPayload.folderId,
            organizationID: outboxPayload.organizationId,
            favorite: outboxPayload.favorite,
            reprompt: outboxPayload.reprompt,
            edit: edit,
            viewPassword: viewPassword,
            revisionDate: revisionDate,
            creationDate: creationDate,
            deletedDate: deletedDate,
            archivedDate: archivedDate,
            encName: outboxPayload.name,
            encNotes: outboxPayload.notes,
            encBlob: blob,
            encCipherKey: outboxPayload.key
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
