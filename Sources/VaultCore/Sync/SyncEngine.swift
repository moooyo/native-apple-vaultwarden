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
    nonisolated let route: SyncRoute?
    nonisolated let capacity: DeliveryCapacity
    private let supervisor = AccountSyncSupervisor()

    nonisolated func writerPermit(_ lease: AccountSessionLease) -> SyncWritePermit {
        if let route { return .host(lease, route) }
        if boundSubject != nil { return .session(lease) }
        return .isolatedStore(lease.accountID)
    }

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

    package init(
        api: any VaultSyncAPI,
        database: VaultDatabase,
        keyring: VaultKeyring,
        mutationCoordinator: VaultMutationCoordinator = VaultMutationCoordinator(),
        identityPublisher: any CredentialIdentityPublishing = NoopCredentialIdentityPublisher(),
        managedProjections: Bool = false,
        boundSubject: String? = nil,
        route: SyncRoute? = nil,
        capacity: DeliveryCapacity? = nil,
        hostGate: VaultMutationCoordinator? = nil,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.api = api
        self.database = database
        self.keyring = keyring
        self.mutationCoordinator = mutationCoordinator
        self.identityPublisher = identityPublisher
        self.managedProjections = managedProjections
        self.route = route
        self.capacity = capacity ?? DeliveryCapacity()
        self.boundSubject = route?.subject.rawValue ?? boundSubject
        self.nowProvider = now
        if let route, let hostGate { accountSyncCoordinators[route.account.rawValue] = hostGate }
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
    /// - Network I/O never holds the local mutation gate or the SQL writer.
    ///   Pull coverage and conflict decisions share the guarded writer transaction.
    public func syncIfNeeded(
        accountID: String,
        lease: AccountSessionLease,
        forceFullSync: Bool = false
    ) async throws -> SyncOutcome {
        try validateLease(lease, for: accountID)
        try Task.checkCancellation()
        let coordinator = syncCoordinator(for: accountID)
        if route != nil {
            return try await supervisor.request(lease: lease, force: forceFullSync, gate: coordinator) { full in
                try await self.performSyncIfNeeded(accountID: accountID, lease: lease, forceFullSync: full)
            }
        }
        return try await coordinator.run {
            try await self.performSyncIfNeeded(
                accountID: accountID,
                lease: lease,
                forceFullSync: forceFullSync
            )
        }
    }

    /// All effectful command paths, including fast local delivery and manual
    /// retries, reserve the same lane before acquiring an attempt.
    func deliverOutboxInternal(
        accountID: String, lease: AccountSessionLease, publishIdentities: Bool, captured: [OutboxRow]? = nil,
        evidence: DeliveryEvidence = .direct
    ) async throws -> OutboxDeliveryReport {
        try validateLease(lease, for: accountID)
        let permit = writerPermit(lease)
        return try await capacity.run(account: accountID, lane: .commands) { [self] in
            try await database.requireSyncPermit(permit)
            return try await dispatchOutboxRound(accountID: accountID, lease: lease,
                                                 publishIdentities: publishIdentities, captured: captured, evidence: evidence)
        }
    }

    private func performSyncIfNeeded(
        accountID: String,
        lease: AccountSessionLease,
        forceFullSync: Bool
    ) async throws -> SyncOutcome {
        let (outcome, evidence) = try await pull(accountID: accountID, lease: lease, forceFullSync: forceFullSync)
        var report = outcome
        guard !report.skippedUnchanged, !report.accountKeyChanged else { return report }
        let permit = writerPermit(lease)
        try await database.requireSyncPermit(permit)
        let delivery = try await deliverOutboxInternal(accountID: accountID, lease: lease,
                                                       publishIdentities: false, evidence: evidence)
        if let error = delivery.firstError, PushAuthCircuitBreaker.isPermanentAuthError(error) { throw error }
        report.flushedOutboxOperations = delivery.flushedCount
        report.deliveryInterrupted = delivery.interrupted
        report.deferredForCoverage = delivery.deferredForCoverage
        try await database.requireSyncPermit(permit)
        if !managedProjections { await publishAllIdentities(accountID: accountID) }
        return report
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

        let permit = writerPermit(lease)
        try await database.requireSyncPermit(permit)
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
        if let org = remote.organizationId {
            guard try await database.organizations(accountID: accountID).contains(where: {
                $0.id == org && $0.enabled && $0.status == 2
            }) else { return false }
        }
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

        let mergeCandidate: SingleMergeCandidate? = try await mutationCoordinator.run { [
            database,
            row,
            attachments,
            blindIndexes,
            isUnlocked,
            existingSyncState
        ] () async throws -> SingleMergeCandidate? in
            try await database.withSyncPermit(permit) { db in
                let liveOutbox = try db.outbox(accountID: accountID)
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
                    try db.applySyncBatch(batch, permit: permit, coverage: nil)
                    return nil
                }

                // Preserve pending local mutations while applying the same fail-closed conflict /
                // 3-way merge detection used during full sync.
                let localRow = try db.cipher(id: cipher.id, accountID: accountID)
                for outboxRow in pendingForCipher.prefix(1) where outboxRow.issue == nil {
                    if outboxRow.opType == .update {
                        let authoritativeFolderID = try db.outboxFolderID(
                            id: outboxRow.id,
                            accountID: accountID
                        )
                        let mustFailClosed = Self.mustFailClosedOnRemoteState(
                            localRow: localRow,
                            expectedBasePayloadJSON: outboxRow.basePayloadJSON,
                            remoteResponse: cipher
                        )
                        if mustFailClosed {
                            _ = try db.setOutboxIssue(
                                expected: outboxRow,
                                expectedFolderID: authoritativeFolderID,
                                issue: .updateConflict
                            )
                        } else if Self.isRemoteAdvanced(
                            lastKnownRevisionDate: outboxRow.lastKnownRevisionDate,
                            remoteRevision: cipher.revision
                        ) {
                            if isUnlocked, outboxRow.basePayloadJSON != nil, try !db.hasAttempt(commandID: outboxRow.id) {
                                return SingleMergeCandidate(
                                    row: outboxRow,
                                    authoritativeFolderID: authoritativeFolderID,
                                    localDeletedDate: localRow?.deletedDate.flatMap(BitwardenJSON.parseISO8601Date),
                                    localArchivedDate: localRow?.archivedDate.flatMap(BitwardenJSON.parseISO8601Date)
                                )
                            } else {
                                _ = try db.setOutboxIssue(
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
                               remoteRevision: cipher.revision
                           ) {
                            _ = try db.setOutboxIssue(expected: outboxRow, issue: .updateConflict)
                        }
                    }
                }
                return nil
            }
        }

        if let candidate = mergeCandidate {
            _ = try await attemptThreeWayMerge(
                permit: permit, accountID: accountID,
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
    /// lifecycle divergence between the pre-head ancestor (falling back to `localRow` when no
    /// ancestor was captured) and the remote state.
    static func mustFailClosedOnRemoteState(
        localRow: CipherRow?,
        expectedBasePayloadJSON: String? = nil,
        remoteResponse: CipherResponse
    ) -> Bool {
        if remoteResponse.edit == false {
            return true
        }
        let expectedDeleted: Bool
        let expectedArchived: Bool
        if let rawBase = expectedBasePayloadJSON,
           let base = try? OutboxCipherPayload.decode(from: rawBase) {
            expectedDeleted = (base.deletedDate != nil)
            expectedArchived = (base.archivedDate != nil)
        } else {
            expectedDeleted = (localRow?.deletedDate != nil)
            expectedArchived = (localRow?.archivedDate != nil)
        }
        let remoteDeleted = (remoteResponse.deletedDate != nil)
        if expectedDeleted != remoteDeleted {
            return true
        }
        let remoteArchived = (remoteResponse.archivedDate != nil)
        if expectedArchived != remoteArchived {
            return true
        }
        return false
    }

    /// Compares a queued outbox row's `lastKnownRevisionDate` against the fresh remote cipher's
    /// `revisionDate`. Fails closed (`true`) when `lastKnownRevisionDate` is missing or unparseable
    /// so stale updates can never silently overwrite newer remote edits.
    static func isRemoteAdvanced(
        lastKnownRevisionDate: String?,
        remoteRevision: RevisionTimestamp
    ) -> Bool {
        guard let knownRaw = lastKnownRevisionDate,
              let known = RevisionTimestamp(rawValue: knownRaw) else {
            return true
        }
        return remoteRevision.compare(to: known) == .orderedDescending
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
