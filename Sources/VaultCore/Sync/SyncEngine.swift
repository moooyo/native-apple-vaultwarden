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

/// Multi-account vault synchronization and AutoFill credential identity publishing engine.
public actor SyncEngine {
    let api: any VaultSyncAPI
    let database: VaultDatabase
    let keyring: VaultKeyring
    let mutationCoordinator: VaultMutationCoordinator
    let identityPublisher: any CredentialIdentityPublishing
    let managedProjections: Bool
    private let boundSubject: String?
    nonisolated let route: SyncRoute?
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

    package init(
        api: any VaultSyncAPI,
        database: VaultDatabase,
        keyring: VaultKeyring,
        mutationCoordinator: VaultMutationCoordinator = VaultMutationCoordinator(),
        identityPublisher: any CredentialIdentityPublishing = NoopCredentialIdentityPublisher(),
        managedProjections: Bool = false,
        boundSubject: String? = nil,
        route: SyncRoute? = nil,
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

    private func performSyncIfNeeded(
        accountID: String,
        lease: AccountSessionLease,
        forceFullSync: Bool
    ) async throws -> SyncOutcome {
        let report = try await pull(accountID: accountID, lease: lease, forceFullSync: forceFullSync)
        guard !report.skippedUnchanged, !report.accountKeyChanged else { return report }
        let permit = writerPermit(lease)
        try await database.requireSyncPermit(permit)
        if !managedProjections { await publishAllIdentities(accountID: accountID) }
        return report
    }

    /// Incrementally fetches and commits a single cipher (`GET /api/ciphers/{id}`) along with
    /// its attachments and blind indexes in one atomic SQLCipher transaction, and publishes an
    /// incremental AutoFill identity diff for that single cipher.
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

        let cipher = try await fetcher.fetchCipher(
            id: cipherID,
            accountID: accountID,
            lease: lease
        )
        try Task.checkCancellation()
        guard cipher.id == cipherID else { return false }
        if let org = cipher.organizationId {
            guard try await database.organizations(accountID: accountID).contains(where: {
                $0.id == org && $0.enabled && $0.status == 2
            }) else { return false }
        }

        if Self.firstNonType2EncryptionType(in: cipher) != nil {
            return false
        }

        let payload = CipherPayload(from: cipher)
        let row = try Self.makeCipherRow(from: cipher, payload: payload, accountID: accountID)
        let attachments = Self.makeAttachmentRows(from: cipher, accountID: accountID)

        let isUnlocked = await keyring.isUnlocked(accountID: accountID)
        let existingRow = try? await database.cipher(id: cipher.id, accountID: accountID)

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

        try await mutationCoordinator.run { [database, row, attachments, blindIndexes] () async throws in
            try await database.withSyncPermit(permit) { db in
                let batch = SyncBatch(
                    accountID: accountID,
                    upsertCiphers: [row],
                    attachmentsByCipherID: [cipher.id: attachments],
                    blindIndexesByCipherID: blindIndexes.map { [cipher.id: $0] } ?? [:]
                )
                try db.applySyncBatch(batch, permit: permit, coverage: nil)
            }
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
}
