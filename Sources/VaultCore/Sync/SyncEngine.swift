import Foundation
import VaultPrimitives
import VaultAutoFillEngine

/// Multi-account vault synchronization and AutoFill credential identity publishing engine.
public actor SyncEngine {
    let api: any VaultSyncAPI
    let database: VaultDatabase
    let keyring: VaultKeyring
    let mutationCoordinator: VaultMutationCoordinator
    let identityPublisher: any CredentialIdentityPublishing
    let publishIdentitiesOnPull: Bool
    private let boundSubject: String?
    private let sessionValidator: (@Sendable (AccountSessionLease) async -> Bool)?
    private let supervisor = AccountSyncSupervisor()
    let nowProvider: @Sendable () -> Date

    /// Serializes calls to `identityPublisher` and cache updates without blocking
    /// unrelated database mutations or network I/O.
    let identityPublishCoordinator = VaultMutationCoordinator()

    /// Per-account sync gate serializing `syncIfNeeded` and exclusive credential-rotation
    /// operations across actor suspension points.
    private var accountSyncCoordinators: [String: VaultMutationCoordinator] = [:]

    /// Tracks the last published AutoFill credential identities per account and cipher.
    var publishedIdentitiesByCipher: [String: [String: Set<PublishedCredentialIdentity>]] = [:]
    /// Accounts whose OS credential store has been initialized via `replaceAll` in this process.
    var initializedIdentityAccounts: Set<String> = []
    /// Per-account epoch bumped on full publishes and account clears to fence stale async reads.
    var accountIdentityEpochs: [String: UInt64] = [:]

    package init(
        api: any VaultSyncAPI,
        database: VaultDatabase,
        keyring: VaultKeyring,
        mutationCoordinator: VaultMutationCoordinator = VaultMutationCoordinator(),
        identityPublisher: any CredentialIdentityPublishing = NoopCredentialIdentityPublisher(),
        publishIdentitiesOnPull: Bool = true,
        boundSubject: String? = nil,
        accountID: String? = nil,
        hostGate: VaultMutationCoordinator? = nil,
        sessionValidator: (@Sendable (AccountSessionLease) async -> Bool)? = nil,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.api = api
        self.database = database
        self.keyring = keyring
        self.mutationCoordinator = mutationCoordinator
        self.identityPublisher = identityPublisher
        self.publishIdentitiesOnPull = publishIdentitiesOnPull
        self.boundSubject = boundSubject
        self.sessionValidator = sessionValidator
        self.nowProvider = now
        if let accountID, let hostGate { accountSyncCoordinators[accountID] = hostGate }
    }

    func requireActiveSession(_ lease: AccountSessionLease) async throws {
        if let sessionValidator, !(await sessionValidator(lease)) {
            throw VaultCoreError.locked
        }
    }

    func protocolSubject(for accountID: String) async throws -> String {
        if let boundSubject { return boundSubject }
        return (try? await database.remoteUserID(for: accountID)) ?? accountID
    }

    func syncCoordinator(for accountID: String) -> VaultMutationCoordinator {
        if let existing = accountSyncCoordinators[accountID] {
            return existing
        }
        let created = VaultMutationCoordinator()
        accountSyncCoordinators[accountID] = created
        return created
    }

    /// Runs `operation` mutually exclusively with all `syncIfNeeded` runs for `accountID`
    /// so credential rotations cannot race with an in-flight full sync returning the pre-rotation `profile.key`.
    public func runExclusiveWithSync<T: Sendable>(
        accountID: String,
        _ operation: @Sendable () async throws -> T
    ) async throws -> T {
        try await syncCoordinator(for: accountID).run(operation)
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

    // MARK: - Sync Entry Points

    /// Synchronizes `accountID` with the server.
    ///
    /// - When `!forceFullSync` and `sync_state.lastRevisionDate` is present, polls
    ///   `GET /api/accounts/revision-date` first; if unchanged, returns immediately with
    ///   `skippedUnchanged: true` without invoking `GET /api/sync`.
    /// - Overlapping calls for the same account share a single coalesced pass via `AccountSyncSupervisor`.
    public func syncIfNeeded(
        accountID: String,
        lease: AccountSessionLease,
        forceFullSync: Bool = false
    ) async throws -> SyncOutcome {
        try validateLease(lease, for: accountID)
        try Task.checkCancellation()
        let coordinator = syncCoordinator(for: accountID)
        return try await supervisor.request(lease: lease, force: forceFullSync, gate: coordinator) { full in
            try await self.performSyncIfNeeded(accountID: accountID, lease: lease, forceFullSync: full)
        }
    }

    private func performSyncIfNeeded(
        accountID: String,
        lease: AccountSessionLease,
        forceFullSync: Bool
    ) async throws -> SyncOutcome {
        let report = try await pull(accountID: accountID, lease: lease, forceFullSync: forceFullSync)
        guard !report.skippedUnchanged, !report.accountKeyChanged else { return report }
        try await requireActiveSession(lease)
        if publishIdentitiesOnPull {
            await publishAllIdentities(accountID: accountID)
        }
        return report
    }
}
