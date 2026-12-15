import Foundation
import VaultPrimitives
import VaultAutoFillEngine

/// Single-account vault synchronization and AutoFill credential identity extraction engine.
public actor SyncEngine {
    let api: any VaultSyncAPI
    let database: VaultDatabase
    let keyring: VaultKeyring
    let mutationCoordinator: VaultMutationCoordinator
    let mutationLedger: AccountMutationLedger
    let identityCoordinator: MultiAccountIdentityCoordinator
    let publishIdentitiesOnPull: Bool
    private let boundAccountID: String?
    private let boundSubject: String?
    private let syncGate: VaultMutationCoordinator
    private let supervisor: AccountSyncSupervisor
    private let sessionValidator: (@Sendable (AccountSessionLease) async -> Bool)?
    let nowProvider: @Sendable () -> Date

    package init(
        api: any VaultSyncAPI,
        database: VaultDatabase,
        keyring: VaultKeyring,
        mutationCoordinator: VaultMutationCoordinator = VaultMutationCoordinator(),
        mutationLedger: AccountMutationLedger = AccountMutationLedger(),
        identityCoordinator: MultiAccountIdentityCoordinator? = nil,
        identityPublisher: any CredentialIdentityPublishing = NoopCredentialIdentityPublisher(),
        publishIdentitiesOnPull: Bool = true,
        boundSubject: String? = nil,
        accountID: String? = nil,
        hostGate: VaultMutationCoordinator? = nil,
        supervisor: AccountSyncSupervisor? = nil,
        sessionValidator: (@Sendable (AccountSessionLease) async -> Bool)? = nil,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.api = api
        self.database = database
        self.keyring = keyring
        self.mutationCoordinator = mutationCoordinator
        self.mutationLedger = mutationLedger
        self.identityCoordinator = identityCoordinator ?? MultiAccountIdentityCoordinator(underlying: identityPublisher)
        self.publishIdentitiesOnPull = publishIdentitiesOnPull
        self.boundAccountID = accountID
        self.boundSubject = boundSubject
        self.syncGate = hostGate ?? VaultMutationCoordinator()
        self.supervisor = supervisor ?? AccountSyncSupervisor()
        self.sessionValidator = sessionValidator
        self.nowProvider = now
    }

    func requireActiveSession(_ lease: AccountSessionLease) async throws {
        if let sessionValidator, !(await sessionValidator(lease)) {
            throw VaultCoreError.locked
        }
    }

    private func validateBoundAccount(_ accountID: String) throws {
        if let boundAccountID, boundAccountID != accountID {
            throw SyncError.leaseAccountMismatch(expected: boundAccountID, actual: accountID)
        }
    }

    func protocolSubject(for accountID: String) async throws -> String {
        if let boundSubject { return boundSubject }
        return (try? await database.remoteUserID(for: accountID)) ?? accountID
    }

    /// Runs `operation` mutually exclusively with all `syncIfNeeded` runs for `accountID`
    /// so credential rotations cannot race with an in-flight full sync returning the pre-rotation `profile.key`.
    public func runExclusiveWithSync<T: Sendable>(
        accountID: String,
        _ operation: @Sendable () async throws -> T
    ) async throws -> T {
        try validateBoundAccount(accountID)
        return try await syncGate.run(operation)
    }

    /// Cancels all in-flight and queued sync callers immediately (used on lock, sign-out, or client invalidation).
    package func cancelPendingSyncs(throwing error: any Error = VaultCoreError.locked) async {
        await supervisor.cancelAll(throwing: error)
    }

    // MARK: - Public Inspection

    /// Returns the currently tracked AutoFill credential identities published for `accountID`.
    public func publishedIdentities(for accountID: String) async -> Set<PublishedCredentialIdentity> {
        await identityCoordinator.publishedIdentities(for: accountID)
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
        try validateBoundAccount(accountID)
        try validateLease(lease, for: accountID)
        try Task.checkCancellation()
        return try await supervisor.request(lease: lease, force: forceFullSync, gate: syncGate) { full in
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
            await publishAllIdentities(accountID: accountID, lease: lease)
        }
        return report
    }
}
