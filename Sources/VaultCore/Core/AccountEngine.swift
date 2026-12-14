import Foundation
import os
import VaultAutoFillEngine
import VaultPrimitives
import VaultCoreAPI

/// Dedicated per-account execution actor owned by `VaultHub` (`VaultContainer`).
///
/// Gives every signed-in account its own independent Swift concurrency executor, its own
/// `AccountSessionActor` FSM, its own FIFO `VaultMutationCoordinator`, its own
/// `ProjectionCoordinator`, and all per-account handles (`SyncEngine`, `BitwardenAPIClient`,
/// `InMemoryVaultIndex`, and metadata cache).
///
/// Per-account work is scheduled independently. The writer and compute budgets are
/// shared, so interference must be measured under concurrent workloads.
public actor AccountEngine {
    public struct DetachedSignOutResources: Sendable {
        public let syncEngine: SyncEngine?
    }

    public nonisolated let accountID: String
    public nonisolated let sessionActor: AccountSessionActor
    public nonisolated let mutationCoordinator: VaultMutationCoordinator
    public nonisolated let projectionCoordinator: ProjectionCoordinator
    nonisolated let importGate = VaultMutationCoordinator()
    nonisolated let syncGate = VaultMutationCoordinator()

    var autoFillAccessMode: AutoFillAccessMode?
    var sessionLease: AccountSessionLease?
    var apiClient: (environment: ServerEnvironment, client: BitwardenAPIClient)?
    var syncEngine: (environment: ServerEnvironment, engine: SyncEngine)?

    var metadataCache: VaultContainer.SnapshotMetadataCache?
    var indexGeneration: UInt64 = 0
    var coveredVaultRevision: UInt64?
    var fullIndexSyncCount: Int = 0
    var masterPasswordUnlockGeneration: UInt64 = 0

    nonisolated let indexWriteGate = VaultMutationCoordinator()
    var memoryIndex: InMemoryVaultIndex?
    var retryTask: Task<Void, Never>?
    var retryGeneration: UInt64 = 0
    /// Ephemeral Bitwarden/Vaultwarden `userVerificationToken` JWT returned by
    /// `POST /api/two-factor/get-authenticator`, retained strictly inside Core memory and wiped
    /// on lock, sign-out, or authenticator activation.
    var pendingAuthenticatorUVT: (secretKey: String, token: String, issuedAt: Date)?

    public init(
        accountID: String,
        database: VaultDatabase,
        sessionActor: AccountSessionActor? = nil,
        mutationCoordinator: VaultMutationCoordinator = VaultMutationCoordinator(),
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.accountID = accountID
        self.sessionActor = sessionActor ?? AccountSessionActor(accountID: accountID)
        self.mutationCoordinator = mutationCoordinator
        self.projectionCoordinator = ProjectionCoordinator(database: database, now: now)
    }

    // MARK: - Isolated Execution Seam

    /// Executes `operation` directly on this account's dedicated actor executor so heavy
    /// single-account workflows never occupy `VaultHub` or stall other signed-in accounts.
    func run<T: Sendable>(
        _ operation: @Sendable (isolated AccountEngine) async throws -> T
    ) async throws -> T {
        try await operation(self)
    }

    /// Non-throwing variant of `run(_:)` executing strictly on this account's dedicated executor.
    func runNonThrowing<T: Sendable>(
        _ operation: @Sendable (isolated AccountEngine) async -> T
    ) async -> T {
        await operation(self)
    }

    // MARK: - State Accessors & Lifecycle Mutations

    func invalidateMetadata() {
        metadataCache = nil
        indexGeneration &+= 1
    }

    func invalidateSearchIndex() {
        coveredVaultRevision = nil
        metadataCache = nil
        indexGeneration &+= 1
    }

    func clearInMemoryIndex() {
        memoryIndex?.clear()
        memoryIndex = nil
        coveredVaultRevision = nil
        metadataCache = nil
        indexGeneration &+= 1
    }

    func bumpMasterPasswordUnlockGeneration() {
        masterPasswordUnlockGeneration &+= 1
    }

    func currentMasterPasswordUnlockGeneration() -> UInt64 {
        masterPasswordUnlockGeneration
    }

    func currentFullIndexSyncCount() -> Int {
        fullIndexSyncCount
    }

    func hasLoadedInMemoryIndex() -> Bool {
        memoryIndex != nil
    }

    func currentSessionLease() -> AccountSessionLease? {
        sessionLease
    }

    func setSessionLease(_ lease: AccountSessionLease?) {
        if sessionLease != lease {
            cancelDelivery()
            clearInMemoryIndex()
        }
        sessionLease = lease
    }

    func currentAutoFillAccessMode() -> AutoFillAccessMode? {
        autoFillAccessMode
    }

    func setAutoFillAccessMode(_ mode: AutoFillAccessMode?) {
        autoFillAccessMode = mode
    }

    func currentMetadataCache() -> VaultContainer.SnapshotMetadataCache? {
        metadataCache
    }

    func freshMetadataCache(for searchRevision: UInt64) -> VaultContainer.SnapshotMetadataCache? {
        guard coveredVaultRevision == searchRevision else { return nil }
        return metadataCache
    }

    func currentMemoryIndexState() -> (
        generation: UInt64,
        coveredRevision: UInt64?,
        index: InMemoryVaultIndex?
    ) {
        (indexGeneration, coveredVaultRevision, memoryIndex)
    }

    func storeMetadataCacheIfGenerationMatches(
        _ metadata: VaultContainer.SnapshotMetadataCache,
        expectedGeneration: UInt64
    ) {
        guard indexGeneration == expectedGeneration else { return }
        metadataCache = metadata
    }

    func installMemoryIndex(
        _ index: InMemoryVaultIndex,
        sourceRevision: UInt64,
        metadata: VaultContainer.SnapshotMetadataCache,
        lease: AccountSessionLease,
        didFullBuild: Bool
    ) throws {
        guard sessionLease?.matches(lease) == true else { throw VaultCoreError.locked }
        memoryIndex = index
        coveredVaultRevision = sourceRevision
        metadataCache = metadata
        if didFullBuild {
            fullIndexSyncCount += 1
        }
    }

    func currentAPIClient(for environment: ServerEnvironment) -> BitwardenAPIClient? {
        guard let cached = apiClient, cached.environment == environment else { return nil }
        return cached.client
    }

    func installAPIClient(_ client: BitwardenAPIClient, environment: ServerEnvironment) {
        apiClient = (environment, client)
        syncEngine = nil
    }

    func currentSyncEngine(for environment: ServerEnvironment) -> SyncEngine? {
        guard let cached = syncEngine, cached.environment == environment else { return nil }
        return cached.engine
    }

    func installSyncEngine(_ engine: SyncEngine, environment: ServerEnvironment) throws -> SyncEngine {
        guard apiClient?.environment == environment, sessionLease != nil else { throw VaultCoreError.locked }
        if let current = currentSyncEngine(for: environment), current.route == engine.route { return current }
        syncEngine = (environment, engine)
        return engine
    }

    func installClientIfAbsent(_ candidate: BitwardenAPIClient, environment: ServerEnvironment) throws -> BitwardenAPIClient {
        guard sessionLease != nil else { throw VaultCoreError.locked }
        if let current = currentAPIClient(for: environment) { return current }
        installAPIClient(candidate, environment: environment)
        return candidate
    }

    func invalidateNetworkClients() {
        apiClient = nil
        syncEngine = nil
    }

    func setPendingAuthenticatorUVT(_ value: (secretKey: String, token: String, issuedAt: Date)?) {
        pendingAuthenticatorUVT = value
    }

    func currentPendingAuthenticatorUVT() -> (secretKey: String, token: String, issuedAt: Date)? {
        pendingAuthenticatorUVT
    }

    func clearResourcesForLock() {
        cancelDelivery()
        sessionLease = nil
        pendingAuthenticatorUVT = nil
        clearInMemoryIndex()
    }

    func detachResourcesForSignOut() -> DetachedSignOutResources {
        clearResourcesForLock()
        let detachedEngine = syncEngine?.engine
        syncEngine = nil
        apiClient = nil
        autoFillAccessMode = nil
        return DetachedSignOutResources(
            syncEngine: detachedEngine
        )
    }
}
