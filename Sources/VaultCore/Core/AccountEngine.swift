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
/// `VaultSearchIndexDatabase`, SignalR push task/client, metadata cache, and icon fetcher).
///
/// Per-account work is scheduled independently. The writer and compute budgets are
/// shared, so interference must be measured under concurrent workloads.
public actor AccountEngine {
    public struct DetachedLockResources: Sendable {
        let searchWorker: Task<Void, Error>?
        public let pushTask: Task<Void, Never>?
        public let signalRClient: SignalRClient?
        public let searchIndexDatabase: VaultSearchIndexDatabase?
        public let iconFetcher: WebsiteIconFetcher?
    }

    public struct DetachedSignOutResources: Sendable {
        let searchWorker: Task<Void, Error>?
        public let pushTask: Task<Void, Never>?
        public let signalRClient: SignalRClient?
        public let searchIndexDatabase: VaultSearchIndexDatabase?
        public let iconFetcher: WebsiteIconFetcher?
        public let syncEngine: SyncEngine?
    }

    public nonisolated let accountID: String
    public nonisolated let sessionActor: AccountSessionActor
    public nonisolated let mutationCoordinator: VaultMutationCoordinator
    public nonisolated let projectionCoordinator: ProjectionCoordinator
    nonisolated let importGate = VaultMutationCoordinator()

    var autoFillAccessMode: AutoFillAccessMode?
    var sessionLease: AccountSessionLease?
    var apiClient: (environment: ServerEnvironment, client: BitwardenAPIClient)?
    var syncEngine: (environment: ServerEnvironment, engine: SyncEngine)?
    var iconFetcher: (environment: ServerEnvironment, fetcher: WebsiteIconFetcher)?

    var metadataCache: VaultContainer.SnapshotMetadataCache?
    struct PageBinding: Sendable {
        let localID: String
        let sourceFolderID: String?
        let folderID: String?
    }

    // One page of opaque identifiers, not item contents. Warm reads on account B
    // need not queue behind an unrelated import transaction on account A.
    private var pageBindings: [String: PageBinding] = [:]
    var indexGeneration: UInt64 = 0 {
        didSet { pageBindings.removeAll(keepingCapacity: true) }
    }

    func presentPage(_ items: [CipherSummary], database: VaultDatabase) async throws -> [CipherSummary] {
        guard let lease = sessionLease else { throw VaultCoreError.locked }
        let generation = indexGeneration
        if items.allSatisfy({ item in
            guard let binding = pageBindings[item.id] else { return false }
            return binding.sourceFolderID == item.folderID
        }) {
            return items.map { item in
                guard let binding = pageBindings[item.id] else { return item }
                var copy = item
                copy.id = binding.localID
                copy.folderID = binding.folderID
                return copy
            }
        }
        let local = try await database.localSummaries(items)
        guard sessionLease?.matches(lease) == true else { throw VaultCoreError.locked }
        if generation == indexGeneration {
            pageBindings.removeAll(keepingCapacity: true)
            for (wire, result) in zip(items, local) {
                pageBindings[wire.id] = PageBinding(localID: result.id, sourceFolderID: wire.folderID, folderID: result.folderID)
            }
        }
        return local
    }
    var coveredVaultRevision: UInt64?
    var syncedIndexGeneration: UInt64?
    var fullIndexSyncCount: Int = 0
    var masterPasswordUnlockGeneration: UInt64 = 0

    nonisolated let indexWriteGate = VaultMutationCoordinator()
    var searchPass: (id: UUID, task: Task<Void, Error>)?
    var searchProgress: SearchIndexStatus?
    var searchSuspended = false
    var searchIndexDatabase: VaultSearchIndexDatabase?
    var pushTask: Task<Void, Never>?
    var retryTask: Task<Void, Never>?
    var retryGeneration: UInt64 = 0
    var signalRClient: SignalRClient?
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
        syncedIndexGeneration = nil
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

    func hasActivePushTask() -> Bool {
        pushTask != nil
    }

    func hasOpenSearchIndexDatabase() -> Bool {
        searchIndexDatabase != nil
    }

    func currentSessionLease() -> AccountSessionLease? {
        sessionLease
    }

    func setSessionLease(_ lease: AccountSessionLease?) {
        if sessionLease != lease {
            cancelDelivery()
            cancelSearchPass()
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

    func currentIndexState() -> (generation: UInt64, syncedGeneration: UInt64?, indexDB: VaultSearchIndexDatabase?) {
        (indexGeneration, syncedIndexGeneration, searchIndexDatabase)
    }

    func storeMetadataCacheIfGenerationMatches(
        _ metadata: VaultContainer.SnapshotMetadataCache,
        expectedGeneration: UInt64
    ) {
        guard indexGeneration == expectedGeneration else { return }
        metadataCache = metadata
    }

    func markSearchIndexSyncedIfGenerationMatches(
        expectedGeneration: UInt64,
        sourceRevision: UInt64
    ) {
        guard indexGeneration == expectedGeneration else { return }
        syncedIndexGeneration = expectedGeneration
        coveredVaultRevision = sourceRevision
        fullIndexSyncCount += 1
    }

    func beginSummaryCachePatch() -> (patchGeneration: UInt64, indexDB: VaultSearchIndexDatabase, cachedMeta: VaultContainer.SnapshotMetadataCache?)? {
        guard searchPass == nil, syncedIndexGeneration == indexGeneration,
              let indexDB = searchIndexDatabase else {
            syncedIndexGeneration = nil
            indexGeneration &+= 1
            return nil
        }
        let next = indexGeneration &+ 1
        indexGeneration = next
        return (next, indexDB, metadataCache)
    }

    func completeSummaryCachePatch(patchGeneration: UInt64, revision: UInt64) {
        if indexGeneration == patchGeneration {
            // Never let a small patch certify an unobserved gap. Reconcile it
            // from authoritative rows before the next interactive read.
            if let coveredVaultRevision, revision == coveredVaultRevision &+ 1 {
                self.coveredVaultRevision = revision
            }
            syncedIndexGeneration = patchGeneration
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
        if let current = currentSyncEngine(for: environment) { return current }
        syncEngine = (environment, engine)
        return engine
    }

    func installClientIfAbsent(_ candidate: BitwardenAPIClient, environment: ServerEnvironment) throws -> BitwardenAPIClient {
        guard sessionLease != nil else { throw VaultCoreError.locked }
        if let current = currentAPIClient(for: environment) { return current }
        installAPIClient(candidate, environment: environment)
        return candidate
    }

    func invalidateNetworkClients() -> WebsiteIconFetcher? {
        apiClient = nil
        syncEngine = nil
        let oldIconFetcher = iconFetcher?.fetcher
        iconFetcher = nil
        return oldIconFetcher
    }

    func currentIconFetcher(for environment: ServerEnvironment) -> WebsiteIconFetcher? {
        guard let cached = iconFetcher, cached.environment == environment else { return nil }
        return cached.fetcher
    }

    func replaceIconFetcher(
        _ fetcher: WebsiteIconFetcher,
        environment: ServerEnvironment
    ) -> WebsiteIconFetcher? {
        let old = iconFetcher?.fetcher
        iconFetcher = (environment, fetcher)
        return old
    }

    func currentSearchIndexDatabase() -> VaultSearchIndexDatabase? {
        searchIndexDatabase
    }

    func installSearchIndexDatabase(_ db: VaultSearchIndexDatabase, lease: AccountSessionLease) throws -> VaultSearchIndexDatabase? {
        try Task.checkCancellation()
        guard sessionLease?.matches(lease) == true else { throw VaultCoreError.locked }
        let old = searchIndexDatabase
        searchIndexDatabase = db
        return old
    }

    func resumeSearch() { searchSuspended = false }

    func suspendSearch() async -> VaultSearchIndexDatabase? {
        searchSuspended = true
        let worker = searchPass?.task
        cancelSearchPass()
        let db = searchIndexDatabase
        searchIndexDatabase = nil
        _ = await worker?.result
        return db
    }

    func setPushTask(_ task: Task<Void, Never>?) {
        pushTask = task
    }

    func setSignalRClient(_ client: SignalRClient?) {
        signalRClient = client
    }

    func clearSignalRClientIfMatching(_ client: SignalRClient) {
        if signalRClient === client {
            signalRClient = nil
        }
    }

    func setPendingAuthenticatorUVT(_ value: (secretKey: String, token: String, issuedAt: Date)?) {
        pendingAuthenticatorUVT = value
    }

    func currentPendingAuthenticatorUVT() -> (secretKey: String, token: String, issuedAt: Date)? {
        pendingAuthenticatorUVT
    }

    func detachRealtimePush() -> (Task<Void, Never>?, SignalRClient?) {
        let task = pushTask
        let client = signalRClient
        pushTask = nil
        signalRClient = nil
        return (task, client)
    }

    func detachResourcesForLock() -> DetachedLockResources {
        cancelDelivery()
        let worker = searchPass?.task
        cancelSearchPass()
        let detached = DetachedLockResources(
            searchWorker: worker,
            pushTask: pushTask,
            signalRClient: signalRClient,
            searchIndexDatabase: searchIndexDatabase,
            iconFetcher: iconFetcher?.fetcher
        )
        pushTask = nil
        signalRClient = nil
        searchIndexDatabase = nil
        iconFetcher = nil
        sessionLease = nil
        pendingAuthenticatorUVT = nil
        metadataCache = nil
        syncedIndexGeneration = nil
        indexGeneration &+= 1
        return detached
    }

    func detachResourcesForSignOut() -> DetachedSignOutResources {
        let lockResources = detachResourcesForLock()
        let detachedEngine = syncEngine?.engine
        syncEngine = nil
        apiClient = nil
        autoFillAccessMode = nil
        return DetachedSignOutResources(
            searchWorker: lockResources.searchWorker,
            pushTask: lockResources.pushTask,
            signalRClient: lockResources.signalRClient,
            searchIndexDatabase: lockResources.searchIndexDatabase,
            iconFetcher: lockResources.iconFetcher,
            syncEngine: detachedEngine
        )
    }
}
