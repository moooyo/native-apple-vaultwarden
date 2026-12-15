import Foundation
import os
import VaultAutoFillEngine
import VaultPrimitives
import VaultCoreAPI

/// External derived projections refreshed per account.
public enum DerivedProjectionTarget: String, CaseIterable, Sendable, Hashable {
    case autofillSnapshot
    case sshIdentities
    case osCredentialStore

    public static let all: Set<DerivedProjectionTarget> = [
        .autofillSnapshot,
        .sshIdentities,
        .osCredentialStore,
    ]
}

/// Per-account single-flight coalesced refresher for derived projections
/// (`snapshot.ovsnap`, `ASCredentialIdentityStore`, and macOS SSH public identities).
///
/// Tracks failed targets in memory so subsequent syncs or unlocks retry automatically,
/// and supports optional debouncing for rapid consecutive refreshes.
public actor DerivedProjectionRefresher {
    public struct Handlers: Sendable {
        public let publishAutoFillSnapshot: @Sendable (String) async -> Bool
        public let publishSSHIdentities: @Sendable (String) async -> Bool
        public let publishOSCredentialStore: @Sendable (String) async -> Bool

        public init(
            publishAutoFillSnapshot: @escaping @Sendable (String) async -> Bool,
            publishSSHIdentities: @escaping @Sendable (String) async -> Bool,
            publishOSCredentialStore: @escaping @Sendable (String) async -> Bool
        ) {
            self.publishAutoFillSnapshot = publishAutoFillSnapshot
            self.publishSSHIdentities = publishSSHIdentities
            self.publishOSCredentialStore = publishOSCredentialStore
        }

        func run(target: DerivedProjectionTarget, accountID: String) async -> Bool {
            switch target {
            case .autofillSnapshot: return await publishAutoFillSnapshot(accountID)
            case .sshIdentities: return await publishSSHIdentities(accountID)
            case .osCredentialStore: return await publishOSCredentialStore(accountID)
            }
        }
    }

    private let accountID: String
    private var dirtyTargets: Set<DerivedProjectionTarget> = []
    private var inFlight = false
    private var needsRerun = false
    private var pendingTargets: Set<DerivedProjectionTarget> = []
    private var pendingHandlers: Handlers?
    private var waiters: [CheckedContinuation<Void, Never>] = []
    private var debounceTask: Task<Void, Never>?

    public init(accountID: String) {
        self.accountID = accountID
    }

    public func markDirty(_ targets: Set<DerivedProjectionTarget>) {
        dirtyTargets.formUnion(targets)
    }

    public func pendingDirtyTargets() -> Set<DerivedProjectionTarget> {
        dirtyTargets
    }

    public func reset() {
        debounceTask?.cancel()
        debounceTask = nil
        dirtyTargets.removeAll()
        pendingTargets.removeAll()
        pendingHandlers = nil
        needsRerun = false
    }

    /// Schedules a debounced coalesced refresh after `delay` (cancels any earlier pending timer).
    public func scheduleDebounced(
        delay: Duration = .milliseconds(150),
        targets: Set<DerivedProjectionTarget>,
        handlers: Handlers
    ) {
        dirtyTargets.formUnion(targets)
        debounceTask?.cancel()
        debounceTask = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled, let self else { return }
            await self.refresh(targets: [], handlers: handlers)
        }
    }

    /// Immediately runs a single-flight coalesced refresh for `targets` unioned with any
    /// previously failed `dirtyTargets`. Concurrent callers wait for completion and coalesce
    /// into at most one trailing rerun.
    public func refresh(
        targets: Set<DerivedProjectionTarget>,
        handlers: Handlers
    ) async {
        debounceTask?.cancel()
        debounceTask = nil
        dirtyTargets.formUnion(targets)
        let requested = dirtyTargets
        guard !requested.isEmpty else { return }

        if inFlight {
            needsRerun = true
            pendingTargets.formUnion(requested)
            pendingHandlers = handlers
            await withCheckedContinuation { continuation in
                waiters.append(continuation)
            }
            return
        }

        inFlight = true
        var activeHandlers = handlers
        while true {
            let passTargets = dirtyTargets
            for target in [DerivedProjectionTarget.autofillSnapshot, .sshIdentities, .osCredentialStore]
                where passTargets.contains(target) {
                let succeeded = await activeHandlers.run(target: target, accountID: accountID)
                if succeeded {
                    dirtyTargets.remove(target)
                }
            }

            if needsRerun {
                needsRerun = false
                dirtyTargets.formUnion(pendingTargets)
                pendingTargets.removeAll()
                if let next = pendingHandlers {
                    activeHandlers = next
                    pendingHandlers = nil
                }
                if !dirtyTargets.isEmpty {
                    continue
                }
            }

            inFlight = false
            let completedWaiters = waiters
            waiters.removeAll()
            for waiter in completedWaiters {
                waiter.resume()
            }
            return
        }
    }
}

/// Source-compatible alias preserving `AccountEngine` naming across internal callers and tests.
public typealias AccountEngine = AccountRuntime

/// Dedicated per-account execution actor owned by `VaultHub` (`VaultContainer`).
///
/// Gives every signed-in account its own independent Swift concurrency executor, its own
/// `AccountSessionActor` FSM, its own consolidated per-account FIFO gates (`localCommitGate`,
/// `syncGate`, `importGate`, `handoffDrainGate`, `networkConfigGate`), its own
/// `AccountMutationLedger`, `AccountSyncSupervisor`, `DerivedProjectionRefresher`, and all
/// per-account handles (`SyncEngine`, `BitwardenAPIClient`, `InMemoryVaultIndex`, and metadata cache).
///
/// Per-account work is scheduled independently. The writer and compute budgets are
/// shared, so interference must be measured under concurrent workloads.
public actor AccountRuntime {
    public struct DetachedSignOutResources: Sendable {
        public let syncEngine: SyncEngine?
    }

    public nonisolated let accountID: String
    public nonisolated let sessionActor: AccountSessionActor
    public nonisolated let localCommitGate: VaultMutationCoordinator
    public nonisolated var mutationCoordinator: VaultMutationCoordinator { localCommitGate }
    public nonisolated let mutationLedger = AccountMutationLedger()
    public nonisolated let projectionRefresher: DerivedProjectionRefresher
    nonisolated let syncGate = VaultMutationCoordinator()
    nonisolated let importGate = VaultMutationCoordinator()
    nonisolated let handoffDrainGate = VaultMutationCoordinator()
    nonisolated let networkConfigGate = VaultMutationCoordinator()
    package nonisolated let syncSupervisor = AccountSyncSupervisor()

    var autoFillAccessMode: AutoFillAccessMode?
    var apiClient: (environment: ServerEnvironment, client: BitwardenAPIClient)?
    var syncEngine: (environment: ServerEnvironment, engine: SyncEngine)?

    var metadataCache: SnapshotMetadataCache?
    var indexGeneration: UInt64 = 0
    var coveredVaultRevision: UInt64?
    var fullIndexSyncCount: Int = 0
    var masterPasswordUnlockGeneration: UInt64 = 0

    var memoryIndex: InMemoryVaultIndex?
    private var inFlightIndexBuild: Task<(InMemoryVaultIndex, SnapshotMetadataCache), Error>?

    public init(
        accountID: String,
        sessionActor: AccountSessionActor? = nil,
        mutationCoordinator: VaultMutationCoordinator = VaultMutationCoordinator()
    ) {
        self.accountID = accountID
        self.sessionActor = sessionActor ?? AccountSessionActor(accountID: accountID)
        self.localCommitGate = mutationCoordinator
        self.projectionRefresher = DerivedProjectionRefresher(accountID: accountID)
    }

    // MARK: - Isolated Execution Seam

    /// Executes `operation` directly on this account's dedicated actor executor so heavy
    /// single-account workflows never occupy `VaultHub` or stall other signed-in accounts.
    func run<T: Sendable>(
        _ operation: @Sendable (isolated AccountRuntime) async throws -> T
    ) async throws -> T {
        try await operation(self)
    }

    /// Non-throwing variant of `run(_:)` executing strictly on this account's dedicated executor.
    func runNonThrowing<T: Sendable>(
        _ operation: @Sendable (isolated AccountRuntime) async -> T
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
        inFlightIndexBuild?.cancel()
        inFlightIndexBuild = nil
        memoryIndex?.clear()
        memoryIndex = nil
        coveredVaultRevision = nil
        metadataCache = nil
        indexGeneration &+= 1
    }

    func runSingleFlightIndexBuild(
        _ build: @escaping @Sendable () async throws -> (InMemoryVaultIndex, SnapshotMetadataCache)
    ) async throws -> (InMemoryVaultIndex, SnapshotMetadataCache) {
        if let existing = inFlightIndexBuild {
            return try await existing.value
        }
        let task = Task { try await build() }
        inFlightIndexBuild = task
        defer {
            if inFlightIndexBuild == task {
                inFlightIndexBuild = nil
            }
        }
        return try await task.value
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

    nonisolated func currentSessionLease() -> AccountSessionLease? {
        sessionActor.currentLeaseSync()
    }

    func currentAutoFillAccessMode() -> AutoFillAccessMode? {
        autoFillAccessMode
    }

    func setAutoFillAccessMode(_ mode: AutoFillAccessMode?) {
        autoFillAccessMode = mode
    }

    func currentMetadataCache() -> SnapshotMetadataCache? {
        metadataCache
    }

    func freshMetadataCache(for searchRevision: UInt64) -> SnapshotMetadataCache? {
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
        _ metadata: SnapshotMetadataCache,
        expectedGeneration: UInt64
    ) {
        guard indexGeneration == expectedGeneration else { return }
        metadataCache = metadata
    }

    func installMemoryIndex(
        _ index: InMemoryVaultIndex,
        sourceRevision: UInt64,
        metadata: SnapshotMetadataCache,
        lease: AccountSessionLease,
        didFullBuild: Bool
    ) throws {
        guard sessionActor.matchesActiveLease(lease) else { throw VaultCoreError.locked }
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
        guard apiClient?.environment == environment, sessionActor.currentLeaseSync() != nil else { throw VaultCoreError.locked }
        if let current = currentSyncEngine(for: environment) { return current }
        syncEngine = (environment, engine)
        return engine
    }

    func installClientIfAbsent(_ candidate: BitwardenAPIClient, environment: ServerEnvironment) throws -> BitwardenAPIClient {
        guard sessionActor.currentLeaseSync() != nil else { throw VaultCoreError.locked }
        if let current = currentAPIClient(for: environment) { return current }
        installAPIClient(candidate, environment: environment)
        return candidate
    }

    func invalidateNetworkClients() async {
        await syncSupervisor.cancelAll(throwing: VaultCoreError.locked)
        apiClient = nil
        syncEngine = nil
    }

    func clearResourcesForLock() async {
        await syncSupervisor.cancelAll(throwing: VaultCoreError.locked)
        clearInMemoryIndex()
    }

    func detachResourcesForSignOut() async -> DetachedSignOutResources {
        await syncSupervisor.cancelAll(throwing: VaultCoreError.locked)
        mutationLedger.reset()
        clearInMemoryIndex()
        let detachedEngine = syncEngine?.engine
        syncEngine = nil
        apiClient = nil
        autoFillAccessMode = nil
        return DetachedSignOutResources(
            syncEngine: detachedEngine
        )
    }
}
