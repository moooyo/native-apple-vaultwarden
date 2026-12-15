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

    /// Classifies which external derived projections are affected by mutations to `cipherTypes`.
    ///
    /// - `.login` -> `[.autofillSnapshot, .osCredentialStore]`
    /// - `.card`, `.identity`, `.secureNote` -> `[.autofillSnapshot]`
    /// - `.sshKey` -> `[.sshIdentities]` when `sshAgentEnabled` is `true`, otherwise `[]`
    public static func targets(
        for cipherTypes: some Sequence<CipherType>,
        sshAgentEnabled: Bool
    ) -> Set<DerivedProjectionTarget> {
        var result = Set<DerivedProjectionTarget>()
        for type in cipherTypes {
            switch type {
            case .login:
                result.insert(.autofillSnapshot)
                result.insert(.osCredentialStore)
            case .card, .identity, .secureNote:
                result.insert(.autofillSnapshot)
            case .sshKey:
                if sshAgentEnabled {
                    result.insert(.sshIdentities)
                }
            }
        }
        return result
    }
}

/// Per-account single-flight coalesced refresher for derived projections
/// (`snapshot.ovsnap`, `ASCredentialIdentityStore`, and macOS SSH public identities).
///
/// Tracks failed targets in memory so subsequent syncs or unlocks retry automatically,
/// supports optional debouncing for rapid consecutive refreshes, and cleanly cancels any
/// in-flight pass while immediately resuming all waiters on `reset()`.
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
    private var targetVersions: [DerivedProjectionTarget: UInt64] = [:]
    private var debouncedTargets: Set<DerivedProjectionTarget> = []
    private var inFlight = false
    private var needsRerun = false
    private var pendingTargets: Set<DerivedProjectionTarget> = []
    private var pendingHandlers: Handlers?
    private var waiters: [UUID: CheckedContinuation<Void, Never>] = [:]
    private var debounceTask: Task<Void, Never>?
    private var activePassTask: Task<Void, Never>?
    private var generation: UInt64 = 0

    public init(accountID: String) {
        self.accountID = accountID
    }

    private func bumpVersions(for targets: Set<DerivedProjectionTarget>) {
        for target in targets {
            targetVersions[target] = (targetVersions[target] ?? 0) &+ 1
        }
    }

    public func markDirty(_ targets: Set<DerivedProjectionTarget>) {
        guard !targets.isEmpty else { return }
        bumpVersions(for: targets)
        dirtyTargets.formUnion(targets)
        if inFlight {
            needsRerun = true
            pendingTargets.formUnion(targets)
        }
    }

    public func pendingDirtyTargets() -> Set<DerivedProjectionTarget> {
        dirtyTargets
    }

    /// Cancels any pending debounce timer and in-flight pass task, clears all dirty/pending state,
    /// and immediately resumes every waiting caller.
    public func reset() {
        generation &+= 1
        debounceTask?.cancel()
        debounceTask = nil
        activePassTask?.cancel()
        activePassTask = nil
        dirtyTargets.removeAll()
        targetVersions.removeAll()
        debouncedTargets.removeAll()
        pendingTargets.removeAll()
        pendingHandlers = nil
        needsRerun = false
        inFlight = false
        let waiting = Array(waiters.values)
        waiters.removeAll(keepingCapacity: false)
        for waiter in waiting {
            waiter.resume()
        }
    }

    /// Schedules a debounced coalesced refresh after `delay` (cancels any earlier pending timer).
    public func scheduleDebounced(
        delay: Duration = .milliseconds(150),
        targets: Set<DerivedProjectionTarget>,
        handlers: Handlers
    ) {
        bumpVersions(for: targets)
        dirtyTargets.formUnion(targets)
        debouncedTargets.formUnion(targets)
        guard !dirtyTargets.isEmpty else { return }
        debounceTask?.cancel()
        let scheduledGeneration = generation
        debounceTask = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled, let self else { return }
            await self.fireDebouncedRefresh(expectedGeneration: scheduledGeneration, handlers: handlers)
        }
    }

    private func fireDebouncedRefresh(expectedGeneration: UInt64, handlers: Handlers) async {
        guard generation == expectedGeneration else { return }
        let accumulated = debouncedTargets
        debouncedTargets.removeAll()
        await refresh(targets: accumulated, handlers: handlers)
    }

    /// Immediately runs a single-flight coalesced refresh for `targets` unioned with any
    /// previously failed `dirtyTargets`. Concurrent callers wait for completion (waking
    /// immediately if their task is cancelled) and coalesce into at most one trailing rerun.
    public func refresh(
        targets: Set<DerivedProjectionTarget>,
        handlers: Handlers
    ) async {
        debounceTask?.cancel()
        debounceTask = nil
        let combinedTargets = targets.union(debouncedTargets)
        debouncedTargets.removeAll()
        bumpVersions(for: combinedTargets)
        dirtyTargets.formUnion(combinedTargets)
        let requested = dirtyTargets
        guard !requested.isEmpty else { return }

        let passGeneration: UInt64
        if inFlight {
            needsRerun = true
            pendingTargets.formUnion(requested)
            pendingHandlers = handlers
            passGeneration = generation
        } else {
            inFlight = true
            passGeneration = generation
            activePassTask = Task { [weak self] in
                guard let self else { return }
                await self.runPassLoop(initialHandlers: handlers, passGeneration: passGeneration)
            }
        }

        await waitForActivePass(passGeneration: passGeneration)
    }

    private func waitForActivePass(passGeneration: UInt64) async {
        guard !Task.isCancelled, inFlight, generation == passGeneration else { return }
        let waiterID = UUID()
        await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                if Task.isCancelled || !inFlight || generation != passGeneration {
                    continuation.resume()
                    return
                }
                waiters[waiterID] = continuation
            }
        } onCancel: {
            Task { [weak self] in
                await self?.cancelWaiter(id: waiterID)
            }
        }
    }

    private func cancelWaiter(id: UUID) {
        if let continuation = waiters.removeValue(forKey: id) {
            continuation.resume()
        }
    }

    private func runPassLoop(initialHandlers: Handlers, passGeneration: UInt64) async {
        var activeHandlers = initialHandlers
        while true {
            guard passGeneration == generation, !Task.isCancelled else { return }
            let passTargets = dirtyTargets
            for target in [DerivedProjectionTarget.autofillSnapshot, .sshIdentities, .osCredentialStore]
                where passTargets.contains(target) {
                guard passGeneration == generation, !Task.isCancelled else { return }
                let startVersion = targetVersions[target] ?? 0
                let succeeded = await activeHandlers.run(target: target, accountID: accountID)
                guard passGeneration == generation, !Task.isCancelled else { return }
                if succeeded {
                    if (targetVersions[target] ?? 0) == startVersion {
                        dirtyTargets.remove(target)
                    } else {
                        needsRerun = true
                    }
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

            guard passGeneration == generation else { return }
            inFlight = false
            activePassTask = nil
            let completedWaiters = Array(waiters.values)
            waiters.removeAll(keepingCapacity: false)
            for waiter in completedWaiters {
                waiter.resume()
            }
            return
        }
    }
}

/// Cached decrypted folder, organization, and collection metadata per unlocked account.
struct SnapshotMetadataCache: Sendable {
    let folders: [FolderSummary]
    let organizations: [OrganizationSummary]
    let collections: [CollectionSummary]
}

/// Lifecycle state for a per-account session FSM hosted on `AccountRuntime`.
public enum AccountSessionState: Sendable, Equatable {
    case signedOut
    case locked
    case unlocking
    case unlocked
    case locking
}

/// Priority tier for serialized per-account lifecycle transitions (`.signOut > .lock > .normal`).
public enum AccountTransitionPriority: Int, Sendable, Comparable {
    case normal = 0
    case lock = 1
    case signOut = 2

    public static func < (lhs: AccountTransitionPriority, rhs: AccountTransitionPriority) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

/// Source-compatible alias preserving `AccountEngine` naming across internal callers and tests.
public typealias AccountEngine = AccountRuntime

/// Dedicated per-account execution actor owned by `VaultHub` (`VaultContainer`).
///
/// Gives every signed-in account a single unified Swift concurrency actor owning its
/// priority-preempting session FSM (`.signOut > .lock > .normal`), monotonic `sessionEpoch`
/// and lock-free atomic lease shadow, per-account FIFO gates (`localCommitGate`, `syncGate`,
/// `handoffDrainGate`), `AccountSyncSupervisor`, `DerivedProjectionRefresher`, and all
/// per-account handles (`SyncEngine`, `BitwardenAPIClient`, `InMemoryVaultIndexStore`, and
/// metadata cache).
///
/// Per-account work is scheduled independently. The writer and compute budgets are
/// shared, so interference must be measured under concurrent workloads.
public actor AccountRuntime {
    public typealias State = AccountSessionState
    public typealias TransitionPriority = AccountTransitionPriority

    public struct DetachedSignOutResources: Sendable {
        public let syncEngine: SyncEngine?
    }

    private enum WaiterContinuation {
        case throwing(CheckedContinuation<Void, Error>)
        case nonThrowing(CheckedContinuation<Void, Never>)

        func resumeSuccess() {
            switch self {
            case .throwing(let continuation): continuation.resume()
            case .nonThrowing(let continuation): continuation.resume()
            }
        }

        func resumeCancelled() {
            switch self {
            case .throwing(let continuation): continuation.resume(throwing: CancellationError())
            case .nonThrowing(let continuation): continuation.resume()
            }
        }
    }

    private struct Waiter {
        let id: UUID
        let priority: AccountTransitionPriority
        let sequence: UInt64
        let cancellable: Bool
        let continuation: WaiterContinuation
    }

    private struct AtomicSnapshot: Sendable {
        var state: AccountSessionState
        var lease: AccountSessionLease?
        var epoch: UInt64
        var hasPendingOrActiveWork: Bool
    }

    public nonisolated let accountID: String
    public nonisolated let localCommitGate: VaultMutationCoordinator
    public nonisolated var mutationCoordinator: VaultMutationCoordinator { localCommitGate }
    public nonisolated let projectionRefresher: DerivedProjectionRefresher
    nonisolated let syncGate = VaultMutationCoordinator()
    nonisolated let handoffDrainGate = VaultMutationCoordinator()
    package nonisolated let syncSupervisor = AccountSyncSupervisor()

    // MARK: - Session FSM State

    private var state: AccountSessionState
    private var activeLease: AccountSessionLease?
    private var sessionEpoch: UInt64 = 0

    private var isTransitionActive = false
    private var activePriority: AccountTransitionPriority = .normal
    private var activeCancellable = false
    private var activePreempted = false
    private var activeCancellationHook: (@Sendable () -> Void)?

    private var nextWaiterSequence: UInt64 = 0
    private var waiters: [Waiter] = []

    private let atomicSnapshot: OSAllocatedUnfairLock<AtomicSnapshot>

    // MARK: - Per-Account Runtime Handles & Index State

    var autoFillAccessMode: AutoFillAccessMode?
    var apiClient: (environment: ServerEnvironment, client: BitwardenAPIClient)?
    var syncEngine: (environment: ServerEnvironment, engine: SyncEngine)?

    var metadataCache: SnapshotMetadataCache?
    var indexGeneration: UInt64 = 0
    var coveredVaultRevision: UInt64?
    var fullIndexSyncCount: Int = 0
    var masterPasswordUnlockGeneration: UInt64 = 0

    /// Reference-backed in-memory index exclusively owned and mutated in place on this actor.
    var memoryIndexStore: InMemoryVaultIndexStore?
    private var inFlightIndexBuild: Task<(InMemoryVaultIndexStore, SnapshotMetadataCache), Error>?

    public init(
        accountID: String,
        initialState: AccountSessionState = .signedOut,
        mutationCoordinator: VaultMutationCoordinator = VaultMutationCoordinator()
    ) {
        self.accountID = accountID
        self.state = initialState
        self.atomicSnapshot = OSAllocatedUnfairLock(
            initialState: AtomicSnapshot(
                state: initialState,
                lease: nil,
                epoch: 0,
                hasPendingOrActiveWork: false
            )
        )
        self.localCommitGate = mutationCoordinator
        self.projectionRefresher = DerivedProjectionRefresher(accountID: accountID)
    }

    // MARK: - O(1) Nonisolated Atomic Shadow Reads

    /// Returns the currently installed session lease without hopping onto the actor executor.
    public nonisolated func currentLeaseSync() -> AccountSessionLease? {
        atomicSnapshot.withLock { $0.lease }
    }

    /// Returns `true` when `candidate` matches the currently active lease identity.
    public nonisolated func matchesActiveLease(_ candidate: AccountSessionLease) -> Bool {
        atomicSnapshot.withLock { snapshot in
            guard let current = snapshot.lease else { return false }
            return current.matches(candidate)
        }
    }

    /// Returns `true` only when the account is fully signed out, holds no active lease,
    /// and has neither an active transition nor queued/pending waiters.
    public nonisolated func isSignedOutAndIdleSync() -> Bool {
        atomicSnapshot.withLock { snapshot in
            snapshot.state == .signedOut
                && snapshot.lease == nil
                && !snapshot.hasPendingOrActiveWork
        }
    }

    // MARK: - Actor-Isolated State & Epoch-Fenced Lease Management

    public func currentEpoch() -> UInt64 {
        sessionEpoch
    }

    public func isCurrent(epoch: UInt64) -> Bool {
        sessionEpoch == epoch
    }

    public func currentState() -> AccountSessionState {
        state
    }

    @discardableResult
    public func setState(_ state: AccountSessionState) -> UInt64 {
        self.state = state
        sessionEpoch &+= 1
        switch state {
        case .locking, .locked, .signedOut:
            activeLease = nil
        case .unlocking, .unlocked:
            break
        }
        syncSnapshot()
        return sessionEpoch
    }

    /// Installs `lease` strictly fenced to the caller's transition `epoch`.
    /// Rejects stale epochs, mismatched accounts, or non-unlocking/unlocked states.
    public func installLease(_ lease: AccountSessionLease, epoch: UInt64) throws {
        guard sessionEpoch == epoch,
              lease.accountID == accountID,
              state == .unlocking || state == .unlocked else {
            throw VaultCoreError.locked
        }
        activeLease = lease
        syncSnapshot()
    }

    /// Revokes the active lease when `epoch` matches the current `sessionEpoch`.
    public func revokeLease(epoch: UInt64) {
        guard sessionEpoch == epoch else { return }
        activeLease = nil
        syncSnapshot()
    }

    // MARK: - Priority-Serialized Transitions

    /// Runs `body` exclusively for this account with a freshly minted `sessionEpoch`.
    ///
    /// Transitions with higher priority (`.signOut > .lock > .normal`) jump ahead of lower-priority
    /// queued waiters while preserving strict FIFO ordering within equal priority. Arriving `.lock`
    /// and `.signOut` transitions immediately cancel an active cancellable `.normal` transition.
    public func runSerializedTransition<T: Sendable>(
        priority: AccountTransitionPriority = .normal,
        cancellable: Bool? = nil,
        _ body: @escaping @Sendable (UInt64) async throws -> T
    ) async throws -> T {
        let isCancellable = cancellable ?? (priority == .normal)
        if isCancellable {
            try Task.checkCancellation()
        }

        try await acquireSlot(priority: priority, cancellable: isCancellable)
        defer { releaseSlot() }

        if isCancellable && (activePreempted || Task.isCancelled) {
            throw CancellationError()
        }

        let previousState = state
        sessionEpoch &+= 1
        let epoch = sessionEpoch
        syncSnapshot()

        do {
            let result: T
            if isCancellable {
                let bodyTask = Task {
                    try await body(epoch)
                }
                activeCancellationHook = { bodyTask.cancel() }
                if activePreempted || Task.isCancelled || waiters.contains(where: { $0.priority >= .lock }) {
                    bodyTask.cancel()
                }
                defer { activeCancellationHook = nil }
                result = try await withTaskCancellationHandler {
                    try await bodyTask.value
                } onCancel: {
                    bodyTask.cancel()
                }
            } else {
                result = try await Task { try await body(epoch) }.value
            }
            finalizeTransientStateIfNeeded(previousState: previousState, failed: false)
            return result
        } catch {
            finalizeTransientStateIfNeeded(previousState: previousState, failed: true)
            throw error
        }
    }

    /// Non-throwing, non-cancellable variant for lock/teardown transitions.
    public func runSerializedNonThrowingTransition<T: Sendable>(
        priority: AccountTransitionPriority = .lock,
        _ body: @escaping @Sendable (UInt64) async -> T
    ) async -> T {
        await acquireNonCancellableSlot(priority: priority)
        defer { releaseSlot() }

        let previousState = state
        sessionEpoch &+= 1
        let epoch = sessionEpoch
        syncSnapshot()

        let result = await Task { await body(epoch) }.value
        finalizeTransientStateIfNeeded(previousState: previousState, failed: false)
        return result
    }

    package func debugQueuedWaiterCount() -> Int {
        waiters.count
    }

    // MARK: - Private Slot Queue & Preemption

    private func syncSnapshot() {
        let next = AtomicSnapshot(
            state: state,
            lease: activeLease,
            epoch: sessionEpoch,
            hasPendingOrActiveWork: isTransitionActive || !waiters.isEmpty
        )
        atomicSnapshot.withLock { $0 = next }
    }

    private func preemptActiveNormalIfNeeded() {
        guard isTransitionActive, activeCancellable, activePriority == .normal else { return }
        activePreempted = true
        activeCancellationHook?()
    }

    private func acquireNonCancellableSlot(priority: AccountTransitionPriority) async {
        if priority >= .lock {
            preemptActiveNormalIfNeeded()
        }

        if !isTransitionActive {
            isTransitionActive = true
            activePriority = priority
            activeCancellable = false
            activePreempted = false
            activeCancellationHook = nil
            syncSnapshot()
            return
        }

        let waiterID = UUID()
        let sequence = nextWaiterSequence
        nextWaiterSequence &+= 1

        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            insertWaiter(
                Waiter(
                    id: waiterID,
                    priority: priority,
                    sequence: sequence,
                    cancellable: false,
                    continuation: .nonThrowing(continuation)
                )
            )
        }
    }

    private func acquireSlot(priority: AccountTransitionPriority, cancellable: Bool) async throws {
        if priority >= .lock {
            preemptActiveNormalIfNeeded()
        }

        if !isTransitionActive {
            isTransitionActive = true
            activePriority = priority
            activeCancellable = cancellable
            activePreempted = false
            activeCancellationHook = nil
            syncSnapshot()
            return
        }

        if !cancellable {
            await acquireNonCancellableSlot(priority: priority)
            return
        }

        try Task.checkCancellation()
        let waiterID = UUID()
        let sequence = nextWaiterSequence
        nextWaiterSequence &+= 1

        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                if Task.isCancelled {
                    continuation.resume(throwing: CancellationError())
                    return
                }
                insertWaiter(
                    Waiter(
                        id: waiterID,
                        priority: priority,
                        sequence: sequence,
                        cancellable: true,
                        continuation: .throwing(continuation)
                    )
                )
            }
        } onCancel: {
            Task { [weak self] in
                await self?.cancelWaiter(id: waiterID)
            }
        }
    }

    private func insertWaiter(_ waiter: Waiter) {
        let index = waiters.firstIndex { existing in
            if waiter.priority != existing.priority {
                return waiter.priority > existing.priority
            }
            return waiter.sequence < existing.sequence
        } ?? waiters.endIndex
        waiters.insert(waiter, at: index)
        syncSnapshot()
    }

    private func cancelWaiter(id: UUID) {
        if let idx = waiters.firstIndex(where: { $0.id == id }) {
            let waiter = waiters.remove(at: idx)
            syncSnapshot()
            waiter.continuation.resumeCancelled()
        }
    }

    private func releaseSlot() {
        activeCancellationHook = nil
        activePreempted = false
        if !waiters.isEmpty {
            let next = waiters.removeFirst()
            activePriority = next.priority
            activeCancellable = next.cancellable
            syncSnapshot()
            next.continuation.resumeSuccess()
        } else {
            isTransitionActive = false
            activePriority = .normal
            activeCancellable = false
            syncSnapshot()
        }
    }

    private func finalizeTransientStateIfNeeded(previousState: AccountSessionState, failed: Bool) {
        switch state {
        case .locking:
            revokeLease(epoch: sessionEpoch)
            _ = setState(.locked)
        case .unlocking:
            if failed {
                revokeLease(epoch: sessionEpoch)
                _ = setState(previousState == .signedOut ? .signedOut : .locked)
            }
        case .signedOut, .locked, .unlocked:
            break
        }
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
        memoryIndexStore?.clear()
        memoryIndexStore = nil
        coveredVaultRevision = nil
        metadataCache = nil
        indexGeneration &+= 1
    }

    func runSingleFlightIndexBuild(
        _ build: @escaping @Sendable () async throws -> (InMemoryVaultIndexStore, SnapshotMetadataCache)
    ) async throws -> (InMemoryVaultIndexStore, SnapshotMetadataCache) {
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
        memoryIndexStore != nil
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

    /// Returns a read-only snapshot of existing entries and revision metadata for a background
    /// contentHash diff build (never leaks a mutable reference to `memoryIndexStore`).
    func snapshotForDiffBuild() -> (
        generation: UInt64,
        coveredRevision: UInt64?,
        hasStore: Bool,
        cursorNamespace: String?,
        existingEntries: [String: CipherSearchIndexEntry]
    ) {
        (
            indexGeneration,
            coveredVaultRevision,
            memoryIndexStore != nil,
            memoryIndexStore?.cursorNamespace,
            memoryIndexStore?.entries ?? [:]
        )
    }

    func storeMetadataCacheIfGenerationMatches(
        _ metadata: SnapshotMetadataCache,
        expectedGeneration: UInt64
    ) {
        guard indexGeneration == expectedGeneration else { return }
        metadataCache = metadata
    }

    /// Applies an incremental cipher delta directly in place onto `memoryIndexStore` when
    /// `coveredVaultRevision` is contiguous with `expectedPreviousRevision` and `lease` is active.
    /// Returns `true` when applied in place, or `false` when the index must be invalidated.
    @discardableResult
    func applyIncrementalIndexDelta(
        upserted: [CipherSearchIndexEntry],
        deletedIDs: [String],
        expectedPreviousRevision: UInt64,
        committedRevision: UInt64,
        lease: AccountSessionLease
    ) -> Bool {
        guard matchesActiveLease(lease),
              let store = memoryIndexStore,
              metadataCache != nil,
              coveredVaultRevision == expectedPreviousRevision else {
            return false
        }
        store.applyDelta(upserted: upserted, deletedIDs: deletedIDs)
        coveredVaultRevision = committedRevision
        return true
    }

    func installMemoryIndexStore(
        _ store: InMemoryVaultIndexStore,
        sourceRevision: UInt64,
        metadata: SnapshotMetadataCache,
        lease: AccountSessionLease,
        didFullBuild: Bool
    ) throws {
        guard matchesActiveLease(lease) else { throw VaultCoreError.locked }
        memoryIndexStore = store
        coveredVaultRevision = sourceRevision
        metadataCache = metadata
        if didFullBuild {
            fullIndexSyncCount += 1
        }
    }

    /// Convenience wrapper accepting value-type `InMemoryVaultIndex` (used by tests).
    func installMemoryIndex(
        _ index: InMemoryVaultIndex,
        sourceRevision: UInt64,
        metadata: SnapshotMetadataCache,
        lease: AccountSessionLease,
        didFullBuild: Bool
    ) throws {
        try installMemoryIndexStore(
            index.makeIsolatedStore(),
            sourceRevision: sourceRevision,
            metadata: metadata,
            lease: lease,
            didFullBuild: didFullBuild
        )
    }

    func currentAPIClient(for environment: ServerEnvironment) -> BitwardenAPIClient? {
        guard let cached = apiClient, cached.environment == environment else { return nil }
        return cached.client
    }

    func installAPIClient(_ client: BitwardenAPIClient, environment: ServerEnvironment) {
        if let previous = apiClient?.client, previous !== client {
            previous.invalidateAndCancel()
        }
        apiClient = (environment, client)
        syncEngine = nil
    }

    func currentSyncEngine(for environment: ServerEnvironment) -> SyncEngine? {
        guard let cached = syncEngine, cached.environment == environment else { return nil }
        return cached.engine
    }

    func installSyncEngine(_ engine: SyncEngine, environment: ServerEnvironment) throws -> SyncEngine {
        guard apiClient?.environment == environment, currentLeaseSync() != nil else { throw VaultCoreError.locked }
        if let current = currentSyncEngine(for: environment) { return current }
        syncEngine = (environment, engine)
        return engine
    }

    func installClientIfAbsent(_ candidate: BitwardenAPIClient, environment: ServerEnvironment) throws -> BitwardenAPIClient {
        guard currentLeaseSync() != nil else { throw VaultCoreError.locked }
        if let current = currentAPIClient(for: environment) { return current }
        installAPIClient(candidate, environment: environment)
        return candidate
    }

    func invalidateNetworkClients() async {
        await syncSupervisor.cancelAll(throwing: VaultCoreError.locked)
        apiClient?.client.invalidateAndCancel()
        apiClient = nil
        syncEngine = nil
    }

    func clearResourcesForLock() async {
        await syncSupervisor.cancelAll(throwing: VaultCoreError.locked)
        await projectionRefresher.reset()
        clearInMemoryIndex()
    }

    func detachResourcesForSignOut() async -> DetachedSignOutResources {
        await syncSupervisor.cancelAll(throwing: VaultCoreError.locked)
        await projectionRefresher.reset()
        clearInMemoryIndex()
        let detachedEngine = syncEngine?.engine
        apiClient?.client.invalidateAndCancel()
        syncEngine = nil
        apiClient = nil
        autoFillAccessMode = nil
        return DetachedSignOutResources(
            syncEngine: detachedEngine
        )
    }
}
