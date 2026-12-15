import Foundation
import VaultCoreAPI
import VaultPrimitives

/// RAII subscription token returned by `VaultEventDispatcher.subscribe(...)`.
///
/// Calling `cancel()` (or letting the token deallocate) unregisters the subscriber
/// from the dispatcher on `MainActor`.
@MainActor
public final class VaultEventSubscription {
    private var cancelHandler: (@MainActor () -> Void)?

    init(cancelHandler: @escaping @MainActor () -> Void) {
        self.cancelHandler = cancelHandler
    }

    public func cancel() {
        let handler = cancelHandler
        cancelHandler = nil
        handler?()
    }

    isolated deinit {
        cancel()
    }
}

/// Coalesced reactive event broadcast across ViewModels and host roots through `VaultEventDispatcher`.
public enum VaultDispatchedEvent: Sendable, Equatable {
    case session(VaultSessionEvent)
    case vaultContentInvalidated(accountID: String, syncOutcome: SyncOutcome?)
    case sendsInvalidated(accountID: String)
    case phaseChanged(old: SessionPhase, new: SessionPhase)
    case contentGenerationRotated(UUID)
    case autoLockPolicyChanged(AutoLockPolicy)

    /// Account scope associated with this event, or `nil` for app-wide events.
    public var accountID: String? {
        switch self {
        case .session(let event):
            switch event {
            case .signedIn(let info):
                return info.id
            case .unlocked(let accountID),
                 .locked(let accountID),
                 .signedOut(let accountID),
                 .syncCompleted(let accountID, _),
                 .vaultChanged(let accountID),
                 .sendsChanged(let accountID):
                return accountID
            case .activeAccountChanged(let accountID):
                return accountID
            }
        case .vaultContentInvalidated(let accountID, _),
             .sendsInvalidated(let accountID):
            return accountID
        case .phaseChanged, .contentGenerationRotated, .autoLockPolicyChanged:
            return nil
        }
    }
}

/// Single shared `@MainActor` reactive event graph wrapping one `core.events()` subscription.
///
/// Responsibilities:
/// - Maintains at most one active `AsyncStream<VaultSessionEvent>` subscription to Core.
/// - Coalesces same-turn `.vaultChanged` + `.syncCompleted` bursts via `Task.yield()` into a
///   single `.vaultContentInvalidated(accountID:syncOutcome:)`.
/// - Coalesces all intermediate `.vaultChanged` emissions inside `withMutationBatch(accountID:body:)`
///   into a single `.vaultContentInvalidated` flush after the mutation completes.
/// - Drops pending invalidation flushes immediately on `.locked(accountID)` / `.signedOut(accountID)`.
/// - Fan-outs derived UI lifecycle events (`.phaseChanged`, `.contentGenerationRotated`,
///   `.autoLockPolicyChanged`) to RAII-managed `VaultEventSubscription` observers.
@MainActor
public final class VaultEventDispatcher {
    private struct Subscriber {
        let accountID: String?
        let handler: @MainActor (VaultDispatchedEvent) -> Void
    }

    private struct PendingVaultInvalidation {
        var syncOutcome: SyncOutcome?
    }

    private let eventStreamProvider: @Sendable () async -> AsyncStream<VaultSessionEvent>
    private var subscribers: [UUID: Subscriber] = [:]
    private var subscriberOrder: [UUID] = []

    private var streamTask: Task<Void, Never>?
    private var startTask: Task<Void, Never>?
    private var startGeneration: UInt64 = 0

    private var pendingVaultInvalidations: [String: PendingVaultInvalidation] = [:]
    private var pendingVaultFlushTasks: [String: Task<Void, Never>] = [:]
    private var pendingSendsFlushTasks: [String: Task<Void, Never>] = [:]
    private var mutationBatchDepth: [String: Int] = [:]

    public init(core: any VaultSessionServicing) {
        self.eventStreamProvider = { await core.events() }
    }

    public init(eventStream: @escaping @Sendable () async -> AsyncStream<VaultSessionEvent>) {
        self.eventStreamProvider = eventStream
    }

    isolated deinit {
        startTask?.cancel()
        streamTask?.cancel()
        for task in pendingVaultFlushTasks.values {
            task.cancel()
        }
        for task in pendingSendsFlushTasks.values {
            task.cancel()
        }
    }

    /// Number of currently registered active subscribers.
    package var subscriberCount: Int {
        subscribers.count
    }

    /// Starts the single underlying `core.events()` subscription if not already active.
    public func start() async {
        if streamTask != nil {
            return
        }
        if let existing = startTask {
            await existing.value
            return
        }

        let token = startGeneration
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            let stream = await self.eventStreamProvider()
            guard !Task.isCancelled, self.startGeneration == token else { return }
            self.streamTask = Task { @MainActor [weak self] in
                for await event in stream {
                    guard !Task.isCancelled, let self else { break }
                    self.ingest(event)
                }
                if let self, self.startGeneration == token {
                    self.streamTask = nil
                }
            }
        }
        startTask = task
        await task.value
        if startGeneration == token {
            startTask = nil
        }
    }

    /// Cancels the underlying event stream and discards all pending coalesced flushes.
    public func stop() {
        startGeneration &+= 1
        startTask?.cancel()
        startTask = nil
        streamTask?.cancel()
        streamTask = nil
        cancelAllPendingFlushes()
    }

    /// Registers a subscriber and returns an RAII `VaultEventSubscription`.
    ///
    /// - Parameters:
    ///   - accountID: When non-nil, only events scoped to `accountID` are delivered.
    ///     When `nil`, all events (including app-wide lifecycle events) are delivered.
    ///   - handler: Synchronous `@MainActor` event receiver.
    public func subscribe(
        accountID: String? = nil,
        handler: @escaping @MainActor (VaultDispatchedEvent) -> Void
    ) -> VaultEventSubscription {
        let id = UUID()
        subscribers[id] = Subscriber(accountID: accountID, handler: handler)
        subscriberOrder.append(id)
        return VaultEventSubscription { [weak self] in
            self?.removeSubscriber(id)
        }
    }

    /// Returns a coalescing `AsyncStream` that yields whenever vault content for `accountID`
    /// is invalidated (via local mutation or sync). Uses `.bufferingNewest(1)` so slow
    /// consumers never queue redundant back-to-back reloads and cancels automatically when
    /// the consuming SwiftUI `.task` ends.
    public func vaultInvalidations(accountID: String) -> AsyncStream<SyncOutcome?> {
        AsyncStream(bufferingPolicy: .bufferingNewest(1)) { continuation in
            let subscription = subscribe(accountID: accountID) { event in
                if case .vaultContentInvalidated(_, let outcome) = event {
                    continuation.yield(outcome)
                }
            }
            continuation.onTermination = { _ in
                Task { @MainActor in
                    subscription.cancel()
                }
            }
        }
    }

    /// Publishes an event synchronously to all matching subscribers in registration order.
    public func publish(_ event: VaultDispatchedEvent) {
        let eventAccountID = event.accountID
        let snapshotIDs = subscriberOrder
        for id in snapshotIDs {
            guard let subscriber = subscribers[id] else { continue }
            if let filterID = subscriber.accountID, filterID != eventAccountID {
                continue
            }
            subscriber.handler(event)
        }
    }

    /// Runs `body` inside a coalescing mutation batch for `accountID`.
    ///
    /// All `.vaultChanged(accountID)` events emitted during `body` (including nested batches
    /// and N-item bulk operations) are buffered and flushed as a single `.vaultContentInvalidated`
    /// once the outermost batch exits.
    public func withMutationBatch<T>(
        accountID: String,
        body: () async throws -> T
    ) async rethrows -> T {
        mutationBatchDepth[accountID, default: 0] += 1
        pendingVaultFlushTasks.removeValue(forKey: accountID)?.cancel()

        do {
            let result = try await body()
            finishMutationBatch(for: accountID)
            return result
        } catch {
            finishMutationBatch(for: accountID)
            throw error
        }
    }

    // MARK: - Private Coalescing & Dispatch

    private func removeSubscriber(_ id: UUID) {
        subscribers.removeValue(forKey: id)
        subscriberOrder.removeAll { $0 == id }
    }

    private func ingest(_ event: VaultSessionEvent) {
        switch event {
        case .locked(let accountID), .signedOut(let accountID):
            clearPendingInvalidations(for: accountID)
            publish(.session(event))

        case .vaultChanged(let accountID):
            publish(.session(event))
            recordVaultInvalidation(accountID: accountID, syncOutcome: nil)

        case .syncCompleted(let accountID, let outcome):
            publish(.session(event))
            recordVaultInvalidation(accountID: accountID, syncOutcome: outcome)

        case .sendsChanged(let accountID):
            publish(.session(event))
            scheduleSendsInvalidationFlush(for: accountID)

        case .signedIn, .unlocked, .activeAccountChanged:
            publish(.session(event))
        }
    }

    private func recordVaultInvalidation(accountID: String, syncOutcome: SyncOutcome?) {
        var pending = pendingVaultInvalidations[accountID] ?? PendingVaultInvalidation(syncOutcome: nil)
        if let incoming = syncOutcome {
            if let existing = pending.syncOutcome {
                pending.syncOutcome = Self.mergeSyncOutcomes(existing, incoming)
            } else {
                pending.syncOutcome = incoming
            }
        }
        pendingVaultInvalidations[accountID] = pending

        guard mutationBatchDepth[accountID, default: 0] == 0 else {
            return
        }
        scheduleVaultInvalidationFlush(for: accountID)
    }

    private static func mergeSyncOutcomes(
        _ existing: SyncOutcome,
        _ incoming: SyncOutcome
    ) -> SyncOutcome {
        SyncOutcome(
            skippedUnchanged: existing.skippedUnchanged && incoming.skippedUnchanged,
            syncedCiphers: existing.syncedCiphers + incoming.syncedCiphers,
            deletedCiphers: existing.deletedCiphers + incoming.deletedCiphers,
            syncedFolders: existing.syncedFolders + incoming.syncedFolders,
            syncedOrganizations: existing.syncedOrganizations + incoming.syncedOrganizations,
            syncedCollections: existing.syncedCollections + incoming.syncedCollections,
            droppedMessages: existing.droppedMessages + incoming.droppedMessages,
            accountKeyChanged: existing.accountKeyChanged || incoming.accountKeyChanged,
            revisionDate: incoming.revisionDate ?? existing.revisionDate,
            isIncremental: existing.isIncremental && incoming.isIncremental
        )
    }

    private func finishMutationBatch(for accountID: String) {
        let remaining = max(0, (mutationBatchDepth[accountID] ?? 1) - 1)
        if remaining == 0 {
            mutationBatchDepth.removeValue(forKey: accountID)
            if pendingVaultInvalidations[accountID] != nil {
                scheduleVaultInvalidationFlush(for: accountID)
            }
        } else {
            mutationBatchDepth[accountID] = remaining
        }
    }

    private func scheduleVaultInvalidationFlush(for accountID: String) {
        pendingVaultFlushTasks[accountID]?.cancel()
        pendingVaultFlushTasks[accountID] = Task { @MainActor [weak self] in
            await Task.yield()
            guard !Task.isCancelled, let self else { return }
            self.flushVaultInvalidation(for: accountID)
        }
    }

    private func flushVaultInvalidation(for accountID: String) {
        pendingVaultFlushTasks.removeValue(forKey: accountID)
        guard mutationBatchDepth[accountID, default: 0] == 0 else { return }
        guard let pending = pendingVaultInvalidations.removeValue(forKey: accountID) else { return }
        publish(.vaultContentInvalidated(accountID: accountID, syncOutcome: pending.syncOutcome))
    }

    private func scheduleSendsInvalidationFlush(for accountID: String) {
        pendingSendsFlushTasks[accountID]?.cancel()
        pendingSendsFlushTasks[accountID] = Task { @MainActor [weak self] in
            await Task.yield()
            guard !Task.isCancelled, let self else { return }
            self.pendingSendsFlushTasks.removeValue(forKey: accountID)
            self.publish(.sendsInvalidated(accountID: accountID))
        }
    }

    private func clearPendingInvalidations(for accountID: String) {
        pendingVaultInvalidations.removeValue(forKey: accountID)
        pendingVaultFlushTasks.removeValue(forKey: accountID)?.cancel()
        pendingSendsFlushTasks.removeValue(forKey: accountID)?.cancel()
    }

    private func cancelAllPendingFlushes() {
        pendingVaultInvalidations.removeAll()
        for task in pendingVaultFlushTasks.values {
            task.cancel()
        }
        pendingVaultFlushTasks.removeAll()
        for task in pendingSendsFlushTasks.values {
            task.cancel()
        }
        pendingSendsFlushTasks.removeAll()
        mutationBatchDepth.removeAll()
    }
}
