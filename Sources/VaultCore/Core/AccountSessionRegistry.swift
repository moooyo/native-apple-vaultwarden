import Foundation
import os
import VaultCoreAPI

/// Thread-safe registry owning per-account `AccountEngine` instances with reference-counted
/// safe eviction and a `lockAll()` barrier preventing concurrent sign-in/unlock split-brain.
package final class AccountSessionRegistry: Sendable {
    package struct PinnedHandle: Sendable {
        package let accountID: String
        package let generation: UInt64
        package let engine: AccountEngine
    }

    private struct Entry {
        let generation: UInt64
        let engine: AccountEngine
        var activeHolders: Int
    }

    private struct BarrierWaiter {
        let id: UUID
        let continuation: CheckedContinuation<Void, Error>
    }

    private enum BarrierAttachAction {
        case cancel
        case resumeNow
        case suspended
    }

    private enum PinAttempt {
        case pinned(PinnedHandle)
        case barrierActive
        case missing
    }

    private struct State {
        var entries: [String: Entry] = [:]
        var nextGeneration: UInt64 = 1
        var lockAllDepth: Int = 0
        var newSessionWaiters: [BarrierWaiter] = []
        var pendingBarrierWaiters: Set<UUID> = []
        var preCancelledBarrierWaiters: Set<UUID> = []
    }

    private let state = OSAllocatedUnfairLock<State>(initialState: State())

    package init() {}

    deinit {
        let leftover: [BarrierWaiter] = state.withLock { s in
            s.entries.removeAll(keepingCapacity: false)
            let list = s.newSessionWaiters
            s.newSessionWaiters.removeAll(keepingCapacity: false)
            s.pendingBarrierWaiters.removeAll(keepingCapacity: false)
            s.preCancelledBarrierWaiters.removeAll(keepingCapacity: false)
            return list
        }
        for waiter in leftover {
            waiter.continuation.resume(throwing: CancellationError())
        }
    }

    // MARK: - Pinned Engine Access & Safe Eviction

    /// Pins `accountID`'s `AccountEngine` (`activeHolders += 1`) across `body`, decrementing in
    /// `defer` and evicting the entry ONLY when `activeHolders == 0` AND
    /// `engine.sessionActor.isSignedOutAndIdleSync()` is `true`.
    package func withEngine<T: Sendable>(
        for accountID: String,
        createIfMissing: Bool = true,
        _ body: @Sendable (AccountEngine) async throws -> T
    ) async throws -> T {
        guard let handle = pinEngine(for: accountID, createIfMissing: createIfMissing) else {
            throw VaultCoreError.accountNotFound
        }
        defer { releaseEngine(handle) }
        return try await body(handle.engine)
    }

    /// Non-throwing variant of `withEngine(for:createIfMissing:_:)` creating the entry if missing.
    package func withEngineNonThrowing<T: Sendable>(
        for accountID: String,
        _ body: @Sendable (AccountEngine) async -> T
    ) async -> T {
        let handle = pinEngine(for: accountID, createIfMissing: true)!
        defer { releaseEngine(handle) }
        return await body(handle.engine)
    }

    /// Pins `accountID`'s existing `AccountEngine` if present, returning `nil` without creating one.
    package func withEngineIfPresent<T: Sendable>(
        for accountID: String,
        _ body: @Sendable (AccountEngine) async throws -> T
    ) async throws -> T? {
        guard let handle = pinEngine(for: accountID, createIfMissing: false) else {
            return nil
        }
        defer { releaseEngine(handle) }
        return try await body(handle.engine)
    }

    /// Non-throwing variant of `withEngineIfPresent(for:_:)` returning `nil` if not registered.
    package func withEngineIfPresentNonThrowing<T: Sendable>(
        for accountID: String,
        _ body: @Sendable (AccountEngine) async -> T
    ) async -> T? {
        guard let handle = pinEngine(for: accountID, createIfMissing: false) else {
            return nil
        }
        defer { releaseEngine(handle) }
        return await body(handle.engine)
    }

    /// Atomically waits until `lockAllDepth == 0` and pins `accountID`'s `AccountEngine` under
    /// the same lock acquisition, preventing a concurrent `beginLockAll` from starting between
    /// the barrier check and engine registration.
    package func withEngineWhenLockAllIdle<T: Sendable>(
        for accountID: String,
        createIfMissing: Bool = true,
        _ body: @Sendable (AccountEngine) async throws -> T
    ) async throws -> T {
        while true {
            try Task.checkCancellation()
            let attempt: PinAttempt = state.withLock { s in
                if s.lockAllDepth > 0 {
                    return .barrierActive
                }
                if var existing = s.entries[accountID] {
                    existing.activeHolders += 1
                    s.entries[accountID] = existing
                    return .pinned(
                        PinnedHandle(
                            accountID: accountID,
                            generation: existing.generation,
                            engine: existing.engine
                        )
                    )
                }
                guard createIfMissing else {
                    return .missing
                }
                let handle = createPinnedEntry(for: accountID, in: &s)
                return .pinned(handle)
            }
            switch attempt {
            case .pinned(let handle):
                defer { releaseEngine(handle) }
                return try await body(handle.engine)
            case .missing:
                throw VaultCoreError.accountNotFound
            case .barrierActive:
                try await waitUntilLockAllIdle()
            }
        }
    }

    // MARK: - lockAll() Barrier

    /// Suspends (cancellably) until no `lockAll()` barrier is active (`lockAllDepth == 0`).
    package func waitUntilLockAllIdle() async throws {
        while true {
            try Task.checkCancellation()
            let waiterID = UUID()
            let needsWait: Bool = state.withLock { s in
                if s.lockAllDepth == 0 {
                    return false
                }
                s.pendingBarrierWaiters.insert(waiterID)
                return true
            }
            if !needsWait {
                return
            }

            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                    let action: BarrierAttachAction = state.withLock { s in
                        _ = s.pendingBarrierWaiters.remove(waiterID)
                        if s.preCancelledBarrierWaiters.remove(waiterID) != nil || Task.isCancelled {
                            return .cancel
                        }
                        if s.lockAllDepth == 0 {
                            return .resumeNow
                        }
                        s.newSessionWaiters.append(
                            BarrierWaiter(id: waiterID, continuation: continuation)
                        )
                        return .suspended
                    }
                    switch action {
                    case .cancel:
                        continuation.resume(throwing: CancellationError())
                    case .resumeNow:
                        continuation.resume()
                    case .suspended:
                        break
                    }
                }
            } onCancel: {
                let cancelled: CheckedContinuation<Void, Error>? = self.state.withLock { s in
                    if let idx = s.newSessionWaiters.firstIndex(where: { $0.id == waiterID }) {
                        return s.newSessionWaiters.remove(at: idx).continuation
                    }
                    if s.pendingBarrierWaiters.remove(waiterID) != nil {
                        s.preCancelledBarrierWaiters.insert(waiterID)
                    }
                    return nil
                }
                cancelled?.resume(throwing: CancellationError())
            }
        }
    }

    /// Atomically increments `lockAllDepth` and pins all currently registered accounts plus any
    /// `additionalAccountIDs`, returning pinned handles sorted ascending by `accountID`.
    package func beginLockAll(additionalAccountIDs: Set<String> = []) -> [PinnedHandle] {
        state.withLock { s in
            s.lockAllDepth += 1
            var allIDs = Set(s.entries.keys)
            allIDs.formUnion(additionalAccountIDs)
            var handles: [PinnedHandle] = []
            handles.reserveCapacity(allIDs.count)
            for accountID in allIDs.sorted() {
                if var existing = s.entries[accountID] {
                    existing.activeHolders += 1
                    s.entries[accountID] = existing
                    handles.append(
                        PinnedHandle(
                            accountID: accountID,
                            generation: existing.generation,
                            engine: existing.engine
                        )
                    )
                } else {
                    handles.append(createPinnedEntry(for: accountID, in: &s))
                }
            }
            return handles
        }
    }

    /// Releases all pinned handles from `beginLockAll`, evicting any that are signed out and idle,
    /// decrements `lockAllDepth`, and resumes all queued `newSessionWaiters` when `lockAllDepth` hits 0.
    package func endLockAll(pinned: [PinnedHandle]) {
        let waitersToResume: [BarrierWaiter] = state.withLock { s in
            for handle in pinned {
                releaseEntryLocked(handle, in: &s)
            }
            s.lockAllDepth = max(0, s.lockAllDepth - 1)
            guard s.lockAllDepth == 0 else { return [] }
            let list = s.newSessionWaiters
            s.newSessionWaiters.removeAll(keepingCapacity: false)
            return list
        }
        for waiter in waitersToResume {
            waiter.continuation.resume()
        }
    }

    // MARK: - Direct Lookups & Inspection

    /// Returns or creates the `AccountEngine` for `accountID`.
    package func engine(for accountID: String) -> AccountEngine {
        state.withLock { s in
            if let existing = s.entries[accountID] {
                return existing.engine
            }
            let gen = s.nextGeneration
            s.nextGeneration &+= 1
            let created = AccountEngine(
                accountID: accountID,
                sessionActor: AccountSessionActor(accountID: accountID),
                mutationCoordinator: VaultMutationCoordinator()
            )
            s.entries[accountID] = Entry(generation: gen, engine: created, activeHolders: 0)
            return created
        }
    }

    /// Returns the currently registered `AccountEngine` for `accountID` without creating one.
    package func existingEngine(for accountID: String) -> AccountEngine? {
        state.withLock { $0.entries[accountID]?.engine }
    }

    /// Returns a snapshot of all currently registered `AccountEngine`s.
    package func allEngines() -> [AccountEngine] {
        state.withLock { Array($0.entries.values.map(\.engine)) }
    }

    /// Returns a snapshot of all currently registered account IDs.
    package func allAccountIDs() -> [String] {
        state.withLock { Array($0.entries.keys) }
    }

    /// Inspection helper returning the current registry generation for `accountID`, if registered.
    package func entryGeneration(for accountID: String) -> UInt64? {
        state.withLock { $0.entries[accountID]?.generation }
    }

    /// Inspection helper returning `(lockAllDepth, queuedWaiters, activeHoldersTotal)` for tests.
    package func debugSnapshot() -> (lockAllDepth: Int, barrierWaiters: Int, entryCount: Int) {
        state.withLock { ($0.lockAllDepth, $0.newSessionWaiters.count, $0.entries.count) }
    }

    package func removeAll() {
        let leftover: [BarrierWaiter] = state.withLock { s in
            s.entries.removeAll(keepingCapacity: false)
            let list = s.newSessionWaiters
            s.newSessionWaiters.removeAll(keepingCapacity: false)
            s.pendingBarrierWaiters.removeAll(keepingCapacity: false)
            s.preCancelledBarrierWaiters.removeAll(keepingCapacity: false)
            return list
        }
        for waiter in leftover {
            waiter.continuation.resume(throwing: CancellationError())
        }
    }

    // MARK: - Private Helpers

    private func createPinnedEntry(for accountID: String, in s: inout State) -> PinnedHandle {
        let gen = s.nextGeneration
        s.nextGeneration &+= 1
        let engine = AccountEngine(
            accountID: accountID,
            sessionActor: AccountSessionActor(accountID: accountID),
            mutationCoordinator: VaultMutationCoordinator()
        )
        s.entries[accountID] = Entry(generation: gen, engine: engine, activeHolders: 1)
        return PinnedHandle(accountID: accountID, generation: gen, engine: engine)
    }

    private func pinEngine(for accountID: String, createIfMissing: Bool) -> PinnedHandle? {
        state.withLock { s in
            if var existing = s.entries[accountID] {
                existing.activeHolders += 1
                s.entries[accountID] = existing
                return PinnedHandle(
                    accountID: accountID,
                    generation: existing.generation,
                    engine: existing.engine
                )
            }
            guard createIfMissing else { return nil }
            return createPinnedEntry(for: accountID, in: &s)
        }
    }

    private func releaseEngine(_ handle: PinnedHandle) {
        state.withLock { s in
            releaseEntryLocked(handle, in: &s)
        }
    }

    private func releaseEntryLocked(_ handle: PinnedHandle, in s: inout State) {
        guard var entry = s.entries[handle.accountID],
              entry.generation == handle.generation else { return }
        entry.activeHolders = max(0, entry.activeHolders - 1)
        if entry.activeHolders == 0 && entry.engine.sessionActor.isSignedOutAndIdleSync() {
            s.entries.removeValue(forKey: handle.accountID)
        } else {
            s.entries[handle.accountID] = entry
        }
    }
}
