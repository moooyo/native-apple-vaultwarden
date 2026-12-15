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

    private typealias BarrierWaiter = (id: UUID, continuation: CheckedContinuation<Void, Error>)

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
    }

    private let state = OSAllocatedUnfairLock<State>(initialState: State())

    package init() {}

    deinit {
        removeAll()
    }

    // MARK: - Pinned Engine Access & Safe Eviction

    /// Pins `accountID`'s `AccountEngine` across `body`, evicting on release ONLY when
    /// `activeHolders == 0` AND `engine.isSignedOutAndIdleSync()` is `true`.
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

    package func withEngineNonThrowing<T: Sendable>(
        for accountID: String,
        _ body: @Sendable (AccountEngine) async -> T
    ) async -> T {
        let handle = pinEngine(for: accountID, createIfMissing: true)!
        defer { releaseEngine(handle) }
        return await body(handle.engine)
    }

    package func withEngineIfPresent<T: Sendable>(
        for accountID: String,
        _ body: @Sendable (AccountEngine) async throws -> T
    ) async throws -> T? {
        guard let handle = pinEngine(for: accountID, createIfMissing: false) else { return nil }
        defer { releaseEngine(handle) }
        return try await body(handle.engine)
    }

    package func withEngineIfPresentNonThrowing<T: Sendable>(
        for accountID: String,
        _ body: @Sendable (AccountEngine) async -> T
    ) async -> T? {
        guard let handle = pinEngine(for: accountID, createIfMissing: false) else { return nil }
        defer { releaseEngine(handle) }
        return await body(handle.engine)
    }

    /// Atomically waits until `lockAllDepth == 0` and pins `accountID`'s `AccountEngine` under
    /// the same lock acquisition, preventing a concurrent `beginLockAll` from interleaving.
    package func withEngineWhenLockAllIdle<T: Sendable>(
        for accountID: String,
        createIfMissing: Bool = true,
        _ body: @Sendable (AccountEngine) async throws -> T
    ) async throws -> T {
        while true {
            try Task.checkCancellation()
            let attempt: PinAttempt = state.withLock { s in
                if s.lockAllDepth > 0 { return .barrierActive }
                guard let handle = pinLocked(for: accountID, createIfMissing: createIfMissing, in: &s) else {
                    return .missing
                }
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
            guard state.withLock({ $0.lockAllDepth > 0 }) else { return }

            let waiterID = UUID()
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                    let immediate: Result<Void, Error>? = state.withLock { s in
                        if Task.isCancelled { return .failure(CancellationError()) }
                        if s.lockAllDepth == 0 { return .success(()) }
                        s.newSessionWaiters.append((waiterID, continuation))
                        return nil
                    }
                    if let immediate {
                        continuation.resume(with: immediate)
                    }
                }
            } onCancel: {
                let cancelled = self.state.withLock { s -> CheckedContinuation<Void, Error>? in
                    guard let idx = s.newSessionWaiters.firstIndex(where: { $0.id == waiterID }) else { return nil }
                    return s.newSessionWaiters.remove(at: idx).continuation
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
            let allIDs = Set(s.entries.keys).union(additionalAccountIDs).sorted()
            return allIDs.compactMap { pinLocked(for: $0, createIfMissing: true, in: &s) }
        }
    }

    /// Releases all pinned handles from `beginLockAll`, evicting any that are signed out and idle,
    /// decrements `lockAllDepth`, and resumes all queued waiters when `lockAllDepth` hits 0.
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

    package func engine(for accountID: String) -> AccountEngine {
        state.withLock { s in
            if let existing = s.entries[accountID] { return existing.engine }
            let gen = s.nextGeneration
            s.nextGeneration &+= 1
            let created = AccountEngine(accountID: accountID)
            s.entries[accountID] = Entry(generation: gen, engine: created, activeHolders: 0)
            return created
        }
    }

    package func existingEngine(for accountID: String) -> AccountEngine? {
        state.withLock { $0.entries[accountID]?.engine }
    }

    package func allEngines() -> [AccountEngine] {
        state.withLock { Array($0.entries.values.map(\.engine)) }
    }

    package func allAccountIDs() -> [String] {
        state.withLock { Array($0.entries.keys) }
    }

    package func entryGeneration(for accountID: String) -> UInt64? {
        state.withLock { $0.entries[accountID]?.generation }
    }

    package func debugSnapshot() -> (lockAllDepth: Int, barrierWaiters: Int, entryCount: Int) {
        state.withLock { ($0.lockAllDepth, $0.newSessionWaiters.count, $0.entries.count) }
    }

    package func removeAll() {
        let leftover: [BarrierWaiter] = state.withLock { s in
            s.entries.removeAll(keepingCapacity: false)
            let list = s.newSessionWaiters
            s.newSessionWaiters.removeAll(keepingCapacity: false)
            return list
        }
        for waiter in leftover {
            waiter.continuation.resume(throwing: CancellationError())
        }
    }

    // MARK: - Private Helpers

    private func pinLocked(for accountID: String, createIfMissing: Bool, in s: inout State) -> PinnedHandle? {
        if var existing = s.entries[accountID] {
            existing.activeHolders += 1
            s.entries[accountID] = existing
            return PinnedHandle(accountID: accountID, generation: existing.generation, engine: existing.engine)
        }
        guard createIfMissing else { return nil }
        let gen = s.nextGeneration
        s.nextGeneration &+= 1
        let engine = AccountEngine(accountID: accountID)
        s.entries[accountID] = Entry(generation: gen, engine: engine, activeHolders: 1)
        return PinnedHandle(accountID: accountID, generation: gen, engine: engine)
    }

    private func pinEngine(for accountID: String, createIfMissing: Bool) -> PinnedHandle? {
        state.withLock { pinLocked(for: accountID, createIfMissing: createIfMissing, in: &$0) }
    }

    private func releaseEngine(_ handle: PinnedHandle) {
        state.withLock { releaseEntryLocked(handle, in: &$0) }
    }

    private func releaseEntryLocked(_ handle: PinnedHandle, in s: inout State) {
        guard var entry = s.entries[handle.accountID], entry.generation == handle.generation else { return }
        entry.activeHolders = max(0, entry.activeHolders - 1)
        if entry.activeHolders == 0 && entry.engine.isSignedOutAndIdleSync() {
            s.entries.removeValue(forKey: handle.accountID)
        } else {
            s.entries[handle.accountID] = entry
        }
    }
}
