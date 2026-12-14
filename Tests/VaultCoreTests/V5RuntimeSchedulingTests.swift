import Dispatch
import Foundation
import os
import Testing
import VaultCore

// MARK: - Deterministic Synchronization Helpers

/// Synchronous thread barrier for blocking non-cooperative worker threads in tests
/// without touching Swift's cooperative executor.
private final class WorkerBarrier: Sendable {
    private let entered = DispatchSemaphore(value: 0)
    private let release = DispatchSemaphore(value: 0)

    func signalEnteredAndWait() {
        entered.signal()
        release.wait()
    }

    func waitUntilEntered(count: Int = 1) async {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                for _ in 0..<count {
                    self.entered.wait()
                }
                continuation.resume()
            }
        }
    }

    func open(count: Int = 1) {
        for _ in 0..<count {
            release.signal()
        }
    }
}

/// Deterministic async gate for suspending and releasing actor transitions in tests.
private final class AsyncGate: Sendable {
    private struct State: Sendable {
        var entered: Bool = false
        var opened: Bool = false
        var enterWaiters: [CheckedContinuation<Void, Never>] = []
        var openWaiters: [CheckedContinuation<Void, Never>] = []
    }

    private let state = OSAllocatedUnfairLock(initialState: State())

    func markEntered() {
        let waiters: [CheckedContinuation<Void, Never>] = state.withLock { s in
            s.entered = true
            let w = s.enterWaiters
            s.enterWaiters.removeAll()
            return w
        }
        for waiter in waiters {
            waiter.resume()
        }
    }

    func waitUntilEntered() async {
        await withCheckedContinuation { continuation in
            let resumeNow: Bool = state.withLock { s in
                if s.entered {
                    return true
                }
                s.enterWaiters.append(continuation)
                return false
            }
            if resumeNow {
                continuation.resume()
            }
        }
    }

    func waitUntilOpened() async {
        await withCheckedContinuation { continuation in
            let resumeNow: Bool = state.withLock { s in
                if s.opened {
                    return true
                }
                s.openWaiters.append(continuation)
                return false
            }
            if resumeNow {
                continuation.resume()
            }
        }
    }

    func open() {
        let waiters: [CheckedContinuation<Void, Never>] = state.withLock { s in
            s.opened = true
            let w = s.openWaiters
            s.openWaiters.removeAll()
            return w
        }
        for waiter in waiters {
            waiter.resume()
        }
    }
}

private enum V5SchedulingTestError: Error, Equatable {
    case expectedFailure(Int)
}

private func waitForCondition(
    timeout: Duration = .seconds(5),
    _ predicate: @escaping @Sendable () async -> Bool
) async -> Bool {
    let deadline = ContinuousClock.now + timeout
    while ContinuousClock.now < deadline {
        if await predicate() {
            return true
        }
        await Task.yield()
        try? await Task.sleep(for: .milliseconds(1))
    }
    return await predicate()
}

// MARK: - V5 Phase 5 Runtime Scheduling Test Suite

@Suite("v5 Phase 5: NonCooperativeWorkerPool & AccountSessionActor Runtime Scheduling")
struct V5RuntimeSchedulingTests {

    // MARK: - NonCooperativeWorkerPool: Queued Cancellation

    @Test("NonCooperativeWorkerPool cancels queued waiters immediately without running work or leaking slots")
    func workerPoolQueuedCancellation() async throws {
        let pool = NonCooperativeWorkerPool(
            maxConcurrency: 1,
            label: "dev.moooyo.openvault.v5.cancel.test"
        )
        let barrier = WorkerBarrier()
        let executed = OSAllocatedUnfairLock<[String]>(initialState: [])

        let holder = Task {
            try await pool.run(priority: .interactive, budget: .memoryHeavyCompute, accountID: "acct-a") {
                executed.withLock { $0.append("holder") }
                barrier.signalEnteredAndWait()
                return "holder-done"
            }
        }
        await barrier.waitUntilEntered()

        let waiter1 = Task {
            try await pool.run(priority: .interactive, budget: .memoryHeavyCompute, accountID: "acct-a") {
                executed.withLock { $0.append("waiter-1") }
                return "w1"
            }
        }
        let waiter2 = Task {
            try await pool.run(priority: .interactive, budget: .memoryHeavyCompute, accountID: "acct-a") {
                executed.withLock { $0.append("waiter-2-SHOULD-NOT-RUN") }
                return "w2"
            }
        }
        let waiter3 = Task {
            try await pool.run(priority: .interactive, budget: .memoryHeavyCompute, accountID: "acct-a") {
                executed.withLock { $0.append("waiter-3") }
                return "w3"
            }
        }

        let allQueued = await waitForCondition { pool.occupancy().queued == 3 }
        #expect(allQueued)

        // Cancel waiter2 while holder is still blocked on the barrier.
        waiter2.cancel()

        // waiter2 must resume immediately with CancellationError without waiting for holder.
        await #expect(throws: CancellationError.self) {
            _ = try await waiter2.value
        }

        let mid = pool.occupancy()
        #expect(mid.active == 1)
        #expect(mid.queued == 2)

        // Release holder; waiter1 and waiter3 must still complete cleanly.
        barrier.open()
        #expect(try await holder.value == "holder-done")
        #expect(try await waiter1.value == "w1")
        #expect(try await waiter3.value == "w3")

        let ran = executed.withLock { $0 }
        #expect(ran == ["holder", "waiter-1", "waiter-3"])

        let finalOcc = pool.occupancy()
        #expect(finalOcc.active == 0)
        #expect(finalOcc.queued == 0)
    }

    @Test("NonCooperativeWorkerPool rejects pre-cancelled tasks before enqueueing")
    func workerPoolPreCancelledTask() async {
        let pool = NonCooperativeWorkerPool(maxConcurrency: 2, label: "dev.moooyo.openvault.v5.precancel.test")
        let ran = OSAllocatedUnfairLock<Bool>(initialState: false)

        let task = Task<Int, Error> {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await pool.run {
                ran.withLock { $0 = true }
                return 99
            }
        }

        await #expect(throws: CancellationError.self) {
            _ = try await task.value
        }
        #expect(ran.withLock { $0 } == false)
        #expect(pool.occupancy().active == 0)
        #expect(pool.occupancy().queued == 0)
    }

    @Test("NonCooperativeWorkerPool supports chunked cancellation via ExecutionContext and discards obsolete non-interruptible results")
    func workerPoolRunningCancellationChunkedAndNonInterruptible() async throws {
        let pool = NonCooperativeWorkerPool(
            maxConcurrency: 2,
            label: "dev.moooyo.openvault.v5.runningcancel.test"
        )

        // 1. Chunked work stops at next checkCancellation() boundary.
        let chunkBarrier = WorkerBarrier()
        let chunksCompleted = OSAllocatedUnfairLock<Int>(initialState: 0)
        let chunkedTask = Task {
            try await pool.run(priority: .delivery, budget: .indexing, accountID: "acct-chunk") { context in
                chunksCompleted.withLock { $0 += 1 }
                chunkBarrier.signalEnteredAndWait()
                try context.checkCancellation()
                chunksCompleted.withLock { $0 += 1 }
                return "should-not-finish-chunk-2"
            }
        }
        await chunkBarrier.waitUntilEntered()
        chunkedTask.cancel()
        chunkBarrier.open()

        await #expect(throws: CancellationError.self) {
            _ = try await chunkedTask.value
        }
        #expect(chunksCompleted.withLock { $0 } == 1)

        // 2. Non-interruptible running work finishes privately, keeps its slot until done,
        //    and discards its obsolete return value.
        let nonInterruptibleBarrier = WorkerBarrier()
        let finishedPrivately = OSAllocatedUnfairLock<Bool>(initialState: false)
        let runningTask = Task {
            try await pool.run(priority: .delivery, budget: .memoryHeavyCompute, accountID: "acct-priv") {
                nonInterruptibleBarrier.signalEnteredAndWait()
                finishedPrivately.withLock { $0 = true }
                return "obsolete-secret-result"
            }
        }
        await nonInterruptibleBarrier.waitUntilEntered()
        runningTask.cancel()

        // Slot must remain accounted as active until the worker thread actually exits.
        #expect(pool.occupancy().active == 1)

        nonInterruptibleBarrier.open()
        await #expect(throws: CancellationError.self) {
            _ = try await runningTask.value
        }
        #expect(finishedPrivately.withLock { $0 } == true)
        #expect(pool.occupancy().active == 0)
    }

    @Test("NonCooperativeWorkerPool schedules queued work strictly by priority: lifecycle > interactive > delivery > maintenance")
    func workerPoolPriorityOrdering() async throws {
        let pool = NonCooperativeWorkerPool(
            maxConcurrency: 1,
            label: "dev.moooyo.openvault.v5.priority.test"
        )
        let barrier = WorkerBarrier()
        let order = OSAllocatedUnfairLock<[NonCooperativeWorkerPool.Priority]>(initialState: [])

        let holder = Task {
            try await pool.run(priority: .interactive, budget: .memoryHeavyCompute) {
                barrier.signalEnteredAndWait()
            }
        }
        await barrier.waitUntilEntered()

        // Submit in reverse priority order while slot is occupied.
        let submissions: [NonCooperativeWorkerPool.Priority] = [
            .maintenance,
            .delivery,
            .interactive,
            .lifecycle,
        ]
        var tasks: [Task<Void, Error>] = []
        for priority in submissions {
            tasks.append(Task {
                try await pool.run(priority: priority, budget: .memoryHeavyCompute, accountID: "acct-p") {
                    order.withLock { $0.append(priority) }
                }
            })
        }

        let allQueued = await waitForCondition { pool.occupancy().queued == 4 }
        #expect(allQueued)

        barrier.open()
        try await holder.value
        for task in tasks {
            try await task.value
        }

        let observed = order.withLock { $0 }
        #expect(observed == [.lifecycle, .interactive, .delivery, .maintenance])
    }

    @Test("NonCooperativeWorkerPool remains leak-free under concurrent cancellation, errors, and multi-account stress")
    func workerPoolConcurrentCancellationStress() async {
        let pool = NonCooperativeWorkerPool(
            maxConcurrency: 3,
            label: "dev.moooyo.openvault.v5.stress.test"
        )
        let priorities = NonCooperativeWorkerPool.Priority.allCases
        let budgets = NonCooperativeWorkerPool.ResourceBudget.allCases
        let accounts = ["acct-1", "acct-2", "acct-3"]

        var tasks: [(index: Int, shouldCancel: Bool, shouldFail: Bool, task: Task<Int, Error>)] = []
        for idx in 0..<60 {
            let priority = priorities[idx % priorities.count]
            let budget = budgets[(idx / 2) % budgets.count]
            let account = accounts[idx % accounts.count]
            let shouldCancel = idx.isMultiple(of: 3)
            let shouldFail = !shouldCancel && idx.isMultiple(of: 7)

            let task = Task<Int, Error> {
                try await pool.run(priority: priority, budget: budget, accountID: account) { ctx in
                    for _ in 0..<3 {
                        try ctx.checkCancellation()
                        Thread.sleep(forTimeInterval: 0.002)
                    }
                    if shouldFail {
                        throw V5SchedulingTestError.expectedFailure(idx)
                    }
                    return idx
                }
            }
            tasks.append((idx, shouldCancel, shouldFail, task))
        }

        // Cancel a subset while pool is actively draining.
        for entry in tasks where entry.shouldCancel {
            entry.task.cancel()
        }

        for entry in tasks {
            if entry.shouldCancel {
                do {
                    let value = try await entry.task.value
                    #expect(value == entry.index)
                } catch is CancellationError {
                    // Expected cancellation outcome.
                } catch {
                    Issue.record("Unexpected error for cancelled task \(entry.index): \(error)")
                }
            } else if entry.shouldFail {
                await #expect(throws: V5SchedulingTestError.expectedFailure(entry.index)) {
                    _ = try await entry.task.value
                }
            } else {
                do {
                    let value = try await entry.task.value
                    #expect(value == entry.index)
                } catch {
                    Issue.record("Non-cancelled task \(entry.index) failed unexpectedly: \(error)")
                }
            }
        }

        let finalOcc = pool.occupancy()
        #expect(finalOcc.active == 0)
        #expect(finalOcc.queued == 0)
    }

    // MARK: - AccountSessionActor: Queued Cancellation & Lock Finalization

    @Test("AccountSessionActor cancels queued normal transitions immediately without bumping sessionEpoch or running body")
    func sessionActorQueuedNormalCancellation() async throws {
        let actor = AccountSessionActor(accountID: "acct-cancel-queue", initialState: .locked)
        let gate1 = AsyncGate()
        let events = OSAllocatedUnfairLock<[String]>(initialState: [])

        let task1 = Task {
            try await actor.runSerializedTransition { epoch in
                events.withLock { $0.append("start-1") }
                gate1.markEntered()
                await gate1.waitUntilOpened()
                events.withLock { $0.append("end-1") }
                return epoch
            }
        }
        await gate1.waitUntilEntered()
        let epochDuringTask1 = await actor.currentEpoch()

        let task2 = Task {
            try await actor.runSerializedTransition { epoch in
                events.withLock { $0.append("start-2-SHOULD-NOT-RUN") }
                return epoch
            }
        }
        let queuedOne = await waitForCondition { await actor.queueSnapshot().queuedNormalCount == 1 }
        #expect(queuedOne)

        let task3 = Task {
            try await actor.runSerializedTransition { epoch in
                events.withLock { $0.append("start-3") }
                return epoch
            }
        }
        let queuedTwo = await waitForCondition { await actor.queueSnapshot().queuedNormalCount == 2 }
        #expect(queuedTwo)

        // Cancel task2 while task1 still holds the exclusive slot.
        task2.cancel()
        await #expect(throws: CancellationError.self) {
            _ = try await task2.value
        }

        // Epoch must not have been bumped by the cancelled queued waiter.
        #expect(await actor.currentEpoch() == epochDuringTask1)
        let midSnap = await actor.queueSnapshot()
        #expect(midSnap.queuedNormalCount == 1)
        #expect(midSnap.cancelledWhileQueuedCount == 1)

        // Release task1; task3 runs cleanly right after.
        gate1.open()
        let e1 = try await task1.value
        let e3 = try await task3.value
        #expect(e3 == e1 + 1)
        #expect(events.withLock { $0 } == ["start-1", "end-1", "start-3"])

        let finalSnap = await actor.queueSnapshot()
        #expect(finalSnap.isTransitionActive == false)
        #expect(finalSnap.queuedTotal == 0)
    }

    @Test("AccountSessionActor pre-cancelled normal transition throws immediately without bumping epoch")
    func sessionActorPreCancelledNormalTransition() async {
        let actor = AccountSessionActor(accountID: "acct-precancel", initialState: .locked)
        let bodyRan = OSAllocatedUnfairLock<Bool>(initialState: false)

        let task = Task<Void, Error> {
            withUnsafeCurrentTask { $0?.cancel() }
            try await actor.runSerializedTransition { _ in
                bodyRan.withLock { $0 = true }
            }
        }

        await #expect(throws: CancellationError.self) {
            try await task.value
        }
        #expect(bodyRan.withLock { $0 } == false)
        #expect(await actor.currentEpoch() == 0)
    }

    @Test("AccountSessionActor queued lock transition completes lock finalization even when its caller task is cancelled")
    func sessionActorQueuedLockCompletesDespiteCallerCancellation() async throws {
        let actor = AccountSessionActor(accountID: "acct-lock-survives-cancel", initialState: .unlocked)
        let activeGate = AsyncGate()
        let lockBodyObservedCancelled = OSAllocatedUnfairLock<Bool?>(initialState: nil)
        let lockBodyCompleted = OSAllocatedUnfairLock<Bool>(initialState: false)

        let activeTask = Task {
            try await actor.runSerializedTransition { _ in
                activeGate.markEntered()
                await activeGate.waitUntilOpened()
            }
        }
        await activeGate.waitUntilEntered()

        let lockTask = Task {
            await actor.runSerializedNonThrowingTransition { _ in
                lockBodyObservedCancelled.withLock { $0 = Task.isCancelled }
                _ = await actor.setState(.locking)
                // Simulate async teardown work that must not abort due to caller cancellation.
                try? await Task.sleep(for: .milliseconds(5))
                _ = await actor.setState(.locked)
                lockBodyCompleted.withLock { $0 = true }
                return "locked-cleanly"
            }
        }

        let lockQueued = await waitForCondition { await actor.queueSnapshot().queuedLockCount == 1 }
        #expect(lockQueued)

        // Cancel lockTask while it is STILL queued behind activeTask!
        lockTask.cancel()
        await Task.yield()

        // Release activeTask; lockTask must still acquire the slot and finish locking cleanly.
        activeGate.open()
        try await activeTask.value
        let lockResult = await lockTask.value

        #expect(lockResult == "locked-cleanly")
        #expect(lockBodyObservedCancelled.withLock { $0 } == false)
        #expect(lockBodyCompleted.withLock { $0 } == true)
        #expect(await actor.currentState() == .locked)

        // Also verify a throwing priority: .lock transition runs to completion even from an already-cancelled Task.
        let preCancelledThrowingLock = Task<String, Error> {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await actor.runSerializedTransition(priority: .lock) { _ in
                #expect(Task.isCancelled == false)
                _ = await actor.setState(.locking)
                _ = await actor.setState(.signedOut)
                return "signed-out-cleanly"
            }
        }
        #expect(try await preCancelledThrowingLock.value == "signed-out-cleanly")
        #expect(await actor.currentState() == .signedOut)
    }

    @Test("AccountSessionActor lock arrival fences stale queued normal transitions ahead of it while preserving later transitions")
    func sessionActorLockFencesQueuedNormalWaiters() async throws {
        let actor = AccountSessionActor(accountID: "acct-lock-fence", initialState: .locked)
        let gate1 = AsyncGate()
        let events = OSAllocatedUnfairLock<[String]>(initialState: [])

        let activeUnlock = Task {
            try await actor.runSerializedTransition { _ in
                events.withLock { $0.append("active-1") }
                _ = await actor.setState(.unlocked)
                gate1.markEntered()
                await gate1.waitUntilOpened()
            }
        }
        await gate1.waitUntilEntered()

        let staleUnlockA = Task {
            try await actor.runSerializedTransition { _ in
                events.withLock { $0.append("stale-A-SHOULD-NOT-RUN") }
                _ = await actor.setState(.unlocked)
            }
        }
        let staleUnlockB = Task {
            try await actor.runSerializedTransition { _ in
                events.withLock { $0.append("stale-B-SHOULD-NOT-RUN") }
                _ = await actor.setState(.unlocked)
            }
        }

        let twoQueued = await waitForCondition { await actor.queueSnapshot().queuedNormalCount == 2 }
        #expect(twoQueued)

        // Enqueue a lock transition: stale queued normal waiters ahead of it must be cancelled immediately.
        let lockTask = Task {
            await actor.runSerializedNonThrowingTransition { _ in
                events.withLock { $0.append("lock") }
                _ = await actor.setState(.locking)
                _ = await actor.setState(.locked)
            }
        }

        await #expect(throws: CancellationError.self) {
            try await staleUnlockA.value
        }
        await #expect(throws: CancellationError.self) {
            try await staleUnlockB.value
        }

        let fencedSnap = await actor.queueSnapshot()
        #expect(fencedSnap.fencedByLockCount == 2)
        #expect(fencedSnap.queuedLockCount == 1)
        #expect(fencedSnap.queuedNormalCount == 0)

        // A new normal transition arriving AFTER lock was queued must run AFTER lock completes.
        let postLockUnlock = Task {
            try await actor.runSerializedTransition { _ in
                events.withLock { $0.append("post-lock-unlock") }
                _ = await actor.setState(.unlocked)
            }
        }
        let postLockQueued = await waitForCondition { await actor.queueSnapshot().queuedNormalCount == 1 }
        #expect(postLockQueued)

        gate1.open()
        try await activeUnlock.value
        await lockTask.value
        try await postLockUnlock.value

        #expect(events.withLock { $0 } == ["active-1", "lock", "post-lock-unlock"])
        #expect(await actor.currentState() == .unlocked)
    }

    @Test("AccountSessionActor runs onCancellationFinalization in an uncancelled task while still holding the exclusive slot")
    func sessionActorCancellationFinalizationHoldsExclusiveSlot() async throws {
        let actor = AccountSessionActor(accountID: "acct-cancel-finalizer", initialState: .locked)
        let enteredBody = AsyncGate()
        let finalizerGate = AsyncGate()
        let events = OSAllocatedUnfairLock<[String]>(initialState: [])

        let unlockTask = Task {
            try await actor.runSerializedTransition(
                onCancellationFinalization: { _ in
                    #expect(Task.isCancelled == false)
                    events.withLock { $0.append("finalizer-start") }
                    finalizerGate.markEntered()
                    await finalizerGate.waitUntilOpened()
                    _ = await actor.setState(.locked)
                    events.withLock { $0.append("finalizer-end") }
                }
            ) { _ in
                events.withLock { $0.append("unlock-start") }
                _ = await actor.setState(.unlocking)
                enteredBody.markEntered()
                try await Task.sleep(for: .seconds(10))
            }
        }
        await enteredBody.waitUntilEntered()

        let nextTask = Task {
            try await actor.runSerializedTransition { _ in
                let stateOnEntry = await actor.currentState()
                events.withLock { $0.append("next-saw-\(stateOnEntry)") }
            }
        }
        let nextQueued = await waitForCondition { await actor.queueSnapshot().queuedNormalCount == 1 }
        #expect(nextQueued)

        // Cancel unlockTask while active; finalizer must run exclusively BEFORE nextTask can enter.
        unlockTask.cancel()
        await finalizerGate.waitUntilEntered()

        // While finalizer is paused, nextTask MUST still be waiting (no interleaving!).
        #expect(events.withLock { $0 } == ["unlock-start", "finalizer-start"])
        #expect(await actor.queueSnapshot().queuedNormalCount == 1)

        finalizerGate.open()
        await #expect(throws: CancellationError.self) {
            try await unlockTask.value
        }
        try await nextTask.value

        #expect(events.withLock { $0 } == ["unlock-start", "finalizer-start", "finalizer-end", "next-saw-locked"])
        #expect(await actor.currentState() == .locked)
    }

    @Test("AccountSessionActor fails closed from dangling transient .locking or .unlocking states on abnormal exit")
    func sessionActorFailsClosedFromTransientStates() async {
        // 1. Dangling .locking on thrown error -> fails closed to .locked.
        let actorLocking = AccountSessionActor(accountID: "acct-dangling-locking", initialState: .unlocked)
        await #expect(throws: V5SchedulingTestError.expectedFailure(1)) {
            try await actorLocking.runSerializedTransition(priority: .lock) { _ in
                _ = await actorLocking.setState(.locking)
                throw V5SchedulingTestError.expectedFailure(1)
            }
        }
        #expect(await actorLocking.currentState() == .locked)

        // 2. Dangling .unlocking from .locked on cancellation -> fails closed to .locked.
        let actorUnlocking = AccountSessionActor(accountID: "acct-dangling-unlocking", initialState: .locked)
        let entered = AsyncGate()
        let task = Task {
            try await actorUnlocking.runSerializedTransition { _ in
                _ = await actorUnlocking.setState(.unlocking)
                entered.markEntered()
                try await Task.sleep(for: .seconds(10))
            }
        }
        await entered.waitUntilEntered()
        task.cancel()
        await #expect(throws: CancellationError.self) {
            try await task.value
        }
        #expect(await actorUnlocking.currentState() == .locked)

        // 3. Dangling .unlocking from .signedOut on error -> reverts to .signedOut.
        let actorSignedOut = AccountSessionActor(accountID: "acct-dangling-signedout", initialState: .signedOut)
        await #expect(throws: V5SchedulingTestError.expectedFailure(2)) {
            try await actorSignedOut.runSerializedTransition { _ in
                _ = await actorSignedOut.setState(.unlocking)
                throw V5SchedulingTestError.expectedFailure(2)
            }
        }
        #expect(await actorSignedOut.currentState() == .signedOut)
    }

    @Test("AccountSessionActor preserves mutual exclusion, monotonic epochs, and lock finalization under mixed cancellation stress")
    func sessionActorMixedCancellationAndLockStress() async {
        let actor = AccountSessionActor(accountID: "acct-mixed-stress", initialState: .locked)

        struct Metrics: Sendable {
            var active: Int = 0
            var maxActive: Int = 0
            var lastEpoch: UInt64 = 0
            var locksCompleted: Int = 0
        }
        let metrics = OSAllocatedUnfairLock(initialState: Metrics())

        var normalTasks: [(shouldCancel: Bool, task: Task<Void, Error>)] = []
        var lockTasks: [Task<Void, Never>] = []
        let expectedLockCount = 10

        for idx in 0..<40 {
            if idx.isMultiple(of: 4) {
                let lockTask = Task {
                    await actor.runSerializedNonThrowingTransition { epoch in
                        metrics.withLock { m in
                            m.active += 1
                            m.maxActive = max(m.maxActive, m.active)
                            #expect(epoch > m.lastEpoch)
                            m.lastEpoch = epoch
                        }
                        _ = await actor.setState(.locking)
                        try? await Task.sleep(for: .milliseconds(1))
                        _ = await actor.setState(.locked)
                        metrics.withLock { m in
                            m.locksCompleted += 1
                            m.active -= 1
                        }
                    }
                }
                // Cancel half of the lock caller tasks to prove lock finalization never drops.
                if idx.isMultiple(of: 8) {
                    lockTask.cancel()
                }
                lockTasks.append(lockTask)
            } else {
                let shouldCancel = idx.isMultiple(of: 3)
                let task = Task<Void, Error> {
                    try await actor.runSerializedTransition { epoch in
                        metrics.withLock { m in
                            m.active += 1
                            m.maxActive = max(m.maxActive, m.active)
                            #expect(epoch > m.lastEpoch)
                            m.lastEpoch = epoch
                        }
                        defer {
                            metrics.withLock { $0.active -= 1 }
                        }
                        _ = await actor.setState(.unlocking)
                        try await Task.sleep(for: .milliseconds(1))
                        _ = await actor.setState(.unlocked)
                    }
                }
                if shouldCancel {
                    task.cancel()
                }
                normalTasks.append((shouldCancel, task))
            }
        }

        for lockTask in lockTasks {
            await lockTask.value
        }
        for entry in normalTasks {
            do {
                try await entry.task.value
            } catch is CancellationError {
                // Expected when cancelled directly or fenced by an arriving lock.
            } catch {
                Issue.record("Unexpected error in stress test: \(error)")
            }
        }

        let finalMetrics = metrics.withLock { $0 }
        #expect(finalMetrics.active == 0)
        #expect(finalMetrics.maxActive == 1)
        #expect(finalMetrics.locksCompleted == expectedLockCount)

        let finalSnap = await actor.queueSnapshot()
        #expect(finalSnap.isTransitionActive == false)
        #expect(finalSnap.queuedTotal == 0)

        let finalState = await actor.currentState()
        #expect(finalState == .locked || finalState == .unlocked)
    }
}
