import Dispatch
import Foundation
import os

/// Bounded non-cooperative compute worker pool for CPU- and I/O-intensive synchronous
/// workloads (Argon2id / PBKDF2 master key derivation, Send/attachment file encryption,
/// search indexing, and bulk vault import/export parsing).
///
/// Admission is event-driven and lock-coordinated rather than blocking a GCD thread on a
/// `DispatchSemaphore`, enabling:
/// - True queued cancellation: cancelled waiters are immediately removed from the queue
///   and resumed with `CancellationError` without waiting for running workers or starting work.
/// - Separate resource budgets (`memoryHeavyCompute`, `fileIO`, `indexing`, `network`) so one
///   workload class cannot saturate unrelated classes.
/// - Priority tiers (`lifecycle` > `interactive` > `delivery` > `maintenance`) with reserved
///   interactive capacity both globally and per budget.
/// - Cross-account and cross-budget round-robin fairness within each priority tier.
/// - Cooperative chunk cancellation via `ExecutionContext`, plus private completion and
///   obsolete-result discard for non-interruptible running work.
public final class NonCooperativeWorkerPool: Sendable {
    /// Scheduling priority for pool admission.
    public enum Priority: Int, Sendable, Comparable, CaseIterable {
        case maintenance = 0
        case delivery = 1
        case interactive = 2
        case lifecycle = 3

        public static func < (lhs: Priority, rhs: Priority) -> Bool {
            lhs.rawValue < rhs.rawValue
        }

        fileprivate var isInteractiveTier: Bool {
            self >= .interactive
        }
    }

    /// Separate resource budget lanes enforced by the scheduler.
    public enum ResourceBudget: String, Sendable, Hashable, CaseIterable {
        /// Memory- and CPU-heavy computation (KDF, bulk crypto, transfer parsing).
        case memoryHeavyCompute
        /// Synchronous file encryption/decryption and staged file I/O.
        case fileIO
        /// Search index builds, FTS5 indexing, and summary materialization.
        case indexing
        /// Non-cooperative network-adjacent or transport helper work.
        case network
    }

    /// Concurrency limit and interactive reservation for a single resource budget.
    public struct BudgetLimit: Sendable, Equatable {
        public let maxConcurrency: Int
        public let reservedInteractive: Int

        public init(maxConcurrency: Int, reservedInteractive: Int = 0) {
            let bounded = max(1, maxConcurrency)
            self.maxConcurrency = bounded
            self.reservedInteractive = min(max(0, reservedInteractive), max(0, bounded - 1))
        }

        fileprivate var maxBackgroundConcurrency: Int {
            maxConcurrency - reservedInteractive
        }
    }

    /// Per-budget concurrency configuration for the worker pool.
    public struct BudgetConfiguration: Sendable, Equatable {
        public var memoryHeavyCompute: BudgetLimit
        public var fileIO: BudgetLimit
        public var indexing: BudgetLimit
        public var network: BudgetLimit

        public init(
            memoryHeavyCompute: BudgetLimit,
            fileIO: BudgetLimit,
            indexing: BudgetLimit,
            network: BudgetLimit
        ) {
            self.memoryHeavyCompute = memoryHeavyCompute
            self.fileIO = fileIO
            self.indexing = indexing
            self.network = network
        }

        public subscript(_ budget: ResourceBudget) -> BudgetLimit {
            get {
                switch budget {
                case .memoryHeavyCompute: return memoryHeavyCompute
                case .fileIO: return fileIO
                case .indexing: return indexing
                case .network: return network
                }
            }
            set {
                switch budget {
                case .memoryHeavyCompute: memoryHeavyCompute = newValue
                case .fileIO: fileIO = newValue
                case .indexing: indexing = newValue
                case .network: network = newValue
                }
            }
        }

        /// Builds balanced default budgets scaled to `maxConcurrency` and `reservedInteractiveSlots`.
        public static func `default`(
            maxConcurrency: Int,
            reservedInteractiveSlots: Int? = nil
        ) -> BudgetConfiguration {
            let bounded = max(1, maxConcurrency)
            let globalReserved = min(
                max(0, reservedInteractiveSlots ?? (bounded >= 2 ? 1 : 0)),
                max(0, bounded - 1)
            )
            let boundedSubCap = max(1, min(bounded, max(2, bounded / 2)))
            let subReserved = min(globalReserved, max(0, boundedSubCap - 1))
            let networkReserved = min(globalReserved, max(0, bounded - 1))

            return BudgetConfiguration(
                memoryHeavyCompute: BudgetLimit(
                    maxConcurrency: boundedSubCap,
                    reservedInteractive: subReserved
                ),
                fileIO: BudgetLimit(
                    maxConcurrency: boundedSubCap,
                    reservedInteractive: subReserved
                ),
                indexing: BudgetLimit(
                    maxConcurrency: boundedSubCap,
                    reservedInteractive: subReserved
                ),
                network: BudgetLimit(
                    maxConcurrency: bounded,
                    reservedInteractive: networkReserved
                )
            )
        }
    }

    /// Cooperative cancellation handle passed to chunked non-cooperative work.
    ///
    /// Because work runs on a GCD worker queue outside Swift's `Task` context, `Task.isCancelled`
    /// is not visible on the worker thread; use `ExecutionContext.isCancelled` or
    /// `ExecutionContext.checkCancellation()` between bounded chunks instead.
    public struct ExecutionContext: Sendable {
        fileprivate let cancellationBox: CancellationBox

        public var isCancelled: Bool {
            cancellationBox.isCancelled
        }

        public func checkCancellation() throws {
            if cancellationBox.isCancelled {
                throw CancellationError()
            }
        }
    }

    /// Redacted aggregate snapshot of scheduler occupancy and cancellation counters.
    public struct Snapshot: Sendable, Equatable {
        public let activeTotal: Int
        public let activeBackgroundTotal: Int
        public let queuedTotal: Int
        public let activeByBudget: [ResourceBudget: Int]
        public let queuedByBudget: [ResourceBudget: Int]
        public let dispatchedCount: UInt64
        public let cancelledWhileQueuedCount: UInt64
        public let cancelledWhileRunningCount: UInt64
    }

    fileprivate final class CancellationBox: Sendable {
        private let flag = OSAllocatedUnfairLock(initialState: false)

        var isCancelled: Bool {
            flag.withLock { $0 }
        }

        func markCancelled() {
            flag.withLock { $0 = true }
        }
    }

    private enum AccountKey: Hashable, Sendable {
        case account(String)
        case unattributed
    }

    private struct Waiter: Sendable {
        let id: UInt64
        let sequence: UInt64
        let priority: Priority
        let budget: ResourceBudget
        let accountKey: AccountKey
        let cancellationBox: CancellationBox
        let start: @Sendable () -> Void
        let cancel: @Sendable () -> Void
    }

    private struct DispatchedJob: Sendable {
        let priority: Priority
        let start: @Sendable () -> Void
    }

    private struct SchedulerActions: Sendable {
        var jobsToDispatch: [DispatchedJob] = []
        var cancellationsToResume: [@Sendable () -> Void] = []
    }

    private struct SchedulerState: Sendable {
        let maxConcurrency: Int
        let reservedInteractiveSlots: Int
        let budgets: BudgetConfiguration

        var activeTotal: Int = 0
        var activeBackgroundTotal: Int = 0
        var activeByBudget: [ResourceBudget: Int] = [:]
        var activeBackgroundByBudget: [ResourceBudget: Int] = [:]
        var activeByAccount: [AccountKey: Int] = [:]

        var lastDispatchedTickByAccount: [AccountKey: UInt64] = [:]
        var lastDispatchedTickByBudget: [ResourceBudget: UInt64] = [:]
        var dispatchTick: UInt64 = 0

        var nextJobID: UInt64 = 1
        var nextSequence: UInt64 = 1
        var waiters: [Waiter] = []

        var dispatchedCount: UInt64 = 0
        var cancelledWhileQueuedCount: UInt64 = 0
        var cancelledWhileRunningCount: UInt64 = 0

        init(
            maxConcurrency: Int,
            reservedInteractiveSlots: Int,
            budgets: BudgetConfiguration
        ) {
            self.maxConcurrency = maxConcurrency
            self.reservedInteractiveSlots = reservedInteractiveSlots
            self.budgets = budgets
        }

        var maxBackgroundGlobal: Int {
            maxConcurrency - reservedInteractiveSlots
        }

        func isAdmissible(priority: Priority, budget: ResourceBudget) -> Bool {
            guard activeTotal < maxConcurrency else {
                return false
            }

            let budgetLimit = budgets[budget]
            let currentBudgetActive = activeByBudget[budget, default: 0]
            guard currentBudgetActive < budgetLimit.maxConcurrency else {
                return false
            }

            if !priority.isInteractiveTier {
                guard activeBackgroundTotal < maxBackgroundGlobal else {
                    return false
                }
                let currentBudgetBackground = activeBackgroundByBudget[budget, default: 0]
                guard currentBudgetBackground < budgetLimit.maxBackgroundConcurrency else {
                    return false
                }
            }

            return true
        }

        func isPreferred(_ lhs: Waiter, over rhs: Waiter) -> Bool {
            if lhs.priority != rhs.priority {
                return lhs.priority > rhs.priority
            }

            let lhsAccountActive = activeByAccount[lhs.accountKey, default: 0]
            let rhsAccountActive = activeByAccount[rhs.accountKey, default: 0]
            if lhsAccountActive != rhsAccountActive {
                return lhsAccountActive < rhsAccountActive
            }

            let lhsAccountTick = lastDispatchedTickByAccount[lhs.accountKey, default: 0]
            let rhsAccountTick = lastDispatchedTickByAccount[rhs.accountKey, default: 0]
            if lhsAccountTick != rhsAccountTick {
                return lhsAccountTick < rhsAccountTick
            }

            let lhsBudgetActive = activeByBudget[lhs.budget, default: 0]
            let rhsBudgetActive = activeByBudget[rhs.budget, default: 0]
            if lhsBudgetActive != rhsBudgetActive {
                return lhsBudgetActive < rhsBudgetActive
            }

            let lhsBudgetTick = lastDispatchedTickByBudget[lhs.budget, default: 0]
            let rhsBudgetTick = lastDispatchedTickByBudget[rhs.budget, default: 0]
            if lhsBudgetTick != rhsBudgetTick {
                return lhsBudgetTick < rhsBudgetTick
            }

            return lhs.sequence < rhs.sequence
        }

        mutating func sweepCancelledWaiters(into cancellations: inout [@Sendable () -> Void]) {
            guard !waiters.isEmpty else { return }
            var remaining: [Waiter] = []
            remaining.reserveCapacity(waiters.count)
            for waiter in waiters {
                if waiter.cancellationBox.isCancelled {
                    cancelledWhileQueuedCount &+= 1
                    cancellations.append(waiter.cancel)
                } else {
                    remaining.append(waiter)
                }
            }
            waiters = remaining
        }

        func selectNextAdmissibleIndex() -> Int? {
            var bestIndex: Int?
            for index in waiters.indices {
                let candidate = waiters[index]
                guard !candidate.cancellationBox.isCancelled else { continue }
                guard isAdmissible(priority: candidate.priority, budget: candidate.budget) else {
                    continue
                }
                if let currentBestIndex = bestIndex {
                    if isPreferred(candidate, over: waiters[currentBestIndex]) {
                        bestIndex = index
                    }
                } else {
                    bestIndex = index
                }
            }
            return bestIndex
        }

        mutating func drainAdmissible() -> SchedulerActions {
            var actions = SchedulerActions()
            sweepCancelledWaiters(into: &actions.cancellationsToResume)

            while activeTotal < maxConcurrency {
                guard let nextIndex = selectNextAdmissibleIndex() else {
                    break
                }
                let waiter = waiters.remove(at: nextIndex)
                if waiter.cancellationBox.isCancelled {
                    cancelledWhileQueuedCount &+= 1
                    actions.cancellationsToResume.append(waiter.cancel)
                    continue
                }

                activeTotal += 1
                activeByBudget[waiter.budget, default: 0] += 1
                activeByAccount[waiter.accountKey, default: 0] += 1
                if !waiter.priority.isInteractiveTier {
                    activeBackgroundTotal += 1
                    activeBackgroundByBudget[waiter.budget, default: 0] += 1
                }

                dispatchTick &+= 1
                lastDispatchedTickByAccount[waiter.accountKey] = dispatchTick
                lastDispatchedTickByBudget[waiter.budget] = dispatchTick
                dispatchedCount &+= 1

                actions.jobsToDispatch.append(
                    DispatchedJob(priority: waiter.priority, start: waiter.start)
                )
            }

            return actions
        }

        mutating func completeJob(
            budget: ResourceBudget,
            priority: Priority,
            accountKey: AccountKey
        ) -> SchedulerActions {
            activeTotal = max(0, activeTotal - 1)

            let updatedBudgetActive = max(0, activeByBudget[budget, default: 0] - 1)
            if updatedBudgetActive == 0 {
                activeByBudget.removeValue(forKey: budget)
            } else {
                activeByBudget[budget] = updatedBudgetActive
            }

            if !priority.isInteractiveTier {
                activeBackgroundTotal = max(0, activeBackgroundTotal - 1)
                let updatedBudgetBG = max(0, activeBackgroundByBudget[budget, default: 0] - 1)
                if updatedBudgetBG == 0 {
                    activeBackgroundByBudget.removeValue(forKey: budget)
                } else {
                    activeBackgroundByBudget[budget] = updatedBudgetBG
                }
            }

            let updatedAccountActive = max(0, activeByAccount[accountKey, default: 0] - 1)
            if updatedAccountActive == 0 {
                activeByAccount.removeValue(forKey: accountKey)
            } else {
                activeByAccount[accountKey] = updatedAccountActive
            }

            pruneFairnessHistoryIfNeeded()
            return drainAdmissible()
        }

        private mutating func pruneFairnessHistoryIfNeeded() {
            guard lastDispatchedTickByAccount.count > 128 else { return }
            let queuedAccounts = Set(waiters.map(\.accountKey))
            let removable = lastDispatchedTickByAccount.keys.filter { key in
                activeByAccount[key, default: 0] == 0 && !queuedAccounts.contains(key)
            }
            for key in removable {
                lastDispatchedTickByAccount.removeValue(forKey: key)
            }
        }

        func snapshot() -> Snapshot {
            var queuedByBudget: [ResourceBudget: Int] = [:]
            for waiter in waiters where !waiter.cancellationBox.isCancelled {
                queuedByBudget[waiter.budget, default: 0] += 1
            }
            let queuedTotal = queuedByBudget.values.reduce(0, +)
            return Snapshot(
                activeTotal: activeTotal,
                activeBackgroundTotal: activeBackgroundTotal,
                queuedTotal: queuedTotal,
                activeByBudget: activeByBudget,
                queuedByBudget: queuedByBudget,
                dispatchedCount: dispatchedCount,
                cancelledWhileQueuedCount: cancelledWhileQueuedCount,
                cancelledWhileRunningCount: cancelledWhileRunningCount
            )
        }
    }

    public let maxConcurrency: Int
    public let reservedInteractiveSlots: Int
    public let budgets: BudgetConfiguration

    private let workerQueue: DispatchQueue
    private let state: OSAllocatedUnfairLock<SchedulerState>

    public init(
        maxConcurrency: Int = max(2, ProcessInfo.processInfo.activeProcessorCount / 2),
        reservedInteractiveSlots: Int? = nil,
        budgets: BudgetConfiguration? = nil,
        label: String = "dev.moooyo.openvault.compute"
    ) {
        let bounded = max(1, maxConcurrency)
        let resolvedReserved = min(
            max(0, reservedInteractiveSlots ?? (bounded >= 2 ? 1 : 0)),
            max(0, bounded - 1)
        )
        let resolvedBudgets = budgets ?? .default(
            maxConcurrency: bounded,
            reservedInteractiveSlots: resolvedReserved
        )

        self.maxConcurrency = bounded
        self.reservedInteractiveSlots = resolvedReserved
        self.budgets = resolvedBudgets
        self.workerQueue = DispatchQueue(
            label: label,
            qos: .userInitiated,
            attributes: .concurrent
        )
        self.state = OSAllocatedUnfairLock(
            initialState: SchedulerState(
                maxConcurrency: bounded,
                reservedInteractiveSlots: resolvedReserved,
                budgets: resolvedBudgets
            )
        )
    }

    /// Returns a redacted point-in-time snapshot of pool occupancy and cancellation counts.
    public func snapshot() -> Snapshot {
        state.withLock { $0.snapshot() }
    }

    /// Executes synchronous CPU- or I/O-heavy `work` off Swift's cooperative thread pool while
    /// enforcing global concurrency, per-budget limits, reserved interactive capacity,
    /// cross-account fairness, and true queued cancellation.
    public func run<T: Sendable>(
        priority: Priority = .interactive,
        budget: ResourceBudget = .memoryHeavyCompute,
        accountID: String? = nil,
        _ work: @escaping @Sendable () throws -> T
    ) async throws -> T {
        try await runCancellable(
            priority: priority,
            budget: budget,
            accountID: accountID
        ) { _ in
            try work()
        }
    }

    /// Executes synchronous chunkable `work` off Swift's cooperative thread pool with an
    /// `ExecutionContext` so callers can check cancellation between bounded chunks.
    ///
    /// - If the caller task is cancelled while waiting in the queue, the waiter is immediately
    ///   removed, `work` is never invoked, and `CancellationError` is thrown without waiting
    ///   for active workers.
    /// - If the caller task is cancelled after `work` has already started, `work` finishes
    ///   privately (or stops early when checking `ExecutionContext`), its slot/budget is
    ///   released upon actual completion, any obsolete result is discarded, and
    ///   `CancellationError` is thrown.
    public func runCancellable<T: Sendable>(
        priority: Priority = .interactive,
        budget: ResourceBudget = .memoryHeavyCompute,
        accountID: String? = nil,
        _ work: @escaping @Sendable (ExecutionContext) throws -> T
    ) async throws -> T {
        try Task.checkCancellation()

        let jobID = state.withLock { s -> UInt64 in
            let id = s.nextJobID
            s.nextJobID &+= 1
            return id
        }
        let accountKey: AccountKey = accountID.map(AccountKey.account) ?? .unattributed
        let cancellationBox = CancellationBox()

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<T, Error>) in
                let start: @Sendable () -> Void = { [self] in
                    let outcome: Result<T, Error>
                    let cancelledBeforeStart: Bool
                    let cancelledWhileRunning: Bool

                    if cancellationBox.isCancelled {
                        outcome = .failure(CancellationError())
                        cancelledBeforeStart = true
                        cancelledWhileRunning = false
                    } else {
                        cancelledBeforeStart = false
                        let context = ExecutionContext(cancellationBox: cancellationBox)
                        do {
                            let value = try work(context)
                            if cancellationBox.isCancelled {
                                // Discard obsolete result after private completion.
                                outcome = .failure(CancellationError())
                                cancelledWhileRunning = true
                            } else {
                                outcome = .success(value)
                                cancelledWhileRunning = false
                            }
                        } catch {
                            if cancellationBox.isCancelled {
                                outcome = .failure(CancellationError())
                                cancelledWhileRunning = true
                            } else {
                                outcome = .failure(error)
                                cancelledWhileRunning = false
                            }
                        }
                    }

                    let actions = self.state.withLock { s -> SchedulerActions in
                        if cancelledBeforeStart {
                            s.cancelledWhileQueuedCount &+= 1
                        } else if cancelledWhileRunning {
                            s.cancelledWhileRunningCount &+= 1
                        }
                        return s.completeJob(
                            budget: budget,
                            priority: priority,
                            accountKey: accountKey
                        )
                    }
                    self.executeActions(actions)
                    continuation.resume(with: outcome)
                }

                let cancel: @Sendable () -> Void = {
                    continuation.resume(throwing: CancellationError())
                }

                let (cancelledImmediately, actions): (Bool, SchedulerActions) = state.withLock { s in
                    if cancellationBox.isCancelled || Task.isCancelled {
                        s.cancelledWhileQueuedCount &+= 1
                        return (true, SchedulerActions())
                    }
                    let seq = s.nextSequence
                    s.nextSequence &+= 1
                    s.waiters.append(
                        Waiter(
                            id: jobID,
                            sequence: seq,
                            priority: priority,
                            budget: budget,
                            accountKey: accountKey,
                            cancellationBox: cancellationBox,
                            start: start,
                            cancel: cancel
                        )
                    )
                    return (false, s.drainAdmissible())
                }

                if cancelledImmediately {
                    continuation.resume(throwing: CancellationError())
                    return
                }

                executeActions(actions)
            }
        } onCancel: { [self] in
            cancellationBox.markCancelled()
            let cancelClosure: (@Sendable () -> Void)? = self.state.withLock { s in
                guard let idx = s.waiters.firstIndex(where: { $0.id == jobID }) else {
                    return nil
                }
                let removed = s.waiters.remove(at: idx)
                s.cancelledWhileQueuedCount &+= 1
                return removed.cancel
            }
            cancelClosure?()
        }
    }

    private func executeActions(_ actions: SchedulerActions) {
        for cancel in actions.cancellationsToResume {
            cancel()
        }
        for job in actions.jobsToDispatch {
            let workItem = DispatchWorkItem(qos: Self.qos(for: job.priority), block: job.start)
            workerQueue.async(execute: workItem)
        }
    }

    private static func qos(for priority: Priority) -> DispatchQoS {
        switch priority {
        case .lifecycle, .interactive:
            return .userInitiated
        case .delivery, .maintenance:
            return .utility
        }
    }
}
