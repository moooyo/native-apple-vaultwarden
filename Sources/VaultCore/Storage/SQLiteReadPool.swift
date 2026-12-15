import Dispatch
import Foundation
import os
import SQLCipher

/// Single read-only SQLCipher connection owned exclusively by `SQLiteReadPool`
/// and checked out to at most one concurrent reader at a time.
final class ReaderConnection: @unchecked Sendable {
    private var _handle: OpaquePointer?
    private var _statementCache: SQLiteStatementCache?

    init(handle: OpaquePointer) {
        self._handle = handle
        self._statementCache = SQLiteStatementCache(db: handle)
    }

    deinit {
        close()
    }

    func requireHandle() throws -> OpaquePointer {
        guard let handle = _handle else {
            throw VaultStorageError.suspended
        }
        return handle
    }

    func prepare(_ sql: String) throws -> SQLiteStatement {
        let handle = try requireHandle()
        if let cache = _statementCache {
            return try cache.statement(for: sql)
        }
        return try SQLiteStatement(db: handle, sql: sql)
    }

    func exec(_ sql: String) throws {
        let handle = try requireHandle()
        try VaultDatabase.exec(handle, sql)
    }

    func close() {
        let cache = _statementCache
        let handle = _handle
        _statementCache = nil
        _handle = nil
        guard cache != nil || handle != nil else { return }
        SQLCipherProcessExitGuard.performUnlessExiting {
            cache?.finalizeAllUnchecked()
            if let handle {
                sqlite3_close_v2(handle)
            }
        }
    }
}

/// Bounded pool of WAL read-only SQLCipher connections executing on a dedicated
/// concurrent non-cooperative `DispatchQueue`.
///
/// Connections are eagerly opened during `init` and `reopen(openPath:passphrase:)`
/// while `passphrase` is live on the stack; key material is never retained on the heap.
final class SQLiteReadPool: Sendable {
    struct DebugSnapshot: Sendable, Equatable {
        let maxReaders: Int
        let idle: Int
        let checkedOut: Int
        let waiters: Int
        let pendingWaiters: Int
        let cancelledWaiters: Int
        let isSuspended: Bool
    }

    static var defaultMaxReaders: Int {
        #if os(iOS)
        return 2
        #else
        return max(2, min(4, ProcessInfo.processInfo.activeProcessorCount))
        #endif
    }

    let maxReaders: Int

    private let ioQueue = DispatchQueue(
        label: "dev.moooyo.openvault.db.readers",
        qos: .userInitiated,
        attributes: .concurrent
    )

    private struct Waiter {
        let id: UInt64
        let continuation: CheckedContinuation<ReaderConnection, Error>
    }

    private struct State {
        var idle: [ReaderConnection]
        var checkedOutCount: Int = 0
        var isSuspended: Bool = false
        var nextWaiterID: UInt64 = 1
        var waiters: [Waiter] = []
        var pendingWaiterIDs: Set<UInt64> = []
        var cancelledWaiterIDs: Set<UInt64> = []
        var drainContinuations: [CheckedContinuation<Void, Never>] = []
    }

    private let state: OSAllocatedUnfairLock<State>

    init(
        openPath: String,
        passphrase: Data,
        maxReaders: Int = SQLiteReadPool.defaultMaxReaders
    ) throws {
        let count = max(1, maxReaders)
        let connections = try Self.openReaders(
            openPath: openPath,
            passphrase: passphrase,
            count: count
        )
        self.maxReaders = count
        self.state = OSAllocatedUnfairLock(initialState: State(idle: connections))
    }

    deinit {
        let remaining = state.withLock { s -> [ReaderConnection] in
            s.isSuspended = true
            let conns = s.idle
            s.idle.removeAll(keepingCapacity: false)
            return conns
        }
        for conn in remaining {
            conn.close()
        }
    }

    /// Executes `body` on a checked-out read-only connection on the non-cooperative reader queue.
    func withReader<T: Sendable>(
        _ body: @escaping @Sendable (ReaderConnection) throws -> T
    ) async throws -> T {
        let conn = try await acquire()
        return try await withCheckedThrowingContinuation { continuation in
            ioQueue.async { [self] in
                let result: Result<T, Error>
                do {
                    result = .success(try body(conn))
                } catch {
                    result = .failure(error)
                }
                self.release(conn)
                continuation.resume(with: result)
            }
        }
    }

    /// Executes a multi-query consistent read inside a `BEGIN DEFERRED TRANSACTION; ... COMMIT;`
    /// snapshot on a single checked-out read-only connection.
    func withConsistentRead<T: Sendable>(
        _ body: @escaping @Sendable (ReaderConnection) throws -> T
    ) async throws -> T {
        try await withReader { conn in
            try conn.exec("BEGIN DEFERRED TRANSACTION;")
            do {
                let value = try body(conn)
                try conn.exec("COMMIT;")
                return value
            } catch {
                try? conn.exec("ROLLBACK;")
                throw error
            }
        }
    }

    /// Synchronously marks the pool suspended, rejects all queued waiters with
    /// `VaultStorageError.suspended`, and closes every currently idle reader handle
    /// on the caller's non-cooperative executor (`VaultDatabase.writerQueue`).
    ///
    /// Returns `true` when zero reader connections remain checked out (drain complete).
    func beginSuspendAndCloseIdle() -> Bool {
        let (waitersToFail, idleToClose, isDrained) = state.withLock { s -> ([Waiter], [ReaderConnection], Bool) in
            s.isSuspended = true
            let waiters = s.waiters
            s.waiters.removeAll(keepingCapacity: false)
            let idle = s.idle
            s.idle.removeAll(keepingCapacity: false)
            return (waiters, idle, s.checkedOutCount == 0)
        }

        for waiter in waitersToFail {
            waiter.continuation.resume(throwing: VaultStorageError.suspended)
        }
        for conn in idleToClose {
            conn.close()
        }
        return isDrained
    }

    /// Awaits completion and closure of all reader connections that were checked out when
    /// `beginSuspendAndCloseIdle()` ran.
    func waitUntilDrained() async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let alreadyDrained = state.withLock { s -> Bool in
                if s.checkedOutCount == 0 {
                    return true
                }
                s.drainContinuations.append(continuation)
                return false
            }
            if alreadyDrained {
                continuation.resume()
            }
        }
    }

    /// Suspends the pool, rejects all queued waiters with `VaultStorageError.suspended`,
    /// awaits completion of all checked-out reads, finalizes every reader statement cache,
    /// and closes 100% of reader SQLCipher handles before returning.
    func beginSuspendAndDrain() async {
        let (waitersToFail, idleToClose) = state.withLock { s -> ([Waiter], [ReaderConnection]) in
            s.isSuspended = true
            let waiters = s.waiters
            s.waiters.removeAll(keepingCapacity: false)
            let idle = s.idle
            s.idle.removeAll(keepingCapacity: false)
            return (waiters, idle)
        }

        for waiter in waitersToFail {
            waiter.continuation.resume(throwing: VaultStorageError.suspended)
        }
        if !idleToClose.isEmpty {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                ioQueue.async {
                    for conn in idleToClose {
                        conn.close()
                    }
                    continuation.resume()
                }
            }
        }
        await waitUntilDrained()
    }

    /// Opens fresh read-only SQLCipher connections after `beginSuspendAndDrain()` has completed
    /// and restores the pool to active service.
    func reopen(openPath: String, passphrase: Data) throws {
        let freshConnections = try Self.openReaders(
            openPath: openPath,
            passphrase: passphrase,
            count: maxReaders
        )
        let staleConnections = state.withLock { s -> [ReaderConnection] in
            precondition(
                s.checkedOutCount == 0,
                "SQLiteReadPool.reopen called while reader connections are still checked out"
            )
            let previousIdle = s.idle
            s.idle = freshConnections
            s.isSuspended = false
            return previousIdle
        }
        for conn in staleConnections {
            conn.close()
        }
    }

    func debugSnapshot() -> DebugSnapshot {
        state.withLock { s in
            DebugSnapshot(
                maxReaders: maxReaders,
                idle: s.idle.count,
                checkedOut: s.checkedOutCount,
                waiters: s.waiters.count,
                pendingWaiters: s.pendingWaiterIDs.count,
                cancelledWaiters: s.cancelledWaiterIDs.count,
                isSuspended: s.isSuspended
            )
        }
    }

    // MARK: - Checkout & Release

    private func acquire() async throws -> ReaderConnection {
        try Task.checkCancellation()

        // Fast path: check out an idle connection without allocating a continuation.
        let fastResult: Result<ReaderConnection?, Error> = state.withLock { s in
            if s.isSuspended {
                return .failure(VaultStorageError.suspended)
            }
            if let conn = s.idle.popLast() {
                s.checkedOutCount += 1
                return .success(conn)
            }
            return .success(nil)
        }

        switch fastResult {
        case .failure(let error):
            throw error
        case .success(let conn?):
            return conn
        case .success(nil):
            break
        }

        let waiterID = state.withLock { s -> UInt64 in
            let id = s.nextWaiterID
            s.nextWaiterID &+= 1
            s.pendingWaiterIDs.insert(id)
            return id
        }

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                enum Action {
                    case resume(ReaderConnection)
                    case fail(Error)
                    case parked
                }
                let action: Action = state.withLock { s in
                    s.pendingWaiterIDs.remove(waiterID)
                    if s.cancelledWaiterIDs.remove(waiterID) != nil {
                        return .fail(CancellationError())
                    }
                    if s.isSuspended {
                        return .fail(VaultStorageError.suspended)
                    }
                    if let conn = s.idle.popLast() {
                        s.checkedOutCount += 1
                        return .resume(conn)
                    }
                    s.waiters.append(Waiter(id: waiterID, continuation: continuation))
                    return .parked
                }
                switch action {
                case .resume(let conn):
                    continuation.resume(returning: conn)
                case .fail(let error):
                    continuation.resume(throwing: error)
                case .parked:
                    break
                }
            }
        } onCancel: {
            let cancelledContinuation: CheckedContinuation<ReaderConnection, Error>? = state.withLock { s in
                if let index = s.waiters.firstIndex(where: { $0.id == waiterID }) {
                    let waiter = s.waiters.remove(at: index)
                    return waiter.continuation
                }
                if s.pendingWaiterIDs.contains(waiterID) {
                    s.cancelledWaiterIDs.insert(waiterID)
                }
                return nil
            }
            cancelledContinuation?.resume(throwing: CancellationError())
        }
    }

    private func release(_ conn: ReaderConnection) {
        var poisoned = false
        if let handle = try? conn.requireHandle(), sqlite3_get_autocommit(handle) == 0 {
            try? conn.exec("ROLLBACK;")
            if sqlite3_get_autocommit(handle) == 0 {
                poisoned = true
            }
        }

        if poisoned {
            conn.close()
            let (drainers, failedWaiters): ([CheckedContinuation<Void, Never>], [Waiter]) = state.withLock { s in
                s.checkedOutCount = max(0, s.checkedOutCount - 1)
                if s.isSuspended {
                    guard s.checkedOutCount == 0 else { return ([], []) }
                    let ready = s.drainContinuations
                    s.drainContinuations.removeAll(keepingCapacity: false)
                    return (ready, [])
                }
                if s.checkedOutCount == 0 && s.idle.isEmpty && !s.waiters.isEmpty {
                    let stuck = s.waiters
                    s.waiters.removeAll(keepingCapacity: false)
                    return ([], stuck)
                }
                return ([], [])
            }
            for drainer in drainers {
                drainer.resume()
            }
            for waiter in failedWaiters {
                waiter.continuation.resume(
                    throwing: VaultStorageError.stepFailed("SQLite read pool connection poisoned with open transaction")
                )
            }
            return
        }

        enum Action {
            case handoff(CheckedContinuation<ReaderConnection, Error>)
            case closeWhileSuspended
            case returnedToIdle
        }

        let action: Action = state.withLock { s in
            if s.isSuspended {
                // Keep checkedOutCount elevated until `conn.close()` completes outside the lock,
                // guaranteeing `beginSuspendAndDrain()` never returns before every reader handle is closed.
                return .closeWhileSuspended
            }
            if !s.waiters.isEmpty {
                let next = s.waiters.removeFirst()
                return .handoff(next.continuation)
            }
            s.checkedOutCount -= 1
            s.idle.append(conn)
            return .returnedToIdle
        }

        switch action {
        case .handoff(let continuation):
            continuation.resume(returning: conn)
        case .closeWhileSuspended:
            conn.close()
            let drainers: [CheckedContinuation<Void, Never>] = state.withLock { s in
                s.checkedOutCount -= 1
                guard s.checkedOutCount == 0 else { return [] }
                let ready = s.drainContinuations
                s.drainContinuations.removeAll(keepingCapacity: false)
                return ready
            }
            for drainer in drainers {
                drainer.resume()
            }
        case .returnedToIdle:
            break
        }
    }

    // MARK: - Connection Factory

    private static func openReaders(
        openPath: String,
        passphrase: Data,
        count: Int
    ) throws -> [ReaderConnection] {
        var opened: [ReaderConnection] = []
        opened.reserveCapacity(count)
        do {
            for _ in 0..<count {
                opened.append(try openSingleReader(openPath: openPath, passphrase: passphrase))
            }
            return opened
        } catch {
            for conn in opened {
                conn.close()
            }
            throw error
        }
    }

    private static func openSingleReader(
        openPath: String,
        passphrase: Data
    ) throws -> ReaderConnection {
        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX
        let openRC = sqlite3_open_v2(openPath, &handle, flags, nil)
        guard openRC == SQLITE_OK, let handle else {
            let message: String
            if let handle {
                message = SQLiteError.message(handle)
                SQLCipherProcessExitGuard.performUnlessExiting {
                    sqlite3_close_v2(handle)
                }
            } else if let errStr = sqlite3_errstr(openRC) {
                message = String(cString: errStr)
            } else {
                message = "sqlite3_open_v2 failed with code \(openRC)"
            }
            throw VaultStorageError.openFailed(message)
        }

        do {
            try VaultDatabase.applyEncryption(db: handle, passphrase: passphrase)
            try VaultDatabase.exec(handle, "PRAGMA query_only = ON;")
            try VaultDatabase.exec(handle, "PRAGMA temp_store = MEMORY;")
            try VaultDatabase.exec(handle, "PRAGMA cache_size = -1500;")
            try VaultDatabase.exec(handle, "PRAGMA foreign_keys = ON;")
            try VaultDatabase.exec(handle, "PRAGMA busy_timeout = 5000;")
            return ReaderConnection(handle: handle)
        } catch {
            SQLCipherProcessExitGuard.performUnlessExiting {
                sqlite3_close_v2(handle)
            }
            throw error
        }
    }
}
