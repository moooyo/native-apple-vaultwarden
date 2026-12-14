import Dispatch
import Foundation
import os
import SQLCipher

/// Bounded WAL read-connection pool for `VaultDatabase`.
///
/// Maintains a small set of `SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX` SQLCipher connections,
/// each paired with its own per-connection `SQLiteStatementCache`, executing read queries on a
/// dedicated concurrent `DispatchQueue` so search and read-heavy lookups never stall behind
/// long-running sync write transactions on the writer connection.
final class VaultReadConnectionPool: Sendable {
    static let defaultPoolSize = 3

    private final class PooledConnection: @unchecked Sendable {
        let db: OpaquePointer
        let statementCache: SQLiteStatementCache

        init(db: OpaquePointer) {
            self.db = db
            self.statementCache = SQLiteStatementCache(db: db)
        }

        func close() {
            statementCache.finalizeAll()
            sqlite3_close_v2(db)
        }
    }

    private struct State: @unchecked Sendable {
        var isClosed: Bool = false
        var available: [PooledConnection] = []
        var inFlightCount: Int = 0
        var waiters: [CheckedContinuation<PooledConnection, any Error>] = []
        var asyncCloseWaiters: [CheckedContinuation<Void, Never>] = []
        var syncCloseWaiters: [DispatchSemaphore] = []
    }

    let poolSize: Int
    private let readQueue: DispatchQueue
    private let state: OSAllocatedUnfairLock<State>

    init(
        openPath: String,
        passphrase: Data,
        poolSize: Int = VaultReadConnectionPool.defaultPoolSize
    ) throws {
        let boundedSize = max(1, poolSize)
        self.poolSize = boundedSize
        self.readQueue = DispatchQueue(
            label: "com.openvault.storage.wal-read-pool",
            qos: .userInitiated,
            attributes: .concurrent
        )
        let connections = try Self.openConnections(
            openPath: openPath,
            passphrase: passphrase,
            count: boundedSize
        )
        self.state = OSAllocatedUnfairLock(initialState: State(available: connections))
    }

    deinit {
        closeSynchronouslyForDeinit()
    }

    /// Executes `body` with exclusive access to a pooled read-only SQLCipher connection and its
    /// statement cache on the dedicated concurrent WAL read queue.
    func withReadConnection<T: Sendable>(
        _ body: @escaping @Sendable (OpaquePointer, SQLiteStatementCache) throws -> T
    ) async throws -> T {
        let connection = try await acquire()
        return try await withCheckedThrowingContinuation { continuation in
            readQueue.async {
                let result = Result<T, any Error> {
                    try body(connection.db, connection.statementCache)
                }
                self.release(connection)
                continuation.resume(with: result)
            }
        }
    }

    /// Asynchronously drains any in-flight reads without blocking Swift's cooperative thread pool,
    /// finalizes every pooled statement cache, and closes all pooled SQLCipher read handles cleanly.
    func suspendAndClose() async {
        let (toClose, pendingWaiters, hasInFlight): (
            [PooledConnection],
            [CheckedContinuation<PooledConnection, any Error>],
            Bool
        ) = state.withLock { s in
            s.isClosed = true
            let idle = s.available
            s.available.removeAll(keepingCapacity: false)
            let queued = s.waiters
            s.waiters.removeAll(keepingCapacity: false)
            return (idle, queued, s.inFlightCount > 0)
        }

        for waiter in pendingWaiters {
            waiter.resume(throwing: VaultStorageError.suspended)
        }
        for connection in toClose {
            connection.close()
        }

        if hasInFlight {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                let shouldResumeImmediately: Bool = state.withLock { s in
                    if s.inFlightCount == 0 {
                        return true
                    }
                    s.asyncCloseWaiters.append(continuation)
                    return false
                }
                if shouldResumeImmediately {
                    continuation.resume()
                }
            }
        }
    }

    /// Synchronous teardown strictly for `deinit` (never invoked from async actors).
    func closeSynchronouslyForDeinit() {
        let (toClose, pendingWaiters, drainSemaphore): (
            [PooledConnection],
            [CheckedContinuation<PooledConnection, any Error>],
            DispatchSemaphore?
        ) = state.withLock { s in
            s.isClosed = true
            let idle = s.available
            s.available.removeAll(keepingCapacity: false)
            let queued = s.waiters
            s.waiters.removeAll(keepingCapacity: false)

            let sem: DispatchSemaphore?
            if s.inFlightCount > 0 {
                let created = DispatchSemaphore(value: 0)
                s.syncCloseWaiters.append(created)
                sem = created
            } else {
                sem = nil
            }
            return (idle, queued, sem)
        }

        for waiter in pendingWaiters {
            waiter.resume(throwing: VaultStorageError.suspended)
        }
        for connection in toClose {
            connection.close()
        }
        drainSemaphore?.wait()
    }

    /// Reopens all pooled read-only SQLCipher handles after a prior `suspendAndClose()`.
    func reopen(openPath: String, passphrase: Data) async throws {
        await suspendAndClose()
        let opened = try Self.openConnections(
            openPath: openPath,
            passphrase: passphrase,
            count: poolSize
        )
        state.withLock { s in
            s.available = opened
            s.isClosed = false
        }
    }

    // MARK: - Private Pool Scheduling

    private func acquire() async throws -> PooledConnection {
        try await withCheckedThrowingContinuation { continuation in
            let immediate: Result<PooledConnection, any Error>? = state.withLock { s in
                if s.isClosed {
                    return .failure(VaultStorageError.suspended)
                }
                if let conn = s.available.popLast() {
                    s.inFlightCount += 1
                    return .success(conn)
                }
                s.waiters.append(continuation)
                return nil
            }
            if let immediate {
                continuation.resume(with: immediate)
            }
        }
    }

    private func release(_ connection: PooledConnection) {
        enum Action {
            case handoff(CheckedContinuation<PooledConnection, any Error>)
            case close([CheckedContinuation<Void, Never>], [DispatchSemaphore])
            case returned
        }

        let action: Action = state.withLock { s in
            if s.isClosed {
                s.inFlightCount = max(0, s.inFlightCount - 1)
                if s.inFlightCount == 0 {
                    let asyncWaiters = s.asyncCloseWaiters
                    s.asyncCloseWaiters.removeAll(keepingCapacity: false)
                    let syncWaiters = s.syncCloseWaiters
                    s.syncCloseWaiters.removeAll(keepingCapacity: false)
                    return .close(asyncWaiters, syncWaiters)
                }
                return .close([], [])
            }
            if !s.waiters.isEmpty {
                let next = s.waiters.removeFirst()
                return .handoff(next)
            }
            s.inFlightCount = max(0, s.inFlightCount - 1)
            s.available.append(connection)
            return .returned
        }

        switch action {
        case .handoff(let waiter):
            waiter.resume(returning: connection)
        case .close(let asyncWaiters, let syncWaiters):
            connection.close()
            for waiter in asyncWaiters {
                waiter.resume()
            }
            for sem in syncWaiters {
                sem.signal()
            }
        case .returned:
            break
        }
    }

    // MARK: - Connection Initialization

    private static func openConnections(
        openPath: String,
        passphrase: Data,
        count: Int
    ) throws -> [PooledConnection] {
        var opened: [PooledConnection] = []
        opened.reserveCapacity(count)
        do {
            for _ in 0..<count {
                let conn = try openSingleConnection(openPath: openPath, passphrase: passphrase)
                opened.append(conn)
            }
            return opened
        } catch {
            for conn in opened {
                conn.close()
            }
            throw error
        }
    }

    private static func openSingleConnection(
        openPath: String,
        passphrase: Data
    ) throws -> PooledConnection {
        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX
        let openRC = sqlite3_open_v2(openPath, &handle, flags, nil)
        guard openRC == SQLITE_OK, let handle else {
            let message: String
            if let handle {
                message = SQLiteError.message(handle)
                sqlite3_close_v2(handle)
            } else if let errStr = sqlite3_errstr(openRC) {
                message = String(cString: errStr)
            } else {
                message = "sqlite3_open_v2 failed with code \(openRC)"
            }
            throw VaultStorageError.openFailed(message)
        }

        do {
            try VaultDatabase.applySQLCipherKey(db: handle, passphrase: passphrase)
            try VaultDatabase.exec(handle, "PRAGMA busy_timeout = 5000;")
            try VaultDatabase.exec(handle, "PRAGMA query_only = ON;")
            try VaultDatabase.exec(handle, "PRAGMA temp_store = MEMORY;")
            try VaultDatabase.exec(handle, "PRAGMA cache_size = -2000;")

            do {
                let checkStmt = try SQLiteStatement(db: handle, sql: "SELECT count(*) FROM sqlite_master;")
                _ = try checkStmt.step()
            } catch {
                throw VaultStorageError.keyValidationFailed(SQLiteError.message(handle))
            }

            return PooledConnection(db: handle)
        } catch {
            sqlite3_close_v2(handle)
            throw error
        }
    }
}
