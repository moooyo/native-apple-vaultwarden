import Foundation
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("V5Convergence: bounded delivery", .timeLimit(.minutes(1)))
struct V5ConvergenceCapacityTests {
    private func waitFor(_ condition: () async -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while !(await condition()) {
            try #require(ContinuousClock.now < deadline)
            await Task.yield()
        }
    }

    @Test func queuedRequestsPromoteAndCancelIndependently() async throws {
        let supervisor = AccountSyncSupervisor()
        let gate = VaultMutationCoordinator()
        let lease = AccountSessionLease(accountID: "a")
        let (barrier, release) = AsyncStream<Void>.makeStream()
        defer { release.finish() }
        let holder = Task { try await gate.run { for await _ in barrier { break } } }
        try await waitFor { await gate.isBusy }
        let first = Task {
            try await supervisor.request(lease: lease, force: false, gate: gate) { full in
                #expect(full)
                return SyncOutcome(syncedCiphers: 1)
            }
        }
        try await waitFor { await supervisor.waitingCount == 1 }
        let follower = Task {
            try await supervisor.request(lease: lease, force: true, gate: gate) { _ in
                Issue.record("Follower started an extra pull")
                return SyncOutcome()
            }
        }
        try await waitFor { await supervisor.waitingCount == 2 }
        first.cancel()
        await #expect(throws: CancellationError.self) { try await first.value }
        release.finish()
        try await holder.value
        #expect(try await follower.value.syncedCiphers == 1)
    }

    @Test func fileWaitersCannotStarveCommands() async throws {
        let budget = DeliveryCapacity(limit: 2, binaryLimit: 1)
        let (barrier, release) = AsyncStream<Void>.makeStream()
        defer { release.finish() }
        let first = Task {
            try await budget.run(account: "a", lane: .file) {
                for await _ in barrier { break }
            }
        }
        try await waitFor { await budget.running == 1 }
        let second = Task { try await budget.run(account: "b", lane: .file) { Issue.record("Cancelled file was dispatched") } }
        try await waitFor { await budget.waiting == 1 }
        let command = try await budget.run(account: "b", lane: .commands) { await budget.running }
        #expect(command == 2)
        second.cancel()
        await #expect(throws: CancellationError.self) { try await second.value }
        #expect(await budget.waiting == 0)
        release.finish()
        try await first.value
        #expect(await budget.running == 0)
    }

    @Test(arguments: [1, 2, 4])
    func dispatchInventoryMatchesSerialOracle(_ width: Int) async throws {
        let h = try await SyncTestHarness()
        let budget = DeliveryCapacity(limit: width)
        let db = h.database
        let (barrier, release) = AsyncStream<Void>.makeStream()
        defer { release.finish() }
        do {
            var runs: [Task<Int, any Error>] = []
            var expected: Set<String> = []
            for index in 0..<4 {
                let id = "owner-\(index)"
                let lease = AccountSessionLease(accountID: id, generation: 1)
                try await db.upsertAccount(AccountRow(id: id))
                try await db.upsertSession(AccountSessionRow(accountID: id, sessionID: lease.sessionID))
                try await db.activateWriter(lease)
                for row in 0..<8 {
                    let key = "item-\(row)"
                    expected.insert("\(id):\(key)")
                    _ = try await db.enqueueOutbox(OutboxDraft(accountID: id, opType: .delete, entityType: .cipher,
                                                              entityID: key, payloadJSON: "{}"))
                }
                let engine = SyncEngine(api: h.api, database: db, keyring: h.keyring,
                                        managedProjections: true, boundSubject: id, capacity: budget)
                runs.append(Task {
                    for await _ in barrier { break }
                    return try await engine.flushOutbox(accountID: id, lease: lease)
                })
            }
            release.finish()
            for run in runs { #expect(try await run.value == 8) }
            let calls = await h.api.calls.compactMap { call -> String? in
                if case .deleteCipher(let key, let owner) = call { return "\(owner):\(key)" }
                return nil
            }
            #expect(calls.count == expected.count)
            #expect(Set(calls) == expected)
            for index in 0..<4 { #expect(try await db.outbox(accountID: "owner-\(index)").isEmpty) }
            #expect(await budget.running == 0)
        } catch { await h.cleanup(); throw error }
        await h.cleanup()
    }

    @Test(arguments: [1, 2, 4])
    func independentAccountTraces(_ width: Int) async throws {
        let budget = DeliveryCapacity(limit: width)
        let (barrier, release) = AsyncStream<Void>.makeStream()
        defer { release.finish() }
        let tasks = (0..<8).map { index in
            Task {
                try await budget.run(account: String(index % 4), lane: .commands) {
                    for await _ in barrier { break }
                    return index
                }
            }
        }
        try await waitFor { await budget.waiting == 8 - width }
        #expect(await budget.running == width)
        release.finish()
        var trace: [Int] = []
        for work in tasks { trace.append(try await work.value) }
        #expect(trace.sorted() == Array(0..<8))
        #expect(await budget.running == 0)
        #expect(await budget.waiting == 0)
    }
}
