import Foundation
import Testing
import VaultProtocol
import VaultStorage
@testable import VaultSync

private actor OrderRecorder {
    private(set) var events: [String] = []
    func record(_ event: String) {
        events.append(event)
    }
}

private actor Gate {
    private var continuation: CheckedContinuation<Void, Never>?
    private var isOpen = false

    func wait() async {
        if isOpen { return }
        await withCheckedContinuation { cont in
            continuation = cont
        }
    }

    func open() {
        isOpen = true
        continuation?.resume()
        continuation = nil
    }
}

@Suite("VaultMutationCoordinator")
struct VaultMutationCoordinatorTests {
    @Test("Executes queued operations in strict FIFO order")
    func fifoOrdering() async throws {
        let coordinator = VaultMutationCoordinator()
        let recorder = OrderRecorder()
        let holdFirst = Gate()
        let firstEntered = Gate()

        let task1 = Task {
            try await coordinator.run {
                await recorder.record("1-start")
                await firstEntered.open()
                await holdFirst.wait()
                await recorder.record("1-end")
            }
        }

        await firstEntered.wait()

        let task2 = Task {
            try await coordinator.run {
                await recorder.record("2")
            }
        }

        // Wait until task2 is queued before spawning task3.
        while await coordinator.pendingCount < 1 {
            await Task.yield()
        }

        let task3 = Task {
            try await coordinator.run {
                await recorder.record("3")
            }
        }

        while await coordinator.pendingCount < 2 {
            await Task.yield()
        }

        await holdFirst.open()
        try await task1.value
        try await task2.value
        try await task3.value

        let events = await recorder.events
        #expect(events == ["1-start", "1-end", "2", "3"])
        #expect(await coordinator.isBusy == false)
        #expect(await coordinator.pendingCount == 0)
    }

    @Test("Cancelling a queued task throws CancellationError immediately without starving later waiters")
    func queuedCancellationDoesNotStarveLaterWaiters() async throws {
        let coordinator = VaultMutationCoordinator()
        let recorder = OrderRecorder()
        let holdFirst = Gate()
        let firstEntered = Gate()

        let task1 = Task {
            try await coordinator.run {
                await recorder.record("1-start")
                await firstEntered.open()
                await holdFirst.wait()
                await recorder.record("1-end")
            }
        }

        await firstEntered.wait()

        let task2 = Task {
            try await coordinator.run {
                await recorder.record("2-should-not-run")
            }
        }

        while await coordinator.pendingCount < 1 {
            await Task.yield()
        }

        let task3 = Task {
            try await coordinator.run {
                await recorder.record("3-ran")
            }
        }

        while await coordinator.pendingCount < 2 {
            await Task.yield()
        }

        // Cancel task2 while task1 still holds the coordinator.
        task2.cancel()

        await #expect(throws: CancellationError.self) {
            try await task2.value
        }

        // Only task3 should remain queued while task1 is still running.
        #expect(await coordinator.pendingCount == 1)
        #expect(await coordinator.isBusy == true)

        await holdFirst.open()
        try await task1.value
        try await task3.value

        let events = await recorder.events
        #expect(events == ["1-start", "1-end", "3-ran"])
        #expect(await coordinator.isBusy == false)
    }

    @Test("Slow network GET /api/sync never holds VaultMutationCoordinator")
    func slowNetworkSyncDoesNotStarveCoordinator() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let syncEnteredNetwork = Gate()
        let releaseNetwork = Gate()
        let profile = ProfileResponse(
            id: harness.accountID,
            email: "user@example.com",
            key: harness.protectedUserKey
        )

        await harness.api.setSyncHandler { _, _, _ in
            await syncEnteredNetwork.open()
            await releaseNetwork.wait()
            return SyncResponse(profile: profile)
        }

        let syncTask = Task {
            try await harness.engine.syncIfNeeded(
                accountID: harness.accountID,
                lease: harness.lease,
                forceFullSync: true
            )
        }

        // Wait until SyncEngine is actively suspended inside network I/O.
        await syncEnteredNetwork.wait()

        // Local coordinator work MUST complete immediately while network I/O is blocked!
        let localResult = try await harness.coordinator.run {
            "local-write-unblocked"
        }
        #expect(localResult == "local-write-unblocked")

        await releaseNetwork.open()
        let outcome = try await syncTask.value
        #expect(outcome.skippedUnchanged == false)
    }
}
