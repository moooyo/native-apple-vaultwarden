import Foundation

/// Capacity is not permission to send. The writer makes the final eligibility
/// decision after a slot is granted. A blocked binary cannot starve metadata.
package actor DeliveryCapacity {
    enum Lane: Hashable, Sendable { case commands, file }

    private struct Slot: Hashable, Sendable {
        let account: String
        let lane: Lane
    }
    private struct Waiter {
        let id: UUID
        let slot: Slot
        let continuation: CheckedContinuation<Void, any Error>
    }

    private let limit: Int
    private let binaryLimit: Int
    private var active = Set<Slot>()
    private var queue: [Waiter] = []
    var waiting: Int { queue.count }
    var running: Int { active.count }

    init(limit: Int = 4, binaryLimit: Int = 2) {
        precondition(limit > 0 && binaryLimit > 0)
        self.limit = limit
        self.binaryLimit = min(binaryLimit, max(1, limit - 1))
    }

    func run<T: Sendable>(account: String, lane: Lane, operation: @Sendable () async throws -> T) async throws -> T {
        try Task.checkCancellation()
        let slot = Slot(account: account, lane: lane)
        let id = UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                queue.append(Waiter(id: id, slot: slot, continuation: continuation))
                admit()
            }
        } onCancel: {
            Task { await self.cancel(id) }
        }
        defer {
            active.remove(slot)
            admit()
        }
        try Task.checkCancellation()
        return try await operation()
    }

    private func cancel(_ id: UUID) {
        guard let index = queue.firstIndex(where: { $0.id == id }) else { return }
        queue.remove(at: index).continuation.resume(throwing: CancellationError())
    }

    /// Oldest eligible lane wins. A second transfer for the same account
    /// cannot hold a slot while waiting for its predecessor.
    private func admit() {
        while active.count < limit {
            let files = active.filter { $0.lane == .file }.count
            guard let index = queue.firstIndex(where: {
                !active.contains($0.slot) && ($0.slot.lane != .file || files < binaryLimit)
            }) else { return }
            let waiter = queue.remove(at: index)
            active.insert(waiter.slot)
            waiter.continuation.resume()
        }
    }
}
