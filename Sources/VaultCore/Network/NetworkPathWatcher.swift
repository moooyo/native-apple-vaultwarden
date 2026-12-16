import Dispatch
import Foundation
import Network
import os

/// Lightweight `NWPathMonitor` wrapper emitting connectivity status changes (`true` = satisfied).
///
/// Cancelling the consuming `AsyncStream` automatically stops the underlying `NWPathMonitor`.
public enum NetworkPathWatcher {
    public static func connectivityChanges() -> AsyncStream<Bool> {
        AsyncStream(bufferingPolicy: .bufferingNewest(1)) { continuation in
            let monitor = NWPathMonitor()
            let queue = DispatchQueue(label: "dev.moooyo.openvault.netpath", qos: .utility)
            let lastSatisfied = OSAllocatedUnfairLock<Bool?>(initialState: nil)

            monitor.pathUpdateHandler = { path in
                let isSatisfied = (path.status == .satisfied)
                let changed = lastSatisfied.withLock { prev -> Bool in
                    guard prev != isSatisfied else { return false }
                    prev = isSatisfied
                    return true
                }
                if changed {
                    continuation.yield(isSatisfied)
                }
            }
            continuation.onTermination = { _ in
                monitor.cancel()
            }
            monitor.start(queue: queue)
        }
    }
}
