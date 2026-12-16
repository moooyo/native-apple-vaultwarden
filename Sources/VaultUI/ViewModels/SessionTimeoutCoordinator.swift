import Foundation
import VaultBase
import VaultCore

public enum AutoLockSystemEvent: Sendable, Equatable {
    case sleep
    case screenLock
    case background
    case restart
}

/// Single-account monotonic idle & system-event auto-lock coordinator driven directly by `VaultStore.policy`.
///
/// Deduplicates concurrent `.screenLock` / `.sleep` triggers and supports clean `stop()` on iOS
/// background entry so the 15s watchdog never wakes up after SQLite closes.
@MainActor
public final class SessionTimeoutCoordinator {
    private let store: VaultStore
    private let nowProvider: @Sendable () -> ContinuousClock.Instant
    private let systemIdleSecondsProvider: (@Sendable () -> TimeInterval)?

    private var lastActivityAt: ContinuousClock.Instant
    private var watchdogTask: Task<Void, Never>?
    private var isExecutingAction = false

    public init(
        store: VaultStore,
        now: @escaping @Sendable () -> ContinuousClock.Instant = { .now },
        systemIdleSeconds: (@Sendable () -> TimeInterval)? = nil
    ) {
        self.store = store
        self.nowProvider = now
        self.systemIdleSecondsProvider = systemIdleSeconds
        self.lastActivityAt = now()
    }

    deinit {
        watchdogTask?.cancel()
    }

    public func start() {
        guard watchdogTask == nil else { return }
        lastActivityAt = nowProvider()
        watchdogTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(15))
                guard !Task.isCancelled, let self else { break }
                await self.evaluateIdleTimeout()
            }
        }
    }

    public func stop() {
        watchdogTask?.cancel()
        watchdogTask = nil
    }

    public func recordUserActivity() {
        lastActivityAt = nowProvider()
    }

    public func handleSystemEvent(_ event: AutoLockSystemEvent) async {
        guard store.isUnlocked, !isExecutingAction else { return }
        let policy = store.policy
        switch event {
        case .sleep:
            if policy.lockOnSleep || policy.autoLockPolicy == .onSleep {
                await triggerTimeoutAction()
            }
        case .screenLock:
            if policy.lockOnScreenLock || policy.autoLockPolicy == .onScreenLock {
                await triggerTimeoutAction()
            }
        case .background:
            if policy.autoLockPolicy == .immediately {
                await triggerTimeoutAction()
            }
        case .restart:
            if policy.autoLockPolicy == .onRestart {
                await triggerTimeoutAction()
            }
        }
    }

    public func evaluateIdleTimeout() async {
        guard store.isUnlocked, !isExecutingAction else { return }
        switch store.policy.autoLockPolicy {
        case .minutes(let minutes) where minutes > 0:
            if nowProvider() - lastActivityAt >= .seconds(minutes * 60) {
                await triggerTimeoutAction()
            }
        case .onSystemIdle(let minutes) where minutes > 0:
            if let systemIdleSecondsProvider {
                if systemIdleSecondsProvider() >= TimeInterval(minutes * 60) {
                    await triggerTimeoutAction()
                }
            } else if nowProvider() - lastActivityAt >= .seconds(minutes * 60) {
                await triggerTimeoutAction()
            }
        default:
            return
        }
    }

    private func triggerTimeoutAction() async {
        guard !isExecutingAction else { return }
        isExecutingAction = true
        defer { isExecutingAction = false }

        switch store.policy.timeoutAction {
        case .lock:
            await store.lock()
        case .signOut:
            await store.signOut()
        }
    }
}
