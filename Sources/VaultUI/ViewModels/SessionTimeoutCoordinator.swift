import Foundation
import Observation
import Synchronization
import VaultBase
import VaultCore

public enum AutoLockSystemEvent: Sendable, Equatable {
    case sleep
    case screenLock
    case background
}

/// Single-account monotonic idle & system-event auto-lock coordinator driven directly by `VaultStore.policy`.
///
/// Event-driven when locked or when idle timeout is disabled (zero background timer wakeups),
/// and deadline-scheduled when unlocked with a minute-based or system-idle timeout.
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
        if !store.isUnlocked {
            lastActivityAt = nowProvider()
        }
        watchdogTask = Task { [weak self] in
            var wasUnlocked = self?.store.isUnlocked ?? false
            while !Task.isCancelled {
                guard let self else { break }
                let isUnlocked = self.store.isUnlocked
                if isUnlocked && !wasUnlocked {
                    self.lastActivityAt = self.nowProvider()
                }
                wasUnlocked = isUnlocked

                guard let remaining = self.nextIdleDeadlineDelay() else {
                    await self.waitForUnlockOrPolicyChange()
                    continue
                }

                if remaining <= .zero {
                    await self.evaluateIdleTimeout()
                    // Yield once before re-checking to avoid tight looping if an action is suppressed.
                    if self.store.isUnlocked {
                        try? await Task.sleep(for: .seconds(1))
                    }
                    continue
                }

                await self.sleepUntilDeadlineOrStateChange(remaining)
                guard !Task.isCancelled else { break }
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

    private func nextIdleDeadlineDelay() -> Duration? {
        guard store.isUnlocked else { return nil }
        switch store.policy.autoLockPolicy {
        case .minutes(let minutes) where minutes > 0:
            let elapsed = nowProvider() - lastActivityAt
            return .seconds(minutes * 60) - elapsed
        case .onSystemIdle(let minutes) where minutes > 0:
            if let systemIdleSecondsProvider {
                let remainingSeconds = TimeInterval(minutes * 60) - systemIdleSecondsProvider()
                return remainingSeconds <= 0 ? .zero : .seconds(remainingSeconds)
            }
            let elapsed = nowProvider() - lastActivityAt
            return .seconds(minutes * 60) - elapsed
        default:
            return nil
        }
    }

    private struct PendingWake: @unchecked Sendable {
        var continuation: CheckedContinuation<Void, Never>?
        var completed = false
    }

    private func sleepUntilDeadlineOrStateChange(_ delay: Duration) async {
        let clamped = delay < .seconds(1) ? .seconds(1) : delay
        let pending = Mutex<PendingWake>(PendingWake())
        let wake: @Sendable () -> Void = {
            let cont = pending.withLock { box -> CheckedContinuation<Void, Never>? in
                box.completed = true
                let c = box.continuation
                box.continuation = nil
                return c
            }
            cont?.resume()
        }

        let sleepTask = Task {
            try? await Task.sleep(for: clamped)
            wake()
        }
        defer { sleepTask.cancel() }

        await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let shouldResumeNow = pending.withLock { box -> Bool in
                    if box.completed || Task.isCancelled || sleepTask.isCancelled {
                        box.completed = true
                        return true
                    }
                    box.continuation = continuation
                    return false
                }
                if shouldResumeNow {
                    continuation.resume()
                    return
                }
                withObservationTracking {
                    _ = store.isUnlocked
                    _ = store.policy.autoLockPolicy
                } onChange: {
                    wake()
                }
            }
        } onCancel: {
            sleepTask.cancel()
            wake()
        }
    }

    private func waitForUnlockOrPolicyChange() async {
        let pending = Mutex<PendingWake>(PendingWake())
        let wake: @Sendable () -> Void = {
            let cont = pending.withLock { box -> CheckedContinuation<Void, Never>? in
                box.completed = true
                let c = box.continuation
                box.continuation = nil
                return c
            }
            cont?.resume()
        }

        await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let shouldResumeNow = pending.withLock { box -> Bool in
                    if box.completed || Task.isCancelled {
                        box.completed = true
                        return true
                    }
                    box.continuation = continuation
                    return false
                }
                if shouldResumeNow {
                    continuation.resume()
                    return
                }
                withObservationTracking {
                    _ = store.isUnlocked
                    _ = store.policy.autoLockPolicy
                } onChange: {
                    wake()
                }
            }
        } onCancel: {
            wake()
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
