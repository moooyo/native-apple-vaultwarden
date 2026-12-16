import Foundation
import VaultCore

/// Single-active monotonic idle & system-event auto-lock coordinator.
@MainActor
public final class SessionTimeoutCoordinator {
    private let store: VaultStore
    private let settingsModel: SettingsViewModel
    private let nowProvider: @Sendable () -> ContinuousClock.Instant
    private let systemIdleSecondsProvider: (@Sendable () -> TimeInterval)?

    private var lastActivityAt: ContinuousClock.Instant
    private var watchdogTask: Task<Void, Never>?

    public init(
        store: VaultStore,
        settingsModel: SettingsViewModel,
        now: @escaping @Sendable () -> ContinuousClock.Instant = { .now },
        systemIdleSeconds: (@Sendable () -> TimeInterval)? = nil
    ) {
        self.store = store
        self.settingsModel = settingsModel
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
        guard store.isUnlocked else { return }
        switch event {
        case .sleep:
            if settingsModel.lockOnSleepOrScreenLock || settingsModel.autoLockPolicy == .onSleep {
                await triggerTimeoutAction()
            }
        case .screenLock:
            if settingsModel.lockOnSleepOrScreenLock || settingsModel.autoLockPolicy == .onScreenLock {
                await triggerTimeoutAction()
            }
        case .background:
            if settingsModel.autoLockPolicy == .immediately {
                await triggerTimeoutAction()
            }
        case .restart:
            if settingsModel.autoLockPolicy == .onRestart {
                await triggerTimeoutAction()
            }
        }
    }

    public func evaluateIdleTimeout() async {
        guard store.isUnlocked else { return }
        switch settingsModel.autoLockPolicy {
        case .minutes(let minutes) where minutes > 0:
            let elapsed = nowProvider() - lastActivityAt
            if elapsed >= .seconds(minutes * 60) {
                await triggerTimeoutAction()
            }
        case .onSystemIdle(let minutes) where minutes > 0:
            if let systemIdleSecondsProvider {
                if systemIdleSecondsProvider() >= TimeInterval(minutes * 60) {
                    await triggerTimeoutAction()
                }
            } else {
                let elapsed = nowProvider() - lastActivityAt
                if elapsed >= .seconds(minutes * 60) {
                    await triggerTimeoutAction()
                }
            }
        default:
            return
        }
    }

    private func triggerTimeoutAction() async {
        switch settingsModel.timeoutAction {
        case .lock:
            await store.lock()
        case .signOut:
            if let id = store.activeAccountID {
                await store.signOut(accountID: id)
            } else {
                await store.lock()
            }
        }
    }
}
