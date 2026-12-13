import AppKit
import CoreGraphics
import Foundation
import VaultPrimitives
import VaultUI

/// Monitors local app activity, system-wide idle time, display sleep/wake, fast user switching,
/// and macOS screen lock events using monotonic `ContinuousClock.Instant` deadlines to enforce
/// `SettingsViewModel.autoLockPolicy` and `SettingsViewModel.timeoutAction`.
@MainActor
final class MacSessionTimeoutMonitor {
    private static let watchdogInterval: Duration = .seconds(5)
    private static let activityThrottle: Duration = .seconds(1)
    private static let screenLockedNotification = Notification.Name("com.apple.screenIsLocked")

    private let sessionModel: AppSessionViewModel
    private let settingsModel: SettingsViewModel
    private let onBeforeTimeoutAction: (@MainActor () -> Void)?

    private let clock = ContinuousClock()
    private var localEventMonitor: Any?
    private var workspaceObservers: [any NSObjectProtocol] = []
    private var appObservers: [any NSObjectProtocol] = []
    private var distributedObserver: (any NSObjectProtocol)?
    private var watchdogTask: Task<Void, Never>?
    private var lastActivityRecordedAt: ContinuousClock.Instant?
    private var sleepStartedAt: ContinuousClock.Instant?
    private var isRunning: Bool = false
    private var isExecutingTimeoutAction: Bool = false

    init(
        sessionModel: AppSessionViewModel,
        settingsModel: SettingsViewModel,
        onBeforeTimeoutAction: (@MainActor () -> Void)? = nil
    ) {
        self.sessionModel = sessionModel
        self.settingsModel = settingsModel
        self.onBeforeTimeoutAction = onBeforeTimeoutAction
    }

    isolated deinit {
        stop()
    }

    /// Starts activity monitoring, system lifecycle notifications, and the monotonic watchdog.
    func start() {
        guard !isRunning else { return }
        isRunning = true

        if case .unlocked(let account) = sessionModel.phase {
            noteUnlocked(accountID: account.id)
        }

        localEventMonitor = NSEvent.addLocalMonitorForEvents(
            matching: [.leftMouseDown, .rightMouseDown, .otherMouseDown, .keyDown, .scrollWheel]
        ) { [weak self] event in
            MainActor.assumeIsolated {
                self?.recordLocalActivityIfNeeded()
            }
            return event
        }

        let workspaceCenter = NSWorkspace.shared.notificationCenter
        workspaceObservers = [
            workspaceCenter.addObserver(
                forName: NSWorkspace.willSleepNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.handleWillSleep()
                }
            },
            workspaceCenter.addObserver(
                forName: NSWorkspace.didWakeNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.handleDidWake()
                }
            },
            workspaceCenter.addObserver(
                forName: NSWorkspace.sessionDidResignActiveNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.handleSystemEvent(.screenLock)
                }
            },
        ]

        appObservers = [
            NotificationCenter.default.addObserver(
                forName: NSApplication.didResignActiveNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.handleSystemEvent(.background)
                }
            }
        ]

        distributedObserver = DistributedNotificationCenter.default().addObserver(
            forName: Self.screenLockedNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.handleSystemEvent(.screenLock)
            }
        }

        watchdogTask = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    try await ContinuousClock().sleep(for: Self.watchdogInterval)
                } catch {
                    break
                }
                guard !Task.isCancelled else { break }
                self?.evaluateTimeoutNow()
            }
        }
    }

    /// Stops all monitors, observers, and periodic watchdog tasks.
    func stop() {
        guard isRunning else { return }
        isRunning = false

        if let localEventMonitor {
            NSEvent.removeMonitor(localEventMonitor)
            self.localEventMonitor = nil
        }

        let workspaceCenter = NSWorkspace.shared.notificationCenter
        for observer in workspaceObservers {
            workspaceCenter.removeObserver(observer)
        }
        workspaceObservers.removeAll()

        for observer in appObservers {
            NotificationCenter.default.removeObserver(observer)
        }
        appObservers.removeAll()

        if let distributedObserver {
            DistributedNotificationCenter.default().removeObserver(distributedObserver)
            self.distributedObserver = nil
        }

        watchdogTask?.cancel()
        watchdogTask = nil
        sleepStartedAt = nil
    }

    /// Records a fresh monotonic deadline whenever an account transitions into `.unlocked`.
    func noteUnlocked(accountID: String) {
        let now = clock.now
        sleepStartedAt = nil
        lastActivityRecordedAt = now
        settingsModel.recordActivity(for: accountID, at: now)
    }

    /// Recomputes active monotonic deadlines when the user changes `autoLockPolicy`.
    func notePolicyChanged() {
        guard case .unlocked(let account) = sessionModel.phase else { return }
        let now = clock.now
        lastActivityRecordedAt = now
        settingsModel.recordActivity(for: account.id, at: now)
    }

    // MARK: - Evaluation

    private func recordLocalActivityIfNeeded() {
        guard case .unlocked(let account) = sessionModel.phase else { return }

        let now = clock.now
        if let last = lastActivityRecordedAt, last.duration(to: now) < Self.activityThrottle {
            return
        }
        lastActivityRecordedAt = now
        settingsModel.recordActivity(for: account.id, at: now)
    }

    private func handleWillSleep() {
        sleepStartedAt = clock.now
        handleSystemEvent(.sleep)
    }

    private func handleDidWake() {
        let sleptSeconds: TimeInterval
        if let sleepStartedAt {
            let elapsed = sleepStartedAt.duration(to: clock.now)
            sleptSeconds = Double(elapsed.components.seconds) + Double(elapsed.components.attoseconds) / 1e18
        } else {
            sleptSeconds = 0
        }
        sleepStartedAt = nil
        evaluateTimeoutNow(additionalIdleSeconds: max(0, sleptSeconds))
    }

    private func handleSystemEvent(_ event: AutoLockSystemEvent) {
        guard case .unlocked(let account) = sessionModel.phase else { return }
        guard let action = settingsModel.effectiveTimeoutAction(for: event) else { return }
        triggerTimeoutAction(for: account.id, action: action)
    }

    private func evaluateTimeoutNow(additionalIdleSeconds: TimeInterval = 0) {
        guard case .unlocked(let account) = sessionModel.phase else { return }

        switch settingsModel.autoLockPolicy {
        case .minutes:
            let now = clock.now
            if settingsModel.timeoutDeadline(for: account.id) == nil {
                settingsModel.recordActivity(for: account.id, at: now)
                return
            }
            if settingsModel.isSessionExpired(for: account.id, at: now) {
                triggerTimeoutAction(for: account.id, action: settingsModel.timeoutAction)
            }

        case .onSystemIdle(let minutes):
            let thresholdSeconds = TimeInterval(max(minutes, 0) * 60)
            let idleSeconds = CGEventSource.secondsSinceLastEventType(
                .combinedSessionState,
                eventType: CGEventType(rawValue: ~0)!
            )
            if max(idleSeconds, additionalIdleSeconds) >= thresholdSeconds {
                triggerTimeoutAction(for: account.id, action: settingsModel.timeoutAction)
            }

        case .immediately, .onSleep, .onScreenLock, .onRestart, .never:
            break
        }
    }

    private func triggerTimeoutAction(for accountID: String, action: TimeoutAction) {
        guard !isExecutingTimeoutAction else { return }
        isExecutingTimeoutAction = true

        settingsModel.clearTimeout(for: accountID)
        onBeforeTimeoutAction?()

        Task { @MainActor [weak self] in
            defer { self?.isExecutingTimeoutAction = false }
            guard let self else { return }
            switch action {
            case .lock:
                await self.sessionModel.lockAll()
            case .signOut:
                await self.sessionModel.signOut(accountID: accountID)
            }
        }
    }
}
