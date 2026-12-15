import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

/// Watchdog scheduling strategy for `SessionTimeoutCoordinator`.
public enum SessionTimeoutWatchdogMode {
    /// Periodic monotonic polling paired with an OS-level system idle time reader (macOS).
    case polling(
        interval: Duration = .seconds(5),
        systemIdleSeconds: @MainActor () -> TimeInterval
    )
    /// Exact monotonic deadline sleep rescheduled on activity and policy changes (iOS / iPadOS).
    case deadlineSleep
}

/// System lifecycle signals forwarded from thin platform adapters into `SessionTimeoutCoordinator`.
public enum SessionTimeoutSystemEvent: Sendable, Equatable, Hashable {
    case sleep
    case screenLock
    case resignActive
    case background

    public var autoLockEvent: AutoLockSystemEvent {
        switch self {
        case .sleep:
            return .sleep
        case .screenLock:
            return .screenLock
        case .resignActive, .background:
            return .background
        }
    }
}

/// Unified cross-platform monotonic session timeout coordinator shared by macOS (`MacAppState` +
/// `MacSystemActivityAdapter`) and iOS/iPadOS (`IOSCompositionRoot`).
///
/// Owns per-account `ContinuousClock.Instant` deadlines, 1-second user-activity throttling,
/// sleep/background/foreground/wake evaluation, system-event handling, re-entrancy protection,
/// and deferred sign-out support when iOS SQLCipher is suspended in the background.
@MainActor
public final class SessionTimeoutCoordinator {
    private static let defaultActivityThrottle: Duration = .seconds(1)

    private let sessionModel: AppSessionViewModel
    private let settingsModel: SettingsViewModel
    private let dispatcher: VaultEventDispatcher
    private let mode: SessionTimeoutWatchdogMode
    private let nowProvider: @MainActor () -> ContinuousClock.Instant
    private let sleepProvider: @MainActor (Duration) async throws -> Void
    private let activityThrottle: Duration

    /// Platform hook executed right before locking or signing out (e.g. clearing owned clipboard,
    /// resigning first responder, or tearing down unlocked ViewModels).
    public var onBeforeTimeoutAction: (@MainActor () -> Void)?

    /// Optional hook invoked when a `.signOut` timeout action fires while storage cannot perform
    /// immediate sign-out (e.g. suspended SQLCipher on iOS). Return `true` to defer sign-out until
    /// `evaluateOnForegroundReturn()` and immediately perform a safe in-memory `lockAll()`.
    public var onDeferredSignOutRequested: (@MainActor (_ accountID: String) async -> Bool)?

    private var deadlines: [String: ContinuousClock.Instant] = [:]
    private var lastActivityRecordedAt: ContinuousClock.Instant?
    private var inactiveEnteredAt: ContinuousClock.Instant?
    private var pendingDeferredSignOutAccountID: String?
    private var pendingScreenLockEnforcement: Bool = false
    private var isForegroundActive: Bool = true
    private var isRunning: Bool = false
    private var isExecutingTimeoutAction: Bool = false
    private var timeoutActionWaiters: [CheckedContinuation<Void, Never>] = []

    private var watchdogTask: Task<Void, Never>?
    private var eventSubscription: VaultEventSubscription?

    public init(
        sessionModel: AppSessionViewModel,
        settingsModel: SettingsViewModel,
        dispatcher: VaultEventDispatcher,
        mode: SessionTimeoutWatchdogMode,
        activityThrottle: Duration = .seconds(1),
        now: @escaping @MainActor () -> ContinuousClock.Instant = { ContinuousClock().now },
        sleep: @escaping @MainActor (Duration) async throws -> Void = { try await ContinuousClock().sleep(for: $0) },
        onBeforeTimeoutAction: (@MainActor () -> Void)? = nil,
        onDeferredSignOutRequested: (@MainActor (_ accountID: String) async -> Bool)? = nil
    ) {
        self.sessionModel = sessionModel
        self.settingsModel = settingsModel
        self.dispatcher = dispatcher
        self.mode = mode
        self.activityThrottle = activityThrottle
        self.nowProvider = now
        self.sleepProvider = sleep
        self.onBeforeTimeoutAction = onBeforeTimeoutAction
        self.onDeferredSignOutRequested = onDeferredSignOutRequested
    }

    isolated deinit {
        stop()
    }

    /// Whether a screen-lock or deferred sign-out enforcement is pending foreground return.
    public var hasPendingEnforcement: Bool {
        pendingScreenLockEnforcement || pendingDeferredSignOutAccountID != nil
    }

    // MARK: - Lifecycle

    /// Subscribes to `VaultEventDispatcher` (`.phaseChanged`, `.autoLockPolicyChanged`) and starts
    /// the configured watchdog mode. Idempotent.
    public func start() {
        guard !isRunning else { return }
        isRunning = true

        eventSubscription = dispatcher.subscribe { [weak self] event in
            guard let self else { return }
            switch event {
            case .phaseChanged(let oldPhase, let newPhase):
                self.handlePhaseChanged(from: oldPhase, to: newPhase)
            case .autoLockPolicyChanged:
                self.notePolicyChanged()
            default:
                break
            }
        }

        if case .unlocked(let account) = sessionModel.phase {
            noteUnlocked(accountID: account.id)
        }

        switch mode {
        case .polling(let interval, _):
            startPollingWatchdog(interval: interval)
        case .deadlineSleep:
            rescheduleDeadlineWatchdogIfNeeded()
        }
    }

    /// Cancels dispatcher subscriptions and active watchdog tasks.
    public func stop() {
        guard isRunning else { return }
        isRunning = false
        eventSubscription?.cancel()
        eventSubscription = nil
        watchdogTask?.cancel()
        watchdogTask = nil
        inactiveEnteredAt = nil
    }

    // MARK: - Monotonic Deadlines & Activity

    /// Records a fresh monotonic deadline for `accountID` when transitioning to `.unlocked`.
    public func noteUnlocked(
        accountID: String,
        at timestamp: ContinuousClock.Instant? = nil
    ) {
        let now = timestamp ?? nowProvider()
        inactiveEnteredAt = nil
        lastActivityRecordedAt = now
        _ = recordActivity(for: accountID, at: now)
        rescheduleDeadlineWatchdogIfNeeded()
    }

    /// Recomputes or clears tracked deadlines whenever `settingsModel.autoLockPolicy` changes.
    public func notePolicyChanged(at timestamp: ContinuousClock.Instant? = nil) {
        let now = timestamp ?? nowProvider()
        lastActivityRecordedAt = nil

        if settingsModel.timeoutDuration() == nil {
            deadlines.removeAll()
            cancelDeadlineWatchdog()
            return
        }

        let trackedAccountIDs = Set(deadlines.keys)
        if case .unlocked(let account) = sessionModel.phase {
            lastActivityRecordedAt = now
            _ = recordActivity(for: account.id, at: now)
            for accountID in trackedAccountIDs where accountID != account.id {
                _ = recordActivity(for: accountID, at: now)
            }
        } else {
            for accountID in trackedAccountIDs {
                _ = recordActivity(for: accountID, at: now)
            }
        }

        rescheduleDeadlineWatchdogIfNeeded()
    }

    /// Records user activity for the currently unlocked account with 1-second throttling unless `force == true`.
    public func recordActivity(
        force: Bool = false,
        at timestamp: ContinuousClock.Instant? = nil
    ) {
        guard case .unlocked(let account) = sessionModel.phase else { return }
        let now = timestamp ?? nowProvider()
        if !force,
           let last = lastActivityRecordedAt,
           last.duration(to: now) < activityThrottle {
            return
        }
        lastActivityRecordedAt = now
        _ = recordActivity(for: account.id, at: now)
        rescheduleDeadlineWatchdogIfNeeded()
    }

    /// Directly records a monotonic deadline for `accountID` at `timestamp`.
    @discardableResult
    public func recordActivity(
        for accountID: String,
        at timestamp: ContinuousClock.Instant
    ) -> ContinuousClock.Instant? {
        guard let duration = settingsModel.timeoutDuration() else {
            deadlines.removeValue(forKey: accountID)
            return nil
        }
        let deadline = timestamp.advanced(by: duration)
        deadlines[accountID] = deadline
        return deadline
    }

    public func deadline(for accountID: String) -> ContinuousClock.Instant? {
        deadlines[accountID]
    }

    public func isSessionExpired(
        for accountID: String,
        at timestamp: ContinuousClock.Instant? = nil
    ) -> Bool {
        let now = timestamp ?? nowProvider()
        guard settingsModel.timeoutDuration() != nil,
              let deadline = deadlines[accountID] else {
            return false
        }
        return now >= deadline
    }

    public func remainingTime(
        for accountID: String,
        at timestamp: ContinuousClock.Instant? = nil
    ) -> Duration? {
        let now = timestamp ?? nowProvider()
        guard let deadline = deadlines[accountID] else {
            return nil
        }
        if now >= deadline {
            return .zero
        }
        return now.duration(to: deadline)
    }

    public func clearDeadline(for accountID: String) {
        deadlines.removeValue(forKey: accountID)
    }

    public func clearAllDeadlines() {
        deadlines.removeAll()
        lastActivityRecordedAt = nil
    }

    // MARK: - Background / Sleep / Foreground / System Events

    /// Synchronously marks the host app inactive/backgrounded, stops any foreground deadline sleep,
    /// and stamps `inactiveEnteredAt` if not already set.
    public func noteEnteredInactiveOrBackground(at timestamp: ContinuousClock.Instant? = nil) {
        isForegroundActive = false
        cancelDeadlineWatchdog()
        if inactiveEnteredAt == nil {
            inactiveEnteredAt = timestamp ?? nowProvider()
        }
    }

    /// Handles iOS background entry, enforcing `.immediately` policy before SQLCipher suspension.
    public func handleEnterBackground(at timestamp: ContinuousClock.Instant? = nil) async {
        noteEnteredInactiveOrBackground(at: timestamp)
        guard case .unlocked(let account) = sessionModel.phase,
              settingsModel.shouldTriggerTimeout(for: .background) else {
            return
        }
        await enforceTimeoutAction(for: account.id, action: settingsModel.timeoutAction)
    }

    /// Records the monotonic sleep start timestamp and evaluates `.sleep` system policy (macOS).
    public func handleWillSleep(at timestamp: ContinuousClock.Instant? = nil) {
        inactiveEnteredAt = timestamp ?? nowProvider()
        handleSystemEvent(.sleep)
    }

    /// Computes monotonic elapsed sleep time and evaluates timeout/system-idle thresholds on wake (macOS).
    public func handleDidWake(at timestamp: ContinuousClock.Instant? = nil) {
        let now = timestamp ?? nowProvider()
        let sleptSeconds: TimeInterval
        if let inactiveEnteredAt {
            let elapsed = inactiveEnteredAt.duration(to: now)
            sleptSeconds = Double(elapsed.components.seconds) + Double(elapsed.components.attoseconds) / 1e18
        } else {
            sleptSeconds = 0
        }
        inactiveEnteredAt = nil
        evaluateTimeoutNow(additionalIdleSeconds: max(0, sleptSeconds))
    }

    /// Synchronous system-event entry point for AppKit/NSWorkspace notification adapters.
    public func handleSystemEvent(_ event: SessionTimeoutSystemEvent) {
        Task { @MainActor [weak self] in
            await self?.handleSystemEventNow(event)
        }
    }

    /// Evaluates and enforces a system event immediately (awaitable).
    public func handleSystemEventNow(_ event: SessionTimeoutSystemEvent) async {
        guard case .unlocked(let account) = sessionModel.phase else { return }
        guard let action = settingsModel.effectiveTimeoutAction(for: event.autoLockEvent) else { return }
        await enforceTimeoutAction(for: account.id, action: action)
    }

    /// Handles iOS `protectedDataWillBecomeUnavailable` (device screen lock / sleep), honoring
    /// deferred sign-out if SQLCipher is already suspended and retaining `pendingScreenLockEnforcement`
    /// if enforcement fails to leave `.unlocked`.
    public func handleDeviceProtectedDataUnavailable() async {
        guard case .unlocked(let account) = sessionModel.phase else { return }
        guard let action = settingsModel.effectiveTimeoutAction(for: .screenLock)
            ?? settingsModel.effectiveTimeoutAction(for: .sleep) else {
            return
        }

        pendingScreenLockEnforcement = true
        await enforceTimeoutAction(for: account.id, action: action)
        if case .unlocked = sessionModel.phase {
            // Keep flag set so foreground return retries enforcement.
            pendingScreenLockEnforcement = true
        } else {
            pendingScreenLockEnforcement = false
        }
    }

    /// Evaluates whether an unlocked session expired while running in the background (e.g. iOS
    /// `BGProcessingTask`) before touching SQLCipher. Returns `true` if timeout enforcement ran.
    @discardableResult
    public func evaluateBackgroundExpirationIfUnlocked(
        at timestamp: ContinuousClock.Instant? = nil
    ) async -> Bool {
        guard case .unlocked(let account) = sessionModel.phase else {
            return false
        }
        let now = timestamp ?? nowProvider()
        let expired = pendingScreenLockEnforcement
            || pendingDeferredSignOutAccountID != nil
            || shouldExpireUnlockedSession(accountID: account.id, at: now)
        guard expired else { return false }

        await enforceTimeoutAction(for: account.id, action: settingsModel.timeoutAction)
        if case .unlocked = sessionModel.phase {
            return true
        }
        pendingScreenLockEnforcement = false
        return true
    }

    /// Evaluates monotonic elapsed background time, screen-lock flags, and deferred sign-out on
    /// foreground return (called BEFORE lifting the privacy shield on iOS).
    public func evaluateOnForegroundReturn(
        at timestamp: ContinuousClock.Instant? = nil
    ) async {
        isForegroundActive = true
        let now = timestamp ?? nowProvider()
        let enteredAt = inactiveEnteredAt
        inactiveEnteredAt = nil

        await waitForActiveTimeoutActionIfNeeded()

        let screenLocked = pendingScreenLockEnforcement
        pendingScreenLockEnforcement = false

        if let deferredSignOutAccountID = pendingDeferredSignOutAccountID {
            pendingDeferredSignOutAccountID = nil
            await enforceTimeoutAction(
                for: deferredSignOutAccountID,
                action: .signOut,
                allowDeferredSignOut: false
            )
            if sessionModel.accounts.contains(where: { $0.id == deferredSignOutAccountID }) {
                pendingDeferredSignOutAccountID = deferredSignOutAccountID
                if case .unlocked = sessionModel.phase {
                    await sessionModel.lockAll()
                }
            }
            return
        }

        guard case .unlocked(let account) = sessionModel.phase else { return }
        let expired = screenLocked || shouldExpireUnlockedSession(
            accountID: account.id,
            inactiveEnteredAt: enteredAt,
            at: now
        )
        if expired {
            await enforceTimeoutAction(
                for: account.id,
                action: settingsModel.timeoutAction,
                allowDeferredSignOut: false
            )
        } else {
            lastActivityRecordedAt = now
            _ = recordActivity(for: account.id, at: now)
            rescheduleDeadlineWatchdogIfNeeded()
        }
    }

    /// Pure monotonic expiration check combining `inactiveEnteredAt` elapsed duration and tracked deadline.
    public func shouldExpireUnlockedSession(
        accountID: String,
        inactiveEnteredAt explicitInactiveEnteredAt: ContinuousClock.Instant? = nil,
        at timestamp: ContinuousClock.Instant? = nil
    ) -> Bool {
        let now = timestamp ?? nowProvider()
        let enteredAt = explicitInactiveEnteredAt ?? inactiveEnteredAt

        if enteredAt != nil, settingsModel.shouldTriggerTimeout(for: .background) {
            return true
        }
        if let limit = settingsModel.timeoutDuration(), let enteredAt {
            if enteredAt.duration(to: now) >= limit {
                return true
            }
        }
        if settingsModel.autoLockPolicy != .immediately || enteredAt != nil {
            if isSessionExpired(for: accountID, at: now) {
                return true
            }
        }
        return false
    }

    /// Synchronous evaluation trigger for polling ticks and wake notifications.
    public func evaluateTimeoutNow(additionalIdleSeconds: TimeInterval = 0) {
        Task { @MainActor [weak self] in
            await self?.evaluateTimeout(additionalIdleSeconds: additionalIdleSeconds)
        }
    }

    /// Evaluates active `.minutes` deadline or `.onSystemIdle` threshold and enforces timeout if expired.
    public func evaluateTimeout(
        additionalIdleSeconds: TimeInterval = 0,
        at timestamp: ContinuousClock.Instant? = nil
    ) async {
        guard case .unlocked(let account) = sessionModel.phase else { return }

        switch settingsModel.autoLockPolicy {
        case .minutes:
            let now = timestamp ?? nowProvider()
            if deadlines[account.id] == nil {
                _ = recordActivity(for: account.id, at: now)
                return
            }
            if isSessionExpired(for: account.id, at: now) {
                await enforceTimeoutAction(for: account.id, action: settingsModel.timeoutAction)
            }

        case .onSystemIdle(let minutes):
            let thresholdSeconds = TimeInterval(max(minutes, 0) * 60)
            switch mode {
            case .polling(_, let systemIdleSeconds):
                let idleSeconds = systemIdleSeconds()
                if max(idleSeconds, additionalIdleSeconds) >= thresholdSeconds {
                    await enforceTimeoutAction(for: account.id, action: settingsModel.timeoutAction)
                }
            case .deadlineSleep:
                let now = timestamp ?? nowProvider()
                if deadlines[account.id] == nil {
                    _ = recordActivity(for: account.id, at: now)
                    return
                }
                if isSessionExpired(for: account.id, at: now) {
                    await enforceTimeoutAction(for: account.id, action: settingsModel.timeoutAction)
                }
            }

        case .immediately, .onSleep, .onScreenLock, .onRestart, .never:
            break
        }
    }

    /// Executes the specified (or configured) timeout action with re-entrancy protection and
    /// optional deferred sign-out support.
    public func enforceTimeoutAction(
        for accountID: String,
        action: TimeoutAction? = nil,
        allowDeferredSignOut: Bool = true
    ) async {
        guard !isExecutingTimeoutAction else { return }
        isExecutingTimeoutAction = true
        defer {
            isExecutingTimeoutAction = false
            let waiters = timeoutActionWaiters
            timeoutActionWaiters.removeAll()
            for waiter in waiters {
                waiter.resume()
            }
        }

        let resolvedAction = action ?? settingsModel.timeoutAction
        clearAllDeadlines()
        cancelDeadlineWatchdog()

        if resolvedAction == .signOut,
           allowDeferredSignOut,
           let onDeferredSignOutRequested,
           await onDeferredSignOutRequested(accountID) {
            pendingDeferredSignOutAccountID = accountID
            onBeforeTimeoutAction?()
            await sessionModel.lockAll()
            return
        }

        onBeforeTimeoutAction?()
        switch resolvedAction {
        case .lock:
            await sessionModel.lockAll()
        case .signOut:
            await sessionModel.signOut(accountID: accountID)
        }
    }

    private func waitForActiveTimeoutActionIfNeeded() async {
        while isExecutingTimeoutAction {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                timeoutActionWaiters.append(continuation)
            }
        }
    }

    // MARK: - Private Watchdogs & Phase Handling

    private func handlePhaseChanged(from oldPhase: SessionPhase, to newPhase: SessionPhase) {
        if case (.unlocked(let oldAccount), .unlocked(let newAccount)) = (oldPhase, newPhase),
           oldAccount.id == newAccount.id {
            return
        }

        switch newPhase {
        case .unlocked(let account):
            noteUnlocked(accountID: account.id)
        case .locked, .signedOut:
            clearAllDeadlines()
            cancelDeadlineWatchdog()
        case .loading:
            break
        }
    }

    private func startPollingWatchdog(interval: Duration) {
        watchdogTask?.cancel()
        watchdogTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                guard let self else { break }
                do {
                    try await self.sleepProvider(interval)
                } catch {
                    break
                }
                guard !Task.isCancelled else { break }
                await self.evaluateTimeout()
            }
        }
    }

    private func cancelDeadlineWatchdog() {
        if case .deadlineSleep = mode {
            watchdogTask?.cancel()
            watchdogTask = nil
        }
    }

    private func rescheduleDeadlineWatchdogIfNeeded() {
        guard case .deadlineSleep = mode else { return }
        watchdogTask?.cancel()
        watchdogTask = nil

        guard isRunning,
              isForegroundActive,
              case .unlocked(let account) = sessionModel.phase else {
            return
        }

        switch settingsModel.autoLockPolicy {
        case .minutes, .onSystemIdle:
            break
        case .immediately, .onSleep, .onScreenLock, .onRestart, .never:
            return
        }

        let now = nowProvider()
        if deadlines[account.id] == nil {
            _ = recordActivity(for: account.id, at: now)
        }
        guard let remaining = remainingTime(for: account.id, at: now) else {
            return
        }

        let accountID = account.id
        watchdogTask = Task { @MainActor [weak self] in
            guard let self else { return }
            if remaining > .zero {
                do {
                    try await self.sleepProvider(remaining)
                } catch {
                    return
                }
            }
            guard !Task.isCancelled,
                  case .unlocked(let currentAccount) = self.sessionModel.phase,
                  currentAccount.id == accountID else {
                return
            }
            if self.isSessionExpired(for: accountID) {
                await self.enforceTimeoutAction(
                    for: accountID,
                    action: self.settingsModel.timeoutAction
                )
            } else {
                self.rescheduleDeadlineWatchdogIfNeeded()
            }
        }
    }
}
