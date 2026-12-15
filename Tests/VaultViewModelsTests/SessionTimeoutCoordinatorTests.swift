import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

@MainActor
@Suite("SessionTimeoutCoordinator Unified Tests")
struct SessionTimeoutCoordinatorTests {
    private static func makeAccount(
        id: String = "acct-1",
        isUnlocked: Bool = true
    ) -> AccountInfo {
        AccountInfo(
            id: id,
            email: "\(id)@example.test",
            serverURL: "https://vault.example.test",
            kdfType: .argon2id,
            kdfIterations: 3,
            isActive: true,
            isUnlocked: isUnlocked,
            biometricEnabled: false,
            isKdfBelowRecommendation: false,
            lastSyncedAt: nil
        )
    }

    @Test("Per-account monotonic deadlines, 1s activity throttle, and policy change recomputation")
    func deadlinesThrottleAndPolicyChanges() async throws {
        let mock = MockVaultCoreService()
        let account = Self.makeAccount(id: "acct-1", isUnlocked: true)
        await mock.setAccounts([account], activeID: account.id)

        let dispatcher = VaultEventDispatcher(core: mock)
        let session = AppSessionViewModel(core: mock, dispatcher: dispatcher)
        let settings = SettingsViewModel(
            core: mock,
            preferences: InMemoryPreferencesStore(),
            dispatcher: dispatcher
        )
        await session.start()
        defer { session.stop() }

        let base = ContinuousClock().now
        var currentTime = base
        let coordinator = SessionTimeoutCoordinator(
            sessionModel: session,
            settingsModel: settings,
            dispatcher: dispatcher,
            mode: .deadlineSleep,
            now: { currentTime }
        )
        coordinator.start()
        defer { coordinator.stop() }

        settings.autoLockPolicy = .minutes(5)
        let d0 = coordinator.recordActivity(for: "acct-1", at: base)
        #expect(d0 == base.advanced(by: .seconds(300)))
        #expect(coordinator.isSessionExpired(for: "acct-1", at: base.advanced(by: .seconds(299))) == false)
        #expect(coordinator.remainingTime(for: "acct-1", at: base.advanced(by: .seconds(200))) == .seconds(100))
        #expect(coordinator.isSessionExpired(for: "acct-1", at: base.advanced(by: .seconds(300))) == true)
        #expect(coordinator.remainingTime(for: "acct-1", at: base.advanced(by: .seconds(350))) == .zero)

        // Per-account isolation.
        _ = coordinator.recordActivity(for: "acct-2", at: base.advanced(by: .seconds(120)))
        #expect(coordinator.isSessionExpired(for: "acct-1", at: base.advanced(by: .seconds(300))) == true)
        #expect(coordinator.isSessionExpired(for: "acct-2", at: base.advanced(by: .seconds(300))) == false)

        // Activity throttle ignores calls within 1 second unless forced.
        currentTime = base
        coordinator.recordActivity(force: true, at: currentTime)
        let afterForced = coordinator.deadline(for: "acct-1")
        currentTime = base.advanced(by: .milliseconds(500))
        coordinator.recordActivity(force: false, at: currentTime)
        #expect(coordinator.deadline(for: "acct-1") == afterForced)

        currentTime = base.advanced(by: .milliseconds(1200))
        coordinator.recordActivity(force: false, at: currentTime)
        #expect(coordinator.deadline(for: "acct-1") == currentTime.advanced(by: .seconds(300)))

        // Changing policy to .never via SettingsViewModel clears deadlines reactively through dispatcher.
        settings.autoLockPolicy = .never
        #expect(coordinator.deadline(for: "acct-1") == nil)
        #expect(coordinator.deadline(for: "acct-2") == nil)
    }

    @Test("Polling mode enforces .onSystemIdle and wake sleep duration")
    func pollingModeSystemIdleAndWake() async throws {
        let mock = MockVaultCoreService()
        let account = Self.makeAccount(id: "acct-1", isUnlocked: true)
        await mock.setAccounts([account], activeID: account.id)

        let dispatcher = VaultEventDispatcher(core: mock)
        let session = AppSessionViewModel(core: mock, dispatcher: dispatcher)
        let settings = SettingsViewModel(
            core: mock,
            preferences: InMemoryPreferencesStore(),
            dispatcher: dispatcher
        )
        await session.start()
        defer { session.stop() }

        settings.autoLockPolicy = .onSystemIdle(2)
        settings.timeoutAction = .lock
        settings.lockOnSleepOrScreenLock = false

        @MainActor final class IdleBox { var value: TimeInterval = 30 }
        let idle = IdleBox()
        var beforeHookCount = 0
        let coordinator = SessionTimeoutCoordinator(
            sessionModel: session,
            settingsModel: settings,
            dispatcher: dispatcher,
            mode: .polling(interval: .seconds(60), systemIdleSeconds: { idle.value }),
            onBeforeTimeoutAction: { beforeHookCount += 1 }
        )
        coordinator.start()
        defer { coordinator.stop() }

        await coordinator.evaluateTimeout()
        #expect(session.phase.isUnlocked == true)
        #expect(beforeHookCount == 0)

        idle.value = 125
        await coordinator.evaluateTimeout()
        #expect(beforeHookCount == 1)
        if case .locked = session.phase {
            // Expected
        } else {
            Issue.record("Expected session to lock once systemIdleSeconds exceeded threshold")
        }
    }

    @Test("System events (.screenLock, .sleep, .resignActive) enforce effective action")
    func systemEventsEnforceEffectiveAction() async throws {
        let mock = MockVaultCoreService()
        let account = Self.makeAccount(id: "acct-1", isUnlocked: true)
        await mock.setAccounts([account], activeID: account.id)

        let dispatcher = VaultEventDispatcher(core: mock)
        let session = AppSessionViewModel(core: mock, dispatcher: dispatcher)
        let settings = SettingsViewModel(
            core: mock,
            preferences: InMemoryPreferencesStore(),
            dispatcher: dispatcher
        )
        await session.start()
        defer { session.stop() }

        settings.autoLockPolicy = .never
        settings.timeoutAction = .signOut
        settings.lockOnSleepOrScreenLock = true

        let coordinator = SessionTimeoutCoordinator(
            sessionModel: session,
            settingsModel: settings,
            dispatcher: dispatcher,
            mode: .deadlineSleep
        )
        coordinator.start()
        defer { coordinator.stop() }

        // .resignActive must not trigger when policy is .never.
        await coordinator.handleSystemEventNow(.resignActive)
        #expect(session.phase.isUnlocked == true)

        // .screenLock triggers `.lock` (not `.signOut`) via `lockOnSleepOrScreenLock`.
        await coordinator.handleSystemEventNow(.screenLock)
        if case .locked = session.phase {
            // Expected
        } else {
            Issue.record("Expected .screenLock with lockOnSleepOrScreenLock to lock instead of signOut")
        }
    }

    @Test("Deferred sign-out locks immediately while suspended and finishes sign-out on foreground return")
    func deferredSignOutCompletesOnForegroundReturn() async throws {
        let mock = MockVaultCoreService()
        let account = Self.makeAccount(id: "acct-1", isUnlocked: true)
        await mock.setAccounts([account], activeID: account.id)

        let dispatcher = VaultEventDispatcher(core: mock)
        let session = AppSessionViewModel(core: mock, dispatcher: dispatcher)
        let settings = SettingsViewModel(
            core: mock,
            preferences: InMemoryPreferencesStore(),
            dispatcher: dispatcher
        )
        await session.start()
        defer { session.stop() }

        settings.autoLockPolicy = .onScreenLock
        settings.timeoutAction = .signOut

        @MainActor final class BoolBox { var value = true }
        let suspended = BoolBox()
        var beforeHookCount = 0
        let coordinator = SessionTimeoutCoordinator(
            sessionModel: session,
            settingsModel: settings,
            dispatcher: dispatcher,
            mode: .deadlineSleep,
            onBeforeTimeoutAction: { beforeHookCount += 1 },
            onDeferredSignOutRequested: { _ in suspended.value }
        )
        coordinator.start()
        defer { coordinator.stop() }

        // Protected data unavailable while SQLCipher is suspended -> immediate lockAll + deferred signOut.
        await coordinator.handleDeviceProtectedDataUnavailable()
        #expect(beforeHookCount == 1)
        #expect(coordinator.hasPendingEnforcement == true)
        if case .locked = session.phase {
            // Expected
        } else {
            Issue.record("Expected immediate lockAll when sign-out is deferred")
        }

        // Foreground return after SQLCipher reopens -> executes deferred signOut even though phase is .locked.
        suspended.value = false
        await coordinator.evaluateOnForegroundReturn()
        #expect(beforeHookCount == 2)
        #expect(coordinator.hasPendingEnforcement == false)
        if case .signedOut = session.phase {
            // Expected
        } else {
            Issue.record("Expected deferred sign-out to complete on evaluateOnForegroundReturn")
        }
    }

    @Test("Background elapsed time expires unlocked session on foreground return")
    func backgroundElapsedTimeExpiresOnForegroundReturn() async throws {
        let mock = MockVaultCoreService()
        let account = Self.makeAccount(id: "acct-1", isUnlocked: true)
        await mock.setAccounts([account], activeID: account.id)

        let dispatcher = VaultEventDispatcher(core: mock)
        let session = AppSessionViewModel(core: mock, dispatcher: dispatcher)
        let settings = SettingsViewModel(
            core: mock,
            preferences: InMemoryPreferencesStore(),
            dispatcher: dispatcher
        )
        await session.start()
        defer { session.stop() }

        let t0 = ContinuousClock().now
        var now = t0
        settings.autoLockPolicy = .minutes(5)
        settings.timeoutAction = .lock

        let coordinator = SessionTimeoutCoordinator(
            sessionModel: session,
            settingsModel: settings,
            dispatcher: dispatcher,
            mode: .deadlineSleep,
            now: { now }
        )
        coordinator.start()
        defer { coordinator.stop() }

        await coordinator.handleEnterBackground(at: t0)
        // Return after 2 minutes -> still unlocked.
        now = t0.advanced(by: .seconds(120))
        await coordinator.evaluateOnForegroundReturn(at: now)
        #expect(session.phase.isUnlocked == true)

        // Enter background again and return after 6 minutes -> locked before shield lifts.
        await coordinator.handleEnterBackground(at: now)
        now = now.advanced(by: .seconds(360))
        await coordinator.evaluateOnForegroundReturn(at: now)
        if case .locked = session.phase {
            // Expected
        } else {
            Issue.record("Expected session to lock after exceeding background timeout")
        }
    }

    @Test("Deferred sign-out is preserved on transient sign-out failure and retries cleanly on next foreground return")
    func deferredSignOutPreservedOnTransientFailure() async throws {
        let mock = MockVaultCoreService()
        let account = Self.makeAccount(id: "acct-1", isUnlocked: true)
        await mock.setAccounts([account], activeID: account.id)

        final class AttemptBox: @unchecked Sendable {
            var attempts = 0
        }
        let attemptBox = AttemptBox()
        await mock.setSignOutHandler { accountID in
            attemptBox.attempts += 1
            if attemptBox.attempts == 1 {
                throw VaultCoreError.storage("Transient SQLCipher error")
            }
            await mock.setAccounts([], activeID: nil)
            await mock.emit(.signedOut(accountID: accountID))
        }

        let dispatcher = VaultEventDispatcher(core: mock)
        let session = AppSessionViewModel(core: mock, dispatcher: dispatcher)
        let settings = SettingsViewModel(
            core: mock,
            preferences: InMemoryPreferencesStore(),
            dispatcher: dispatcher
        )
        await session.start()
        defer { session.stop() }

        settings.autoLockPolicy = .onScreenLock
        settings.timeoutAction = .signOut

        @MainActor final class FlagBox { var value = true }
        let suspended = FlagBox()
        let coordinator = SessionTimeoutCoordinator(
            sessionModel: session,
            settingsModel: settings,
            dispatcher: dispatcher,
            mode: .deadlineSleep,
            onDeferredSignOutRequested: { _ in suspended.value }
        )
        coordinator.start()
        defer { coordinator.stop() }

        // Screen lock while suspended -> locks and queues deferred sign-out.
        await coordinator.handleDeviceProtectedDataUnavailable()
        #expect(coordinator.hasPendingEnforcement == true)

        // First foreground return: signOut fails transiently -> deferred sign-out MUST be retained and vault stays locked.
        suspended.value = false
        await coordinator.evaluateOnForegroundReturn()
        #expect(attemptBox.attempts == 1)
        #expect(coordinator.hasPendingEnforcement == true)
        #expect(session.phase.isUnlocked == false)

        // Second foreground return: signOut succeeds -> pending enforcement clears and session signs out.
        await coordinator.evaluateOnForegroundReturn()
        #expect(attemptBox.attempts == 2)
        #expect(coordinator.hasPendingEnforcement == false)
        if case .signedOut = session.phase {
            // Expected
        } else {
            Issue.record("Expected session to sign out on retry, got \(session.phase)")
        }
    }

    @Test("Deferred sign-out is not dropped when evaluateOnForegroundReturn races an in-flight timeout action")
    func deferredSignOutNotDroppedUnderConcurrentTimeoutAction() async throws {
        let mock = MockVaultCoreService()
        let account = Self.makeAccount(id: "acct-1", isUnlocked: true)
        await mock.setAccounts([account], activeID: account.id)
        await mock.setLockAllDelay(.milliseconds(80))

        let dispatcher = VaultEventDispatcher(core: mock)
        let session = AppSessionViewModel(core: mock, dispatcher: dispatcher)
        let settings = SettingsViewModel(
            core: mock,
            preferences: InMemoryPreferencesStore(),
            dispatcher: dispatcher
        )
        await session.start()
        defer { session.stop() }

        settings.autoLockPolicy = .onScreenLock
        settings.timeoutAction = .signOut

        @MainActor final class FlagBox { var value = true }
        let suspended = FlagBox()
        let coordinator = SessionTimeoutCoordinator(
            sessionModel: session,
            settingsModel: settings,
            dispatcher: dispatcher,
            mode: .deadlineSleep,
            onDeferredSignOutRequested: { _ in suspended.value }
        )
        coordinator.start()
        defer { coordinator.stop() }

        // Start deferred sign-out enforcement (which awaits lockAll for 80ms while holding isExecutingTimeoutAction).
        let bgTask = Task { @MainActor in
            await coordinator.handleDeviceProtectedDataUnavailable()
        }
        try await Task.sleep(for: .milliseconds(20))

        // Foreground return arrives concurrently while lockAll is still executing.
        suspended.value = false
        await coordinator.evaluateOnForegroundReturn()
        await bgTask.value

        #expect(coordinator.hasPendingEnforcement == false)
        if case .signedOut = session.phase {
            // Expected
        } else {
            Issue.record("Expected deferred sign-out to complete instead of being dropped, got \(session.phase)")
        }
    }
}
