import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

@MainActor
@Suite("HostSessionCoordinator Shared Lifecycle Tests")
struct HostSessionCoordinatorTests {
    private static func makeAccount(id: String = "acct-1", isUnlocked: Bool = true, lastSyncedAt: Date? = nil) -> AccountInfo {
        AccountInfo(
            id: id,
            email: "host@example.test",
            serverURL: "https://vault.example.test",
            kdfType: .argon2id,
            kdfIterations: 3,
            isActive: true,
            isUnlocked: isUnlocked,
            biometricEnabled: false,
            isKdfBelowRecommendation: false,
            lastSyncedAt: lastSyncedAt
        )
    }

    private actor StubSyncService: VaultSyncServicing {
        var handoffResult: Result<PendingAutoFillHandoffStatus, Error> = .success(PendingAutoFillHandoffStatus())

        func setHandoffStatus(_ status: PendingAutoFillHandoffStatus) {
            handoffResult = .success(status)
        }

        func setHandoffError(_ error: Error) {
            handoffResult = .failure(error)
        }

        func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome {
            SyncOutcome(skippedUnchanged: true)
        }

        func drainPasskeyHandoffs(accountID: String) async throws -> Int { 0 }

        func pendingAutoFillHandoffStatus(accountID: String) async throws -> PendingAutoFillHandoffStatus {
            try handoffResult.get()
        }

        func requiresFullRefresh(accountID: String) async throws -> Bool { false }
    }

    @Test("pendingAutoFillPromptMessage reflects locked, unlocked, quarantined, and indeterminate states")
    func pendingAutoFillPromptMessages() async throws {
        let mock = MockVaultCoreService()
        let syncStub = StubSyncService()
        let lockedAccount = Self.makeAccount(isUnlocked: false)
        await mock.setAccounts([lockedAccount], activeID: lockedAccount.id)

        let session = AppSessionViewModel(core: mock)
        let settings = SettingsViewModel(
            core: mock,
            defaults: UserDefaults(suiteName: "HostCoordPrompt-\(UUID().uuidString)")!
        )
        let sync = SyncStatusViewModel(core: syncStub)
        let coordinator = HostSessionCoordinator(sessionModel: session, settingsModel: settings, syncModel: sync)

        await session.start()
        #expect(coordinator.pendingAutoFillPromptMessage() == nil)

        // Pending events while locked -> prompt to open & unlock.
        await syncStub.setHandoffStatus(PendingAutoFillHandoffStatus(pendingEventCount: 2))
        _ = await coordinator.refreshPendingAutoFillStatus(for: lockedAccount.id, isAccountLocked: true)
        #expect(coordinator.pendingAutoFillSaveCount == 2)
        #expect(coordinator.pendingAutoFillPromptMessage(locale: Locale(identifier: "en")) == "Open and unlock to finish saving.")

        // Quarantined only -> needs attention.
        await syncStub.setHandoffStatus(PendingAutoFillHandoffStatus(pendingEventCount: 0, quarantinedEventCount: 1))
        _ = await coordinator.refreshPendingAutoFillStatus(for: lockedAccount.id, isAccountLocked: true)
        #expect(coordinator.pendingAutoFillPromptMessage(locale: Locale(identifier: "en")) == "Staged AutoFill data needs attention.")

        // Indeterminate error -> unable to verify.
        await syncStub.setHandoffError(VaultCoreError.storage("unavailable"))
        _ = await coordinator.refreshPendingAutoFillStatus(for: lockedAccount.id, isAccountLocked: true)
        #expect(coordinator.isAutoFillStatusIndeterminate == true)
        #expect(coordinator.pendingAutoFillPromptMessage(locale: Locale(identifier: "en")) == "Unable to verify staged AutoFill saves. Open and unlock to review.")
    }

    @Test("scheduleAutoSyncIfNeeded deduplicates per generation and drains before syncing")
    func autoSyncGenerationDeduplication() async throws {
        let mock = MockVaultCoreService()
        let unlockedAccount = Self.makeAccount(isUnlocked: true, lastSyncedAt: nil)
        await mock.setAccounts([unlockedAccount], activeID: unlockedAccount.id)
        await mock.setDrainedPasskeyCount(2)

        let session = AppSessionViewModel(core: mock)
        let settings = SettingsViewModel(
            core: mock,
            defaults: UserDefaults(suiteName: "HostCoordSync-\(UUID().uuidString)")!
        )
        let sync = SyncStatusViewModel(core: mock)
        let coordinator = HostSessionCoordinator(sessionModel: session, settingsModel: settings, syncModel: sync)
        await session.start()

        let generation = UUID()
        var completedCount = 0
        coordinator.scheduleAutoSyncIfNeeded(
            for: unlockedAccount,
            generation: generation,
            drainBeforeSync: true,
            drainAfterSync: false
        ) { _ in
            completedCount += 1
        }
        // Duplicate call with same generation must be ignored.
        coordinator.scheduleAutoSyncIfNeeded(
            for: unlockedAccount,
            generation: generation,
            drainBeforeSync: true,
            drainAfterSync: false
        ) { _ in
            completedCount += 1
        }

        try await Task.sleep(for: .milliseconds(60))
        #expect(completedCount == 1)
        #expect(sync.lastDrainedPasskeyCount == 2)
        #expect(sync.lastOutcome != nil)
    }

    @Test("shouldExpireUnlockedSession and enforceTimeoutAction honor policy and action")
    func timeoutEvaluationAndEnforcement() async throws {
        let mock = MockVaultCoreService()
        let unlockedAccount = Self.makeAccount(isUnlocked: true)
        await mock.setAccounts([unlockedAccount], activeID: unlockedAccount.id)

        let session = AppSessionViewModel(core: mock)
        let settings = SettingsViewModel(
            core: mock,
            defaults: UserDefaults(suiteName: "HostCoordTimeout-\(UUID().uuidString)")!
        )
        let sync = SyncStatusViewModel(core: mock)
        let coordinator = HostSessionCoordinator(sessionModel: session, settingsModel: settings, syncModel: sync)
        await session.start()

        let t0 = ContinuousClock.now
        settings.autoLockPolicy = .minutes(5)
        settings.timeoutAction = .lock
        settings.recordActivity(for: unlockedAccount.id, at: t0)

        #expect(coordinator.shouldExpireUnlockedSession(accountID: unlockedAccount.id, backgroundEnteredAt: t0, now: t0.advanced(by: .seconds(60))) == false)
        #expect(coordinator.shouldExpireUnlockedSession(accountID: unlockedAccount.id, backgroundEnteredAt: t0, now: t0.advanced(by: .seconds(301))) == true)

        var ranBeforeHook = false
        await coordinator.enforceTimeoutAction(for: unlockedAccount.id) {
            ranBeforeHook = true
        }
        #expect(ranBeforeHook == true)
        if case .locked = session.phase {
            // Expected
        } else {
            Issue.record("Expected session to lock after enforceTimeoutAction(.lock)")
        }

        #expect(AppLanguage.system.localeOverride == nil)
        #expect(AppLanguage.english.localeOverride == Locale(identifier: "en"))
        #expect(AppLanguage.simplifiedChinese.localeOverride == Locale(identifier: "zh-Hans"))
    }
}
