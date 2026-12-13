import Foundation
import Testing
import VaultCoreAPI
import VaultProtocol
import VaultViewModels

@Suite("Phase 0 Lifecycle Tests")
@MainActor
struct Phase0LifecycleTests {
    private func ephemeralDefaults() -> UserDefaults {
        let suite = "openvault.tests.phase0.lifecycle.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        return defaults
    }

    private func waitUntil(
        timeoutNanoseconds: UInt64 = 2_000_000_000,
        condition: @MainActor () -> Bool
    ) async -> Bool {
        let start = ContinuousClock().now
        while !condition() {
            if start.duration(to: ContinuousClock().now) >= .nanoseconds(Int64(timeoutNanoseconds)) {
                return false
            }
            await Task.yield()
            try? await Task.sleep(for: .milliseconds(5))
        }
        return true
    }

    @Test("SettingsViewModel.shouldLock(for: .screenLock) respects lockOnSleepOrScreenLock even when timeout is .never")
    func shouldLockRespectsLockOnSleepOrScreenLockWithNeverTimeout() {
        let mock = MockVaultCoreService()
        let settings = SettingsViewModel(core: mock, defaults: ephemeralDefaults())

        settings.autoLockPolicy = .never
        settings.lockOnSleepOrScreenLock = true

        #expect(settings.shouldTriggerTimeout(for: .screenLock) == false)
        #expect(settings.shouldLock(for: .screenLock) == true)
        #expect(settings.shouldLock(for: .sleep) == true)

        settings.lockOnSleepOrScreenLock = false
        #expect(settings.shouldLock(for: .screenLock) == false)
        #expect(settings.shouldLock(for: .sleep) == false)

        settings.autoLockPolicy = .onScreenLock
        #expect(settings.shouldLock(for: .screenLock) == true)
        #expect(settings.shouldLock(for: .sleep) == false)
    }

    @Test("AppSessionViewModel unlocked metadata refresh keeps same account.id without rotating generation, and lockAll avoids extra accounts() RPCs")
    func unlockedMetadataRefreshAndLockAllRPCBoundary() async {
        let mock = MockVaultCoreService()
        let initialAccount = MockFixtures.account(
            id: "acct-1",
            email: "alice@example.com",
            isActive: true,
            isUnlocked: true,
            biometricEnabled: true
        )
        await mock.setAccounts([initialAccount], activeID: initialAccount.id)

        let session = AppSessionViewModel(core: mock)
        await session.start()
        defer { session.stop() }

        guard case .unlocked(let beforeSync) = session.phase else {
            Issue.record("Expected initial phase to be .unlocked")
            return
        }
        #expect(beforeSync.id == "acct-1")
        #expect(beforeSync.lastSyncedAt == nil)

        let generationBeforeSync = session.contentGeneration
        let syncedAt = Date(timeIntervalSince1970: 1_735_000_000)
        let refreshedAccount = AccountInfo(
            id: initialAccount.id,
            email: initialAccount.email,
            serverURL: initialAccount.serverURL,
            kdfType: initialAccount.kdfType,
            kdfIterations: initialAccount.kdfIterations,
            kdfMemory: initialAccount.kdfMemory,
            kdfParallelism: initialAccount.kdfParallelism,
            isActive: true,
            isUnlocked: true,
            biometricEnabled: initialAccount.biometricEnabled,
            isKdfBelowRecommendation: initialAccount.isKdfBelowRecommendation,
            lastSyncedAt: syncedAt
        )
        await mock.setAccounts([refreshedAccount], activeID: refreshedAccount.id)
        await mock.emit(
            .syncCompleted(
                accountID: refreshedAccount.id,
                outcome: SyncOutcome(syncedCiphers: 2, syncedFolders: 1)
            )
        )

        let updatedAfterSync = await waitUntil {
            if case .unlocked(let current) = session.phase {
                return current.lastSyncedAt == syncedAt
            }
            return false
        }
        #expect(updatedAfterSync)

        if case .unlocked(let afterSync) = session.phase {
            #expect(afterSync.id == beforeSync.id)
            #expect(afterSync.lastSyncedAt == syncedAt)
        } else {
            Issue.record("Expected phase to remain .unlocked after sync metadata refresh")
        }
        #expect(session.contentGeneration == generationBeforeSync)

        let accountsCallsBeforeLock = await mock.accountsCallCount
        let generationBeforeLock = session.contentGeneration

        await session.lockAll()

        if case .locked(let lockedAccount) = session.phase {
            #expect(lockedAccount.id == "acct-1")
            #expect(lockedAccount.isUnlocked == false)
        } else {
            Issue.record("Expected phase to transition to .locked after lockAll()")
        }
        #expect(session.contentGeneration != generationBeforeLock)
        #expect(await mock.accountsCallCount == accountsCallsBeforeLock)
    }
}
