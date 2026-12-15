import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

@Suite("VaultEventDispatcher & Reactive Graph Tests")
@MainActor
struct VaultEventDispatcherTests {
    private func waitUntil(
        timeout: Duration = .seconds(2),
        condition: @MainActor () -> Bool
    ) async -> Bool {
        let start = ContinuousClock().now
        while !condition() {
            if start.duration(to: ContinuousClock().now) >= timeout {
                return false
            }
            await Task.yield()
            try? await Task.sleep(for: .milliseconds(5))
        }
        return true
    }

    private func ephemeralDefaults() -> UserDefaults {
        let suite = "openvault.tests.dispatcher.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        return defaults
    }

    @Test("Single core.events() subscription is shared across all ViewModels")
    func singleCoreEventsSubscriptionSharedAcrossViewModels() async {
        let mock = MockVaultCoreService()
        let account = MockFixtures.account(id: "acct-1", isActive: true, isUnlocked: true)
        await mock.setAccounts([account], activeID: "acct-1")

        let dispatcher = VaultEventDispatcher(core: mock)
        let session = AppSessionViewModel(core: mock, dispatcher: dispatcher)
        let sync = SyncStatusViewModel(core: mock, dispatcher: dispatcher)
        let detail = ItemDetailViewModel(core: mock)
        let codes = CodesViewModel(core: mock)
        let sends = SendWorkspaceViewModel(core: mock)
        let settings = SettingsViewModel(core: mock, defaults: ephemeralDefaults(), dispatcher: dispatcher)
        let list = VaultListViewModel(core: mock, dispatcher: dispatcher)

        await session.start()
        sync.observe(accountID: "acct-1")
        detail.observe(accountID: "acct-1", via: dispatcher)
        codes.observe(accountID: "acct-1", via: dispatcher)
        sends.observe(accountID: "acct-1", via: dispatcher)

        // Calling dispatcher.start() again must remain idempotent.
        await dispatcher.start()

        #expect(await mock.activeSubscriberCount == 1)

        // Keep references alive through assertion.
        _ = (settings, list)
        detail.stopObserving()
        codes.stopObserving()
        sends.stopObserving()
        session.stop()
    }

    @Test(".vaultChanged + .syncCompleted burst coalesces into exactly one .vaultContentInvalidated")
    func vaultChangedAndSyncCompletedCoalesceIntoSingleInvalidation() async {
        let mock = MockVaultCoreService()
        let dispatcher = VaultEventDispatcher(core: mock)
        await dispatcher.start()
        defer { dispatcher.stop() }

        var invalidations: [(accountID: String, outcome: SyncOutcome?)] = []
        let subscription = dispatcher.subscribe(accountID: "acct-1") { event in
            if case .vaultContentInvalidated(let accountID, let outcome) = event {
                invalidations.append((accountID, outcome))
            }
        }
        defer { subscription.cancel() }

        let outcome = SyncOutcome(skippedUnchanged: false, syncedCiphers: 7, syncedFolders: 2)
        await mock.emitBurst([
            .vaultChanged(accountID: "acct-1"),
            .vaultChanged(accountID: "acct-1"),
            .syncCompleted(accountID: "acct-1", outcome: outcome),
        ])

        let received = await waitUntil { !invalidations.isEmpty }
        #expect(received)
        // Give any stray duplicate flush a chance to fire.
        try? await Task.sleep(for: .milliseconds(30))

        #expect(invalidations.count == 1)
        #expect(invalidations.first?.accountID == "acct-1")
        #expect(invalidations.first?.outcome == outcome)
    }

    @Test("Pending invalidation flush is cancelled immediately on .locked and .signedOut")
    func pendingFlushClearedOnLockAndSignOut() async {
        let mock = MockVaultCoreService()
        let dispatcher = VaultEventDispatcher(core: mock)
        await dispatcher.start()
        defer { dispatcher.stop() }

        var invalidations = 0
        var lockedSeen = false
        let subscription = dispatcher.subscribe(accountID: "acct-1") { event in
            switch event {
            case .vaultContentInvalidated:
                invalidations += 1
            case .session(.locked(let id)) where id == "acct-1":
                lockedSeen = true
            default:
                break
            }
        }
        defer { subscription.cancel() }

        await mock.emitBurst([
            .vaultChanged(accountID: "acct-1"),
            .locked(accountID: "acct-1"),
        ])

        let sawLock = await waitUntil { lockedSeen }
        #expect(sawLock)
        try? await Task.sleep(for: .milliseconds(30))
        #expect(invalidations == 0)
    }

    @Test("withMutationBatch coalesces N intermediate .vaultChanged events into 1 reload")
    func withMutationBatchCoalescesBulkEventsIntoSingleInvalidation() async throws {
        let mock = MockVaultCoreService()
        let dispatcher = VaultEventDispatcher(core: mock)
        await dispatcher.start()
        defer { dispatcher.stop() }

        var invalidationCount = 0
        let subscription = dispatcher.subscribe(accountID: "acct-1") { event in
            if case .vaultContentInvalidated = event {
                invalidationCount += 1
            }
        }
        defer { subscription.cancel() }

        await dispatcher.withMutationBatch(accountID: "acct-1") {
            for _ in 0..<8 {
                await mock.emit(.vaultChanged(accountID: "acct-1"))
                await Task.yield()
            }
            // No mid-batch invalidations may fire while inside the batch.
            #expect(invalidationCount == 0)
        }

        let flushed = await waitUntil { invalidationCount == 1 }
        #expect(flushed)
        try? await Task.sleep(for: .milliseconds(30))
        #expect(invalidationCount == 1)
    }

    @Test("ItemDetailViewModel silently refreshes on .vaultContentInvalidated, hides secrets on revision change, and clears on remote delete")
    func itemDetailSilentRefreshHidesSecretsOnRevisionChangeAndClearsOnDelete() async throws {
        let mock = MockVaultCoreService()
        let dispatcher = VaultEventDispatcher(core: mock)
        await dispatcher.start()
        defer { dispatcher.stop() }

        let rev1 = Date(timeIntervalSince1970: 1_700_000_000)
        let rev2 = Date(timeIntervalSince1970: 1_700_000_500)
        let cipherV1 = PlaintextCipher(
            id: "c-1",
            type: .login,
            name: "GitHub",
            login: PlaintextLogin(username: "alice", password: "secret-v1"),
            revisionDate: rev1
        )
        await mock.setCipherWithPassword(cipherV1, password: "secret-v1")

        let vm = ItemDetailViewModel(core: mock)
        vm.observe(accountID: "acct-1", via: dispatcher)
        defer { vm.stopObserving() }

        await vm.load(accountID: "acct-1", cipherID: "c-1")
        #expect(vm.cipher?.name == "GitHub")
        _ = try await vm.revealSecret(.password)
        #expect(vm.isRevealed(.password))
        #expect(vm.revealedValues[.password] == "secret-v1")

        // 1. Unrelated invalidation with same revisionDate keeps revealed secrets intact.
        await mock.emit(.vaultChanged(accountID: "acct-1"))
        try await Task.sleep(for: .milliseconds(40))
        #expect(vm.cipher?.name == "GitHub")
        #expect(vm.isRevealed(.password))
        #expect(vm.revealedValues[.password] == "secret-v1")

        // 2. Remote revision update refreshes detail silently and hides revealed secrets.
        let cipherV2 = PlaintextCipher(
            id: "c-1",
            type: .login,
            name: "GitHub Enterprise",
            login: PlaintextLogin(username: "alice-updated", password: "secret-v2"),
            revisionDate: rev2
        )
        await mock.setCipherWithPassword(cipherV2, password: "secret-v2")
        await mock.emit(.vaultChanged(accountID: "acct-1"))

        let refreshed = await waitUntil { vm.cipher?.name == "GitHub Enterprise" }
        #expect(refreshed)
        #expect(vm.cipher?.login?.username == "alice-updated")
        #expect(!vm.isRevealed(.password))
        #expect(vm.revealedValues.isEmpty)

        // 3. Remote deletion clears the open detail pane.
        await mock.removeCipher(id: "c-1")
        await mock.emit(.vaultChanged(accountID: "acct-1"))

        let cleared = await waitUntil { vm.cipher == nil && vm.cipherID == nil }
        #expect(cleared)
    }

    @Test("SendWorkspaceViewModel ignores local cipher invalidations and refreshes on .sendsInvalidated and remote sync")
    func sendWorkspaceFiltersLocalCipherInvalidationsAndRefreshesOnSendsAndRemoteSync() async throws {
        let mock = MockVaultCoreService()
        let dispatcher = VaultEventDispatcher(core: mock)
        await dispatcher.start()
        defer { dispatcher.stop() }

        let send1 = PlaintextSend(
            id: "s-1",
            accessID: "a-1",
            type: .text,
            name: "Initial Send",
            text: "hello",
            revisionDate: Date(timeIntervalSince1970: 1_700_000_000),
            deletionDate: Date(timeIntervalSince1970: 1_800_000_000)
        )
        await mock.setSends([send1])

        let vm = SendWorkspaceViewModel(core: mock)
        vm.observe(accountID: "acct-1", via: dispatcher)
        defer { vm.stopObserving() }

        await vm.load(accountID: "acct-1")
        let initialCalls = await mock.listSendsCallCount
        #expect(initialCalls == 1)
        #expect(vm.sends.map(\.name) == ["Initial Send"])

        // 1. Local cipher write (.vaultChanged -> .vaultContentInvalidated(syncOutcome: nil)) MUST NOT call listSends.
        await mock.emit(.vaultChanged(accountID: "acct-1"))
        try await Task.sleep(for: .milliseconds(40))
        #expect(await mock.listSendsCallCount == initialCalls)

        // 2. Single-cipher incremental push MUST NOT call listSends.
        await mock.emit(.syncCompleted(
            accountID: "acct-1",
            outcome: SyncOutcome(skippedUnchanged: false, syncedCiphers: 1, isIncremental: true)
        ))
        try await Task.sleep(for: .milliseconds(40))
        #expect(await mock.listSendsCallCount == initialCalls)

        // 3. Send write (.sendsChanged -> .sendsInvalidated) MUST refresh Sends.
        let send2 = PlaintextSend(
            id: "s-2",
            accessID: "a-2",
            type: .text,
            name: "Created Send",
            text: "world",
            revisionDate: Date(timeIntervalSince1970: 1_700_000_100),
            deletionDate: Date(timeIntervalSince1970: 1_800_000_000)
        )
        await mock.setSends([send1, send2])
        await mock.emit(.sendsChanged(accountID: "acct-1"))

        let refreshedFromSends = await waitUntil { vm.sends.count == 2 }
        #expect(refreshedFromSends)
        #expect(await mock.listSendsCallCount == initialCalls + 1)

        // 4. Remote sync (.syncCompleted -> .vaultContentInvalidated(syncOutcome: .some)) MUST refresh Sends.
        let send3 = PlaintextSend(
            id: "s-3",
            accessID: "a-3",
            type: .text,
            name: "Synced Send",
            text: "remote",
            revisionDate: Date(timeIntervalSince1970: 1_700_000_200),
            deletionDate: Date(timeIntervalSince1970: 1_800_000_000)
        )
        await mock.setSends([send1, send2, send3])
        await mock.emit(.syncCompleted(
            accountID: "acct-1",
            outcome: SyncOutcome(skippedUnchanged: false, syncedCiphers: 3, syncedFolders: 1)
        ))

        let refreshedFromSync = await waitUntil { vm.sends.count == 3 }
        #expect(refreshedFromSync)
        #expect(await mock.listSendsCallCount == initialCalls + 2)
    }

    @Test("RAII VaultEventSubscription unregisters automatically on deinit")
    func subscriptionUnregistersOnDeinit() async {
        let mock = MockVaultCoreService()
        let dispatcher = VaultEventDispatcher(core: mock)

        var receivedCount = 0
        var subscription: VaultEventSubscription? = dispatcher.subscribe { _ in
            receivedCount += 1
        }
        #expect(dispatcher.subscriberCount == 1)

        dispatcher.publish(.autoLockPolicyChanged(.minutes(5)))
        #expect(receivedCount == 1)

        // Release the token without calling cancel() explicitly -> deinit must unregister.
        subscription = nil
        _ = subscription
        #expect(dispatcher.subscriberCount == 0)

        dispatcher.publish(.autoLockPolicyChanged(.minutes(15)))
        #expect(receivedCount == 1)
    }

    @Test("SettingsViewModel publishes .autoLockPolicyChanged through VaultEventDispatcher")
    func settingsPublishesAutoLockPolicyChanged() {
        let mock = MockVaultCoreService()
        let dispatcher = VaultEventDispatcher(core: mock)
        let settings = SettingsViewModel(core: mock, defaults: ephemeralDefaults(), dispatcher: dispatcher)

        var observedPolicies: [AutoLockPolicy] = []
        let subscription = dispatcher.subscribe { event in
            if case .autoLockPolicyChanged(let policy) = event {
                observedPolicies.append(policy)
            }
        }
        defer { subscription.cancel() }

        settings.autoLockPolicy = .minutes(5)
        settings.autoLockPolicy = .minutes(5) // no-op
        settings.autoLockPolicy = .immediately

        #expect(observedPolicies == [.minutes(5), .immediately])
    }

    @Test("VaultEventDispatcher preserves non-incremental SyncOutcome and sticky accountKeyChanged when coalescing")
    func dispatcherMergesCoalescedSyncOutcomes() async {
        let mock = MockVaultCoreService()
        let dispatcher = VaultEventDispatcher(core: mock)
        await dispatcher.start()
        defer { dispatcher.stop() }

        var invalidatedOutcomes: [SyncOutcome?] = []
        let sub = dispatcher.subscribe(accountID: "acct-1") { event in
            if case .vaultContentInvalidated(_, let outcome) = event {
                invalidatedOutcomes.append(outcome)
            }
        }
        defer { sub.cancel() }

        // Emit a full sync with accountKeyChanged=true followed immediately by an incremental sync.
        let fullOutcome = SyncOutcome(
            skippedUnchanged: false,
            syncedCiphers: 10,
            deletedCiphers: 2,
            syncedFolders: 3,
            accountKeyChanged: true,
            revisionDate: "2026-01-01T00:00:00Z",
            isIncremental: false
        )
        let incrementalOutcome = SyncOutcome(
            skippedUnchanged: false,
            syncedCiphers: 1,
            accountKeyChanged: false,
            revisionDate: "2026-01-01T00:00:05Z",
            isIncremental: true
        )
        await mock.emitBurst([
            .syncCompleted(accountID: "acct-1", outcome: fullOutcome),
            .syncCompleted(accountID: "acct-1", outcome: incrementalOutcome),
        ])

        let received = await waitUntil { invalidatedOutcomes.count == 1 }
        #expect(received)
        let merged = invalidatedOutcomes.first ?? nil
        #expect(merged?.isIncremental == false)
        #expect(merged?.accountKeyChanged == true)
        #expect(merged?.syncedCiphers == 11)
        #expect(merged?.deletedCiphers == 2)
        #expect(merged?.revisionDate == "2026-01-01T00:00:05Z")
    }

    @Test("VaultEventDispatcher clears streamTask when underlying stream finishes naturally so start() can re-subscribe")
    func dispatcherRestartsAfterNaturalStreamCompletion() async {
        final class StreamCounter: @unchecked Sendable {
            var count = 0
        }
        let counter = StreamCounter()
        let dispatcher = VaultEventDispatcher {
            counter.count += 1
            let current = counter.count
            return AsyncStream { continuation in
                continuation.yield(.vaultChanged(accountID: "acct-\(current)"))
                continuation.finish()
            }
        }

        var seenAccounts: [String] = []
        let sub = dispatcher.subscribe { event in
            if case .session(.vaultChanged(let acct)) = event {
                seenAccounts.append(acct)
            }
        }
        defer { sub.cancel() }

        await dispatcher.start()
        let firstDone = await waitUntil { seenAccounts == ["acct-1"] }
        #expect(firstDone)

        // Wait a beat for the stream loop to finish and clear streamTask, then call start() again.
        try? await Task.sleep(for: .milliseconds(30))
        await dispatcher.start()
        let secondDone = await waitUntil { seenAccounts == ["acct-1", "acct-2"] }
        #expect(secondDone)
        #expect(counter.count == 2)
        dispatcher.stop()
    }
}

private extension MockVaultCoreService {
    func setCipherWithPassword(_ cipher: PlaintextCipher, password: String) {
        setCipher(cipher)
        if let id = cipher.id {
            secretsByKey["\(id)|\(SecretFieldKind.password)"] = password
        }
    }

    func removeCipher(id: String) {
        ciphersByID.removeValue(forKey: id)
    }
}
