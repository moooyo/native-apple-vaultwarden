import Foundation
import Testing
import VaultPrimitives
import VaultAutoFillEngine
@testable import VaultCore

@Suite("Phase 0 Identity Publishing Fixes Regression Tests")
struct Phase0SyncFixesTests {
    private actor MockASCredentialStoreClient: ASCredentialStoreClient {
        struct StoreError: Error {}

        var isEnabled: Bool
        var supportsIncremental: Bool
        var shouldThrow: Bool
        private(set) var replaceCalls = 0
        private(set) var saveCalls = 0
        private(set) var removeCalls = 0
        private(set) var removeAllCalls = 0

        init(
            isEnabled: Bool = true,
            supportsIncremental: Bool = true,
            shouldThrow: Bool = false
        ) {
            self.isEnabled = isEnabled
            self.supportsIncremental = supportsIncremental
            self.shouldThrow = shouldThrow
        }

        func setState(isEnabled: Bool, supportsIncremental: Bool = true, shouldThrow: Bool = false) {
            self.isEnabled = isEnabled
            self.supportsIncremental = supportsIncremental
            self.shouldThrow = shouldThrow
        }

        func state() async -> ASCredentialStoreState {
            ASCredentialStoreState(
                isEnabled: isEnabled,
                supportsIncrementalUpdates: supportsIncremental
            )
        }

        func replaceCredentialIdentities(_ identities: [PublishedCredentialIdentity]) async throws -> Int {
            replaceCalls += 1
            if shouldThrow { throw StoreError() }
            return identities.count
        }

        func saveCredentialIdentities(_ identities: [PublishedCredentialIdentity]) async throws -> Int {
            saveCalls += 1
            if shouldThrow { throw StoreError() }
            return identities.count
        }

        func removeCredentialIdentities(_ identities: [PublishedCredentialIdentity]) async throws -> Int {
            removeCalls += 1
            if shouldThrow { throw StoreError() }
            return identities.count
        }

        func removeAllCredentialIdentities() async throws {
            removeAllCalls += 1
            if shouldThrow { throw StoreError() }
        }
    }

    @Test("Cold-launch MultiAccountIdentityCoordinator.applyAccountIncremental never wipes OS store with replaceAll")
    func coldLaunchIncrementalDoesNotCallReplaceAll() async {
        let spy = FakeCredentialIdentityPublisher()
        let preexisting = PublishedCredentialIdentity(
            recordIdentifier: "rec-existing",
            kind: .password,
            serviceIdentifier: "existing.example",
            user: "existing-user"
        )
        let oldEdited = PublishedCredentialIdentity(
            recordIdentifier: "rec-old",
            kind: .password,
            serviceIdentifier: "edited.example",
            user: "old-user"
        )
        let newEdited = PublishedCredentialIdentity(
            recordIdentifier: "rec-new",
            kind: .password,
            serviceIdentifier: "edited.example",
            user: "new-user"
        )

        // Simulate OS AutoFill store already populated from a prior app launch.
        await spy.replaceAll([preexisting, oldEdited])
        await spy.resetEvents()

        let coordinator = MultiAccountIdentityCoordinator(underlying: spy)
        let pubA = coordinator.publisher(for: "acct-a")

        // Cold-launch incremental edit before first full sync must use applyIncremental, NOT replaceAll.
        await pubA.applyIncremental(add: [newEdited], remove: [oldEdited])

        let events = await spy.events
        #expect(events.count == 1)
        if case .applyIncremental(let added, let removed) = events[0] {
            #expect(added == [newEdited])
            #expect(removed == [oldEdited])
        } else {
            Issue.record("Expected applyIncremental on cold launch, got: \(events[0])")
        }

        // Preexisting OS identity must remain intact and store must still await full sync initialization.
        #expect(await spy.currentStore == Set([preexisting, newEdited]))
        #expect(await coordinator.isStoreInitializedForTesting == false)

        // Subsequent first full sync reconciles via replaceAll and marks store initialized.
        await spy.resetEvents()
        await pubA.replaceAll([preexisting, newEdited])
        let fullEvents = await spy.events
        #expect(fullEvents.count == 1)
        if case .replaceAll(let published) = fullEvents[0] {
            #expect(Set(published) == Set([preexisting, newEdited]))
        } else {
            Issue.record("Expected first full sync to call replaceAll, got: \(fullEvents[0])")
        }
        #expect(await coordinator.isStoreInitializedForTesting == true)
    }

    @Test("ASCredentialIdentityPublisher and MultiAccountIdentityCoordinator only advance state when store is enabled and succeeds")
    func publisherOnlyAdvancesStateOnEnabledSuccess() async {
        let storeClient = MockASCredentialStoreClient(isEnabled: false)
        let publisher = ASCredentialIdentityPublisher(storeClient: storeClient)
        let coordinator = MultiAccountIdentityCoordinator(underlying: publisher)
        let scoped = coordinator.publisher(for: "acct-1")

        let id1 = PublishedCredentialIdentity(
            recordIdentifier: "rec-1",
            kind: .password,
            serviceIdentifier: "one.example",
            user: "alice"
        )
        let id2 = PublishedCredentialIdentity(
            recordIdentifier: "rec-2",
            kind: .password,
            serviceIdentifier: "two.example",
            user: "bob"
        )

        // 1. Disabled store: neither publisher cache nor coordinator state may advance.
        #expect(await scoped.replaceAllReturningSuccess([id1]) == false)
        #expect(publisher.cachedPublishedIdentitiesForTesting.isEmpty)
        #expect(await coordinator.isStoreInitializedForTesting == false)
        #expect(await coordinator.trackedIdentitiesForTesting(accountID: "acct-1").isEmpty)

        // 2. Enabled store that throws: state still must not advance.
        await storeClient.setState(isEnabled: true, supportsIncremental: true, shouldThrow: true)
        #expect(await scoped.replaceAllReturningSuccess([id1]) == false)
        #expect(publisher.cachedPublishedIdentitiesForTesting.isEmpty)
        #expect(await coordinator.isStoreInitializedForTesting == false)
        #expect(await coordinator.trackedIdentitiesForTesting(accountID: "acct-1").isEmpty)

        // 3. Enabled store succeeding: state advances and subsequent incremental failure leaves previous state intact.
        await storeClient.setState(isEnabled: true, supportsIncremental: true, shouldThrow: false)
        #expect(await scoped.replaceAllReturningSuccess([id1]) == true)
        #expect(publisher.cachedPublishedIdentitiesForTesting == Set([id1]))
        #expect(await coordinator.isStoreInitializedForTesting == true)
        #expect(await coordinator.trackedIdentitiesForTesting(accountID: "acct-1") == Set([id1]))

        await storeClient.setState(isEnabled: true, supportsIncremental: true, shouldThrow: true)
        #expect(await scoped.applyIncrementalReturningSuccess(add: [id2], remove: []) == false)
        #expect(publisher.cachedPublishedIdentitiesForTesting == Set([id1]))
        #expect(await coordinator.trackedIdentitiesForTesting(accountID: "acct-1") == Set([id1]))

        await storeClient.setState(isEnabled: true, supportsIncremental: true, shouldThrow: false)
        #expect(await scoped.applyIncrementalReturningSuccess(add: [id2], remove: []) == true)
        #expect(publisher.cachedPublishedIdentitiesForTesting == Set([id1, id2]))
        #expect(await coordinator.trackedIdentitiesForTesting(accountID: "acct-1") == Set([id1, id2]))
    }
}
