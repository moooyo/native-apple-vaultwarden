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

    @Test("ASCredentialIdentityPublisher and MultiAccountIdentityCoordinator only advance state when store is enabled and succeeds")
    func publisherOnlyAdvancesStateOnEnabledSuccess() async {
        let storeClient = MockASCredentialStoreClient(isEnabled: false)
        let publisher = ASCredentialIdentityPublisher(storeClient: storeClient)
        let coordinator = MultiAccountIdentityCoordinator(underlying: publisher)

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
        #expect(await coordinator.replaceAccount("acct-1", with: [id1]) == false)
        #expect(publisher.cachedPublishedIdentitiesForTesting.isEmpty)
        #expect(await coordinator.isStoreInitializedForTesting == false)
        #expect(await coordinator.trackedIdentitiesForTesting(accountID: "acct-1").isEmpty)

        // 2. Enabled store that throws: state still must not advance.
        await storeClient.setState(isEnabled: true, supportsIncremental: true, shouldThrow: true)
        #expect(await coordinator.replaceAccount("acct-1", with: [id1]) == false)
        #expect(publisher.cachedPublishedIdentitiesForTesting.isEmpty)
        #expect(await coordinator.isStoreInitializedForTesting == false)
        #expect(await coordinator.trackedIdentitiesForTesting(accountID: "acct-1").isEmpty)

        // 3. Enabled store succeeding: state advances and subsequent incremental failure leaves previous state intact.
        await storeClient.setState(isEnabled: true, supportsIncremental: true, shouldThrow: false)
        #expect(await coordinator.replaceAccount("acct-1", with: [id1]) == true)
        #expect(publisher.cachedPublishedIdentitiesForTesting == Set([id1]))
        #expect(await coordinator.isStoreInitializedForTesting == true)
        #expect(await coordinator.trackedIdentitiesForTesting(accountID: "acct-1") == Set([id1]))

        await storeClient.setState(isEnabled: true, supportsIncremental: true, shouldThrow: true)
        #expect(await coordinator.replaceAccount("acct-1", with: [id1, id2]) == false)
        #expect(publisher.cachedPublishedIdentitiesForTesting == Set([id1]))
        #expect(await coordinator.trackedIdentitiesForTesting(accountID: "acct-1") == Set([id1]))

        await storeClient.setState(isEnabled: true, supportsIncremental: true, shouldThrow: false)
        #expect(await coordinator.replaceAccount("acct-1", with: [id1, id2]) == true)
        #expect(publisher.cachedPublishedIdentitiesForTesting == Set([id1, id2]))
        #expect(await coordinator.trackedIdentitiesForTesting(accountID: "acct-1") == Set([id1, id2]))
    }
}
