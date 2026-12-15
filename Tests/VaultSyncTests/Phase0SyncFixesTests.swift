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
        private(set) var lastReplaced: [PublishedCredentialIdentity] = []
        private(set) var lastSaved: [PublishedCredentialIdentity] = []
        private(set) var lastRemoved: [PublishedCredentialIdentity] = []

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
            lastReplaced = identities
            return identities.count
        }

        func saveCredentialIdentities(_ identities: [PublishedCredentialIdentity]) async throws -> Int {
            saveCalls += 1
            if shouldThrow { throw StoreError() }
            lastSaved = identities
            return identities.count
        }

        func removeCredentialIdentities(_ identities: [PublishedCredentialIdentity]) async throws -> Int {
            removeCalls += 1
            if shouldThrow { throw StoreError() }
            lastRemoved = identities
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

    @Test("ASCredentialIdentityPublisher filters unconvertible passkeys and succeeds for all valid identities")
    func publisherFiltersUnconvertiblePasskeysInReplaceAndIncremental() async {
        let storeClient = MockASCredentialStoreClient(isEnabled: true, supportsIncremental: true)
        let publisher = ASCredentialIdentityPublisher(storeClient: storeClient)

        let validPassword = PublishedCredentialIdentity(
            recordIdentifier: "rec-pw-1",
            kind: .password,
            serviceIdentifier: "example.com",
            user: "alice"
        )
        let validPasskey = PublishedCredentialIdentity(
            recordIdentifier: "rec-pk-valid",
            kind: .passkey,
            serviceIdentifier: "example.com",
            user: "alice",
            rpID: "example.com",
            credentialID: Data([0x01, 0x02, 0x03]),
            userHandle: Data([0xAA, 0xBB])
        )
        let emptyRPIDPasskey = PublishedCredentialIdentity(
            recordIdentifier: "rec-pk-empty-rp",
            kind: .passkey,
            serviceIdentifier: "example.com",
            user: "alice",
            rpID: "",
            credentialID: Data([0x04, 0x05]),
            userHandle: Data([0xCC])
        )
        let emptyCredIDPasskey = PublishedCredentialIdentity(
            recordIdentifier: "rec-pk-empty-cred",
            kind: .passkey,
            serviceIdentifier: "example.com",
            user: "alice",
            rpID: "example.com",
            credentialID: Data(),
            userHandle: Data([0xDD])
        )
        let nilUserHandlePasskey = PublishedCredentialIdentity(
            recordIdentifier: "rec-pk-nil-handle",
            kind: .passkey,
            serviceIdentifier: "example.com",
            user: "alice",
            rpID: "example.com",
            credentialID: Data([0x06]),
            userHandle: nil
        )

        // 1. replaceAllReturningSuccess drops unconvertible passkeys and publishes valid identities.
        let replaced = await publisher.replaceAllReturningSuccess([
            validPassword,
            emptyRPIDPasskey,
            validPasskey,
            emptyCredIDPasskey,
            nilUserHandlePasskey,
        ])
        #expect(replaced == true)
        #expect(await storeClient.lastReplaced == [validPassword, validPasskey])
        #expect(publisher.cachedPublishedIdentitiesForTesting == Set([validPassword, validPasskey]))

        // 2. applyIncrementalReturningSuccess filters unconvertible add/remove entries and succeeds.
        let addedOTP = PublishedCredentialIdentity(
            recordIdentifier: "rec-otp-1",
            kind: .oneTimeCode,
            serviceIdentifier: "example.com",
            user: "alice-totp"
        )
        let incrementalOK = await publisher.applyIncrementalReturningSuccess(
            add: [addedOTP, emptyRPIDPasskey],
            remove: [validPassword, emptyCredIDPasskey]
        )
        #expect(incrementalOK == true)
        #expect(await storeClient.lastSaved == [addedOTP])
        #expect(await storeClient.lastRemoved == [validPassword])
        #expect(publisher.cachedPublishedIdentitiesForTesting == Set([validPasskey, addedOTP]))

        // 3. applyIncrementalReturningSuccess with only unconvertible entries returns true without touching the store.
        let saveBefore = await storeClient.saveCalls
        let removeBefore = await storeClient.removeCalls
        let noopOK = await publisher.applyIncrementalReturningSuccess(
            add: [emptyRPIDPasskey],
            remove: [emptyCredIDPasskey]
        )
        #expect(noopOK == true)
        #expect(await storeClient.saveCalls == saveBefore)
        #expect(await storeClient.removeCalls == removeBefore)

        // 4. Fallback path when supportsIncrementalUpdates == false also filters unconvertible entries.
        await storeClient.setState(isEnabled: true, supportsIncremental: false, shouldThrow: false)
        let fallbackOK = await publisher.applyIncrementalReturningSuccess(
            add: [validPassword, nilUserHandlePasskey],
            remove: [emptyRPIDPasskey]
        )
        #expect(fallbackOK == true)
        #expect(Set(await storeClient.lastReplaced) == Set([validPasskey, addedOTP, validPassword]))
        #expect(publisher.cachedPublishedIdentitiesForTesting == Set([validPasskey, addedOTP, validPassword]))
    }
}
