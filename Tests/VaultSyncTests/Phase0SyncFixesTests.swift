import Foundation
import Testing
import VaultCrypto
import VaultKeyring
import VaultNetwork
import VaultProtocol
import VaultStorage
@testable import VaultSync

@Suite("Phase 0 Sync & Identity Fixes Regression Tests")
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

    @Test("3-way merge CAS failure retries non-conflicting concurrent local edit without overwriting remote")
    func threeWayMergeCASFailureRetriesNonConflictingEdit() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let t0 = Date(timeIntervalSince1970: 1_767_225_600)
        let t1 = t0.addingTimeInterval(60)
        let t2 = t1.addingTimeInterval(60)
        let t0ISO = BitwardenJSON.formatISO8601Date(t0)

        let basePlaintext = PlaintextCipher(
            id: "c-cas-retry",
            type: .login,
            name: "Example",
            notes: "base note",
            favorite: false,
            login: PlaintextLogin(
                username: "alice",
                password: "base-password",
                uris: [PlaintextUri(uri: "https://example.com", match: .domain)]
            )
        )
        let baseEnc = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: basePlaintext
        )
        let baseResponse = CipherResponse(
            id: "c-cas-retry",
            type: .login,
            name: baseEnc.encName,
            notes: baseEnc.encNotes,
            favorite: false,
            reprompt: 0,
            login: baseEnc.payload.login,
            key: baseEnc.encCipherKey,
            revisionDate: t0,
            creationDate: t0
        )
        let basePayloadJSON = try OutboxCipherPayload(
            type: .login,
            name: baseEnc.encName,
            notes: baseEnc.encNotes,
            favorite: false,
            reprompt: 0,
            key: baseEnc.encCipherKey,
            payload: baseEnc.payload
        ).encodedJSON()

        await harness.api.setRevisionDateHandler { _, _ in
            RevisionDateResponse(milliseconds: Int64(t0.timeIntervalSince1970 * 1000))
        }
        await harness.api.setSyncHandler { accountID, _, _ in
            SyncResponse(
                profile: ProfileResponse(id: accountID, email: "alice@example.com", key: harness.protectedUserKey),
                ciphers: [baseResponse]
            )
        }
        _ = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease)

        // Offline local edit 1: changes notes.
        var localEdit1 = basePlaintext
        localEdit1.notes = "offline note 1"
        let enc1 = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: localEdit1,
            existingEncCipherKey: baseResponse.key
        )
        let payload1JSON = try OutboxCipherPayload(
            type: .login,
            name: enc1.encName,
            notes: enc1.encNotes,
            favorite: false,
            reprompt: 0,
            key: enc1.encCipherKey,
            payload: enc1.payload
        ).encodedJSON()

        try await harness.database.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .update,
                entityType: .cipher,
                entityID: "c-cas-retry",
                payloadJSON: payload1JSON,
                lastKnownRevisionDate: t0ISO,
                basePayloadJSON: basePayloadJSON
            )
        )

        // Concurrent non-conflicting local edit 2 (injected right before CAS commit): sets favorite = true.
        var localEdit2 = localEdit1
        localEdit2.favorite = true
        let enc2 = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: localEdit2,
            existingEncCipherKey: baseResponse.key
        )
        let payload2JSON = try OutboxCipherPayload(
            type: .login,
            name: enc2.encName,
            notes: enc2.encNotes,
            favorite: true,
            reprompt: 0,
            key: enc2.encCipherKey,
            payload: enc2.payload
        ).encodedJSON()

        // Remote device rotated password at t1.
        var remotePlaintext = basePlaintext
        remotePlaintext.login?.password = "remote-rotated-password"
        let remoteEnc = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: remotePlaintext,
            existingEncCipherKey: baseResponse.key
        )
        let remoteResponse = CipherResponse(
            id: "c-cas-retry",
            type: .login,
            name: remoteEnc.encName,
            notes: remoteEnc.encNotes,
            favorite: false,
            reprompt: 0,
            login: remoteEnc.payload.login,
            key: remoteEnc.encCipherKey,
            revisionDate: t1,
            creationDate: t0
        )

        actor OneShotInjector {
            var didInject = false
            func takeShot() -> Bool {
                if didInject { return false }
                didInject = true
                return true
            }
        }
        let injector = OneShotInjector()
        await harness.engine.setBeforeApplyThreeWayMergeHookForTesting { _ in
            guard await injector.takeShot() else { return }
            try? await harness.database.enqueueAndCoalesceOutbox(
                OutboxDraft(
                    accountID: harness.accountID,
                    opType: .update,
                    entityType: .cipher,
                    entityID: "c-cas-retry",
                    payloadJSON: payload2JSON,
                    lastKnownRevisionDate: t0ISO,
                    basePayloadJSON: basePayloadJSON
                )
            )
        }

        await harness.api.setRevisionDateHandler { _, _ in
            RevisionDateResponse(milliseconds: Int64(t1.timeIntervalSince1970 * 1000))
        }
        await harness.api.setSyncHandler { accountID, _, _ in
            SyncResponse(
                profile: ProfileResponse(id: accountID, email: "alice@example.com", key: harness.protectedUserKey),
                ciphers: [remoteResponse]
            )
        }
        await harness.api.setUpdateCipherHandler { id, request, _, _ in
            CipherResponse(
                id: id,
                organizationId: request.organizationId,
                folderId: request.folderId,
                type: request.type,
                name: request.name,
                notes: request.notes,
                favorite: request.favorite,
                reprompt: request.reprompt,
                login: request.login,
                key: request.key,
                revisionDate: t2,
                creationDate: t0
            )
        }

        let outcome = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease)
        #expect(outcome.mergedConflicts == 1)
        #expect(outcome.flushedOutboxOperations == 1)

        let stored = try #require(try await harness.database.cipher(id: "c-cas-retry", accountID: harness.accountID))
        let decrypted = try await harness.keyring.decryptDetail(
            accountID: harness.accountID,
            record: CipherRecordInput(
                id: stored.id,
                accountID: stored.accountID,
                type: .login,
                folderID: stored.folderID,
                organizationID: stored.organizationID,
                favorite: stored.favorite,
                reprompt: stored.reprompt,
                edit: stored.edit,
                viewPassword: stored.viewPassword,
                revisionDate: t2,
                creationDate: t0,
                deletedDate: nil,
                archivedDate: nil,
                encName: try EncString(parsing: try #require(stored.encName)),
                encNotes: try stored.encNotes.map { try EncString(parsing: $0) },
                encBlob: stored.encBlob,
                encCipherKey: try stored.encCipherKey.map { try EncString(parsing: $0) }
            )
        )
        #expect(decrypted.login?.password == "remote-rotated-password")
        #expect(decrypted.notes == "offline note 1")
        #expect(decrypted.favorite == true)
    }

    @Test("3-way merge CAS failure fails closed by parking updateConflict instead of silently overwriting remote")
    func threeWayMergeCASFailureParksConflictingConcurrentEdit() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let t0 = Date(timeIntervalSince1970: 1_767_225_600)
        let t1 = t0.addingTimeInterval(60)
        let t0ISO = BitwardenJSON.formatISO8601Date(t0)

        let basePlaintext = PlaintextCipher(
            id: "c-cas-park",
            type: .login,
            name: "Bank",
            notes: "base note",
            login: PlaintextLogin(username: "alice", password: "base-password")
        )
        let baseEnc = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: basePlaintext
        )
        let baseResponse = CipherResponse(
            id: "c-cas-park",
            type: .login,
            name: baseEnc.encName,
            notes: baseEnc.encNotes,
            favorite: false,
            reprompt: 0,
            login: baseEnc.payload.login,
            key: baseEnc.encCipherKey,
            revisionDate: t0,
            creationDate: t0
        )
        let basePayloadJSON = try OutboxCipherPayload(
            type: .login,
            name: baseEnc.encName,
            notes: baseEnc.encNotes,
            favorite: false,
            reprompt: 0,
            key: baseEnc.encCipherKey,
            payload: baseEnc.payload
        ).encodedJSON()

        await harness.api.setRevisionDateHandler { _, _ in
            RevisionDateResponse(milliseconds: Int64(t0.timeIntervalSince1970 * 1000))
        }
        await harness.api.setSyncHandler { accountID, _, _ in
            SyncResponse(
                profile: ProfileResponse(id: accountID, email: "alice@example.com", key: harness.protectedUserKey),
                ciphers: [baseResponse]
            )
        }
        _ = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease)

        var localEdit1 = basePlaintext
        localEdit1.notes = "local note"
        let enc1 = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: localEdit1,
            existingEncCipherKey: baseResponse.key
        )
        let payload1JSON = try OutboxCipherPayload(
            type: .login,
            name: enc1.encName,
            notes: enc1.encNotes,
            favorite: false,
            reprompt: 0,
            key: enc1.encCipherKey,
            payload: enc1.payload
        ).encodedJSON()

        try await harness.database.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .update,
                entityType: .cipher,
                entityID: "c-cas-park",
                payloadJSON: payload1JSON,
                lastKnownRevisionDate: t0ISO,
                basePayloadJSON: basePayloadJSON
            )
        )

        // Concurrent conflicting edit: modifies the SAME password field that remote modified.
        var conflictingLocal = localEdit1
        conflictingLocal.login?.password = "local-conflicting-password"
        let encConflict = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: conflictingLocal,
            existingEncCipherKey: baseResponse.key
        )
        let conflictPayloadJSON = try OutboxCipherPayload(
            type: .login,
            name: encConflict.encName,
            notes: encConflict.encNotes,
            favorite: false,
            reprompt: 0,
            key: encConflict.encCipherKey,
            payload: encConflict.payload
        ).encodedJSON()

        var remotePlaintext = basePlaintext
        remotePlaintext.login?.password = "remote-authoritative-password"
        let remoteEnc = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: remotePlaintext,
            existingEncCipherKey: baseResponse.key
        )
        let remoteResponse = CipherResponse(
            id: "c-cas-park",
            type: .login,
            name: remoteEnc.encName,
            notes: remoteEnc.encNotes,
            favorite: false,
            reprompt: 0,
            login: remoteEnc.payload.login,
            key: remoteEnc.encCipherKey,
            revisionDate: t1,
            creationDate: t0
        )

        actor OneShotInjector {
            var fired = false
            func take() -> Bool {
                if fired { return false }
                fired = true
                return true
            }
        }
        let injector = OneShotInjector()
        await harness.engine.setBeforeApplyThreeWayMergeHookForTesting { _ in
            guard await injector.take() else { return }
            try? await harness.database.enqueueAndCoalesceOutbox(
                OutboxDraft(
                    accountID: harness.accountID,
                    opType: .update,
                    entityType: .cipher,
                    entityID: "c-cas-park",
                    payloadJSON: conflictPayloadJSON,
                    lastKnownRevisionDate: t0ISO,
                    basePayloadJSON: basePayloadJSON
                )
            )
        }

        actor UpdateCounter {
            var count = 0
            func record() { count += 1 }
        }
        let updateCounter = UpdateCounter()

        await harness.api.setRevisionDateHandler { _, _ in
            RevisionDateResponse(milliseconds: Int64(t1.timeIntervalSince1970 * 1000))
        }
        await harness.api.setSyncHandler { accountID, _, _ in
            SyncResponse(
                profile: ProfileResponse(id: accountID, email: "alice@example.com", key: harness.protectedUserKey),
                ciphers: [remoteResponse]
            )
        }
        await harness.api.setUpdateCipherHandler { _, _, _, _ in
            await updateCounter.record()
            return remoteResponse
        }

        let outcome = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease)
        #expect(outcome.mergedConflicts == 0)
        #expect(outcome.flushedOutboxOperations == 0)
        #expect(await updateCounter.count == 0)

        let parkedRows = try await harness.database.outbox(accountID: harness.accountID)
        #expect(parkedRows.count == 1)
        #expect(parkedRows[0].issue == .updateConflict)
    }

    @Test("Missing or unparseable lastKnownRevisionDate fails closed to updateConflict instead of overwriting remote")
    func missingOrUnparseableLastKnownRevisionDateFailsClosed() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let revDate = Date(timeIntervalSince1970: 1_767_225_600)
        let cipherNil = try await harness.makeEncryptedLoginCipher(id: "c-nil-rev", name: "NilRev", revisionDate: revDate)
        let cipherBad = try await harness.makeEncryptedLoginCipher(id: "c-bad-rev", name: "BadRev", revisionDate: revDate)

        await harness.api.setRevisionDateHandler { _, _ in
            RevisionDateResponse(milliseconds: Int64(revDate.timeIntervalSince1970 * 1000))
        }
        await harness.api.setSyncHandler { accountID, _, _ in
            SyncResponse(
                profile: ProfileResponse(id: accountID, email: "alice@example.com", key: harness.protectedUserKey),
                ciphers: [cipherNil, cipherBad]
            )
        }
        _ = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease)

        let payloadNilJSON = try OutboxCipherPayload(
            type: .login,
            name: cipherNil.name,
            notes: nil,
            favorite: false,
            reprompt: 0,
            key: cipherNil.key,
            payload: CipherPayload(from: cipherNil)
        ).encodedJSON()
        let payloadBadJSON = try OutboxCipherPayload(
            type: .login,
            name: cipherBad.name,
            notes: nil,
            favorite: false,
            reprompt: 0,
            key: cipherBad.key,
            payload: CipherPayload(from: cipherBad)
        ).encodedJSON()

        try await harness.database.enqueueOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .update,
                entityType: .cipher,
                entityID: "c-nil-rev",
                payloadJSON: payloadNilJSON,
                lastKnownRevisionDate: nil,
                basePayloadJSON: nil
            )
        )
        try await harness.database.enqueueOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .update,
                entityType: .cipher,
                entityID: "c-bad-rev",
                payloadJSON: payloadBadJSON,
                lastKnownRevisionDate: "not-a-valid-iso8601-timestamp",
                basePayloadJSON: nil
            )
        )

        actor PutCounter {
            var count = 0
            func record() { count += 1 }
        }
        let putCounter = PutCounter()
        await harness.api.setUpdateCipherHandler { _, _, _, _ in
            await putCounter.record()
            return cipherNil
        }

        let outcome = try await harness.engine.syncIfNeeded(
            accountID: harness.accountID,
            lease: harness.lease,
            forceFullSync: true
        )
        #expect(outcome.flushedOutboxOperations == 0)
        #expect(await putCounter.count == 0)

        let outboxRows = try await harness.database.outbox(accountID: harness.accountID)
        #expect(outboxRows.count == 2)
        #expect(outboxRows.allSatisfy { $0.issue == .updateConflict })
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
