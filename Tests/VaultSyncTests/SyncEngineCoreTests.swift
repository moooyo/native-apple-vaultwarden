import Foundation
import Testing
import VaultCrypto
import VaultKeyring
import VaultNetwork
import VaultProtocol
import VaultStorage
@testable import VaultSync

@Suite("SyncEngine Core")
struct SyncEngineCoreTests {
    @Test("Revision-date short-circuit avoids GET /api/sync when unchanged and outbox empty")
    func revisionDateShortCircuit() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let rev1 = RevisionDateResponse(milliseconds: 1_767_225_600_000)
        let cipher1 = try await harness.makeEncryptedLoginCipher(
            id: "cipher-1",
            name: "GitHub",
            uris: ["https://github.com/login"]
        )
        let profile = ProfileResponse(
            id: harness.accountID,
            email: "alice@example.com",
            key: harness.protectedUserKey
        )

        await harness.api.setRevisionDateHandler { _, _ in rev1 }
        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(profile: profile, ciphers: [cipher1])
        }

        // First sync: no cached revision date -> executes GET /api/sync and stores revision date.
        let first = try await harness.engine.syncIfNeeded(
            accountID: harness.accountID,
            lease: harness.lease
        )
        #expect(first.skippedUnchanged == false)
        #expect(first.syncedCiphers == 1)
        #expect(await harness.api.syncCallCount() == 1)

        // Second sync with identical revision date & empty outbox -> short-circuits!
        let second = try await harness.engine.syncIfNeeded(
            accountID: harness.accountID,
            lease: harness.lease
        )
        #expect(second.skippedUnchanged == true)
        #expect(second.syncedCiphers == 0)
        #expect(await harness.api.syncCallCount() == 1)
        #expect(await harness.api.revisionDateCallCount() >= 2)

        // Forced full sync bypasses revision-date short-circuit.
        let forced = try await harness.engine.syncIfNeeded(
            accountID: harness.accountID,
            lease: harness.lease,
            forceFullSync: true
        )
        #expect(forced.skippedUnchanged == false)
        #expect(await harness.api.syncCallCount() == 2)

        // New server revision date triggers a full sync.
        let rev2 = RevisionDateResponse(milliseconds: 1_767_225_999_000)
        await harness.api.setRevisionDateHandler { _, _ in rev2 }

        let third = try await harness.engine.syncIfNeeded(
            accountID: harness.accountID,
            lease: harness.lease
        )
        #expect(third.skippedUnchanged == false)
        #expect(await harness.api.syncCallCount() == 3)
    }

    @Test("Single-transaction full sync populates orgs, collections, folders, and blind indexes")
    func fullSyncWithOrganizationsCollectionsFoldersAndBlindIndexes() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        // Generate real RSA-2048 account key pair and wrap a real organization symmetric key.
        let rsaPair = try RSACrypto.generateKeyPair()
        let privateKeyData = rsaPair.privateKeyPKCS8.withUnsafeBytes { Data($0) }
        let protectedPrivateKey = try SymmetricCrypto.encrypt(privateKeyData, using: harness.userKey)

        let orgKey = try SymmetricCryptoKey.random()
        defer { orgKey.erase() }
        let rawOrgKey = orgKey.withCombinedBytes { Data($0) }
        let wrappedOrgKey = try RSACrypto.encrypt(
            rawOrgKey,
            publicKeySPKI: rsaPair.publicKeySPKI,
            type: .rsa2048_OaepSha1_B64
        )

        let orgID = "org-acme"
        let collectionID = "col-eng"
        let folderID = "folder-work"
        let now = Date(timeIntervalSince1970: 1_767_225_600)

        let passkey = try harness.makeValidPasskey(
            rpID: "auth.acme.co.uk",
            userName: "eng@acme.co.uk",
            credentialIDBytes: Data("org-passkey-cred-id".utf8)
        )

        let personalCipher = try await harness.makeEncryptedLoginCipher(
            id: "cipher-personal",
            name: "Personal Mail",
            uris: ["https://mail.example.org/inbox"],
            folderID: folderID,
            revisionDate: now
        )
        let orgCipher = try await harness.makeEncryptedLoginCipher(
            id: "cipher-org",
            name: "Acme Prod",
            username: "eng@acme.co.uk",
            uris: ["https://portal.acme.co.uk/sso"],
            passkeys: [passkey],
            organizationID: orgID,
            collectionIDs: [collectionID],
            revisionDate: now,
            usingKey: orgKey
        )

        let folder = FolderResponse(
            id: folderID,
            name: try SymmetricCrypto.encrypt("Work", using: harness.userKey),
            revisionDate: now
        )
        let collection = CollectionResponse(
            id: collectionID,
            organizationId: orgID,
            name: try SymmetricCrypto.encrypt("Engineering", using: orgKey)
        )
        let profile = ProfileResponse(
            id: harness.accountID,
            email: "alice@example.com",
            key: harness.protectedUserKey,
            privateKey: protectedPrivateKey,
            organizations: [
                ProfileOrganization(
                    id: orgID,
                    name: "Acme Corp",
                    key: wrappedOrgKey,
                    status: 2,
                    enabled: true
                ),
            ],
            securityStamp: "stamp-v1"
        )

        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(
                profile: profile,
                ciphers: [personalCipher, orgCipher],
                folders: [folder],
                collections: [collection]
            )
        }

        let outcome = try await harness.engine.syncIfNeeded(
            accountID: harness.accountID,
            lease: harness.lease
        )

        #expect(outcome.skippedUnchanged == false)
        #expect(outcome.syncedCiphers == 2)
        #expect(outcome.syncedFolders == 1)
        #expect(outcome.syncedOrganizations == 1)
        #expect(outcome.syncedCollections == 1)
        #expect(outcome.droppedMessages.isEmpty)
        #expect(outcome.accountKeyChanged == false)

        // Verify persisted relational rows in SQLCipher.
        let storedOrgs = try await harness.database.organizations(accountID: harness.accountID)
        let storedCollections = try await harness.database.collections(accountID: harness.accountID)
        let storedFolders = try await harness.database.folders(accountID: harness.accountID)
        let storedCiphers = try await harness.database.ciphers(accountID: harness.accountID, scope: .all)

        #expect(storedOrgs.map(\.id) == [orgID])
        #expect(storedCollections.map(\.id) == [collectionID])
        #expect(storedFolders.map(\.id) == [folderID])
        #expect(Set(storedCiphers.map(\.id)) == ["cipher-personal", "cipher-org"])

        // Verify blind index lookups work for BOTH personal and organization ciphers (including RP ID!).
        let personalDomainTokens = try await harness.keyring.blindTokens(
            accountID: harness.accountID,
            scope: .etldPlusOne,
            values: ["https://sub.example.org"]
        )
        let personalMatches = try await harness.database.ciphersMatchingBlindTokens(
            accountID: harness.accountID,
            scope: .etldPlusOne,
            tokenHashes: personalDomainTokens
        )
        #expect(personalMatches.map(\.id) == ["cipher-personal"])

        let orgDomainTokens = try await harness.keyring.blindTokens(
            accountID: harness.accountID,
            scope: .etldPlusOne,
            values: ["https://other.acme.co.uk"]
        )
        let orgDomainMatches = try await harness.database.ciphersMatchingBlindTokens(
            accountID: harness.accountID,
            scope: .etldPlusOne,
            tokenHashes: orgDomainTokens
        )
        #expect(orgDomainMatches.map(\.id) == ["cipher-org"])

        let rpTokens = try await harness.keyring.blindTokens(
            accountID: harness.accountID,
            scope: .rpID,
            values: ["auth.acme.co.uk"]
        )
        let rpMatches = try await harness.database.ciphersMatchingBlindTokens(
            accountID: harness.accountID,
            scope: .rpID,
            tokenHashes: rpTokens
        )
        #expect(rpMatches.map(\.id) == ["cipher-org"])
    }

    @Test("Soft-fail corrupt or non-Type-2 cipher suppresses omission-based local deletions")
    func softFailCorruptCipherSuppressesOmissionDeletes() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let cipher1 = try await harness.makeEncryptedLoginCipher(id: "cipher-1", name: "Keep Me")
        let cipher2 = try await harness.makeEncryptedLoginCipher(id: "cipher-2", name: "Do Not Delete On Corrupt Sync")
        let profile = ProfileResponse(
            id: harness.accountID,
            email: "alice@example.com",
            key: harness.protectedUserKey
        )

        // Seed initial clean vault with 2 ciphers.
        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(profile: profile, ciphers: [cipher1, cipher2])
        }
        _ = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease)
        #expect(try await harness.database.ciphers(accountID: harness.accountID, scope: .all).count == 2)

        // Next sync omits cipher-2 AND includes a corrupt Failable cipher error.
        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(
                profile: profile,
                cipherResults: [
                    Failable(value: cipher1),
                    Failable(error: "Corrupt wire cipher JSON"),
                ],
                folderResults: [],
                collectionResults: [],
                sendResults: []
            )
        }

        let corruptOutcome = try await harness.engine.syncIfNeeded(
            accountID: harness.accountID,
            lease: harness.lease,
            forceFullSync: true
        )
        #expect(corruptOutcome.deletedCiphers == 0)
        #expect(corruptOutcome.droppedMessages.count == 1)
        #expect(Set(try await harness.database.ciphers(accountID: harness.accountID, scope: .all).map(\.id)) == ["cipher-1", "cipher-2"])

        // Also verify non-Type-2 cipher (type 0 AES-CBC without MAC) is soft-failed & suppresses deletes.
        let legacyEncName = EncString(
            type: .aesCbc256_B64,
            iv: Data(repeating: 0x01, count: 16),
            ciphertext: Data(repeating: 0x02, count: 16),
            mac: nil
        )
        let legacyCipher = CipherResponse(
            id: "cipher-legacy",
            type: .login,
            name: legacyEncName,
            revisionDate: Date(timeIntervalSince1970: 1_767_225_600)
        )
        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(profile: profile, ciphers: [cipher1, legacyCipher])
        }

        let legacyOutcome = try await harness.engine.syncIfNeeded(
            accountID: harness.accountID,
            lease: harness.lease,
            forceFullSync: true
        )
        #expect(legacyOutcome.deletedCiphers == 0)
        #expect(legacyOutcome.droppedMessages.count == 1)
        let afterLegacyIDs = Set(try await harness.database.ciphers(accountID: harness.accountID, scope: .all).map(\.id))
        #expect(afterLegacyIDs == ["cipher-1", "cipher-2"])
        #expect(!afterLegacyIDs.contains("cipher-legacy"))

        // Finally, a clean sync omitting cipher-2 DOES delete cipher-2.
        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(profile: profile, ciphers: [cipher1])
        }
        let cleanOutcome = try await harness.engine.syncIfNeeded(
            accountID: harness.accountID,
            lease: harness.lease,
            forceFullSync: true
        )
        #expect(cleanOutcome.deletedCiphers == 1)
        #expect(try await harness.database.ciphers(accountID: harness.accountID, scope: .all).map(\.id) == ["cipher-1"])
    }

    @Test("Account key change parks outbox with .accountKeyChanged without overwriting local vault")
    func accountKeyChangeParksOutboxAndPreservesLocalState() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let initialCipher = try await harness.makeEncryptedLoginCipher(id: "cipher-1", name: "Original")
        let initialProfile = ProfileResponse(
            id: harness.accountID,
            email: "alice@example.com",
            key: harness.protectedUserKey
        )

        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(profile: initialProfile, ciphers: [initialCipher])
        }
        _ = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease)

        // Enqueue a pending local edit encrypted under the old user key.
        let draftPayload = OutboxCipherPayload(
            type: .login,
            name: try SymmetricCrypto.encrypt("Offline Edit", using: harness.userKey),
            payload: CipherPayload(login: initialCipher.login)
        )
        try await harness.database.enqueueOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .update,
                entityType: .cipher,
                entityID: "cipher-1",
                payloadJSON: try draftPayload.encodedJSON(),
                lastKnownRevisionDate: BitwardenJSON.formatISO8601Date(initialCipher.revisionDate)
            )
        )

        // Server now advertises a rotated profile.key and a different cipher list.
        let rotatedWrapper = try SymmetricCryptoKey.random()
        defer { rotatedWrapper.erase() }
        let rotatedProtectedKey = try SymmetricCrypto.encrypt(
            Data(repeating: 0xCC, count: 64),
            using: rotatedWrapper
        )
        let rotatedProfile = ProfileResponse(
            id: harness.accountID,
            email: "alice@example.com",
            key: rotatedProtectedKey
        )
        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(profile: rotatedProfile, ciphers: [])
        }
        await harness.api.setUpdateCipherHandler { _, _, _, _ in
            Issue.record("Must NOT flush stale-key outbox update when account key changed")
            throw NetworkingError.unauthorized(message: "should not be called")
        }

        let outcome = try await harness.engine.syncIfNeeded(
            accountID: harness.accountID,
            lease: harness.lease,
            forceFullSync: true
        )

        #expect(outcome.accountKeyChanged == true)
        #expect(outcome.flushedOutboxOperations == 0)

        // Outbox must be parked with `.accountKeyChanged`.
        let outbox = try await harness.database.outbox(accountID: harness.accountID)
        #expect(outbox.count == 1)
        #expect(outbox[0].issue == .accountKeyChanged)

        // Stored account key and local ciphers must NOT be overwritten.
        let storedAccount = try await harness.database.account(id: harness.accountID)
        #expect(storedAccount?.encUserKey == harness.protectedUserKey.stringValue)
        let storedCiphers = try await harness.database.ciphers(accountID: harness.accountID, scope: .all)
        #expect(storedCiphers.map(\.id) == ["cipher-1"])
    }

    @Test("SignalR push notifications trigger sync or clear identities appropriately")
    func signalRPushNotifications() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let rev = RevisionDateResponse(milliseconds: 1_767_225_600_000)
        let cipher = try await harness.makeEncryptedLoginCipher(
            id: "cipher-1",
            name: "Initial",
            uris: ["https://signalr.example.com"]
        )
        let profile = ProfileResponse(
            id: harness.accountID,
            email: "alice@example.com",
            key: harness.protectedUserKey
        )

        await harness.api.setRevisionDateHandler { _, _ in rev }
        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(profile: profile, ciphers: [cipher])
        }

        _ = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease)
        #expect(await harness.api.syncCallCount() == 1)
        #expect(await harness.engine.publishedIdentities(for: harness.accountID).count == 1)

        // `.authRequest` does not trigger a vault sync.
        let authOutcome = try await harness.engine.handlePushNotification(
            .authRequest(id: "req-1"),
            accountID: harness.accountID,
            lease: harness.lease
        )
        #expect(authOutcome == nil)
        #expect(await harness.api.syncCallCount() == 1)

        // `.syncCipherUpdate` forces a sync even though revision-date hasn't changed.
        let pushOutcome = try await harness.engine.handlePushNotification(
            .syncCipherUpdate(id: "cipher-1"),
            accountID: harness.accountID,
            lease: harness.lease
        )
        #expect(pushOutcome?.skippedUnchanged == false)
        #expect(await harness.api.syncCallCount() == 2)

        // `.logOut` clears AutoFill identities without calling sync.
        let logoutOutcome = try await harness.engine.handlePushNotification(
            .logOut,
            accountID: harness.accountID,
            lease: harness.lease
        )
        #expect(logoutOutcome == nil)
        #expect(await harness.api.syncCallCount() == 2)
        #expect(await harness.engine.publishedIdentities(for: harness.accountID).isEmpty)
        #expect(await harness.publisher.currentStore.isEmpty)

        // Mismatched lease throws `SyncError.leaseAccountMismatch`.
        let wrongLease = AccountSessionLease(accountID: "other-acct", sessionID: UUID(), generation: 1)
        await #expect(throws: SyncError.leaseAccountMismatch(expected: harness.accountID, actual: "other-acct")) {
            _ = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: wrongLease)
        }
    }

    @Test("MultiAccountIdentityCoordinator preserves other accounts across first sync and sign-out")
    func multiAccountIdentityCoordinatorIsolation() async {
        let spy = FakeCredentialIdentityPublisher()
        let coordinator = MultiAccountIdentityCoordinator(underlying: spy)
        let pubA = coordinator.publisher(for: "acct-a")
        let pubB = coordinator.publisher(for: "acct-b")

        let idA = PublishedCredentialIdentity(
            recordIdentifier: "rec-a",
            kind: .password,
            serviceIdentifier: "alpha.example",
            user: "alice"
        )
        let idB = PublishedCredentialIdentity(
            recordIdentifier: "rec-b",
            kind: .password,
            serviceIdentifier: "beta.example",
            user: "bob"
        )

        // Account A first sync initializes store with A.
        await pubA.replaceAll([idA])
        #expect(await spy.currentStore == Set([idA]))

        // Account B first sync must add B incrementally without wiping A.
        await pubB.replaceAll([idB])
        #expect(await spy.currentStore == Set([idA, idB]))

        // Signing out Account A removes only A, leaving B intact.
        await coordinator.clearAccount("acct-a")
        #expect(await spy.currentStore == Set([idB]))

        // Signing out the last remaining account clears the store.
        await coordinator.clearAccount("acct-b")
        #expect(await spy.currentStore.isEmpty)
    }

    @Test("Concurrent syncIfNeeded calls for the same account serialize single-flight without overlapping full syncs")
    func perAccountSingleFlightSerialization() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let rev = RevisionDateResponse(milliseconds: 1_767_225_600_000)
        let cipher = try await harness.makeEncryptedLoginCipher(id: "c-sf", name: "SingleFlight")
        let profile = ProfileResponse(
            id: harness.accountID,
            email: "alice@example.com",
            key: harness.protectedUserKey
        )

        actor ConcurrencyProbe {
            var inFlight = 0
            var maxConcurrent = 0
            func enter() {
                inFlight += 1
                if inFlight > maxConcurrent { maxConcurrent = inFlight }
            }
            func leave() {
                inFlight -= 1
            }
        }
        let probe = ConcurrencyProbe()

        await harness.api.setRevisionDateHandler { _, _ in rev }
        await harness.api.setSyncHandler { _, _, _ in
            await probe.enter()
            try? await Task.sleep(for: .milliseconds(60))
            await probe.leave()
            return SyncResponse(profile: profile, ciphers: [cipher])
        }

        async let first = harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease)
        async let second = harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease)
        let (outcome1, outcome2) = try await (first, second)

        #expect(await probe.maxConcurrent == 1)
        // First call performs the full sync; second waits for it and short-circuits on identical revisionDate.
        #expect(await harness.api.syncCallCount() == 1)
        #expect([outcome1.skippedUnchanged, outcome2.skippedUnchanged].filter { $0 }.count == 1)
    }
}
