import Foundation
import os
import Testing
import VaultPrimitives
import VaultAutoFillEngine
@testable import VaultCore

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
        let rawOrgKey = try orgKey.withLiveCombinedBytes { Data($0) }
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

    @Test("Account key change reports accountKeyChanged without overwriting local vault")
    func accountKeyChangePreservesLocalState() async throws {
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

        let outcome = try await harness.engine.syncIfNeeded(
            accountID: harness.accountID,
            lease: harness.lease,
            forceFullSync: true
        )

        #expect(outcome.accountKeyChanged == true)

        // Stored account key and local ciphers must NOT be overwritten.
        let storedAccount = try await harness.database.account(id: harness.accountID)
        #expect(storedAccount?.encUserKey == harness.protectedUserKey.stringValue)
        let storedCiphers = try await harness.database.ciphers(accountID: harness.accountID, scope: .all)
        #expect(storedCiphers.map(\.id) == ["cipher-1"])
    }

    @Test("Mismatched lease throws leaseAccountMismatch")
    func mismatchedLeaseThrows() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let wrongLease = AccountSessionLease(accountID: "other-acct", sessionID: UUID(), generation: 1)
        await #expect(throws: SyncError.leaseAccountMismatch(expected: harness.accountID, actual: "other-acct")) {
            _ = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: wrongLease)
        }
    }

    @Test("MultiAccountIdentityCoordinator preserves other accounts across first sync and sign-out")
    func multiAccountIdentityCoordinatorIsolation() async {
        let spy = FakeCredentialIdentityPublisher()
        let coordinator = MultiAccountIdentityCoordinator(underlying: spy)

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
        _ = await coordinator.replaceAccount("acct-a", with: [idA])
        #expect(await spy.currentStore == Set([idA]))

        // Account B first sync must add B incrementally without wiping A.
        _ = await coordinator.replaceAccount("acct-b", with: [idB])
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
        // Overlapping calls either share the single in-flight pull or short-circuit on unchanged revisionDate.
        #expect(await harness.api.syncCallCount() == 1)
        #expect([outcome1.skippedUnchanged, outcome2.skippedUnchanged].contains(false))
        #expect(outcome1.revisionDate != nil && outcome1.revisionDate == outcome2.revisionDate)
    }

    @Test("In-flight sync pull does not delete or overwrite concurrent online local mutations")
    func inFlightPullDoesNotClobberConcurrentOnlineMutations() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let olderDate = Date(timeIntervalSince1970: 1_767_261_600)
        let newerDate = Date(timeIntervalSince1970: 1_767_261_900)
        let olderRev = BitwardenJSON.formatISO8601Date(olderDate)
        let newerRev = BitwardenJSON.formatISO8601Date(newerDate)
        let existingOlder = try await harness.makeEncryptedLoginCipher(
            id: "c-existing",
            name: "Old Title",
            revisionDate: olderDate
        )
        let profile = ProfileResponse(
            id: harness.accountID,
            email: "alice@example.com",
            key: harness.protectedUserKey
        )

        // Seed account and initial `c-existing` at `olderRev` via an initial sync.
        await harness.api.setRevisionDateHandler { _, _ in RevisionDateResponse(milliseconds: 1_767_261_600_000) }
        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(profile: profile, ciphers: [existingOlder])
        }
        _ = try await harness.engine.syncIfNeeded(
            accountID: harness.accountID,
            lease: harness.lease,
            forceFullSync: true
        )

        let updatedExisting = try await harness.makeEncryptedLoginCipher(
            id: "c-existing",
            name: "Newer Title",
            revisionDate: newerDate
        )
        let createdNew = try await harness.makeEncryptedLoginCipher(
            id: "c-new",
            name: "Brand New",
            revisionDate: newerDate
        )

        let syncEntered = AsyncStream<Void>.makeStream()
        let allowSyncReturn = AsyncStream<Void>.makeStream()
        let syncCallCount = OSAllocatedUnfairLock<Int>(initialState: 0)

        await harness.api.setRevisionDateHandler { _, _ in
            let calls = syncCallCount.withLock { $0 }
            return RevisionDateResponse(milliseconds: calls == 0 ? 1_767_261_600_000 : 1_767_261_900_000)
        }
        await harness.api.setSyncHandler { _, _, _ in
            let attempt = syncCallCount.withLock { count -> Int in
                count += 1
                return count
            }
            if attempt == 1 {
                syncEntered.continuation.yield()
                for await _ in allowSyncReturn.stream { break }
                // Stale server snapshot: contains only `c-existing` at `olderRev`, missing `c-new`.
                return SyncResponse(profile: profile, ciphers: [existingOlder])
            }
            // Retry pull observes the post-mutation server state reflecting the concurrent online mutations.
            return SyncResponse(profile: profile, ciphers: [updatedExisting, createdNew])
        }

        let pullTask = Task {
            try await harness.engine.syncIfNeeded(
                accountID: harness.accountID,
                lease: harness.lease,
                forceFullSync: true
            )
        }

        for await _ in syncEntered.stream { break }

        // Simulate concurrent online create (`c-new`) and update (`c-existing` at `newerRev`)
        // committing to SQLite while `GET /api/sync` is in flight.
        try await harness.database.inTransaction { db in
            _ = try db.upsertCiphersInCurrentTransaction([
                CipherRow(
                    id: "c-existing",
                    accountID: harness.accountID,
                    type: CipherType.login.rawValue,
                    revisionDate: newerRev,
                    creationDate: olderRev,
                    encName: updatedExisting.name.stringValue
                ),
                CipherRow(
                    id: "c-new",
                    accountID: harness.accountID,
                    type: CipherType.login.rawValue,
                    revisionDate: newerRev,
                    creationDate: newerRev,
                    encName: createdNew.name.stringValue
                ),
            ])
        }

        allowSyncReturn.continuation.yield()
        allowSyncReturn.continuation.finish()
        let outcome = try await pullTask.value

        // Attempt 1 was discarded as stale and re-pulled once to converge cleanly.
        #expect(syncCallCount.withLock { $0 } == 2)
        let persistedNew = try await harness.database.cipher(id: "c-new", accountID: harness.accountID)
        let persistedExisting = try await harness.database.cipher(id: "c-existing", accountID: harness.accountID)
        #expect(persistedNew != nil)
        #expect(persistedExisting?.revisionDate == newerRev)
        #expect(persistedExisting?.encName == updatedExisting.name.stringValue)
        #expect(outcome.deletedCiphers == 0)

        // Part 2: When concurrent local mutations race with ALL 3 pull attempts, pull skips commit
        // without throwing or deleting/clobbering local state and leaves lastRevisionDate cleared.
        let retryExhaustionCount = OSAllocatedUnfairLock<Int>(initialState: 0)
        await harness.api.setSyncHandler { [db = harness.database, accountID = harness.accountID] _, _, _ in
            let attempt = retryExhaustionCount.withLock { c -> Int in
                c += 1
                return c
            }
            // Commit a local mutation while every pull attempt is in flight.
            try await db.inTransaction { tx in
                _ = try tx.upsertCiphersInCurrentTransaction([
                    CipherRow(
                        id: "c-race-\(attempt)",
                        accountID: accountID,
                        type: CipherType.login.rawValue,
                        revisionDate: newerRev,
                        creationDate: newerRev,
                        encName: createdNew.name.stringValue
                    )
                ])
            }
            // Stale response omitting all local creations and holding older revision of c-existing.
            return SyncResponse(profile: profile, ciphers: [existingOlder])
        }

        let raceOutcome = try await harness.engine.syncIfNeeded(
            accountID: harness.accountID,
            lease: harness.lease,
            forceFullSync: true
        )
        #expect(retryExhaustionCount.withLock { $0 } == 3)
        #expect(raceOutcome.revisionDate == nil)
        #expect(raceOutcome.deletedCiphers == 0)
        let syncState = try await harness.database.syncState(accountID: harness.accountID)
        #expect(syncState?.lastRevisionDate == nil)
        #expect(try await harness.database.cipher(id: "c-new", accountID: harness.accountID) != nil)
        #expect(try await harness.database.cipher(id: "c-race-3", accountID: harness.accountID) != nil)
        let stillNewer = try await harness.database.cipher(id: "c-existing", accountID: harness.accountID)
        #expect(stillNewer?.revisionDate == newerRev)
        #expect(stillNewer?.encName == updatedExisting.name.stringValue)
    }
}
