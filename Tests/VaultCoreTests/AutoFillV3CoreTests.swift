import Foundation
import Testing
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("Architecture v4 Phase 3 — Core Incremental Delta Publish, Cold-Launch Multi-Account Identities & OS Store Self-Heal")
struct AutoFillV3CoreTests {
    private actor FlakyIdentityPublisher: CredentialIdentityPublishing {
        var failNextWrites = 0
        var replaceAllCalls: [[PublishedCredentialIdentity]] = []
        var incrementalCalls: [(add: [PublishedCredentialIdentity], remove: [PublishedCredentialIdentity])] = []
        var removeAllCount = 0

        func setFailNextWrites(_ count: Int) {
            failNextWrites = count
        }

        func replaceAll(_ identities: [PublishedCredentialIdentity]) async {
            _ = await replaceAllReturningSuccess(identities)
        }

        func applyIncremental(
            add: [PublishedCredentialIdentity],
            remove: [PublishedCredentialIdentity]
        ) async {
            _ = await applyIncrementalReturningSuccess(add: add, remove: remove)
        }

        func removeAll() async {
            _ = await removeAllReturningSuccess()
        }

        func replaceAllReturningSuccess(_ identities: [PublishedCredentialIdentity]) async -> Bool {
            if failNextWrites > 0 {
                failNextWrites -= 1
                return false
            }
            replaceAllCalls.append(identities)
            return true
        }

        func applyIncrementalReturningSuccess(
            add: [PublishedCredentialIdentity],
            remove: [PublishedCredentialIdentity]
        ) async -> Bool {
            if failNextWrites > 0 {
                failNextWrites -= 1
                return false
            }
            incrementalCalls.append((add: add, remove: remove))
            return true
        }

        func removeAllReturningSuccess() async -> Bool {
            if failNextWrites > 0 {
                failNextWrites -= 1
                return false
            }
            removeAllCount += 1
            return true
        }
    }

    private func signInAccount(
        in harness: VaultCoreTestHarness,
        email: String = "v3-delta@example.com",
        password: String = "V3DeltaPassword!2026"
    ) async throws -> AccountInfo {
        let fixture = try harness.server.addAccount(
            email: email,
            password: password,
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let outcome = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        )
        guard case .authenticated(let info) = outcome else {
            throw VaultCoreError.invalidInput("Expected authenticated signIn outcome")
        }
        _ = try await harness.container.sync(accountID: info.id, forceFullSync: true)
        return info
    }

    @Test("Single cipher create/edit/delete publishes incremental .ovdel v3 deltas without rewriting base")
    func singleCipherMutationPublishesIncrementalDelta() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let account = try await signInAccount(in: harness)
        let snapKey = try await harness.keyring.deriveAutoFillSnapshotKey(accountID: account.id)
        defer { snapKey.erase() }

        let initialReader = try await harness.snapshotStore.openSnapshot(
            accountID: account.id,
            snapshotKey: snapKey
        )
        let initialBaseGen = initialReader.baseGeneration
        let initialGen = initialReader.generation
        initialReader.close()

        // Create a single login -> should append an incremental .ovdel delta keeping the same baseGeneration!
        let created = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Delta Login",
                login: PlaintextLogin(
                    username: "delta@example.com",
                    password: "DeltaPassword!1",
                    uris: [PlaintextUri(uri: "https://delta.example.com", match: .domain)]
                )
            )
        )

        let afterCreate = try await harness.snapshotStore.openSnapshot(
            accountID: account.id,
            snapshotKey: snapKey
        )
        #expect(afterCreate.baseGeneration == initialBaseGen)
        #expect(afterCreate.generation == initialGen + 1)
        #expect(afterCreate.deltaCount == 1)
        #expect(try afterCreate.cipher(id: afterCreate.resolveCipherID(created.id)) != nil)
        afterCreate.close()

        // Delete (trash) the login -> appends another delta tombstoning it cleanly.
        try await harness.container.trashCipher(accountID: account.id, cipherID: created.id)
        let afterDelete = try await harness.snapshotStore.openSnapshot(
            accountID: account.id,
            snapshotKey: snapKey
        )
        #expect(afterDelete.baseGeneration == initialBaseGen)
        #expect(afterDelete.deltaCount == 2)
        #expect(try afterDelete.cipher(id: afterDelete.resolveCipherID(created.id)) == nil)
        afterDelete.close()
    }

    @Test("Cold-launch DB-hydrated MultiAccountIdentityCoordinator preserves locked Account B identities during Account A replaceAll")
    func coldLaunchHydrationPreservesLockedAccountB() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("AutoFillV3-ColdLaunch-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("vault.sqlite"),
            passphrase: Data(repeating: 0x33, count: 32),
            mode: .readWrite
        )
        try await db.upsertAccount(AccountRow(id: "acct-A", email: "a@example.com", serverURL: "https://vault.example"))
        try await db.upsertAccount(AccountRow(id: "acct-B", email: "b@example.com", serverURL: "https://vault.example"))

        let idA = PublishedCredentialIdentity(
            recordIdentifier: CredentialRecordIdentifier.encode(accountID: "acct-A", cipherID: "cA", kind: .password, serviceIdentifier: "a.example", user: "alice"),
            kind: .password,
            serviceIdentifier: "a.example",
            user: "alice"
        )
        let idB = PublishedCredentialIdentity(
            recordIdentifier: CredentialRecordIdentifier.encode(accountID: "acct-B", cipherID: "cB", kind: .password, serviceIdentifier: "b.example", user: "bob"),
            kind: .password,
            serviceIdentifier: "b.example",
            user: "bob"
        )

        // Prior process session published both Account A and Account B into SQLCipher cache.
        try await db.savePublishedCredentialIdentities(accountID: "acct-A", identities: [idA])
        try await db.savePublishedCredentialIdentities(accountID: "acct-B", identities: [idB])

        // Simulate cold launch: fresh coordinator with empty in-memory map, Account B still locked.
        let publisher = FlakyIdentityPublisher()
        let coordinator = MultiAccountIdentityCoordinator(
            underlying: publisher,
            coldLaunchSeedProvider: {
                (try? await db.loadAllPublishedCredentialIdentities()) ?? [:]
            },
            onAccountIdentitiesCommitted: { acctID, items in
                try? await db.savePublishedCredentialIdentities(accountID: acctID, identities: items)
            },
            onAccountIdentitiesCleared: { acctID in
                try? await db.clearPublishedCredentialIdentities(accountID: acctID)
            }
        )

        let idA2 = PublishedCredentialIdentity(
            recordIdentifier: CredentialRecordIdentifier.encode(accountID: "acct-A", cipherID: "cA2", kind: .password, serviceIdentifier: "a2.example", user: "alice"),
            kind: .password,
            serviceIdentifier: "a2.example",
            user: "alice"
        )

        let succeeded = await coordinator.publisher(for: "acct-A").replaceAllReturningSuccess([idA, idA2])
        #expect(succeeded == true)

        let replaceCalls = await publisher.replaceAllCalls
        #expect(replaceCalls.count == 1)
        // Account B's QuickType identity MUST be preserved in replaceAll even though B never synced this launch!
        #expect(Set(replaceCalls[0]) == [idA, idA2, idB])
    }

    @Test("osCredentialStore projection self-heals via publishAllIdentities after transient publish failure")
    func osCredentialStoreProjectionSelfHealsAfterTransientFailure() async throws {
        let publisher = FlakyIdentityPublisher()
        let harness = try VaultCoreTestHarness(identityPublisher: publisher)
        defer { harness.cleanup() }

        let account = try await signInAccount(
            in: harness,
            email: "self-heal@example.com",
            password: "SelfHealPassword!2026"
        )

        // Keep the sink offline through both the local commit and any later server
        // acknowledgement; the number of attempts depends on transport latency.
        await publisher.setFailNextWrites(20)
        _ = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Self Heal Login",
                login: PlaintextLogin(
                    username: "heal@example.com",
                    password: "HealPassword!1",
                    uris: [PlaintextUri(uri: "https://heal.example.com", match: .domain)]
                )
            )
        )

        // Verify .osCredentialStore projection is still pending (cursor did NOT falsely advance!).
        let pendingBefore = try await harness.database.pendingProjectionTargets(accountID: account.id)
        #expect(pendingBefore[.osCredentialStore] != nil)

        #expect(await publisher.failNextWrites < 20)
        await publisher.setFailNextWrites(0)
        // Now trigger reconciliation with the sink available again.
        await harness.container.reconcileProjections(
            accountID: account.id,
            targets: Set<ProjectionTarget>([.osCredentialStore])
        )

        let pendingAfter = try await harness.database.pendingProjectionTargets(accountID: account.id)
        #expect(pendingAfter[.osCredentialStore] == nil)

        let incCalls = await publisher.incrementalCalls
        let repCalls = await publisher.replaceAllCalls
        let allPublishedUsers = Set(
            incCalls.flatMap(\.add).map(\.user) + repCalls.flatMap { $0 }.map(\.user)
        )
        #expect(allPublishedUsers.contains("heal@example.com"))
    }
    private func eligibleDraft(_ name: String) -> CipherCreateInput {
        CipherCreateInput(type: .login, name: name, login: PlaintextLogin(
            username: name, password: "synthetic", uris: [PlaintextUri(uri: "https://app.example.com", match: .domain)]
        ))
    }

    @Test("R3: failed publication during a full pull remains pending even after a successful pull")
    func failedFullPullPublication() async throws {
        let publisher = FlakyIdentityPublisher()
        let h = try VaultCoreTestHarness(identityPublisher: publisher)
        defer { h.cleanup() }
        let a = try await signInAccount(in: h)
        await publisher.setFailNextWrites(20)
        _ = try await h.container.createCipher(accountID: a.id, draft: eligibleDraft("first"))
        let attempts = await publisher.failNextWrites
        #expect(attempts < 20)
        _ = try await h.container.sync(accountID: a.id, forceFullSync: true)
        #expect(await publisher.failNextWrites < attempts)
        #expect(try await h.database.pendingProjectionTargets(accountID: a.id)[.osCredentialStore] != nil)
        #expect(try await h.container.projectionHealth(accountID: a.id).suggestionsPending == true)
        await publisher.setFailNextWrites(0)
        _ = try await h.container.sync(accountID: a.id, forceFullSync: false)
        #expect(try await h.database.pendingProjectionTargets(accountID: a.id)[.osCredentialStore] == nil)
        #expect(try await h.container.projectionHealth(accountID: a.id).suggestionsPending == false)
        let added = await publisher.incrementalCalls.flatMap(\.add) + publisher.replaceAllCalls.flatMap { $0 }
        #expect(added.contains { $0.user == "first" })
    }

    @Test("R4: later publication cannot skip an earlier failed identity")
    func failedPrefix() async throws {
        let publisher = FlakyIdentityPublisher()
        let h = try VaultCoreTestHarness(identityPublisher: publisher)
        defer { h.cleanup() }
        let a = try await signInAccount(in: h)
        await publisher.setFailNextWrites(20)
        _ = try await h.container.createCipher(accountID: a.id, draft: eligibleDraft("first"))
        #expect(try await h.database.pendingProjectionTargets(accountID: a.id)[.osCredentialStore] != nil)
        #expect(try await h.container.projectionHealth(accountID: a.id).suggestionsPending == true)
        await publisher.setFailNextWrites(0)
        _ = try await h.container.createCipher(accountID: a.id, draft: eligibleDraft("second"))
        let users = await publisher.incrementalCalls.flatMap(\.add) + publisher.replaceAllCalls.flatMap { $0 }
        #expect(Set(users.map(\.user)) == ["first", "second"])
        #expect(try await h.database.pendingProjectionTargets(accountID: a.id)[.osCredentialStore] == nil)
        #expect(try await h.container.projectionHealth(accountID: a.id).suggestionsPending == false)
    }
}
