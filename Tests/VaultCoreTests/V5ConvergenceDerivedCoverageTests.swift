import Foundation
import os
import Testing
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("V5Convergence derived coverage, lost notifications and oracles", .timeLimit(.minutes(1)))
struct V5ConvergenceDerivedCoverageTests {
    private actor SpyIdentityPublisher: CredentialIdentityPublishing {
        private(set) var current: Set<PublishedCredentialIdentity> = []

        func replaceAll(_ identities: [PublishedCredentialIdentity]) async {
            current = Set(identities)
        }

        func applyIncremental(
            add: [PublishedCredentialIdentity],
            remove: [PublishedCredentialIdentity]
        ) async {
            current.subtract(remove)
            current.formUnion(add)
        }

        func removeAll() async {
            current.removeAll()
        }
    }

    private func settled(_ core: VaultContainer, _ accountID: String) async throws -> SearchIndexStatus {
        let deadline = ContinuousClock.now + .seconds(10)
        while ContinuousClock.now < deadline {
            let status = try await core.searchIndexStatus(accountID: accountID)
            if case .rebuilding = status {
                try await Task.sleep(for: .milliseconds(10))
            } else {
                return status
            }
        }
        throw VaultCoreError.storage("Search rebuild timed out")
    }

    private func signInFixture(
        _ body: (VaultCoreTestHarness, String, URL) async throws -> Void
    ) async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        do {
            let user = try h.server.addAccount(email: "derived@example.test", password: "test-only")
            for i in 0..<3 {
                let cipher = try h.server.makeCipherResponse(
                    email: user.email,
                    id: "seed-\(i)",
                    name: "Seed Item \(i)",
                    username: "user\(i)@example.test",
                    password: "excluded-password-\(i)"
                )
                h.server.addCipher(email: user.email, cipher: cipher)
            }
            guard case .authenticated(let account) = try await h.container.signIn(LoginRequest(
                serverURL: h.server.baseURLString,
                email: user.email,
                password: user.password
            )) else {
                throw VaultCoreError.notAuthenticated
            }
            _ = try await h.container.sync(accountID: account.id, forceFullSync: true)
            let dir = try #require(h.database.searchIndexDirectoryURL)
            let url = VaultSearchIndexDatabase.databaseURL(for: account.id, in: dir)
            try await body(h, account.id, url)
            try await h.container.suspendForBackground()
        } catch {
            try? await h.container.suspendForBackground()
            throw error
        }
    }

    @Test("Suppressed-notification folder rename and >64-item folder delete recover and match a fresh index oracle across reopen")
    func lostNotificationFolderRenameAndStructuralDeleteMatchFreshOracle() async throws {
        try await signInFixture { h, id, indexURL in
            let core = h.container
            let folderID = "folder-ops"
            let encAlpha = try await h.keyring.encryptString("Alpha Ops", accountID: id).stringValue
            try await h.database.upsertFolders([
                FolderRow(id: folderID, accountID: id, encName: encAlpha, revisionDate: "2026-01-01T00:00:00.000Z"),
            ])

            let groupedRows = try await { () async throws -> [CipherRow] in
                var rows: [CipherRow] = []
                rows.reserveCapacity(70)
                for n in 0..<70 {
                    let encName = try await h.keyring.encryptString(String(format: "Service %03d", n), accountID: id).stringValue
                    rows.append(CipherRow(
                        id: String(format: "ops-%03d", n),
                        accountID: id,
                        type: CipherType.login.rawValue,
                        folderID: folderID,
                        revisionDate: "2026-01-01T00:00:00.000Z",
                        creationDate: "2026-01-01T00:00:00.000Z",
                        encName: encName,
                        encBlob: "{\"login\":{}}",
                        encCipherKey: nil
                    ))
                }
                return rows
            }()
            try await h.database.upsertCiphers(groupedRows)
            try await core.syncSearchIndex(accountID: id)
            await core.reconcileProjections(accountID: id)

            let beforeRename = try await core.interactiveVaultOverview(accountID: id)
            #expect(beforeRename.folders.map(\.name) == ["Alpha Ops"])
            #expect(beforeRename.folders.first?.itemCount == 70)
            #expect(beforeRename.unfiledCount == 3)
            let beforeSearch = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "Alpha Ops", limit: 100))
            #expect(beforeSearch.status == .ready && beforeSearch.page.totalMatchedCount == 70)

            // Suppress ALL runtime notifications: rename the folder directly in SQLCipher.
            let encBeta = try await h.keyring.encryptString("Beta Finance", accountID: id).stringValue
            try await h.database.upsertFolders([
                FolderRow(id: folderID, accountID: id, encName: encBeta, revisionDate: "2026-01-02T00:00:00.000Z"),
            ])
            // Folder rename must not dirty external credential projections.
            #expect(try await h.database.pendingProjectionTargets(accountID: id).isEmpty)

            // Immediate interactive read detects stale coverage and serves fresh folder metadata.
            let immediateAfterRename = try await core.interactiveVaultOverview(accountID: id)
            #expect(immediateAfterRename.folders.map(\.name) == ["Beta Finance"])
            #expect(immediateAfterRename.folders.first?.itemCount == 70)

            #expect(try await settled(core, id) == .ready)
            let newFolderHits = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "Beta Finance", limit: 100))
            #expect(newFolderHits.status == .ready && newFolderHits.page.totalMatchedCount == 70)
            let oldFolderHits = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "Alpha Ops", limit: 100))
            #expect(oldFolderHits.status == .ready && oldFolderHits.page.items.isEmpty)

            // Suppress ALL runtime notifications again: delete the folder (detaching 70 > 64 items).
            try await h.database.deleteFolder(id: folderID, accountID: id)
            #expect(try await h.database.pendingProjectionTargets(accountID: id).isEmpty)

            // Simulate full close/reopen lifecycle with lost notifications.
            try await core.suspendForBackground()
            try await core.resumeFromBackground(passphrase: h.databasePassphrase)
            #expect(try await settled(core, id) == .ready)

            let incrementalOverview = try await core.vaultOverview(accountID: id)
            let incrementalPage = try await core.querySummaries(accountID: id, request: .init(limit: 200))
            let incrementalOldSearch = try await core.querySummaries(accountID: id, request: .init(searchQuery: "Beta Finance", limit: 100))

            #expect(incrementalOverview.folders.isEmpty)
            #expect(incrementalOverview.unfiledCount == 73)
            #expect(incrementalPage.totalMatchedCount == 73)
            #expect(incrementalPage.items.allSatisfy { $0.folderID == nil })
            #expect(incrementalOldSearch.items.isEmpty)

            // Oracle comparison: delete the derived search index file and rebuild from scratch.
            _ = await core.lock(accountID: id)
            VaultSearchIndexDatabase.removeFiles(at: indexURL)
            _ = try await core.unlockWithMasterPassword(accountID: id, password: "test-only")
            #expect(try await settled(core, id) == .ready)

            let freshOverview = try await core.vaultOverview(accountID: id)
            let freshPage = try await core.querySummaries(accountID: id, request: .init(limit: 200))
            let freshOldSearch = try await core.querySummaries(accountID: id, request: .init(searchQuery: "Beta Finance", limit: 100))

            #expect(incrementalOverview == freshOverview)
            #expect(incrementalPage.items == freshPage.items)
            #expect(incrementalPage.totalMatchedCount == freshPage.totalMatchedCount)
            #expect(incrementalOldSearch.items == freshOldSearch.items)
        }
    }

    @Test("Suppressed-notification folder updates remain fresh in direct overview even while search index is unavailable")
    func lostNotificationMetadataFreshWhenSearchUnavailable() async throws {
        try await signInFixture { h, id, indexURL in
            let core = h.container
            let encOne = try await h.keyring.encryptString("Folder One", accountID: id).stringValue
            try await h.database.upsertFolders([
                FolderRow(id: "f-unavail", accountID: id, encName: encOne, revisionDate: "2026-01-01T00:00:00.000Z"),
            ])

            // Block index file path so search enters .unavailable.
            try FileManager.default.createDirectory(at: indexURL, withIntermediateDirectories: true)
            #expect(try await settled(core, id) == .unavailable)

            // First overview read loads metadata while unavailable.
            let first = try await core.interactiveVaultOverview(accountID: id)
            #expect(first.folders.map(\.name) == ["Folder One"])

            // Mutate folders directly in SQLCipher with zero runtime notifications.
            let encTwo = try await h.keyring.encryptString("Folder Two", accountID: id).stringValue
            let encThree = try await h.keyring.encryptString("Folder Three", accountID: id).stringValue
            try await h.database.upsertFolders([
                FolderRow(id: "f-unavail", accountID: id, encName: encTwo, revisionDate: "2026-01-02T00:00:00.000Z"),
                FolderRow(id: "f-second", accountID: id, encName: encThree, revisionDate: "2026-01-02T00:00:00.000Z"),
            ])

            let second = try await core.interactiveVaultOverview(accountID: id)
            #expect(second.folders.map(\.name) == ["Folder Three", "Folder Two"])
            #expect(try await core.searchIndexStatus(accountID: id) == .unavailable)

            try FileManager.default.removeItem(at: indexURL)
        }
    }

    @Test("Recent use only dirties autofillRecents without triggering search or credential rebuilds, while deleting a recent item dirties recents")
    func recentUseOnlyDoesNotRebuildSearchOrCredentials() async throws {
        try await signInFixture { h, id, _ in
            let core = h.container
            try await core.syncSearchIndex(accountID: id)
            await core.reconcileProjections(accountID: id)
            #expect(try await h.database.pendingProjectionTargets(accountID: id).isEmpty)

            let syncCountBefore = await core.searchIndexFullSyncCount(accountID: id)
            let deltaCountBefore = await core.searchIndexDeltaPatchCount(accountID: id)
            try await h.database.recordUse(of: "seed-0", accountID: id, context: "autofill")

            let pendingAfterUse = try await h.database.pendingProjectionTargets(accountID: id)
            #expect(Set(pendingAfterUse.keys) == [.autofillRecents])
            #expect(try await core.searchIndexStatus(accountID: id) == .ready)

            let page = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "Seed Item"))
            #expect(page.status == .ready && page.page.totalMatchedCount == 3)
            _ = try await core.interactiveVaultOverview(accountID: id)
            #expect(await core.searchIndexFullSyncCount(accountID: id) == syncCountBefore)
            #expect(await core.searchIndexDeltaPatchCount(accountID: id) == deltaCountBefore)

            // Reconcile recents, then delete the recently-used item directly without notifications.
            await core.reconcileProjections(accountID: id)
            #expect(try await h.database.pendingProjectionTargets(accountID: id).isEmpty)

            try await h.database.deleteCipher(id: "seed-0", accountID: id)
            let pendingAfterDelete = try await h.database.pendingProjectionTargets(accountID: id)
            #expect(pendingAfterDelete[.autofillRecents] != nil)
            #expect(pendingAfterDelete[.autofillSnapshot] != nil)
            #expect(pendingAfterDelete[.osCredentialStore] != nil)

            #expect(try await settled(core, id) == .ready)
            // Single-item deletion across a recent-use global revision gap heals via the certified
            // bounded delta fast path rather than a full O(N) rebuild.
            #expect(await core.searchIndexFullSyncCount(accountID: id) == syncCountBefore)
            #expect(await core.searchIndexDeltaPatchCount(accountID: id) == deltaCountBefore + 1)
            let afterDelete = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "Seed Item"))
            #expect(afterDelete.page.totalMatchedCount == 2)
            #expect(afterDelete.page.items.map(\.id) == ["seed-1", "seed-2"])
        }
    }

    @Test("Cold sink requires full build, failed A at rev N followed by B at rev N+1 publishes both, and disabled compacted sink recovers with full rebuild across reopen")
    func failedPrefixThenLaterEditAndColdSinkGuarantees() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("v5-conv-proj-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let key = Data(repeating: 0x5A, count: 32)
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("proj.sqlite"), passphrase: key)
        let accountID = "acct-proj"
        try await db.upsertAccount(AccountRow(
            id: accountID,
            email: "proj@example.test",
            serverURL: "https://vault.example.test",
            kdfType: 0,
            kdfIterations: 600_000
        ))

        struct State: Sendable {
            var failOS: Bool = false
            var fullCalls: [ProjectionTarget: Int] = [:]
            var deltaBatches: [(ProjectionTarget, Set<String>)] = []
        }
        let state = OSAllocatedUnfairLock(initialState: State())
        let coordinator = ProjectionCoordinator(database: db)

        let handlers = ProjectionCoordinator.Handlers(
            publishAutoFillSnapshot: { _ in
                state.withLock { $0.fullCalls[.autofillSnapshot, default: 0] += 1 }
                return true
            },
            publishAutoFillRecents: { _ in
                state.withLock { $0.fullCalls[.autofillRecents, default: 0] += 1 }
                return true
            },
            publishSSHIdentities: { _ in
                state.withLock { $0.fullCalls[.sshIdentities, default: 0] += 1 }
                return true
            },
            publishOSCredentialStore: { _ in
                state.withLock { s in
                    s.fullCalls[.osCredentialStore, default: 0] += 1
                    return !s.failOS
                }
            },
            publishDelta: { _, target, ids in
                state.withLock { s in
                    s.deltaBatches.append((target, Set(ids)))
                    if target == .osCredentialStore && s.failOS {
                        return false
                    }
                    return true
                }
            }
        )

        func makeCipher(_ id: String, favorite: Bool = false) -> CipherRow {
            CipherRow(
                id: id,
                accountID: accountID,
                type: CipherType.login.rawValue,
                favorite: favorite,
                revisionDate: "2026-01-01T00:00:00.000Z",
                creationDate: "2026-01-01T00:00:00.000Z",
                encName: "2.a|b|c"
            )
        }

        // Phase 1: Cold sink (applied == 0) must run a full publish, never a delta.
        try await db.upsertCiphers([makeCipher("seed")])
        await coordinator.reconcile(accountID: accountID, targets: [.osCredentialStore], handlers: handlers)
        let phase1 = state.withLock { ($0.fullCalls[.osCredentialStore] ?? 0, $0.deltaBatches.count) }
        #expect(phase1.0 == 1 && phase1.1 == 0)
        #expect(try await db.projectionCursors(accountID: accountID)[.osCredentialStore] == 1)

        // Phase 2: Failed A at rev 2 followed by B at rev 3 cannot be acknowledged by publishing B alone.
        state.withLock { $0.failOS = true }
        try await db.upsertCiphers([makeCipher("A")])
        await coordinator.reconcile(accountID: accountID, targets: [.osCredentialStore], handlers: handlers)
        #expect(try await db.projectionCursors(accountID: accountID)[.osCredentialStore] == 1)
        #expect(try await db.pendingProjectionTargets(accountID: accountID)[.osCredentialStore] == 2)

        state.withLock {
            $0.failOS = false
            $0.deltaBatches.removeAll()
        }
        try await db.upsertCiphers([makeCipher("B")])
        await coordinator.reconcile(accountID: accountID, targets: [.osCredentialStore], handlers: handlers)
        let phase2Batches = state.withLock { $0.deltaBatches }
        #expect(phase2Batches.count == 1)
        #expect(phase2Batches.first?.0 == .osCredentialStore)
        #expect(phase2Batches.first?.1 == Set(["A", "B"]))
        #expect(try await db.projectionCursors(accountID: accountID)[.osCredentialStore] == 3)
        #expect(try await db.pendingProjectionTargets(accountID: accountID)[.osCredentialStore] == nil)

        // Phase 3: Disabled sink + >64 item compaction + reopen + subsequent edit still forces full rebuild.
        state.withLock {
            $0.failOS = true
            $0.deltaBatches.removeAll()
        }
        let fullCallsBeforeCompaction = state.withLock { $0.fullCalls[.osCredentialStore] ?? 0 }
        for n in 0..<70 {
            try await db.upsertCiphers([makeCipher("bulk-\(n)")])
        }
        await coordinator.reconcile(accountID: accountID, targets: [.osCredentialStore], handlers: handlers)
        #expect(try await db.projectionCursors(accountID: accountID)[.osCredentialStore] == 3)
        #expect(try await db.projectionHasRebuildMarker(accountID: accountID, target: .osCredentialStore))

        try await db.suspendAndClose()
        try await db.reopen(passphrase: key)

        // One more single-item edit after reopen must retain the rebuild marker.
        try await db.upsertCiphers([makeCipher("after-reopen")])
        #expect(try await db.projectionHasRebuildMarker(accountID: accountID, target: .osCredentialStore))

        state.withLock {
            $0.failOS = false
            $0.deltaBatches.removeAll()
        }
        let fullBeforeRecovery = state.withLock { $0.fullCalls[.osCredentialStore] ?? 0 }
        await coordinator.reconcile(accountID: accountID, targets: [.osCredentialStore], handlers: handlers)
        let afterRecovery = state.withLock { ($0.fullCalls[.osCredentialStore] ?? 0, $0.deltaBatches.count) }
        #expect(afterRecovery.0 == fullBeforeRecovery + 1)
        #expect(afterRecovery.0 > fullCallsBeforeCompaction)
        #expect(afterRecovery.1 == 0)
        #expect(try await db.pendingProjectionTargets(accountID: accountID)[.osCredentialStore] == nil)
        try await db.suspendAndClose()
    }

    @Test("Suppressed-notification organization access change invalidates incremental search and matches fresh build")
    func lostNotificationOrganizationChangeInvalidatesAndMatchesFreshOracle() async throws {
        try await signInFixture { h, id, indexURL in
            let core = h.container
            let orgID = "org-access"
            let sample = try #require(try await h.database.cipher(id: "seed-0", accountID: id))
            let orgCipher = CipherRow(
                id: "org-item-1",
                accountID: id,
                type: sample.type,
                organizationID: orgID,
                revisionDate: sample.revisionDate,
                creationDate: sample.creationDate,
                encName: sample.encName,
                encBlob: sample.encBlob,
                encCipherKey: sample.encCipherKey
            )

            // Seed disabled org (no key) + org-owned item so initial index stores a placeholder.
            try await h.database.upsertOrganizations([
                OrganizationRow(id: orgID, accountID: id, name: "Corp", encOrgKey: nil, status: 0, enabled: false),
            ])
            try await h.database.upsertCiphers([orgCipher])
            try await core.syncSearchIndex(accountID: id)
            await core.reconcileProjections(accountID: id)

            let syncsBefore = await core.searchIndexFullSyncCount(accountID: id)
            let overviewBefore = try await core.vaultOverview(accountID: id)
            #expect(overviewBefore.organizations.first?.enabled == false)

            // Suppress all runtime notifications: update organization status/enabled directly in SQLCipher.
            try await h.database.upsertOrganizations([
                OrganizationRow(id: orgID, accountID: id, name: "Corp", encOrgKey: "2.org|key|mac", status: 2, enabled: true),
            ])
            #expect(try await h.database.projectionHasRebuildMarker(accountID: id, target: .autofillSnapshot))
            #expect(try await h.database.projectionHasRebuildMarker(accountID: id, target: .osCredentialStore))
            #expect(try await h.database.pendingProjectionTargets(accountID: id)[.sshIdentities] != nil)

            #expect(try await settled(core, id) == .ready)
            #expect(await core.searchIndexFullSyncCount(accountID: id) == syncsBefore + 1)

            let incrementalOverview = try await core.vaultOverview(accountID: id)
            let incrementalPage = try await core.querySummaries(accountID: id, request: .init(limit: 50))
            #expect(incrementalOverview.organizations.first?.enabled == true)

            // Compare against fresh rebuild from scratch.
            _ = await core.lock(accountID: id)
            VaultSearchIndexDatabase.removeFiles(at: indexURL)
            _ = try await core.unlockWithMasterPassword(accountID: id, password: "test-only")
            #expect(try await settled(core, id) == .ready)

            let freshOverview = try await core.vaultOverview(accountID: id)
            let freshPage = try await core.querySummaries(accountID: id, request: .init(limit: 50))
            #expect(incrementalOverview == freshOverview)
            #expect(incrementalPage.items == freshPage.items)
        }
    }

    @Test("Cross-account OS credential union preserves Account B while reconciling suppressed-notification mutations on Account A")
    func crossAccountOSUnionOracleAfterLostNotifications() async throws {
        let spy = SpyIdentityPublisher()
        let h = try VaultCoreTestHarness(identityPublisher: spy)
        defer { h.cleanup() }
        do {
            let userA = try h.server.addAccount(email: "union-a@example.test", password: "test-only")
            let userB = try h.server.addAccount(email: "union-b@example.test", password: "test-only")
            h.server.addCipher(email: userA.email, cipher: try h.server.makeCipherResponse(
                email: userA.email, id: "a-1", name: "App A1", username: "alice1",
                password: "pw", uris: ["https://a1.example.test"]
            ))
            h.server.addCipher(email: userA.email, cipher: try h.server.makeCipherResponse(
                email: userA.email, id: "a-2", name: "App A2", username: "alice2",
                password: "pw", uris: ["https://a2.example.test"]
            ))
            h.server.addCipher(email: userB.email, cipher: try h.server.makeCipherResponse(
                email: userB.email, id: "b-1", name: "App B1", username: "bob1",
                password: "pw", uris: ["https://b1.example.test"]
            ))

            guard case .authenticated(let acctA) = try await h.container.signIn(LoginRequest(
                serverURL: h.server.baseURLString, email: userA.email, password: userA.password
            )) else { throw VaultCoreError.notAuthenticated }
            guard case .authenticated(let acctB) = try await h.container.signIn(LoginRequest(
                serverURL: h.server.baseURLString, email: userB.email, password: userB.password
            )) else { throw VaultCoreError.notAuthenticated }

            _ = try await h.container.sync(accountID: acctA.id, forceFullSync: true)
            _ = try await h.container.sync(accountID: acctB.id, forceFullSync: true)
            try await h.container.syncSearchIndex(accountID: acctB.id)
            let bSyncsBefore = await h.container.searchIndexFullSyncCount(accountID: acctB.id)
            let bRevBefore = try await h.database.vaultRevisionState(accountID: acctB.id).revision

            #expect(Set(await spy.current.map(\.user)) == Set(["alice1", "alice2", "bob1"]))

            // Suppress notifications on Account A: delete a-2 directly in SQLCipher.
            try await h.database.deleteCipher(id: "a-2", accountID: acctA.id)
            #expect(try await h.database.pendingProjectionTargets(accountID: acctA.id)[.osCredentialStore] != nil)
            #expect(try await h.database.pendingProjectionTargets(accountID: acctB.id).isEmpty)

            // Reconcile only Account A (simulating restart/unlock catch-up).
            await h.container.reconcileProjections(accountID: acctA.id)
            #expect(try await h.database.pendingProjectionTargets(accountID: acctA.id).isEmpty)
            #expect(Set(await spy.current.map(\.user)) == Set(["alice1", "bob1"]))

            // Account B's revisions and search index remain completely untouched.
            #expect(try await h.database.vaultRevisionState(accountID: acctB.id).revision == bRevBefore)
            #expect(try await h.container.searchIndexStatus(accountID: acctB.id) == .ready)
            #expect(await h.container.searchIndexFullSyncCount(accountID: acctB.id) == bSyncsBefore)

            try await h.container.suspendForBackground()
        } catch {
            try? await h.container.suspendForBackground()
            throw error
        }
    }

    @Test("Coalesced ProjectionCoordinator rerun pairs pendingLease with pendingHandlers instead of obsolete handlers")
    func coalescedRerunPairsPendingLeaseAndHandlers() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("v5-conv-coalesce-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let key = Data(repeating: 0x6B, count: 32)
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("coalesce.sqlite"), passphrase: key)
        let accountID = "acct-coalesce"
        try await db.upsertAccount(AccountRow(
            id: accountID,
            email: "coalesce@example.test",
            serverURL: "https://vault.example.test",
            kdfType: 0,
            kdfIterations: 600_000
        ))
        let sessionID = UUID()
        try await db.upsertSession(AccountSessionRow(accountID: accountID, sessionID: sessionID, isActive: true))

        let lease1 = AccountSessionLease(accountID: accountID, sessionID: sessionID, generation: 1)
        let lease2 = AccountSessionLease(accountID: accountID, sessionID: sessionID, generation: 2)
        try await db.activateWriter(lease1)
        try await db.bumpVaultRevision(accountID: accountID, dirtyTargets: [.autofillSnapshot])

        actor Barrier {
            private var enteredWaiter: CheckedContinuation<Void, Never>?
            private var releaseWaiter: CheckedContinuation<Void, Never>?
            private var hasEntered = false
            private var isReleased = false

            func arriveAndWait() async {
                hasEntered = true
                enteredWaiter?.resume()
                enteredWaiter = nil
                guard !isReleased else { return }
                await withCheckedContinuation { releaseWaiter = $0 }
            }

            func waitForArrival() async {
                guard !hasEntered else { return }
                await withCheckedContinuation { enteredWaiter = $0 }
            }

            func release() {
                isReleased = true
                releaseWaiter?.resume()
                releaseWaiter = nil
            }
        }

        let barrier = Barrier()
        let recordedTags = OSAllocatedUnfairLock<[String]>(initialState: [])
        let coordinator = ProjectionCoordinator(database: db)

        let staleHandlers = ProjectionCoordinator.Handlers(
            publishAutoFillSnapshot: { _ in
                recordedTags.withLock { $0.append("lease1") }
                await barrier.arriveAndWait()
                return true
            },
            publishAutoFillRecents: { _ in true },
            publishSSHIdentities: { _ in true },
            publishOSCredentialStore: { _ in true }
        )

        let freshHandlers = ProjectionCoordinator.Handlers(
            publishAutoFillSnapshot: { _ in
                recordedTags.withLock { $0.append("lease2") }
                return true
            },
            publishAutoFillRecents: { _ in true },
            publishSSHIdentities: { _ in true },
            publishOSCredentialStore: { _ in true }
        )

        let first = Task {
            await coordinator.reconcile(
                accountID: accountID,
                targets: [.autofillSnapshot],
                handlers: staleHandlers,
                lease: lease1
            )
        }
        await barrier.waitForArrival()

        // Rotate writer lease to lease2 and enqueue a coalesced reconcile with freshHandlers.
        try await db.activateWriter(lease2)
        let second = Task {
            await coordinator.reconcile(
                accountID: accountID,
                targets: [.autofillSnapshot],
                handlers: freshHandlers,
                lease: lease2
            )
        }
        // Let the second caller register in the in-flight slot before releasing the first pass.
        try await Task.sleep(for: .milliseconds(20))
        await barrier.release()

        await first.value
        await second.value

        #expect(recordedTags.withLock { $0 } == ["lease1", "lease2"])
        #expect(try await db.pendingProjectionTargets(accountID: accountID)[.autofillSnapshot] == nil)
        try await db.suspendAndClose()
    }
}
