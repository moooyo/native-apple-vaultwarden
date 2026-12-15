import Foundation
import os
import Testing
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("Derived refresh, search index oracle, and multi-account credential union", .timeLimit(.minutes(1)))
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

    private func signInFixture(
        _ body: (VaultCoreTestHarness, String) async throws -> Void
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
            try await body(h, account.id)
            try await h.container.suspendForBackground()
        } catch {
            try? await h.container.suspendForBackground()
            throw error
        }
    }

    @Test("Suppressed-notification folder rename and >64-item folder delete recover and match a fresh index oracle across reopen")
    func lostNotificationFolderRenameAndStructuralDeleteMatchFreshOracle() async throws {
        try await signInFixture { h, id in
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
            await core.refreshDerivedProjections(accountID: id, targets: DerivedProjectionTarget.all)

            let beforeRename = try await core.vaultOverview(accountID: id)
            #expect(beforeRename.folders.map(\.name) == ["Alpha Ops"])
            #expect(beforeRename.folders.first?.itemCount == 70)
            #expect(beforeRename.unfiledCount == 3)
            let beforeSearch = try await core.querySummaries(accountID: id, request: .init(searchQuery: "Alpha Ops", limit: 100))
            #expect(beforeSearch.totalMatchedCount == 70)

            // Rename folder directly in SQLCipher without runtime notifications.
            let encBeta = try await h.keyring.encryptString("Beta Finance", accountID: id).stringValue
            try await h.database.upsertFolders([
                FolderRow(id: folderID, accountID: id, encName: encBeta, revisionDate: "2026-01-02T00:00:00.000Z"),
            ])

            let immediateAfterRename = try await core.vaultOverview(accountID: id)
            #expect(immediateAfterRename.folders.map(\.name) == ["Beta Finance"])
            #expect(immediateAfterRename.folders.first?.itemCount == 70)

            let newFolderHits = try await core.querySummaries(accountID: id, request: .init(searchQuery: "Beta Finance", limit: 100))
            #expect(newFolderHits.totalMatchedCount == 70)
            let oldFolderHits = try await core.querySummaries(accountID: id, request: .init(searchQuery: "Alpha Ops", limit: 100))
            #expect(oldFolderHits.items.isEmpty)

            // Delete folder (detaching 70 > 64 items) and reopen database.
            try await h.database.deleteFolder(id: folderID, accountID: id)
            try await core.suspendForBackground()
            try await core.resumeFromBackground(passphrase: h.databasePassphrase)

            let incrementalOverview = try await core.vaultOverview(accountID: id)
            let incrementalPage = try await core.querySummaries(accountID: id, request: .init(limit: 200))
            let incrementalOldSearch = try await core.querySummaries(accountID: id, request: .init(searchQuery: "Beta Finance", limit: 100))

            #expect(incrementalOverview.folders.isEmpty)
            #expect(incrementalOverview.unfiledCount == 73)
            #expect(incrementalPage.totalMatchedCount == 73)
            #expect(incrementalPage.items.allSatisfy { $0.folderID == nil })
            #expect(incrementalOldSearch.items.isEmpty)

            // Oracle comparison: lock (wiping in-memory index) and rebuild from scratch on unlock.
            _ = await core.lock(accountID: id)
            #expect(await core.hasLoadedInMemoryIndex(accountID: id) == false)
            _ = try await core.unlockWithMasterPassword(accountID: id, password: "test-only")

            let freshOverview = try await core.vaultOverview(accountID: id)
            let freshPage = try await core.querySummaries(accountID: id, request: .init(limit: 200))
            let freshOldSearch = try await core.querySummaries(accountID: id, request: .init(searchQuery: "Beta Finance", limit: 100))

            #expect(incrementalOverview == freshOverview)
            #expect(incrementalPage.items == freshPage.items)
            #expect(incrementalPage.totalMatchedCount == freshPage.totalMatchedCount)
            #expect(incrementalOldSearch.items == freshOldSearch.items)
        }
    }

    @Test("Recent use does not trigger a full search index rebuild, while deleting a cipher updates search")
    func recentUseOnlyDoesNotRebuildSearch() async throws {
        try await signInFixture { h, id in
            let core = h.container
            try await core.syncSearchIndex(accountID: id)

            let syncCountBefore = await core.searchIndexFullSyncCount(accountID: id)
            try await h.database.recordUse(of: "seed-0", accountID: id, context: "autofill")

            let page = try await core.querySummaries(accountID: id, request: .init(searchQuery: "Seed Item"))
            #expect(page.totalMatchedCount == 3)
            _ = try await core.vaultOverview(accountID: id)
            #expect(await core.searchIndexFullSyncCount(accountID: id) == syncCountBefore)

            try await h.database.deleteCipher(id: "seed-0", accountID: id)
            let afterDelete = try await core.querySummaries(accountID: id, request: .init(searchQuery: "Seed Item"))
            #expect(afterDelete.totalMatchedCount == 2)
            #expect(afterDelete.items.map(\.id) == ["seed-1", "seed-2"])
        }
    }

    @Test("Suppressed-notification organization access change invalidates incremental search and matches fresh build")
    func lostNotificationOrganizationChangeInvalidatesAndMatchesFreshOracle() async throws {
        try await signInFixture { h, id in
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

            try await h.database.upsertOrganizations([
                OrganizationRow(id: orgID, accountID: id, name: "Corp", encOrgKey: nil, status: 0, enabled: false),
            ])
            try await h.database.upsertCiphers([orgCipher])
            try await core.syncSearchIndex(accountID: id)

            let overviewBefore = try await core.vaultOverview(accountID: id)
            #expect(overviewBefore.organizations.first?.enabled == false)

            try await h.database.upsertOrganizations([
                OrganizationRow(id: orgID, accountID: id, name: "Corp", encOrgKey: "2.org|key|mac", status: 2, enabled: true),
            ])

            let incrementalOverview = try await core.vaultOverview(accountID: id)
            let incrementalPage = try await core.querySummaries(accountID: id, request: .init(limit: 50))
            #expect(incrementalOverview.organizations.first?.enabled == true)

            _ = await core.lock(accountID: id)
            _ = try await core.unlockWithMasterPassword(accountID: id, password: "test-only")

            let freshOverview = try await core.vaultOverview(accountID: id)
            let freshPage = try await core.querySummaries(accountID: id, request: .init(limit: 50))
            #expect(incrementalOverview == freshOverview)
            #expect(incrementalPage.items == freshPage.items)
        }
    }

    @Test("Cross-account OS credential union preserves Account B while refreshing Account A")
    func crossAccountOSUnionPreservesSiblingAccount() async throws {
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
            let bRevBefore = await h.database.currentRevision(accountID: acctB.id)

            #expect(Set(await spy.current.map(\.user)) == Set(["alice1", "alice2", "bob1"]))

            try await h.database.deleteCipher(id: "a-2", accountID: acctA.id)
            await h.container.refreshDerivedProjections(accountID: acctA.id, targets: DerivedProjectionTarget.all)
            #expect(Set(await spy.current.map(\.user)) == Set(["alice1", "bob1"]))

            // Account B's revisions and search index remain completely untouched.
            #expect(await h.database.currentRevision(accountID: acctB.id) == bRevBefore)
            #expect(await h.container.searchIndexFullSyncCount(accountID: acctB.id) == bSyncsBefore)

            try await h.container.suspendForBackground()
        } catch {
            try? await h.container.suspendForBackground()
            throw error
        }
    }

    @Test("Coalesced DerivedProjectionRefresher rerun uses latest pendingHandlers instead of obsolete handlers")
    func coalescedRerunUsesPendingHandlers() async throws {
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
        let refresher = DerivedProjectionRefresher(accountID: "acct-coalesce")

        let staleHandlers = DerivedProjectionRefresher.Handlers(
            publishAutoFillSnapshot: { _ in
                recordedTags.withLock { $0.append("pass1") }
                await barrier.arriveAndWait()
                return true
            },
            publishSSHIdentities: { _ in true },
            publishOSCredentialStore: { _ in true }
        )

        let freshHandlers = DerivedProjectionRefresher.Handlers(
            publishAutoFillSnapshot: { _ in
                recordedTags.withLock { $0.append("pass2") }
                return true
            },
            publishSSHIdentities: { _ in true },
            publishOSCredentialStore: { _ in true }
        )

        let first = Task {
            await refresher.refresh(targets: [.autofillSnapshot], handlers: staleHandlers)
        }
        await barrier.waitForArrival()

        let second = Task {
            await refresher.refresh(targets: [.autofillSnapshot], handlers: freshHandlers)
        }
        try await Task.sleep(for: .milliseconds(20))
        await barrier.release()

        await first.value
        await second.value

        #expect(recordedTags.withLock { $0 } == ["pass1", "pass2"])
        #expect(await refresher.pendingDirtyTargets().isEmpty)
    }
}
