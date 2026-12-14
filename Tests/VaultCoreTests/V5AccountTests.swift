import Foundation
import Testing
import VaultCoreAPI
import VaultAutoFillEngine
import VaultPrimitives
@testable import VaultCore

@Suite("v5 account ownership and retention")
struct V5AccountTests {
    private func login(_ h: VaultCoreTestHarness, _ request: LoginRequest) async throws -> String {
        guard case .authenticated(let account) = try await h.container.signIn(request) else {
            throw VaultCoreError.notAuthenticated
        }
        return account.id
    }

    @Test("R1: end the session, retain a local-only login, then deliver it on reauthentication")
    func retainedSignOut() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let f = try h.server.addAccount(email: "retained@example.test", password: "test-only")
        let request = LoginRequest(serverURL: h.server.baseURLString, email: f.email, password: f.password)
        let id = try await login(h, request)
        _ = try await h.container.sync(accountID: id, forceFullSync: true)
        h.server.setOffline(true)
        let item = try await h.container.createCipher(accountID: id, draft: CipherCreateInput(
            type: .login, name: "Offline", login: PlaintextLogin(username: "local")
        ))
        let sessionOwner = h.container.sessionActor(for: id)
        try await h.container.signOut(accountID: id)
        #expect(h.container.sessionActor(for: id) === sessionOwner)
        #expect(!h.container.hasAccountRuntime(accountID: id))
        #expect(try await h.database.session(accountID: id) == nil)
        #expect(try await h.container.accounts().isEmpty)
        #expect(try await h.database.outbox(accountID: id).count == 1)
        #expect(try await h.database.cipher(id: item.id, accountID: id) != nil)
        #expect(h.server.ciphers(forEmail: f.email).isEmpty)
        // Force a fresh SQLCipher connection before reauthentication. No memory-only
        // namespace or command cache can satisfy these checks.
        try await h.database.suspendAndClose()
        let reopened = try VaultDatabase(databaseURL: h.databaseURL, passphrase: h.databasePassphrase)
        #expect(try await reopened.outbox(accountID: id).count == 1)
        #expect(try await reopened.remoteUserID(for: id) == f.accountID)
        #expect(try await reopened.session(accountID: id) == nil)
        try await reopened.suspendAndClose()
        try await h.database.reopen(passphrase: h.databasePassphrase)
        try await h.advancePastRetries()
        h.server.setOffline(false)
        #expect(try await login(h, request) == id)
        _ = try await h.container.sync(accountID: id, forceFullSync: true)
        #expect(h.server.ciphers(forEmail: f.email).count == 1)
        #expect(try await h.database.outbox(accountID: id).isEmpty)
    }

    @Test("Search, detail, edit and folder selection retain their IDs after an offline create is mapped")
    func localEntityIdentity() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let f = try h.server.addAccount(email: "local-ids@example.test", password: "test-only")
        let request = LoginRequest(serverURL: h.server.baseURLString, email: f.email, password: f.password)
        let id = try await login(h, request)
        h.server.setOffline(true)
        let folder = try await h.container.createFolder(accountID: id, name: "Work")
        let item = try await h.container.createCipher(accountID: id, draft: CipherCreateInput(
            type: .login, name: "Nebula", folderID: folder.id, favorite: true
        ))
        #expect(item.hasPendingChanges)
        try await h.advancePastRetries()
        h.server.setOffline(false)
        _ = try await h.container.sync(accountID: id, forceFullSync: true)
        let wireID = try await h.database.resolveCipherID(item.id, accountID: id)
        #expect(wireID != item.id)
        #expect(h.server.ciphers(forEmail: f.email).map(\.id) == [wireID])
        let wireFolder = try #require(try await h.database.resolveFolderID(folder.id, accountID: id))
        #expect(wireFolder != folder.id)
        #expect(h.server.ciphers(forEmail: f.email).first?.folderId == wireFolder)
        #expect(try await h.database.cipher(id: item.id, accountID: id)?.folderID == folder.id)
        #expect(try await h.database.cipher(id: wireID, accountID: id) == nil)
        #expect(try await h.database.folders(accountID: id).map(\.id) == [folder.id])
        try await h.container.signOut(accountID: id)
        try await h.database.suspendAndClose()
        try await h.database.reopen(passphrase: h.databasePassphrase)
        #expect(try await login(h, request) == id)
        _ = try await h.container.sync(accountID: id, forceFullSync: true)
        let page = try await h.container.querySummaries(accountID: id, request: SummaryQueryRequest(
            folderID: folder.id, searchQuery: "Nebula"))
        #expect(page.items.map(\.id) == [item.id])
        #expect(page.items.first?.folderID == folder.id)
        #expect(page.items.first?.hasPendingChanges == false)
        #expect(try await h.container.vaultOverview(accountID: id).pinnedSummaries.map(\.id) == [item.id])
        #expect(try await h.container.cipherDetail(accountID: id, cipherID: item.id).id == item.id)
        let editor = try await h.container.cipherEditDraft(accountID: id, cipherID: item.id, repromptPassword: nil)
        #expect(editor.cipherID == item.id)
        let base = try #require(editor.baseVersion)
        let updated = try await h.container.patchCipher(accountID: id, patch: CipherPatch(cipherID: item.id, name: "Galaxy"))
        #expect(updated.id == item.id)
        await #expect(throws: VaultCoreError.self) {
            var stale = CipherPatch(cipherID: item.id, name: "Stale")
            stale.expectedVersion = base
            _ = try await h.container.patchCipher(accountID: id, patch: stale)
        }
        #expect(try await h.container.cipherDetail(accountID: id, cipherID: item.id).name == "Galaxy")
        h.server.setOffline(true)
        _ = try await h.container.renameFolder(accountID: id, folderID: folder.id, name: "Projects")
        _ = try await h.container.patchCipher(accountID: id, patch: CipherPatch(cipherID: item.id, name: "Orbit"))
        let pending = try await h.database.outbox(accountID: id)
        let change = try #require(pending.first { $0.entityType == .cipher })
        #expect(change.entityID == item.id)
        #expect(try await h.database.outboxFolderID(id: change.id, accountID: id) == folder.id)
        #expect(try OutboxCipherPayload.decode(from: change.payloadJSON).folderId == folder.id)
        #expect(pending.contains { $0.entityType == .folder && $0.entityID == folder.id })
        try await h.advancePastRetries()
        h.server.setOffline(false)
        _ = try await h.container.sync(accountID: id, forceFullSync: true)
        _ = try await h.container.sync(accountID: id, forceFullSync: true)
        #expect(try await h.database.outbox(accountID: id).isEmpty)
        #expect(try await h.database.ciphers(accountID: id).map(\.id) == [item.id])
        #expect(try await h.container.cipherDetail(accountID: id, cipherID: item.id).name == "Orbit")
        #expect(h.server.ciphers(forEmail: f.email).first?.folderId == wireFolder)
        #expect(try await h.container.vaultOverview(accountID: id).folders.first?.name == "Projects")
        try await h.container.suspendForBackground()
    }

    @Test("R2: identical subjects on independent servers never share local state")
    func profileScopedAccount() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let other = MockBitwardenServer()
        let f = try h.server.addAccount(email: "first@example.test", password: "test-only")
        let g = try other.addAccount(id: f.accountID, email: "second@example.test", password: "other-only")
        let request = LoginRequest(serverURL: h.server.baseURLString, email: f.email, password: f.password)
        let a = try await login(h, request)
        let b = try await login(h, LoginRequest(serverURL: other.baseURLString, email: g.email, password: g.password))
        #expect(a != b)
        #expect(try await h.database.remoteUserID(for: a) == f.accountID)
        #expect(try await h.database.remoteUserID(for: b) == f.accountID)
        #expect(try await h.container.accounts().count == 2)
        guard a != b else { return }
        _ = try await h.container.createCipher(accountID: b, draft: CipherCreateInput(type: .login, name: "Second"))
        _ = try await h.container.sync(accountID: b, forceFullSync: true)
        #expect(other.ciphers(forEmail: g.email).count == 1)
        #expect(h.server.ciphers(forEmail: f.email).isEmpty)
        try await h.container.signOut(accountID: b)
        #expect(try await h.container.activeAccount()?.id == a)
        #expect(try await login(h, request) == a)
    }

    @Test("Removal requires a fresh assessment and never consumes pending work")
    func explicitRemoval() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let f = try h.server.addAccount(email: "remove@example.test", password: "test-only")
        let request = LoginRequest(serverURL: h.server.baseURLString, email: f.email, password: f.password)
        let id = try await login(h, request)
        let stale = try await h.container.assessRemoval(accountID: id)
        h.server.setOffline(true)
        _ = try await h.container.createCipher(accountID: id, draft: CipherCreateInput(type: .login, name: "Keep"))
        await #expect(throws: VaultCoreError.self) { try await h.container.removeFromDevice(stale) }
        let dirty = try await h.container.assessRemoval(accountID: id)
        #expect(dirty.queued == 1)
        await #expect(throws: VaultCoreError.self) { try await h.container.removeFromDevice(dirty) }
        #expect(try await h.database.outbox(accountID: id).count == 1)
        try await h.advancePastRetries()
        h.server.setOffline(false)
        _ = try await h.container.sync(accountID: id, forceFullSync: true)
        let confirmed = try await h.container.assessRemoval(accountID: id)
        try await h.container.removeFromDevice(confirmed)
        #expect(try await h.database.account(id: id) == nil)
        #expect(try await h.database.pendingRemovals().isEmpty)
        #expect(h.server.ciphers(forEmail: f.email).count == 1)
        let newID = try await login(h, request)
        #expect(newID != id)
        await #expect(throws: VaultCoreError.self) { try await h.container.removeFromDevice(confirmed) }
    }

    @Test("One import batch commits one revision; replay after a missing progress update is idempotent")
    func rowReceipts() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let f = try h.server.addAccount(email: "rows@example.test", password: "test-only")
        let id = try await login(h, LoginRequest(serverURL: h.server.baseURLString, email: f.email, password: f.password))
        h.server.setOffline(true)
        let before = try await h.database.vaultRevisionState(accountID: id)
        let rows = [PlaintextCipher(type: .login, name: "First"), PlaintextCipher(type: .login, name: "Second")]
        for _ in 0..<2 {
            try await h.container.commitImportedCiphers(accountID: id, drafts: rows, rowReceiptIDs: ["job:0", "job:1"])
        }
        #expect(try await h.database.ciphers(accountID: id).count == 2)
        #expect(try await h.database.outbox(accountID: id).count == 2)
        #expect(try await h.database.vaultRevisionState(accountID: id).revision == before.revision + 1)
    }

    @Test("Unimported extension saves survive repeated sign-outs and cannot be removed silently")
    func retainedInbox() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let f = try h.server.addAccount(email: "inbox@example.test", password: "test-only")
        let request = LoginRequest(serverURL: h.server.baseURLString, email: f.email, password: f.password)
        let id = try await login(h, request)
        let event = StagedPasswordSave(
            accountID: id, sessionID: UUID().uuidString, state: .confirmed, title: "Staged",
            serviceIdentifier: "login.example.com", username: "synthetic", password: "synthetic"
        )
        try await h.eventInbox.append(.passwordSaved(event))
        let pending = try await h.container.assessRemoval(accountID: id)
        #expect(pending.staged == 1)
        await #expect(throws: VaultCoreError.self) { try await h.container.removeFromDevice(pending) }
        for _ in 0..<5 {
            try await h.container.signOut(accountID: id)
            #expect(try await login(h, request) == id)
        }
        #expect(try await h.container.drainPasskeyHandoffs(accountID: id) == 1)
        try await h.eventInbox.append(.passwordSaved(event))
        #expect(try await h.container.drainPasskeyHandoffs(accountID: id) == 0)
        #expect(try await h.database.ciphers(accountID: id).count == 1)
        #expect(try await h.eventInbox.pendingEventFileCount(accountID: id) == 0)
    }

    @Test("An import review cannot mutate the vault before confirmation")
    func previewAndDiscard() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let f = try h.server.addAccount(email: "preview@example.test", password: "test-only")
        let id = try await login(h, LoginRequest(serverURL: h.server.baseURLString, email: f.email, password: f.password))
        let data = Data("name,url,username,password,note\nDemo,https://demo.example.test,demo,sample,test\n".utf8)
        let review = try await h.container.reviewImport(accountID: id, data: data, format: .browserCSV, password: nil, destination: nil)
        #expect(review.items == 1)
        #expect(try await h.database.ciphers(accountID: id).isEmpty)
        #expect(try await h.container.unfinishedImports(accountID: id).isEmpty)
        let store = try #require(h.container.transferCheckpointStore())
        let plan = try TransferImportPlan.build(from: data, format: .browserCSV)
        let job = TransferImportCheckpoint(
            accountID: id, sourceFingerprint: plan.sourceFingerprint, format: .browserCSV, destinationFolderID: nil,
            totalFolderCount: 0, totalCipherCount: 1, batchSize: 1, skippedCount: 0
        )
        try store.save(job)
        #expect(try await h.container.assessRemoval(accountID: id).unfinishedImports == 1)
        try await h.container.forgetImport(accountID: id, jobID: job.jobID)
        #expect(try await h.container.unfinishedImports(accountID: id).isEmpty)
        #expect(try await h.database.outbox(accountID: id).isEmpty)
    }

    @Test("A stale sync cannot recreate a signed-out account or replace a new session")
    func staleCommit() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let f = try h.server.addAccount(email: "stale@example.test", password: "test-only")
        let request = LoginRequest(serverURL: h.server.baseURLString, email: f.email, password: f.password)
        let id = try await login(h, request)
        let old = try await h.container.activeLease(for: id)
        try await h.container.signOut(accountID: id)
        #expect(try await login(h, request) == id)
        let stale = SyncBatch(accountID: id, account: AccountRow(id: id, email: "obsolete@example.test"))
        await #expect(throws: VaultCoreError.locked) {
            try await h.database.applySyncBatch(stale, permit: .session(old), coverage: nil)
        }
        #expect(try await h.database.account(id: id)?.email == f.email)
    }

    @Test("Claimed creates retain the exact POST and only the latest dependent edit")
    func editDuringUncertainCreate() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let f = try h.server.addAccount(email: "successor@example.test", password: "test-only")
        let id = try await login(h, LoginRequest(serverURL: h.server.baseURLString, email: f.email, password: f.password))
        h.server.setOffline(true)
        let saved = try await h.container.createCipher(accountID: id, draft: CipherCreateInput(type: .login, name: "Initial"))
        // Local acceptance does not imply a completed offline transport attempt.
        let engine = try await h.container.syncEngine(for: id)
        try await engine.runExclusiveWithSync(accountID: id) {}
        let pending = try #require(try await h.container.pendingChanges(accountID: id).first)
        #expect(pending.attemptCount == 1)
        #expect(pending.status == .retryScheduled)
        #expect(pending.retryAt != nil)
        let create = try #require(try await h.database.outbox(accountID: id).first)
        #expect(try await h.database.setOutboxIssue(expected: create, issue: .unconfirmedCreate))
        for title in ["Edit 1", "Edit 2"] {
            _ = try await h.container.patchCipher(accountID: id, patch: CipherPatch(cipherID: saved.id, name: title))
        }
        let rows = try await h.database.outbox(accountID: id)
        #expect(rows.map(\.opType) == [.create, .update])
        #expect(rows.first?.payloadJSON == create.payloadJSON)
        #expect(try await h.container.cipherDetail(accountID: id, cipherID: saved.id).name == "Edit 2")
        try await h.advancePastRetries()
        h.server.setOffline(false)
        _ = try await h.container.sync(accountID: id, forceFullSync: true)
        #expect(h.server.ciphers(forEmail: f.email).isEmpty)
        #expect(try await h.database.outbox(accountID: id).count == 2)
    }

    @Test("Local saves and reads finish while the network delivery lane remains indefinitely suspended", .timeLimit(.minutes(1)))
    func pausedDeliveryLane() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let f = try h.server.addAccount(email: "held@example.test", password: "test-only")
        let id = try await login(h, LoginRequest(serverURL: h.server.baseURLString, email: f.email, password: f.password))
        let engine = try await h.container.syncEngine(for: id)
        let entered = AsyncStream<Void>.makeStream()
        let release = AsyncStream<Void>.makeStream()
        let barrier = Task {
            try await engine.runExclusiveWithSync(accountID: id) {
                entered.continuation.finish()
                for await _ in release.stream { break }
            }
        }
        defer { release.continuation.finish(); barrier.cancel() }
        for await _ in entered.stream { break }
        let item = try await h.container.createCipher(accountID: id, draft: CipherCreateInput(type: .login, name: "Local"))
        let send = try await h.container.createSend(accountID: id, draft: SendDraftInput(
            type: .text, name: "Draft", text: "Fixture", deletionDate: Date().addingTimeInterval(3600)
        ), fileURL: nil)
        #expect(item.hasPendingChanges)
        #expect(send.publicationState == .draftPendingPublish)
        #expect(send.shareURL == nil)
        #expect(try await h.container.cipherDetail(accountID: id, cipherID: item.id).name == "Local")
        #expect(try await h.database.pendingChangeSummaries(accountID: id).map(\.status) == [.queued, .queued])
        #expect(h.server.ciphers(forEmail: f.email).isEmpty)
        release.continuation.finish()
        try await barrier.value
        _ = try await h.container.sync(accountID: id, forceFullSync: true)
        #expect(try await h.container.pendingChanges(accountID: id).isEmpty)
        #expect(h.server.ciphers(forEmail: f.email).count == 1)
        let published = try await h.container.listSends(accountID: id)
        #expect(published.map(\.id) == [send.id])
        #expect(published.first?.hasConfirmedShareLink == true)
    }

    @Test("Provider preferences are a single versioned projection and missing values grant nothing")
    func providerProjection() throws {
        let name = "provider-fixture-" + UUID().uuidString
        let defaults = try #require(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        typealias Preferences = OpenVaultConstants.Preference
        #expect(!Preferences.shouldCopyCodeAfterFill(in: defaults))
        #expect(!Preferences.isConditionalPasskeyUpgradeEnabled(in: defaults))
        try Preferences.publishProviderPolicy(revision: 1, copyCode: true, conditionalUpgrade: true, in: defaults)
        #expect(Preferences.shouldCopyCodeAfterFill(in: defaults))
        #expect(Preferences.isConditionalPasskeyUpgradeEnabled(in: defaults))
        try Preferences.publishProviderPolicy(revision: 2, copyCode: false, conditionalUpgrade: false, in: defaults)
        #expect(!Preferences.shouldCopyCodeAfterFill(in: defaults))
        #expect(!Preferences.isConditionalPasskeyUpgradeEnabled(in: defaults))
    }
}
