import Foundation
import Testing
import VaultCoreAPI
import VaultAutoFillEngine
import VaultPrimitives
@testable import VaultCore

@Suite("Account ownership, isolation, and online-first mutations")
struct V5AccountTests {
    private func login(_ h: VaultCoreTestHarness, _ request: LoginRequest) async throws -> String {
        guard case .authenticated(let account) = try await h.container.signIn(request) else {
            throw VaultCoreError.notAuthenticated
        }
        return account.id
    }

    @Test("Offline cipher mutations fail closed without mutating local cache")
    func offlineMutationsFailClosed() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let f = try h.server.addAccount(email: "offline-fail@example.test", password: "test-only")
        let request = LoginRequest(serverURL: h.server.baseURLString, email: f.email, password: f.password)
        let id = try await login(h, request)
        _ = try await h.container.sync(accountID: id, forceFullSync: true)

        h.server.setOffline(true)
        await #expect(throws: VaultCoreError.offline) {
            _ = try await h.container.createCipher(accountID: id, draft: CipherCreateInput(
                type: .login, name: "Offline", login: PlaintextLogin(username: "local")
            ))
        }
        #expect(try await h.database.ciphers(accountID: id).isEmpty)
        #expect(h.server.ciphers(forEmail: f.email).isEmpty)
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

    @Test("Explicit account removal clears local database row cleanly")
    func explicitRemoval() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let f = try h.server.addAccount(email: "remove@example.test", password: "test-only")
        let request = LoginRequest(serverURL: h.server.baseURLString, email: f.email, password: f.password)
        let id = try await login(h, request)
        _ = try await h.container.createCipher(accountID: id, draft: CipherCreateInput(type: .login, name: "Keep"))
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

    @Test("Unimported extension saves survive repeated sign-outs and drain directly to server when online")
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
        #expect(h.server.ciphers(forEmail: f.email).count == 1)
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
