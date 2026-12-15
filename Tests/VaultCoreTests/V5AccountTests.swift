import Foundation
import Testing
import VaultCoreAPI
import VaultAutoFillEngine
import VaultPrimitives
@testable import VaultCore

@Suite("Account ownership, isolation, sign-out wipe, and online-first mutations")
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

    @Test("Sign-out immediately wipes local account cache, inbox, and session without deleting server data")
    func signOutWipesLocalCache() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let f = try h.server.addAccount(email: "signout-wipe@example.test", password: "test-only")
        let request = LoginRequest(serverURL: h.server.baseURLString, email: f.email, password: f.password)
        let id = try await login(h, request)
        _ = try await h.container.createCipher(accountID: id, draft: CipherCreateInput(type: .login, name: "Keep"))
        _ = try await h.container.sync(accountID: id, forceFullSync: true)

        let event = StagedPasswordSave(
            accountID: id, sessionID: UUID().uuidString, state: .confirmed, title: "Staged",
            serviceIdentifier: "login.example.com", username: "synthetic", password: "synthetic"
        )
        try await h.eventInbox.append(.passwordSaved(event))

        try await h.container.signOut(accountID: id)
        #expect(try await h.database.account(id: id) == nil)
        #expect(try await h.database.session(accountID: id) == nil)
        #expect(try await h.database.ciphers(accountID: id).isEmpty)
        #expect(try await h.eventInbox.pendingEventFileCount(accountID: id) == 0)
        #expect(h.server.ciphers(forEmail: f.email).count == 1)

        // Signing back in rebuilds the local cache cleanly from the server.
        let restoredID = try await login(h, request)
        _ = try await h.container.sync(accountID: restoredID, forceFullSync: true)
        #expect(try await h.database.ciphers(accountID: restoredID).count == 1)
    }

    @Test("An import preview cannot mutate the vault before confirmation")
    func previewDoesNotMutateVault() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let f = try h.server.addAccount(email: "preview@example.test", password: "test-only")
        let id = try await login(h, LoginRequest(serverURL: h.server.baseURLString, email: f.email, password: f.password))
        let data = Data("name,url,username,password,note\nDemo,https://demo.example.test,demo,sample,test\n".utf8)
        let preview = try await h.container.previewImport(
            accountID: id, data: data, format: .browserCSV, password: nil, destinationFolderID: nil
        )
        #expect(preview.itemCount == 1)
        #expect(preview.folderCount == 0)
        #expect(preview.skippedCount == 0)
        #expect(try await h.database.ciphers(accountID: id).isEmpty)
        #expect(h.server.ciphers(forEmail: f.email).isEmpty)
    }

    @Test("A stale session lease is rejected after sign-out and re-login")
    func staleLeaseRejectedAfterSignOut() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let f = try h.server.addAccount(email: "stale@example.test", password: "test-only")
        let request = LoginRequest(serverURL: h.server.baseURLString, email: f.email, password: f.password)
        let id = try await login(h, request)
        let old = try await h.container.activeLease(for: id)
        try await h.container.signOut(accountID: id)
        let reauthed = try await login(h, request)
        #expect(await h.container.isLeaseActive(old) == false)
        await #expect(throws: VaultCoreError.locked) {
            _ = try await h.container.sync(lease: old, forceFullSync: true)
        }
        #expect(try await h.database.account(id: reauthed)?.email == f.email)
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
