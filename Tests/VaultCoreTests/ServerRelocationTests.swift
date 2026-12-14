import Foundation
import Testing
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("Server profile relocation")
struct ServerRelocationTests {
    private let email = "move@example.test"
    private let password = "test-only"

    private func request(_ server: MockBitwardenServer, code: String? = nil,
                         headers: [String: String]? = nil) -> LoginRequest {
        LoginRequest(serverURL: server.baseURLString, email: email, password: password,
                     twoFactorProvider: code == nil ? nil : .authenticator, twoFactorToken: code,
                     homelabConfig: headers.map { HomelabNetworkConfigPatch(customHeaders: $0) })
    }

    private func fixture(_ run: (VaultCoreTestHarness, String, MockBitwardenServer) async throws -> Void) async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        try h.server.addAccount(email: email, password: password)
        guard case .authenticated(let account) = try await h.container.signIn(request(h.server, headers: ["X-Source-Only": "local"])) else {
            throw VaultCoreError.notAuthenticated
        }
        let destination = MockBitwardenServer()
        do {
            try await run(h, account.id, destination)
        } catch {
            try? await h.container.suspendForBackground()
            throw error
        }
        try await h.container.suspendForBackground()
    }

    private func preview(_ h: VaultCoreTestHarness, id: String, target: MockBitwardenServer) async throws -> ServerRelocationPreview {
        try await h.container.previewServerRelocation(accountID: id, serverURL: target.baseURLString, identityURL: nil, apiURL: nil)
    }

    @Test("A verified move keeps identity and offline input, resets the watermark and never forwards old headers")
    func moveOfflineVault() async throws {
        try await fixture { h, id, target in
            let original = try await h.container.createCipher(accountID: id, draft: CipherCreateInput(type: .login, name: "Existing"))
            _ = try await h.container.sync(accountID: id, forceFullSync: true)
            try target.restoreFixture(from: h.server, email: email)
            let oldLease = try await h.container.activeLease(for: id)
            let oldProfile = try await h.database.relocationSource(lease: oldLease, destination: ServerRoute(
                ServerEnvironment(baseURL: URL(string: target.baseURLString)!))).profileID
            h.server.setOffline(true)
            let local = try await h.container.createCipher(accountID: id, draft: CipherCreateInput(type: .secureNote, name: "Offline"))
            // Review a known offline draft, not an outstanding dispatch.
            let engine = try await h.container.syncEngine(for: id)
            try await engine.runExclusiveWithSync(accountID: id) {}
            let ticket = try await preview(h, id: id, target: target)
            #expect(ticket.queuedChanges == 1 && ticket.canRelocate)
            #expect(target.requestCount == 0)
            guard case .authenticated(let moved) = try await h.container.confirmServerRelocation(
                ticket, request: request(target, headers: ["X-Destination": "target"])) else {
                Issue.record("Expected a verified move")
                return
            }
            #expect(moved.id == id && moved.serverURL == target.baseURLString)
            #expect(try await h.container.accounts().count == 1)
            #expect(try await h.database.syncState(accountID: id) == nil)
            #expect(try await !h.database.accepts(oldLease))
            let lease = try await h.container.activeLease(for: id)
            #expect(lease.sessionID != oldLease.sessionID)
            let sourceRoute = try ServerRoute(ServerEnvironment(baseURL: URL(string: h.server.baseURLString)!))
            #expect(try await h.database.relocationSource(lease: lease, destination: sourceRoute).profileID == oldProfile)
            let settings = try await h.container.homelabNetworkConfig(accountID: id)
            #expect(settings.customHeaderNames == ["X-Destination"])
            #expect(settings.notificationsURL == nil && settings.iconsURL == nil)
            #expect(try await h.container.sessionTokenStore.homelabSecrets(accountID: id) == nil)
            let requests = target.requestCount
            #expect(try await h.container.retryPendingDelivery(lease: oldLease))
            await #expect(throws: VaultCoreError.self) { _ = try await h.container.sync(lease: oldLease, forceFullSync: true) }
            await #expect(throws: NetworkingError.self) {
                _ = try await h.container.refreshAccessGrant(accountID: id, lease: oldLease)
            }
            #expect(target.requestCount == requests)
            #expect(try await h.container.cipherDetail(accountID: id, cipherID: original.id).name == "Existing")
            #expect(try await h.container.cipherDetail(accountID: id, cipherID: local.id).name == "Offline")
            try await h.advancePastRetries()
            _ = try await h.container.sync(accountID: id, forceFullSync: false)
            #expect(try await h.container.pendingChanges(accountID: id).isEmpty)
            #expect(h.server.ciphers(forEmail: email).count == 1)
            #expect(target.ciphers(forEmail: email).count == 2)
            #expect(!target.sawSourceHeader)
            await #expect(throws: VaultCoreError.self) {
                _ = try await h.container.confirmServerRelocation(ticket, request: request(target))
            }
            try await h.container.signOut(accountID: id)
            try await h.database.suspendAndClose()
            try await h.database.reopen(passphrase: h.databasePassphrase)
            guard case .authenticated(let restored) = try await h.container.signIn(request(target)) else {
                throw VaultCoreError.notAuthenticated
            }
            #expect(restored.id == id)
            #expect(try await h.container.cipherDetail(accountID: id, cipherID: local.id).name == "Offline")
        }
    }

    @Test("Same email and subject with different vault keys cannot claim the retained account")
    func unrelatedServer() async throws {
        try await fixture { h, id, target in
            let subject = try await h.database.remoteUserID(for: id)
            try target.addAccount(id: subject, email: email, password: password)
            let original = try await h.container.activeLease(for: id)
            let ticket = try await preview(h, id: id, target: target)
            await #expect(throws: VaultCoreError.self) {
                _ = try await h.container.confirmServerRelocation(ticket, request: request(target))
            }
            #expect(try await h.database.accepts(original))
            #expect(try await h.container.activeAccount()?.serverURL == h.server.baseURLString)
            #expect(try await h.container.homelabNetworkConfig(accountID: id).customHeaderNames == ["X-Source-Only"])
            #expect(!target.sawSourceHeader)
            guard case .authenticated(let separate) = try await h.container.signIn(request(target)) else {
                throw VaultCoreError.notAuthenticated
            }
            #expect(separate.id != id)
            _ = try await h.container.switchActiveAccount(accountID: id)
            await #expect(throws: VaultCoreError.self) { _ = try await preview(h, id: id, target: target) }
        }
    }

    @Test("The reviewed route, queue, login and one-use consent must still match before any network request")
    func staleReview() async throws {
        try await fixture { h, id, target in
            try target.restoreFixture(from: h.server, email: email)
            await #expect(throws: VaultCoreError.self) { _ = try await preview(h, id: id, target: h.server) }
            let first = try await preview(h, id: id, target: target)
            await h.container.cancelServerRelocation(first)
            await #expect(throws: VaultCoreError.self) { _ = try await h.container.confirmServerRelocation(first, request: request(target)) }
            let changed = try await preview(h, id: id, target: target)
            let split = LoginRequest(serverURL: target.baseURLString, identityURL: target.baseURLString + "/other", email: email, password: password)
            await #expect(throws: VaultCoreError.self) { _ = try await h.container.confirmServerRelocation(changed, request: split) }
            let pending = try await preview(h, id: id, target: target)
            h.server.setOffline(true)
            _ = try await h.container.createCipher(accountID: id, draft: CipherCreateInput(type: .login, name: "New work"))
            await #expect(throws: VaultCoreError.self) { _ = try await h.container.confirmServerRelocation(pending, request: request(target)) }
            let stale = try await preview(h, id: id, target: target)
            _ = await h.container.lock(accountID: id)
            _ = try await h.container.unlockWithMasterPassword(accountID: id, password: password)
            await #expect(throws: VaultCoreError.self) { _ = try await h.container.confirmServerRelocation(stale, request: request(target)) }
            #expect(target.requestCount == 0)
            #expect(try await h.container.pendingChanges(accountID: id).count == 1)
        }
    }

    @Test("A stale destination backup cannot infer item deletion")
    func incompleteTarget() async throws {
        try await fixture { h, id, target in
            let item = try await h.container.createCipher(accountID: id, draft: CipherCreateInput(type: .login, name: "Keep"))
            _ = try await h.container.sync(accountID: id, forceFullSync: true)
            try target.restoreFixture(from: h.server, email: email, includeItems: false)
            let ticket = try await preview(h, id: id, target: target)
            await #expect(throws: VaultCoreError.self) { _ = try await h.container.confirmServerRelocation(ticket, request: request(target)) }
            #expect(try await h.container.cipherDetail(accountID: id, cipherID: item.id).name == "Keep")
            #expect(try await h.container.activeAccount()?.serverURL == h.server.baseURLString)
        }
    }

    @Test("A shared profile moves only the reviewed account and preserves the challenge across 2FA")
    func sharedProfile() async throws {
        try await fixture { h, id, target in
            let other = try h.server.addAccount(email: "other@example.test", password: password)
            guard case .authenticated(let sibling) = try await h.container.signIn(LoginRequest(
                serverURL: h.server.baseURLString, email: other.email, password: password)) else { throw VaultCoreError.notAuthenticated }
            _ = try await h.container.switchActiveAccount(accountID: id)
            try target.restoreFixture(from: h.server, email: email, twoFactorCode: "123456")
            let stale = try await preview(h, id: id, target: target)
            _ = try await h.container.switchActiveAccount(accountID: sibling.id)
            _ = try await h.container.switchActiveAccount(accountID: id)
            await #expect(throws: VaultCoreError.self) {
                _ = try await h.container.confirmServerRelocation(stale, request: request(target))
            }
            #expect(target.requestCount == 0)
            let ticket = try await preview(h, id: id, target: target)
            #expect(ticket.otherAccountsOnSource == 1)
            guard case .twoFactorRequired = try await h.container.confirmServerRelocation(ticket, request: request(target)) else {
                Issue.record("Expected a pending challenge")
                return
            }
            #expect(try await h.container.activeAccount()?.serverURL == h.server.baseURLString)
            guard case .authenticated(let account) = try await h.container.confirmServerRelocation(ticket, request: request(target, code: "123456")) else {
                throw VaultCoreError.notAuthenticated
            }
            #expect(account.id == id)
            #expect(try await h.container.accounts().count == 2)
            #expect(try await h.database.account(id: sibling.id)?.serverURL == h.server.baseURLString)
            _ = try await h.container.sync(accountID: sibling.id, forceFullSync: true)
            _ = try await h.container.sync(accountID: id, forceFullSync: true)
        }
    }

    @Test("Unsettled Sends, staged events, incomplete imports and uploads stop the move locally")
    func blockedWork() async throws {
        try await fixture { h, id, target in
            h.server.setOffline(true)
            let approved = try await preview(h, id: id, target: target)
            let store = try #require(h.container.transferCheckpointStore())
            let data = Data("name,url,username,password,note\nExample,https://demo.example.test,user,test,note\n".utf8)
            let plan = try TransferImportPlan.build(from: data, format: .browserCSV)
            try store.save(TransferImportCheckpoint(
                accountID: id, sourceFingerprint: plan.sourceFingerprint, format: .browserCSV, destinationFolderID: nil,
                totalFolderCount: 0, totalCipherCount: 1, batchSize: 1, skippedCount: 0
            ))
            await #expect(throws: VaultCoreError.self) {
                _ = try await h.container.confirmServerRelocation(approved, request: request(target))
            }
            let file = h.tempDirectory.appendingPathComponent("test.txt")
            try Data("sample".utf8).write(to: file)
            let draft = SendDraftInput(type: .file, name: "Private", fileName: file.lastPathComponent,
                                       deletionDate: Date().addingTimeInterval(3600))
            await #expect(throws: FileUploadPendingError.self) {
                _ = try await h.container.createSend(accountID: id, draft: draft, fileURL: file)
            }
            _ = try await h.container.createSend(accountID: id, draft: SendDraftInput(
                type: .text, name: "Draft", text: "Sample", deletionDate: Date().addingTimeInterval(3600)
            ), fileURL: nil)
            try await h.eventInbox.append(.passwordSaved(StagedPasswordSave(
                accountID: id, sessionID: UUID().uuidString, state: .confirmed, title: "Staged",
                serviceIdentifier: "example.test", username: "fixture", password: "fixture"
            )))
            let review = try await preview(h, id: id, target: target)
            #expect(!review.canRelocate && review.blockedChanges == 1 && review.queuedChanges == 0)
            #expect(review.stagedEvents == 1 && review.unfinishedImports == 1 && review.pendingUploads == 1)
            await #expect(throws: VaultCoreError.self) {
                _ = try await h.container.confirmServerRelocation(review, request: request(target))
            }
            #expect(target.requestCount == 0)
        }
    }

    @Test("An endpoint-only change can be reviewed and reset to derived endpoints")
    func splitEndpoints() async throws {
        try await fixture { h, id, target in
            try target.restoreFixture(from: h.server, email: email)
            let base = h.server.baseURLString
            let identity = target.baseURLString + "/identity"
            let api = target.baseURLString + "/api"
            let review = try await h.container.previewServerRelocation(
                accountID: id, serverURL: base, identityURL: identity, apiURL: api
            )
            #expect(review.sourceURL == review.destinationURL && review.identityURL == identity && review.apiURL == api)
            let split = LoginRequest(serverURL: base, identityURL: identity, apiURL: api, email: email, password: password)
            _ = try await h.container.confirmServerRelocation(review, request: split)
            #expect(try await h.database.account(id: id)?.apiURL == api)
            #expect(!target.sawSourceHeader)
            let restore = try await preview(h, id: id, target: h.server)
            _ = try await h.container.confirmServerRelocation(restore, request: LoginRequest(
                serverURL: base, identityURL: restore.identityURL, apiURL: restore.apiURL, email: email, password: password
            ))
            let row = try #require(try await h.database.account(id: id))
            #expect(row.identityURL == nil && row.apiURL == nil)
            _ = try await h.container.sync(accountID: id, forceFullSync: true)
        }
    }

    @Test("A retry wake-up during a foreground sync does not queue a second pull", .timeLimit(.minutes(1)))
    func retryWhileBusy() async throws {
        try await fixture { h, id, _ in
            let lease = try await h.container.activeLease(for: id)
            let engine = try await h.container.syncEngine(for: id)
            let data = Data("name,url,username,password,note\nFixture,https://demo.example.test,user,test,note\n".utf8)
            _ = try await h.container.importVault(accountID: id, data: data, format: .browserCSV, password: nil, destinationFolderID: nil)
            let requests = h.server.requestCount
            let retryFinished = try await engine.runExclusiveWithSync(accountID: id) {
                try await h.container.retryPendingDelivery(lease: lease)
            }
            #expect(!retryFinished)
            #expect(h.server.requestCount == requests)
            _ = try await h.container.sync(accountID: id, forceFullSync: false)
            #expect(try await h.container.retryPendingDelivery(lease: lease))
            #expect(h.server.ciphers(forEmail: email).count == 1)
        }
    }

    @Test("An in-flight claim invalidates a reviewed personal create before login")
    func inFlight() async throws {
        try await fixture { h, id, target in
            h.server.setOffline(true)
            _ = try await h.container.createFolder(accountID: id, name: "Offline")
            // Review a known offline draft, not an outstanding dispatch.
            let engine = try await h.container.syncEngine(for: id)
            try await engine.runExclusiveWithSync(accountID: id) {}
            let review = try await preview(h, id: id, target: target)
            try #require(review.canRelocate && review.queuedChanges == 1)
            let row = try #require(try await h.database.outbox(accountID: id).first)
            let lease = try await h.container.activeLease(for: id)
            try await h.advancePastRetries()
            _ = try #require(try await h.database.beginAttempt(row, permit: .session(lease), now: h.clock.now()))
            await #expect(throws: VaultCoreError.self) {
                _ = try await h.container.confirmServerRelocation(review, request: request(target))
            }
            #expect(try await preview(h, id: id, target: target).blockedChanges == 1)
            #expect(target.requestCount == 0)
        }
    }

    @Test("A failed Keychain staging write leaves the original runtime usable")
    func failedStage() async throws {
        try await fixture { h, id, target in
            try target.restoreFixture(from: h.server, email: email)
            let original = try await h.container.activeLease(for: id)
            let ticket = try await preview(h, id: id, target: target)
            h.itemStore.failingWriteAccount.withLock { $0 = OpenVaultConstants.KeychainAccount.homelabSecrets(accountID: id + ":network-alt") }
            await #expect(throws: VaultCoreError.self) {
                _ = try await h.container.confirmServerRelocation(ticket, request: request(target, headers: ["X-New": "test"]))
            }
            #expect(try await h.database.accepts(original))
            #expect(try await h.container.homelabNetworkConfig(accountID: id).customHeaderNames == ["X-Source-Only"])
            #expect(try await h.database.preferenceJSON(forKey: VaultContainer.relocationCleanupKey(id)) == nil)
            _ = try await h.container.sync(accountID: id, forceFullSync: true)
        }
    }

    @Test("SQL rollback restores the binding, keeps offline input, and permits a fresh reviewed move")
    func rollback() async throws {
        try await fixture { h, id, target in
            try target.restoreFixture(from: h.server, email: email)
            h.server.setOffline(true)
            // Stage a queued create without the single-save delivery race. If an
            // attempt changes after preview, validation correctly stops before SQL
            // and this test would never exercise the injected session failure.
            let data = Data("name,url,username,password,note\nRetain,https://demo.example.test,user,test,note\n".utf8)
            _ = try await h.container.importVault(accountID: id, data: data, format: .browserCSV, password: nil, destinationFolderID: nil)
            await h.container.accountEngine(for: id).cancelDelivery()
            let item = try #require(try await h.database.ciphers(accountID: id).first)
            let original = try await h.container.activeLease(for: id)
            let ticket = try await preview(h, id: id, target: target)
            try #require(ticket.canRelocate && ticket.queuedChanges == 1)
            try await h.database.inTransaction { db in
                let trigger = try db.prepareWrite("""
                    CREATE TEMP TRIGGER fail_activation BEFORE INSERT ON account_session
                    BEGIN SELECT RAISE(ABORT, 'Injected session write error'); END;
                    """)
                try trigger.stepDone()
            }
            await #expect(throws: VaultCoreError.self) {
                _ = try await h.container.confirmServerRelocation(ticket, request: request(target, headers: ["X-New": "test"]))
            }
            #expect(try await !h.database.accepts(original))
            #expect(try await h.database.session(accountID: id)?.sessionID == original.sessionID)
            #expect(try await h.database.account(id: id)?.serverURL == h.server.baseURLString)
            #expect(try await h.container.sessionTokenStore.homelabSecrets(accountID: id + ":network-alt") == nil)
            try await h.database.suspendAndClose()
            try await h.database.reopen(passphrase: h.databasePassphrase)
            _ = try await h.container.unlockWithMasterPassword(accountID: id, password: password)
            #expect(try await h.container.homelabNetworkConfig(accountID: id).customHeaderNames == ["X-Source-Only"])
            #expect(try await h.container.cipherDetail(accountID: id, cipherID: item.id).name == "Retain")
            let retry = try await preview(h, id: id, target: target)
            #expect(retry.queuedChanges == 1)
            _ = try await h.container.confirmServerRelocation(retry, request: request(target))
            #expect(try await h.database.account(id: id)?.serverURL == target.baseURLString)
        }
    }

    @Test("Unlock after an interrupted cutover reopens the retained inbox and cleans only the inactive slot")
    func recoverCutover() async throws {
        try await fixture { h, id, _ in
            let store = await h.container.sessionTokenStore
            let marker = VaultContainer.relocationCleanupKey(id)
            _ = await h.container.lock(accountID: id)
            try await h.database.setPreferenceJSON("true", forKey: marker)
            try await store.setHomelabSecrets(HomelabSecretBundle(version: UUID(), customHeaders: ["X-Unused": "test"]),
                                              accountID: id + ":network-alt")
            try await h.eventInbox.retireEmptyInbox(accountID: id)
            try await h.database.suspendAndClose()
            try await h.database.reopen(passphrase: h.databasePassphrase)
            _ = try await h.container.unlockWithMasterPassword(accountID: id, password: password)
            #expect(try await h.database.preferenceJSON(forKey: marker) == nil)
            #expect(try await store.homelabSecrets(accountID: id + ":network-alt") == nil)
            #expect(try await h.container.homelabNetworkConfig(accountID: id).customHeaderNames == ["X-Source-Only"])
            try await h.eventInbox.append(.passwordSaved(StagedPasswordSave(
                accountID: id, sessionID: UUID().uuidString, state: .confirmed, title: "After recovery",
                serviceIdentifier: "example.test", username: "fixture", password: "fixture"
            )))
            #expect(try await h.container.pendingAutoFillHandoffStatus(accountID: id).pendingEventCount == 1)
        }
    }
}
