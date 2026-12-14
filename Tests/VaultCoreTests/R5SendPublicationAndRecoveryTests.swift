import Foundation
import os
import Testing
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

/// Interceptable `VaultSyncAPI` test double for deterministic Send outbox recovery scenarios.
private actor SendFaultSyncAPI: VaultSyncAPI {
    var syncHandler: @Sendable (String, AccountSessionLease, Bool) async throws -> SyncResponse
    var createTextSendHandler: @Sendable (SendRequest, String, AccountSessionLease) async throws -> SendResponse
    var updateSendHandler: @Sendable (String, SendRequest, String, AccountSessionLease) async throws -> SendResponse
    var removeSendPasswordHandler: @Sendable (String, String, AccountSessionLease) async throws -> SendResponse
    var deleteSendHandler: @Sendable (String, String, AccountSessionLease) async throws -> Void

    private(set) var createTextSendCalls: Int = 0
    private(set) var updateSendCalls: Int = 0
    private(set) var removeSendPasswordCalls: Int = 0
    private(set) var deleteSendCalls: Int = 0
    private(set) var updateSendWireIDs: [String] = []
    private(set) var removeSendPasswordWireIDs: [String] = []
    private(set) var deleteSendWireIDs: [String] = []

    init(accountID: String) {
        self.syncHandler = { id, _, _ in
            SyncResponse(profile: ProfileResponse(id: id, email: "send-r5@example.com"))
        }
        self.createTextSendHandler = { _, _, _ in
            throw NetworkingError.httpStatus(501, message: "Unconfigured createTextSend", retryAfter: nil)
        }
        self.updateSendHandler = { _, _, _, _ in
            throw NetworkingError.httpStatus(501, message: "Unconfigured updateSend", retryAfter: nil)
        }
        self.removeSendPasswordHandler = { _, _, _ in
            throw NetworkingError.httpStatus(501, message: "Unconfigured removeSendPassword", retryAfter: nil)
        }
        self.deleteSendHandler = { _, _, _ in }
    }

    func setSyncHandler(_ handler: @escaping @Sendable (String, AccountSessionLease, Bool) async throws -> SyncResponse) {
        self.syncHandler = handler
    }

    func setCreateTextSendHandler(_ handler: @escaping @Sendable (SendRequest, String, AccountSessionLease) async throws -> SendResponse) {
        self.createTextSendHandler = handler
    }

    func setUpdateSendHandler(_ handler: @escaping @Sendable (String, SendRequest, String, AccountSessionLease) async throws -> SendResponse) {
        self.updateSendHandler = handler
    }

    func setRemoveSendPasswordHandler(_ handler: @escaping @Sendable (String, String, AccountSessionLease) async throws -> SendResponse) {
        self.removeSendPasswordHandler = handler
    }

    func setDeleteSendHandler(_ handler: @escaping @Sendable (String, String, AccountSessionLease) async throws -> Void) {
        self.deleteSendHandler = handler
    }

    func revisionDate(accountID: String, lease: AccountSessionLease) async throws -> RevisionDateResponse {
        RevisionDateResponse(milliseconds: 1_767_225_600_000)
    }

    func sync(accountID: String, lease: AccountSessionLease, excludeDomains: Bool) async throws -> SyncResponse {
        try await syncHandler(accountID, lease, excludeDomains)
    }

    func createCipher(_ requestBody: CipherRequest, accountID: String, lease: AccountSessionLease) async throws -> CipherResponse {
        throw NetworkingError.httpStatus(501, message: "Unused", retryAfter: nil)
    }

    func createCipherWithCollections(_ requestBody: CipherCreateWithCollectionsRequest, accountID: String, lease: AccountSessionLease) async throws -> CipherResponse {
        throw NetworkingError.httpStatus(501, message: "Unused", retryAfter: nil)
    }

    func updateCipher(id: String, request requestBody: CipherRequest, accountID: String, lease: AccountSessionLease) async throws -> CipherResponse {
        throw NetworkingError.httpStatus(501, message: "Unused", retryAfter: nil)
    }

    func deleteCipher(id: String, accountID: String, lease: AccountSessionLease) async throws {}
    func softDeleteCipher(id: String, accountID: String, lease: AccountSessionLease) async throws {}

    func restoreCipher(id: String, accountID: String, lease: AccountSessionLease) async throws -> CipherResponse {
        throw NetworkingError.httpStatus(501, message: "Unused", retryAfter: nil)
    }

    func archiveCipher(id: String, accountID: String, lease: AccountSessionLease) async throws -> CipherResponse {
        throw NetworkingError.httpStatus(501, message: "Unused", retryAfter: nil)
    }

    func unarchiveCipher(id: String, accountID: String, lease: AccountSessionLease) async throws -> CipherResponse {
        throw NetworkingError.httpStatus(501, message: "Unused", retryAfter: nil)
    }

    func createTextSend(_ requestBody: SendRequest, accountID: String, lease: AccountSessionLease) async throws -> SendResponse {
        createTextSendCalls += 1
        return try await createTextSendHandler(requestBody, accountID, lease)
    }

    func updateSend(id: String, request requestBody: SendRequest, accountID: String, lease: AccountSessionLease) async throws -> SendResponse {
        updateSendCalls += 1
        updateSendWireIDs.append(id)
        return try await updateSendHandler(id, requestBody, accountID, lease)
    }

    func removeSendPassword(id: String, accountID: String, lease: AccountSessionLease) async throws -> SendResponse {
        removeSendPasswordCalls += 1
        removeSendPasswordWireIDs.append(id)
        return try await removeSendPasswordHandler(id, accountID, lease)
    }

    func deleteSend(id: String, accountID: String, lease: AccountSessionLease) async throws {
        deleteSendCalls += 1
        deleteSendWireIDs.append(id)
        try await deleteSendHandler(id, accountID, lease)
    }

    func createFolder(_ requestBody: FolderRequest, accountID: String, lease: AccountSessionLease) async throws -> FolderResponse {
        throw NetworkingError.httpStatus(501, message: "Unused", retryAfter: nil)
    }

    func updateFolder(id: String, request requestBody: FolderRequest, accountID: String, lease: AccountSessionLease) async throws -> FolderResponse {
        throw NetworkingError.httpStatus(501, message: "Unused", retryAfter: nil)
    }

    func deleteFolder(id: String, accountID: String, lease: AccountSessionLease) async throws {}
}

/// Host-scoped fault-injecting proxy sitting in front of an unmodified `MockBitwardenServer`
/// via `VaultCoreStubURLProtocol`. Forwards requests to the real mock server (so server-side
/// mutations actually commit!) and optionally injects post-commit timeouts or 5xx responses.
private final class SendFaultProxy: Sendable {
    enum PostSendFault: Sendable {
        case none
        case timeoutAfterCommit
        case http502AfterCommit
    }

    private struct State: Sendable {
        var postCount: Int = 0
        var nextPostFault: PostSendFault = .none
    }

    let proxyHost: String
    var baseURLString: String { "https://\(proxyHost)" }

    private let upstreamHost: String
    private let state = OSAllocatedUnfairLock<State>(initialState: State())

    init(upstream: MockBitwardenServer) {
        self.proxyHost = "r5-proxy-\(UUID().uuidString.lowercased()).test"
        self.upstreamHost = upstream.host

        VaultCoreStubURLProtocol.register(host: proxyHost) { [weak self] request, body in
            guard let self else {
                return .failure(URLError(.cannotConnectToHost))
            }
            return self.forward(request: request, body: body)
        }
    }

    func cleanup() {
        VaultCoreStubURLProtocol.unregister(host: proxyHost)
    }

    func setNextPostFault(_ fault: PostSendFault) {
        state.withLock { $0.nextPostFault = fault }
    }

    func postCount() -> Int {
        state.withLock { $0.postCount }
    }

    private func forward(request: URLRequest, body: Data?) -> Result<(Int, Data), Error> {
        var faultToInject: PostSendFault = .none
        if request.url?.path == "/api/sends", request.httpMethod == "POST" {
            faultToInject = state.withLock { s in
                s.postCount += 1
                let current = s.nextPostFault
                s.nextPostFault = .none
                return current
            }
        }

        guard let originalURL = request.url,
              var components = URLComponents(url: originalURL, resolvingAgainstBaseURL: false) else {
            return .failure(URLError(.badURL))
        }
        components.host = upstreamHost
        guard let targetURL = components.url else {
            return .failure(URLError(.badURL))
        }

        var upstreamRequest = request
        upstreamRequest.url = targetURL
        upstreamRequest.httpBody = body

        let upstreamResult = VaultCoreStubURLProtocol.forwardToStub(upstreamRequest, body: body)
        switch faultToInject {
        case .none:
            return upstreamResult
        case .timeoutAfterCommit:
            return .failure(URLError(.timedOut))
        case .http502AfterCommit:
            return .success((502, Data("{\"message\":\"Bad Gateway\"}".utf8)))
        }
    }
}

@Suite("v5 R5 — Send Publication Truthfulness, Atomic Receipts & Uncertain Create Recovery")
struct R5SendPublicationAndRecoveryTests {
    private func signInAccount(
        in harness: VaultCoreTestHarness,
        email: String,
        password: String,
        serverURLOverride: String? = nil
    ) async throws -> AccountInfo {
        _ = try harness.server.addAccount(email: email, password: password)
        let outcome = try await harness.container.signIn(LoginRequest(
            serverURL: serverURLOverride ?? harness.server.baseURLString,
            email: email, password: password
        ))
        guard case .authenticated(let info) = outcome else {
            throw VaultCoreError.invalidInput("Expected authenticated outcome")
        }
        return info
    }

    // The local receipt may precede the transport result. Observe the durable
    // outcome without fetching a server listing, which would reconcile the fault.
    private func verifyUncertain(_ accepted: PlaintextSend, accountID: String, harness: VaultCoreTestHarness,
                                 events: AsyncStream<VaultSessionEvent>) async throws {
        #expect(accepted.accessID.isEmpty)
        #expect(accepted.shareURL == nil)
        #expect(!accepted.hasConfirmedShareLink)
        let command = try #require(accepted.localCommitReceipt?.outboxRowID)
        for await _ in events {
            let pending = try await harness.container.pendingChanges(accountID: accountID)
            guard let row = pending.first(where: { $0.id == command }) else {
                Issue.record("A possibly accepted create was lost before reconciliation")
                return
            }
            if row.status == .inFlight || row.status == .queued { continue }
            #expect(row.status == .uncertain)
            #expect(row.issue == .unconfirmedCreate)
            let state = try await harness.database.committedSendState(id: accepted.id, accountID: accountID)
            #expect(state.2.publicationState == .publishUncertain)
            #expect(state.0.accessId.isEmpty)
            return
        }
        Issue.record("Missing Send delivery outcome")
    }

    private func makeEncryptedSendRequest(
        name: String,
        text: String,
        password: String? = nil,
        disabled: Bool = false,
        userKey: SymmetricCryptoKey
    ) throws -> SendRequest {
        let secret = try SecureRandom.bytes(16)
        let encryptedKey = try SymmetricCrypto.encrypt(secret, using: userKey)
        let contentKey = try SendCryptography.contentKey(secret: secret)
        defer { contentKey.erase() }

        let encName = try SymmetricCrypto.encrypt(name, using: contentKey)
        let encText = try SymmetricCrypto.encrypt(text, using: contentKey)
        let passwordHash: String? = if let password, !password.isEmpty {
            try SendCryptography.passwordVerifier(password, secret: secret)
        } else {
            nil
        }

        return SendRequest(
            type: .text,
            key: encryptedKey,
            name: encName,
            notes: nil,
            text: SendTextModel(text: encText, hidden: false),
            file: nil,
            fileLength: nil,
            password: passwordHash,
            maxAccessCount: nil,
            expirationDate: nil,
            deletionDate: Date().addingTimeInterval(3600),
            hideEmail: false,
            disabled: disabled
        )
    }

    @Test("R5: Offline text Send draft exposes no provisional accessID or shareURL until server confirmation")
    func offlineTextSendHasNoShareURLUntilConfirmed() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let account = try await signInAccount(
            in: harness,
            email: "r5-offline@example.com",
            password: "R5OfflinePassword!2026"
        )

        harness.server.setOffline(true)
        let draft = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Offline Draft",
                text: "Not published yet",
                deletionDate: Date().addingTimeInterval(3600),
                disabled: false
            ),
            fileURL: nil
        )

        #expect(draft.publicationState == .draftPendingPublish)
        #expect(draft.pendingIssue == nil)
        #expect(draft.accessID.isEmpty)
        #expect(draft.shareURL == nil)
        #expect(draft.hasConfirmedShareLink == false)
        #expect(draft.localCommitReceipt?.accountID == account.id)
        #expect(draft.localCommitReceipt?.sendID == draft.id)
        #expect(draft.localCommitReceipt?.publicationState == .draftPendingPublish)
        #expect(draft.localCommitReceipt?.outboxRowID != nil)

        // Updating the unpublished draft offline still produces no share URL and coalesces cleanly.
        let editedDraft = try await harness.container.updateSend(
            accountID: account.id,
            sendID: draft.id,
            draft: SendDraftInput(
                type: .text,
                name: "Offline Draft v2",
                text: "Updated before publish",
                deletionDate: Date().addingTimeInterval(7200),
                disabled: false
            )
        )
        #expect(editedDraft.publicationState == .draftPendingPublish)
        #expect(editedDraft.accessID.isEmpty)
        #expect(editedDraft.shareURL == nil)
        #expect(editedDraft.hasConfirmedShareLink == false)

        let listedOffline = try await harness.container.listSends(accountID: account.id)
        #expect(listedOffline.count == 1)
        #expect(listedOffline[0].publicationState == .draftPendingPublish)
        #expect(listedOffline[0].accessID.isEmpty)
        #expect(listedOffline[0].shareURL == nil)

        // Reconnect and sync -> confirmed server identity and usable share URL appear.
        try await harness.advancePastRetries()
        harness.server.setOffline(false)
        let outcome = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        #expect(outcome.flushedOutboxOperations == 1)
        #expect((try await harness.container.pendingOutbox(accountID: account.id)).isEmpty)

        let listedOnline = try await harness.container.listSends(accountID: account.id)
        #expect(listedOnline.count == 1)
        #expect(listedOnline[0].name == "Offline Draft v2")
        #expect(listedOnline[0].text == "Updated before publish")
        #expect(listedOnline[0].publicationState == .published)
        #expect(listedOnline[0].id == draft.id)
        #expect(!listedOnline[0].accessID.isEmpty)
        #expect(listedOnline[0].shareURL != nil)
        #expect(listedOnline[0].hasConfirmedShareLink == true)
    }

    @Test("R5: Published Send offline modification and revocation report pending states and survive restart")
    func publishedSendOfflineModificationAndRevocationAreTruthful() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }
        // The wire millisecond .005 used to drift to .004 and then .003 on cache rewrites.
        harness.server.setTextSendCreationRevision(try #require(BitwardenJSON.parseISO8601Date("2026-12-15T01:01:01.005500Z")))

        let account = try await signInAccount(
            in: harness,
            email: "r5-published@example.com",
            password: "R5PublishedPassword!2026"
        )

        let accepted = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Live Secret",
                text: "v1 secret",
                deletionDate: Date().addingTimeInterval(3600),
                password: "SendPassword!1"
            ),
            fileURL: nil
        )
        // Local acceptance is independent of publication. Establish the published
        // precondition explicitly rather than racing the bounded delivery window.
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        let created = try #require(try await harness.container.listSends(accountID: account.id).first { $0.id == accepted.id })
        #expect(created.publicationState == .published)
        #expect(created.hasConfirmedShareLink == true)
        let confirmedShareURL = try #require(created.shareURL)

        // Go offline and modify the published Send -> must report `.updatePending`.
        harness.server.setOffline(true)
        let pendingEdit = try await harness.container.updateSend(
            accountID: account.id,
            sendID: created.id,
            draft: SendDraftInput(
                type: .text,
                name: "Live Secret (Disabled Locally)",
                text: "v2 secret",
                deletionDate: Date().addingTimeInterval(3600),
                disabled: true
            )
        )
        #expect(pendingEdit.publicationState == .updatePending)
        #expect(pendingEdit.disabled == true)
        #expect(pendingEdit.accessID == created.accessID)
        #expect(pendingEdit.shareURL == confirmedShareURL)
        #expect(pendingEdit.localCommitReceipt?.publicationState == .updatePending)

        let pendingNoPassword = try await harness.container.removeSendPassword(
            accountID: account.id,
            sendID: created.id
        )
        #expect(pendingNoPassword.publicationState == .updatePending)
        #expect(pendingNoPassword.hasPassword == false)

        // Queue revocation offline -> must NOT silently evict the cached Send!
        try await harness.container.deleteSend(accountID: account.id, sendID: created.id)

        let listedAfterOfflineDelete = try await harness.container.listSends(accountID: account.id)
        #expect(listedAfterOfflineDelete.count == 1)
        #expect(listedAfterOfflineDelete[0].id == created.id)
        #expect(listedAfterOfflineDelete[0].publicationState == .revocationPending)
        #expect(listedAfterOfflineDelete[0].shareURL == nil)
        #expect(listedAfterOfflineDelete[0].hasConfirmedShareLink == false)

        // Editing while revocation is pending must be rejected.
        await #expect(throws: VaultCoreError.self) {
            try await harness.container.updateSend(
                accountID: account.id,
                sendID: created.id,
                draft: SendDraftInput(
                    type: .text,
                    name: "Should Fail",
                    text: "nope",
                    deletionDate: Date().addingTimeInterval(3600)
                )
            )
        }

        // Verify durable agreement between cache and outbox on disk (I3) using permanent local IDs.
        let persistedRows = try await harness.database.sendRows(accountID: account.id)
        let persistedOutbox = try await harness.database.outbox(accountID: account.id)
        let wireID = try await harness.database.resolveSendID(created.id, accountID: account.id)
        #expect(wireID != created.id)
        #expect(try await harness.database.localSendID(wireID, accountID: account.id) == created.id)
        #expect(persistedRows.map(\.id) == [created.id])
        #expect(try await harness.database.cachedSend(id: created.id, accountID: account.id)?.id == created.id)
        #expect(try await harness.database.cachedSend(id: wireID, accountID: account.id) == nil)
        #expect(persistedOutbox.count == 1)
        #expect(persistedOutbox[0].entityType == .send)
        #expect(persistedOutbox[0].entityID == created.id)
        #expect(persistedOutbox[0].opType == .delete)

        // Reconnect and sync -> server confirms deletion and cache + outbox clear atomically.
        try await harness.advancePastRetries()
        harness.server.setOffline(false)
        let syncOutcome = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        #expect(syncOutcome.flushedOutboxOperations == 1)
        #expect((try await harness.container.pendingOutbox(accountID: account.id)).isEmpty)
        #expect((try await harness.container.listSends(accountID: account.id)).isEmpty)
    }

    @Test("R5: Online listSends preserves local drafts, pending edits, and pending revocations")
    func onlineListSendsPreservesPendingLocalMutations() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let account = try await signInAccount(
            in: harness,
            email: "r5-preserve@example.com",
            password: "R5PreservePassword!2026"
        )

        let sendA = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Send A v1",
                text: "A1",
                deletionDate: Date().addingTimeInterval(3600)
            ),
            fileURL: nil
        )
        let sendC = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Send C",
                text: "C1",
                deletionDate: Date().addingTimeInterval(3600)
            ),
            fileURL: nil
        )

        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        let published = try await harness.container.listSends(accountID: account.id)
        #expect(Set(published.filter(\.hasConfirmedShareLink).map(\.id)) == [sendA.id, sendC.id])

        // Go offline and stage an edit on A, a new draft B, and a revocation on C.
        harness.server.setOffline(true)
        _ = try await harness.container.updateSend(
            accountID: account.id,
            sendID: sendA.id,
            draft: SendDraftInput(
                type: .text,
                name: "Send A v2 (Local)",
                text: "A2",
                deletionDate: Date().addingTimeInterval(3600)
            )
        )
        let draftB = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Draft B",
                text: "B1",
                deletionDate: Date().addingTimeInterval(3600)
            ),
            fileURL: nil
        )
        try await harness.container.deleteSend(accountID: account.id, sendID: sendC.id)

        // Go back online and call `listSends` BEFORE `sync()`: none of A/B/C may be clobbered.
        try await harness.advancePastRetries()
        harness.server.setOffline(false)
        let listed = try await harness.container.listSends(accountID: account.id)
        let byID = Dictionary(uniqueKeysWithValues: listed.map { ($0.id, $0) })

        #expect(byID.count == 3)
        #expect(byID[sendA.id]?.name == "Send A v2 (Local)")
        #expect(byID[sendA.id]?.publicationState == .updatePending)
        #expect(byID[draftB.id]?.publicationState == .draftPendingPublish)
        #expect(byID[draftB.id]?.shareURL == nil)
        #expect(byID[sendC.id]?.publicationState == .revocationPending)
        #expect(byID[sendC.id]?.shareURL == nil)
    }

    @Test("R5: Ambiguous createSend response parks .publishUncertain and reconciles without blind duplicate POST", .timeLimit(.minutes(1)))
    func ambiguousCreateSendReconcilesWithoutDuplicatePost() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let proxy = SendFaultProxy(upstream: harness.server)
        defer { proxy.cleanup() }

        let account = try await signInAccount(
            in: harness,
            email: "r5-ambiguous@example.com",
            password: "R5AmbiguousPassword!2026",
            serverURLOverride: proxy.baseURLString
        )

        proxy.setNextPostFault(.timeoutAfterCommit)

        let events = await harness.container.events()
        let uncertain = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Uncertain Send",
                text: "Committed before timeout",
                deletionDate: Date().addingTimeInterval(3600),
                password: "SendSecret!1"
            ),
            fileURL: nil
        )

        try await verifyUncertain(uncertain, accountID: account.id, harness: harness, events: events)

        let outboxAfterTimeout = try await harness.container.pendingOutbox(accountID: account.id)
        #expect(outboxAfterTimeout.count == 1)
        #expect(outboxAfterTimeout[0].entityType == .send)
        #expect(outboxAfterTimeout[0].opType == .create)
        #expect(outboxAfterTimeout[0].issue == .unconfirmedCreate)
        #expect(proxy.postCount() == 1)

        // Sync reconciles the uncertain create against the server listing WITHOUT a second POST.
        let syncOutcome = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        #expect(syncOutcome.flushedOutboxOperations == 0)
        #expect(proxy.postCount() == 1)
        #expect((try await harness.container.pendingOutbox(accountID: account.id)).isEmpty)

        let confirmedSends = try await harness.container.listSends(accountID: account.id)
        #expect(confirmedSends.count == 1)
        #expect(confirmedSends[0].name == "Uncertain Send")
        #expect(confirmedSends[0].text == "Committed before timeout")
        #expect(confirmedSends[0].hasPassword == true)
        #expect(confirmedSends[0].publicationState == .published)
        #expect(confirmedSends[0].hasConfirmedShareLink == true)
    }

    @Test("R5: Trailing edit and delete after uncertain create wait for reconciliation and target confirmed server ID", .timeLimit(.minutes(1)))
    func trailingEditAndDeleteWaitForUncertainCreateReconciliation() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let proxy = SendFaultProxy(upstream: harness.server)
        defer { proxy.cleanup() }

        let account = try await signInAccount(
            in: harness,
            email: "r5-trailing@example.com",
            password: "R5TrailingPassword!2026",
            serverURLOverride: proxy.baseURLString
        )

        // Case 1: Uncertain create (502 after commit) + trailing edit.
        proxy.setNextPostFault(.http502AfterCommit)
        let events1 = await harness.container.events()
        let uncertain1 = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Uncertain v1",
                text: "body v1",
                deletionDate: Date().addingTimeInterval(3600)
            ),
            fileURL: nil
        )
        try await verifyUncertain(uncertain1, accountID: account.id, harness: harness, events: events1)

        let editedWhileUncertain = try await harness.container.updateSend(
            accountID: account.id,
            sendID: uncertain1.id,
            draft: SendDraftInput(
                type: .text,
                name: "Uncertain v2",
                text: "body v2",
                deletionDate: Date().addingTimeInterval(3600)
            )
        )
        #expect(editedWhileUncertain.publicationState == .publishUncertain)
        #expect(editedWhileUncertain.shareURL == nil)
        #expect(editedWhileUncertain.name == "Uncertain v2")

        let outbox1 = try await harness.container.pendingOutbox(accountID: account.id)
        #expect(outbox1.count == 2)
        #expect(outbox1[0].opType == .create)
        #expect(outbox1[0].issue == .unconfirmedCreate)
        #expect(outbox1[1].opType == .update)
        #expect(outbox1[1].issue == nil)

        // Sync reconciles create (no second POST) and flushes the remapped trailing update!
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        #expect(proxy.postCount() == 1)
        #expect((try await harness.container.pendingOutbox(accountID: account.id)).isEmpty)

        let sendsAfterCase1 = try await harness.container.listSends(accountID: account.id)
        #expect(sendsAfterCase1.count == 1)
        #expect(sendsAfterCase1[0].name == "Uncertain v2")
        #expect(sendsAfterCase1[0].text == "body v2")
        #expect(sendsAfterCase1[0].publicationState == .published)

        // Case 2: Uncertain create (502 after commit) + trailing delete.
        proxy.setNextPostFault(.http502AfterCommit)
        let events2 = await harness.container.events()
        let uncertain2 = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Uncertain To Delete",
                text: "delete me",
                deletionDate: Date().addingTimeInterval(3600)
            ),
            fileURL: nil
        )
        try await verifyUncertain(uncertain2, accountID: account.id, harness: harness, events: events2)

        try await harness.container.deleteSend(accountID: account.id, sendID: uncertain2.id)
        let outbox2 = try await harness.container.pendingOutbox(accountID: account.id)
        #expect(outbox2.count == 2)
        #expect(outbox2[0].opType == .create)
        #expect(outbox2[0].issue == .unconfirmedCreate)
        #expect(outbox2[1].opType == .delete)
        #expect(outbox2[1].issue == nil)

        // Sync reconciles create without duplicating POST, then remaps & flushes delete!
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        #expect(proxy.postCount() == 2)
        #expect((try await harness.container.pendingOutbox(accountID: account.id)).isEmpty)

        let sendsAfterCase2 = try await harness.container.listSends(accountID: account.id)
        #expect(sendsAfterCase2.count == 1)
        #expect(sendsAfterCase2[0].id == sendsAfterCase1[0].id)
    }

    @Test("R5: SyncEngine Send outbox enforces claim-before-POST, pre-connect revert, ambiguity safety, and failure states")
    func syncEngineSendOutboxClaimReconcileAndFailureStates() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("R5-SyncSend-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let accountID = "acct-r5-sync"
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("vault.sqlite"),
            passphrase: Data(repeating: 0x55, count: 32),
            mode: .readWrite
        )
        try await db.upsertAccount(AccountRow(id: accountID, email: "sync@example.com", serverURL: "https://vault.test"))
        let userKey = try SymmetricCryptoKey(
            encKey: try SecureRandom.bytes(32),
            macKey: try SecureRandom.bytes(32)
        )
        defer { userKey.erase() }

        let keyring = VaultKeyring()
        let api = SendFaultSyncAPI(accountID: accountID)
        let clock = DeliveryTestClock()
        let engine = SyncEngine(
            api: api,
            database: db,
            keyring: keyring,
            identityPublisher: NoopCredentialIdentityPublisher(),
            now: clock.now
        )
        let lease = AccountSessionLease(accountID: accountID, sessionID: UUID(), generation: 1)

        // Stage a local Send draft with empty accessId.
        let localID = "local-send-1"
        let req = try makeEncryptedSendRequest(name: "Claim Test", text: "secret", userKey: userKey)
        let optimistic = SendResponse(
            id: localID,
            accessId: "",
            type: .text,
            key: req.key,
            name: req.name,
            notes: nil,
            text: req.text,
            file: nil,
            password: nil,
            maxAccessCount: nil,
            accessCount: 0,
            disabled: false,
            hideEmail: false,
            revisionDate: Date(),
            expirationDate: nil,
            deletionDate: req.deletionDate
        )
        _ = try await db.stageSendCreate(
            accountID: accountID,
            draft: OutboxDraft(
                accountID: accountID,
                opType: .create,
                entityType: .send,
                entityID: localID,
                payloadJSON: try OutboxSendPayload(request: req).encodedJSON()
            ),
            optimisticSend: optimistic
        )

        // 1. Pre-connect failure claims `.unconfirmedCreate` mid-flight, then cleanly reverts to `nil`.
        await api.setCreateTextSendHandler { _, _, _ in
            let midFlight = try await db.outbox(accountID: accountID)
            #expect(midFlight.count == 1)
            #expect(midFlight[0].issue == .unconfirmedCreate)
            throw NetworkingError.offline
        }
        await #expect(throws: NetworkingError.offline) {
            try await engine.flushOutbox(accountID: accountID, lease: lease)
        }
        let afterOffline = try await db.outbox(accountID: accountID)
        #expect(afterOffline.count == 1)
        #expect(afterOffline[0].issue == nil)

        let deadline = try #require(try await db.pendingChangeSummaries(accountID: accountID).first?.retryAt)
        clock.advance(to: deadline)
        // 2. Post-connect failure leaves `.unconfirmedCreate` parked.
        await api.setCreateTextSendHandler { _, _, _ in
            throw NetworkingError.transport(code: URLError.timedOut.rawValue, description: "Timed out")
        }
        await #expect(throws: NetworkingError.self) {
            try await engine.flushOutbox(accountID: accountID, lease: lease)
        }
        let afterTimeout = try await db.outbox(accountID: accountID)
        #expect(afterTimeout.count == 1)
        #expect(afterTimeout[0].issue == .unconfirmedCreate)
        let callsBeforeReconcile = await api.createTextSendCalls

        // 3. Degraded listing (`droppedSendErrors` non-empty) must NOT reconcile or replay POST.
        let serverEcho1 = SendResponse(
            id: "srv-send-1",
            accessId: "acc-srv-1",
            type: .text,
            key: req.key,
            name: req.name,
            notes: nil,
            text: req.text,
            file: nil,
            password: nil,
            maxAccessCount: nil,
            accessCount: 0,
            disabled: false,
            hideEmail: false,
            revisionDate: Date(),
            expirationDate: nil,
            deletionDate: req.deletionDate
        )
        await api.setSyncHandler { id, _, _ in
            SyncResponse(
                profile: ProfileResponse(id: id, email: "sync@example.com"),
                cipherResults: [], folderResults: [], collectionResults: [],
                sendResults: [Failable(value: serverEcho1), Failable(error: "corrupt-send-row")]
            )
        }
        let degradedFlushed = try await engine.flushOutbox(accountID: accountID, lease: lease)
        #expect(degradedFlushed == 0)
        #expect(await api.createTextSendCalls == callsBeforeReconcile)
        #expect((try await db.outbox(accountID: accountID)).first?.issue == .unconfirmedCreate)

        // 4. Ambiguous duplicate matches (2 remote Sends with identical ciphertexts) must NOT reconcile or replay.
        let serverEchoDuplicate = SendResponse(
            id: "srv-send-2",
            accessId: "acc-srv-2",
            type: .text,
            key: req.key,
            name: req.name,
            notes: nil,
            text: req.text,
            file: nil,
            password: nil,
            maxAccessCount: nil,
            accessCount: 0,
            disabled: false,
            hideEmail: false,
            revisionDate: Date(),
            expirationDate: nil,
            deletionDate: req.deletionDate
        )
        await api.setSyncHandler { id, _, _ in
            SyncResponse(
                profile: ProfileResponse(id: id, email: "sync@example.com"),
                sends: [serverEcho1, serverEchoDuplicate]
            )
        }
        _ = try await engine.flushOutbox(accountID: accountID, lease: lease)
        #expect(await api.createTextSendCalls == callsBeforeReconcile)
        #expect((try await db.outbox(accountID: accountID)).first?.issue == .unconfirmedCreate)

        // 5. Absence (0 matches) must NOT blindly replay POST either.
        await api.setSyncHandler { id, _, _ in
            SyncResponse(
                profile: ProfileResponse(id: id, email: "sync@example.com"),
                sends: []
            )
        }
        _ = try await engine.flushOutbox(accountID: accountID, lease: lease)
        #expect(await api.createTextSendCalls == callsBeforeReconcile)
        #expect((try await db.outbox(accountID: accountID)).first?.issue == .unconfirmedCreate)

        // 6. Clean unique match reconciles atomically with ZERO extra POSTs and keeps permanent localID!
        await api.setSyncHandler { id, _, _ in
            SyncResponse(
                profile: ProfileResponse(id: id, email: "sync@example.com"),
                sends: [serverEcho1]
            )
        }
        _ = try await engine.flushOutbox(accountID: accountID, lease: lease)
        #expect(await api.createTextSendCalls == callsBeforeReconcile)
        #expect((try await db.outbox(accountID: accountID)).isEmpty)
        let confirmedRow = try #require(try await db.cachedSend(id: localID, accountID: accountID))
        #expect(confirmedRow.id == localID)
        #expect(confirmedRow.accessId == "acc-srv-1")
        #expect(try await db.cachedSend(id: "srv-send-1", accountID: accountID) == nil)
        #expect(try await db.resolveSendID(localID, accountID: accountID) == "srv-send-1")
        #expect(try await db.localSendID("srv-send-1", accountID: accountID) == localID)

        // 7. Rejected revocation (403) dispatches wire ID, parks `.deleteConflict`, and RETAINS cached Send under localID.
        _ = try await db.enqueueSendMutation(
            accountID: accountID,
            draft: OutboxDraft(
                accountID: accountID,
                opType: .delete,
                entityType: .send,
                entityID: localID,
                payloadJSON: "{}"
            ),
            optimisticSend: nil
        )
        await api.setDeleteSendHandler { _, _, _ in
            throw NetworkingError.httpStatus(403, message: "Forbidden", retryAfter: nil)
        }
        _ = try await engine.flushOutbox(accountID: accountID, lease: lease)
        #expect(await api.deleteSendWireIDs == ["srv-send-1"])
        let deleteRows = try await db.sendOutboxRowsBySendID(accountID: accountID)[localID] ?? []
        try #require(deleteRows.count == 1)
        #expect(deleteRows[0].entityID == localID)
        #expect(deleteRows[0].issue == .deleteConflict)
        let retainedSend = try #require(try await db.cachedSend(id: localID, accountID: accountID))
        let derived = VaultDatabase.deriveSendPublicationState(send: retainedSend, outboxRows: deleteRows)
        #expect(derived.state == .revocationFailed)
        #expect(derived.issue == .deleteConflict)
    }

    @Test("R5: clearSendCache evicts only rebuildable cached Sends and preserves pending local Send working copies")
    func clearSendCachePreservesPendingLocalWorkingCopies() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let account = try await signInAccount(
            in: harness,
            email: "r5-clearcache@example.com",
            password: "R5ClearCachePassword!2026"
        )

        // Create 3 published Sends online: one stays clean (rebuildable), one gets an offline edit,
        // and one gets an offline revocation.
        let cleanSend = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Clean Synced Send",
                text: "rebuildable",
                deletionDate: Date().addingTimeInterval(3600)
            ),
            fileURL: nil
        )
        let editedSend = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Edited Send v1",
                text: "v1",
                deletionDate: Date().addingTimeInterval(3600)
            ),
            fileURL: nil
        )
        let revokingSend = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Revoking Send",
                text: "pending delete",
                deletionDate: Date().addingTimeInterval(3600)
            ),
            fileURL: nil
        )

        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        let published = try await harness.container.listSends(accountID: account.id)
        #expect(Set(published.filter(\.hasConfirmedShareLink).map(\.id)) == [cleanSend.id, editedSend.id, revokingSend.id])
        #expect(try await harness.container.pendingChanges(accountID: account.id).isEmpty)
        harness.server.setOffline(true)
        let offlineDraft = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Offline Draft",
                text: "unsynced draft",
                deletionDate: Date().addingTimeInterval(3600)
            ),
            fileURL: nil
        )
        _ = try await harness.container.updateSend(
            accountID: account.id,
            sendID: editedSend.id,
            draft: SendDraftInput(
                type: .text,
                name: "Edited Send v2",
                text: "v2",
                deletionDate: Date().addingTimeInterval(3600)
            )
        )
        try await harness.container.deleteSend(accountID: account.id, sendID: revokingSend.id)

        // Simulate SignalR Send push invalidation calling `clearSendCache(accountID:)`.
        let generationBefore = try await harness.database.sendCacheGeneration(accountID: account.id)
        try await harness.database.clearSendCache(accountID: account.id)
        let generationAfter = try await harness.database.sendCacheGeneration(accountID: account.id)
        #expect(generationAfter == generationBefore + 1)

        // Cache is marked incomplete (`completeCachedSends == nil`), rebuildable `cleanSend` is gone,
        // and all 3 pending working copies remain intact in SQLCipher under their permanent local IDs!
        #expect(try await harness.database.completeCachedSends(accountID: account.id) == nil)
        #expect(try await harness.database.cachedSend(id: cleanSend.id, accountID: account.id) == nil)
        #expect(try await harness.database.cachedSend(id: offlineDraft.id, accountID: account.id) != nil)
        #expect(try await harness.database.cachedSend(id: editedSend.id, accountID: account.id) != nil)
        #expect(try await harness.database.cachedSend(id: revokingSend.id, accountID: account.id) != nil)

        // Even while offline with an incomplete cache, `listSends` still surfaces all 3 pending Sends.
        let offlineListed = try await harness.container.listSends(accountID: account.id)
        let offlineByID = Dictionary(uniqueKeysWithValues: offlineListed.map { ($0.id, $0) })
        #expect(offlineByID.count == 3)
        #expect(offlineByID[offlineDraft.id]?.publicationState == .draftPendingPublish)
        #expect(offlineByID[offlineDraft.id]?.shareURL == nil)
        #expect(offlineByID[editedSend.id]?.publicationState == .updatePending)
        #expect(offlineByID[editedSend.id]?.name == "Edited Send v2")
        #expect(offlineByID[revokingSend.id]?.publicationState == .revocationPending)
        #expect(offlineByID[revokingSend.id]?.shareURL == nil)
    }

    @Test("R5: Text Send keeps permanent local primary key across confirmation, sync pulls, cache clear, and mutations")
    func persistentLocalSendPrimaryKeyAcrossSyncPullCacheClearAndEdits() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let account = try await signInAccount(
            in: harness,
            email: "r5-stable-id@example.com",
            password: "R5StableIDPassword!2026"
        )

        let accepted = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Persistent Primary Key v1",
                text: "body v1",
                deletionDate: Date().addingTimeInterval(3600),
                password: "InitialPassword!1"
            ),
            fileURL: nil
        )
        let localID = accepted.id

        // Confirm publication via full sync (flushes create and pulls raw wire listing into SyncCommitStore).
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)

        let wireID = try await harness.database.resolveSendID(localID, accountID: account.id)
        #expect(wireID != localID)
        #expect(try await harness.database.localSendID(wireID, accountID: account.id) == localID)
        #expect(try await harness.database.sendRows(accountID: account.id).map(\.id) == [localID])

        let cachedAfterSync = try #require(try await harness.database.cachedSend(id: localID, accountID: account.id))
        #expect(cachedAfterSync.id == localID)
        #expect(!cachedAfterSync.accessId.isEmpty)
        #expect(try await harness.database.cachedSend(id: wireID, accountID: account.id) == nil)

        // A second full sync pull and online listSends must keep `localID` as the sole cached primary key.
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        let listedAfterPull = try await harness.container.listSends(accountID: account.id)
        #expect(listedAfterPull.count == 1)
        #expect(listedAfterPull[0].id == localID)
        #expect(listedAfterPull[0].accessID == cachedAfterSync.accessId)
        #expect(listedAfterPull[0].hasConfirmedShareLink == true)
        #expect(try await harness.database.sendRows(accountID: account.id).map(\.id) == [localID])

        // Clearing the Send cache forces `resolveExistingSend` to re-fetch from raw remote listing by `localID`.
        try await harness.database.clearSendCache(accountID: account.id)
        #expect(try await harness.database.cachedSend(id: localID, accountID: account.id) == nil)

        let updated = try await harness.container.updateSend(
            accountID: account.id,
            sendID: localID,
            draft: SendDraftInput(
                type: .text,
                name: "Persistent Primary Key v2",
                text: "body v2",
                deletionDate: Date().addingTimeInterval(3600)
            )
        )
        #expect(updated.id == localID)

        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        let noPassword = try await harness.container.removeSendPassword(accountID: account.id, sendID: localID)
        #expect(noPassword.id == localID)
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)

        let listedAfterEdits = try await harness.container.listSends(accountID: account.id)
        #expect(listedAfterEdits.count == 1)
        #expect(listedAfterEdits[0].id == localID)
        #expect(listedAfterEdits[0].name == "Persistent Primary Key v2")
        #expect(listedAfterEdits[0].text == "body v2")
        #expect(listedAfterEdits[0].hasPassword == false)
        #expect(listedAfterEdits[0].accessID == cachedAfterSync.accessId)
        #expect(listedAfterEdits[0].hasConfirmedShareLink == true)
        #expect(try await harness.database.sendRows(accountID: account.id).map(\.id) == [localID])

        // Deleting by `localID` dispatches `wireID` and removes the local row cleanly.
        try await harness.container.deleteSend(accountID: account.id, sendID: localID)
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        #expect(try await harness.database.sendRows(accountID: account.id).isEmpty)
        #expect(try await harness.container.listSends(accountID: account.id).isEmpty)
    }

    @Test("R5: Uncertain create with queued successors preserves permanent local ID and dispatches wire ID")
    func uncertainCreateSuccessorsKeepLocalIDAndDispatchWireID() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("R5-SendSuccessors-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let accountID = "acct-r5-successors"
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("vault.sqlite"),
            passphrase: Data(repeating: 0x66, count: 32),
            mode: .readWrite
        )
        try await db.upsertAccount(AccountRow(id: accountID, email: "succ@example.com", serverURL: "https://vault.test"))
        let userKey = try SymmetricCryptoKey(
            encKey: try SecureRandom.bytes(32),
            macKey: try SecureRandom.bytes(32)
        )
        defer { userKey.erase() }

        let api = SendFaultSyncAPI(accountID: accountID)
        let engine = SyncEngine(
            api: api,
            database: db,
            keyring: VaultKeyring(),
            identityPublisher: NoopCredentialIdentityPublisher()
        )
        let lease = AccountSessionLease(accountID: accountID, sessionID: UUID(), generation: 1)

        let localID = "local-send-succ-1"
        let wireID = "srv-send-succ-1"
        let reqV1 = try makeEncryptedSendRequest(name: "Succ v1", text: "body 1", password: "Secret!1", userKey: userKey)
        let optimisticV1 = SendResponse(
            id: localID,
            accessId: "",
            type: .text,
            key: reqV1.key,
            name: reqV1.name,
            notes: nil,
            text: reqV1.text,
            file: nil,
            password: reqV1.password,
            maxAccessCount: nil,
            accessCount: 0,
            disabled: false,
            hideEmail: false,
            revisionDate: Date(),
            expirationDate: nil,
            deletionDate: reqV1.deletionDate
        )
        _ = try await db.stageSendCreate(
            accountID: accountID,
            draft: OutboxDraft(
                accountID: accountID,
                opType: .create,
                entityType: .send,
                entityID: localID,
                payloadJSON: try OutboxSendPayload(request: reqV1).encodedJSON()
            ),
            optimisticSend: optimisticV1
        )

        // Park `.unconfirmedCreate` via post-connect timeout.
        await api.setCreateTextSendHandler { _, _, _ in
            throw NetworkingError.transport(code: URLError.timedOut.rawValue, description: "Timed out")
        }
        await #expect(throws: NetworkingError.self) {
            try await engine.flushOutbox(accountID: accountID, lease: lease)
        }

        // Queue trailing `.update` and `.removePassword` behind the uncertain create under `localID`.
        let reqV2 = try makeEncryptedSendRequest(name: "Succ v2", text: "body 2", password: "Secret!1", userKey: userKey)
        let optimisticV2 = SendResponse(
            id: localID,
            accessId: "",
            type: .text,
            key: reqV2.key,
            name: reqV2.name,
            notes: nil,
            text: reqV2.text,
            file: nil,
            password: reqV2.password,
            maxAccessCount: nil,
            accessCount: 0,
            disabled: false,
            hideEmail: false,
            revisionDate: Date(),
            expirationDate: nil,
            deletionDate: reqV2.deletionDate
        )
        _ = try await db.enqueueSendMutation(
            accountID: accountID,
            draft: OutboxDraft(
                accountID: accountID,
                opType: .update,
                entityType: .send,
                entityID: localID,
                payloadJSON: try OutboxSendPayload(request: reqV2).encodedJSON()
            ),
            optimisticSend: optimisticV2
        )
        let optimisticNoPass = SendResponse(
            id: localID,
            accessId: "",
            type: .text,
            key: reqV2.key,
            name: reqV2.name,
            notes: nil,
            text: reqV2.text,
            file: nil,
            password: nil,
            maxAccessCount: nil,
            accessCount: 0,
            disabled: false,
            hideEmail: false,
            revisionDate: Date(),
            expirationDate: nil,
            deletionDate: reqV2.deletionDate
        )
        _ = try await db.enqueueSendMutation(
            accountID: accountID,
            draft: OutboxDraft(
                accountID: accountID,
                opType: .removePassword,
                entityType: .send,
                entityID: localID,
                payloadJSON: "{}"
            ),
            optimisticSend: optimisticNoPass
        )

        // Reconcile against raw wire listing via `reconcileRemoteSendsPreservingPending`.
        let serverEchoV1 = SendResponse(
            id: wireID,
            accessId: "acc-succ-1",
            type: .text,
            key: reqV1.key,
            name: reqV1.name,
            notes: nil,
            text: reqV1.text,
            file: nil,
            password: "server-hashed-password",
            maxAccessCount: nil,
            accessCount: 0,
            disabled: false,
            hideEmail: false,
            revisionDate: Date(),
            expirationDate: nil,
            deletionDate: reqV1.deletionDate
        )
        let pullResult = try await db.reconcileRemoteSendsPreservingPending(
            remoteSends: [serverEchoV1],
            accountID: accountID
        )
        #expect(pullResult.reconciledCount == 1)
        #expect(pullResult.sends.count == 1)
        #expect(pullResult.sends[0].id == localID)
        #expect(pullResult.sends[0].accessId == "acc-succ-1")
        #expect(pullResult.sends[0].name == reqV2.name)
        #expect(pullResult.sends[0].password == nil)
        #expect(try await db.cachedSend(id: wireID, accountID: accountID) == nil)
        #expect(try await db.resolveSendID(localID, accountID: accountID) == wireID)

        // Trailing outbox rows MUST stay on `localID` (never remapped to `wireID`).
        let trailingOutbox = try await db.outbox(accountID: accountID)
        #expect(trailingOutbox.map(\.opType) == [.update, .removePassword])
        #expect(trailingOutbox.allSatisfy { $0.entityID == localID })

        // Flushing successors dispatches resolved `wireID` over the network and keeps `localID` in cache.
        await api.setUpdateSendHandler { id, request, _, _ in
            SendResponse(
                id: id,
                accessId: "acc-succ-1",
                type: .text,
                key: request.key,
                name: request.name,
                notes: request.notes,
                text: request.text,
                file: nil,
                password: "server-hashed-password",
                maxAccessCount: request.maxAccessCount,
                accessCount: 0,
                disabled: request.disabled,
                hideEmail: request.hideEmail,
                revisionDate: Date(),
                expirationDate: request.expirationDate,
                deletionDate: request.deletionDate
            )
        }
        await api.setRemoveSendPasswordHandler { id, _, _ in
            SendResponse(
                id: id,
                accessId: "acc-succ-1",
                type: .text,
                key: reqV2.key,
                name: reqV2.name,
                notes: nil,
                text: reqV2.text,
                file: nil,
                password: nil,
                maxAccessCount: nil,
                accessCount: 0,
                disabled: false,
                hideEmail: false,
                revisionDate: Date(),
                expirationDate: nil,
                deletionDate: reqV2.deletionDate
            )
        }

        let flushed = try await engine.flushOutbox(accountID: accountID, lease: lease)
        #expect(flushed == 2)
        #expect(await api.updateSendWireIDs == [wireID])
        #expect(await api.removeSendPasswordWireIDs == [wireID])
        #expect((try await db.outbox(accountID: accountID)).isEmpty)

        let cachedFinal = try #require(try await db.cachedSend(id: localID, accountID: accountID))
        #expect(cachedFinal.id == localID)
        #expect(cachedFinal.accessId == "acc-succ-1")
        #expect(cachedFinal.name == reqV2.name)
        #expect(cachedFinal.password == nil)
        #expect(try await db.cachedSend(id: wireID, accountID: accountID) == nil)

        // Queue and flush delete under `localID` -> dispatches `wireID` and evicts `localID`.
        _ = try await db.enqueueSendMutation(
            accountID: accountID,
            draft: OutboxDraft(
                accountID: accountID,
                opType: .delete,
                entityType: .send,
                entityID: localID,
                payloadJSON: "{}"
            ),
            optimisticSend: nil
        )
        _ = try await engine.flushOutbox(accountID: accountID, lease: lease)
        #expect(await api.deleteSendWireIDs == [wireID])
        #expect(try await db.cachedSend(id: localID, accountID: accountID) == nil)
        #expect((try await db.outbox(accountID: accountID)).isEmpty)
    }

    @Test("R5: Remote-origin Send pulls default to wire ID and reject cross-namespace collisions")
    func remoteOriginPullsDefaultAndRejectCrossNamespaceCollisions() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("R5-SendCollisions-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let accountID = "acct-r5-collision"
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("vault.sqlite"),
            passphrase: Data(repeating: 0x77, count: 32),
            mode: .readWrite
        )
        try await db.upsertAccount(AccountRow(id: accountID, email: "col@example.com", serverURL: "https://vault.test"))
        let userKey = try SymmetricCryptoKey(
            encKey: try SecureRandom.bytes(32),
            macKey: try SecureRandom.bytes(32)
        )
        defer { userKey.erase() }

        func makeWireSend(id: String, accessId: String, name: String) throws -> SendResponse {
            let req = try makeEncryptedSendRequest(name: name, text: "body-\(name)", userKey: userKey)
            return SendResponse(
                id: id,
                accessId: accessId,
                type: .text,
                key: req.key,
                name: req.name,
                notes: nil,
                text: req.text,
                file: nil,
                password: nil,
                maxAccessCount: nil,
                accessCount: 0,
                disabled: false,
                hideEmail: false,
                revisionDate: Date(),
                expirationDate: nil,
                deletionDate: req.deletionDate
            )
        }

        // 1. Remote-origin Send defaults to its wire ID when there is no collision.
        let remoteOrigin = try makeWireSend(id: "remote-only-1", accessId: "acc-remote-1", name: "Remote Only")
        let initialPull = try await db.reconcileRemoteSendsPreservingPending(
            remoteSends: [remoteOrigin],
            accountID: accountID
        )
        #expect(initialPull.sends.map(\.id) == ["remote-only-1"])
        #expect(try await db.resolveSendID("remote-only-1", accountID: accountID) == "remote-only-1")
        #expect(try await db.localSendID("remote-only-1", accountID: accountID) == "remote-only-1")

        // 2. Confirm a local Send `loc-bound-1` -> `srv-bound-1`.
        let localBoundID = "loc-bound-1"
        let serverBoundID = "srv-bound-1"
        let boundReq = try makeEncryptedSendRequest(name: "Bound Local", text: "secret", userKey: userKey)
        let boundDraft = SendResponse(
            id: localBoundID,
            accessId: "",
            type: .text,
            key: boundReq.key,
            name: boundReq.name,
            notes: nil,
            text: boundReq.text,
            file: nil,
            password: nil,
            maxAccessCount: nil,
            accessCount: 0,
            disabled: false,
            hideEmail: false,
            revisionDate: Date(),
            expirationDate: nil,
            deletionDate: boundReq.deletionDate
        )
        let (boundRow, _) = try await db.stageSendCreate(
            accountID: accountID,
            draft: OutboxDraft(
                accountID: accountID,
                opType: .create,
                entityType: .send,
                entityID: localBoundID,
                payloadJSON: try OutboxSendPayload(request: boundReq).encodedJSON()
            ),
            optimisticSend: boundDraft
        )
        let serverBound = SendResponse(
            id: serverBoundID,
            accessId: "acc-bound-1",
            type: .text,
            key: boundReq.key,
            name: boundReq.name,
            notes: nil,
            text: boundReq.text,
            file: nil,
            password: nil,
            maxAccessCount: nil,
            accessCount: 0,
            disabled: false,
            hideEmail: false,
            revisionDate: Date(),
            expirationDate: nil,
            deletionDate: boundReq.deletionDate
        )
        let finalized = try await db.finalizeSendOutboxCreate(expected: boundRow, serverSend: serverBound)
        #expect(finalized?.sendID == localBoundID)

        // 3. Cross-namespace collision: incoming remote Send whose wire ID equals `localBoundID` MUST be rejected!
        let collidingWithBoundLocal = try makeWireSend(id: localBoundID, accessId: "acc-evil-1", name: "Colliding Bound")
        await #expect(throws: VaultStorageError.self) {
            _ = try await db.reconcileRemoteSendsPreservingPending(
                remoteSends: [remoteOrigin, serverBound, collidingWithBoundLocal],
                accountID: accountID
            )
        }
        await #expect(throws: VaultStorageError.self) {
            _ = try await db.cacheSends(
                [collidingWithBoundLocal],
                accountID: accountID,
                update: .completeListing
            )
        }
        #expect(try await db.cachedSend(id: localBoundID, accountID: accountID)?.accessId == "acc-bound-1")

        // 4. Cross-namespace collision: incoming unrelated remote Send whose wire ID equals an unbound pending `.create` local ID MUST be rejected!
        let localDraftID = "loc-draft-1"
        let draftReq = try makeEncryptedSendRequest(name: "Pending Draft", text: "draft body", userKey: userKey)
        let draftSend = SendResponse(
            id: localDraftID,
            accessId: "",
            type: .text,
            key: draftReq.key,
            name: draftReq.name,
            notes: nil,
            text: draftReq.text,
            file: nil,
            password: nil,
            maxAccessCount: nil,
            accessCount: 0,
            disabled: false,
            hideEmail: false,
            revisionDate: Date(),
            expirationDate: nil,
            deletionDate: draftReq.deletionDate
        )
        let (draftRow, _) = try await db.stageSendCreate(
            accountID: accountID,
            draft: OutboxDraft(
                accountID: accountID,
                opType: .create,
                entityType: .send,
                entityID: localDraftID,
                payloadJSON: try OutboxSendPayload(request: draftReq).encodedJSON()
            ),
            optimisticSend: draftSend
        )
        let collidingWithDraft = try makeWireSend(id: localDraftID, accessId: "acc-evil-2", name: "Colliding Draft")
        await #expect(throws: VaultStorageError.self) {
            _ = try await db.reconcileRemoteSendsPreservingPending(
                remoteSends: [remoteOrigin, serverBound, collidingWithDraft],
                accountID: accountID
            )
        }
        await #expect(throws: VaultStorageError.self) {
            _ = try await db.cacheSends(
                [collidingWithDraft],
                accountID: accountID,
                update: .partialListing
            )
        }
        #expect(try await db.cachedSend(id: localDraftID, accountID: accountID)?.accessId.isEmpty == true)

        // 5. Cross-namespace collision: finalizing a local create against an already-cached remote-origin Send ID MUST be rejected!
        await #expect(throws: VaultStorageError.self) {
            _ = try await db.finalizeSendOutboxCreate(expected: draftRow, serverSend: remoteOrigin)
        }

        // 6. Duplicate incoming wire Send IDs MUST be rejected!
        await #expect(throws: VaultStorageError.self) {
            _ = try await db.reconcileRemoteSendsPreservingPending(
                remoteSends: [remoteOrigin, remoteOrigin],
                accountID: accountID
            )
        }
        await #expect(throws: VaultStorageError.self) {
            _ = try await db.cacheSends(
                [remoteOrigin, remoteOrigin],
                accountID: accountID,
                update: .completeListing
            )
        }

        // 7. Ambiguous echoes during pull must NOT be cached as remote-origin rows, so a later unique pull reconciles cleanly!
        let marked = try await db.setOutboxIssue(expected: draftRow, issue: .unconfirmedCreate)
        #expect(marked == true)
        let echoA = SendResponse(
            id: "srv-ambig-a",
            accessId: "acc-ambig-a",
            type: .text,
            key: draftReq.key,
            name: draftReq.name,
            notes: nil,
            text: draftReq.text,
            file: nil,
            password: nil,
            maxAccessCount: nil,
            accessCount: 0,
            disabled: false,
            hideEmail: false,
            revisionDate: Date(),
            expirationDate: nil,
            deletionDate: draftReq.deletionDate
        )
        let echoB = SendResponse(
            id: "srv-ambig-b",
            accessId: "acc-ambig-b",
            type: .text,
            key: draftReq.key,
            name: draftReq.name,
            notes: nil,
            text: draftReq.text,
            file: nil,
            password: nil,
            maxAccessCount: nil,
            accessCount: 0,
            disabled: false,
            hideEmail: false,
            revisionDate: Date(),
            expirationDate: nil,
            deletionDate: draftReq.deletionDate
        )
        let ambiguousPull = try await db.reconcileRemoteSendsPreservingPending(
            remoteSends: [remoteOrigin, serverBound, echoA, echoB],
            accountID: accountID
        )
        #expect(ambiguousPull.reconciledCount == 0)
        #expect(try await db.cachedSend(id: "srv-ambig-a", accountID: accountID) == nil)
        #expect(try await db.cachedSend(id: "srv-ambig-b", accountID: accountID) == nil)
        #expect(try await db.cachedSend(id: localDraftID, accountID: accountID)?.accessId.isEmpty == true)

        // Once ambiguity clears (only `echoA` remains), pull reconciles `localDraftID -> srv-ambig-a` cleanly!
        let resolvedPull = try await db.reconcileRemoteSendsPreservingPending(
            remoteSends: [remoteOrigin, serverBound, echoA],
            accountID: accountID
        )
        #expect(resolvedPull.reconciledCount == 1)
        #expect(try await db.resolveSendID(localDraftID, accountID: accountID) == "srv-ambig-a")
        #expect(try await db.cachedSend(id: localDraftID, accountID: accountID)?.accessId == "acc-ambig-a")
        #expect(try await db.cachedSend(id: "srv-ambig-a", accountID: accountID) == nil)
    }
}
