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
