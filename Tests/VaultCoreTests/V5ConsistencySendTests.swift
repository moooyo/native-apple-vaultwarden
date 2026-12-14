import Foundation
import os
import Testing
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

private actor V5SendTestSyncAPI: VaultSyncAPI {
    var syncHandler: @Sendable (String, AccountSessionLease, Bool) async throws -> SyncResponse
    var createTextSendHandler: @Sendable (SendRequest, String, AccountSessionLease) async throws -> SendResponse
    var updateSendHandler: @Sendable (String, SendRequest, String, AccountSessionLease) async throws -> SendResponse
    var removeSendPasswordHandler: @Sendable (String, String, AccountSessionLease) async throws -> SendResponse
    var deleteSendHandler: @Sendable (String, String, AccountSessionLease) async throws -> Void

    private(set) var executedOps: [String] = []
    private(set) var updateRequests: [(wireID: String, request: SendRequest)] = []
    private(set) var removePasswordWireIDs: [String] = []
    private(set) var deleteWireIDs: [String] = []

    init(accountID: String) {
        self.syncHandler = { id, _, _ in
            SyncResponse(profile: ProfileResponse(id: id, email: "v5-send@example.test"))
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
        syncHandler = handler
    }

    func setCreateTextSendHandler(_ handler: @escaping @Sendable (SendRequest, String, AccountSessionLease) async throws -> SendResponse) {
        createTextSendHandler = handler
    }

    func setUpdateSendHandler(_ handler: @escaping @Sendable (String, SendRequest, String, AccountSessionLease) async throws -> SendResponse) {
        updateSendHandler = handler
    }

    func setRemoveSendPasswordHandler(_ handler: @escaping @Sendable (String, String, AccountSessionLease) async throws -> SendResponse) {
        removeSendPasswordHandler = handler
    }

    func setDeleteSendHandler(_ handler: @escaping @Sendable (String, String, AccountSessionLease) async throws -> Void) {
        deleteSendHandler = handler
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
        executedOps.append("create")
        return try await createTextSendHandler(requestBody, accountID, lease)
    }

    func updateSend(id: String, request requestBody: SendRequest, accountID: String, lease: AccountSessionLease) async throws -> SendResponse {
        executedOps.append("update")
        updateRequests.append((id, requestBody))
        return try await updateSendHandler(id, requestBody, accountID, lease)
    }

    func removeSendPassword(id: String, accountID: String, lease: AccountSessionLease) async throws -> SendResponse {
        executedOps.append("removePassword")
        removePasswordWireIDs.append(id)
        return try await removeSendPasswordHandler(id, accountID, lease)
    }

    func deleteSend(id: String, accountID: String, lease: AccountSessionLease) async throws {
        executedOps.append("delete")
        deleteWireIDs.append(id)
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

/// Deterministic barrier proxy for exercising `VaultContainer` Send APIs with an in-flight PUT.
private final class SendBarrierProxy: Sendable {
    private struct State: Sendable {
        var holdNextPut = false
        var arrived: CheckedContinuation<Void, Never>?
        var release: CheckedContinuation<Void, Never>?
        var hasArrived = false
    }

    private let host: String
    private let upstreamHost: String
    private let state = OSAllocatedUnfairLock(initialState: State())

    var baseURLString: String { "https://\(host)" }

    init(upstream: MockBitwardenServer) {
        self.host = "v5-send-barrier-\(UUID().uuidString.lowercased()).example.test"
        self.upstreamHost = upstream.host
        VaultCoreStubURLProtocol.register(host: host) { [weak self] request, body in
            guard let self else {
                return .success((500, Data()))
            }
            return self.handle(request, body: body)
        }
    }

    func cleanup() {
        releasePutIfHeld()
        VaultCoreStubURLProtocol.unregister(host: host)
    }

    func armPutBarrier() {
        state.withLock {
            $0.holdNextPut = true
            $0.hasArrived = false
        }
    }

    func waitForPutArrival() async {
        await withCheckedContinuation { cont in
            let alreadyArrived: Bool = state.withLock { s in
                if s.hasArrived { return true }
                s.arrived = cont
                return false
            }
            if alreadyArrived { cont.resume() }
        }
    }

    func releasePutIfHeld() {
        let cont: CheckedContinuation<Void, Never>? = state.withLock { s in
            s.holdNextPut = false
            let c = s.release
            s.release = nil
            return c
        }
        cont?.resume()
    }

    private func handle(_ request: URLRequest, body: Data?) -> Result<(Int, Data), Error> {
        let method = request.httpMethod?.uppercased() ?? "GET"
        let path = request.url?.path ?? ""
        let shouldHold: Bool = state.withLock { s in
            guard s.holdNextPut, method == "PUT", path.hasPrefix("/api/sends/") else {
                return false
            }
            s.holdNextPut = false
            return true
        }
        if shouldHold {
            let semaphore = DispatchSemaphore(value: 0)
            let arrivedCont: CheckedContinuation<Void, Never>? = state.withLock { s in
                s.hasArrived = true
                let c = s.arrived
                s.arrived = nil
                return c
            }
            arrivedCont?.resume()
            Task.detached { [self] in
                await withCheckedContinuation { cont in
                    self.state.withLock { $0.release = cont }
                }
                semaphore.signal()
            }
            _ = semaphore.wait(timeout: .now() + .seconds(15))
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
        return VaultCoreStubURLProtocol.forwardToStub(upstreamRequest, body: body)
    }
}

@Suite("V5Consistency: Send ordered delivery and publication", .timeLimit(.minutes(1)))
struct V5ConsistencySendTests {
    private let passphrase = Data(repeating: 0x6b, count: 32)

    private struct Fixture {
        let dir: URL
        let db: VaultDatabase
        let api: V5SendTestSyncAPI
        let engine: SyncEngine
        let accountID: String
        let lease: AccountSessionLease
        let userKey: SymmetricCryptoKey
    }

    private func withFixture(_ body: (Fixture) async throws -> Void) async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("V5ConsistencySend-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let userKey = try SymmetricCryptoKey(
            encKey: try SecureRandom.bytes(32),
            macKey: try SecureRandom.bytes(32)
        )
        defer {
            userKey.erase()
            try? FileManager.default.removeItem(at: dir)
        }

        let accountID = "acct-v5-send"
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("vault.sqlite"),
            passphrase: passphrase,
            mode: .readWrite
        )
        let lease = AccountSessionLease(accountID: accountID, sessionID: UUID(), generation: 1)
        try await db.upsertAccount(AccountRow(id: accountID, email: "v5-send@example.test", serverURL: "https://vault.test"))
        try await db.upsertSession(AccountSessionRow(accountID: accountID, sessionID: lease.sessionID))
        try await db.activateWriter(lease)

        let api = V5SendTestSyncAPI(accountID: accountID)
        let engine = SyncEngine(
            api: api,
            database: db,
            keyring: VaultKeyring(),
            identityPublisher: NoopCredentialIdentityPublisher(),
            managedProjections: true,
            boundSubject: accountID
        )
        try await body(Fixture(
            dir: dir,
            db: db,
            api: api,
            engine: engine,
            accountID: accountID,
            lease: lease,
            userKey: userKey
        ))
    }

    private func makeSendRequest(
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
            deletionDate: Date(timeIntervalSince1970: 1_800_000_000),
            hideEmail: false,
            disabled: disabled
        )
    }

    private func makeSendResponse(
        id: String,
        accessId: String = "acc-v5-1",
        from request: SendRequest,
        password: String? = nil,
        overridePassword: Bool = false,
        revisionDate: Date = Date(timeIntervalSince1970: 1_767_225_600)
    ) -> SendResponse {
        SendResponse(
            id: id,
            accessId: accessId,
            type: request.type,
            key: request.key,
            name: request.name,
            notes: request.notes,
            text: request.text,
            file: nil,
            password: overridePassword ? password : request.password,
            maxAccessCount: request.maxAccessCount,
            accessCount: 0,
            disabled: request.disabled,
            hideEmail: request.hideEmail,
            revisionDate: revisionDate,
            expirationDate: request.expirationDate,
            deletionDate: request.deletionDate
        )
    }

    private func seedPublishedSend(
        localID: String,
        wireID: String,
        request: SendRequest,
        revisionDate: Date = Date(timeIntervalSince1970: 1_767_225_600),
        in f: Fixture
    ) async throws -> SendResponse {
        let serverSend = makeSendResponse(
            id: wireID,
            accessId: "acc-\(wireID)",
            from: request,
            password: request.password == nil ? nil : "server-hash-initial",
            overridePassword: true,
            revisionDate: revisionDate
        )
        let draft = makeSendResponse(id: localID, accessId: "", from: request, revisionDate: revisionDate)
        let (createRow, _) = try await f.db.stageSendCreate(
            accountID: f.accountID,
            draft: OutboxDraft(
                accountID: f.accountID,
                opType: .create,
                entityType: .send,
                entityID: localID,
                payloadJSON: try OutboxSendPayload(request: request).encodedJSON()
            ),
            optimisticSend: draft
        )
        _ = try await f.db.finalizeSendOutboxCreate(expected: createRow, serverSend: serverSend)
        return try #require(try await f.db.cachedSend(id: localID, accountID: f.accountID))
    }

    // MARK: - 1. R11 Send update-during-PUT, suffix coalescing, reopen, FIFO drain

    @Test("L3 Send R11: update during in-flight PUT freezes head, coalesces suffix, preserves later edit across reopen")
    func sendUpdateDuringInFlightPutPreservesLatestAndDrainsFIFO() async throws {
        try await withFixture { f in
            let localID = "local-send-r11"
            let wireID = "srv-send-r11"
            let t0 = Date(timeIntervalSince1970: 1_767_225_600)
            let wireRevision = "2026-01-01T00:01:40.0050001Z"
            let t1 = try #require(BitwardenJSON.parseISO8601Date(wireRevision))
            let t2 = Date(timeIntervalSince1970: 1_767_225_800)

            let reqV0 = try makeSendRequest(name: "v0", text: "body 0", userKey: f.userKey)
            let seeded = try await seedPublishedSend(localID: localID, wireID: wireID, request: reqV0, revisionDate: t0, in: f)

            let reqA = try makeSendRequest(name: "v1-A", text: "body A", userKey: f.userKey)
            let reqB = try makeSendRequest(name: "v2-B", text: "body B", userKey: f.userKey)
            let reqC = try makeSendRequest(name: "v3-C", text: "body C", userKey: f.userKey)

            let optA = makeSendResponse(id: localID, accessId: seeded.accessId, from: reqA, revisionDate: t0)
            let optB = makeSendResponse(id: localID, accessId: seeded.accessId, from: reqB, revisionDate: t0)
            let optC = makeSendResponse(id: localID, accessId: seeded.accessId, from: reqC, revisionDate: t0)

            let receiptA = try await f.db.enqueueSendMutation(
                accountID: f.accountID,
                draft: OutboxDraft(
                    accountID: f.accountID,
                    opType: .update,
                    entityType: .send,
                    entityID: localID,
                    payloadJSON: try OutboxSendPayload(request: reqA).encodedJSON(),
                    lastKnownRevisionDate: BitwardenJSON.formatISO8601Date(t0)
                ),
                optimisticSend: optA
            )
            let originalRow = try #require(try await f.db.outbox(accountID: f.accountID).first)
            #expect(receiptA.outboxRowID == originalRow.id)

            await f.api.setUpdateSendHandler { id, req, _, _ in
                #expect(id == wireID)
                #expect(req.name == reqA.name)

                // Accept B and C while A is in flight: A must stay frozen, B+C coalesce to C.
                _ = try await f.db.enqueueSendMutation(
                    accountID: f.accountID,
                    draft: OutboxDraft(
                        accountID: f.accountID,
                        opType: .update,
                        entityType: .send,
                        entityID: localID,
                        payloadJSON: try OutboxSendPayload(request: reqB).encodedJSON(),
                        lastKnownRevisionDate: BitwardenJSON.formatISO8601Date(t0)
                    ),
                    optimisticSend: optB
                )
                let receiptC = try await f.db.enqueueSendMutation(
                    accountID: f.accountID,
                    draft: OutboxDraft(
                        accountID: f.accountID,
                        opType: .update,
                        entityType: .send,
                        entityID: localID,
                        payloadJSON: try OutboxSendPayload(request: reqC).encodedJSON(),
                        lastKnownRevisionDate: BitwardenJSON.formatISO8601Date(t0)
                    ),
                    optimisticSend: optC
                )

                let midChain = try await f.db.outbox(accountID: f.accountID)
                #expect(midChain.count == 2)
                #expect(midChain[0] == originalRow)
                #expect(midChain[1].id == receiptC.outboxRowID)
                #expect(midChain[1].payloadJSON == (try OutboxSendPayload(request: reqC).encodedJSON()))
                let response = self.makeSendResponse(id: id, accessId: seeded.accessId, from: req, revisionDate: t1)
                let bytes = try BitwardenJSON.encoder().encode(response)
                var json = try #require(try JSONSerialization.jsonObject(with: bytes) as? [String: Any])
                json["revisionDate"] = wireRevision
                return try BitwardenJSON.decoder().decode(SendResponse.self, from: JSONSerialization.data(withJSONObject: json))
            }

            // Flush A -> retires A and its attempt, keeps C unattempted with rebased revisionDate.
            #expect(try await f.engine.flushOutbox(accountID: f.accountID, lease: f.lease) == 1)

            let summaries = try await f.db.pendingChangeSummaries(accountID: f.accountID)
            #expect(summaries.count == 1)
            #expect(summaries[0].id != originalRow.id)
            #expect(summaries[0].attemptCount == 0)
            #expect(summaries[0].status == .queued)

            let remaining = try await f.db.outbox(accountID: f.accountID)
            #expect(remaining.count == 1)
            #expect(remaining[0].lastKnownRevisionDate == wireRevision)

            let cachedAfterA = try #require(try await f.db.cachedSend(id: localID, accountID: f.accountID))
            #expect(cachedAfterA.name == reqC.name)
            #expect(cachedAfterA.revisionDate == t1)
            #expect(VaultDatabase.deriveSendPublicationState(send: cachedAfterA, outboxRows: remaining).state == .updatePending)

            // Reopen database and verify C survives and flushes cleanly.
            try await f.db.suspendAndClose()
            try await f.db.reopen(passphrase: passphrase)
            try await f.db.activateWriter(f.lease)

            let afterReopen = try await f.db.outbox(accountID: f.accountID)
            #expect(afterReopen.count == 1)
            #expect(afterReopen.first?.lastKnownRevisionDate == wireRevision)
            #expect(try await f.db.cachedSend(id: localID, accountID: f.accountID)?.revision.rawValue == wireRevision)
            #expect(afterReopen[0].id == remaining[0].id)
            #expect(try await f.db.cachedSend(id: localID, accountID: f.accountID)?.name == reqC.name)

            await f.api.setUpdateSendHandler { id, req, _, _ in
                #expect(id == wireID)
                #expect(req.name == reqC.name)
                return self.makeSendResponse(id: id, accessId: seeded.accessId, from: req, revisionDate: t2)
            }

            #expect(try await f.engine.flushOutbox(accountID: f.accountID, lease: f.lease) == 1)
            #expect(try await f.db.outbox(accountID: f.accountID).isEmpty)
            #expect(try await f.db.pendingChangeSummaries(accountID: f.accountID).isEmpty)
            let finalSend = try #require(try await f.db.cachedSend(id: localID, accountID: f.accountID))
            #expect(finalSend.name == reqC.name)
            #expect(finalSend.revisionDate == t2)
            #expect(VaultDatabase.deriveSendPublicationState(send: finalSend, outboxRows: []).state == .published)
        }
    }

    // MARK: - 2. ACK of old send.update preserves later send.delete

    @Test("L3 Send: ACK of in-flight update preserves trailing delete, revocation UI state, reopen and FIFO drain")
    func sendUpdateAckPreservesTrailingDeleteAndReopen() async throws {
        try await withFixture { f in
            let localID = "local-send-upd-del"
            let wireID = "srv-send-upd-del"
            let reqV0 = try makeSendRequest(name: "v0", text: "0", userKey: f.userKey)
            let seeded = try await seedPublishedSend(localID: localID, wireID: wireID, request: reqV0, in: f)

            let reqA = try makeSendRequest(name: "v1-A", text: "A", userKey: f.userKey)
            let reqB = try makeSendRequest(name: "v2-B", text: "B", userKey: f.userKey)
            let optA = makeSendResponse(id: localID, accessId: seeded.accessId, from: reqA)
            let optB = makeSendResponse(id: localID, accessId: seeded.accessId, from: reqB)

            _ = try await f.db.enqueueSendMutation(
                accountID: f.accountID,
                draft: OutboxDraft(
                    accountID: f.accountID,
                    opType: .update,
                    entityType: .send,
                    entityID: localID,
                    payloadJSON: try OutboxSendPayload(request: reqA).encodedJSON()
                ),
                optimisticSend: optA
            )
            let headRow = try #require(try await f.db.outbox(accountID: f.accountID).first)

            await f.api.setUpdateSendHandler { id, req, _, _ in
                // Edit B then Delete while A is in flight -> suffix collapses to [delete].
                _ = try await f.db.enqueueSendMutation(
                    accountID: f.accountID,
                    draft: OutboxDraft(
                        accountID: f.accountID,
                        opType: .update,
                        entityType: .send,
                        entityID: localID,
                        payloadJSON: try OutboxSendPayload(request: reqB).encodedJSON()
                    ),
                    optimisticSend: optB
                )
                let delReceipt = try await f.db.enqueueSendMutation(
                    accountID: f.accountID,
                    draft: OutboxDraft(
                        accountID: f.accountID,
                        opType: .delete,
                        entityType: .send,
                        entityID: localID,
                        payloadJSON: "{}"
                    ),
                    optimisticSend: nil
                )
                #expect(delReceipt.publicationState == .revocationPending)

                let midChain = try await f.db.outbox(accountID: f.accountID)
                #expect(midChain.map(\.opType) == [.update, .delete])
                #expect(midChain[0] == headRow)
                #expect(delReceipt.outboxRowID == midChain[1].id)

                // Subsequent edit after pending delete must be rejected inside storage transaction.
                await #expect(throws: VaultStorageError.self) {
                    _ = try await f.db.enqueueSendMutation(
                        accountID: f.accountID,
                        draft: OutboxDraft(
                            accountID: f.accountID,
                            opType: .update,
                            entityType: .send,
                            entityID: localID,
                            payloadJSON: try OutboxSendPayload(request: reqB).encodedJSON()
                        ),
                        optimisticSend: optB
                    )
                }

                // Duplicate delete while revocation is already queued must stay idempotent (no 3rd row).
                let dupDel = try await f.db.enqueueSendMutation(
                    accountID: f.accountID,
                    draft: OutboxDraft(
                        accountID: f.accountID,
                        opType: .delete,
                        entityType: .send,
                        entityID: localID,
                        payloadJSON: "{}"
                    ),
                    optimisticSend: nil
                )
                #expect(dupDel.outboxRowID == midChain[1].id)
                #expect(try await f.db.outbox(accountID: f.accountID).count == 2)

                return self.makeSendResponse(id: id, accessId: seeded.accessId, from: req)
            }

            #expect(try await f.engine.flushOutbox(accountID: f.accountID, lease: f.lease) == 1)

            // After A ACK: delete remains unattempted, cached Send is retained with revocationPending & working name B.
            let afterAOutbox = try await f.db.outbox(accountID: f.accountID)
            #expect(afterAOutbox.map(\.opType) == [.delete])
            let afterASend = try #require(try await f.db.cachedSend(id: localID, accountID: f.accountID))
            #expect(afterASend.name == reqB.name)
            let derived = VaultDatabase.deriveSendPublicationState(send: afterASend, outboxRows: afterAOutbox)
            #expect(derived.state == .revocationPending)
            #expect(derived.state.allowsSharing == false)

            // Reopen and drain delete.
            try await f.db.suspendAndClose()
            try await f.db.reopen(passphrase: passphrase)
            try await f.db.activateWriter(f.lease)

            #expect(try await f.engine.flushOutbox(accountID: f.accountID, lease: f.lease) == 1)
            #expect(await f.api.deleteWireIDs == [wireID])
            #expect(try await f.db.outbox(accountID: f.accountID).isEmpty)
            #expect(try await f.db.cachedSend(id: localID, accountID: f.accountID) == nil)
        }
    }

    // MARK: - 3. ACK of old send.removePassword preserves later update setting a new password

    @Test("L3 Send: ACK of in-flight removePassword preserves later update setting new password")
    func sendRemovePasswordAckPreservesLaterNewPasswordUpdate() async throws {
        try await withFixture { f in
            let localID = "local-send-rmpw-upd"
            let wireID = "srv-send-rmpw-upd"
            let reqV0 = try makeSendRequest(name: "pw-v0", text: "secret", password: "OldPassword!1", userKey: f.userKey)
            let seeded = try await seedPublishedSend(localID: localID, wireID: wireID, request: reqV0, in: f)
            #expect(seeded.password != nil)

            let optNoPass = makeSendResponse(id: localID, accessId: seeded.accessId, from: reqV0, password: nil, overridePassword: true)
            _ = try await f.db.enqueueSendMutation(
                accountID: f.accountID,
                draft: OutboxDraft(
                    accountID: f.accountID,
                    opType: .removePassword,
                    entityType: .send,
                    entityID: localID,
                    payloadJSON: "{}"
                ),
                optimisticSend: optNoPass
            )

            let reqNewPass = try makeSendRequest(name: "pw-v2", text: "secret 2", password: "NewPassword!2", userKey: f.userKey)
            let optNewPass = makeSendResponse(id: localID, accessId: seeded.accessId, from: reqNewPass)

            await f.api.setRemoveSendPasswordHandler { id, _, _ in
                #expect(id == wireID)
                // User edits Send and sets a NEW password while removePassword is in flight.
                _ = try await f.db.enqueueSendMutation(
                    accountID: f.accountID,
                    draft: OutboxDraft(
                        accountID: f.accountID,
                        opType: .update,
                        entityType: .send,
                        entityID: localID,
                        payloadJSON: try OutboxSendPayload(request: reqNewPass).encodedJSON()
                    ),
                    optimisticSend: optNewPass
                )
                let mid = try await f.db.outbox(accountID: f.accountID)
                #expect(mid.map(\.opType) == [.removePassword, .update])
                return self.makeSendResponse(id: id, accessId: seeded.accessId, from: reqV0, password: nil, overridePassword: true)
            }

            // Flush removePassword -> ACK MUST preserve reqNewPass's name AND non-nil password!
            #expect(try await f.engine.flushOutbox(accountID: f.accountID, lease: f.lease) == 1)

            let cachedAfterAck = try #require(try await f.db.cachedSend(id: localID, accountID: f.accountID))
            #expect(cachedAfterAck.name == reqNewPass.name)
            #expect(cachedAfterAck.password != nil)

            // Remote pull seeing server's password == nil must ALSO keep the pending new password.
            let pullResult = try await f.db.reconcileRemoteSendsPreservingPending(
                remoteSends: [makeSendResponse(id: wireID, accessId: seeded.accessId, from: reqV0, password: nil, overridePassword: true)],
                accountID: f.accountID
            )
            #expect(pullResult.sends.first?.password != nil)

            // Flush trailing update -> server receives non-nil password hash.
            await f.api.setUpdateSendHandler { id, req, _, _ in
                #expect(id == wireID)
                #expect(req.name == reqNewPass.name)
                #expect(req.password == reqNewPass.password)
                return self.makeSendResponse(id: id, accessId: seeded.accessId, from: req, password: "server-hash-new", overridePassword: true)
            }
            #expect(try await f.engine.flushOutbox(accountID: f.accountID, lease: f.lease) == 1)
            #expect(await f.api.executedOps == ["removePassword", "update"])
            let finalSend = try #require(try await f.db.cachedSend(id: localID, accountID: f.accountID))
            #expect(finalSend.password == "server-hash-new")
            #expect(finalSend.name == reqNewPass.name)
        }
    }

    // MARK: - 4. Non-commutative update + removePassword + update behind unconfirmedCreate

    @Test("L3 Send: non-commutative update + removePassword + update behind unconfirmedCreate preserves FIFO order and password")
    func sendNonCommutativeTrailingOpsBehindUnconfirmedCreate() async throws {
        try await withFixture { f in
            let localID = "local-send-noncomm"
            let wireID = "srv-send-noncomm"
            let reqV1 = try makeSendRequest(name: "v1", text: "body 1", password: "Pass1!", userKey: f.userKey)
            let draftV1 = makeSendResponse(id: localID, accessId: "", from: reqV1)
            _ = try await f.db.stageSendCreate(
                accountID: f.accountID,
                draft: OutboxDraft(
                    accountID: f.accountID,
                    opType: .create,
                    entityType: .send,
                    entityID: localID,
                    payloadJSON: try OutboxSendPayload(request: reqV1).encodedJSON()
                ),
                optimisticSend: draftV1
            )

            // Park create as .unconfirmedCreate via post-connect timeout.
            await f.api.setCreateTextSendHandler { _, _, _ in
                throw NetworkingError.transport(code: URLError.timedOut.rawValue, description: "Timed out")
            }
            await #expect(throws: NetworkingError.self) {
                try await f.engine.flushOutbox(accountID: f.accountID, lease: f.lease)
            }

            // Queue update(v2, pw=Pass2!), removePassword, then update(v3, pw=Pass3!).
            let reqV2 = try makeSendRequest(name: "v2", text: "body 2", password: "Pass2!", userKey: f.userKey)
            let reqV3 = try makeSendRequest(name: "v3", text: "body 3", password: "Pass3!", userKey: f.userKey)
            _ = try await f.db.enqueueSendMutation(
                accountID: f.accountID,
                draft: OutboxDraft(
                    accountID: f.accountID,
                    opType: .update,
                    entityType: .send,
                    entityID: localID,
                    payloadJSON: try OutboxSendPayload(request: reqV2).encodedJSON()
                ),
                optimisticSend: makeSendResponse(id: localID, accessId: "", from: reqV2)
            )
            _ = try await f.db.enqueueSendMutation(
                accountID: f.accountID,
                draft: OutboxDraft(
                    accountID: f.accountID,
                    opType: .removePassword,
                    entityType: .send,
                    entityID: localID,
                    payloadJSON: "{}"
                ),
                optimisticSend: makeSendResponse(id: localID, accessId: "", from: reqV2, password: nil, overridePassword: true)
            )
            _ = try await f.db.enqueueSendMutation(
                accountID: f.accountID,
                draft: OutboxDraft(
                    accountID: f.accountID,
                    opType: .update,
                    entityType: .send,
                    entityID: localID,
                    payloadJSON: try OutboxSendPayload(request: reqV3).encodedJSON()
                ),
                optimisticSend: makeSendResponse(id: localID, accessId: "", from: reqV3)
            )

            // Must NOT reorder v3 before removePassword!
            let chain = try await f.db.outbox(accountID: f.accountID)
            #expect(chain.map(\.opType) == [.create, .update, .removePassword, .update])

            // Reconcile unconfirmedCreate -> cached Send must keep v3 and non-nil password!
            let echoV1 = makeSendResponse(id: wireID, accessId: "acc-noncomm", from: reqV1, password: "server-hash-1", overridePassword: true)
            let reconciled = try await f.db.reconcileRemoteSendsPreservingPending(
                remoteSends: [echoV1],
                accountID: f.accountID
            )
            #expect(reconciled.reconciledCount == 1)
            #expect(reconciled.sends.first?.name == reqV3.name)
            #expect(reconciled.sends.first?.password != nil)

            // Flush all three trailing commands in strict FIFO order.
            await f.api.setUpdateSendHandler { id, req, _, _ in
                self.makeSendResponse(id: id, accessId: "acc-noncomm", from: req, password: req.password == nil ? nil : "server-hash", overridePassword: true)
            }
            await f.api.setRemoveSendPasswordHandler { id, _, _ in
                self.makeSendResponse(id: id, accessId: "acc-noncomm", from: reqV2, password: nil, overridePassword: true)
            }

            #expect(try await f.engine.flushOutbox(accountID: f.accountID, lease: f.lease) == 3)
            #expect(await f.api.executedOps == ["create", "update", "removePassword", "update"])
            let updates = await f.api.updateRequests
            try #require(updates.count == 2)
            #expect(updates[0].request.name == reqV2.name)
            #expect(updates[1].request.name == reqV3.name)
            #expect(updates[1].request.password == reqV3.password)
            #expect(try await f.db.cachedSend(id: localID, accountID: f.accountID)?.password == "server-hash")
        }
    }

    // MARK: - 5. ACK of old send.removePassword preserves later send.delete

    @Test("L3 Send: ACK of in-flight removePassword preserves trailing delete")
    func sendRemovePasswordAckPreservesTrailingDelete() async throws {
        try await withFixture { f in
            let localID = "local-send-rmpw-del"
            let wireID = "srv-send-rmpw-del"
            let reqV0 = try makeSendRequest(name: "rmpw-del", text: "secret", password: "Pass!1", userKey: f.userKey)
            let seeded = try await seedPublishedSend(localID: localID, wireID: wireID, request: reqV0, in: f)

            _ = try await f.db.enqueueSendMutation(
                accountID: f.accountID,
                draft: OutboxDraft(
                    accountID: f.accountID,
                    opType: .removePassword,
                    entityType: .send,
                    entityID: localID,
                    payloadJSON: "{}"
                ),
                optimisticSend: makeSendResponse(id: localID, accessId: seeded.accessId, from: reqV0, password: nil, overridePassword: true)
            )

            await f.api.setRemoveSendPasswordHandler { id, _, _ in
                _ = try await f.db.enqueueSendMutation(
                    accountID: f.accountID,
                    draft: OutboxDraft(
                        accountID: f.accountID,
                        opType: .delete,
                        entityType: .send,
                        entityID: localID,
                        payloadJSON: "{}"
                    ),
                    optimisticSend: nil
                )
                return self.makeSendResponse(id: id, accessId: seeded.accessId, from: reqV0, password: nil, overridePassword: true)
            }

            #expect(try await f.engine.flushOutbox(accountID: f.accountID, lease: f.lease) == 1)
            let outbox = try await f.db.outbox(accountID: f.accountID)
            #expect(outbox.map(\.opType) == [.delete])
            let cached = try #require(try await f.db.cachedSend(id: localID, accountID: f.accountID))
            #expect(cached.password == nil)
            #expect(VaultDatabase.deriveSendPublicationState(send: cached, outboxRows: outbox).state == .revocationPending)

            #expect(try await f.engine.flushOutbox(accountID: f.accountID, lease: f.lease) == 1)
            #expect(await f.api.deleteWireIDs == [wireID])
            #expect(try await f.db.cachedSend(id: localID, accountID: f.accountID) == nil)
        }
    }

    // MARK: - 6. Storage exit invariants: reject mutated active claim, live attempt protection, publication state

    @Test("L3 Send storage exit: rejects mutated active claim, protects attempted rows and live unconfirmedCreate, truthful multi-row state")
    func sendStorageExitInvariants() async throws {
        try await withFixture { f in
            let permit = SyncWritePermit.session(f.lease)

            // 6a. finalizeSendOutboxMutation must reject an attempted row whose payload differs from the claim.
            let localID = "local-send-exit-1"
            let wireID = "srv-send-exit-1"
            let reqV0 = try makeSendRequest(name: "v0", text: "0", userKey: f.userKey)
            let seeded = try await seedPublishedSend(localID: localID, wireID: wireID, request: reqV0, in: f)
            let reqA = try makeSendRequest(name: "A", text: "A", userKey: f.userKey)
            let reqB = try makeSendRequest(name: "B", text: "B", userKey: f.userKey)
            _ = try await f.db.enqueueSendMutation(
                accountID: f.accountID,
                draft: OutboxDraft(
                    accountID: f.accountID,
                    opType: .update,
                    entityType: .send,
                    entityID: localID,
                    payloadJSON: try OutboxSendPayload(request: reqA).encodedJSON()
                ),
                optimisticSend: makeSendResponse(id: localID, accessId: seeded.accessId, from: reqA)
            )
            let claimedRow = try #require(try await f.db.outbox(accountID: f.accountID).first)
            _ = try #require(try await f.db.beginAttempt(claimedRow, permit: permit))

            let mismatchedExpected = OutboxRow(
                id: claimedRow.id,
                accountID: claimedRow.accountID,
                opType: .update,
                entityType: .send,
                entityID: claimedRow.entityID,
                payloadJSON: try OutboxSendPayload(request: reqB).encodedJSON(),
                lastKnownRevisionDate: claimedRow.lastKnownRevisionDate,
                basePayloadJSON: claimedRow.basePayloadJSON,
                issue: nil,
                createdAt: claimedRow.createdAt
            )
            let serverEcho = makeSendResponse(id: wireID, accessId: seeded.accessId, from: reqA)
            await #expect(throws: VaultStorageError.self) {
                _ = try await f.db.finalizeSendOutboxMutation(expected: mismatchedExpected, serverSend: serverEcho)
            }

            // 6a-ii. finalizeSendOutboxDelete must reject finalizing out of FIFO order when an earlier update is head.
            let delReceipt = try await f.db.enqueueSendMutation(
                accountID: f.accountID,
                draft: OutboxDraft(
                    accountID: f.accountID,
                    opType: .delete,
                    entityType: .send,
                    entityID: localID,
                    payloadJSON: "{}"
                ),
                optimisticSend: nil
            )
            let queuedDelete = try #require(try await f.db.outbox(accountID: f.accountID).first { $0.id == delReceipt.outboxRowID })
            await #expect(throws: VaultStorageError.self) {
                _ = try await f.db.finalizeSendOutboxDelete(expected: queuedDelete)
            }
            try await f.db.clearOutbox(id: queuedDelete.id, accountID: f.accountID)

            // 6b. commitConfirmedSendUpdate must never delete an attempted row even when clearOpTypes includes it.
            _ = try await f.db.commitConfirmedSendUpdate(
                accountID: f.accountID,
                serverSend: serverEcho,
                clearOpTypes: [.update]
            )
            let stillProtected = try await f.db.outbox(accountID: f.accountID)
            #expect(stillProtected.map(\.id) == [claimedRow.id])
            #expect(try await f.db.hasActiveAttempt(commandID: claimedRow.id))

            // 6c. Concurrent reconcileRemoteSendsPreservingPending must NOT steal a live inFlight unconfirmedCreate.
            let liveLocalID = "local-send-live-create"
            let liveWireID = "srv-send-live-create"
            let reqLive = try makeSendRequest(name: "Live", text: "in-flight", userKey: f.userKey)
            let (liveCreateRow, _) = try await f.db.stageSendCreate(
                accountID: f.accountID,
                draft: OutboxDraft(
                    accountID: f.accountID,
                    opType: .create,
                    entityType: .send,
                    entityID: liveLocalID,
                    payloadJSON: try OutboxSendPayload(request: reqLive).encodedJSON()
                ),
                optimisticSend: makeSendResponse(id: liveLocalID, accessId: "", from: reqLive)
            )
            let liveAttempt = try #require(try await f.db.beginAttempt(liveCreateRow, permit: permit))
            let marked = try await f.db.commitAttempt(liveAttempt) { db in
                try db.setOutboxIssue(expected: liveCreateRow, issue: .unconfirmedCreate)
            }
            #expect(marked)

            let remoteEcho = makeSendResponse(id: liveWireID, accessId: "acc-live", from: reqLive)
            let concurrentPull = try await f.db.reconcileRemoteSendsPreservingPending(
                remoteSends: [remoteEcho],
                accountID: f.accountID
            )
            #expect(concurrentPull.reconciledCount == 0)
            #expect(try await f.db.hasActiveAttempt(commandID: liveCreateRow.id))
            #expect(try await f.db.cachedSend(id: liveWireID, accountID: f.accountID) == nil)

            // Live owner can still finalize cleanly once its POST reply arrives,
            // while a mutated payload against the active create claim must be rejected.
            let mismatchedCreate = OutboxRow(
                id: liveCreateRow.id,
                accountID: liveCreateRow.accountID,
                opType: .create,
                entityType: .send,
                entityID: liveCreateRow.entityID,
                payloadJSON: try OutboxSendPayload(request: reqB).encodedJSON(),
                lastKnownRevisionDate: nil,
                basePayloadJSON: nil,
                issue: .unconfirmedCreate,
                createdAt: liveCreateRow.createdAt
            )
            await #expect(throws: VaultStorageError.self) {
                _ = try await f.db.finalizeSendOutboxCreate(expected: mismatchedCreate, serverSend: remoteEcho)
            }

            let claimedCreate = OutboxRow(
                id: liveCreateRow.id,
                accountID: liveCreateRow.accountID,
                opType: .create,
                entityType: .send,
                entityID: liveCreateRow.entityID,
                payloadJSON: liveCreateRow.payloadJSON,
                lastKnownRevisionDate: nil,
                basePayloadJSON: nil,
                issue: .unconfirmedCreate,
                createdAt: liveCreateRow.createdAt
            )
            let finalized = try await f.db.commitAttempt(liveAttempt) { db in
                try db.finalizeSendOutboxCreate(expected: claimedCreate, serverSend: remoteEcho)
            }
            #expect(finalized?.publicationState == .published)
            #expect(try await f.db.resolveSendID(liveLocalID, accountID: f.accountID) == liveWireID)

            // 6d. deriveSendPublicationState surfaces predecessor issues on pending revocation and revoking in-flight create.
            let now = Date()
            let failedUpdateBeforeDelete = VaultDatabase.deriveSendPublicationState(
                send: seeded,
                outboxRows: [
                    OutboxRow(id: 10, accountID: f.accountID, opType: .update, entityType: .send, entityID: localID, payloadJSON: "{}", issue: .updateConflict, createdAt: now),
                    OutboxRow(id: 11, accountID: f.accountID, opType: .delete, entityType: .send, entityID: localID, payloadJSON: "{}", issue: nil, createdAt: now)
                ]
            )
            #expect(failedUpdateBeforeDelete.state == .revocationFailed)
            #expect(failedUpdateBeforeDelete.issue == .updateConflict)

            let inFlightCreateBeforeDelete = VaultDatabase.deriveSendPublicationState(
                send: makeSendResponse(id: liveLocalID, accessId: "", from: reqLive),
                outboxRows: [
                    OutboxRow(id: 12, accountID: f.accountID, opType: .create, entityType: .send, entityID: liveLocalID, payloadJSON: "{}", issue: nil, createdAt: now),
                    OutboxRow(id: 13, accountID: f.accountID, opType: .delete, entityType: .send, entityID: liveLocalID, payloadJSON: "{}", issue: nil, createdAt: now)
                ]
            )
            #expect(inFlightCreateBeforeDelete.state == .revocationPending)
            #expect(inFlightCreateBeforeDelete.issue == nil)
        }
    }

    private func signInAccount(
        in harness: VaultCoreTestHarness,
        email: String,
        password: String,
        serverURLOverride: String? = nil
    ) async throws -> AccountInfo {
        _ = try harness.server.addAccount(email: email, password: password)
        let outcome = try await harness.container.signIn(LoginRequest(
            serverURL: serverURLOverride ?? harness.server.baseURLString,
            email: email,
            password: password
        ))
        guard case .authenticated(let info) = outcome else {
            throw VaultCoreError.invalidInput("Expected authenticated outcome")
        }
        return info
    }

    // MARK: - 7. VaultContainer end-to-end UI state, receipt accuracy, and reopen

    @Test("L3 Send VaultContainer: concurrent updateSend while PUT is in flight preserves receipt, UI state and drains cleanly")
    func vaultContainerConcurrentUpdateSendWhileInFlight() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }
        // The wire millisecond .005 used to drift to .004 and then .003 on cache rewrites.
        harness.server.setTextSendCreationRevision(try #require(BitwardenJSON.parseISO8601Date("2026-12-15T01:01:01.005500Z")))

        let proxy = SendBarrierProxy(upstream: harness.server)
        defer { proxy.cleanup() }

        let account = try await signInAccount(
            in: harness,
            email: "v5-send-container@example.test",
            password: "V5SendContainer!2026",
            serverURLOverride: proxy.baseURLString
        )

        let created = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Container v0",
                text: "body 0",
                deletionDate: Date().addingTimeInterval(3600),
                password: "StartPass!1"
            ),
            fileURL: nil
        )
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        let published = try #require(try await harness.container.listSends(accountID: account.id).first { $0.id == created.id })
        #expect(published.publicationState == .published)
        #expect(published.hasPassword == true)

        // Hold PUT for update A in flight at the network boundary.
        proxy.armPutBarrier()
        let editATask = Task {
            try await harness.container.updateSend(
                accountID: account.id,
                sendID: published.id,
                draft: SendDraftInput(
                    type: .text,
                    name: "Container v1-A",
                    text: "body A",
                    deletionDate: Date().addingTimeInterval(3600)
                )
            )
        }
        await proxy.waitForPutArrival()
        let editAResult = try await editATask.value
        #expect(editAResult.publicationState == .updatePending)
        let rowAID = try #require(editAResult.localCommitReceipt?.outboxRowID)

        // Accept edit B while edit A's PUT is still blocked on the network.
        let editBResult = try await harness.container.updateSend(
            accountID: account.id,
            sendID: published.id,
            draft: SendDraftInput(
                type: .text,
                name: "Container v2-B",
                text: "body B",
                deletionDate: Date().addingTimeInterval(3600)
            )
        )
        #expect(editBResult.name == "Container v2-B")
        #expect(editBResult.publicationState == .updatePending)
        let rowBID = try #require(editBResult.localCommitReceipt?.outboxRowID)
        #expect(rowBID != rowAID)

        let midOutbox = try await harness.database.outbox(accountID: account.id)
        #expect(midOutbox.map(\.id) == [rowAID, rowBID])
        let expectedConfirmedRev = BitwardenJSON.formatISO8601Date(published.revisionDate)
        #expect(midOutbox[0].lastKnownRevisionDate == expectedConfirmedRev)
        #expect(midOutbox[1].lastKnownRevisionDate == expectedConfirmedRev)
        #expect(BitwardenJSON.formatISO8601Date(editBResult.revisionDate) == expectedConfirmedRev)

        // Release PUT A and sync to drain B cleanly.
        proxy.releasePutIfHeld()
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)

        #expect(try await harness.database.outbox(accountID: account.id).isEmpty)
        let finalListed = try await harness.container.listSends(accountID: account.id)
        #expect(finalListed.count == 1)
        #expect(finalListed[0].name == "Container v2-B")
        #expect(finalListed[0].text == "body B")
        #expect(finalListed[0].hasPassword == true)
        #expect(finalListed[0].publicationState == .published)
    }
}
