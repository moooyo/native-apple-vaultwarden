import Foundation
import Testing
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("Architecture v4 Phase 4 — VaultHub + Per-Account AccountEngine & Unified Command Outbox")
struct Phase4AccountEngineAndUnifiedOutboxTests {
    private func signInAccount(
        in harness: VaultCoreTestHarness,
        email: String,
        password: String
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

    // MARK: - Track 4A: Per-Account AccountEngine Concurrency Isolation

    @Test("Account A occupying its AccountEngine & VaultMutationCoordinator never stalls Account B unlock, search, or detail reads")
    func accountAHeavyWorkNeverBlocksAccountB() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let acctA = try await signInAccount(
            in: harness,
            email: "alice-engine@example.com",
            password: "AliceEnginePassword!2026"
        )
        let acctB = try await signInAccount(
            in: harness,
            email: "bob-engine@example.com",
            password: "BobEnginePassword!2026"
        )

        let createdB = try await harness.container.createCipher(
            accountID: acctB.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Bob Production Login",
                login: PlaintextLogin(
                    username: "bob@prod.example",
                    password: "BobProdPassword!1",
                    uris: [PlaintextUri(uri: "https://prod.example", match: .domain)]
                )
            )
        )

        // Verify Account A and Account B own distinct AccountEngine, MutationCoordinator, and ProjectionCoordinator instances.
        let engineA = harness.container.accountEngine(for: acctA.id)
        let engineB = harness.container.accountEngine(for: acctB.id)
        #expect(engineA !== engineB)
        #expect(engineA.mutationCoordinator !== engineB.mutationCoordinator)
        #expect(engineA.projectionCoordinator !== engineB.projectionCoordinator)

        // Lock Account B so we test full unlock + search + detail read while Account A is stalled.
        _ = await harness.container.lock(accountID: acctB.id)

        // Hold Account A's AccountEngine + per-account mutationCoordinator open behind an explicit gate.
        actor AsyncGate {
            private var enteredContinuation: CheckedContinuation<Void, Never>?
            private var releaseContinuation: CheckedContinuation<Void, Never>?
            private var hasEntered = false
            private var isReleased = false

            func markEnteredAndWaitForRelease() async {
                hasEntered = true
                enteredContinuation?.resume()
                enteredContinuation = nil
                guard !isReleased else { return }
                await withCheckedContinuation { cont in
                    releaseContinuation = cont
                }
            }

            func waitUntilEntered() async {
                if hasEntered { return }
                await withCheckedContinuation { cont in
                    enteredContinuation = cont
                }
            }

            func release() {
                isReleased = true
                releaseContinuation?.resume()
                releaseContinuation = nil
            }
        }

        let gate = AsyncGate()
        let stalledAccountATask = Task<Void, Never> {
            await engineA.runNonThrowing { _ in
                _ = try? await engineA.mutationCoordinator.run {
                    await gate.markEnteredAndWaitForRelease()
                }
            }
        }
        await gate.waitUntilEntered()

        // While Account A's engine & mutation coordinator are completely occupied, Account B must
        // unlock, build its overview, run FTS search, and inspect cipherDetail immediately without blocking!
        let unlockedB = try await harness.container.unlockWithMasterPassword(
            accountID: acctB.id,
            password: "BobEnginePassword!2026"
        )
        #expect(unlockedB.isUnlocked == true)

        let overviewB = try await harness.container.vaultOverview(accountID: acctB.id)
        #expect(overviewB.totalActiveCount == 1)

        let searchB = try await harness.container.querySummaries(
            accountID: acctB.id,
            request: SummaryQueryRequest(scope: .active, searchQuery: "Production")
        )
        #expect(searchB.items.map(\.id) == [createdB.id])

        let detailB = try await harness.container.cipherDetail(
            accountID: acctB.id,
            cipherID: createdB.id
        )
        #expect(detailB.name == "Bob Production Login")

        // Release Account A cleanly.
        await gate.release()
        await stalledAccountATask.value
    }

    // MARK: - Track 4B: Unified Command Outbox (Lifecycle, Collections & Sends)

    @Test("Offline trash+restore and archive+unarchive coalesce to zero outbox entries; retained commands replay cleanly on reconnect")
    func offlineLifecycleCoalescingAndReplay() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let account = try await signInAccount(
            in: harness,
            email: "outbox-lifecycle@example.com",
            password: "OutboxLifecyclePassword!2026"
        )

        let login1 = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Lifecycle Target 1",
                login: PlaintextLogin(username: "u1", password: "p1")
            )
        )
        let login2 = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Lifecycle Target 2",
                login: PlaintextLogin(username: "u2", password: "p2")
            )
        )

        // A local create may return while its network operation is still in flight.
        // Establish a confirmed base before exercising the unsent inverse rules.
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        #expect(try await harness.container.pendingOutbox(accountID: account.id).isEmpty)
        let remote2 = try await harness.database.resolveCipherID(login2.id, accountID: account.id)
        // Go offline.
        harness.server.setOffline(true)

        // 1. Offline trash + restore on login1 -> cancels out cleanly to 0 outbox entries!
        try await harness.container.trashCipher(accountID: account.id, cipherID: login1.id)
        #expect(try await harness.database.resolvedCipher(login1.id, accountID: account.id)?.deletedDate != nil)
        try await harness.container.restoreCipher(accountID: account.id, cipherID: login1.id)
        #expect(try await harness.database.resolvedCipher(login1.id, accountID: account.id)?.deletedDate == nil)
        let engine = try await harness.container.syncEngine(for: account.id)
        try await engine.runExclusiveWithSync(accountID: account.id) {}
        let outboxAfterCancel = try await harness.container.pendingOutbox(accountID: account.id)
        #expect(outboxAfterCancel.filter { $0.entityID == login1.id }.isEmpty)

        // 2. Offline archive + unarchive on login1 -> also cancels out cleanly!
        try await harness.container.archiveCipher(accountID: account.id, cipherID: login1.id)
        #expect(try await harness.database.resolvedCipher(login1.id, accountID: account.id)?.archivedDate != nil)
        try await harness.container.unarchiveCipher(accountID: account.id, cipherID: login1.id)
        try await engine.runExclusiveWithSync(accountID: account.id) {}
        #expect(try await harness.database.resolvedCipher(login1.id, accountID: account.id)?.archivedDate == nil)
        #expect((try await harness.container.pendingOutbox(accountID: account.id)).isEmpty)

        // 3. Offline trash on login2 + offline create-then-archive on a new login3 -> both queue and replay on reconnect!
        try await harness.container.trashCipher(accountID: account.id, cipherID: login2.id)
        let login3 = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Offline Created Then Archived",
                login: PlaintextLogin(username: "u3", password: "p3")
            )
        )
        try await harness.container.archiveCipher(accountID: account.id, cipherID: login3.id)

        let queued = try await harness.container.pendingOutbox(accountID: account.id)
        #expect(queued.contains { $0.entityID == login2.id && $0.opType == .trash })
        #expect(queued.contains { $0.entityID == login3.id && $0.opType == .create })
        #expect(queued.contains { $0.entityID == login3.id && $0.opType == .archive })

        // Reconnect and sync -> topological flush replays create -> remap ID -> archive & trash!
        try await harness.advancePastRetries()
        harness.server.setOffline(false)
        let outcome = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        #expect(outcome.flushedOutboxOperations >= 3)
        #expect((try await harness.container.pendingOutbox(accountID: account.id)).isEmpty)

        let serverCiphers = harness.server.ciphers(forEmail: "outbox-lifecycle@example.com")
        let serverLogin2 = try #require(serverCiphers.first { $0.id == remote2 })
        #expect(serverLogin2.deletedDate != nil)

        let resolvedLogin3ID = try await harness.database.resolveCipherID(login3.id, accountID: account.id)
        let serverLogin3 = try #require(serverCiphers.first { $0.id == resolvedLogin3ID })
        #expect(serverLogin3.archivedDate != nil)
    }

    @Test("Offline text Send create, update, removePassword, and delete coalesce and replay cleanly on reconnect")
    func offlineSendMutationsCoalesceAndReplay() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let account = try await signInAccount(
            in: harness,
            email: "outbox-send@example.com",
            password: "OutboxSendPassword!2026"
        )

        // Cancellation is safe only after the transport proves non-delivery.
        let engine = try await harness.container.syncEngine(for: account.id)
        harness.server.setOffline(true)
        let tempSend = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Temp Offline Send",
                text: "Secret text",
                deletionDate: Date().addingTimeInterval(3600)
            ),
            fileURL: nil
        )
        let listedOffline = try await harness.container.listSends(accountID: account.id)
        #expect(listedOffline.map(\.id).contains(tempSend.id))

        try await harness.container.deleteSend(accountID: account.id, sendID: tempSend.id)
        try await engine.runExclusiveWithSync(accountID: account.id) {}
        #expect((try await harness.container.pendingOutbox(accountID: account.id)).isEmpty)

        // Create a real offline text Send with password, update it offline, then reconnect and sync!
        let persistedOffline = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Offline Send v1",
                text: "Hello v1",
                deletionDate: Date().addingTimeInterval(7200),
                password: "SendPass!1"
            ),
            fileURL: nil
        )
        _ = try await harness.container.updateSend(
            accountID: account.id,
            sendID: persistedOffline.id,
            draft: SendDraftInput(
                type: .text,
                name: "Offline Send v2",
                text: "Hello v2",
                deletionDate: Date().addingTimeInterval(7200),
                password: "SendPass!1"
            )
        )
        // A bounded save can return with the POST still claimed. Wait for
        // definite non-delivery before checking the single unposted draft.
        try await engine.runExclusiveWithSync(accountID: account.id) {}
        let sendOutbox = try await harness.container.pendingOutbox(accountID: account.id)
        #expect(sendOutbox.count == 1)
        #expect(sendOutbox[0].entityType == .send)
        #expect(sendOutbox[0].opType == .create)

        // Reconnect and sync -> flushes createTextSend to MockBitwardenServer!
        try await harness.advancePastRetries()
        harness.server.setOffline(false)
        let syncOutcome = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        #expect(syncOutcome.flushedOutboxOperations == 1)
        #expect((try await harness.container.pendingOutbox(accountID: account.id)).isEmpty)

        let serverSends = try await harness.container.listSends(accountID: account.id)
        #expect(serverSends.count == 1)
        #expect(serverSends[0].name == "Offline Send v2")
        #expect(serverSends[0].text == "Hello v2")
        #expect(serverSends[0].hasPassword == true)

        // Go offline again -> removeSendPassword -> reconnect & replay!
        harness.server.setOffline(true)
        let noPassLocal = try await harness.container.removeSendPassword(
            accountID: account.id,
            sendID: serverSends[0].id
        )
        #expect(noPassLocal.hasPassword == false)
        let removePassOutbox = try await harness.container.pendingOutbox(accountID: account.id)
        #expect(removePassOutbox.count == 1)
        #expect(removePassOutbox[0].opType == .removePassword)

        try await harness.advancePastRetries()
        harness.server.setOffline(false)
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        #expect((try await harness.container.pendingOutbox(accountID: account.id)).isEmpty)
        let afterRemove = try await harness.container.listSends(accountID: account.id)
        #expect(afterRemove.first?.hasPassword == false)
    }

    @Test("OutboxStore coalesces duplicate updateCollections and retains orthogonal update + lifecycle commands")
    func outboxStoreCollectionsAndOrthogonalCommandCoalescing() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("Phase4-OutboxStore-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("outbox.sqlite"),
            passphrase: Data(repeating: 0x44, count: 32),
            mode: .readWrite
        )
        try await db.upsertAccount(AccountRow(id: "acct-1", email: "o@example.com", serverURL: "https://vault.example"))

        // Enqueue two consecutive updateCollections -> keeps only the latest!
        try await db.enqueueAndCoalesceOutbox(OutboxDraft(
            accountID: "acct-1",
            opType: .updateCollections,
            entityType: .cipher,
            entityID: "cipher-1",
            payloadJSON: try OutboxCollectionsPayload(collectionIDs: ["col-1"]).encodedJSON()
        ))
        try await db.enqueueAndCoalesceOutbox(OutboxDraft(
            accountID: "acct-1",
            opType: .updateCollections,
            entityType: .cipher,
            entityID: "cipher-1",
            payloadJSON: try OutboxCollectionsPayload(collectionIDs: ["col-1", "col-2"]).encodedJSON()
        ))

        let rows = try await db.outbox(accountID: "acct-1")
        #expect(rows.count == 1)
        #expect(rows[0].opType == .updateCollections)
        #expect(try OutboxCollectionsPayload.decode(from: rows[0].payloadJSON).collectionIDs == ["col-1", "col-2"])

        // Permanent delete collapses prior updateCollections into a single delete.
        try await db.enqueueAndCoalesceOutbox(OutboxDraft(
            accountID: "acct-1",
            opType: .delete,
            entityType: .cipher,
            entityID: "cipher-1",
            payloadJSON: "{}"
        ))
        let afterDelete = try await db.outbox(accountID: "acct-1")
        #expect(afterDelete.count == 1)
        #expect(afterDelete[0].opType == .delete)
    }
}
