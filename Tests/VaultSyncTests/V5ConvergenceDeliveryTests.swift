import Foundation
import os
import Testing
import VaultAutoFillEngine
import VaultPrimitives
@testable import VaultCore

@Suite("V5Convergence: serial delivery admission and isolation")
struct V5ConvergenceDeliveryTests {
    private final class MutableClock: @unchecked Sendable {
        private let state: OSAllocatedUnfairLock<Date>

        init(_ initial: Date) {
            self.state = OSAllocatedUnfairLock(initialState: initial)
        }

        func now() -> Date {
            state.withLock { $0 }
        }

        func set(_ date: Date) {
            state.withLock { $0 = date }
        }
    }

    private func makeManagedEngine(
        database: VaultDatabase,
        api: FakeVaultSyncAPI,
        keyring: VaultKeyring,
        accountID: String,
        lease: AccountSessionLease,
        protectedUserKey: EncString,
        clock: MutableClock
    ) async throws -> SyncEngine {
        try await database.upsertAccount(
            AccountRow(id: accountID, email: "fixture@example.test", encUserKey: protectedUserKey.stringValue)
        )
        try await database.upsertSession(AccountSessionRow(accountID: accountID, sessionID: lease.sessionID))
        try await database.activateWriter(lease)
        return SyncEngine(
            api: api,
            database: database,
            keyring: keyring,
            managedProjections: true,
            boundSubject: accountID,
            now: { clock.now() }
        )
    }

    @Test("R10: future retry does not dispatch before deadline across normal sync, manual refresh, fast delivery, clock jump, and restart")
    func r10FutureRetryDoesNotDispatchBeforeDeadlineAndAcrossRestart() async throws {
        let h = try await SyncTestHarness()
        do {
            let t0 = Date(timeIntervalSince1970: 1_767_225_600)
            let clock = MutableClock(t0)
            let id = h.accountID
            let engine = try await makeManagedEngine(
                database: h.database,
                api: h.api,
                keyring: h.keyring,
                accountID: id,
                lease: h.lease,
                protectedUserKey: h.protectedUserKey,
                clock: clock
            )
            let profile = ProfileResponse(id: id, email: "fixture@example.test", key: h.protectedUserKey)
            let deferred = try await h.makeEncryptedLoginCipher(id: "c-deferred", name: "deferred", revisionDate: t0)
            let due = try await h.makeEncryptedLoginCipher(id: "c-due", name: "due", revisionDate: t0)
            await h.api.setSyncHandler { _, _, _ in SyncResponse(profile: profile, ciphers: [deferred, due]) }
            for target in [deferred, due] {
                _ = try await h.database.enqueueOutbox(
                    OutboxDraft(accountID: id, opType: .delete, entityType: .cipher, entityID: target.id,
                                payloadJSON: "{}", lastKnownRevisionDate: BitwardenJSON.formatISO8601Date(t0))
                )
            }

            let initialRows = try await h.database.outbox(accountID: id)
            let deferredRow = try #require(initialRows.first { $0.entityID == "c-deferred" })
            let firstAttempt = try #require(
                try await h.database.beginAttempt(deferredRow, permit: .session(h.lease), now: t0)
            )
            try await h.database.deferAttempt(firstAttempt, now: t0, ambiguous: false)

            let beforeSync = try await h.database.pendingChangeSummaries(accountID: id)
            let deferredBefore = try #require(beforeSync.first { $0.entityID == "c-deferred" })
            let deadline = try #require(deferredBefore.retryAt)
            #expect(deferredBefore.status == .retryScheduled)
            #expect(deferredBefore.attemptCount == 1)
            #expect(deadline > t0)

            // 1. Normal sync dispatches ONLY the due command; deferred row remains untouched.
            await h.api.resetCalls()
            let firstOutcome = try await engine.syncIfNeeded(accountID: id, lease: h.lease, forceFullSync: false)
            #expect(firstOutcome.flushedOutboxOperations == 1)
            let firstDeletes = await h.api.calls.compactMap { call -> String? in
                if case .deleteCipher(let cipherID, _) = call { return cipherID }
                return nil
            }
            #expect(firstDeletes == ["c-due"])

            let afterFirst = try await h.database.pendingChangeSummaries(accountID: id)
            try #require(afterFirst.count == 1)
            #expect(afterFirst[0].entityID == "c-deferred")
            #expect(afterFirst[0].status == .retryScheduled)
            #expect(afterFirst[0].attemptCount == 1)
            #expect(afterFirst[0].retryAt == deadline)

            // 2. Manual full refresh just before the deadline does NOT waive backoff.
            clock.set(deadline.addingTimeInterval(-0.001))
            await h.api.resetCalls()
            let beforeBoundaryOutcome = try await engine.syncIfNeeded(accountID: id, lease: h.lease, forceFullSync: true)
            #expect(beforeBoundaryOutcome.flushedOutboxOperations == 0)
            let beforeBoundaryDeletes = await h.api.calls.compactMap { call -> String? in
                if case .deleteCipher(let cipherID, _) = call { return cipherID }
                return nil
            }
            #expect(beforeBoundaryDeletes.isEmpty)
            let afterManual = try await h.database.pendingChangeSummaries(accountID: id)
            try #require(afterManual.count == 1)
            #expect(afterManual[0].attemptCount == 1)
            #expect(afterManual[0].retryAt == deadline)

            // 3. Backwards clock jump never grants permission to retry early.
            clock.set(t0.addingTimeInterval(-60))
            await h.api.resetCalls()
            _ = try await engine.syncIfNeeded(accountID: id, lease: h.lease, forceFullSync: false)
            let backwardDeletes = await h.api.calls.compactMap { call -> String? in
                if case .deleteCipher(let cipherID, _) = call { return cipherID }
                return nil
            }
            #expect(backwardDeletes.isEmpty)

            // 4. Local fast delivery trigger respects the persisted deadline.
            clock.set(deadline.addingTimeInterval(-0.5))
            await h.api.resetCalls()
            try await engine.deliverSinglePendingCommand(
                accountID: id, lease: h.lease, kind: .cipher, entityID: "c-deferred"
            )
            let fastDeletes = await h.api.calls.compactMap { call -> String? in
                if case .deleteCipher(let cipherID, _) = call { return cipherID }
                return nil
            }
            #expect(fastDeletes.isEmpty)
            let afterFast = try await h.database.pendingChangeSummaries(accountID: id)
            try #require(afterFast.count == 1)
            #expect(afterFast[0].attemptCount == 1)
            #expect(afterFast[0].retryAt == deadline)

            // 5. Persisted restart preserves the deadline and still blocks early dispatch.
            let dbURL = h.tempDir.appendingPathComponent("vault.sqlite")
            try await h.database.suspendAndClose()
            let reopened = try VaultDatabase(
                databaseURL: dbURL,
                passphrase: Data(repeating: 0x5A, count: 32),
                mode: .readWrite
            )
            do {
                let restartedLease = AccountSessionLease(accountID: id, sessionID: h.lease.sessionID, generation: 2)
                try await reopened.activateWriter(restartedLease)
                let restartedEngine = SyncEngine(
                    api: h.api,
                    database: reopened,
                    keyring: h.keyring,
                    managedProjections: true,
                    boundSubject: id,
                    now: { clock.now() }
                )

                clock.set(deadline.addingTimeInterval(-0.001))
                await h.api.resetCalls()
                _ = try await restartedEngine.syncIfNeeded(accountID: id, lease: restartedLease, forceFullSync: false)
                let restartEarlyDeletes = await h.api.calls.compactMap { call -> String? in
                    if case .deleteCipher(let cipherID, _) = call { return cipherID }
                    return nil
                }
                #expect(restartEarlyDeletes.isEmpty)
                let afterRestartEarly = try await reopened.pendingChangeSummaries(accountID: id)
                try #require(afterRestartEarly.count == 1)
                #expect(afterRestartEarly[0].attemptCount == 1)
                #expect(afterRestartEarly[0].retryAt == deadline)

                // 6. Exact deadline boundary (`now == next_attempt_at`) dispatches and clears the row.
                clock.set(deadline)
                await h.api.resetCalls()
                let dueOutcome = try await restartedEngine.syncIfNeeded(accountID: id, lease: restartedLease, forceFullSync: false)
                #expect(dueOutcome.flushedOutboxOperations == 1)
                let dueDeletes = await h.api.calls.compactMap { call -> String? in
                    if case .deleteCipher(let cipherID, _) = call { return cipherID }
                    return nil
                }
                #expect(dueDeletes == ["c-deferred"])
                #expect(try await reopened.outbox(accountID: id).isEmpty)
            } catch {
                try? await reopened.suspendAndClose()
                throw error
            }
            try await reopened.suspendAndClose()
        } catch {
            await h.cleanup()
            throw error
        }
        await h.cleanup()
    }

    @Test("Same-entity FIFO and parent folder dependencies skip without creating attempts while independent work proceeds")
    func sameEntityFIFOAndFolderDependencies() async throws {
        let h = try await SyncTestHarness()
        do {
            let t0 = Date(timeIntervalSince1970: 1_767_225_600)
            let clock = MutableClock(t0)
            let id = h.accountID
            let engine = try await makeManagedEngine(
                database: h.database,
                api: h.api,
                keyring: h.keyring,
                accountID: id,
                lease: h.lease,
                protectedUserKey: h.protectedUserKey,
                clock: clock
            )
            let nowStr = BitwardenJSON.formatISO8601Date(t0)
            let encFolder = try SymmetricCrypto.encrypt("Offline Folder", using: h.userKey)
            let encCipher = try SymmetricCrypto.encrypt("Dependent Item", using: h.userKey)
            let encEdit = try SymmetricCrypto.encrypt("Edited Item", using: h.userKey)

            let localFolderID = "local-folder-dep"
            let serverFolderID = "srv-folder-dep"
            try await h.database.upsertFolders([
                FolderRow(id: localFolderID, accountID: id, encName: encFolder.stringValue, revisionDate: nowStr)
            ])
            try await h.database.upsertCiphers([
                CipherRow(
                    id: "local-cipher-dep", accountID: id, type: CipherType.login.rawValue,
                    folderID: localFolderID, revisionDate: nowStr, creationDate: nowStr,
                    encName: encCipher.stringValue, encBlob: "{}"
                ),
                CipherRow(
                    id: "c-chain", accountID: id, type: CipherType.login.rawValue,
                    revisionDate: nowStr, creationDate: nowStr,
                    encName: encEdit.stringValue, encBlob: "{}"
                ),
            ])

            // Deferred folder create + due dependent cipher create.
            let folderRowID = try await h.database.enqueueOutbox(
                OutboxDraft(
                    accountID: id, opType: .create, entityType: .folder, entityID: localFolderID,
                    payloadJSON: try OutboxFolderPayload(name: encFolder).encodedJSON()
                )
            )
            let depCipherPayload = OutboxCipherPayload(
                type: .login, name: encCipher, folderId: localFolderID, payload: CipherPayload()
            )
            _ = try await h.database.enqueueOutbox(
                OutboxDraft(
                    accountID: id, opType: .create, entityType: .cipher, entityID: "local-cipher-dep",
                    payloadJSON: try depCipherPayload.encodedJSON()
                ),
                folderID: localFolderID
            )

            // Same-entity FIFO chain: deferred update followed by due delete on `c-chain`.
            let chainUpdatePayload = OutboxCipherPayload(
                type: .login, name: encEdit, payload: CipherPayload()
            )
            let chainUpdateID = try await h.database.enqueueOutbox(
                OutboxDraft(
                    accountID: id, opType: .update, entityType: .cipher, entityID: "c-chain",
                    payloadJSON: try chainUpdatePayload.encodedJSON(), lastKnownRevisionDate: nowStr
                )
            )
            _ = try await h.database.enqueueOutbox(
                OutboxDraft(accountID: id, opType: .delete, entityType: .cipher, entityID: "c-chain", payloadJSON: "{}")
            )

            // Independent due delete.
            _ = try await h.database.enqueueOutbox(
                OutboxDraft(accountID: id, opType: .delete, entityType: .cipher, entityID: "c-indep", payloadJSON: "{}")
            )

            let rows = try await h.database.outbox(accountID: id)
            let folderRow = try #require(rows.first { $0.id == folderRowID })
            let chainUpdateRow = try #require(rows.first { $0.id == chainUpdateID })

            let folderAttempt = try #require(
                try await h.database.beginAttempt(folderRow, permit: .session(h.lease), now: t0)
            )
            let folderDeadline = try #require(try await h.database.deferAttempt(folderAttempt, now: t0, ambiguous: false))
            let chainAttempt = try #require(
                try await h.database.beginAttempt(chainUpdateRow, permit: .session(h.lease), now: t0)
            )
            let chainDeadline = try #require(try await h.database.deferAttempt(chainAttempt, now: t0, ambiguous: false))

            let order = OSAllocatedUnfairLock<[String]>(initialState: [])
            let receivedCipherFolder = OSAllocatedUnfairLock<String?>(initialState: nil)

            await h.api.setCreateFolderHandler { req, _, _ in
                order.withLock { $0.append("folder.create") }
                return FolderResponse(id: serverFolderID, name: req.name, revisionDate: t0.addingTimeInterval(10))
            }
            await h.api.setCreateCipherHandler { req, _, _ in
                order.withLock { $0.append("cipher.create") }
                receivedCipherFolder.withLock { $0 = req.folderId }
                return CipherResponse(
                    id: "srv-cipher-dep", folderId: req.folderId, type: req.type, name: req.name,
                    revisionDate: t0.addingTimeInterval(11), creationDate: t0.addingTimeInterval(11)
                )
            }
            await h.api.setUpdateCipherHandler { cipherID, req, _, _ in
                order.withLock { $0.append("cipher.update:\(cipherID)") }
                return CipherResponse(
                    id: cipherID, folderId: req.folderId, type: req.type, name: req.name,
                    revisionDate: t0.addingTimeInterval(12), creationDate: t0
                )
            }
            await h.api.setDeleteCipherHandler { cipherID, _, _ in
                order.withLock { $0.append("cipher.delete:\(cipherID)") }
            }

            // Before deadline: ONLY `c-indep` dispatches; skipped dependents have 0 attempts.
            let firstReport = try await engine.deliverOutbox(accountID: id, lease: h.lease, publishIdentities: false)
            #expect(firstReport.flushedCount == 1)
            #expect(!firstReport.interrupted)
            #expect(order.withLock { $0 } == ["cipher.delete:c-indep"])

            let summaries = try await h.database.pendingChangeSummaries(accountID: id)
            let depCipherSummary = try #require(summaries.first { $0.entityID == "local-cipher-dep" })
            #expect(depCipherSummary.attemptCount == 0)
            #expect(depCipherSummary.status == .queued)
            #expect(depCipherSummary.retryAt == nil)

            let chainDeleteSummary = try #require(summaries.first { $0.entityID == "c-chain" && $0.opType == .delete })
            #expect(chainDeleteSummary.attemptCount == 0)
            #expect(chainDeleteSummary.status == .queued)
            #expect(chainDeleteSummary.retryAt == nil)

            // At deadline: prerequisites run before dependents with mapped server folder ID.
            clock.set(max(folderDeadline, chainDeadline))
            order.withLock { $0.removeAll() }
            let secondReport = try await engine.deliverOutbox(accountID: id, lease: h.lease, publishIdentities: false)
            #expect(secondReport.flushedCount == 4)
            #expect(!secondReport.interrupted)
            #expect(receivedCipherFolder.withLock { $0 } == serverFolderID)
            let recorded = order.withLock { $0 }
            let folderIndex = try #require(recorded.firstIndex(of: "folder.create"))
            let cipherCreateIndex = try #require(recorded.firstIndex(of: "cipher.create"))
            let updateIndex = try #require(recorded.firstIndex(of: "cipher.update:c-chain"))
            let deleteIndex = try #require(recorded.firstIndex(of: "cipher.delete:c-chain"))
            #expect(folderIndex < cipherCreateIndex)
            #expect(updateIndex < deleteIndex)
            #expect(try await h.database.outbox(accountID: id).isEmpty)
        } catch {
            await h.cleanup()
            throw error
        }
        await h.cleanup()
    }

    @Test("Per-command server failure isolates only that entity and preserves partial delivery counts")
    func perCommandFailureIsolatesEntityAndPreservesPartialCount() async throws {
        let h = try await SyncTestHarness()
        do {
            let t0 = Date(timeIntervalSince1970: 1_767_225_600)
            let clock = MutableClock(t0)
            let id = h.accountID
            let engine = try await makeManagedEngine(
                database: h.database,
                api: h.api,
                keyring: h.keyring,
                accountID: id,
                lease: h.lease,
                protectedUserKey: h.protectedUserKey,
                clock: clock
            )

            _ = try await h.database.enqueueOutbox(
                OutboxDraft(accountID: id, opType: .delete, entityType: .cipher, entityID: "c-fail-500", payloadJSON: "{}")
            )
            _ = try await h.database.enqueueOutbox(
                OutboxDraft(accountID: id, opType: .delete, entityType: .cipher, entityID: "c-ok", payloadJSON: "{}")
            )

            await h.api.setDeleteCipherHandler { cipherID, _, _ in
                if cipherID == "c-fail-500" {
                    throw NetworkingError.httpStatus(500, message: "Server error", retryAfter: nil)
                }
            }

            let report = try await DeliveryBackoffPolicy.$jitterFraction.withValue(0) {
                try await engine.deliverOutbox(accountID: id, lease: h.lease, publishIdentities: false)
            }
            #expect(report.flushedCount == 1)
            #expect(report.interrupted)
            #expect(report.firstError != nil)

            let deletes = await h.api.calls.compactMap { call -> String? in
                if case .deleteCipher(let cipherID, _) = call { return cipherID }
                return nil
            }
            #expect(deletes == ["c-fail-500", "c-ok"])

            let remaining = try await h.database.pendingChangeSummaries(accountID: id)
            try #require(remaining.count == 1)
            #expect(remaining[0].entityID == "c-fail-500")
            #expect(remaining[0].issue == .deleteConflict)
            #expect(remaining[0].status == .conflict)
            #expect(remaining[0].retryAt == nil)
            #expect(try await h.database.deliveryWakeupPlan(accountID: id, now: t0) == .idle)
        } catch {
            await h.cleanup()
            throw error
        }
        await h.cleanup()
    }

    @Test("HTTP 429 respects server Retry-After and stops admitting remaining commands in the round")
    func rateLimitStopsRoundAndRespectsRetryAfter() async throws {
        let h = try await SyncTestHarness()
        do {
            let t0 = Date(timeIntervalSince1970: 1_767_225_600)
            let clock = MutableClock(t0)
            let id = h.accountID
            let engine = try await makeManagedEngine(
                database: h.database,
                api: h.api,
                keyring: h.keyring,
                accountID: id,
                lease: h.lease,
                protectedUserKey: h.protectedUserKey,
                clock: clock
            )

            _ = try await h.database.enqueueOutbox(
                OutboxDraft(accountID: id, opType: .delete, entityType: .cipher, entityID: "c-rate-limited", payloadJSON: "{}")
            )
            _ = try await h.database.enqueueOutbox(
                OutboxDraft(accountID: id, opType: .delete, entityType: .cipher, entityID: "c-later", payloadJSON: "{}")
            )

            let shouldRateLimit = OSAllocatedUnfairLock<Bool>(initialState: true)
            await h.api.setDeleteCipherHandler { cipherID, _, _ in
                if cipherID == "c-rate-limited", shouldRateLimit.withLock({ $0 }) {
                    throw NetworkingError.httpStatus(429, message: "Too Many Requests", retryAfter: 45)
                }
            }

            let report = try await DeliveryBackoffPolicy.$jitterFraction.withValue(0) {
                try await engine.deliverOutbox(accountID: id, lease: h.lease, publishIdentities: false)
            }
            #expect(report.flushedCount == 0)
            #expect(report.interrupted)
            #expect(report.earliestRetryAt == t0.addingTimeInterval(45))

            // Only the first command was attempted; the second was not admitted after 429.
            let firstDeletes = await h.api.calls.compactMap { call -> String? in
                if case .deleteCipher(let cipherID, _) = call { return cipherID }
                return nil
            }
            #expect(firstDeletes == ["c-rate-limited"])

            let summaries = try await h.database.pendingChangeSummaries(accountID: id)
            let limited = try #require(summaries.first { $0.entityID == "c-rate-limited" })
            let unattempted = try #require(summaries.first { $0.entityID == "c-later" })
            #expect(limited.issue == nil)
            #expect(limited.status == .retryScheduled)
            #expect(limited.attemptCount == 1)
            #expect(limited.retryAt == t0.addingTimeInterval(45))
            #expect(unattempted.attemptCount == 0)
            #expect(unattempted.retryAt == nil)

            // Just before Retry-After: `c-rate-limited` is still blocked; `c-later` can now deliver.
            shouldRateLimit.withLock { $0 = false }
            clock.set(t0.addingTimeInterval(44.9))
            await h.api.resetCalls()
            let secondReport = try await engine.deliverOutbox(accountID: id, lease: h.lease, publishIdentities: false)
            #expect(secondReport.flushedCount == 1)
            #expect(!secondReport.interrupted)
            let secondDeletes = await h.api.calls.compactMap { call -> String? in
                if case .deleteCipher(let cipherID, _) = call { return cipherID }
                return nil
            }
            #expect(secondDeletes == ["c-later"])

            // At Retry-After boundary: `c-rate-limited` dispatches and clears.
            clock.set(t0.addingTimeInterval(45))
            await h.api.resetCalls()
            let thirdReport = try await engine.deliverOutbox(accountID: id, lease: h.lease, publishIdentities: false)
            #expect(thirdReport.flushedCount == 1)
            #expect(!thirdReport.interrupted)
            #expect(try await h.database.outbox(accountID: id).isEmpty)
        } catch {
            await h.cleanup()
            throw error
        }
        await h.cleanup()
    }

    @Test("Fenced writer cannot defer failed attempt or reconcile unconfirmed Send creates; incomplete Sends listing does not reconcile")
    func fencedWriterAndIncompleteSendReconciliationGuard() async throws {
        let h = try await SyncTestHarness()
        do {
            let t0 = Date(timeIntervalSince1970: 1_767_225_600)
            let clock = MutableClock(t0)
            let id = h.accountID
            let db = h.database
            let engine = try await makeManagedEngine(
                database: db,
                api: h.api,
                keyring: h.keyring,
                accountID: id,
                lease: h.lease,
                protectedUserKey: h.protectedUserKey,
                clock: clock
            )

            // 1. Fence writer mid-flight before returning HTTP 500: retired writer must NOT park issue.
            _ = try await db.enqueueOutbox(
                OutboxDraft(accountID: id, opType: .delete, entityType: .cipher, entityID: "c-fenced", payloadJSON: "{}")
            )
            await h.api.setDeleteCipherHandler { _, _, _ in
                await db.fenceWriter(accountID: id)
                throw NetworkingError.httpStatus(500, message: "Boom", retryAfter: nil)
            }
            await #expect(throws: VaultCoreError.locked) {
                _ = try await engine.deliverOutbox(accountID: id, lease: h.lease, publishIdentities: false)
            }
            let fencedRow = try #require(try await db.outbox(accountID: id).first)
            #expect(fencedRow.issue == nil)

            // 2. Re-activate fresh writer (which recovers the retired attempt) and clear cipher row.
            let nextLease = AccountSessionLease(accountID: id, sessionID: h.lease.sessionID, generation: 2)
            try await db.activateWriter(nextLease)
            try await db.clearOutbox(id: fencedRow.id, accountID: id)

            // 3. Stage an unconfirmed Send create; omitted `sends` key in SyncResponse must NOT reconcile.
            let encKey = try SymmetricCrypto.encrypt("send-key", using: h.userKey)
            let encName = try SymmetricCrypto.encrypt("Send Name", using: h.userKey)
            let encText = try SymmetricCrypto.encrypt("Secret text", using: h.userKey)
            let sendReq = SendRequest(
                type: .text,
                key: encKey,
                name: encName,
                notes: nil,
                text: SendTextModel(text: encText, hidden: false),
                file: nil,
                password: nil,
                maxAccessCount: nil,
                expirationDate: nil,
                deletionDate: t0.addingTimeInterval(3600),
                hideEmail: false,
                disabled: false
            )
            let optimisticSend = SendResponse(
                id: "local-send-guard",
                accessId: "",
                type: .text,
                key: encKey,
                name: encName,
                notes: nil,
                text: sendReq.text,
                file: nil,
                password: nil,
                maxAccessCount: nil,
                accessCount: 0,
                disabled: false,
                hideEmail: false,
                revisionDate: t0,
                expirationDate: nil,
                deletionDate: sendReq.deletionDate
            )
            _ = try await db.stageSendCreate(
                accountID: id,
                draft: OutboxDraft(
                    accountID: id,
                    opType: .create,
                    entityType: .send,
                    entityID: "local-send-guard",
                    payloadJSON: try OutboxSendPayload(request: sendReq).encodedJSON(),
                    issue: .unconfirmedCreate
                ),
                optimisticSend: optimisticSend
            )

            let missingSendsBody: [String: Any] = [
                "profile": ["id": id, "email": "fixture@example.test", "key": h.protectedUserKey.stringValue, "organizations": []] as [String: Any],
                "ciphers": [],
                "folders": [],
                "collections": []
            ]
            let missingSendsResponse = try BitwardenJSON.decoder().decode(
                SyncResponse.self,
                from: JSONSerialization.data(withJSONObject: missingSendsBody)
            )
            #expect(!missingSendsResponse.hasCompleteSends)
            await h.api.setSyncHandler { _, _, _ in missingSendsResponse }
            let missingReport = try await engine.deliverOutbox(accountID: id, lease: nextLease, publishIdentities: false)
            #expect(missingReport.flushedCount == 0)
            #expect((try await db.outbox(accountID: id)).first?.issue == .unconfirmedCreate)

            // 4. Complete Send listing, but writer is fenced before DB reconcile commit -> throws `.locked`, leaves row parked.
            let matchingEcho = SendResponse(
                id: "srv-send-guard",
                accessId: "acc-guard",
                type: .text,
                key: encKey,
                name: encName,
                notes: nil,
                text: sendReq.text,
                file: nil,
                password: nil,
                maxAccessCount: nil,
                accessCount: 0,
                disabled: false,
                hideEmail: false,
                revisionDate: t0.addingTimeInterval(5),
                expirationDate: nil,
                deletionDate: sendReq.deletionDate
            )
            let profile = ProfileResponse(id: id, email: "fixture@example.test", key: h.protectedUserKey)
            await h.api.setSyncHandler { _, _, _ in
                await db.fenceWriter(accountID: id)
                return SyncResponse(profile: profile, sends: [matchingEcho])
            }
            await #expect(throws: VaultCoreError.locked) {
                _ = try await engine.deliverOutbox(accountID: id, lease: nextLease, publishIdentities: false)
            }
            #expect((try await db.outbox(accountID: id)).first?.issue == .unconfirmedCreate)
        } catch {
            await h.cleanup()
            throw error
        }
        await h.cleanup()
    }
}
