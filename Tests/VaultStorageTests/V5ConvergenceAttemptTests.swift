import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("V5Convergence: atomic claim and wakeup planning")
struct V5ConvergenceAttemptTests {
    @Test("claimAttempt enforces deadline boundaries, backwards clock jumps, competing claimers, and restart persistence")
    func claimAttemptDeadlineBoundariesAndRestart() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let url = dir.appendingPathComponent("claim.sqlite")
        let key = TestDBFactory.makePassphrase()
        let id = "acct-1"
        let t0 = Date(timeIntervalSince1970: 1_767_225_600)

        let db = try VaultDatabase(databaseURL: url, passphrase: key)
        try await db.upsertAccount(TestDBFactory.makeAccount(id: id))
        let lease = AccountSessionLease(accountID: id, generation: 1)
        try await db.upsertSession(AccountSessionRow(accountID: id, sessionID: lease.sessionID))
        try await db.activateWriter(lease)
        let permit = SyncWritePermit.session(lease)

        _ = try await db.enqueueOutbox(
            OutboxDraft(accountID: id, opType: .delete, entityType: .cipher, entityID: "c-1", payloadJSON: "{}")
        )
        let row = try #require(try await db.outbox(accountID: id).first)

        // Wrong-account permit is rejected even if another account has an active writer.
        let otherID = "acct-other"
        try await db.upsertAccount(TestDBFactory.makeAccount(id: otherID))
        let otherLease = AccountSessionLease(accountID: otherID, generation: 1)
        try await db.upsertSession(AccountSessionRow(accountID: otherID, sessionID: otherLease.sessionID))
        try await db.activateWriter(otherLease)
        await #expect(throws: VaultCoreError.locked) {
            _ = try await db.claimAttempt(row, permit: .session(otherLease), now: t0)
        }

        // Initial claim succeeds (attempt_count = 1). Competing claimer sees `.alreadyInFlight`.
        let firstClaim = try await db.claimAttempt(row, permit: permit, now: t0)
        guard case .claimed(let firstAttempt) = firstClaim else {
            Issue.record("Expected initial claim to succeed")
            return
        }
        let competing = try await db.claimAttempt(row, permit: permit, now: t0)
        guard case .skipped(.alreadyInFlight) = competing else {
            Issue.record("Expected competing claim to skip with .alreadyInFlight")
            return
        }

        // Defer with server Retry-After longer than 3600s -> persisted absolute deadline is NOT clamped down.
        let longServerDelay: TimeInterval = 5400
        let deadline = try #require(
            try await db.deferAttempt(firstAttempt, now: t0, ambiguous: false, minimumDelay: longServerDelay, jitterFraction: 0)
        )
        #expect(deadline == t0.addingTimeInterval(longServerDelay))

        // Just before boundary and backwards clock jump both skip without incrementing attemptCount.
        if case .skipped(.retryNotDue(let reported)) = try await db.claimAttempt(
            row, permit: permit, now: deadline.addingTimeInterval(-0.001)
        ) {
            #expect(reported == deadline)
        } else {
            Issue.record("Expected .retryNotDue just before deadline")
        }
        if case .skipped(.retryNotDue) = try await db.claimAttempt(
            row, permit: permit, now: t0.addingTimeInterval(-120)
        ) {
        } else {
            Issue.record("Expected .retryNotDue on backwards clock jump")
        }
        let summaryBeforeRestart = try #require(try await db.pendingChangeSummaries(accountID: id).first)
        #expect(summaryBeforeRestart.attemptCount == 1)
        #expect(summaryBeforeRestart.retryAt == deadline)

        // Persisted restart retains exact deadline and attempt count.
        try await db.suspendAndClose()
        let reopened = try VaultDatabase(databaseURL: url, passphrase: key)
        defer { Task { try? await reopened.suspendAndClose() } }
        let nextLease = AccountSessionLease(accountID: id, sessionID: lease.sessionID, generation: 2)
        try await reopened.activateWriter(nextLease)
        let nextPermit = SyncWritePermit.session(nextLease)

        if case .skipped(.retryNotDue(let persistedDeadline)) = try await reopened.claimAttempt(
            row, permit: nextPermit, now: deadline.addingTimeInterval(-0.001)
        ) {
            #expect(persistedDeadline == deadline)
        } else {
            Issue.record("Expected .retryNotDue after restart before deadline")
        }

        // Exact boundary claims and increments attemptCount to 2.
        let atBoundary = try await reopened.claimAttempt(row, permit: nextPermit, now: deadline)
        guard case .claimed = atBoundary else {
            Issue.record("Expected claim at exact deadline boundary to succeed")
            return
        }
        let afterClaim = try #require(try await reopened.pendingChangeSummaries(accountID: id).first)
        #expect(afterClaim.attemptCount == 2)
        #expect(afterClaim.status == .inFlight)
        #expect(afterClaim.retryAt == nil)
    }

    @Test("claimAttempt skips predecessor and pending parent folder without creating attempts")
    func claimAttemptDependencySkips() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("deps.sqlite"), passphrase: TestDBFactory.makePassphrase())
        defer { Task { try? await db.suspendAndClose() } }

        let id = "acct-1"
        let t0 = Date(timeIntervalSince1970: 1_767_225_600)
        try await db.upsertAccount(TestDBFactory.makeAccount(id: id))
        let permit = SyncWritePermit.isolatedStore(id)

        // Same-entity FIFO chain.
        let firstID = try await db.enqueueOutbox(
            OutboxDraft(accountID: id, opType: .update, entityType: .cipher, entityID: "e-1", payloadJSON: "{}")
        )
        let secondID = try await db.enqueueOutbox(
            OutboxDraft(accountID: id, opType: .delete, entityType: .cipher, entityID: "e-1", payloadJSON: "{}")
        )
        // Pending folder create + dependent cipher create.
        let folderCreateID = try await db.enqueueOutbox(
            OutboxDraft(accountID: id, opType: .create, entityType: .folder, entityID: "f-local", payloadJSON: "{}")
        )
        let depCipherID = try await db.enqueueOutbox(
            OutboxDraft(accountID: id, opType: .create, entityType: .cipher, entityID: "c-local", payloadJSON: "{}"),
            folderID: "f-local"
        )

        let rows = try await db.outbox(accountID: id)
        let secondRow = try #require(rows.first { $0.id == secondID })
        let depCipherRow = try #require(rows.first { $0.id == depCipherID })

        if case .skipped(.predecessorPending) = try await db.claimAttempt(secondRow, permit: permit, now: t0) {
        } else {
            Issue.record("Expected .predecessorPending for trailing same-entity command")
        }
        if case .skipped(.missingParentFolder("f-local")) = try await db.claimAttempt(depCipherRow, permit: permit, now: t0) {
        } else {
            Issue.record("Expected .missingParentFolder for cipher with pending folder.create")
        }

        // Neither skipped command created an attempt row.
        let summaries = try await db.pendingChangeSummaries(accountID: id)
        #expect(summaries.first { $0.id == secondID }?.attemptCount == 0)
        #expect(summaries.first { $0.id == depCipherID }?.attemptCount == 0)

        // Completing predecessors unblocks both claims.
        try await db.clearOutbox(id: firstID, accountID: id)
        try await db.clearOutbox(id: folderCreateID, accountID: id)
        guard case .claimed = try await db.claimAttempt(secondRow, permit: permit, now: t0) else {
            Issue.record("Expected successor claim after predecessor cleared")
            return
        }
        guard case .claimed(let cipherAttempt) = try await db.claimAttempt(depCipherRow, permit: permit, now: t0) else {
            Issue.record("Expected dependent cipher claim after folder create cleared")
            return
        }
        #expect(cipherAttempt.folderID == "f-local")
    }

    @Test("deliveryWakeupPlan returns idle for user-blocked chains and earliest deadline for actionable work")
    func deliveryWakeupPlanNoHotLoops() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("wakeup.sqlite"), passphrase: TestDBFactory.makePassphrase())
        defer { Task { try? await db.suspendAndClose() } }

        let id = "acct-1"
        let t0 = Date(timeIntervalSince1970: 1_767_225_600)
        try await db.upsertAccount(TestDBFactory.makeAccount(id: id))
        let permit = SyncWritePermit.isolatedStore(id)

        // Empty queue -> idle.
        #expect(try await db.deliveryWakeupPlan(accountID: id, now: t0) == .idle)

        // User-blocked predecessor + unblocked successor on same entity -> idle (no hot loop).
        _ = try await db.enqueueOutbox(
            OutboxDraft(accountID: id, opType: .update, entityType: .cipher, entityID: "c-blocked", payloadJSON: "{}", issue: .updateConflict)
        )
        _ = try await db.enqueueOutbox(
            OutboxDraft(accountID: id, opType: .delete, entityType: .cipher, entityID: "c-blocked", payloadJSON: "{}")
        )
        // User-blocked folder create + unblocked dependent cipher create -> idle (no hot loop).
        _ = try await db.enqueueOutbox(
            OutboxDraft(accountID: id, opType: .create, entityType: .folder, entityID: "f-blocked", payloadJSON: "{}", issue: .validationRejected)
        )
        _ = try await db.enqueueOutbox(
            OutboxDraft(accountID: id, opType: .create, entityType: .cipher, entityID: "c-dep-blocked", payloadJSON: "{}"),
            folderID: "f-blocked"
        )
        #expect(try await db.deliveryWakeupPlan(accountID: id, now: t0) == .idle)

        // Deferred folder create + dependent cipher create -> waitUntil(folder deadline), NOT dueNow.
        let folderDueID = try await db.enqueueOutbox(
            OutboxDraft(accountID: id, opType: .create, entityType: .folder, entityID: "f-deferred", payloadJSON: "{}")
        )
        _ = try await db.enqueueOutbox(
            OutboxDraft(accountID: id, opType: .create, entityType: .cipher, entityID: "c-dep-deferred", payloadJSON: "{}"),
            folderID: "f-deferred"
        )
        let folderRow = try #require(try await db.outbox(accountID: id).first { $0.id == folderDueID })
        guard case .claimed(let folderAttempt) = try await db.claimAttempt(folderRow, permit: permit, now: t0) else {
            Issue.record("Expected folder claim")
            return
        }
        let folderDeadline = try #require(
            try await db.deferAttempt(folderAttempt, now: t0, ambiguous: false, minimumDelay: 10, jitterFraction: 0)
        )
        #expect(try await db.deliveryWakeupPlan(accountID: id, now: t0) == .waitUntil(folderDeadline))
        #expect(try await db.deliveryWakeupPlan(accountID: id, now: folderDeadline) == .dueNow)

        // Earlier independent deferred item wins earliest deadline.
        let indepID = try await db.enqueueOutbox(
            OutboxDraft(accountID: id, opType: .delete, entityType: .cipher, entityID: "c-earlier", payloadJSON: "{}")
        )
        let indepRow = try #require(try await db.outbox(accountID: id).first { $0.id == indepID })
        guard case .claimed(let indepAttempt) = try await db.claimAttempt(indepRow, permit: permit, now: t0) else {
            Issue.record("Expected independent claim")
            return
        }
        let earlierDeadline = try #require(
            try await db.deferAttempt(indepAttempt, now: t0, ambiguous: false, minimumDelay: 4, jitterFraction: 0)
        )
        #expect(try await db.deliveryWakeupPlan(accountID: id, now: t0) == .waitUntil(earlierDeadline))

        // Adding a due independent item immediately flips plan to `.dueNow`.
        _ = try await db.enqueueOutbox(
            OutboxDraft(accountID: id, opType: .delete, entityType: .cipher, entityID: "c-now", payloadJSON: "{}")
        )
        #expect(try await db.deliveryWakeupPlan(accountID: id, now: t0) == .dueNow)
    }

    @Test("DeliveryBackoffPolicy computes bounded exponential backoff with jitter and unclamped server minimumDelay")
    func backoffPolicyMath() {
        #expect(DeliveryBackoffPolicy.computeRetryDelay(attemptCount: 1, minimumDelay: nil, jitterFraction: 0) == 2)
        #expect(DeliveryBackoffPolicy.computeRetryDelay(attemptCount: 2, minimumDelay: nil, jitterFraction: 0) == 4)
        #expect(DeliveryBackoffPolicy.computeRetryDelay(attemptCount: 2, minimumDelay: nil, jitterFraction: 0.25) == 5)
        #expect(DeliveryBackoffPolicy.computeRetryDelay(attemptCount: 9, minimumDelay: nil, jitterFraction: 0.25) == 300)
        #expect(DeliveryBackoffPolicy.computeRetryDelay(attemptCount: 1, minimumDelay: 45, jitterFraction: 0) == 45)
        #expect(DeliveryBackoffPolicy.computeRetryDelay(attemptCount: 1, minimumDelay: 7200, jitterFraction: 0) == 7200)
        #expect(DeliveryBackoffPolicy.computeRetryDelay(attemptCount: 1, minimumDelay: .nan, jitterFraction: 0) == 2)
    }
}
