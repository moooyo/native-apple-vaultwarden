import Foundation
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("V5Consistency M2 search journal, coverage planner, compaction 64/65 and rollback", .timeLimit(.minutes(1)))
struct V5ConsistencySearchJournalTests {
    private func makeFixture() async throws -> (dir: URL, key: Data, db: VaultDatabase, lease: AccountSessionLease) {
        let dir = try TestDBFactory.makeTempDirectory()
        let key = TestDBFactory.makePassphrase(0xC3)
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("search-journal.sqlite"), passphrase: key)
        let accountID = "acct-m2"
        try await db.upsertAccount(TestDBFactory.makeAccount(id: accountID, email: "m2@example.test"))
        let sessionID = UUID()
        try await db.upsertSession(AccountSessionRow(accountID: accountID, sessionID: sessionID, isActive: true))
        let lease = AccountSessionLease(accountID: accountID, sessionID: sessionID, generation: 1)
        try await db.activateWriter(lease)
        return (dir, key, db, lease)
    }

    @Test("Compaction keeps exactly 64 distinct IDs across repeated edits and compacts on the 65th distinct ID")
    func compactionBoundary64Vs65AndRepeatedEdits() async throws {
        let (dir, key, db, lease) = try await makeFixture()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let id = lease.accountID

        // Seed initial certified baseline at rev 1.
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "seed", accountID: id)])
        let baseStamp = SearchIndexStamp(materializationID: 77, indexRevision: 1, sourceRevision: 1)
        let baseAdv = try await db.advanceSearchAppliedCursor(
            accountID: id,
            lease: lease,
            expectedLow: nil,
            expectedStamp: nil,
            newStamp: baseStamp
        )
        #expect(baseAdv.advanced && baseAdv.currentRequired == 1)
        #expect(try await db.planSearchCoverage(accountID: id, lease: lease, derivedStamp: baseStamp) == .upToDate(stamp: baseStamp, requiredRevision: 1))

        // Record exactly 64 distinct IDs.
        for n in 0..<64 {
            try await db.upsertCiphers([TestDBFactory.makeCipher(id: String(format: "k-%02d", n), accountID: id)])
        }
        #expect(try await !db.searchJournalHasRebuildMarker(accountID: id))
        let idsAt64 = try #require(try await db.searchJournalChangedIDs(accountID: id))
        #expect(idsAt64.count == 64)

        // Repeatedly edit existing IDs among the 64 — distinct count remains 64, must NOT compact.
        for repeatStep in 0..<5 {
            try await db.upsertCiphers([
                TestDBFactory.makeCipher(id: "k-00", accountID: id, favorite: repeatStep.isMultiple(of: 2)),
            ])
        }
        #expect(try await !db.searchJournalHasRebuildMarker(accountID: id))
        let requiredAt64 = try await db.searchRequiredRevision(accountID: id)
        let planAt64 = try await db.planSearchCoverage(accountID: id, lease: lease, derivedStamp: baseStamp)
        guard case .delta(let expected, let low, let high, let changed) = planAt64 else {
            Issue.record("Expected certified 64-ID delta plan, got \(planAt64)")
            try await db.suspendAndClose()
            return
        }
        #expect(expected == baseStamp && low == 1 && high == requiredAt64 && changed.count == 64)

        // Add the 65th distinct ID -> must compact immediately to a single structural rebuild marker.
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "k-64", accountID: id)])
        #expect(try await db.searchJournalHasRebuildMarker(accountID: id))
        #expect(try await db.searchJournalChangedIDs(accountID: id) == nil)
        let requiredAt65 = try await db.searchRequiredRevision(accountID: id)
        #expect(try await db.planSearchCoverage(accountID: id, lease: lease, derivedStamp: baseStamp) == .rebuild(targetRevision: requiredAt65))

        // Survives close + reopen and subsequent single-item edit.
        try await db.suspendAndClose()
        try await db.reopen(passphrase: key)
        try await db.activateWriter(lease)
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "k-after-reopen", accountID: id)])
        #expect(try await db.searchJournalHasRebuildMarker(accountID: id))
        let requiredAfterReopen = try await db.searchRequiredRevision(accountID: id)
        #expect(try await db.planSearchCoverage(accountID: id, lease: lease, derivedStamp: baseStamp) == .rebuild(targetRevision: requiredAfterReopen))
        try await db.suspendAndClose()
    }

    @Test("Nested savepoint rollback restores search journal delta and discards rolled-back structural marker")
    func savepointRollbackRestoresSearchJournal() async throws {
        let (dir, key, db, lease) = try await makeFixture()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let id = lease.accountID

        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "base", accountID: id)])
        let baseStamp = SearchIndexStamp(materializationID: 88, indexRevision: 1, sourceRevision: 1)
        _ = try await db.advanceSearchAppliedCursor(
            accountID: id, lease: lease, expectedLow: nil, expectedStamp: nil, newStamp: baseStamp
        )

        // Outer transaction edits cipher "a" (delta), inner savepoint inserts folder (structural) and rolls back.
        try await db.inTransaction { store in
            try store.upsertCiphersInCurrentTransaction([TestDBFactory.makeCipher(id: "a", accountID: id)])
            do {
                try store.inTransaction { nested in
                    try nested.upsertFoldersInCurrentTransaction([
                        FolderRow(id: "f-rolled-back", accountID: id, encName: "2.a|b|c", revisionDate: "2026-01-01T00:00:00.000Z"),
                    ])
                    #expect(try nested.searchJournalHasRebuildMarker(accountID: id))
                    throw VaultStorageError.notFound
                }
            } catch VaultStorageError.notFound {}
        }

        // After commit and reopen, only delta ["a"] survives; structural marker from savepoint is gone.
        #expect(try await !db.searchJournalHasRebuildMarker(accountID: id))
        #expect(try await db.searchJournalChangedIDs(accountID: id) == ["a"])
        try await db.suspendAndClose()
        try await db.reopen(passphrase: key)
        try await db.activateWriter(lease)
        let plan = try await db.planSearchCoverage(accountID: id, lease: lease, derivedStamp: baseStamp)
        #expect(plan == .delta(expectedStamp: baseStamp, low: 1, high: 2, changedIDs: ["a"]))
        try await db.suspendAndClose()
    }

    @Test("Recent-use global revision gap preserves certified delta, and missing journal or stamp mismatch forces rebuild")
    func recentUseGapAbsentJournalAndStampMismatch() async throws {
        let (dir, _, db, lease) = try await makeFixture()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let id = lease.accountID

        try await db.upsertCiphers([
            TestDBFactory.makeCipher(id: "a", accountID: id),
            TestDBFactory.makeCipher(id: "b", accountID: id),
        ])
        let baseStamp = SearchIndexStamp(materializationID: 99, indexRevision: 2, sourceRevision: 1)
        _ = try await db.advanceSearchAppliedCursor(
            accountID: id, lease: lease, expectedLow: nil, expectedStamp: nil, newStamp: baseStamp
        )

        // Recent-use-only transaction creates a legitimate gap in global vault_revision (1 -> 2)
        // while search_source_required remains 1.
        try await db.recordUse(of: "a", accountID: id, context: "autofill")
        #expect(try await db.vaultRevisionState(accountID: id).revision == 2)
        #expect(try await db.searchRequiredRevision(accountID: id) == 1)
        #expect(try await db.planSearchCoverage(accountID: id, lease: lease, derivedStamp: baseStamp) == .upToDate(stamp: baseStamp, requiredRevision: 1))

        // Next cipher edit lands at global rev 3 (search required jumps 1 -> 3 across gap 2).
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "b", accountID: id, favorite: true)])
        #expect(try await db.searchRequiredRevision(accountID: id) == 3)
        #expect(try await db.planSearchCoverage(accountID: id, lease: lease, derivedStamp: baseStamp)
            == .delta(expectedStamp: baseStamp, low: 1, high: 3, changedIDs: ["b"]))

        // Wrong materialization ID, wrong derived indexRevision, or NULL sourceRevision all force rebuild.
        #expect(try await db.planSearchCoverage(
            accountID: id, lease: lease,
            derivedStamp: SearchIndexStamp(materializationID: 100, indexRevision: 2, sourceRevision: 1)
        ) == .rebuild(targetRevision: 3))
        #expect(try await db.planSearchCoverage(
            accountID: id, lease: lease,
            derivedStamp: SearchIndexStamp(materializationID: 99, indexRevision: 1, sourceRevision: 1)
        ) == .rebuild(targetRevision: 3))
        #expect(try await db.planSearchCoverage(
            accountID: id, lease: lease,
            derivedStamp: SearchIndexStamp(materializationID: 99, indexRevision: 2, sourceRevision: nil)
        ) == .rebuild(targetRevision: 3))

        // Absent journal row while applied < required must NEVER be treated as an empty delta.
        try await db.inTransaction { store in
            let del = try store.prepareWrite("DELETE FROM projection_change WHERE account_id = ?1 AND target = 'search_index';")
            try del.bind(id, at: 1)
            try del.stepDone()
        }
        #expect(try await db.planSearchCoverage(accountID: id, lease: lease, derivedStamp: baseStamp) == .rebuild(targetRevision: 3))
        try await db.suspendAndClose()
    }

    @Test("Prefix pruning preserves a newer edit to the same ID and rejects stale cursor advances")
    func prefixPruningPreservesNewerEditToSameID() async throws {
        let (dir, _, db, lease) = try await makeFixture()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let id = lease.accountID

        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "a", accountID: id)])
        let s1 = SearchIndexStamp(materializationID: 55, indexRevision: 1, sourceRevision: 1)
        _ = try await db.advanceSearchAppliedCursor(
            accountID: id, lease: lease, expectedLow: nil, expectedStamp: nil, newStamp: s1
        )

        // Rev 2 edits "a" and "b".
        try await db.upsertCiphers([
            TestDBFactory.makeCipher(id: "a", accountID: id, favorite: true),
            TestDBFactory.makeCipher(id: "b", accountID: id),
        ])
        // Before rev 2 cursor advances, rev 3 edits "a" again.
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "a", accountID: id, favorite: false)])

        // Advance host cursor only for captured prefix rev 2.
        let s2 = SearchIndexStamp(materializationID: 55, indexRevision: 2, sourceRevision: 2)
        let adv = try await db.advanceSearchAppliedCursor(
            accountID: id, lease: lease, expectedLow: 1, expectedStamp: s1, newStamp: s2
        )
        #expect(adv.advanced && adv.currentRequired == 3)

        // "b" (rev 2) was pruned, while newer edit to "a" (rev 3) survived!
        #expect(try await db.searchJournalChangedIDs(accountID: id) == ["a"])
        #expect(try await db.planSearchCoverage(accountID: id, lease: lease, derivedStamp: s2)
            == .delta(expectedStamp: s2, low: 2, high: 3, changedIDs: ["a"]))

        // Replaying the old s1 -> s2 cursor advance is rejected because host is now at s2.
        let staleReplay = try await db.advanceSearchAppliedCursor(
            accountID: id, lease: lease, expectedLow: 1, expectedStamp: s1, newStamp: s2
        )
        #expect(!staleReplay.advanced)
        try await db.suspendAndClose()
    }

    #if os(macOS)
    @Test("Process exit between derived commit and host cursor advance forces rebuild on reopen")
    func crashBetweenDerivedAndHostCommitForcesRebuild() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let hostURL = dir.appendingPathComponent("host.sqlite")
        let indexURL = VaultSearchIndexDatabase.databaseURL(for: "acct-crash", in: dir)

        _ = try await #require(processExitsWith: .exitCode(79)) { [hostURL = hostURL as URL, indexURL = indexURL as URL] in
            let key = TestDBFactory.makePassphrase(0xC9)
            let host = try VaultDatabase(databaseURL: hostURL, passphrase: key)
            let acct = "acct-crash"
            try await host.upsertAccount(TestDBFactory.makeAccount(id: acct, email: "crash@example.test"))
            let sessionID = UUID()
            try await host.upsertSession(AccountSessionRow(accountID: acct, sessionID: sessionID, isActive: true))
            let lease = AccountSessionLease(accountID: acct, sessionID: sessionID, generation: 1)
            try await host.activateWriter(lease)

            try await host.upsertCiphers([TestDBFactory.makeCipher(id: "c-1", accountID: acct)])
            let index = try VaultSearchIndexDatabase(databaseURL: indexURL, key: key)
            try await index.upsertEntries([CipherSearchIndexEntry(cipherID: "c-1", contentHash: Data([1]), name: "One")])
            let s1 = try await index.finishBackfill(
                sourceRevision: 1,
                materializationID: 301,
                expectedCount: 1,
                expectedMembershipDigest: SearchMembershipDigest.digest(for: ["c-1"])
            )
            _ = try await host.advanceSearchAppliedCursor(
                accountID: acct, lease: lease, expectedLow: nil, expectedStamp: nil, newStamp: s1
            )

            // Commit rev 2 to host, apply certified delta to derived DB, then crash BEFORE host cursor advance!
            try await host.upsertCiphers([TestDBFactory.makeCipher(id: "c-2", accountID: acct)])
            _ = try await index.applyCertifiedDelta(
                entries: [CipherSearchIndexEntry(cipherID: "c-2", contentHash: Data([2]), name: "Two")],
                removingCipherIDs: [],
                expectedStamp: s1,
                targetSourceRevision: 2
            )
            Darwin._exit(79)
        }

        // Reopen both stores: derived is at (301, I_new, 2), host is still at (301, I_old, 1) -> MUST rebuild.
        let key = TestDBFactory.makePassphrase(0xC9)
        let host = try VaultDatabase(databaseURL: hostURL, passphrase: key)
        let index = try VaultSearchIndexDatabase(databaseURL: indexURL, key: key)
        let acct = "acct-crash"
        let session = try #require(try await host.session(accountID: acct))
        let lease = AccountSessionLease(accountID: acct, sessionID: session.sessionID, generation: 2)
        try await host.activateWriter(lease)

        let derivedStamp = try await index.currentStamp()
        #expect(derivedStamp.sourceRevision == 2)
        let hostState = try #require(try await host.searchHostCursorState(accountID: acct))
        #expect(hostState.applied == 1)

        let plan = try await host.planSearchCoverage(accountID: acct, lease: lease, derivedStamp: derivedStamp)
        #expect(plan == .rebuild(targetRevision: 2))

        try await index.suspendAndClose()
        try await host.suspendAndClose()
    }
    #endif
}
