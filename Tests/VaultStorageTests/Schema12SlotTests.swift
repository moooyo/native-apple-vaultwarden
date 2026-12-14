import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore
#if os(macOS)
import Darwin
#endif

@Suite("Schema 12 slot separation: FIFO position vs immutable business version")
struct Schema12SlotTests {
    private static let key = TestDBFactory.makePassphrase()
    private static let rev0 = "2026-12-15T01:02:03.005Z"
    private static let revRemote = "2026-12-15T01:02:03.0050001Z"
    private static let revR = "2026-12-15T01:02:03.0050002Z"
    private static let revB = "2026-12-15T01:02:03.0050003Z"
    private static let revC = "2026-12-15T01:02:03.0050004Z"

    private static let envA = Schema12Slot.Envelope(label: "A", deletedAxis: "absent", archivedAxis: "absent", predecessor: nil)
    private static let envR = Schema12Slot.Envelope(label: "R", deletedAxis: "absent", archivedAxis: "absent", predecessor: "v-A")
    private static let envB = Schema12Slot.Envelope(label: "B", deletedAxis: "absent", archivedAxis: "absent", predecessor: "v-A")
    private static let envC = Schema12Slot.Envelope(label: "C", deletedAxis: "absent", archivedAxis: "present:t1", predecessor: "v-B")
    private static let envFolder = Schema12Slot.Envelope(label: "folder-1", deletedAxis: "notApplicable", archivedAxis: "notApplicable", predecessor: nil)

    private static func open(_ url: URL) throws -> VaultDatabase {
        try VaultDatabase(databaseURL: url, passphrase: key)
    }

    private static func install(_ db: VaultDatabase) async throws {
        try await db.inTransaction { writer in
            try Schema12Slot.exec(writer, Schema12Slot.ddl)
            try writer.upsertAccounts([TestDBFactory.makeAccount(id: "a"), TestDBFactory.makeAccount(id: "b")])
        }
    }

    private func fixture(_ body: (VaultDatabase) async throws -> Void) async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try Self.open(dir.appendingPathComponent("slot.sqlite"))
        do {
            try await Self.install(db)
            try await body(db)
            try await Self.verifyIntegrity(db)
            try await db.suspendAndClose()
        } catch {
            try? await db.suspendAndClose()
            throw error
        }
    }

    private static func verifyIntegrity(_ db: VaultDatabase) async throws {
        #expect(try await db.inTransaction { try Schema12Slot.queryInt($0, "SELECT count(*) FROM pragma_foreign_key_check;") } == 0)
        #expect(try await db.inTransaction { try Schema12Slot.queryText($0, "PRAGMA integrity_check;") } == "ok")
    }

    private static func replaceReq(
        decisionID: String, slotID: Int64, accountID: String = "a", entityID: String = "item-1",
        reviewedVersion: String = "v-A", tailVersions: [String] = ["v-B", "v-C"],
        newVersion: String = "v-R", offerExpiresAtMs: Int64 = 10_000, receiptExpiresAtMs: Int64 = 100_000,
        nowMs: Int64 = 2_000, permit: SyncWritePermit? = nil
    ) -> Schema12Slot.ReplacementRequest {
        Schema12Slot.ReplacementRequest(
            decisionID: decisionID, offerExpiresAtMs: offerExpiresAtMs, receiptExpiresAtMs: receiptExpiresAtMs,
            nowMs: nowMs, accountID: accountID, entityID: entityID, entityType: .cipher, slotID: slotID,
            reviewedVersion: reviewedVersion, tailVersions: tailVersions, newVersion: newVersion,
            newOp: .update, remoteRevision: revRemote, remoteBase: Data("base-r2".utf8),
            envelope: envR, permit: permit ?? .isolatedStore(accountID)
        )
    }

    private static func seedProtectedChain(
        _ db: VaultDatabase, accountID: String = "a", withPendingFolder: Bool = true
    ) async throws -> (folderSlot: Int64?, slotA: Int64, slotB: Int64, slotC: Int64) {
        try await db.inTransaction { writer in
            let folderID: String? = withPendingFolder ? "folder-local-1" : nil
            var folderSlot: Int64?
            if let folderID {
                try writer.upsertFolders([FolderRow(id: folderID, accountID: accountID,
                                                    encName: TestDBFactory.makeEncString("work").stringValue, revisionDate: "local")])
                folderSlot = try Schema12Slot.acceptSlot(
                    writer, accountID: accountID, entityType: .folder, entityID: folderID,
                    version: "v-folder-1", op: .create, prepState: .ready, envelope: envFolder, createdAtMs: 900
                )
            }
            try writer.upsertCiphersInCurrentTransaction([TestDBFactory.makeCipher(
                id: "item-1", accountID: accountID, folderID: folderID, revisionDate: rev0,
                archivedDate: "t1", encName: TestDBFactory.makeEncString("after-B-and-C").stringValue
            )])
            let slotA = try Schema12Slot.acceptSlot(
                writer, accountID: accountID, entityType: .cipher, entityID: "item-1", version: "v-A",
                op: .update, prepState: .review, dispatchRevision: rev0, dispatchBase: Data("base-0".utf8),
                reviewReason: "updateConflict", envelope: envA, createdAtMs: 1_000
            )
            let slotB = try Schema12Slot.acceptSlot(
                writer, accountID: accountID, entityType: .cipher, entityID: "item-1", version: "v-B",
                op: .update, prepState: .waiting, parentID: folderID, envelope: envB,
                importReceiptID: "rcpt-B", createdAtMs: 1_100
            )
            let slotC = try Schema12Slot.acceptSlot(
                writer, accountID: accountID, entityType: .cipher, entityID: "item-1", version: "v-C",
                op: .archive, prepState: .waiting, envelope: envC, createdAtMs: 1_200
            )
            return (folderSlot, slotA, slotB, slotC)
        }
    }

    // MARK: - 1. Negative control: legacy auto-increment append inverts FIFO order

    @Test func legacyAutoIncrementAppendInvertsOrderNegativeControl() async throws {
        try await fixture { db in
            // Realistic schema 11 sequence: A is claimed in flight, protected B (passkey receipt)
            // and C (archive) arrive behind A, then A hits updateConflict.
            let cipherB = TestDBFactory.makeCipher(id: "item-legacy", accountID: "a", encName: "B")
            let ids = try await db.inTransaction { writer -> (Int64, Int64, Int64) in
                try writer.upsertCiphersInCurrentTransaction([cipherB])
                let idA = try writer.enqueueOutbox(OutboxDraft(
                    accountID: "a", opType: .update, entityType: .cipher, entityID: "item-legacy",
                    payloadJSON: "A", lastKnownRevisionDate: Self.rev0
                ))
                let head = try #require(try writer.outbox(accountID: "a").first)
                let claimA = try #require(try writer.beginAttempt(head, permit: .isolatedStore("a")))
                let opB = OutboxDraft(accountID: "a", opType: .update, entityType: .cipher, entityID: "item-legacy", payloadJSON: "B")
                #expect(try writer.enqueueOutboxForPasskeyImport(receiptID: "legacy-rcpt-B", accountID: "a", operation: opB, localCipher: cipherB))
                let idC = try writer.enqueueOutbox(OutboxDraft(accountID: "a", opType: .archive, entityType: .cipher, entityID: "item-legacy", payloadJSON: "C"))
                try writer.setOutboxIssue(id: idA, accountID: "a", issue: .updateConflict)
                _ = try writer.deferAttempt(claimA, now: Date(timeIntervalSince1970: 10), ambiguous: false)
                let rows = try writer.outbox(accountID: "a")
                try #require(rows.count == 3)
                return (idA, rows[1].id, idC)
            }

            // Deleting immutable A and appending R via AUTOINCREMENT puts R AFTER protected B and C.
            let idR = try await db.inTransaction { writer -> Int64 in
                try writer.clearOutbox(id: ids.0, accountID: "a")
                return try writer.enqueueOutbox(OutboxDraft(
                    accountID: "a", opType: .update, entityType: .cipher, entityID: "item-legacy",
                    payloadJSON: "R", lastKnownRevisionDate: Self.revRemote
                ))
            }
            let inverted = try await db.outbox(accountID: "a")
            #expect(idR > ids.2)
            #expect(inverted.map(\.payloadJSON) == ["B", "C", "R"])
            #expect(inverted.map(\.id) == [ids.1, ids.2, idR])

            // Positive contrast on separated-slot candidate: R keeps A's FIFO slot ahead of B and C.
            let seeded = try await Self.seedProtectedChain(db, withPendingFolder: false)
            _ = try await db.inTransaction { try Schema12Slot.replaceSlotUnderReview($0, Self.replaceReq(decisionID: "dec-contrast", slotID: seeded.slotA)) }
            let candidate = try await db.inTransaction { try Schema12Slot.queueForEntity($0, accountID: "a", entityType: .cipher, entityID: "item-1") }
            #expect(candidate.map(\.slotID) == [seeded.slotA, seeded.slotB, seeded.slotC])
            #expect(candidate.map(\.activeVersion) == ["v-R", "v-B", "v-C"])
        }
    }

    // MARK: - 2. Core trace: A -> R, protected B receipt + folder dependency, atomic confirmation

    @Test func reviewedReplacementPreservesOrderReceiptDependencyAndAtomicConfirm() async throws {
        try await fixture { db in
            let seeded = try await Self.seedProtectedChain(db, withPendingFolder: true)
            let folderSlot = try #require(seeded.folderSlot)
            let permit = SyncWritePermit.isolatedStore("a")

            let replaced = try await db.inTransaction {
                try Schema12Slot.replaceSlotUnderReview($0, Self.replaceReq(decisionID: "dec-replace-A", slotID: seeded.slotA))
            }
            #expect(replaced == Schema12Slot.ReplacementResult(slotID: seeded.slotA, version: "v-R", replayed: false))
            try await db.reopen(passphrase: Self.key)

            let afterReplace = try await db.inTransaction { try Schema12Slot.queueForEntity($0, accountID: "a", entityType: .cipher, entityID: "item-1") }
            #expect(afterReplace.map(\.slotID) == [seeded.slotA, seeded.slotB, seeded.slotC])
            #expect(afterReplace.map(\.activeVersion) == ["v-R", "v-B", "v-C"])
            #expect(afterReplace[0].prepGeneration == 2 && afterReplace[0].prepState == .ready && afterReplace[0].dispatchRevision == Self.revRemote)
            #expect(afterReplace[1].prepGeneration == 1 && afterReplace[1].prepState == .waiting && afterReplace[1].resolvedParentID == "folder-local-1")
            #expect(afterReplace[2].prepGeneration == 1)
            #expect(try await db.inTransaction { try Schema12Slot.envelope($0, accountID: "a", version: "v-A") } == Self.envA)
            #expect(try await db.inTransaction { try Schema12Slot.envelope($0, accountID: "a", version: "v-R") } == Self.envR)
            #expect(try await db.inTransaction { try Schema12Slot.importReceipt($0, accountID: "a", receiptID: "rcpt-B") } ==
                    Schema12Slot.ImportReceiptSnapshot(receiptID: "rcpt-B", acceptedVersion: "v-B", liveSlotID: seeded.slotB, liveVersion: "v-B", completed: true, settled: false))

            // Claim and confirm R -> consumes slot A (cascading v-A & v-R), keeps resolution receipt,
            // advances B's dispatch base & prep_generation (1 -> 2), keeps B waiting on pending folder create.
            guard case .claimed(let claimR) = try await db.inTransaction({
                try Schema12Slot.claimSlot($0, accountID: "a", slotID: seeded.slotA, expectedVersion: "v-R",
                                           expectedPrepGeneration: 2, permit: permit, nowMs: 2_200)
            }) else { Issue.record("Expected R to be claimed"); return }

            try await db.inTransaction { writer in
                try Schema12Slot.confirmClaimedCipherSlot(
                    writer, claim: claimR,
                    serverCipher: TestDBFactory.makeCipher(id: "item-1", accountID: "a", revisionDate: Self.revR),
                    confirmedRevision: Self.revR, confirmedBase: Data("base-after-R".utf8)
                )
            }
            try await db.reopen(passphrase: Self.key)

            #expect(try await db.inTransaction { try Schema12Slot.envelope($0, accountID: "a", version: "v-A") } == nil)
            #expect(try await db.inTransaction { try Schema12Slot.envelope($0, accountID: "a", version: "v-R") } == nil)
            #expect(try await db.inTransaction { try Schema12Slot.queryInt($0, "SELECT count(*) FROM slot_resolution_receipt WHERE decision_id='dec-replace-A';") } == 1)

            let afterR = try await db.inTransaction { try Schema12Slot.queueForEntity($0, accountID: "a", entityType: .cipher, entityID: "item-1") }
            #expect(afterR.map(\.slotID) == [seeded.slotB, seeded.slotC])
            #expect(afterR[0].prepGeneration == 2 && afterR[0].prepState == .parentOnly && afterR[0].dispatchRevision == Self.revR)
            #expect(afterR[1].prepGeneration == 1 && afterR[1].dispatchRevision == nil)

            let working = try #require(try await db.cipher(id: "item-1", accountID: "a"))
            #expect(working.revisionDate == Self.revR && working.archivedDate == "t1")
            #expect(try await db.inTransaction {
                try Schema12Slot.claimSlot($0, accountID: "a", slotID: seeded.slotB, expectedVersion: "v-B",
                                           expectedPrepGeneration: 2, permit: permit, nowMs: 2_300)
            } == .skipped(.missingParentDependency("folder-local-1")))

            // Confirm pending folder create -> unblocks B (prep_generation 2 -> 3, ready).
            guard case .claimed(let claimF) = try await db.inTransaction({
                try Schema12Slot.claimSlot($0, accountID: "a", slotID: folderSlot, expectedVersion: "v-folder-1",
                                           expectedPrepGeneration: 1, permit: permit, nowMs: 2_400)
            }) else { Issue.record("Expected folder create to be claimed"); return }
            try await db.inTransaction { writer in
                try Schema12Slot.confirmClaimedFolderCreateSlot(
                    writer, claim: claimF,
                    serverFolder: FolderRow(id: "folder-remote-1", accountID: "a",
                                            encName: TestDBFactory.makeEncString("work").stringValue, revisionDate: "fr1")
                )
            }
            #expect(try await db.resolveFolderID("folder-local-1", accountID: "a") == "folder-remote-1")

            // Claim and confirm B -> settles rcpt-B atomically, advances C (prep_gen 1 -> 2, ready).
            guard case .claimed(let claimB) = try await db.inTransaction({
                try Schema12Slot.claimSlot($0, accountID: "a", slotID: seeded.slotB, expectedVersion: "v-B",
                                           expectedPrepGeneration: 3, permit: permit, nowMs: 2_500)
            }) else { Issue.record("Expected B to be claimed after folder confirmation"); return }
            try await db.inTransaction { writer in
                try Schema12Slot.confirmClaimedCipherSlot(
                    writer, claim: claimB,
                    serverCipher: TestDBFactory.makeCipher(id: "item-1", accountID: "a", folderID: "folder-local-1", revisionDate: Self.revB),
                    confirmedRevision: Self.revB, confirmedBase: Data("base-after-B".utf8)
                )
            }
            #expect(try await db.inTransaction { try Schema12Slot.importReceipt($0, accountID: "a", receiptID: "rcpt-B") } ==
                    Schema12Slot.ImportReceiptSnapshot(receiptID: "rcpt-B", acceptedVersion: "v-B", liveSlotID: nil, liveVersion: nil, completed: true, settled: true))

            // Confirm C -> queue drains cleanly.
            guard case .claimed(let claimC) = try await db.inTransaction({
                try Schema12Slot.claimSlot($0, accountID: "a", slotID: seeded.slotC, expectedVersion: "v-C",
                                           expectedPrepGeneration: 2, permit: permit, nowMs: 2_600)
            }) else { Issue.record("Expected C to be claimed"); return }
            try await db.inTransaction { writer in
                try Schema12Slot.confirmClaimedCipherSlot(
                    writer, claim: claimC,
                    serverCipher: TestDBFactory.makeCipher(id: "item-1", accountID: "a", folderID: "folder-local-1", revisionDate: Self.revC, archivedDate: "t1"),
                    confirmedRevision: Self.revC, confirmedBase: nil
                )
            }
            try await db.reopen(passphrase: Self.key)
            #expect(try await db.inTransaction { try Schema12Slot.queueForEntity($0, accountID: "a", entityType: .cipher, entityID: "item-1") }.isEmpty)
            #expect(try await db.cipher(id: "item-1", accountID: "a")?.revisionDate == Self.revC)
        }
    }

    // MARK: - 3. Void and incomplete confirmations never advance an update successor speculatively

    @Test(arguments: [false, true], [false, true])
    func voidOrIncompleteConfirmationKeepsSuccessorWaiting(_ hasRevisionWithoutBase: Bool, _ parentFirst: Bool) async throws {
        try await fixture { db in
            let permit = SyncWritePermit.isolatedStore("a")
            let (slotA, slotB, folder) = try await db.inTransaction { writer -> (Int64, Int64, Int64) in
                let folder = try Schema12Slot.acceptSlot(writer, accountID: "a", entityType: .folder,
                    entityID: "folder-inc", version: "v-parent", op: .create, prepState: .ready, envelope: Self.envFolder)
                try writer.upsertCiphersInCurrentTransaction([TestDBFactory.makeCipher(id: "item-inc", accountID: "a", revisionDate: Self.rev0)])
                let a = try Schema12Slot.acceptSlot(
                    writer, accountID: "a", entityType: .cipher, entityID: "item-inc", version: "v-inc-A",
                    op: .updateCollections, prepState: .ready, dispatchRevision: Self.rev0, envelope: Self.envA
                )
                // Give B a prior base to prove an incomplete response (new revision, nil base)
                // never splices the new revision onto B's stale base.
                let b = try Schema12Slot.acceptSlot(
                    writer, accountID: "a", entityType: .cipher, entityID: "item-inc", version: "v-inc-B",
                    op: .update, prepState: .waiting, dispatchRevision: Self.rev0,
                    dispatchBase: Data("stale-old-base".utf8), parentID: "folder-inc", envelope: Self.envB, importReceiptID: "rcpt-inc-B"
                )
                return (a, b, folder)
            }
            guard case .claimed(let claimA) = try await db.inTransaction({
                try Schema12Slot.claimSlot($0, accountID: "a", slotID: slotA, expectedVersion: "v-inc-A",
                                           expectedPrepGeneration: 1, permit: permit, nowMs: 2_000)
            }) else { Issue.record("Expected A to be claimed"); return }

            try await db.inTransaction { writer in
                try Schema12Slot.confirmClaimedCipherSlot(
                    writer, claim: claimA, serverCipher: nil,
                    confirmedRevision: hasRevisionWithoutBase ? Self.revR : nil,
                    confirmedBase: nil
                )
            }
            func verifyBase() async throws {
                // Only an explicit verified read supplies both revision and matching base.
                try await db.inTransaction { writer in
                    try Schema12Slot.advancePreparationFromVerifiedBase(
                        writer, accountID: "a", slotID: slotB, expectedVersion: "v-inc-B", expectedPrepGeneration: 1,
                        verifiedRevision: Self.revR, verifiedBase: Data("verified-base".utf8), permit: permit
                    )
                }
            }
            if !parentFirst {
                try await verifyBase()
                let waiting = try await db.inTransaction { try Schema12Slot.queueForEntity($0, accountID: "a", entityType: .cipher, entityID: "item-inc") }
                #expect(waiting.first?.prepState == .parentOnly)
                #expect(try await db.inTransaction {
                    try Schema12Slot.claimSlot($0, accountID: "a", slotID: slotB, expectedVersion: "v-inc-B",
                                               expectedPrepGeneration: 2, permit: permit, nowMs: 2_025)
                } == .skipped(.missingParentDependency("folder-inc")))
            }
            // Resolving the parent alone cannot certify B's stale base.
            try await db.reopen(passphrase: Self.key)
            try await db.inTransaction { writer in
                guard case .claimed(let parent) = try Schema12Slot.claimSlot(writer, accountID: "a", slotID: folder,
                    expectedVersion: "v-parent", expectedPrepGeneration: 1, permit: permit, nowMs: 2_050)
                else { throw Schema12Slot.Fault.staleSnapshot }
                try Schema12Slot.confirmClaimedFolderCreateSlot(writer, claim: parent,
                    serverFolder: FolderRow(id: "wire-parent", accountID: "a", revisionDate: Self.revR))
            }
            if parentFirst {
                let remaining = try await db.inTransaction { try Schema12Slot.queueForEntity($0, accountID: "a", entityType: .cipher, entityID: "item-inc") }
                #expect(remaining.count == 1 && remaining[0].slotID == slotB)
                #expect(remaining[0].prepGeneration == 1 && remaining[0].prepState == .waiting)
                #expect(remaining[0].dispatchRevision == Self.rev0)
                #expect(remaining[0].dispatchBase == Data("stale-old-base".utf8))
                #expect(try await db.inTransaction {
                    try Schema12Slot.claimSlot($0, accountID: "a", slotID: slotB, expectedVersion: "v-inc-B",
                                               expectedPrepGeneration: 1, permit: permit, nowMs: 2_100)
                } == .skipped(.notReady(.waiting)))

                try await verifyBase()
            }
            if case .claimed(let claimB) = try await db.inTransaction({
                try Schema12Slot.claimSlot($0, accountID: "a", slotID: slotB, expectedVersion: "v-inc-B",
                                           expectedPrepGeneration: parentFirst ? 2 : 3, permit: permit, nowMs: 2_200)
            }) {
                #expect(claimB.frozenRevision == Self.revR)
            } else {
                Issue.record("Expected B to be claimable after verified read")
            }
        }
    }

    // MARK: - 4. Stale callbacks rejected across version, prep_generation, attempt_id, and permit

    @Test func staleCallbacksRejectedAcrossVersionGenerationAttemptAndPermit() async throws {
        try await fixture { db in
            let env = try ServerEnvironment(baseURL: #require(URL(string: "https://slot.example.test")))
            let accountID = try await db.resolveAccount(environment: env, subject: RemoteUserID(rawValue: "sub-stale")).rawValue
            try await db.upsertAccount(TestDBFactory.makeAccount(id: accountID, serverURL: env.baseURL.absoluteString))
            let lease1 = AccountSessionLease(accountID: accountID, generation: 1)
            try await db.upsertSession(AccountSessionRow(accountID: accountID, sessionID: lease1.sessionID, isActive: true))
            try await db.activateWriter(lease1)
            let route = try await db.syncRoute(accountID: accountID)
            let permit1 = SyncWritePermit.host(lease1, route)

            let seeded = try await Self.seedProtectedChain(db, accountID: accountID, withPendingFolder: false)
            try await db.inTransaction {
                try Schema12Slot.advancePreparationFromVerifiedBase($0, accountID: accountID, slotID: seeded.slotA,
                                                                    expectedVersion: "v-A", expectedPrepGeneration: 1,
                                                                    verifiedRevision: Self.rev0, verifiedBase: Data("b0".utf8), permit: permit1)
            }
            guard case .claimed(let oldVersionClaim) = try await db.inTransaction({
                try Schema12Slot.claimSlot($0, accountID: accountID, slotID: seeded.slotA,
                                           expectedVersion: "v-A", expectedPrepGeneration: 2, permit: permit1, nowMs: 1_000)
            }) else { Issue.record("Expected A to be claimed"); return }
            _ = try await db.inTransaction { try Schema12Slot.deferAttemptNonEffect($0, claim: oldVersionClaim, nowMs: 1_000, localDelayMs: 500) }
            try await db.inTransaction {
                try Schema12Slot.parkSlotForReview($0, accountID: accountID, slotID: seeded.slotA, expectedVersion: "v-A", reason: "updateConflict", permit: permit1)
            }
            _ = try await db.inTransaction {
                try Schema12Slot.replaceSlotUnderReview($0, Self.replaceReq(decisionID: "dec-stale", slotID: seeded.slotA, accountID: accountID, nowMs: 1_200, permit: permit1))
            }

            // Old intent_version callback rejected.
            await #expect(throws: Schema12Slot.Fault.staleCallback) {
                try await db.inTransaction {
                    try Schema12Slot.confirmClaimedCipherSlot($0, claim: oldVersionClaim,
                                                              serverCipher: TestDBFactory.makeCipher(id: "item-1", accountID: accountID, revisionDate: Self.revR),
                                                              confirmedRevision: Self.revR, confirmedBase: Data("x".utf8))
                }
            }

            // Old attempt_id and old prep_generation callbacks rejected.
            guard case .claimed(let att1) = try await db.inTransaction({
                try Schema12Slot.claimSlot($0, accountID: accountID, slotID: seeded.slotA,
                                           expectedVersion: "v-R", expectedPrepGeneration: 3, permit: permit1, nowMs: 1_500)
            }) else { Issue.record("Expected R attempt 1"); return }
            let due2 = try await db.inTransaction { try Schema12Slot.deferAttemptNonEffect($0, claim: att1, nowMs: 1_500, localDelayMs: 500) }
            guard case .claimed(let att2) = try await db.inTransaction({
                try Schema12Slot.claimSlot($0, accountID: accountID, slotID: seeded.slotA,
                                           expectedVersion: "v-R", expectedPrepGeneration: 3, permit: permit1, nowMs: due2)
            }) else { Issue.record("Expected R attempt 2"); return }
            #expect(att2.attemptID != att1.attemptID && att2.attemptCount == 3)

            let staleGenClaim = Schema12Slot.Claim(
                accountID: att2.accountID, entityID: att2.entityID, intentVersion: att2.intentVersion, attemptID: att2.attemptID,
                slotID: att2.slotID, entityType: att2.entityType, prepGeneration: att2.prepGeneration - 1,
                attemptCount: att2.attemptCount, frozenOp: att2.frozenOp, frozenRevision: att2.frozenRevision,
                resolvedParentID: att2.resolvedParentID, permit: permit1
            )
            for stale in [att1, staleGenClaim] {
                await #expect(throws: Schema12Slot.Fault.staleCallback) {
                    try await db.inTransaction {
                        try Schema12Slot.confirmClaimedCipherSlot($0, claim: stale,
                                                                  serverCipher: TestDBFactory.makeCipher(id: "item-1", accountID: accountID, revisionDate: Self.revR),
                                                                  confirmedRevision: Self.revR, confirmedBase: Data("x".utf8))
                    }
                }
            }

            // Fenced writer permit rejected with VaultCoreError.locked before mutation.
            await db.fenceWriter(accountID: accountID)
            await #expect(throws: VaultCoreError.locked) {
                try await db.inTransaction {
                    try Schema12Slot.confirmClaimedCipherSlot($0, claim: att2,
                                                              serverCipher: TestDBFactory.makeCipher(id: "item-1", accountID: accountID, revisionDate: Self.revR),
                                                              confirmedRevision: Self.revR, confirmedBase: Data("x".utf8))
                }
            }

            let lease2 = AccountSessionLease(accountID: accountID, sessionID: lease1.sessionID, generation: 2)
            try await db.activateWriter(lease2)
            let permit2 = SyncWritePermit.host(lease2, route)
            let liveClaim = Schema12Slot.Claim(
                accountID: att2.accountID, entityID: att2.entityID, intentVersion: att2.intentVersion, attemptID: att2.attemptID,
                slotID: att2.slotID, entityType: att2.entityType, prepGeneration: att2.prepGeneration,
                attemptCount: att2.attemptCount, frozenOp: att2.frozenOp, frozenRevision: att2.frozenRevision,
                resolvedParentID: att2.resolvedParentID, permit: permit2
            )
            try await db.inTransaction {
                try Schema12Slot.confirmClaimedCipherSlot($0, claim: liveClaim,
                                                          serverCipher: TestDBFactory.makeCipher(id: "item-1", accountID: accountID, revisionDate: Self.revR),
                                                          confirmedRevision: Self.revR, confirmedBase: Data("ok".utf8))
            }
            // Duplicate confirmation callback cannot consume B.
            await #expect(throws: Schema12Slot.Fault.staleCallback) {
                try await db.inTransaction {
                    try Schema12Slot.confirmClaimedCipherSlot($0, claim: liveClaim,
                                                              serverCipher: TestDBFactory.makeCipher(id: "item-1", accountID: accountID, revisionDate: Self.revR),
                                                              confirmedRevision: Self.revR, confirmedBase: Data("dup".utf8))
                }
            }
            #expect(try await db.inTransaction { try Schema12Slot.queueForEntity($0, accountID: accountID, entityType: .cipher, entityID: "item-1") }.map(\.activeVersion) == ["v-B", "v-C"])
        }
    }

    // MARK: - 5. Expired, duplicate, mismatched-target, and overlapping decisions + bounded pruning

    @Test func expiredDuplicateAndOverlappingDecisionsRejected() async throws {
        try await fixture { db in
            let seeded = try await Self.seedProtectedChain(db, withPendingFolder: false)

            // Expired offer and stale tail snapshot rejected.
            await #expect(throws: Schema12Slot.Fault.expiredOffer) {
                _ = try await db.inTransaction {
                    try Schema12Slot.replaceSlotUnderReview($0, Self.replaceReq(decisionID: "dec-exp", slotID: seeded.slotA, offerExpiresAtMs: 5_000, nowMs: 5_000))
                }
            }
            await #expect(throws: Schema12Slot.Fault.staleSnapshot) {
                _ = try await db.inTransaction {
                    try Schema12Slot.replaceSlotUnderReview($0, Self.replaceReq(decisionID: "dec-tail", slotID: seeded.slotA, tailVersions: ["v-B"]))
                }
            }

            // Valid commit, then exact idempotent replay within lookup window.
            let first = try await db.inTransaction {
                try Schema12Slot.replaceSlotUnderReview($0, Self.replaceReq(decisionID: "dec-1", slotID: seeded.slotA, receiptExpiresAtMs: 20_000))
            }
            #expect(first == Schema12Slot.ReplacementResult(slotID: seeded.slotA, version: "v-R", replayed: false))
            let replay = try await db.inTransaction {
                try Schema12Slot.replaceSlotUnderReview($0, Self.replaceReq(decisionID: "dec-1", slotID: seeded.slotA, newVersion: "v-unused", receiptExpiresAtMs: 20_000, nowMs: 19_999))
            }
            #expect(replay == Schema12Slot.ReplacementResult(slotID: seeded.slotA, version: "v-R", replayed: true))
            #expect(try await db.inTransaction { try Schema12Slot.queueForEntity($0, accountID: "a", entityType: .cipher, entityID: "item-1") }[0].prepGeneration == 2)

            // Replaying same decision_id against a different slotID, different entityID, or different reviewedVersion is rejected.
            for conflicting in [
                Self.replaceReq(decisionID: "dec-1", slotID: seeded.slotB, receiptExpiresAtMs: 20_000, nowMs: 3_000),
                Self.replaceReq(decisionID: "dec-1", slotID: seeded.slotA, entityID: "item-other", receiptExpiresAtMs: 20_000, nowMs: 3_000),
                Self.replaceReq(decisionID: "dec-1", slotID: seeded.slotA, reviewedVersion: "v-OTHER", receiptExpiresAtMs: 20_000, nowMs: 3_000)
            ] {
                await #expect(throws: Schema12Slot.Fault.conflictingDecision) {
                    _ = try await db.inTransaction { try Schema12Slot.replaceSlotUnderReview($0, conflicting) }
                }
            }

            // Expired receipt rejected even before physical pruning; overlapping decision_id rejected.
            await #expect(throws: Schema12Slot.Fault.expiredDecision) {
                _ = try await db.inTransaction {
                    try Schema12Slot.replaceSlotUnderReview($0, Self.replaceReq(decisionID: "dec-1", slotID: seeded.slotA, receiptExpiresAtMs: 20_000, nowMs: 20_000))
                }
            }
            await #expect(throws: Schema12Slot.Fault.staleSnapshot) {
                _ = try await db.inTransaction {
                    try Schema12Slot.replaceSlotUnderReview($0, Self.replaceReq(decisionID: "dec-overlap", slotID: seeded.slotA, nowMs: 3_000))
                }
            }

            // Bounded 64-row receipt pruning preserves unexpired and sibling receipts.
            try await db.inTransaction { writer in
                try Schema12Slot.exec(writer, """
                    WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<65)
                    INSERT INTO slot_resolution_receipt
                    SELECT 'a','bulk-'||i,'cipher','item-'||i,'rv-'||i,'adopt',NULL,NULL,
                           CASE WHEN i=65 THEN 20001 ELSE 20000 END FROM n;
                    INSERT INTO slot_resolution_receipt VALUES ('b','sib-1','cipher','item-1','rv-1','adopt',NULL,NULL,10000);
                    """)
            }
            for expected in [Int32(64), Int32(1), Int32(0)] {
                #expect(try await db.inTransaction { try Schema12Slot.pruneExpiredResolutionReceipts($0, accountID: "a", nowMs: 20_000) } == expected)
            }
            #expect(try await db.inTransaction { try Schema12Slot.queryInt($0, "SELECT count(*) FROM slot_resolution_receipt WHERE account_id='a';") } == 1)
            #expect(try await db.inTransaction { try Schema12Slot.queryInt($0, "SELECT count(*) FROM slot_resolution_receipt WHERE account_id='b';") } == 1)
        }
    }

    // MARK: - 6. Retry floor survives reviewed replacement and blocks early claim

    @Test func retryFloorSurvivesReviewedReplacementAndBlocksEarlyClaim() async throws {
        try await fixture { db in
            let permit = SyncWritePermit.isolatedStore("a")
            let (slotA, slotB) = try await db.inTransaction { writer -> (Int64, Int64) in
                try writer.upsertCiphersInCurrentTransaction([TestDBFactory.makeCipher(id: "item-floor", accountID: "a", revisionDate: Self.rev0)])
                let a = try Schema12Slot.acceptSlot(
                    writer, accountID: "a", entityType: .cipher, entityID: "item-floor", version: "v-floor-A",
                    op: .update, prepState: .ready, dispatchRevision: Self.rev0, dispatchBase: Data("b0".utf8), envelope: Self.envA
                )
                let b = try Schema12Slot.acceptSlot(
                    writer, accountID: "a", entityType: .cipher, entityID: "item-floor", version: "v-floor-B",
                    op: .update, prepState: .waiting, envelope: Self.envB, importReceiptID: "rcpt-floor-B"
                )
                return (a, b)
            }
            guard case .claimed(let claimA) = try await db.inTransaction({
                try Schema12Slot.claimSlot($0, accountID: "a", slotID: slotA, expectedVersion: "v-floor-A",
                                           expectedPrepGeneration: 1, permit: permit, nowMs: 10_000)
            }) else { Issue.record("Expected A to be claimed"); return }

            let deadline = try await db.inTransaction {
                try Schema12Slot.deferAttemptNonEffect($0, claim: claimA, nowMs: 10_000, localDelayMs: 2_000, serverFloorMs: 15_000)
            }
            #expect(deadline == 15_000)
            try await db.inTransaction {
                try Schema12Slot.parkSlotForReview($0, accountID: "a", slotID: slotA, expectedVersion: "v-floor-A", reason: "updateConflict", permit: permit)
            }
            _ = try await db.inTransaction {
                try Schema12Slot.replaceSlotUnderReview($0, Self.replaceReq(
                    decisionID: "dec-floor", slotID: slotA, entityID: "item-floor", reviewedVersion: "v-floor-A",
                    tailVersions: ["v-floor-B"], newVersion: "v-floor-R", offerExpiresAtMs: 20_000, nowMs: 11_000
                ))
            }
            try await db.reopen(passphrase: Self.key)

            let queue = try await db.inTransaction { try Schema12Slot.queueForEntity($0, accountID: "a", entityType: .cipher, entityID: "item-floor") }
            #expect(queue.map(\.slotID) == [slotA, slotB] && queue[0].retryFloorMs == 15_000 && queue[0].attemptCountFloor == 1)
            #expect(try await db.inTransaction {
                try Schema12Slot.claimSlot($0, accountID: "a", slotID: slotA, expectedVersion: "v-floor-R",
                                           expectedPrepGeneration: 2, permit: permit, nowMs: 14_999)
            } == .skipped(.retryNotDue(15_000)))
            #expect(try await db.inTransaction { try Schema12Slot.attempt($0, accountID: "a", slotID: slotA) } == nil)

            guard case .claimed(let claimR) = try await db.inTransaction({
                try Schema12Slot.claimSlot($0, accountID: "a", slotID: slotA, expectedVersion: "v-floor-R",
                                           expectedPrepGeneration: 2, permit: permit, nowMs: 15_000)
            }) else { Issue.record("Expected R to be claimable at retry_floor_ms"); return }
            #expect(claimR.attemptCount == 2)
        }
    }

    // MARK: - 7. Uncertain effect blocks replay, replacement, and SQL reset; allows verified confirm / reviewed discard

    @Test func uncertainEffectBlocksReplayReplacementAndSilentReset() async throws {
        try await fixture { db in
            let permit = SyncWritePermit.isolatedStore("a")
            let (slotA, slotB, slotD) = try await db.inTransaction { writer -> (Int64, Int64, Int64) in
                try writer.upsertCiphersInCurrentTransaction([
                    TestDBFactory.makeCipher(id: "item-unc", accountID: "a", revisionDate: Self.rev0),
                    TestDBFactory.makeCipher(id: "item-disc", accountID: "a", revisionDate: Self.rev0)
                ])
                let a = try Schema12Slot.acceptSlot(writer, accountID: "a", entityType: .cipher, entityID: "item-unc",
                                                    version: "v-unc-A", op: .update, prepState: .ready,
                                                    dispatchRevision: Self.rev0, dispatchBase: Data("b0".utf8), envelope: Self.envA)
                let b = try Schema12Slot.acceptSlot(writer, accountID: "a", entityType: .cipher, entityID: "item-unc",
                                                    version: "v-unc-B", op: .update, prepState: .waiting,
                                                    envelope: Self.envB, importReceiptID: "rcpt-unc-B")
                let d = try Schema12Slot.acceptSlot(writer, accountID: "a", entityType: .cipher, entityID: "item-disc",
                                                    version: "v-disc-A", op: .update, prepState: .ready,
                                                    dispatchRevision: Self.rev0, dispatchBase: Data("b0".utf8), envelope: Self.envA)
                return (a, b, d)
            }
            guard case .claimed(let claimA) = try await db.inTransaction({
                try Schema12Slot.claimSlot($0, accountID: "a", slotID: slotA, expectedVersion: "v-unc-A", expectedPrepGeneration: 1, permit: permit, nowMs: 1_000)
            }), case .claimed(let claimD) = try await db.inTransaction({
                try Schema12Slot.claimSlot($0, accountID: "a", slotID: slotD, expectedVersion: "v-disc-A", expectedPrepGeneration: 1, permit: permit, nowMs: 1_000)
            }) else { Issue.record("Expected claims to succeed"); return }

            try await db.inTransaction {
                try Schema12Slot.markAttemptUncertain($0, claim: claimA, reason: "lostReply")
                try Schema12Slot.markAttemptUncertain($0, claim: claimD, reason: "lostReply")
            }
            try await db.reopen(passphrase: Self.key)

            #expect(try await db.inTransaction {
                try Schema12Slot.claimSlot($0, accountID: "a", slotID: slotA, expectedVersion: "v-unc-A", expectedPrepGeneration: 1, permit: permit, nowMs: 999_999)
            } == .skipped(.uncertain))
            await #expect(throws: Schema12Slot.Fault.uncertainEffectBlocked) {
                _ = try await db.inTransaction {
                    try Schema12Slot.replaceSlotUnderReview($0, Self.replaceReq(
                        decisionID: "dec-unc-bad", slotID: slotA, entityID: "item-unc",
                        reviewedVersion: "v-unc-A", tailVersions: ["v-unc-B"], newVersion: "v-unc-R"
                    ))
                }
            }
            await #expect(throws: Schema12Slot.Fault.staleCallback) {
                try await db.inTransaction {
                    try Schema12Slot.confirmClaimedCipherSlot($0, claim: claimA,
                                                              serverCipher: TestDBFactory.makeCipher(id: "item-unc", accountID: "a", revisionDate: Self.revR),
                                                              confirmedRevision: Self.revR, confirmedBase: Data("x".utf8))
                }
            }
            for sql in [
                "UPDATE slot_attempt SET state='retryScheduled', next_attempt_at_ms=2000 WHERE account_id='a' AND slot_id=\(slotA);",
                "UPDATE slot_attempt SET state='inFlight' WHERE account_id='a' AND slot_id=\(slotA);",
                "DELETE FROM slot_attempt WHERE account_id='a' AND slot_id=\(slotA);",
                "INSERT OR REPLACE INTO slot_attempt(account_id,slot_id,intent_version,prep_generation,attempt_id,attempt_count,state,next_attempt_at_ms,frozen_op) VALUES ('a',\(slotA),'v-unc-A',1,'forged',1,'retryScheduled',2000,'update');",
                "UPDATE queue_slot SET prep_generation=2, dispatch_revision='r-bad' WHERE account_id='a' AND slot_id=\(slotA);"
            ] {
                do {
                    try await db.inTransaction { try Schema12Slot.exec($0, sql) }
                    Issue.record("Uncertain guard bypassed")
                } catch VaultStorageError.constraintViolation { }
            }

            // Legal exit 1: verified confirmation settles uncertain A and advances B.
            try await db.inTransaction {
                try Schema12Slot.verifiedConfirmUncertainCipherSlot(
                    $0, accountID: "a", slotID: slotA, expectedVersion: "v-unc-A", entityID: "item-unc",
                    serverCipher: TestDBFactory.makeCipher(id: "item-unc", accountID: "a", revisionDate: Self.revR),
                    confirmedRevision: Self.revR, confirmedBase: Data("verified".utf8), permit: permit
                )
            }
            let remaining = try await db.inTransaction { try Schema12Slot.queueForEntity($0, accountID: "a", entityType: .cipher, entityID: "item-unc") }
            #expect(remaining.count == 1 && remaining[0].slotID == slotB && remaining[0].prepGeneration == 2 && remaining[0].prepState == .ready)

            // Legal exit 2: explicit reviewed discard writes immutable receipt and consumes slot without replay.
            try await db.inTransaction {
                try Schema12Slot.reviewedDiscardUncertainSlot($0, decisionID: "dec-discard", receiptExpiresAtMs: 90_000,
                                                              accountID: "a", slotID: slotD, expectedVersion: "v-disc-A", permit: permit)
            }
            #expect(try await db.inTransaction { try Schema12Slot.queueForEntity($0, accountID: "a", entityType: .cipher, entityID: "item-disc") }.isEmpty)
            #expect(try await db.inTransaction { try Schema12Slot.queryInt($0, "SELECT count(*) FROM slot_resolution_receipt WHERE decision_id='dec-discard' AND action='discard';") } == 1)
        }
    }

    // MARK: - 8. Negative constraints, REPLACE bypass guards, deferred pairing FK, savepoint rollback, account cascade

    @Test func negativeConstraintsReplaceBypassGuardsAndSavepointRollback() async throws {
        try await fixture { db in
            let seeded = try await Self.seedProtectedChain(db, withPendingFolder: false)
            let permit = SyncWritePermit.isolatedStore("a")
            try await db.inTransaction {
                _ = try Schema12Slot.acceptSlot($0, accountID: "b", entityType: .cipher, entityID: "item-1",
                                                version: "v-A", op: .update, prepState: .ready, envelope: Self.envA)
            }
            _ = try await db.inTransaction { try Schema12Slot.replaceSlotUnderReview($0, Self.replaceReq(decisionID: "dec-neg", slotID: seeded.slotA)) }
            guard case .claimed(let claimR) = try await db.inTransaction({
                try Schema12Slot.claimSlot($0, accountID: "a", slotID: seeded.slotA, expectedVersion: "v-R", expectedPrepGeneration: 2, permit: permit, nowMs: 2_100)
            }) else { Issue.record("Expected R to be claimed"); return }
            _ = try await db.inTransaction { try Schema12Slot.deferAttemptNonEffect($0, claim: claimR, nowMs: 2_100, localDelayMs: 5_000) }

            let negativeSQL: [(String, String)] = [
                ("UPDATE business_version", "UPDATE business_version SET envelope=X'01' WHERE account_id='a' AND version='v-R';"),
                ("REPLACE business_version", "INSERT OR REPLACE INTO business_version(account_id,slot_id,version,supersedes_version,format,accepted_op,envelope) VALUES ('a',\(seeded.slotA),'v-R','v-A',1,'delete',X'FF');"),
                ("REPLACE queue_slot by slot_id", "INSERT OR REPLACE INTO queue_slot(slot_id,account_id,entity_type,entity_id,active_version,prep_generation,prep_state,prep_op,created_at_ms) VALUES (\(seeded.slotA),'a','cipher','item-1','v-R',2,'ready','delete',1000);"),
                ("REPLACE queue_slot by active_version", "INSERT OR REPLACE INTO queue_slot(account_id,entity_type,entity_id,active_version,prep_generation,prep_state,prep_op,created_at_ms) VALUES ('a','cipher','item-1','v-B',1,'ready','update',1000);"),
                ("REPLACE resolution_receipt by decision_id", "INSERT OR REPLACE INTO slot_resolution_receipt VALUES ('a','dec-neg','cipher','item-1','v-A','replace',\(seeded.slotA),'v-R',999999);"),
                ("REPLACE resolution_receipt by reviewed_version", "INSERT OR REPLACE INTO slot_resolution_receipt VALUES ('a','dec-other','cipher','item-1','v-A','adopt',NULL,NULL,999999);"),
                ("UPDATE resolution_receipt", "UPDATE slot_resolution_receipt SET expires_at_ms=999999 WHERE account_id='a' AND decision_id='dec-neg';"),
                ("REPLACE slot_attempt", "INSERT OR REPLACE INTO slot_attempt(account_id,slot_id,intent_version,prep_generation,attempt_id,attempt_count,state,next_attempt_at_ms,frozen_op) VALUES ('a',\(seeded.slotA),'v-R',2,'new-att',1,'retryScheduled',1,'update');"),
                ("REPLACE slot_import_receipt", "INSERT OR REPLACE INTO slot_import_receipt VALUES ('a','rcpt-B','v-B',\(seeded.slotB),'v-B',1,0);"),
                ("DELETE live business_version", "DELETE FROM business_version WHERE account_id='a' AND version='v-A';"),
                ("Cross-account business_version", "INSERT INTO business_version(account_id,slot_id,version,supersedes_version,format,accepted_op,envelope) VALUES ('b',\(seeded.slotA),'v-cross',NULL,1,'update',X'01');"),
                ("Cross-account import_receipt", "INSERT INTO slot_import_receipt VALUES ('b','rcpt-cross','v-B',\(seeded.slotB),'v-B',1,0);"),
                ("Rewind active_version v-R -> v-A", "UPDATE queue_slot SET active_version='v-A', prep_generation=3 WHERE account_id='a' AND slot_id=\(seeded.slotA);"),
                ("Second initial business_version", "INSERT INTO business_version(account_id,slot_id,version,supersedes_version,format,accepted_op,envelope) VALUES ('a',\(seeded.slotB),'v-B-dup',NULL,1,'update',X'01');"),
                ("Fork lineage on v-A", "INSERT INTO business_version(account_id,slot_id,version,supersedes_version,format,accepted_op,envelope) VALUES ('a',\(seeded.slotA),'v-R-fork','v-A',1,'update',X'01');"),
                ("Reuse consumed version v-A", "INSERT INTO business_version(account_id,slot_id,version,supersedes_version,format,accepted_op,envelope) VALUES ('a',\(seeded.slotC),'v-A','v-C',1,'update',X'01');"),
                ("Prep change without prep_generation++", "UPDATE queue_slot SET dispatch_revision='r-bad' WHERE account_id='a' AND slot_id=\(seeded.slotB);"),
                ("Decrease prep_generation", "UPDATE queue_slot SET prep_generation=1 WHERE account_id='a' AND slot_id=\(seeded.slotA);"),
                ("Decrease retry_floor_ms", "UPDATE queue_slot SET retry_floor_ms=100 WHERE account_id='a' AND slot_id=\(seeded.slotA);"),
                ("Decrease attempt_count_floor", "UPDATE queue_slot SET attempt_count_floor=0 WHERE account_id='a' AND slot_id=\(seeded.slotA);"),
                ("Reassign entity_id", "UPDATE queue_slot SET entity_id='other' WHERE account_id='a' AND slot_id=\(seeded.slotB);"),
                ("Replace receipt-linked slot B version",
                 "INSERT INTO business_version(account_id,slot_id,version,supersedes_version,format,accepted_op,envelope) VALUES ('a',\(seeded.slotB),'v-B2','v-B',1,'update',X'01'); UPDATE queue_slot SET active_version='v-B2', prep_generation=2 WHERE account_id='a' AND slot_id=\(seeded.slotB);"),
                ("Delete receipt-linked slot B without settling", "DELETE FROM queue_slot WHERE account_id='a' AND slot_id=\(seeded.slotB);"),
                ("Mutate import_receipt accepted_version", "UPDATE slot_import_receipt SET accepted_version='v-forged' WHERE account_id='a' AND receipt_id='rcpt-B';"),
                ("Decrease attempt_count", "UPDATE slot_attempt SET attempt_count=0 WHERE account_id='a' AND slot_id=\(seeded.slotA);"),
                ("Reassign attempt prep_generation", "UPDATE slot_attempt SET prep_generation=1 WHERE account_id='a' AND slot_id=\(seeded.slotA);")
            ]
            for (label, sql) in negativeSQL {
                do {
                    try await db.inTransaction { try Schema12Slot.exec($0, sql) }
                    Issue.record("Constraint failed to reject: \(label)")
                } catch VaultStorageError.constraintViolation { }
            }

            // Deferred pairing FK fails at COMMIT and rolls back outer transaction + revision bookkeeping.
            let revBefore = try await db.committedRevision(accountID: "a")
            do {
                try await db.inTransaction { writer in
                    try Schema12Slot.exec(writer, "INSERT INTO queue_slot(account_id,entity_type,entity_id,active_version,prep_generation,prep_state,prep_op,created_at_ms) VALUES ('a','cipher','orphan','v-missing',1,'ready','create',3000);")
                    try writer.bumpSourceRevisionInCurrentTransaction(accountID: "a", changedIDs: ["orphan"])
                }
                Issue.record("Deferred pairing FK allowed missing business_version")
            } catch VaultStorageError.constraintViolation { }
            #expect(try await db.committedRevision(accountID: "a") == revBefore)
            #expect(try await db.inTransaction { try Schema12Slot.queryInt($0, "SELECT count(*) FROM queue_slot WHERE active_version='v-missing';") } == 0)

            // Nested SAVEPOINT rollback leaves slot and revision clean.
            try await db.inTransaction { writer in
                do {
                    try writer.transaction {
                        _ = try Schema12Slot.acceptSlot(writer, accountID: "a", entityType: .cipher, entityID: "sp-item",
                                                        version: "v-sp", op: .create, prepState: .ready, envelope: Self.envA)
                        throw Schema12Slot.Fault.rollback
                    }
                } catch Schema12Slot.Fault.rollback { }
            }
            #expect(try await db.committedRevision(accountID: "a") == revBefore)
            #expect(try await db.inTransaction { try Schema12Slot.queryInt($0, "SELECT count(*) FROM queue_slot WHERE entity_id='sp-item';") } == 0)

            // Account cascade clears 'a' while isolating sibling 'b'.
            try await db.deleteAccount(id: "a")
            #expect(try await db.inTransaction { try Schema12Slot.queryInt($0, "SELECT count(*) FROM queue_slot WHERE account_id='a';") } == 0)
            #expect(try await db.inTransaction { try Schema12Slot.queryInt($0, "SELECT count(*) FROM business_version WHERE account_id='a';") } == 0)
            #expect(try await db.inTransaction { try Schema12Slot.queryInt($0, "SELECT count(*) FROM slot_import_receipt WHERE account_id='a';") } == 0)
            #expect(try await db.inTransaction { try Schema12Slot.queryInt($0, "SELECT count(*) FROM slot_resolution_receipt WHERE account_id='a';") } == 0)
            #expect(try await db.inTransaction { try Schema12Slot.queryInt($0, "SELECT count(*) FROM queue_slot WHERE account_id='b';") } == 1)
        }
    }

    // MARK: - 9 & 10. Real subprocess exit before and after commit (macOS)

    #if os(macOS)
    @Test(arguments: [false, true]) func reviewedReplacementAtProcessExit(_ committed: Bool) async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let url = dir.appendingPathComponent("exit-replace.sqlite")

        _ = try await #require(processExitsWith: .exitCode(87)) { [url = url as URL, committed = committed as Bool] in
            let db = try Schema12SlotTests.open(url)
            try await Schema12SlotTests.install(db)
            let seeded = try await Schema12SlotTests.seedProtectedChain(db, withPendingFolder: true)
            try await db.inTransaction {
                try Schema12Slot.exec($0, "UPDATE queue_slot SET retry_floor_ms=15000, attempt_count_floor=2 WHERE slot_id=\(seeded.slotA);")
            }
            try await db.inTransaction { writer in
                _ = try Schema12Slot.replaceSlotUnderReview(writer, Schema12SlotTests.replaceReq(decisionID: "dec-exit", slotID: seeded.slotA))
                if !committed { Darwin._exit(87) }
            }
            Darwin._exit(87)
        }

        let db = try Self.open(url)
        try await Self.verifyIntegrity(db)
        let queue = try await db.inTransaction { try Schema12Slot.queueForEntity($0, accountID: "a", entityType: .cipher, entityID: "item-1") }
        try #require(queue.count == 3)
        #expect(queue.map(\.activeVersion) == (committed ? ["v-R", "v-B", "v-C"] : ["v-A", "v-B", "v-C"]))
        #expect(queue[0].prepGeneration == (committed ? 2 : 1) && queue[0].retryFloorMs == 15_000 && queue[0].attemptCountFloor == 2)
        #expect(try await db.inTransaction { try Schema12Slot.queryInt($0, "SELECT count(*) FROM slot_resolution_receipt WHERE decision_id='dec-exit';") } == (committed ? 1 : 0))

        // Retrying the same decision_id converges to identical state regardless of exit side.
        let retried = try await db.inTransaction {
            try Schema12Slot.replaceSlotUnderReview($0, Self.replaceReq(decisionID: "dec-exit", slotID: queue[0].slotID, nowMs: 2_500))
        }
        #expect(retried == Schema12Slot.ReplacementResult(slotID: queue[0].slotID, version: "v-R", replayed: committed))
        let converged = try await db.inTransaction { try Schema12Slot.queueForEntity($0, accountID: "a", entityType: .cipher, entityID: "item-1") }
        #expect(converged.map(\.activeVersion) == ["v-R", "v-B", "v-C"] && converged[0].prepGeneration == 2)
        try await Self.verifyIntegrity(db)
        try await db.suspendAndClose()
    }

    @Test(arguments: [false, true]) func atomicConfirmationAtProcessExit(_ committed: Bool) async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let url = dir.appendingPathComponent("exit-confirm.sqlite")

        _ = try await #require(processExitsWith: .exitCode(88)) { [url = url as URL, committed = committed as Bool] in
            let db = try Schema12SlotTests.open(url)
            try await Schema12SlotTests.install(db)
            let seeded = try await Schema12SlotTests.seedProtectedChain(db, withPendingFolder: false)
            _ = try await db.inTransaction { try Schema12Slot.replaceSlotUnderReview($0, Schema12SlotTests.replaceReq(decisionID: "dec-cf", slotID: seeded.slotA)) }
            guard case .claimed(let claimR) = try await db.inTransaction({
                try Schema12Slot.claimSlot($0, accountID: "a", slotID: seeded.slotA, expectedVersion: "v-R",
                                           expectedPrepGeneration: 2, permit: .isolatedStore("a"), nowMs: 2_100)
            }) else { return }

            try await db.inTransaction { writer in
                try Schema12Slot.confirmClaimedCipherSlot(
                    writer, claim: claimR,
                    serverCipher: TestDBFactory.makeCipher(id: "item-1", accountID: "a", revisionDate: Schema12SlotTests.revR),
                    confirmedRevision: Schema12SlotTests.revR, confirmedBase: Data("base-after-R".utf8)
                )
                if !committed { Darwin._exit(88) }
            }
            Darwin._exit(88)
        }

        let db = try Self.open(url)
        try await Self.verifyIntegrity(db)
        try await db.inTransaction { try Schema12Slot.recoverInterruptedAttempts($0) }

        let queue = try await db.inTransaction { try Schema12Slot.queueForEntity($0, accountID: "a", entityType: .cipher, entityID: "item-1") }
        let working = try #require(try await db.cipher(id: "item-1", accountID: "a"))
        let receiptB = try #require(try await db.inTransaction { try Schema12Slot.importReceipt($0, accountID: "a", receiptID: "rcpt-B") })

        if committed {
            #expect(queue.map(\.activeVersion) == ["v-B", "v-C"])
            #expect(queue[0].prepGeneration == 2 && queue[0].prepState == .ready && queue[0].dispatchRevision == Self.revR)
            #expect(working.revisionDate == Self.revR && working.archivedDate == "t1")
            #expect(receiptB.liveSlotID == queue[0].slotID && receiptB.liveVersion == "v-B" && !receiptB.settled)
            #expect(try await db.inTransaction { try Schema12Slot.queryInt($0, "SELECT count(*) FROM slot_resolution_receipt WHERE decision_id='dec-cf';") } == 1)
        } else {
            #expect(queue.map(\.activeVersion) == ["v-R", "v-B", "v-C"] && queue[0].prepState == .review)
            #expect(queue[1].prepGeneration == 1 && queue[1].prepState == .waiting && queue[1].dispatchRevision == nil)
            #expect(working.revisionDate == Self.rev0)
            #expect(receiptB.liveSlotID == queue[1].slotID && receiptB.liveVersion == "v-B" && !receiptB.settled)
            #expect(try await db.inTransaction { try Schema12Slot.attempt($0, accountID: "a", slotID: queue[0].slotID)?.state } == .uncertain)
            #expect(try await db.inTransaction {
                try Schema12Slot.claimSlot($0, accountID: "a", slotID: queue[0].slotID, expectedVersion: "v-R",
                                           expectedPrepGeneration: 2, permit: .isolatedStore("a"), nowMs: 9_999)
            } == .skipped(.uncertain))
        }
        try await Self.verifyIntegrity(db)
        try await db.suspendAndClose()
    }
    #endif
}
