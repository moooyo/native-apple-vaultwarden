import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore
#if os(macOS)
import Darwin
#endif

@Suite("V5 storage gate: synthetic host representation, no installed-store migration")
struct V5StorageGateTests {
    private static let base = StorageGate.Envelope(deleted: .absent, archived: .present("t1"), parent: .unknown,
                                                   owner: .notApplicable, predecessor: nil, protection: .keep)
    private static let debt = """
        INSERT INTO scope_coverage(account_id, scope, epoch, context, basis, result, reason)
        VALUES ('a','sends','s1','route1','enumerate','deferred','localChange');
        INSERT INTO verification_obligation(account_id,scope,owner_version,generation,due)
        VALUES ('a','sends','s1','g1',100);
        """
    private static let due = """
        SELECT eligible FROM verification_obligation WHERE account_id = 'a'
        AND reservation IS NULL AND review_reason IS NULL ORDER BY eligible LIMIT 1;
        """

    private static func open(_ url: URL) throws -> VaultDatabase {
        try VaultDatabase(databaseURL: url, passphrase: TestDBFactory.makePassphrase())
    }

    private static func install(_ db: VaultDatabase) async throws {
        try await db.inTransaction { writer in
            try writer.gateSQL(StorageGate.ddl)
            try writer.upsertAccounts([TestDBFactory.makeAccount(id: "a"), TestDBFactory.makeAccount(id: "b")])
        }
    }

    private func fixture(_ body: (VaultDatabase) async throws -> Void) async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try Self.open(dir.appendingPathComponent("design.sqlite"))
        do {
            try await Self.install(db)
            try await body(db)
            #expect(try await db.gateInt("SELECT count(*) FROM pragma_foreign_key_check;") == 0)
            try await db.suspendAndClose()
        } catch { try? await db.suspendAndClose(); throw error }
    }

    // A characterization, not a requirement to keep this lossy encoding in the next host format.
    @Test func schema11AncestorAndAttemptLimits() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try Self.open(dir.appendingPathComponent("baseline.sqlite"))
        #expect(try await db.schemaVersion() == 11)
        #expect(VaultSearchIndexDatabase.schemaVersion == 5)
        let name = TestDBFactory.makeEncString().stringValue
        let active = TestDBFactory.makeCipher(id: "item", encName: name)
        let hidden = TestDBFactory.makeCipher(id: "item", deletedDate: "t0", archivedDate: "t1", encName: name)
        let first = try #require(VaultContainer.encodeBaseOutboxPayload(from: active))
        let second = try #require(VaultContainer.encodeBaseOutboxPayload(from: hidden))
        #expect(active != hidden && first == second)
        let account = "acct-1"
        try await db.upsertAccount(TestDBFactory.makeAccount())
        let draft = OutboxDraft(accountID: account, opType: .update, entityType: .cipher, entityID: active.id,
                                payloadJSON: first, lastKnownRevisionDate: active.revisionDate, basePayloadJSON: second)
        _ = try await db.enqueueOutbox(draft)
        let row = try #require(try await db.outbox(accountID: account).first)
        let claim = try #require(try await db.beginAttempt(row, permit: .isolatedStore(account)))
        try await db.commitAttempt(claim) { writer in
            try writer.setSyncState(SyncStateRow(accountID: account))
            try writer.clearOutbox(id: row.id, accountID: account)
        }
        try await db.reopen(passphrase: TestDBFactory.makePassphrase())
        let state = try #require(try await db.syncState(accountID: account))
        #expect(state.lastRevisionDate == nil)
        #expect(try await !db.hasAttempt(commandID: row.id))
        #expect(try await db.deliveryWakeupPlan(accountID: account, now: Date()) == .idle)
        try await db.suspendAndClose()
    }

    @Test func fieldStatesSurviveTombstoneAndReopen() async throws {
        try await fixture { db in
            let changes: [StorageGate.Change] = [.keep, .replace(Data([0x01, 0x02])), .clear]
            let expected = changes.enumerated().map { n, change in
                StorageGate.Envelope(deleted: .absent, archived: .present("t1"), parent: .unknown,
                                     owner: .notApplicable, predecessor: n == 0 ? nil : "v\(n-1)", protection: change)
            }
            let ids = try await db.inTransaction { writer in
                try writer.upsertCiphers([TestDBFactory.makeCipher(id: "item", accountID: "a")])
                let ids = try expected.enumerated().map { n, value in
                    let id = try writer.enqueueOutbox(OutboxDraft(accountID: "a", opType: n == 2 ? .delete : .update,
                                                                  entityType: .cipher, entityID: "item", payloadJSON: "{}"))
                    try writer.gateIntent(account: "a", command: id, version: "v\(n)", envelope: value)
                    return id
                }
                try writer.deleteCipher(id: "item", accountID: "a")
                return ids
            }
            try await db.reopen(passphrase: TestDBFactory.makePassphrase())
            #expect(try await db.cipher(id: "item", accountID: "a") == nil)
            for (id, value) in zip(ids, expected) {
                #expect(try await db.gateEnvelope(account: "a", command: id) == value)
                #expect(try await db.gateEnvelope(account: "b", command: id) == nil)
            }
            await #expect(throws: VaultStorageError.self) {
                try await db.gateSQL("UPDATE command_intent SET version = 'changed';")
            }
            await #expect(throws: VaultStorageError.self) {
                try await db.gateIntent(account: "b", command: ids[0], version: "foreign", envelope: Self.base)
            }
            try await db.clearOutbox(id: ids[0], accountID: "a")
            #expect(try await db.gateEnvelope(account: "a", command: ids[0]) == nil)
            #expect(try await db.gateEnvelope(account: "a", command: ids[1]) == expected[1])
        }
    }

    @Test func revisionIdentitySurvivesWithoutDateConversion() async throws {
        // Repeated Date conversions can shift a wire revision even with a millisecond source.
        // Also keep distinct higher-precision tokens that collapse to the same millisecond.
        let revisions = ["2026-12-15T01:01:01.005Z", "2026-12-15T01:01:01.0050001Z",
                         "2026-12-15T01:01:01.0050002Z", "opaque-v4"]
        try await fixture { db in
            try await db.inTransaction { writer in
                for (index, revision) in revisions.enumerated() {
                    let command = try writer.enqueueOutbox(OutboxDraft(
                        accountID: "a", opType: .update, entityType: .send, entityID: "send-\(index)",
                        payloadJSON: "{}", lastKnownRevisionDate: revision))
                    try writer.gateIntent(account: "a", command: command, version: "v\(index)", envelope: Self.base)
                }
                let stmt = try writer.prepareWrite("""
                    INSERT INTO scope_coverage(account_id,scope,epoch,context,basis,result,marker,applied_at)
                    VALUES ('a','sends','epoch','route','revision','applied',?,10);
                    """)
                try stmt.bind(revisions[0], at: 1)
                try stmt.stepDone()
            }
            for _ in 0..<3 {
                try await db.reopen(passphrase: TestDBFactory.makePassphrase())
                let stored = try await db.outbox(accountID: "a")
                #expect(stored.compactMap(\.lastKnownRevisionDate) == revisions)
                let marker = try await db.inTransaction { writer -> String? in
                    let stmt = try writer.prepare("SELECT marker FROM scope_coverage WHERE account_id='a' AND scope='sends';")
                    guard try stmt.step() == .row else { return nil }
                    return stmt.text(at: 0)
                }
                #expect(marker == revisions[0])
            }
        }
    }

    @Test func scopeRepairIsIndependentOfCommandLifetime() async throws {
        try await fixture { db in
            let command = try await db.enqueueOutbox(OutboxDraft(accountID: "a", opType: .create,
                                                                 entityType: .folder, entityID: "one", payloadJSON: "{}"))
            try await db.gateIntent(account: "a", command: command, version: "v1", envelope: Self.base)
            try await db.inTransaction { writer in
                try writer.gateSQL(Self.debt)
                try writer.gateSQL("""
                    INSERT INTO verification_obligation(account_id,command_id,owner_version,generation,due,server_floor)
                    VALUES ('a',\(command),'v1','command1',20,70);
                    INSERT INTO scope_coverage(account_id, scope, epoch, context, basis, result, marker, applied_at)
                    VALUES ('a','ciphers','i1','route1','revision','applied','m1',10);
                    INSERT INTO scope_coverage(account_id, scope, epoch, context, basis, result, applied_at, valid_until)
                    VALUES ('b','sends','s1','route2','bounded','overlay',10,50);
                    """)
            }
            #expect(try await db.gateInt(Self.due) == 70)
            #expect(try await db.gateInt("SELECT count(*) FROM scope_coverage WHERE valid_until > 49;") == 1)
            #expect(try await db.gateInt("SELECT count(*) FROM scope_coverage WHERE valid_until > 50;") == 0)
            try await db.clearOutbox(id: command, accountID: "a")
            try await db.reopen(passphrase: TestDBFactory.makePassphrase())
            #expect(try await db.outbox(accountID: "a").isEmpty)
            #expect(try await db.gateInt(Self.due) == 100)
            #expect(try await db.gateInt("SELECT count(*) FROM verification_obligation;") == 1)
            let usesIndex = try await db.inTransaction { writer in
                let statement = try writer.prepare("EXPLAIN QUERY PLAN " + Self.due)
                while try statement.step() == .row {
                    if statement.text(at: 3)?.contains("verification_due") == true { return true }
                }
                return false
            }
            #expect(usesIndex)
            try await db.deleteAccount(id: "a")
            #expect(try await db.gateInt("SELECT count(*) FROM scope_coverage WHERE account_id='b';") == 1)
            #expect(try await db.gateInt("SELECT count(*) FROM scope_coverage WHERE account_id='a';") == 0)
            #expect(try await db.gateInt("SELECT count(*) FROM verification_obligation;") == 0)
        }
    }

    private static func reviewFixture(_ db: VaultDatabase) async throws {
        try await install(db)
        try await db.inTransaction { writer in
            let name = TestDBFactory.makeEncString("local")
            try writer.upsertFolders([FolderRow(id: "source", accountID: "a", encName: name.stringValue, revisionDate: "r1")])
            let head = try writer.enqueueOutbox(OutboxDraft(accountID: "a", opType: .update, entityType: .folder,
                                                           entityID: "source", payloadJSON: try OutboxFolderPayload(name: name).encodedJSON(),
                                                           lastKnownRevisionDate: "r1", issue: .updateConflict))
            try writer.gateIntent(account: "a", command: head, version: "original", envelope: .folder)
            try writer.gateSQL(debt)
        }
    }

    @Test func deletingProtectedInputAndReusingChoiceAreRejected() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try Self.open(dir.appendingPathComponent("review.sqlite"))
        try await Self.reviewFixture(db)
        await #expect(throws: VaultStorageError.self) {
            try await db.gateSQL("DELETE FROM command_intent WHERE account_id='a' AND version='original';")
        }
        let copy = try await db.inTransaction { try StorageGate.copy($0, decision: "choice") }
        await #expect(throws: VaultStorageError.self) {
            try await db.gateSQL("UPDATE resolution_receipt SET result_id='other' WHERE account_id='a';")
        }
        #expect(try await db.inTransaction { try StorageGate.copy($0, decision: "choice", now: 999) } == copy)
        await #expect(throws: StorageGate.Fault.stale) {
            _ = try await db.inTransaction { try StorageGate.copy($0, decision: "choice", now: 1000) }
        }
        await #expect(throws: StorageGate.Fault.stale) {
            _ = try await db.inTransaction { try StorageGate.copy($0, decision: "other") }
        }
        let next = try #require(try await db.outbox(accountID: "a").first)
        #expect(next.entityID == copy)
        let claim = try #require(try await db.beginAttempt(next, permit: .isolatedStore("a")))
        await #expect(throws: VaultStorageError.self) {
            try await db.gateSQL("DELETE FROM command_intent WHERE account_id='a';")
        }
        try await db.commitAttempt(claim) { writer in
            try writer.finalizeFolderOutboxWrite(expected: next, serverFolder: FolderRow(
                id: "wire", accountID: "a", encName: TestDBFactory.makeEncString("local").stringValue, revisionDate: "r3"))
        }
        try await db.deleteAccount(id: "a")
        #expect(try await db.gateInt("SELECT count(*) FROM resolution_receipt;") == 0)
        #expect(try await db.gateInt("SELECT count(*) FROM command_intent;") == 0)
        #expect(try await db.gateInt("SELECT count(*) FROM scope_coverage;") == 0)
        #expect(try await db.gateInt("SELECT count(*) FROM verification_obligation;") == 0)
        #expect(try await db.account(id: "b") != nil)
        try await db.suspendAndClose()
    }

    @Test func rollbackOfCoverageAndDecision() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try Self.open(dir.appendingPathComponent("rollback.sqlite"))
        try await Self.reviewFixture(db)
        try await db.inTransaction { writer in
            try writer.setSyncState(SyncStateRow(accountID: "a"))
            do {
                try writer.transaction {
                    _ = try StorageGate.copy(writer, decision: "choice")
                    try writer.gateSQL("DELETE FROM scope_coverage WHERE account_id='a';")
                    try writer.setSyncState(SyncStateRow(accountID: "a", lastRevisionDate: "m1"))
                    throw StorageGate.Fault.rollback
                }
            } catch StorageGate.Fault.rollback { }
        }
        try await db.reopen(passphrase: TestDBFactory.makePassphrase())
        #expect(try await db.folders(accountID: "a").count == 1)
        #expect(try await db.outbox(accountID: "a").first?.issue == .updateConflict)
        #expect(try await db.gateInt("SELECT count(*) FROM resolution_receipt;") == 0)
        #expect(try await db.gateInt(Self.due) == 100)
        let state = try #require(try await db.syncState(accountID: "a"))
        #expect(state.lastRevisionDate == nil)
        try await db.suspendAndClose()
    }

    @Test func sendApplicationRequiresCurrentGenerationAndAtomicReceipt() async throws {
        try await fixture { db in
            let old = TestDBFactory.makeSendResponse(id: "one")
            let removed = TestDBFactory.makeSendResponse(id: "two")
            let changed = TestDBFactory.makeSendResponse(id: "one", name: "local")
            _ = try await db.cacheSends([old, removed], accountID: "a", update: .completeListing)
            let captured = try await db.sendCacheGeneration(accountID: "a")
            let ancestor = String(decoding: try BitwardenJSON.encoder().encode(old), as: UTF8.self)
            let command = try await db.inTransaction { writer in
                let op = OutboxDraft(accountID: "a", opType: .update, entityType: .send, entityID: old.id,
                                     payloadJSON: "{}", basePayloadJSON: ancestor)
                let receipt = try writer.enqueueSendMutation(accountID: "a", draft: op, optimisticSend: changed)
                guard let command = receipt.outboxRowID else { throw StorageGate.Fault.stale }
                try writer.gateIntent(account: "a", command: command, version: "edit", envelope: Self.base)
                try writer.setSyncState(SyncStateRow(accountID: "a"))
                try writer.gateSQL(Self.debt)
                return command
            }
            let current = try await db.sendCacheGeneration(accountID: "a")
            try #require(current != captured)
            for stage in ["stale", "rollback", "applied"] {
                do {
                    try await db.inTransaction { writer in
                        guard try writer.cacheSendsInCurrentTransaction([old], accountID: "a", update: .completeListing,
                                                                       ifUnchangedSince: stage == "stale" ? captured : current) != nil
                        else { throw StorageGate.Fault.stale }
                        try writer.gateSQL("""
                            DELETE FROM verification_obligation WHERE account_id='a' AND scope='sends' AND owner_version='s1';
                            UPDATE scope_coverage SET result='overlay', applied_at=200, reason=NULL
                            WHERE account_id='a' AND scope='sends' AND epoch='s1' AND context='route1';
                            """)
                        guard try writer.changes() == 1 else { throw StorageGate.Fault.stale }
                        // This fixture models a single required scope.
                        try writer.setSyncState(SyncStateRow(accountID: "a", lastRevisionDate: "m2"))
                        if stage == "rollback" { throw StorageGate.Fault.rollback }
                    }
                    #expect(stage == "applied")
                } catch StorageGate.Fault.stale { #expect(stage == "stale") }
                catch StorageGate.Fault.rollback { #expect(stage == "rollback") }
                try await db.reopen(passphrase: TestDBFactory.makePassphrase())
                let applied = stage == "applied"
                #expect(try await db.gateInt("SELECT count(*) FROM scope_coverage WHERE result='overlay';") == (applied ? 1 : 0))
                #expect(try await db.gateInt("SELECT count(*) FROM verification_obligation;") == (applied ? 0 : 1))
                #expect(try await db.syncState(accountID: "a")?.lastRevisionDate == (applied ? "m2" : nil))
                #expect(try await (db.cachedSend(id: removed.id, accountID: "a") == nil) == applied)
                #expect(try await db.cachedSend(id: old.id, accountID: "a")?.name == changed.name)
            }
            try await db.inTransaction { writer in
                try writer.clearSendCache(accountID: "a")
                try writer.setSyncState(SyncStateRow(accountID: "a"))
                try writer.gateSQL("""
                    UPDATE scope_coverage SET epoch='s2', result='deferred', applied_at=NULL, reason='evicted'
                    WHERE account_id='a' AND scope='sends';
                    INSERT INTO verification_obligation(account_id,scope,owner_version,generation,due)
                    VALUES ('a','sends','s2','g2',100);
                    """)
            }
            try await db.reopen(passphrase: TestDBFactory.makePassphrase())
            #expect(try await db.outbox(accountID: "a").first?.basePayloadJSON == ancestor)
            #expect(try await db.gateEnvelope(account: "a", command: command) == Self.base)
            #expect(try await db.cachedSend(id: old.id, accountID: "a")?.name == changed.name)
            #expect(try await db.gateInt(Self.due) == 100)
        }
    }

    @Test func reserveOnceAndRejectStaleSettlements() async throws {
        try await fixture { db in
            try await db.inTransaction { writer in
                try writer.gateSQL(Self.debt)
                try writer.gateSQL("UPDATE verification_obligation SET server_floor=300;")
            }
            let early = try await db.inTransaction {
                try StorageGate.reserve($0, generation: "g1", token: "early", now: 299, next: 400)
            }
            #expect(!early)
            let winners = try await withThrowingTaskGroup(of: String?.self) { group in
                for token in ["first", "second"] {
                    group.addTask {
                        let won = try await db.inTransaction {
                            try StorageGate.reserve($0, generation: "g1", token: token, now: 300, next: 400)
                        }
                        return won ? token : nil
                    }
                }
                var tokens = [String]()
                for try await token in group { if let token { tokens.append(token) } }
                return tokens
            }
            try #require(winners.count == 1)
            let token = winners[0]
            #expect(try await db.gateInt("SELECT rounds FROM verification_obligation;") == 1)
            #expect(try await db.inTransaction { try StorageGate.settleUnchanged($0, generation: "g1", token: token) })
            #expect(try await !db.inTransaction { try StorageGate.settleUnchanged($0, generation: "g1", token: token) })
            try await db.gateSQL("UPDATE verification_obligation SET generation='g2', reservation='current', rounds=9;")
            #expect(try await !db.inTransaction { try StorageGate.settleUnchanged($0, generation: "g1", token: "current") })
            #expect(try await db.inTransaction { try StorageGate.settleUnchanged($0, generation: "g2", token: "current") })
            #expect(try await db.gateInt(Self.due) == 400)
        }
    }

    #if os(macOS)
    @Test(arguments: [false, true]) func inventoryAtProcessExit(_ committed: Bool) async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let url = dir.appendingPathComponent("inventory.sqlite")
        _ = try await #require(processExitsWith: .exitCode(86)) { [url = url as URL, committed = committed as Bool] in
            let db = try V5StorageGateTests.open(url)
            try await V5StorageGateTests.install(db)
            try await db.inTransaction { writer in
                try writer.gateSQL(V5StorageGateTests.debt)
                try writer.setSyncState(SyncStateRow(accountID: "a"))
                _ = try writer.cacheSendsInCurrentTransaction([TestDBFactory.makeSendResponse(id: "removed")],
                                                              accountID: "a", update: .completeListing)
            }
            try await db.inTransaction { writer in
                _ = try writer.cacheSendsInCurrentTransaction([], accountID: "a", update: .completeListing)
                try writer.gateSQL("""
                    DELETE FROM verification_obligation WHERE account_id='a' AND scope='sends';
                    UPDATE scope_coverage SET result='applied', reason=NULL, applied_at=200
                    WHERE account_id='a' AND scope='sends';
                    """)
                try writer.setSyncState(SyncStateRow(accountID: "a", lastRevisionDate: "m2"))
                if !committed { Darwin._exit(86) }
            }
            Darwin._exit(86)
        }
        let db = try Self.open(url)
        let marker = try #require(try await db.syncState(accountID: "a"))
        #expect(marker.lastRevisionDate == (committed ? "m2" : nil))
        #expect(try await db.gateInt("SELECT count(*) FROM scope_coverage WHERE result='applied';") == (committed ? 1 : 0))
        #expect(try await db.gateInt("SELECT count(*) FROM verification_obligation;") == (committed ? 0 : 1))
        #expect(try await (db.cachedSend(id: "removed", accountID: "a") == nil) == committed)
        try await db.suspendAndClose()
    }

    @Test(arguments: ["before", "reserved", "settled"]) func lastVerificationAtProcessExit(_ stage: String) async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let url = dir.appendingPathComponent("verification.sqlite")
        _ = try await #require(processExitsWith: .exitCode(84)) { [url = url as URL, stage = stage as String] in
            let db = try V5StorageGateTests.open(url)
            try await V5StorageGateTests.install(db)
            let id = try await db.enqueueOutbox(OutboxDraft(accountID: "a", opType: .create, entityType: .folder,
                                                           entityID: "one", payloadJSON: "{}"))
            try await db.gateIntent(account: "a", command: id, version: "input", envelope: .folder)
            guard let head = try await db.outbox(accountID: "a").first,
                  let claim = try await db.beginAttempt(head, permit: .isolatedStore("a")) else { return }
            try await db.commitAttempt(claim) { writer in
                guard try writer.setOutboxIssue(expected: head, issue: .unconfirmedCreate) else { throw StorageGate.Fault.stale }
                try writer.deferAttempt(claim, now: Date(timeIntervalSince1970: 1), ambiguous: true)
                try writer.gateSQL("""
                    INSERT INTO verification_obligation(account_id,command_id,owner_version,generation,rounds,due)
                    VALUES ('a',\(id),'input','command',7,10000);
                    """)
                try writer.gateSQL(V5StorageGateTests.debt)
            }
            try await db.inTransaction { writer in
                guard try StorageGate.reserve(writer, generation: "command", token: "last", now: 10000, next: 12000) else {
                    throw StorageGate.Fault.stale
                }
                if stage == "before" { Darwin._exit(84) }
            }
            if stage == "settled" {
                _ = try await db.inTransaction { try StorageGate.settleUnchanged($0, generation: "command", token: "last") }
            }
            Darwin._exit(84)
        }
        let db = try Self.open(url)
        let reserved = try await db.gateInt("SELECT count(*) FROM verification_obligation WHERE reservation='last';")
        #expect(reserved == (stage == "reserved" ? 1 : 0))
        // The previous owner is known dead. Do not refund its last check.
        let recovered = try await db.inTransaction { try StorageGate.settleUnchanged($0, generation: "command", token: "last") }
        #expect(recovered == (stage == "reserved"))
        let count = try await db.gateInt("SELECT rounds FROM verification_obligation WHERE command_id IS NOT NULL;")
        #expect(count == (stage == "before" ? 7 : 8))
        #expect(try await db.gateInt("SELECT count(*) FROM verification_obligation WHERE review_reason='exhausted';") == (stage == "before" ? 0 : 1))
        #expect(try await db.gateInt("SELECT attempt_count FROM command_attempt WHERE state='uncertain';") == 1)
        #expect(try await db.gateInt(Self.due) == 100)
        let allowed = try await db.inTransaction {
            try StorageGate.reserve($0, generation: "command", token: "again", now: 13000, next: 16000)
        }
        #expect(allowed == (stage == "before"))
        try await db.suspendAndClose()
    }

    @Test(arguments: [false, true]) func copyReceiptAtProcessExit(_ committed: Bool) async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let url = dir.appendingPathComponent("copy.sqlite")
        _ = try await #require(processExitsWith: .exitCode(83)) { [url = url as URL, committed = committed as Bool] in
            let db = try V5StorageGateTests.open(url)
            try await V5StorageGateTests.reviewFixture(db)
            try await db.inTransaction { writer in
                _ = try StorageGate.copy(writer, decision: "choice")
                if !committed { Darwin._exit(83) }
            }
            Darwin._exit(83)
        }
        let db = try Self.open(url)
        #expect(try await db.folders(accountID: "a").count == (committed ? 2 : 1))
        #expect(try await db.gateInt("SELECT count(*) FROM resolution_receipt;") == (committed ? 1 : 0))
        let copy = try await db.inTransaction { try StorageGate.copy($0, decision: "choice") }
        let work = try await db.outbox(accountID: "a")
        #expect(work.count == 1 && work.first?.opType == .create && work.first?.entityID == copy)
        #expect(try await db.folder(id: copy, accountID: "a")?.encName == TestDBFactory.makeEncString("local").stringValue)
        #expect(try await db.folder(id: "source", accountID: "a")?.encName == TestDBFactory.makeEncString("remote").stringValue)
        let created = try #require(work.first)
        try await db.finalizeFolderOutboxWrite(expected: created, serverFolder: FolderRow(
            id: "wire", accountID: "a", encName: TestDBFactory.makeEncString("local").stringValue, revisionDate: "r3"))
        try await db.reopen(passphrase: TestDBFactory.makePassphrase())
        #expect(try await db.inTransaction { try StorageGate.copy($0, decision: "choice") } == copy)
        #expect(try await db.outbox(accountID: "a").isEmpty)
        #expect(try await db.gateInt("SELECT count(*) FROM command_intent;") == 0)
        #expect(try await db.resolveFolderID(copy, accountID: "a") == "wire")
        let deleted = try await db.inTransaction { try StorageGate.pruneReceipts($0, account: "a", now: 1000) }
        #expect(deleted == 1)
        await #expect(throws: StorageGate.Fault.stale) {
            _ = try await db.inTransaction { try StorageGate.copy($0, decision: "choice") }
        }
        #expect(try await db.folders(accountID: "a").count == 2)
        try await db.suspendAndClose()
    }
    #endif

    @Test func receiptPruningIsScopedBoundedAndResumable() async throws {
        try await fixture { db in
            try await db.inTransaction { writer in
                try writer.gateSQL("""
                    WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<66)
                    INSERT INTO resolution_receipt
                    SELECT 'a','d'||i,'v'||i,'copy','r'||i,CASE WHEN i=66 THEN 1001 ELSE 1000 END FROM n;
                    INSERT INTO resolution_receipt VALUES ('b','d1','v1','copy','r1',999);
                    """)
            }
            for expected in [64, 1, 0] {
                let deleted = try await db.inTransaction { try StorageGate.pruneReceipts($0, account: "a", now: 1000) }
                #expect(deleted == expected)
                try await db.reopen(passphrase: TestDBFactory.makePassphrase())
            }
            #expect(try await db.gateInt("SELECT count(*) FROM resolution_receipt;") == 2)
            #expect(try await db.gateInt("SELECT expires_at FROM resolution_receipt WHERE account_id='a';") == 1001)
            #expect(try await db.gateInt("SELECT expires_at FROM resolution_receipt WHERE account_id='b';") == 999)
        }
    }

    @Test func weeklyBudgetsRemainIndependentAcrossReopen() async throws {
        try await fixture { db in
            let id = try await db.enqueueOutbox(OutboxDraft(accountID: "a", opType: .create, entityType: .folder,
                                                            entityID: "unresolved", payloadJSON: "{}", issue: .unconfirmedCreate))
            try await db.gateIntent(account: "a", command: id, version: "v1", envelope: .folder)
            try await db.inTransaction { writer in
                try writer.gateSQL(Self.debt)
                try writer.gateSQL("""
                    INSERT INTO verification_obligation(account_id,command_id,owner_version,generation,due)
                    VALUES ('a',\(id),'v1','command',100);
                    """)
            }
            let minute = 60_000
            let commandDelays = [2, 4, 8, 16, 32, 64, 128]
            let scopeDelays = [1, 5, 15, 60]
            var counts = ["command": 0, "g1": 0]
            var wakes = 0
            while wakes < 50 {
                let now = try await db.gateInt(Self.due)
                if now >= 100 + 7 * 1440 * minute { break }
                for generation in ["command", "g1"] {
                    let round = counts[generation, default: 0]
                    let seconds = generation == "command" ? (commandDelays.dropFirst(round).first ?? 128)
                        : (scopeDelays.dropFirst(round).first ?? 360) * 60
                    let token = UUID().uuidString
                    let won = try await db.inTransaction { writer in
                        try StorageGate.reserve(writer, generation: generation, token: token, now: now, next: now + seconds * 1000)
                    }
                    if won {
                        counts[generation] = round + 1
                        let settled = try await db.inTransaction { writer in
                            try StorageGate.settleUnchanged(writer, generation: generation, token: token)
                        }
                        #expect(settled)
                    }
                }
                wakes += 1
                if wakes.isMultiple(of: 6) { try await db.reopen(passphrase: TestDBFactory.makePassphrase()) }
            }
            #expect(counts == ["command": 8, "g1": 32])
            #expect(try await db.gateInt("SELECT rounds FROM verification_obligation WHERE review_reason='exhausted';") == 8)
            #expect(try await db.gateInt("SELECT rounds FROM verification_obligation WHERE scope='sends';") == 32)
            #expect(try await !db.hasAttempt(commandID: id))
        }
    }

    // The existing writer must not be combined with the candidate's frozen inputs.
    // Replace this rejection with a positive rebase test when implementing host 12.
    @Test func frozenSuccessorBlocksLegacyRebaseAtomically() async throws {
        try await fixture { db in
            try await db.inTransaction { writer in
                try writer.upsertFolders([FolderRow(id: "f", accountID: "a", revisionDate: "local")])
                for version in ["head", "tail"] {
                    let id = try writer.enqueueOutbox(OutboxDraft(accountID: "a", opType: .update,
                        entityType: .folder, entityID: "f", payloadJSON: "{}", lastKnownRevisionDate: "old"))
                    try writer.gateIntent(account: "a", command: id, version: version, envelope: .folder)
                }
            }
            let before = try await db.outbox(accountID: "a")
            try #require(before.count == 2)
            do {
                try await db.finalizeFolderOutboxWrite(expected: before[0], serverFolder: FolderRow(
                    id: "f", accountID: "a", revisionDate: "confirmed"))
                Issue.record("A frozen successor was modified in place")
            } catch VaultStorageError.constraintViolation { }
            try await db.reopen(passphrase: TestDBFactory.makePassphrase())
            #expect(try await db.outbox(accountID: "a") == before)
            #expect(try await db.folder(id: "f", accountID: "a")?.revisionDate == "local")
            #expect(try await db.gateInt("SELECT count(*) FROM command_intent;") == 2)
        }
    }

    @Test func repeatedInvalidationPreservesReservedScopeWork() async throws {
        try await fixture { db in
            try await db.inTransaction { writer in
                try writer.gateSQL(Self.debt)
                try writer.gateSQL("UPDATE verification_obligation SET rounds=3, server_floor=150, reservation='busy';")
            }
            for sql in [
                "UPDATE scope_coverage SET epoch='new' WHERE account_id='a' AND scope='sends';",
                """
                INSERT OR REPLACE INTO scope_coverage(account_id,scope,epoch,context,basis,result,reason)
                VALUES('a','sends','new','route1','enumerate','incomplete','hint');
                """
            ] {
                do {
                    try await db.gateSQL(sql)
                    Issue.record("Reinvalidation changed the owner of outstanding work")
                } catch VaultStorageError.constraintViolation { }
            }
            try await db.gateSQL("UPDATE scope_coverage SET reason='hint' WHERE account_id='a' AND scope='sends';")
            try await db.reopen(passphrase: TestDBFactory.makePassphrase())
            #expect(try await db.gateInt("""
                SELECT count(*) FROM verification_obligation WHERE account_id='a' AND scope='sends'
                AND owner_version='s1' AND generation='g1' AND rounds=3 AND eligible=150 AND reservation='busy';
                """) == 1)
        }
    }

    @Test func invalidOwnersAndFalseCoverageAreRejected() async throws {
        try await fixture { db in
            try await db.inTransaction { try $0.gateSQL(Self.debt) }
            let id = try await db.enqueueOutbox(OutboxDraft(accountID: "a", opType: .update, entityType: .cipher,
                                                            entityID: "one", payloadJSON: "{}"))
            try await db.gateIntent(account: "a", command: id, version: "s1", envelope: Self.base)
            for sql in [
                "INSERT INTO verification_obligation(account_id,owner_version,generation,due) VALUES ('a','s1','check',1);",
                "INSERT INTO verification_obligation(account_id,scope,command_id,owner_version,generation,due) VALUES ('a','sends',\(id),'s1','check',1);",
                "INSERT INTO verification_obligation(account_id,command_id,owner_version,generation,due) VALUES ('b',\(id),'s1','check',1);",
                "INSERT INTO verification_obligation(account_id,command_id,owner_version,generation,due) VALUES ('a',\(id),'stale','check',1);",
                "UPDATE verification_obligation SET account_id='b';",
                "DELETE FROM command_intent WHERE account_id='a' AND command_id=\(id);",
                "UPDATE verification_obligation SET rounds=1, reservation='';",
                "UPDATE outbox SET folder_id='other' WHERE id=\(id);",
                "UPDATE outbox SET payload_json='changed' WHERE id=\(id);",
                "UPDATE outbox SET last_known_revision_date='r2' WHERE id=\(id);",
                "UPDATE verification_obligation SET due='invalid';",
                "UPDATE verification_obligation SET rounds=-1;",
                "UPDATE verification_obligation SET review_reason='parked';",
                "UPDATE scope_coverage SET marker='unapplied';",
                "UPDATE scope_coverage SET result='applied', reason=NULL, applied_at=50, basis='revision';",
                "UPDATE scope_coverage SET result='overlay', reason=NULL, applied_at=50, basis='bounded', valid_until=50;"
            ] {
                do {
                    try await db.gateSQL(sql)
                    Issue.record("An invalid representation was accepted")
                } catch VaultStorageError.constraintViolation { }
            }
            #expect(try await db.gateInt(Self.due) == 100)
        }
    }
}
