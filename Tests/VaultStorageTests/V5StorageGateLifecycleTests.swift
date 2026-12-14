import Foundation
import SQLCipher
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore
#if os(macOS)
import Darwin
#endif

@Suite("V5 storage gate: writer, routing and activation boundaries")
struct V5StorageGateLifecycleTests {
    private static let key = TestDBFactory.makePassphrase()

    @Test func sessionRetirementDoesNotConsumeIntentOrDebt() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("sessions.sqlite"), passphrase: Self.key)
        let env = try ServerEnvironment(baseURL: #require(URL(string: "https://first.example.test")))
        let id = try await db.resolveAccount(environment: env, subject: RemoteUserID(rawValue: "subject")).rawValue
        try await db.upsertAccount(TestDBFactory.makeAccount(id: id, serverURL: env.baseURL.absoluteString))
        let first = AccountSessionLease(accountID: id, generation: 1)
        try await db.upsertSession(AccountSessionRow(accountID: id, sessionID: first.sessionID, isActive: true))
        try await db.activateWriter(first)
        let route = try await db.syncRoute(accountID: id)
        let permit = SyncWritePermit.host(first, route)
        let command = try await db.withSyncPermit(permit) { writer in
            try writer.gateSQL(StorageGate.ddl)
            let draft = OutboxDraft(accountID: id, opType: .create, entityType: .folder, entityID: "local", payloadJSON: "{}")
            try writer.upsertFolders([FolderRow(id: "local", accountID: id, revisionDate: "r1")])
            let command = try writer.enqueueOutbox(draft)
            try writer.gateIntent(account: id, command: command, version: "input", envelope: .folder)
            try writer.gateSQL("""
                INSERT INTO scope_coverage(account_id,scope,epoch,context,basis,result,reason)
                SELECT id,'sends','old','origin','enumerate','incomplete','missing' FROM account;
                INSERT INTO verification_obligation(account_id,scope,owner_version,generation,due,rounds)
                SELECT id,'sends','old','repair',500,4 FROM account;
                INSERT INTO resolution_receipt SELECT id,'past','previous','copy','local',1000 FROM account;
                """)
            return command
        }
        await db.fenceWriter(accountID: id)
        await #expect(throws: VaultCoreError.locked) {
            try await db.withSyncPermit(permit) { try $0.clearOutbox(id: command, accountID: id) }
        }
        let unlocked = AccountSessionLease(accountID: id, sessionID: first.sessionID, generation: 2)
        try await db.activateWriter(unlocked)
        await #expect(throws: VaultCoreError.locked) { try await db.requireSyncPermit(permit) }
        let unlockedPermit = SyncWritePermit.host(unlocked, route)
        try await db.requireSyncPermit(unlockedPermit)
        await db.fenceWriter(accountID: id)
        #expect(try await db.removeSession(accountID: id, sessionID: unlocked.sessionID))
        try await db.reopen(passphrase: Self.key)
        #expect(try await db.session(accountID: id) == nil)
        #expect(try await db.gateEnvelope(account: id, command: command) == .folder)
        #expect(try await db.gateInt("SELECT rounds FROM verification_obligation;") == 4)
        #expect(try await db.gateInt("SELECT count(*) FROM resolution_receipt;") == 1)
        let same = try await db.resolveAccount(environment: env, subject: route.subject)
        #expect(same.rawValue == id)
        let next = AccountSessionLease(accountID: id, generation: 3)
        try await db.upsertSession(AccountSessionRow(accountID: id, sessionID: next.sessionID, isActive: true))
        try await db.activateWriter(next)
        await #expect(throws: VaultCoreError.locked) { try await db.requireSyncPermit(unlockedPermit) }
        let replacement = "{\"version\":\"\(UUID().uuidString)\"}"
        try await db.setPreferenceJSON(replacement, forKey: VaultContainer.homelabConfigPreferenceKey(for: id))
        await #expect(throws: VaultCoreError.locked) { try await db.requireSyncPermit(.host(next, route)) }
        let current = try await db.syncRoute(accountID: id)
        try await db.requireSyncPermit(.host(next, current))
        #expect(try await db.gateInt("SELECT rounds FROM verification_obligation;") == 4)

        // An unrelated account must not lose coverage, repair work or receipts.
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "sibling"))
        try await db.inTransaction { writer in
            try writer.gateSQL("""
                INSERT INTO scope_coverage(account_id,scope,epoch,context,basis,result,reason)
                VALUES ('sibling','sends','old','origin','enumerate','incomplete','missing');
                INSERT INTO verification_obligation(account_id,scope,owner_version,generation,due,rounds)
                VALUES ('sibling','sends','old','repair',500,4);
                INSERT INTO resolution_receipt VALUES ('sibling','past','previous','copy','local',1000);
                """)
        }
        // Exercise SQL cutover only, not destination login or Keychain installation.
        let destination = try ServerRoute(ServerEnvironment(baseURL: #require(URL(string: "https://second.example.test"))))
        let source = try await db.relocationSource(lease: next, destination: destination)
        try #require(source.blocked == 0 && source.changes.count == 1)
        let preview = ServerRelocationPreview(accountID: id, sourceURL: env.baseURL.absoluteString,
                                               destinationURL: destination.base, identityURL: destination.identity,
                                               apiURL: destination.api, otherAccountsOnSource: 0, queuedChanges: 1,
                                               blockedChanges: 0, stagedEvents: 0, unfinishedImports: 0, pendingUploads: 0)
        let ticket = RelocationTicket(preview: preview, lease: next, source: source, destination: destination,
                                      deadline: .now + .seconds(300))
        let activation = RelocationActivation(ticket: ticket, configJSON: "{\"version\":\"\(UUID().uuidString)\"}")
        try await db.freezeRelocation(ticket)
        let moved = AccountSessionLease(accountID: id, generation: 4)
        for rollback in [true, false] {
            do {
                try await db.inTransaction { writer in
                    try writer.activateRelocation(activation)
                    // The candidate must explicitly invalidate source proofs even
                    // on an exclusive move that reuses the old profile ID.
                    for sql in ["DELETE FROM scope_coverage WHERE account_id=?;", "DELETE FROM resolution_receipt WHERE account_id=?;"] {
                        let remove = try writer.prepareWrite(sql)
                        try remove.bind(id, at: 1)
                        try remove.stepDone()
                    }
                    try writer.upsertAccount(TestDBFactory.makeAccount(id: id, serverURL: destination.base))
                    try writer.upsertSession(AccountSessionRow(accountID: id, sessionID: moved.sessionID, isActive: true))
                    if rollback { throw StorageGate.Fault.rollback }
                }
            } catch StorageGate.Fault.rollback { try #require(rollback) }
            #expect(try await db.gateInt("SELECT count(*) FROM verification_obligation;") == (rollback ? 2 : 1))
            #expect(try await db.gateInt("SELECT count(*) FROM resolution_receipt;") == (rollback ? 2 : 1))
            #expect(try await db.gateInt("SELECT rounds FROM verification_obligation WHERE account_id='sibling';") == 4)
            #expect(try await db.gateInt("SELECT count(*) FROM resolution_receipt WHERE account_id='sibling';") == 1)
            #expect(try await db.gateEnvelope(account: id, command: command) == .folder)
        }
        try await db.activateWriter(moved)
        await #expect(throws: VaultCoreError.locked) { try await db.requireSyncPermit(.host(moved, current)) }
        let movedRoute = try await db.syncRoute(accountID: id)
        #expect(movedRoute.profile == current.profile && movedRoute.version != current.version)
        try await db.requireSyncPermit(.host(moved, movedRoute))
        #expect(try await db.gateInt("SELECT count(*) FROM pragma_foreign_key_check;") == 0)
        try await db.suspendAndClose()
    }

    #if os(macOS)
    @Test(arguments: [false, true]) func interruptedCandidateActivation(_ committed: Bool) async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let source = dir.appendingPathComponent("source.sqlite")
        let staging = dir.appendingPathComponent("staging.sqlite")
        let original = try VaultDatabase(databaseURL: source, passphrase: Self.key)
        try await original.upsertAccount(TestDBFactory.makeAccount())
        _ = try await original.enqueueOutbox(OutboxDraft(accountID: "acct-1", opType: .create, entityType: .folder,
                                                         entityID: "kept", payloadJSON: "{}"))
        try await original.suspendAndClose()
        // A separate disposable file, never the source. The version marker
        // and all DDL must commit or roll back together on actual termination.
        _ = try await #require(processExitsWith: .exitCode(85)) { [staging = staging as URL, committed = committed as Bool] in
            let db = try VaultDatabase(databaseURL: staging, passphrase: TestDBFactory.makePassphrase())
            try await db.inTransaction { writer in
                try writer.gateSQL(StorageGate.ddl)
                try writer.gateSQL("PRAGMA user_version = 12;")
                if !committed { Darwin._exit(85) }
            }
            Darwin._exit(85)
        }
        let before = try VaultDatabase(databaseURL: source, passphrase: Self.key)
        #expect(try await before.schemaVersion() == 11)
        #expect(try await before.outbox(accountID: "acct-1").map(\.entityID) == ["kept"])
        try await before.suspendAndClose()
        try inspectStaging(staging, committed: committed)
        if committed {
            do {
                _ = try VaultDatabase(databaseURL: staging, passphrase: Self.key)
                Issue.record("Schema 11 writer accepted the candidate")
            } catch VaultStorageError.migrationFailed(let version, _) { #expect(version == 12) }
        } else {
            let rolledBack = try VaultDatabase(databaseURL: staging, passphrase: Self.key)
            #expect(try await rolledBack.schemaVersion() == 11)
            try await rolledBack.suspendAndClose()
        }
    }

    private func inspectStaging(_ file: URL, committed: Bool) throws {
        var handle: OpaquePointer?
        try #require(sqlite3_open_v2(file.path, &handle, SQLITE_OPEN_READONLY, nil) == SQLITE_OK)
        let opened = try #require(handle)
        defer { sqlite3_close_v2(opened) }
        try VaultDatabase.applySQLCipherKey(db: opened, passphrase: Self.key)
        #expect(try SchemaMigrations.userVersion(of: opened) == (committed ? 12 : 11))
        let tables = try SQLiteStatement(db: opened, sql: """
            SELECT count(*) FROM sqlite_master WHERE type='table'
            AND name IN ('command_intent','scope_coverage','verification_obligation','resolution_receipt');
            """)
        try #require(try tables.step() == .row)
        #expect(tables.int(at: 0) == (committed ? 4 : 0))
        let check = try SQLiteStatement(db: opened, sql: "PRAGMA integrity_check;")
        try #require(try check.step() == .row)
        #expect(check.text(at: 0) == "ok")
    }
    #endif
}
