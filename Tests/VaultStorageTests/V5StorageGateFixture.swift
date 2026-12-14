import Foundation
import VaultPrimitives
@testable import VaultCore

/// Executable design fixture, not a migration. Only installed in a fresh
/// TestDBFactory directory. Never link this SQL into the host or provider.
enum StorageGate {
    static let ddl = """
        CREATE UNIQUE INDEX outbox_owner ON outbox(account_id, id);
        CREATE TABLE command_intent (
            account_id TEXT NOT NULL,
            command_id INTEGER NOT NULL,
            version TEXT NOT NULL CHECK(length(version) > 0),
            format INTEGER NOT NULL CHECK(format = 1),
            envelope BLOB NOT NULL CHECK(typeof(envelope) = 'blob' AND length(envelope) > 0),
            PRIMARY KEY(account_id, command_id),
            UNIQUE(account_id, version),
            UNIQUE(account_id, command_id, version),
            FOREIGN KEY(account_id, command_id) REFERENCES outbox(account_id, id) ON DELETE CASCADE
        ) WITHOUT ROWID;
        CREATE TRIGGER intent_is_immutable BEFORE UPDATE ON command_intent BEGIN
            SELECT RAISE(ABORT, 'Replace an intent with a new command');
        END;

        -- Issue changes are bookkeeping, not a change to the request. The
        -- writer must explicitly replace an editable version before rebasing.
        CREATE TRIGGER freeze_versioned_input BEFORE UPDATE OF op_type, folder_id,
            payload_json, last_known_revision_date, base_payload_json ON outbox
        WHEN EXISTS (SELECT 1 FROM command_intent WHERE account_id=OLD.account_id AND command_id=OLD.id)
          AND (OLD.op_type IS NOT NEW.op_type OR OLD.folder_id IS NOT NEW.folder_id
            OR OLD.payload_json IS NOT NEW.payload_json
            OR OLD.last_known_revision_date IS NOT NEW.last_known_revision_date
            OR OLD.base_payload_json IS NOT NEW.base_payload_json)
        BEGIN
            SELECT RAISE(ABORT, 'Versioned input changed');
        END;

        CREATE TABLE scope_coverage (
            account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            scope TEXT NOT NULL CHECK(scope IN ('ciphers','folders','sends','organizations','collections','policies','attachments','domains')),
            epoch TEXT NOT NULL CHECK(length(epoch) > 0),
            context TEXT NOT NULL CHECK(length(context) > 0),
            basis TEXT NOT NULL CHECK(basis IN ('enumerate','revision','bounded')),
            result TEXT NOT NULL CHECK(result IN ('applied','overlay','deferred','incomplete')),
            marker TEXT,
            applied_at INTEGER CHECK(applied_at IS NULL OR (typeof(applied_at)='integer' AND applied_at >= 0)),
            valid_until INTEGER CHECK(valid_until IS NULL OR typeof(valid_until)='integer'),
            reason TEXT CHECK(reason IS NULL OR length(reason)>0),
            PRIMARY KEY(account_id, scope),
            UNIQUE(account_id, scope, epoch),
            CHECK((result IN ('applied','overlay') AND applied_at IS NOT NULL AND reason IS NULL)
               OR (result IN ('deferred','incomplete') AND reason IS NOT NULL AND applied_at IS NULL
                   AND marker IS NULL AND valid_until IS NULL)),
            CHECK(basis <> 'revision' OR applied_at IS NULL OR (marker IS NOT NULL AND length(marker) > 0)),
            CHECK((basis = 'bounded' AND applied_at IS NOT NULL AND valid_until IS NOT NULL AND valid_until > applied_at)
               OR ((basis <> 'bounded' OR applied_at IS NULL) AND valid_until IS NULL))
        ) WITHOUT ROWID;

        -- Exactly one owner. NULL in a composite SQLite FK disables that FK;
        -- the CHECK must explicitly exclude both zero and two owners.
        CREATE TABLE verification_obligation (
            account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            command_id INTEGER, scope TEXT,
            owner_version TEXT NOT NULL CHECK(length(owner_version) > 0),
            generation TEXT NOT NULL CHECK(length(generation) > 0),
            rounds INTEGER NOT NULL DEFAULT 0 CHECK(typeof(rounds) = 'integer' AND rounds >= 0),
            due INTEGER NOT NULL CHECK(typeof(due) = 'integer' AND due >= 0),
            server_floor INTEGER NOT NULL DEFAULT 0 CHECK(typeof(server_floor) = 'integer' AND server_floor >= 0),
            eligible INTEGER GENERATED ALWAYS AS (max(due, server_floor)) STORED,
            reservation TEXT CHECK(reservation IS NULL OR length(reservation) > 0),
            review_reason TEXT CHECK(review_reason IS NULL OR review_reason = 'exhausted'),
            CHECK((command_id IS NULL) <> (scope IS NULL)),
            CHECK(reservation IS NULL OR (rounds > 0 AND review_reason IS NULL)),
            CHECK(scope IS NULL OR review_reason IS NULL),
            CHECK(command_id IS NULL OR (rounds <= 8 AND (rounds < 8 OR reservation IS NOT NULL OR review_reason IS NOT NULL))),
            UNIQUE(account_id, command_id), UNIQUE(account_id, scope), UNIQUE(account_id, generation),
            FOREIGN KEY(account_id, command_id, owner_version)
                REFERENCES command_intent(account_id, command_id, version) ON DELETE CASCADE,
            FOREIGN KEY(account_id, scope, owner_version)
                REFERENCES scope_coverage(account_id, scope, epoch) ON DELETE CASCADE
        );
        CREATE UNIQUE INDEX live_reservation ON verification_obligation(account_id, reservation)
            WHERE reservation IS NOT NULL;
        CREATE INDEX verification_due ON verification_obligation(account_id, eligible)
            WHERE reservation IS NULL AND review_reason IS NULL;

        CREATE TRIGGER verification_owner_is_immutable
        BEFORE UPDATE OF account_id, command_id, scope, owner_version ON verification_obligation BEGIN
            SELECT RAISE(ABORT, 'Verification owner cannot be reassigned');
        END;
        CREATE TRIGGER intent_delete_guard BEFORE DELETE ON command_intent
        WHEN EXISTS (SELECT 1 FROM outbox WHERE account_id=OLD.account_id AND id=OLD.command_id)
        BEGIN
            SELECT RAISE(ABORT, 'Cannot detach intent from a live command');
        END;
        -- REPLACE deletes the old parent and silently cascades the outstanding work.
        CREATE TRIGGER preserve_scope_debt BEFORE INSERT ON scope_coverage
        WHEN EXISTS (SELECT 1 FROM verification_obligation WHERE account_id=NEW.account_id AND scope=NEW.scope)
        BEGIN
            SELECT RAISE(ABORT, 'Update existing coverage without replacing its owner');
        END;

        -- The receipt must survive deletion of BOTH the reviewed and the new command.
        CREATE TABLE resolution_receipt (
            account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            decision_id TEXT NOT NULL CHECK(length(decision_id) > 0),
            reviewed_version TEXT NOT NULL CHECK(length(reviewed_version) > 0),
            action TEXT NOT NULL CHECK(action IN ('copy','adopt','replace')),
            result_id TEXT NOT NULL CHECK(length(result_id) > 0),
            expires_at INTEGER NOT NULL CHECK(typeof(expires_at) = 'integer' AND expires_at >= 0),
            PRIMARY KEY(account_id, decision_id), UNIQUE(account_id, reviewed_version)
        ) WITHOUT ROWID;
        CREATE INDEX resolution_expiry ON resolution_receipt(account_id, expires_at);
        CREATE TRIGGER resolution_is_immutable BEFORE UPDATE ON resolution_receipt BEGIN
            SELECT RAISE(ABORT, 'Cannot change an accepted decision');
        END;
        """

    enum Fault: Error { case rollback, stale }

    // The caller supplies the provisional deadline; this fixture tests storage,
    // not the production scheduling policy. All time values are integer ms.
    static func reserve(_ db: isolated VaultDatabase, generation: String, token: String,
                        now: Int, next: Int) throws -> Bool {
        let stmt = try db.prepareWrite("""
            UPDATE verification_obligation SET rounds=rounds+1, reservation=?1, due=?2
            WHERE account_id='a' AND generation=?3 AND eligible<=?4 AND ?2>?4
              AND reservation IS NULL AND review_reason IS NULL;
            """)
        try stmt.bind(token, at: 1)
        try stmt.bind(next, at: 2)
        try stmt.bind(generation, at: 3)
        try stmt.bind(now, at: 4)
        try stmt.stepDone()
        return try db.changes() == 1
    }

    static func settleUnchanged(_ db: isolated VaultDatabase, generation: String, token: String) throws -> Bool {
        let stmt = try db.prepareWrite("""
            UPDATE verification_obligation SET reservation=NULL,
                review_reason=CASE WHEN command_id IS NOT NULL AND rounds=8 THEN 'exhausted' END
            WHERE account_id='a' AND generation=? AND reservation=?;
            """)
        try stmt.bind(generation, at: 1)
        try stmt.bind(token, at: 2)
        try stmt.stepDone()
        return try db.changes() == 1
    }

    static func pruneReceipts(_ db: isolated VaultDatabase, account: String, now: Int) throws -> Int32 {
        let stmt = try db.prepareWrite("""
            DELETE FROM resolution_receipt WHERE account_id=?1 AND decision_id IN (
                SELECT decision_id FROM resolution_receipt WHERE account_id=?1 AND expires_at<=?2
                ORDER BY expires_at, decision_id LIMIT 64
            );
            """)
        try stmt.bind(account, at: 1)
        try stmt.bind(now, at: 2)
        try stmt.stepDone()
        return try db.changes()
    }

    // Resolve a synthetic reviewed folder head using a single writer turn.
    // The original version, not the result's continued existence, prevents replay.
    static func copy(_ db: isolated VaultDatabase, decision: String, now: Int = 0) throws -> String {
        let prior = try db.prepare("""
            SELECT result_id, expires_at FROM resolution_receipt
            WHERE account_id='a' AND decision_id=? AND reviewed_version='original' AND action='copy';
            """)
        try prior.bind(decision, at: 1)
        if try prior.step() == .row {
            guard let result = prior.text(at: 0), let expiry = prior.int(at: 1), now < expiry else { throw Fault.stale }
            return result
        }
        guard now < 1000 else { throw Fault.stale }
        guard let head = try db.outboxRowsForEntity(accountID: "a", entityType: .folder, entityID: "source").first,
              head.issue == .updateConflict, try !db.hasActiveAttempt(commandID: head.id),
              try db.gateInt("SELECT count(*) FROM command_intent WHERE command_id=\(head.id) AND account_id='a' AND version='original';") == 1,
              let source = try db.folder(id: "source", accountID: "a") else { throw Fault.stale }
        let result = UUID().uuidString
        let receipt = try db.prepareWrite("INSERT INTO resolution_receipt VALUES ('a',?,'original','copy',?,1000);")
        try receipt.bind(decision, at: 1)
        try receipt.bind(result, at: 2)
        try receipt.stepDone()
        try db.upsertFolders([
            FolderRow(id: "source", accountID: "a", encName: TestDBFactory.makeEncString("remote").stringValue, revisionDate: "r2"),
            FolderRow(id: result, accountID: "a", encName: source.encName, revisionDate: "local")
        ])
        let newID = try db.enqueueOutbox(OutboxDraft(accountID: "a", opType: .create, entityType: .folder,
                                                     entityID: result, payloadJSON: head.payloadJSON))
        try db.gateIntent(account: "a", command: newID, version: result, envelope: .folder)
        try db.clearOutbox(id: head.id, accountID: "a")
        return result
    }
    enum Change: Codable, Equatable { case keep, clear, replace(Data) }
    enum Fact: Codable, Equatable { case unknown, absent, present(String), notApplicable }
    struct Envelope: Codable, Equatable, Sendable {
        static let folder = Envelope(deleted: .notApplicable, archived: .notApplicable, parent: .notApplicable,
                                     owner: .absent, predecessor: nil, protection: .keep)
        let deleted: Fact
        let archived: Fact
        let parent: Fact
        let owner: Fact
        let predecessor: String?
        let protection: Change
    }
}

extension VaultDatabase {
    // Only constant SQL and synthetic fixture values; no external inputs.
    func gateSQL(_ sql: String) throws {
        try requireReadWrite()
        try Self.exec(requireOpenHandle(), sql)
    }

    func gateInt(_ sql: String) throws -> Int {
        let statement = try prepare(sql)
        guard try statement.step() == .row, let value = statement.int(at: 0) else { throw VaultStorageError.notFound }
        return value
    }

    func gateIntent(account: String, command: Int64, version: String, envelope: StorageGate.Envelope) throws {
        let stmt = try prepareWrite("INSERT INTO command_intent VALUES (?, ?, ?, 1, ?);")
        try stmt.bind(account, at: 1)
        try stmt.bind(command, at: 2)
        try stmt.bind(version, at: 3)
        try stmt.bind(JSONEncoder().encode(envelope), at: 4)
        try stmt.stepDone()
    }

    func gateEnvelope(account: String, command: Int64) throws -> StorageGate.Envelope? {
        let stmt = try prepare("SELECT envelope FROM command_intent WHERE account_id = ? AND command_id = ?;")
        try stmt.bind(account, at: 1)
        try stmt.bind(command, at: 2)
        guard try stmt.step() == .row, let bytes = stmt.data(at: 0) else { return nil }
        return try JSONDecoder().decode(StorageGate.Envelope.self, from: bytes)
    }
}
