import Foundation
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

/// Minimal isolated SQLCipher candidate separating:
/// 1. Stable FIFO queue position (`queue_slot.slot_id`),
/// 2. Immutable business version (`business_version.version`),
/// 3. Monotonic preparation generation (`queue_slot.prep_generation`),
/// 4. Frozen execution attempt (`slot_attempt.attempt_id`).
///
/// Test-only design fixture; never linked into host or extension binaries.
enum Schema12Slot {
    static let ddl = """
        CREATE TABLE queue_slot (
            slot_id INTEGER PRIMARY KEY AUTOINCREMENT,
            account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            entity_type TEXT NOT NULL CHECK(entity_type IN ('cipher','folder','send')),
            entity_id TEXT NOT NULL CHECK(length(entity_id) > 0),
            active_version TEXT NOT NULL CHECK(length(active_version) > 0),
            prep_generation INTEGER NOT NULL DEFAULT 1 CHECK(typeof(prep_generation) = 'integer' AND prep_generation >= 1),
            prep_state TEXT NOT NULL CHECK(prep_state IN ('waiting','parentOnly','ready','review')),
            prep_op TEXT NOT NULL CHECK(prep_op IN ('create','update','delete','trash','restore','archive','unarchive','updateCollections')),
            dispatch_revision TEXT,
            dispatch_base BLOB CHECK(dispatch_base IS NULL OR (typeof(dispatch_base) = 'blob' AND length(dispatch_base) > 0)),
            resolved_parent_id TEXT CHECK(resolved_parent_id IS NULL OR length(resolved_parent_id) > 0),
            review_reason TEXT CHECK(review_reason IS NULL OR length(review_reason) > 0),
            retry_floor_ms INTEGER NOT NULL DEFAULT 0 CHECK(typeof(retry_floor_ms) = 'integer' AND retry_floor_ms >= 0),
            attempt_count_floor INTEGER NOT NULL DEFAULT 0 CHECK(typeof(attempt_count_floor) = 'integer' AND attempt_count_floor >= 0),
            created_at_ms INTEGER NOT NULL CHECK(typeof(created_at_ms) = 'integer' AND created_at_ms >= 0),
            UNIQUE(account_id, slot_id),
            UNIQUE(account_id, active_version),
            UNIQUE(account_id, slot_id, active_version),
            UNIQUE(account_id, slot_id, active_version, prep_generation),
            CHECK(prep_state <> 'parentOnly' OR (resolved_parent_id IS NOT NULL AND dispatch_revision IS NOT NULL AND dispatch_base IS NOT NULL)),
            CHECK((prep_state = 'review' AND review_reason IS NOT NULL)
               OR (prep_state <> 'review' AND review_reason IS NULL)),
            FOREIGN KEY(account_id, slot_id, active_version)
                REFERENCES business_version(account_id, slot_id, version) DEFERRABLE INITIALLY DEFERRED
        );
        CREATE INDEX idx_queue_slot_entity ON queue_slot(account_id, entity_type, entity_id, slot_id);
        CREATE INDEX idx_queue_slot_parent ON queue_slot(account_id, resolved_parent_id) WHERE resolved_parent_id IS NOT NULL;

        CREATE TABLE business_version (
            account_id TEXT NOT NULL,
            slot_id INTEGER NOT NULL,
            version TEXT NOT NULL CHECK(length(version) > 0),
            supersedes_version TEXT CHECK(supersedes_version IS NULL OR (length(supersedes_version) > 0 AND supersedes_version <> version)),
            format INTEGER NOT NULL CHECK(format = 1),
            accepted_op TEXT NOT NULL CHECK(accepted_op IN ('create','update','delete','trash','restore','archive','unarchive','updateCollections')),
            parent_id TEXT CHECK(parent_id IS NULL OR length(parent_id) > 0),
            envelope BLOB NOT NULL CHECK(typeof(envelope) = 'blob' AND length(envelope) > 0),
            PRIMARY KEY(account_id, version),
            UNIQUE(account_id, slot_id, version),
            FOREIGN KEY(account_id, slot_id) REFERENCES queue_slot(account_id, slot_id) ON DELETE CASCADE
        ) WITHOUT ROWID;
        CREATE UNIQUE INDEX idx_business_version_lineage
            ON business_version(account_id, slot_id, supersedes_version) WHERE supersedes_version IS NOT NULL;

        CREATE TABLE slot_attempt (
            account_id TEXT NOT NULL,
            slot_id INTEGER NOT NULL,
            intent_version TEXT NOT NULL CHECK(length(intent_version) > 0),
            prep_generation INTEGER NOT NULL CHECK(typeof(prep_generation) = 'integer' AND prep_generation >= 1),
            attempt_id TEXT NOT NULL CHECK(length(attempt_id) > 0),
            attempt_count INTEGER NOT NULL CHECK(typeof(attempt_count) = 'integer' AND attempt_count >= 1),
            state TEXT NOT NULL CHECK(state IN ('inFlight','retryScheduled','uncertain')),
            next_attempt_at_ms INTEGER CHECK(next_attempt_at_ms IS NULL OR (typeof(next_attempt_at_ms) = 'integer' AND next_attempt_at_ms >= 0)),
            frozen_op TEXT NOT NULL CHECK(frozen_op IN ('create','update','delete','trash','restore','archive','unarchive','updateCollections')),
            frozen_revision TEXT,
            frozen_base BLOB,
            PRIMARY KEY(account_id, slot_id),
            UNIQUE(account_id, attempt_id),
            CHECK((state = 'retryScheduled' AND next_attempt_at_ms IS NOT NULL)
               OR (state IN ('inFlight','uncertain') AND next_attempt_at_ms IS NULL)),
            FOREIGN KEY(account_id, slot_id, intent_version, prep_generation)
                REFERENCES queue_slot(account_id, slot_id, active_version, prep_generation) ON DELETE CASCADE
        ) WITHOUT ROWID;

        CREATE TABLE slot_import_receipt (
            account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            receipt_id TEXT NOT NULL CHECK(length(receipt_id) > 0),
            accepted_version TEXT NOT NULL CHECK(length(accepted_version) > 0),
            live_slot_id INTEGER,
            live_version TEXT,
            completed INTEGER NOT NULL DEFAULT 0 CHECK(completed IN (0, 1)),
            settled INTEGER NOT NULL DEFAULT 0 CHECK(settled IN (0, 1)),
            PRIMARY KEY(account_id, receipt_id),
            CHECK((live_slot_id IS NULL) = (live_version IS NULL)),
            CHECK((settled = 0 AND live_slot_id IS NOT NULL AND live_version = accepted_version)
               OR (settled = 1 AND completed = 1 AND live_slot_id IS NULL AND live_version IS NULL)),
            FOREIGN KEY(account_id, live_slot_id, live_version)
                REFERENCES business_version(account_id, slot_id, version)
        ) WITHOUT ROWID;
        CREATE UNIQUE INDEX idx_slot_import_receipt_live
            ON slot_import_receipt(account_id, live_slot_id) WHERE live_slot_id IS NOT NULL;

        CREATE TABLE slot_resolution_receipt (
            account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            decision_id TEXT NOT NULL CHECK(length(decision_id) > 0),
            entity_type TEXT NOT NULL CHECK(entity_type IN ('cipher','folder','send')),
            entity_id TEXT NOT NULL CHECK(length(entity_id) > 0),
            reviewed_version TEXT NOT NULL CHECK(length(reviewed_version) > 0),
            action TEXT NOT NULL CHECK(action IN ('replace','adopt','copy','discard')),
            result_slot_id INTEGER CHECK(result_slot_id IS NULL OR (typeof(result_slot_id) = 'integer' AND result_slot_id > 0)),
            result_version TEXT CHECK(result_version IS NULL OR length(result_version) > 0),
            expires_at_ms INTEGER NOT NULL CHECK(typeof(expires_at_ms) = 'integer' AND expires_at_ms >= 0),
            PRIMARY KEY(account_id, decision_id),
            UNIQUE(account_id, reviewed_version),
            CHECK((action IN ('replace','copy') AND result_slot_id IS NOT NULL AND result_version IS NOT NULL)
               OR (action IN ('adopt','discard') AND result_slot_id IS NULL AND result_version IS NULL))
        ) WITHOUT ROWID;
        CREATE INDEX idx_slot_resolution_expiry ON slot_resolution_receipt(account_id, expires_at_ms, decision_id);

        -- BEFORE INSERT guards fire before SQLite REPLACE deletion even with recursive_triggers OFF.
        CREATE TRIGGER queue_slot_no_replace BEFORE INSERT ON queue_slot
        WHEN EXISTS (SELECT 1 FROM queue_slot WHERE slot_id = NEW.slot_id
                     OR (account_id = NEW.account_id AND active_version = NEW.active_version))
        BEGIN SELECT RAISE(ABORT, 'Cannot REPLACE an existing queue slot'); END;

        CREATE TRIGGER queue_slot_identity_immutable
        BEFORE UPDATE OF slot_id, account_id, entity_type, entity_id, created_at_ms ON queue_slot
        WHEN NEW.slot_id <> OLD.slot_id OR NEW.account_id <> OLD.account_id
          OR NEW.entity_type <> OLD.entity_type OR NEW.entity_id <> OLD.entity_id OR NEW.created_at_ms <> OLD.created_at_ms
        BEGIN SELECT RAISE(ABORT, 'Queue slot identity is immutable'); END;

        CREATE TRIGGER queue_slot_monotonic_counters
        BEFORE UPDATE OF prep_generation, retry_floor_ms, attempt_count_floor ON queue_slot
        WHEN NEW.prep_generation < OLD.prep_generation
          OR NEW.retry_floor_ms < OLD.retry_floor_ms OR NEW.attempt_count_floor < OLD.attempt_count_floor
        BEGIN SELECT RAISE(ABORT, 'Preparation generation and retry floor must be monotonic'); END;

        CREATE TRIGGER queue_slot_freeze_under_active_or_uncertain
        BEFORE UPDATE OF active_version, prep_generation, prep_op, dispatch_revision, dispatch_base, resolved_parent_id ON queue_slot
        WHEN (NEW.active_version IS NOT OLD.active_version OR NEW.prep_generation IS NOT OLD.prep_generation
           OR NEW.prep_op IS NOT OLD.prep_op OR NEW.dispatch_revision IS NOT OLD.dispatch_revision
           OR NEW.dispatch_base IS NOT OLD.dispatch_base OR NEW.resolved_parent_id IS NOT OLD.resolved_parent_id)
          AND EXISTS (SELECT 1 FROM slot_attempt WHERE account_id = OLD.account_id AND slot_id = OLD.slot_id AND state IN ('inFlight','uncertain'))
        BEGIN SELECT RAISE(ABORT, 'Active or uncertain attempt freezes slot preparation'); END;

        CREATE TRIGGER queue_slot_require_generation_advance
        BEFORE UPDATE OF active_version, prep_op, dispatch_revision, dispatch_base, resolved_parent_id ON queue_slot
        WHEN (NEW.active_version IS NOT OLD.active_version OR NEW.prep_op IS NOT OLD.prep_op
           OR NEW.dispatch_revision IS NOT OLD.dispatch_revision OR NEW.dispatch_base IS NOT OLD.dispatch_base
           OR NEW.resolved_parent_id IS NOT OLD.resolved_parent_id)
          AND NEW.prep_generation <= OLD.prep_generation
        BEGIN SELECT RAISE(ABORT, 'Material preparation change must advance prep_generation'); END;

        CREATE TRIGGER queue_slot_version_lineage BEFORE UPDATE OF active_version ON queue_slot
        WHEN NEW.active_version <> OLD.active_version
          AND NOT EXISTS (SELECT 1 FROM business_version WHERE account_id = NEW.account_id AND slot_id = NEW.slot_id
                          AND version = NEW.active_version AND supersedes_version = OLD.active_version)
        BEGIN SELECT RAISE(ABORT, 'Replacement version must directly supersede active_version'); END;

        CREATE TRIGGER queue_slot_block_receipt_version_replace BEFORE UPDATE OF active_version ON queue_slot
        WHEN NEW.active_version <> OLD.active_version
          AND EXISTS (SELECT 1 FROM slot_import_receipt WHERE account_id = OLD.account_id
                      AND live_slot_id = OLD.slot_id AND live_version = OLD.active_version)
        BEGIN SELECT RAISE(ABORT, 'Cannot replace a receipt-linked business version'); END;

        CREATE TRIGGER business_version_immutable BEFORE UPDATE ON business_version
        BEGIN SELECT RAISE(ABORT, 'Business version is immutable'); END;

        CREATE TRIGGER business_version_no_replace BEFORE INSERT ON business_version
        WHEN EXISTS (SELECT 1 FROM business_version WHERE account_id = NEW.account_id AND version = NEW.version)
        BEGIN SELECT RAISE(ABORT, 'Cannot REPLACE an immutable business version'); END;

        CREATE TRIGGER business_version_no_reuse_consumed BEFORE INSERT ON business_version
        WHEN EXISTS (SELECT 1 FROM slot_resolution_receipt WHERE account_id = NEW.account_id AND reviewed_version = NEW.version)
        BEGIN SELECT RAISE(ABORT, 'Cannot reuse a consumed business version'); END;

        CREATE TRIGGER business_version_initial_only_once BEFORE INSERT ON business_version
        WHEN NEW.supersedes_version IS NULL
          AND EXISTS (SELECT 1 FROM business_version WHERE account_id = NEW.account_id AND slot_id = NEW.slot_id)
        BEGIN SELECT RAISE(ABORT, 'Subsequent business version must declare supersedes_version'); END;

        CREATE TRIGGER business_version_supersedes_active BEFORE INSERT ON business_version
        WHEN NEW.supersedes_version IS NOT NULL
          AND (NOT EXISTS (SELECT 1 FROM queue_slot WHERE account_id = NEW.account_id AND slot_id = NEW.slot_id AND active_version = NEW.supersedes_version)
            OR NOT EXISTS (SELECT 1 FROM business_version WHERE account_id = NEW.account_id AND slot_id = NEW.slot_id AND version = NEW.supersedes_version)
            OR EXISTS (SELECT 1 FROM slot_attempt WHERE account_id = NEW.account_id AND slot_id = NEW.slot_id AND state IN ('inFlight','uncertain')))
        BEGIN SELECT RAISE(ABORT, 'Replacement version must supersede live unclaimed active_version'); END;

        CREATE TRIGGER business_version_delete_guard BEFORE DELETE ON business_version
        WHEN EXISTS (SELECT 1 FROM queue_slot WHERE account_id = OLD.account_id AND slot_id = OLD.slot_id)
        BEGIN SELECT RAISE(ABORT, 'Cannot detach business version from a live queue slot'); END;

        CREATE TRIGGER slot_attempt_no_replace BEFORE INSERT ON slot_attempt
        WHEN EXISTS (SELECT 1 FROM slot_attempt WHERE account_id = NEW.account_id AND (slot_id = NEW.slot_id OR attempt_id = NEW.attempt_id))
        BEGIN SELECT RAISE(ABORT, 'Cannot REPLACE an existing command attempt'); END;

        CREATE TRIGGER slot_attempt_immutable_binding
        BEFORE UPDATE OF account_id, slot_id, intent_version, prep_generation ON slot_attempt
        WHEN NEW.account_id <> OLD.account_id OR NEW.slot_id <> OLD.slot_id
          OR NEW.intent_version <> OLD.intent_version OR NEW.prep_generation <> OLD.prep_generation
        BEGIN SELECT RAISE(ABORT, 'Attempt binding cannot be reassigned'); END;

        CREATE TRIGGER slot_attempt_uncertain_terminal BEFORE UPDATE ON slot_attempt
        WHEN OLD.state = 'uncertain'
        BEGIN SELECT RAISE(ABORT, 'Uncertain attempt cannot be replayed or modified'); END;

        CREATE TRIGGER slot_attempt_no_double_inflight BEFORE UPDATE ON slot_attempt
        WHEN OLD.state = 'inFlight' AND NEW.state = 'inFlight'
        BEGIN SELECT RAISE(ABORT, 'Cannot overwrite an active in-flight attempt'); END;

        CREATE TRIGGER slot_attempt_monotonic_count BEFORE UPDATE OF attempt_count ON slot_attempt
        WHEN NEW.attempt_count < OLD.attempt_count
        BEGIN SELECT RAISE(ABORT, 'Attempt count cannot decrease'); END;

        CREATE TRIGGER slot_attempt_delete_guard BEFORE DELETE ON slot_attempt
        WHEN OLD.state IN ('inFlight','uncertain')
          AND EXISTS (SELECT 1 FROM queue_slot WHERE account_id = OLD.account_id AND slot_id = OLD.slot_id)
        BEGIN SELECT RAISE(ABORT, 'Cannot detach active or uncertain attempt from live slot'); END;

        CREATE TRIGGER slot_import_receipt_no_replace BEFORE INSERT ON slot_import_receipt
        WHEN EXISTS (SELECT 1 FROM slot_import_receipt WHERE account_id = NEW.account_id
                     AND (receipt_id = NEW.receipt_id OR (NEW.live_slot_id IS NOT NULL AND live_slot_id = NEW.live_slot_id)))
        BEGIN SELECT RAISE(ABORT, 'Cannot REPLACE an import receipt'); END;

        CREATE TRIGGER slot_import_receipt_immutable BEFORE UPDATE ON slot_import_receipt
        WHEN NEW.account_id <> OLD.account_id OR NEW.receipt_id <> OLD.receipt_id
          OR NEW.accepted_version <> OLD.accepted_version OR OLD.settled = 1
          OR (NEW.live_slot_id IS NOT NULL AND OLD.live_slot_id IS NOT NULL AND NEW.live_slot_id <> OLD.live_slot_id)
        BEGIN SELECT RAISE(ABORT, 'Import receipt identity and settled state are immutable'); END;

        CREATE TRIGGER slot_resolution_receipt_immutable BEFORE UPDATE ON slot_resolution_receipt
        BEGIN SELECT RAISE(ABORT, 'Resolution receipt is immutable'); END;

        CREATE TRIGGER slot_resolution_receipt_no_replace BEFORE INSERT ON slot_resolution_receipt
        WHEN EXISTS (SELECT 1 FROM slot_resolution_receipt WHERE account_id = NEW.account_id
                     AND (decision_id = NEW.decision_id OR reviewed_version = NEW.reviewed_version))
        BEGIN SELECT RAISE(ABORT, 'Cannot REPLACE an immutable resolution receipt'); END;
        """

    enum Fault: Error, Equatable, Sendable {
        case rollback, staleCallback, staleSnapshot, expiredOffer, expiredDecision
        case conflictingDecision, activeAttemptBlocked, uncertainEffectBlocked, receiptLinkedBlocked
    }

    enum PrepState: String, Sendable, Equatable { case waiting, parentOnly, ready, review }
    enum AttemptState: String, Sendable, Equatable { case inFlight, retryScheduled, uncertain }
    enum ClaimSkipReason: Sendable, Equatable {
        case notFoundOrChanged, notReady(PrepState), predecessorPending
        case missingParentDependency(String), alreadyInFlight, uncertain, retryNotDue(Int64)
    }
    enum ClaimResult: Sendable, Equatable { case claimed(Claim), skipped(ClaimSkipReason) }

    struct Envelope: Codable, Equatable, Sendable {
        let label, deletedAxis, archivedAxis: String
        let predecessor: String?
    }

    struct SlotSnapshot: Sendable, Equatable {
        let slotID: Int64
        let accountID, entityID, activeVersion: String
        let entityType: OutboxEntityType
        let prepGeneration: Int
        let prepState: PrepState
        let prepOp: OutboxOpType
        let dispatchRevision, resolvedParentID, reviewReason: String?
        let dispatchBase: Data?
        let retryFloorMs: Int64
        let attemptCountFloor: Int
    }

    struct AttemptSnapshot: Sendable, Equatable {
        let slotID: Int64
        let intentVersion, attemptID: String
        let prepGeneration, attemptCount: Int
        let state: AttemptState
        let nextAttemptAtMs: Int64?
    }

    struct ImportReceiptSnapshot: Sendable, Equatable {
        let receiptID, acceptedVersion: String
        let liveSlotID: Int64?
        let liveVersion: String?
        let completed, settled: Bool
    }

    struct Claim: Sendable, Equatable {
        let accountID, entityID, intentVersion, attemptID: String
        let slotID: Int64
        let entityType: OutboxEntityType
        let prepGeneration, attemptCount: Int
        let frozenOp: OutboxOpType
        let frozenRevision, resolvedParentID: String?
        let permit: SyncWritePermit
    }

    struct ReplacementResult: Sendable, Equatable {
        let slotID: Int64
        let version: String
        let replayed: Bool
    }

    struct ReplacementRequest: Sendable {
        let decisionID: String
        let offerExpiresAtMs, receiptExpiresAtMs, nowMs: Int64
        let accountID, entityID: String
        let entityType: OutboxEntityType
        let slotID: Int64
        let reviewedVersion: String
        let tailVersions: [String]
        let newVersion: String
        let newOp: OutboxOpType
        let remoteRevision: String
        let remoteBase: Data
        let envelope: Envelope
        let permit: SyncWritePermit
    }

    static func exec(_ db: isolated VaultDatabase, _ sql: String) throws {
        try db.requireReadWrite()
        try VaultDatabase.exec(db.requireOpenHandle(), sql)
    }

    static func queryInt(_ db: isolated VaultDatabase, _ sql: String) throws -> Int {
        let stmt = try db.prepare(sql)
        guard try stmt.step() == .row, let value = stmt.int(at: 0) else { throw VaultStorageError.notFound }
        return value
    }

    static func queryText(_ db: isolated VaultDatabase, _ sql: String) throws -> String? {
        let stmt = try db.prepare(sql)
        return (try stmt.step() == .row) ? stmt.text(at: 0) : nil
    }

    @discardableResult
    static func acceptSlot(
        _ db: isolated VaultDatabase,
        accountID: String, entityType: OutboxEntityType, entityID: String,
        version: String, op: OutboxOpType, prepState: PrepState,
        dispatchRevision: String? = nil, dispatchBase: Data? = nil,
        parentID: String? = nil, reviewReason: String? = nil,
        envelope: Envelope, importReceiptID: String? = nil, createdAtMs: Int64 = 1_000
    ) throws -> Int64 {
        let s = try db.prepareWrite("""
            INSERT INTO queue_slot(account_id,entity_type,entity_id,active_version,prep_generation,
                prep_state,prep_op,dispatch_revision,dispatch_base,resolved_parent_id,review_reason,
                retry_floor_ms,attempt_count_floor,created_at_ms)
            VALUES (?1,?2,?3,?4,1,?5,?6,?7,?8,?9,?10,0,0,?11);
            """)
        try s.bind(accountID, at: 1); try s.bind(entityType.rawValue, at: 2); try s.bind(entityID, at: 3)
        try s.bind(version, at: 4); try s.bind(prepState.rawValue, at: 5); try s.bind(op.rawValue, at: 6)
        try s.bind(dispatchRevision, at: 7); try s.bind(dispatchBase, at: 8); try s.bind(parentID, at: 9)
        try s.bind(reviewReason, at: 10); try s.bind(createdAtMs, at: 11)
        try s.stepDone()
        let slotID = try db.lastInsertRowID()

        let bv = try db.prepareWrite("""
            INSERT INTO business_version(account_id,slot_id,version,supersedes_version,format,accepted_op,parent_id,envelope)
            VALUES (?1,?2,?3,NULL,1,?4,?5,?6);
            """)
        try bv.bind(accountID, at: 1); try bv.bind(slotID, at: 2); try bv.bind(version, at: 3)
        try bv.bind(op.rawValue, at: 4); try bv.bind(parentID, at: 5); try bv.bind(try JSONEncoder().encode(envelope), at: 6)
        try bv.stepDone()

        if let importReceiptID {
            let r = try db.prepareWrite("""
                INSERT INTO slot_import_receipt(account_id,receipt_id,accepted_version,live_slot_id,live_version,completed,settled)
                VALUES (?1,?2,?3,?4,?3,1,0);
                """)
            try r.bind(accountID, at: 1); try r.bind(importReceiptID, at: 2)
            try r.bind(version, at: 3); try r.bind(slotID, at: 4)
            try r.stepDone()
        }
        if entityType == .cipher { try db.bumpSourceRevisionInCurrentTransaction(accountID: accountID, changedIDs: [entityID]) }
        return slotID
    }

    static func queueForEntity(
        _ db: isolated VaultDatabase, accountID: String, entityType: OutboxEntityType, entityID: String
    ) throws -> [SlotSnapshot] {
        let stmt = try db.prepare("""
            SELECT slot_id,account_id,entity_type,entity_id,active_version,prep_generation,prep_state,prep_op,
                   dispatch_revision,dispatch_base,resolved_parent_id,review_reason,retry_floor_ms,attempt_count_floor
            FROM queue_slot WHERE account_id=?1 AND entity_type=?2 AND entity_id=?3 ORDER BY slot_id ASC;
            """)
        try stmt.bind(accountID, at: 1); try stmt.bind(entityType.rawValue, at: 2); try stmt.bind(entityID, at: 3)
        var rows: [SlotSnapshot] = []
        while try stmt.step() == .row {
            guard let slotID = stmt.int64(at: 0), let acct = stmt.text(at: 1),
                  let kind = stmt.text(at: 2).flatMap(OutboxEntityType.init(rawValue:)),
                  let eid = stmt.text(at: 3), let ver = stmt.text(at: 4), let gen = stmt.int(at: 5),
                  let state = stmt.text(at: 6).flatMap(PrepState.init(rawValue:)),
                  let op = stmt.text(at: 7).flatMap(OutboxOpType.init(rawValue:)),
                  let floor = stmt.int64(at: 12), let countFloor = stmt.int(at: 13) else {
                throw VaultStorageError.stepFailed("Malformed queue_slot row")
            }
            rows.append(SlotSnapshot(
                slotID: slotID, accountID: acct, entityID: eid, activeVersion: ver, entityType: kind,
                prepGeneration: gen, prepState: state, prepOp: op, dispatchRevision: stmt.text(at: 8),
                resolvedParentID: stmt.text(at: 10), reviewReason: stmt.text(at: 11), dispatchBase: stmt.data(at: 9),
                retryFloorMs: floor, attemptCountFloor: countFloor
            ))
        }
        return rows
    }

    static func envelope(_ db: isolated VaultDatabase, accountID: String, version: String) throws -> Envelope? {
        let s = try db.prepare("SELECT envelope FROM business_version WHERE account_id=?1 AND version=?2 LIMIT 1;")
        try s.bind(accountID, at: 1); try s.bind(version, at: 2)
        guard try s.step() == .row, let bytes = s.data(at: 0) else { return nil }
        return try JSONDecoder().decode(Envelope.self, from: bytes)
    }

    static func attempt(_ db: isolated VaultDatabase, accountID: String, slotID: Int64) throws -> AttemptSnapshot? {
        let s = try db.prepare("""
            SELECT slot_id,intent_version,prep_generation,attempt_id,attempt_count,state,next_attempt_at_ms
            FROM slot_attempt WHERE account_id=?1 AND slot_id=?2 LIMIT 1;
            """)
        try s.bind(accountID, at: 1); try s.bind(slotID, at: 2)
        guard try s.step() == .row, let id = s.int64(at: 0), let ver = s.text(at: 1), let gen = s.int(at: 2),
              let aid = s.text(at: 3), let count = s.int(at: 4),
              let state = s.text(at: 5).flatMap(AttemptState.init(rawValue:)) else { return nil }
        return AttemptSnapshot(slotID: id, intentVersion: ver, attemptID: aid, prepGeneration: gen,
                               attemptCount: count, state: state, nextAttemptAtMs: s.int64(at: 6))
    }

    static func importReceipt(_ db: isolated VaultDatabase, accountID: String, receiptID: String) throws -> ImportReceiptSnapshot? {
        let s = try db.prepare("""
            SELECT receipt_id,accepted_version,live_slot_id,live_version,completed,settled
            FROM slot_import_receipt WHERE account_id=?1 AND receipt_id=?2 LIMIT 1;
            """)
        try s.bind(accountID, at: 1); try s.bind(receiptID, at: 2)
        guard try s.step() == .row, let rid = s.text(at: 0), let acc = s.text(at: 1) else { return nil }
        return ImportReceiptSnapshot(receiptID: rid, acceptedVersion: acc, liveSlotID: s.int64(at: 2),
                                     liveVersion: s.text(at: 3), completed: s.int(at: 4) == 1, settled: s.int(at: 5) == 1)
    }

    private static func hasPendingFolderCreate(_ db: isolated VaultDatabase, accountID: String, folderID: String) throws -> Bool {
        let s = try db.prepare("SELECT 1 FROM queue_slot WHERE account_id=?1 AND entity_type='folder' AND entity_id=?2 AND prep_op='create' LIMIT 1;")
        try s.bind(accountID, at: 1); try s.bind(folderID, at: 2)
        return try s.step() == .row
    }

    static func parkSlotForReview(
        _ db: isolated VaultDatabase, accountID: String, slotID: Int64,
        expectedVersion: String, reason: String, permit: SyncWritePermit
    ) throws {
        guard permit.accountID == accountID else { throw VaultCoreError.locked }
        try db.requireSyncPermit(permit)
        let s = try db.prepareWrite("""
            UPDATE queue_slot SET prep_state='review', review_reason=?4
            WHERE account_id=?1 AND slot_id=?2 AND active_version=?3
              AND NOT EXISTS (SELECT 1 FROM slot_attempt WHERE account_id=?1 AND slot_id=?2 AND state='inFlight');
            """)
        try s.bind(accountID, at: 1); try s.bind(slotID, at: 2); try s.bind(expectedVersion, at: 3); try s.bind(reason, at: 4)
        try s.stepDone()
        guard try db.changes() == 1 else { throw Fault.staleSnapshot }
    }

    static func replaceSlotUnderReview(_ db: isolated VaultDatabase, _ req: ReplacementRequest) throws -> ReplacementResult {
        guard req.permit.accountID == req.accountID else { throw VaultCoreError.locked }
        try db.requireSyncPermit(req.permit)

        let prior = try db.prepare("""
            SELECT entity_type,entity_id,reviewed_version,action,result_slot_id,result_version,expires_at_ms
            FROM slot_resolution_receipt WHERE account_id=?1 AND decision_id=?2 LIMIT 1;
            """)
        try prior.bind(req.accountID, at: 1); try prior.bind(req.decisionID, at: 2)
        if try prior.step() == .row {
            let et = prior.text(at: 0), eid = prior.text(at: 1), rv = prior.text(at: 2)
            let act = prior.text(at: 3), sid = prior.int64(at: 4), resVer = prior.text(at: 5)
            let exp = prior.int64(at: 6) ?? 0
            try prior.reset()
            guard et == req.entityType.rawValue, eid == req.entityID,
                  rv == req.reviewedVersion, act == "replace",
                  let sid, sid == req.slotID, let resVer else { throw Fault.conflictingDecision }
            guard req.nowMs < exp else { throw Fault.expiredDecision }
            return ReplacementResult(slotID: sid, version: resVer, replayed: true)
        }
        try prior.reset()

        guard req.nowMs < req.offerExpiresAtMs else { throw Fault.expiredOffer }
        let chain = try queueForEntity(db, accountID: req.accountID, entityType: req.entityType, entityID: req.entityID)
        guard let head = chain.first, head.slotID == req.slotID, head.activeVersion == req.reviewedVersion,
              head.prepState == .review, chain.dropFirst().map(\.activeVersion) == req.tailVersions else {
            throw Fault.staleSnapshot
        }

        let linked = try db.prepare("SELECT 1 FROM slot_import_receipt WHERE account_id=?1 AND live_slot_id=?2 AND live_version=?3 LIMIT 1;")
        try linked.bind(req.accountID, at: 1); try linked.bind(req.slotID, at: 2); try linked.bind(req.reviewedVersion, at: 3)
        if try linked.step() == .row { throw Fault.receiptLinkedBlocked }

        var carriedFloor = head.retryFloorMs
        var carriedCount = head.attemptCountFloor
        if let existing = try attempt(db, accountID: req.accountID, slotID: req.slotID) {
            switch existing.state {
            case .inFlight: throw Fault.activeAttemptBlocked
            case .uncertain: throw Fault.uncertainEffectBlocked
            case .retryScheduled:
                carriedFloor = max(carriedFloor, existing.nextAttemptAtMs ?? 0)
                carriedCount = max(carriedCount, existing.attemptCount)
                let del = try db.prepareWrite("DELETE FROM slot_attempt WHERE account_id=?1 AND slot_id=?2 AND state='retryScheduled';")
                try del.bind(req.accountID, at: 1); try del.bind(req.slotID, at: 2)
                try del.stepDone()
                guard try db.changes() == 1 else { throw Fault.staleSnapshot }
            }
        }

        let bv = try db.prepareWrite("""
            INSERT INTO business_version(account_id,slot_id,version,supersedes_version,format,accepted_op,parent_id,envelope)
            VALUES (?1,?2,?3,?4,1,?5,?6,?7);
            """)
        try bv.bind(req.accountID, at: 1); try bv.bind(req.slotID, at: 2); try bv.bind(req.newVersion, at: 3)
        try bv.bind(req.reviewedVersion, at: 4); try bv.bind(req.newOp.rawValue, at: 5)
        try bv.bind(head.resolvedParentID, at: 6); try bv.bind(try JSONEncoder().encode(req.envelope), at: 7)
        try bv.stepDone()

        let blockedByParent = (req.entityType == .cipher && (req.newOp == .create || req.newOp == .update))
            ? try head.resolvedParentID.map { try hasPendingFolderCreate(db, accountID: req.accountID, folderID: $0) } ?? false
            : false
        let up = try db.prepareWrite("""
            UPDATE queue_slot
            SET active_version=?4, prep_generation=prep_generation+1, prep_state=?5, prep_op=?6,
                dispatch_revision=?7, dispatch_base=?8, review_reason=NULL,
                retry_floor_ms=?9, attempt_count_floor=?10
            WHERE account_id=?1 AND slot_id=?2 AND active_version=?3 AND prep_generation=?11;
            """)
        try up.bind(req.accountID, at: 1); try up.bind(req.slotID, at: 2); try up.bind(req.reviewedVersion, at: 3)
        try up.bind(req.newVersion, at: 4); try up.bind((blockedByParent ? PrepState.parentOnly : .ready).rawValue, at: 5)
        try up.bind(req.newOp.rawValue, at: 6); try up.bind(req.remoteRevision, at: 7); try up.bind(req.remoteBase, at: 8)
        try up.bind(carriedFloor, at: 9); try up.bind(carriedCount, at: 10); try up.bind(head.prepGeneration, at: 11)
        try up.stepDone()
        guard try db.changes() == 1 else { throw Fault.staleSnapshot }

        let rc = try db.prepareWrite("""
            INSERT INTO slot_resolution_receipt(account_id,decision_id,entity_type,entity_id,reviewed_version,action,result_slot_id,result_version,expires_at_ms)
            VALUES (?1,?2,?3,?4,?5,'replace',?6,?7,?8);
            """)
        try rc.bind(req.accountID, at: 1); try rc.bind(req.decisionID, at: 2)
        try rc.bind(req.entityType.rawValue, at: 3); try rc.bind(req.entityID, at: 4)
        try rc.bind(req.reviewedVersion, at: 5); try rc.bind(req.slotID, at: 6)
        try rc.bind(req.newVersion, at: 7); try rc.bind(req.receiptExpiresAtMs, at: 8)
        try rc.stepDone()

        if req.entityType == .cipher { try db.bumpSourceRevisionInCurrentTransaction(accountID: req.accountID, changedIDs: [req.entityID]) }
        return ReplacementResult(slotID: req.slotID, version: req.newVersion, replayed: false)
    }

    static func claimSlot(
        _ db: isolated VaultDatabase, accountID: String, slotID: Int64,
        expectedVersion: String, expectedPrepGeneration: Int, permit: SyncWritePermit, nowMs: Int64
    ) throws -> ClaimResult {
        guard permit.accountID == accountID else { throw VaultCoreError.locked }
        try db.requireSyncPermit(permit)

        let s = try db.prepare("""
            SELECT entity_type,entity_id,active_version,prep_generation,prep_state,prep_op,
                   dispatch_revision,dispatch_base,resolved_parent_id,retry_floor_ms,attempt_count_floor
            FROM queue_slot WHERE account_id=?1 AND slot_id=?2 LIMIT 1;
            """)
        try s.bind(accountID, at: 1); try s.bind(slotID, at: 2)
        guard try s.step() == .row,
              let kind = s.text(at: 0).flatMap(OutboxEntityType.init(rawValue:)), let entityID = s.text(at: 1),
              let activeVersion = s.text(at: 2), let prepGen = s.int(at: 3),
              let prepState = s.text(at: 4).flatMap(PrepState.init(rawValue:)),
              let prepOp = s.text(at: 5).flatMap(OutboxOpType.init(rawValue:)),
              let retryFloor = s.int64(at: 9), let countFloor = s.int(at: 10) else {
            return .skipped(.notFoundOrChanged)
        }
        let dispatchRev = s.text(at: 6), dispatchBase = s.data(at: 7), parentID = s.text(at: 8)
        try s.reset()

        guard activeVersion == expectedVersion, prepGen == expectedPrepGeneration else { return .skipped(.notFoundOrChanged) }
        let existing = try attempt(db, accountID: accountID, slotID: slotID)
        if let existing {
            switch existing.state {
            case .inFlight: return .skipped(.alreadyInFlight)
            case .uncertain: return .skipped(.uncertain)
            case .retryScheduled:
                let due = max(retryFloor, existing.nextAttemptAtMs ?? 0)
                if nowMs < due { return .skipped(.retryNotDue(due)) }
            }
        }
        if kind == .cipher, prepOp == .create || prepOp == .update, let parentID,
           try hasPendingFolderCreate(db, accountID: accountID, folderID: parentID) {
            return .skipped(.missingParentDependency(parentID))
        }
        guard prepState == .ready else { return .skipped(.notReady(prepState)) }

        let prior = try db.prepare("SELECT 1 FROM queue_slot WHERE account_id=?1 AND entity_type=?2 AND entity_id=?3 AND slot_id<?4 LIMIT 1;")
        try prior.bind(accountID, at: 1); try prior.bind(kind.rawValue, at: 2); try prior.bind(entityID, at: 3); try prior.bind(slotID, at: 4)
        if try prior.step() == .row { return .skipped(.predecessorPending) }
        if nowMs < retryFloor { return .skipped(.retryNotDue(retryFloor)) }

        let attemptID = UUID().uuidString
        let nextCount: Int
        if let existing {
            nextCount = existing.attemptCount + 1
            let up = try db.prepareWrite("""
                UPDATE slot_attempt SET attempt_id=?1, attempt_count=attempt_count+1, state='inFlight', next_attempt_at_ms=NULL
                WHERE account_id=?2 AND slot_id=?3 AND intent_version=?4 AND prep_generation=?5
                  AND state='retryScheduled' AND next_attempt_at_ms<=?6;
                """)
            try up.bind(attemptID, at: 1); try up.bind(accountID, at: 2); try up.bind(slotID, at: 3)
            try up.bind(activeVersion, at: 4); try up.bind(prepGen, at: 5); try up.bind(nowMs, at: 6)
            try up.stepDone()
            guard try db.changes() == 1 else { return .skipped(.notFoundOrChanged) }
        } else {
            nextCount = countFloor + 1
            let ins = try db.prepareWrite("""
                INSERT INTO slot_attempt(account_id,slot_id,intent_version,prep_generation,attempt_id,attempt_count,
                    state,next_attempt_at_ms,frozen_op,frozen_revision,frozen_base)
                VALUES (?1,?2,?3,?4,?5,?6,'inFlight',NULL,?7,?8,?9);
                """)
            try ins.bind(accountID, at: 1); try ins.bind(slotID, at: 2); try ins.bind(activeVersion, at: 3)
            try ins.bind(prepGen, at: 4); try ins.bind(attemptID, at: 5); try ins.bind(nextCount, at: 6)
            try ins.bind(prepOp.rawValue, at: 7); try ins.bind(dispatchRev, at: 8); try ins.bind(dispatchBase, at: 9)
            try ins.stepDone()
        }
        return .claimed(Claim(
            accountID: accountID, entityID: entityID, intentVersion: activeVersion, attemptID: attemptID,
            slotID: slotID, entityType: kind, prepGeneration: prepGen, attemptCount: nextCount,
            frozenOp: prepOp, frozenRevision: dispatchRev, resolvedParentID: parentID, permit: permit
        ))
    }

    static func deferAttemptNonEffect(
        _ db: isolated VaultDatabase, claim: Claim, nowMs: Int64, localDelayMs: Int64, serverFloorMs: Int64 = 0
    ) throws -> Int64 {
        try db.requireSyncPermit(claim.permit)
        let q = try db.prepare("""
            SELECT q.retry_floor_ms, a.attempt_count FROM slot_attempt a
            JOIN queue_slot q ON q.account_id=a.account_id AND q.slot_id=a.slot_id
              AND q.active_version=a.intent_version AND q.prep_generation=a.prep_generation
            WHERE a.account_id=?1 AND a.slot_id=?2 AND a.intent_version=?3
              AND a.prep_generation=?4 AND a.attempt_id=?5 AND a.state='inFlight' LIMIT 1;
            """)
        try q.bind(claim.accountID, at: 1); try q.bind(claim.slotID, at: 2); try q.bind(claim.intentVersion, at: 3)
        try q.bind(claim.prepGeneration, at: 4); try q.bind(claim.attemptID, at: 5)
        guard try q.step() == .row, let floor = q.int64(at: 0), let count = q.int(at: 1) else { throw Fault.staleCallback }
        try q.reset()

        let deadline = max(nowMs + max(0, localDelayMs), max(serverFloorMs, floor))
        let upA = try db.prepareWrite("""
            UPDATE slot_attempt SET state='retryScheduled', next_attempt_at_ms=?6
            WHERE account_id=?1 AND slot_id=?2 AND intent_version=?3 AND prep_generation=?4 AND attempt_id=?5 AND state='inFlight';
            """)
        try upA.bind(claim.accountID, at: 1); try upA.bind(claim.slotID, at: 2); try upA.bind(claim.intentVersion, at: 3)
        try upA.bind(claim.prepGeneration, at: 4); try upA.bind(claim.attemptID, at: 5); try upA.bind(deadline, at: 6)
        try upA.stepDone()
        guard try db.changes() == 1 else { throw Fault.staleCallback }

        let upQ = try db.prepareWrite("UPDATE queue_slot SET retry_floor_ms=max(retry_floor_ms,?3), attempt_count_floor=max(attempt_count_floor,?4) WHERE account_id=?1 AND slot_id=?2;")
        try upQ.bind(claim.accountID, at: 1); try upQ.bind(claim.slotID, at: 2); try upQ.bind(deadline, at: 3); try upQ.bind(count, at: 4)
        try upQ.stepDone()
        return deadline
    }

    static func markAttemptUncertain(_ db: isolated VaultDatabase, claim: Claim, reason: String = "uncertainEffect") throws {
        try db.requireSyncPermit(claim.permit)
        let upA = try db.prepareWrite("""
            UPDATE slot_attempt SET state='uncertain', next_attempt_at_ms=NULL
            WHERE account_id=?1 AND slot_id=?2 AND intent_version=?3 AND prep_generation=?4 AND attempt_id=?5 AND state='inFlight';
            """)
        try upA.bind(claim.accountID, at: 1); try upA.bind(claim.slotID, at: 2); try upA.bind(claim.intentVersion, at: 3)
        try upA.bind(claim.prepGeneration, at: 4); try upA.bind(claim.attemptID, at: 5)
        try upA.stepDone()
        guard try db.changes() == 1 else { throw Fault.staleCallback }

        let park = try db.prepareWrite("UPDATE queue_slot SET prep_state='review', review_reason=?3 WHERE account_id=?1 AND slot_id=?2;")
        try park.bind(claim.accountID, at: 1); try park.bind(claim.slotID, at: 2); try park.bind(reason, at: 3)
        try park.stepDone()
    }

    static func recoverInterruptedAttempts(_ db: isolated VaultDatabase) throws {
        try exec(db, """
            UPDATE slot_attempt SET state='uncertain', next_attempt_at_ms=NULL WHERE state='inFlight';
            UPDATE queue_slot SET prep_state='review', review_reason=COALESCE(review_reason,'interruptedAttempt')
            WHERE EXISTS (SELECT 1 FROM slot_attempt a WHERE a.account_id=queue_slot.account_id AND a.slot_id=queue_slot.slot_id AND a.state='uncertain');
            """)
    }

    static func confirmClaimedCipherSlot(
        _ db: isolated VaultDatabase, claim: Claim,
        serverCipher: CipherRow?, confirmedRevision: String?, confirmedBase: Data?
    ) throws {
        guard claim.entityType == .cipher else { throw Fault.staleCallback }
        try db.requireSyncPermit(claim.permit)
        let check = try db.prepare("""
            SELECT 1 FROM slot_attempt a
            JOIN queue_slot q ON q.account_id=a.account_id AND q.slot_id=a.slot_id
              AND q.active_version=a.intent_version AND q.prep_generation=a.prep_generation
            WHERE a.account_id=?1 AND a.slot_id=?2 AND a.intent_version=?3
              AND a.prep_generation=?4 AND a.attempt_id=?5 AND a.state='inFlight'
              AND NOT EXISTS (SELECT 1 FROM queue_slot p WHERE p.account_id=q.account_id
                              AND p.entity_type=q.entity_type AND p.entity_id=q.entity_id AND p.slot_id<q.slot_id)
            LIMIT 1;
            """)
        try check.bind(claim.accountID, at: 1); try check.bind(claim.slotID, at: 2); try check.bind(claim.intentVersion, at: 3)
        try check.bind(claim.prepGeneration, at: 4); try check.bind(claim.attemptID, at: 5)
        guard try check.step() == .row else { throw Fault.staleCallback }
        try check.reset()
        try settleConfirmedCipherHead(db, accountID: claim.accountID, slotID: claim.slotID, entityID: claim.entityID,
                                      confirmedVersion: claim.intentVersion, op: claim.frozenOp,
                                      serverCipher: serverCipher, confirmedRevision: confirmedRevision, confirmedBase: confirmedBase)
    }

    static func verifiedConfirmUncertainCipherSlot(
        _ db: isolated VaultDatabase, accountID: String, slotID: Int64, expectedVersion: String, entityID: String,
        serverCipher: CipherRow, confirmedRevision: String, confirmedBase: Data, permit: SyncWritePermit
    ) throws {
        guard permit.accountID == accountID else { throw VaultCoreError.locked }
        try db.requireSyncPermit(permit)
        let check = try db.prepare("""
            SELECT a.frozen_op FROM slot_attempt a
            JOIN queue_slot q ON q.account_id=a.account_id AND q.slot_id=a.slot_id
              AND q.active_version=a.intent_version AND q.prep_generation=a.prep_generation
            WHERE a.account_id=?1 AND a.slot_id=?2 AND a.intent_version=?3
              AND a.state='uncertain' AND q.entity_type='cipher' AND q.entity_id=?4 LIMIT 1;
            """)
        try check.bind(accountID, at: 1); try check.bind(slotID, at: 2); try check.bind(expectedVersion, at: 3); try check.bind(entityID, at: 4)
        guard try check.step() == .row, let op = check.text(at: 0).flatMap(OutboxOpType.init(rawValue:)) else { throw Fault.staleSnapshot }
        try check.reset()
        try settleConfirmedCipherHead(db, accountID: accountID, slotID: slotID, entityID: entityID,
                                      confirmedVersion: expectedVersion, op: op, serverCipher: serverCipher,
                                      confirmedRevision: confirmedRevision, confirmedBase: confirmedBase)
    }

    static func reviewedDiscardUncertainSlot(
        _ db: isolated VaultDatabase, decisionID: String, receiptExpiresAtMs: Int64,
        accountID: String, slotID: Int64, expectedVersion: String, permit: SyncWritePermit
    ) throws {
        guard permit.accountID == accountID else { throw VaultCoreError.locked }
        try db.requireSyncPermit(permit)
        let check = try db.prepare("""
            SELECT q.entity_type, q.entity_id FROM slot_attempt a
            JOIN queue_slot q ON q.account_id=a.account_id AND q.slot_id=a.slot_id
            WHERE a.account_id=?1 AND a.slot_id=?2 AND a.intent_version=?3 AND a.state='uncertain' LIMIT 1;
            """)
        try check.bind(accountID, at: 1); try check.bind(slotID, at: 2); try check.bind(expectedVersion, at: 3)
        guard try check.step() == .row, let entityType = check.text(at: 0), let entityID = check.text(at: 1) else { throw Fault.staleSnapshot }
        try check.reset()
        try settleImportReceiptIfPresent(db, accountID: accountID, slotID: slotID, version: expectedVersion)
        let rc = try db.prepareWrite("INSERT INTO slot_resolution_receipt VALUES (?1,?2,?3,?4,?5,'discard',NULL,NULL,?6);")
        try rc.bind(accountID, at: 1); try rc.bind(decisionID, at: 2); try rc.bind(entityType, at: 3)
        try rc.bind(entityID, at: 4); try rc.bind(expectedVersion, at: 5); try rc.bind(receiptExpiresAtMs, at: 6)
        try rc.stepDone()
        let del = try db.prepareWrite("DELETE FROM queue_slot WHERE account_id=?1 AND slot_id=?2;")
        try del.bind(accountID, at: 1); try del.bind(slotID, at: 2)
        try del.stepDone()
        guard try db.changes() == 1 else { throw Fault.staleSnapshot }
    }

    private static func settleImportReceiptIfPresent(_ db: isolated VaultDatabase, accountID: String, slotID: Int64, version: String) throws {
        let s = try db.prepareWrite("UPDATE slot_import_receipt SET completed=1, settled=1, live_slot_id=NULL, live_version=NULL WHERE account_id=?1 AND live_slot_id=?2 AND live_version=?3;")
        try s.bind(accountID, at: 1); try s.bind(slotID, at: 2); try s.bind(version, at: 3)
        try s.stepDone()
    }

    private static func settleConfirmedCipherHead(
        _ db: isolated VaultDatabase, accountID: String, slotID: Int64, entityID: String,
        confirmedVersion: String, op: OutboxOpType, serverCipher: CipherRow?,
        confirmedRevision: String?, confirmedBase: Data?
    ) throws {
        if let serverCipher {
            guard serverCipher.accountID == accountID else { throw VaultStorageError.stepFailed("Account mismatch") }
            if op == .create { try db.bindEntity(accountID: accountID, kind: .cipher, localID: entityID, remoteID: serverCipher.id) }
            else if try db.resolveCipherID(entityID, accountID: accountID) != serverCipher.id { throw VaultStorageError.constraintViolation("Unexpected response identity") }
        }
        let successors = try queueForEntity(db, accountID: accountID, entityType: .cipher, entityID: entityID).filter { $0.slotID > slotID }
        let deleted = op == .delete || successors.contains { $0.prepOp == .delete }
        if !deleted, let confirmedRevision {
            if !successors.isEmpty {
                guard let local = try db.cipher(id: entityID, accountID: accountID) else { throw VaultStorageError.notFound }
                try db.upsertCiphersInCurrentTransaction([CipherRow(
                    id: entityID, accountID: accountID, type: local.type, folderID: local.folderID,
                    organizationID: local.organizationID, favorite: local.favorite, reprompt: local.reprompt,
                    edit: local.edit, viewPassword: local.viewPassword, revisionDate: confirmedRevision,
                    creationDate: serverCipher?.creationDate ?? local.creationDate,
                    deletedDate: local.deletedDate, archivedDate: local.archivedDate,
                    encName: local.encName, encNotes: local.encNotes, encBlob: local.encBlob, encCipherKey: local.encCipherKey
                )])
            } else if let c = serverCipher {
                try db.upsertCiphersInCurrentTransaction([CipherRow(
                    id: entityID, accountID: accountID, type: c.type, folderID: c.folderID,
                    organizationID: c.organizationID, favorite: c.favorite, reprompt: c.reprompt,
                    edit: c.edit, viewPassword: c.viewPassword, revisionDate: confirmedRevision,
                    creationDate: c.creationDate, deletedDate: c.deletedDate, archivedDate: c.archivedDate,
                    encName: c.encName, encNotes: c.encNotes, encBlob: c.encBlob, encCipherKey: c.encCipherKey
                )])
            }
        }
        try settleImportReceiptIfPresent(db, accountID: accountID, slotID: slotID, version: confirmedVersion)
        let del = try db.prepareWrite("DELETE FROM queue_slot WHERE account_id=?1 AND slot_id=?2 AND active_version=?3;")
        try del.bind(accountID, at: 1); try del.bind(slotID, at: 2); try del.bind(confirmedVersion, at: 3)
        try del.stepDone()
        guard try db.changes() == 1 else { throw Fault.staleCallback }

        // Advance ONLY the immediate unclaimed successor when confirmation supplies complete evidence.
        // Never splice a new revision with an older dispatch_base on an incomplete response.
        if let next = successors.first, let confirmedRevision, next.prepState != .review,
           try attempt(db, accountID: accountID, slotID: next.slotID) == nil {
            let requiresBase = next.prepOp == .update || next.prepOp == .create
            if !requiresBase || confirmedBase != nil {
                let blockedByParent = requiresBase
                    ? try next.resolvedParentID.map { try hasPendingFolderCreate(db, accountID: accountID, folderID: $0) } ?? false
                    : false
                let adv = try db.prepareWrite("""
                    UPDATE queue_slot SET prep_generation=prep_generation+1, prep_state=?4,
                        dispatch_revision=?5, dispatch_base=?6
                    WHERE account_id=?1 AND slot_id=?2 AND active_version=?3 AND prep_generation=?7;
                    """)
                try adv.bind(accountID, at: 1); try adv.bind(next.slotID, at: 2); try adv.bind(next.activeVersion, at: 3)
                try adv.bind((blockedByParent ? PrepState.parentOnly : .ready).rawValue, at: 4)
                try adv.bind(confirmedRevision, at: 5); try adv.bind(confirmedBase, at: 6); try adv.bind(next.prepGeneration, at: 7)
                try adv.stepDone()
                guard try db.changes() == 1 else { throw Fault.staleSnapshot }
            }
        }
        try db.bumpSourceRevisionInCurrentTransaction(accountID: accountID, changedIDs: [entityID])
    }

    static func confirmClaimedFolderCreateSlot(_ db: isolated VaultDatabase, claim: Claim, serverFolder: FolderRow) throws {
        guard claim.entityType == .folder, claim.frozenOp == .create, serverFolder.accountID == claim.accountID else { throw Fault.staleCallback }
        try db.requireSyncPermit(claim.permit)
        let check = try db.prepare("""
            SELECT 1 FROM slot_attempt WHERE account_id=?1 AND slot_id=?2
              AND intent_version=?3 AND prep_generation=?4 AND attempt_id=?5 AND state='inFlight' LIMIT 1;
            """)
        try check.bind(claim.accountID, at: 1); try check.bind(claim.slotID, at: 2); try check.bind(claim.intentVersion, at: 3)
        try check.bind(claim.prepGeneration, at: 4); try check.bind(claim.attemptID, at: 5)
        guard try check.step() == .row else { throw Fault.staleCallback }
        try check.reset()

        try db.bindEntity(accountID: claim.accountID, kind: .folder, localID: claim.entityID, remoteID: serverFolder.id)
        try db.upsertFoldersInCurrentTransaction([FolderRow(id: claim.entityID, accountID: claim.accountID, encName: serverFolder.encName, revisionDate: serverFolder.revisionDate)])
        let del = try db.prepareWrite("DELETE FROM queue_slot WHERE account_id=?1 AND slot_id=?2 AND active_version=?3;")
        try del.bind(claim.accountID, at: 1); try del.bind(claim.slotID, at: 2); try del.bind(claim.intentVersion, at: 3)
        try del.stepDone()
        guard try db.changes() == 1 else { throw Fault.staleCallback }

        // A cached pair may predate the last confirmation. Only a writer that
        // established a complete, current base can mark the parent as the last blocker.
        let unblock = try db.prepareWrite("""
            UPDATE queue_slot SET prep_generation=prep_generation+1, prep_state='ready'
            WHERE account_id=?1 AND entity_type='cipher' AND resolved_parent_id=?2
              AND prep_state='parentOnly'
              AND NOT EXISTS (SELECT 1 FROM queue_slot p WHERE p.account_id=queue_slot.account_id
                              AND p.entity_type=queue_slot.entity_type AND p.entity_id=queue_slot.entity_id AND p.slot_id<queue_slot.slot_id)
              AND NOT EXISTS (SELECT 1 FROM slot_attempt a WHERE a.account_id=queue_slot.account_id AND a.slot_id=queue_slot.slot_id);
            """)
        try unblock.bind(claim.accountID, at: 1); try unblock.bind(claim.entityID, at: 2)
        try unblock.stepDone()
    }

    static func advancePreparationFromVerifiedBase(
        _ db: isolated VaultDatabase, accountID: String, slotID: Int64,
        expectedVersion: String, expectedPrepGeneration: Int,
        verifiedRevision: String, verifiedBase: Data, permit: SyncWritePermit
    ) throws {
        guard permit.accountID == accountID else { throw VaultCoreError.locked }
        try db.requireSyncPermit(permit)
        let s = try db.prepareWrite("""
            UPDATE queue_slot SET prep_generation=prep_generation+1,
                prep_state=CASE WHEN EXISTS (
                    SELECT 1 FROM queue_slot f WHERE f.account_id=queue_slot.account_id AND f.entity_type='folder'
                    AND f.entity_id=queue_slot.resolved_parent_id AND f.prep_op='create'
                ) THEN 'parentOnly' ELSE 'ready' END,
                dispatch_revision=?5, dispatch_base=?6, review_reason=NULL
            WHERE account_id=?1 AND slot_id=?2 AND active_version=?3 AND prep_generation=?4
              AND NOT EXISTS (SELECT 1 FROM slot_attempt a WHERE a.account_id=queue_slot.account_id
                              AND a.slot_id=queue_slot.slot_id AND a.state IN ('inFlight','uncertain'));
            """)
        try s.bind(accountID, at: 1); try s.bind(slotID, at: 2); try s.bind(expectedVersion, at: 3)
        try s.bind(expectedPrepGeneration, at: 4); try s.bind(verifiedRevision, at: 5); try s.bind(verifiedBase, at: 6)
        try s.stepDone()
        guard try db.changes() == 1 else { throw Fault.staleSnapshot }
    }

    static func pruneExpiredResolutionReceipts(_ db: isolated VaultDatabase, accountID: String, nowMs: Int64) throws -> Int32 {
        let s = try db.prepareWrite("""
            DELETE FROM slot_resolution_receipt WHERE account_id=?1 AND decision_id IN (
                SELECT decision_id FROM slot_resolution_receipt WHERE account_id=?1 AND expires_at_ms<=?2
                ORDER BY expires_at_ms ASC, decision_id ASC LIMIT 64
            );
            """)
        try s.bind(accountID, at: 1); try s.bind(nowMs, at: 2)
        try s.stepDone()
        return try db.changes()
    }
}
