import Foundation
import VaultCoreAPI
import VaultPrimitives

struct CommandAttempt: Sendable {
    let commandID: Int64
    let accountID: String
    let id: UUID
    let sessionID: UUID?
    let runtime: AccountSessionLease?
}

extension VaultDatabase {
    /// A command is identified by its monotonically allocated outbox ID. Confirming
    /// or superseding a command also removes its attempt record via the foreign key.
    func beginAttempt(_ command: OutboxRow, sessionID: UUID?, runtime: AccountSessionLease? = nil) throws -> CommandAttempt? {
        try transaction {
            if let sessionID, try session(accountID: command.accountID)?.sessionID != sessionID {
                throw VaultCoreError.notAuthenticated
            }
            if let runtime, try !accepts(runtime) { throw VaultCoreError.locked }
            let attempt = UUID()
            let claim = try prepareWrite("""
                INSERT INTO command_attempt(command_id, attempt_id, attempt_count, state)
                SELECT id, ?1, 1, 'inFlight' FROM outbox
                 WHERE id = ?2 AND account_id = ?3 AND entity_type = ?4 AND entity_id = ?5
                   AND op_type = ?6 AND payload_json = ?7 AND issue IS NULL
                   AND last_known_revision_date IS ?8 AND base_payload_json IS ?9
                   AND NOT EXISTS (SELECT 1 FROM outbox prior WHERE prior.account_id = ?3
                       AND prior.entity_type = ?4 AND prior.entity_id = ?5 AND prior.id < ?2)
                ON CONFLICT(command_id) DO UPDATE SET
                    attempt_id = excluded.attempt_id, attempt_count = attempt_count + 1,
                    state = 'inFlight', next_attempt_at = NULL WHERE command_attempt.state = 'retryScheduled';
                """)
            try claim.bind(attempt.uuidString, at: 1)
            try claim.bind(command.id, at: 2)
            try claim.bind(command.accountID, at: 3)
            try claim.bind(command.entityType.rawValue, at: 4)
            try claim.bind(command.entityID, at: 5)
            try claim.bind(command.opType.rawValue, at: 6)
            try claim.bind(command.payloadJSON, at: 7)
            try claim.bind(command.lastKnownRevisionDate, at: 8)
            try claim.bind(command.basePayloadJSON, at: 9)
            try claim.stepDone()
            guard try changes() == 1 else { return nil }
            return CommandAttempt(commandID: command.id, accountID: command.accountID, id: attempt, sessionID: sessionID, runtime: runtime)
        }
    }

    func commitAttempt<T: Sendable>(_ attempt: CommandAttempt,
                                    _ body: @Sendable (isolated VaultDatabase) throws -> T) throws -> T {
        try transaction {
            if let expected = attempt.sessionID, try session(accountID: attempt.accountID)?.sessionID != expected {
                throw VaultCoreError.notAuthenticated
            }
            if let runtime = attempt.runtime, try !accepts(runtime) { throw VaultCoreError.locked }
            let check = try prepare("""
                SELECT 1 FROM command_attempt WHERE command_id = ? AND attempt_id = ? AND state = 'inFlight';
                """)
            try check.bind(attempt.commandID, at: 1)
            try check.bind(attempt.id.uuidString, at: 2)
            guard try check.step() == .row else { throw VaultCoreError.conflict("Delivery attempt superseded.") }
            try check.reset()
            return try body(self)
        }
    }

    // Successful commands cascade-delete their attempts. A failed or skipped
    // command must leave inFlight even when the handler returned without throwing.
    func deferAttempt(_ attempt: CommandAttempt, now: Date, ambiguous: Bool) throws {
        try transaction {
            let stmt = try prepareWrite("""
                UPDATE command_attempt SET state = CASE WHEN EXISTS (
                    SELECT 1 FROM outbox WHERE id = command_id AND
                    (issue = 'unconfirmedCreate' OR (?1 AND op_type <> 'create' AND issue IS NULL))
                ) THEN 'uncertain' ELSE 'retryScheduled' END,
                next_attempt_at = ?2 + min(300, 1 << min(attempt_count, 9))
                WHERE command_id = ?3 AND attempt_id = ?4 AND state = 'inFlight';
                """)
            try stmt.bind(ambiguous ? 1 : 0, at: 1)
            try stmt.bind(now.timeIntervalSince1970, at: 2)
            try stmt.bind(attempt.commandID, at: 3)
            try stmt.bind(attempt.id.uuidString, at: 4)
            try stmt.stepDone()
            guard try changes() == 1 else { return }
            try parkAmbiguousMutation(commandID: attempt.commandID)
        }
    }

    private func parkAmbiguousMutation(commandID: Int64) throws {
        let stmt = try prepareWrite("""
            UPDATE outbox SET issue = CASE WHEN op_type = 'delete' THEN 'deleteConflict' ELSE 'updateConflict' END
            WHERE id = ? AND issue IS NULL AND op_type <> 'create'
              AND EXISTS (SELECT 1 FROM command_attempt WHERE command_id = outbox.id AND state = 'uncertain');
            """)
        try stmt.bind(commandID, at: 1)
        try stmt.stepDone()
    }

    // The sole writer has restarted. Only an unmarked create is known not to
    // have been dispatched: every POST has a second durable pre-dispatch marker.
    static func recoverInterruptedAttempts(_ handle: OpaquePointer) throws {
        try exec(handle, """
            BEGIN IMMEDIATE;
            UPDATE command_attempt SET state = CASE WHEN EXISTS (
                SELECT 1 FROM outbox WHERE id = command_id AND op_type = 'create' AND issue IS NULL
            ) THEN 'retryScheduled' ELSE 'uncertain' END, next_attempt_at = NULL WHERE state = 'inFlight';
            UPDATE outbox SET issue = CASE WHEN op_type = 'delete' THEN 'deleteConflict' ELSE 'updateConflict' END
            WHERE id IN (SELECT command_id FROM command_attempt WHERE state = 'uncertain')
              AND issue IS NULL AND op_type <> 'create';
            COMMIT;
            """)
    }

    func hasActiveAttempt(commandID: Int64) throws -> Bool {
        let stmt = try prepare("SELECT 1 FROM command_attempt WHERE command_id = ? AND state = 'inFlight';")
        try stmt.bind(commandID, at: 1)
        return try stmt.step() == .row
    }

    func releaseReviewedAttempt(commandID: Int64) throws {
        let stmt = try prepareWrite("UPDATE command_attempt SET state = 'retryScheduled', next_attempt_at = NULL WHERE command_id = ? AND state <> 'inFlight';")
        try stmt.bind(commandID, at: 1)
        try stmt.stepDone()
    }

    func pendingChangeSummaries(accountID: String) throws -> [PendingChangeSummary] {
        let stmt = try prepare("""
            SELECT o.id, o.op_type, o.entity_type, o.entity_id, o.issue, o.created_at,
                   a.state, a.attempt_count, a.next_attempt_at
            FROM outbox o LEFT JOIN command_attempt a ON o.id = a.command_id
            WHERE o.account_id = ? ORDER BY o.id;
            """)
        try stmt.bind(accountID, at: 1)
        var result: [PendingChangeSummary] = []
        while try stmt.step() == .row {
            guard let id = stmt.int64(at: 0), let op = stmt.text(at: 1).flatMap(OutboxOpType.init(rawValue:)),
                  let kind = stmt.text(at: 2).flatMap(OutboxEntityType.init(rawValue:)), let entity = stmt.text(at: 3) else {
                throw VaultStorageError.stepFailed("Invalid pending command")
            }
            let issue = stmt.text(at: 4).flatMap(OutboxIssue.init(rawValue:))
            guard stmt.isNull(at: 4) || issue != nil else { throw VaultStorageError.stepFailed("Invalid command status") }
            result.append(PendingChangeSummary(
                id: id, opType: op, entityType: kind, entityID: entity, issue: issue, createdAt: stmt.date(at: 5),
                attemptState: stmt.text(at: 6).flatMap(DeliveryStatus.init(rawValue:)),
                attemptCount: stmt.int(at: 7) ?? 0, retryAt: stmt.date(at: 8)
            ))
        }
        return result
    }
}
