import Foundation
import VaultCoreAPI
import VaultPrimitives

enum DeliveryBackoffPolicy {
    /// Deterministic test override for jitter fraction in `0...0.25`.
    /// When `nil`, production backoff adds bounded random jitter in `0...0.25`.
    @TaskLocal static var jitterFraction: Double?

    static let maxBackoffSeconds: TimeInterval = 300
    static let maxWakeupSleepSeconds: TimeInterval = 3600
    static let maxJitterFraction: Double = 0.25
    /// Maximum automatic verification checks for an `.unconfirmedCreate` command before parking (R21).
    static let maxUnconfirmedCreateVerificationRounds: Int = 8
    /// Sentinel value stored in `command_attempt.next_attempt_at` when automatic verification is parked.
    static let parkedVerificationSentinel: TimeInterval = -1

    static func currentJitterFraction() -> Double {
        if let override = jitterFraction {
            return max(0, min(override, maxJitterFraction))
        }
        return Double.random(in: 0...maxJitterFraction)
    }

    static func computeRetryDelay(
        attemptCount: Int,
        minimumDelay: TimeInterval? = nil,
        jitterFraction: Double = 0
    ) -> TimeInterval {
        let clampedAttempt = max(0, min(attemptCount, 9))
        let base = min(maxBackoffSeconds, Double(1 << clampedAttempt))
        let fraction = max(0, min(jitterFraction, maxJitterFraction))
        let jittered = min(maxBackoffSeconds, base + base * fraction)
        let serverDelay: TimeInterval
        if let minimumDelay, minimumDelay.isFinite, minimumDelay > 0 {
            serverDelay = minimumDelay
        } else {
            serverDelay = 0
        }
        return max(jittered, serverDelay)
    }
}

struct CommandAttempt: Sendable {
    let command: OutboxRow
    var commandID: Int64 { command.id }
    var accountID: String { command.accountID }
    let id: UUID
    let permit: SyncWritePermit
    let folderID: String?
}

enum CommandClaimSkipReason: Sendable, Equatable {
    case insufficientCoverage
    case notFoundOrChanged
    case blocked(OutboxIssue)
    case predecessorPending
    case missingParentFolder(String)
    case alreadyInFlight
    case uncertain
    case retryNotDue(Date)
}

enum CommandClaimResult: Sendable {
    case claimed(CommandAttempt)
    case skipped(CommandClaimSkipReason)
}

enum DeliveryWakeupPlan: Sendable, Equatable {
    case idle
    case dueNow
    case waitUntil(Date)
}

extension VaultDatabase {
    /// A command is identified by its monotonically allocated outbox ID. Confirming
    /// or superseding a command also removes its attempt record via the foreign key.
    func beginAttempt(
        _ command: OutboxRow,
        permit: SyncWritePermit,
        now: Date = Date()
    ) throws -> CommandAttempt? {
        switch try claimAttempt(command, permit: permit, now: now) {
        case .claimed(let attempt):
            return attempt
        case .skipped:
            return nil
        }
    }

    /// Atomically verifies writer authority, command snapshot, same-entity FIFO order,
    /// parent folder prerequisites, absence of a competing active/uncertain attempt, and
    /// retry deadline (`next_attempt_at IS NULL OR next_attempt_at <= now`).
    ///
    /// Skipped work never creates a `command_attempt` row or increments `attempt_count`.
    func claimAttempt(
        _ command: OutboxRow,
        permit: SyncWritePermit,
        evidence: DeliveryEvidence = .direct,
        now: Date = Date()
    ) throws -> CommandClaimResult {
        try transaction {
            guard permit.accountID == command.accountID else { throw VaultCoreError.locked }
            try requireSyncPermit(permit)
            guard try permitsDelivery(command, evidence: evidence, permit: permit) else {
                return .skipped(.insufficientCoverage)
            }
            let attemptID = UUID()
            let nowEpoch = now.timeIntervalSince1970

            let claim = try prepareWrite("""
                INSERT INTO command_attempt(command_id, attempt_id, attempt_count, state)
                SELECT id, ?1, 1, 'inFlight' FROM outbox
                 WHERE id = ?2 AND account_id = ?3 AND entity_type = ?4 AND entity_id = ?5
                   AND op_type = ?6 AND payload_json = ?7 AND issue IS NULL
                   AND last_known_revision_date IS ?8 AND base_payload_json IS ?9
                   AND NOT EXISTS (
                       SELECT 1 FROM outbox prior
                        WHERE prior.account_id = ?3
                          AND prior.entity_type = ?4
                          AND prior.entity_id = ?5
                          AND prior.id < ?2
                   )
                   AND (
                       outbox.entity_type <> 'cipher'
                       OR outbox.op_type NOT IN ('create', 'update')
                       OR outbox.folder_id IS NULL
                       OR NOT EXISTS (
                           SELECT 1 FROM outbox folder_create
                            WHERE folder_create.account_id = ?3
                              AND folder_create.entity_type = 'folder'
                              AND folder_create.entity_id = outbox.folder_id
                              AND folder_create.op_type = 'create'
                       )
                   )
                ON CONFLICT(command_id) DO UPDATE SET
                    attempt_id = excluded.attempt_id,
                    attempt_count = attempt_count + 1,
                    state = 'inFlight',
                    next_attempt_at = NULL
                 WHERE command_attempt.state = 'retryScheduled'
                   AND (command_attempt.next_attempt_at IS NULL OR command_attempt.next_attempt_at <= ?10);
                """)
            try claim.bind(attemptID.uuidString, at: 1)
            try claim.bind(command.id, at: 2)
            try claim.bind(command.accountID, at: 3)
            try claim.bind(command.entityType.rawValue, at: 4)
            try claim.bind(command.entityID, at: 5)
            try claim.bind(command.opType.rawValue, at: 6)
            try claim.bind(command.payloadJSON, at: 7)
            try claim.bind(command.lastKnownRevisionDate, at: 8)
            try claim.bind(command.basePayloadJSON, at: 9)
            try claim.bind(nowEpoch, at: 10)
            try claim.stepDone()

            if try changes() == 1 {
                let claimedFolderID: String?
                if command.entityType == .cipher && (command.opType == .create || command.opType == .update) {
                    let folderStmt = try prepare("SELECT folder_id FROM outbox WHERE id = ?1 AND account_id = ?2 LIMIT 1;")
                    try folderStmt.bind(command.id, at: 1)
                    try folderStmt.bind(command.accountID, at: 2)
                    claimedFolderID = (try folderStmt.step() == .row) ? folderStmt.text(at: 0) : nil
                } else {
                    claimedFolderID = nil
                }
                return .claimed(
                    CommandAttempt(
                        command: command,
                        id: attemptID,
                        permit: permit,
                        folderID: claimedFolderID
                    )
                )
            }

            return .skipped(
                try classifyClaimSkipInCurrentTransaction(
                    command: command,
                    nowEpoch: nowEpoch
                )
            )
        }
    }

    private func classifyClaimSkipInCurrentTransaction(
        command: OutboxRow,
        nowEpoch: TimeInterval
    ) throws -> CommandClaimSkipReason {
        let rowStmt = try prepare("""
            SELECT op_type, entity_type, entity_id, payload_json,
                   last_known_revision_date, base_payload_json, issue, folder_id
              FROM outbox
             WHERE id = ?1 AND account_id = ?2
             LIMIT 1;
            """)
        try rowStmt.bind(command.id, at: 1)
        try rowStmt.bind(command.accountID, at: 2)
        guard try rowStmt.step() == .row else {
            return .notFoundOrChanged
        }

        let opType = rowStmt.text(at: 0)
        let entityType = rowStmt.text(at: 1)
        let entityID = rowStmt.text(at: 2)
        let payloadJSON = rowStmt.text(at: 3)
        let lastKnownRevisionDate = rowStmt.text(at: 4)
        let basePayloadJSON = rowStmt.text(at: 5)
        let rawIssue = rowStmt.text(at: 6)
        let folderID = rowStmt.text(at: 7)

        guard opType == command.opType.rawValue,
              entityType == command.entityType.rawValue,
              entityID == command.entityID,
              payloadJSON == command.payloadJSON,
              lastKnownRevisionDate == command.lastKnownRevisionDate,
              basePayloadJSON == command.basePayloadJSON else {
            return .notFoundOrChanged
        }
        if let rawIssue, let issue = OutboxIssue(rawValue: rawIssue) {
            return .blocked(issue)
        }

        let priorStmt = try prepare("""
            SELECT 1 FROM outbox
             WHERE account_id = ?1 AND entity_type = ?2 AND entity_id = ?3 AND id < ?4
             LIMIT 1;
            """)
        try priorStmt.bind(command.accountID, at: 1)
        try priorStmt.bind(command.entityType.rawValue, at: 2)
        try priorStmt.bind(command.entityID, at: 3)
        try priorStmt.bind(command.id, at: 4)
        if try priorStmt.step() == .row {
            return .predecessorPending
        }

        if command.entityType == .cipher,
           command.opType == .create || command.opType == .update,
           let folderID,
           try hasPendingCreate(accountID: command.accountID, kind: .folder, localID: folderID) {
            return .missingParentFolder(folderID)
        }

        let attemptStmt = try prepare("""
            SELECT state, next_attempt_at FROM command_attempt WHERE command_id = ?1 LIMIT 1;
            """)
        try attemptStmt.bind(command.id, at: 1)
        if try attemptStmt.step() == .row {
            let state = attemptStmt.text(at: 0)
            let nextAttempt = attemptStmt.double(at: 1)
            switch state {
            case "inFlight":
                return .alreadyInFlight
            case "uncertain":
                return .uncertain
            case "retryScheduled":
                if let nextAttempt, nextAttempt > nowEpoch {
                    return .retryNotDue(Date(timeIntervalSince1970: nextAttempt))
                }
            default:
                break
            }
        }

        return .notFoundOrChanged
    }

    func commitAttempt<T: Sendable>(_ attempt: CommandAttempt,
                                    _ body: @Sendable (isolated VaultDatabase) throws -> T) throws -> T {
        try transaction {
            try requireSyncPermit(attempt.permit)
            let check = try prepare("""
                SELECT 1 FROM command_attempt a JOIN outbox o ON a.command_id = o.id
                WHERE command_id = ?1 AND attempt_id = ?2 AND state = 'inFlight'
                  AND o.account_id = ?3 AND o.entity_type = ?4 AND o.entity_id = ?5
                  AND o.op_type = ?6 AND o.payload_json = ?7
                  AND o.last_known_revision_date IS ?8 AND o.base_payload_json IS ?9
                  AND (o.entity_type != 'cipher' OR o.op_type NOT IN ('create','update') OR o.folder_id IS ?10);
                """)
            try check.bind(attempt.commandID, at: 1)
            try check.bind(attempt.id.uuidString, at: 2)
            let command = attempt.command
            try check.bind(command.accountID, at: 3)
            try check.bind(command.entityType.rawValue, at: 4)
            try check.bind(command.entityID, at: 5)
            try check.bind(command.opType.rawValue, at: 6)
            try check.bind(command.payloadJSON, at: 7)
            try check.bind(command.lastKnownRevisionDate, at: 8)
            try check.bind(command.basePayloadJSON, at: 9)
            try check.bind(attempt.folderID, at: 10)
            guard try check.step() == .row else { throw VaultCoreError.conflict("Delivery attempt superseded.") }
            try check.reset()
            return try body(self)
        }
    }

    // Successful commands cascade-delete their attempts. A failed or skipped
    // command must leave inFlight even when the handler returned without throwing.
    @discardableResult
    func deferAttempt(
        _ attempt: CommandAttempt,
        now: Date,
        ambiguous: Bool,
        minimumDelay: TimeInterval? = nil,
        jitterFraction: Double = 0
    ) throws -> Date? {
        try transaction {
            try requireSyncPermit(attempt.permit)

            let lookup = try prepare("""
                SELECT a.attempt_count, o.op_type, o.issue, o.entity_type, o.entity_id
                  FROM command_attempt a
                  JOIN outbox o ON o.id = a.command_id
                 WHERE a.command_id = ?1 AND a.attempt_id = ?2 AND a.state = 'inFlight'
                 LIMIT 1;
                """)
            try lookup.bind(attempt.commandID, at: 1)
            try lookup.bind(attempt.id.uuidString, at: 2)
            guard try lookup.step() == .row,
                  let attemptCount = lookup.int(at: 0),
                  let rawOpType = lookup.text(at: 1),
                  let entity = lookup.text(at: 3).flatMap(OutboxEntityType.init(rawValue:)),
                  let localID = lookup.text(at: 4) else {
                return nil
            }
            let rawIssue = lookup.text(at: 2)
            try lookup.reset()

            let isUnconfirmedCreate = rawIssue == OutboxIssue.unconfirmedCreate.rawValue
            let isAmbiguousMutation = ambiguous && rawOpType != OutboxOpType.create.rawValue && rawIssue == nil
            let isUserBlocked = rawIssue != nil && !isUnconfirmedCreate

            let newState = (isUnconfirmedCreate || isAmbiguousMutation) ? "uncertain" : "retryScheduled"
            let nextAttemptAt: TimeInterval?
            if isUserBlocked || isAmbiguousMutation {
                // User-blocked conflicts and rejections never arm automatic retry timers.
                nextAttemptAt = nil
            } else {
                let delay = DeliveryBackoffPolicy.computeRetryDelay(
                    attemptCount: attemptCount,
                    minimumDelay: minimumDelay,
                    jitterFraction: jitterFraction
                )
                nextAttemptAt = now.timeIntervalSince1970 + delay
            }

            let stmt = try prepareWrite("""
                UPDATE command_attempt
                   SET state = ?1, next_attempt_at = ?2
                 WHERE command_id = ?3 AND attempt_id = ?4 AND state = 'inFlight';
                """)
            try stmt.bind(newState, at: 1)
            try stmt.bind(nextAttemptAt, at: 2)
            try stmt.bind(attempt.commandID, at: 3)
            try stmt.bind(attempt.id.uuidString, at: 4)
            try stmt.stepDone()
            guard try changes() == 1 else { return nil }
            try parkAmbiguousMutation(commandID: attempt.commandID)
            if try changes() > 0, entity == .cipher {
                try bumpSourceRevisionInCurrentTransaction(accountID: attempt.accountID, changedIDs: [localID])
            }
            if newState == "retryScheduled", rawIssue == nil,
               (entity == .send || [.create, .trash, .restore, .archive, .unarchive].contains(attempt.command.opType)) {
                // An edit can arrive before the transport proves non-delivery.
                try normalizeOutboxEntityInCurrentTransaction(accountID: attempt.accountID, entityType: entity, entityID: localID)
            }
            return nextAttemptAt.map { Date(timeIntervalSince1970: $0) }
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

    /// Records an inconclusive verification pull for an `.unconfirmedCreate` outbox row (R21).
    /// Backs off exponentially (2, 4, 8, 16, 32, 64, 128s) and parks after 8 unchanged rounds.
    func recordUnconfirmedCreateVerificationMiss(
        commandID: Int64,
        now: Date,
        jitterFraction: Double = 0
    ) throws {
        let lookup = try prepare("SELECT attempt_count FROM command_attempt WHERE command_id = ?;")
        try lookup.bind(commandID, at: 1)
        let existingCount: Int?
        if try lookup.step() == .row {
            existingCount = lookup.int(at: 0) ?? 0
        } else {
            existingCount = nil
        }
        try lookup.reset()

        let nextCount = (existingCount ?? 0) + 1
        let nextAttemptAt: TimeInterval
        if nextCount >= DeliveryBackoffPolicy.maxUnconfirmedCreateVerificationRounds {
            nextAttemptAt = DeliveryBackoffPolicy.parkedVerificationSentinel
        } else {
            let delay = DeliveryBackoffPolicy.computeRetryDelay(
                attemptCount: nextCount,
                jitterFraction: jitterFraction
            )
            nextAttemptAt = now.timeIntervalSince1970 + delay
        }

        if existingCount != nil {
            let update = try prepareWrite("""
                UPDATE command_attempt
                   SET state = 'uncertain', attempt_count = ?1, next_attempt_at = ?2
                 WHERE command_id = ?3;
                """)
            try update.bind(nextCount, at: 1)
            try update.bind(nextAttemptAt, at: 2)
            try update.bind(commandID, at: 3)
            try update.stepDone()
        } else {
            let insert = try prepareWrite("""
                INSERT INTO command_attempt (command_id, attempt_id, attempt_count, state, next_attempt_at)
                VALUES (?1, ?2, ?3, 'uncertain', ?4);
                """)
            try insert.bind(commandID, at: 1)
            try insert.bind(UUID().uuidString, at: 2)
            try insert.bind(nextCount, at: 3)
            try insert.bind(nextAttemptAt, at: 4)
            try insert.stepDone()
        }
    }

    /// Computes the next meaningful delivery wake-up from persisted outbox and attempt rows.
    ///
    /// User-blocked items (and any successors or dependent cipher writes blocked behind them)
    /// return `.idle` so the scheduler never arms hot retry timers for user-blocked work.
    func deliveryWakeupPlan(accountID: String, now: Date) throws -> DeliveryWakeupPlan {
        let stmt = try prepare("""
            SELECT o.issue, a.state, a.next_attempt_at, a.attempt_count
              FROM outbox o
              LEFT JOIN command_attempt a ON a.command_id = o.id
             WHERE o.account_id = ?1
               AND (o.issue IS NULL OR o.issue = 'unconfirmedCreate')
               AND NOT EXISTS (
                   SELECT 1 FROM outbox prior
                    WHERE prior.account_id = o.account_id
                      AND prior.entity_type = o.entity_type
                      AND prior.entity_id = o.entity_id
                      AND prior.id < o.id
               )
               AND (
                   o.entity_type <> 'cipher'
                   OR o.op_type NOT IN ('create', 'update')
                   OR o.folder_id IS NULL
                   OR NOT EXISTS (
                       SELECT 1 FROM outbox folder_create
                        WHERE folder_create.account_id = o.account_id
                          AND folder_create.entity_type = 'folder'
                          AND folder_create.entity_id = o.folder_id
                          AND folder_create.op_type = 'create'
                   )
               )
             ORDER BY o.id ASC;
            """)
        try stmt.bind(accountID, at: 1)
        let nowEpoch = now.timeIntervalSince1970
        var earliestFuture: TimeInterval?

        while try stmt.step() == .row {
            let issue = stmt.text(at: 0)
            let state = stmt.text(at: 1)
            let nextAttemptAt = stmt.double(at: 2)
            let attemptCount = stmt.int(at: 3) ?? 0

            if state == "inFlight" {
                continue
            }
            if issue == nil && state == "uncertain" {
                continue
            }
            if issue == OutboxIssue.unconfirmedCreate.rawValue,
               state == "uncertain",
               (attemptCount >= DeliveryBackoffPolicy.maxUnconfirmedCreateVerificationRounds
                   || (nextAttemptAt ?? 0) < 0) {
                continue
            }
            if let nextAttemptAt, nextAttemptAt > nowEpoch {
                if let current = earliestFuture {
                    earliestFuture = min(current, nextAttemptAt)
                } else {
                    earliestFuture = nextAttemptAt
                }
            } else {
                return .dueNow
            }
        }

        if let earliestFuture {
            return .waitUntil(Date(timeIntervalSince1970: earliestFuture))
        }
        return .idle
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

    /// The absence of an issue is not evidence that a command is still a draft.
    func hasAttempt(commandID: Int64) throws -> Bool {
        let stmt = try prepare("SELECT 1 FROM command_attempt WHERE command_id = ?;")
        try stmt.bind(commandID, at: 1)
        return try stmt.step() == .row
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
            let rawRetryAt = stmt.double(at: 8)
            let retryDate: Date? = (rawRetryAt != nil && rawRetryAt! > 0) ? Date(timeIntervalSince1970: rawRetryAt!) : nil
            result.append(PendingChangeSummary(
                id: id, opType: op, entityType: kind, entityID: entity, issue: issue, createdAt: stmt.date(at: 5),
                attemptState: stmt.text(at: 6).flatMap(DeliveryStatus.init(rawValue:)),
                attemptCount: stmt.int(at: 7) ?? 0, retryAt: retryDate
            ))
        }
        return result
    }
}
