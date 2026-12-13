import Foundation
import VaultPrimitives

extension VaultDatabase {
    /// Returns `true` if a passkey handoff receipt has been durably completed for `accountID`.
    public func isPasskeyImportCompleted(id: String, accountID: String) throws -> Bool {
        let stmt = try prepare("""
        SELECT completed
        FROM passkey_import_receipt
        WHERE id = ?1 AND account_id = ?2
        LIMIT 1;
        """)
        try stmt.bind(id, at: 1)
        try stmt.bind(accountID, at: 2)
        guard try stmt.step() == .row else { return false }
        return stmt.bool(at: 0) ?? false
    }

    /// Crash-safe passkey-import commit. The receipt, unique linked outbox write, optimistic
    /// local cipher row, and completion bit become visible together in one atomic transaction.
    ///
    /// Returns `false` if the receipt was already completed (including when a concurrent
    /// `finalizeOutboxWrite` finished and marked it completed), ensuring replay never creates
    /// duplicate outbox mutations or resurrects a replaced placeholder.
    @discardableResult
    public func enqueueOutboxForPasskeyImport(
        receiptID: String,
        accountID: String,
        operation: OutboxDraft,
        localCipher: CipherRow,
        folderID: String? = nil
    ) throws -> Bool {
        guard operation.accountID == accountID,
              localCipher.accountID == accountID,
              localCipher.id == operation.entityID else {
            throw VaultStorageError.stepFailed("Passkey import persistence mismatch")
        }

        let resolvedFolder = resolveOutboxFolderID(
            explicit: folderID,
            localCipher: localCipher,
            operation: operation
        )

        return try transaction {
            let shouldContinue = try ensurePasskeyImportOutboxInCurrentTransaction(
                receiptID: receiptID,
                accountID: accountID,
                operation: operation,
                folderID: resolvedFolder,
                coalesceExistingEntity: true
            )
            guard shouldContinue else { return false }

            try upsertCiphersInCurrentTransaction([localCipher])

            let completeStmt = try prepareWrite("""
            UPDATE passkey_import_receipt
            SET completed = 1
            WHERE id = ?1 AND account_id = ?2;
            """)
            try completeStmt.bind(receiptID, at: 1)
            try completeStmt.bind(accountID, at: 2)
            try completeStmt.stepDone()
            return true
        }
    }

    /// Records a pending passkey-import receipt and linked outbox row without marking it
    /// completed yet (used for staged imports and recovery testing).
    @discardableResult
    public func enqueueOutboxForPasskeyImport(
        receiptID: String,
        accountID: String,
        operation: OutboxDraft,
        folderID: String? = nil
    ) throws -> Bool {
        guard operation.accountID == accountID else {
            throw VaultStorageError.stepFailed("Passkey import outbox account mismatch")
        }
        let resolvedFolder = resolveOutboxFolderID(
            explicit: folderID,
            localCipher: nil,
            operation: operation
        )
        return try transaction {
            try ensurePasskeyImportOutboxInCurrentTransaction(
                receiptID: receiptID,
                accountID: accountID,
                operation: operation,
                folderID: resolvedFolder,
                coalesceExistingEntity: false
            )
        }
    }

    /// Marks a passkey import receipt as completed (inserting a completed receipt if absent).
    public func completePasskeyImport(id: String, accountID: String) throws {
        try transaction {
            let stmt = try prepareWrite("""
            INSERT INTO passkey_import_receipt (id, account_id, completed)
            VALUES (?1, ?2, 1)
            ON CONFLICT(account_id, id) DO UPDATE SET completed = 1;
            """)
            try stmt.bind(id, at: 1)
            try stmt.bind(accountID, at: 2)
            try stmt.stepDone()
        }
    }

    private func ensurePasskeyImportOutboxInCurrentTransaction(
        receiptID: String,
        accountID: String,
        operation: OutboxDraft,
        folderID: String?,
        coalesceExistingEntity: Bool
    ) throws -> Bool {
        let insertReceipt = try prepareWrite("""
        INSERT INTO passkey_import_receipt (id, account_id, completed)
        VALUES (?1, ?2, 0)
        ON CONFLICT(account_id, id) DO NOTHING
        RETURNING id;
        """)
        try insertReceipt.bind(receiptID, at: 1)
        try insertReceipt.bind(accountID, at: 2)
        let inserted = try insertReceipt.step() == .row

        if !inserted {
            let receiptStmt = try prepare("""
            SELECT outbox_id, completed
            FROM passkey_import_receipt
            WHERE id = ?1 AND account_id = ?2
            LIMIT 1;
            """)
            try receiptStmt.bind(receiptID, at: 1)
            try receiptStmt.bind(accountID, at: 2)
            guard try receiptStmt.step() == .row else {
                throw VaultStorageError.stepFailed("Passkey import receipt account mismatch")
            }

            if receiptStmt.bool(at: 1) == true {
                return false
            }

            if let existingOutboxID = receiptStmt.int64(at: 0) {
                let linkedStmt = try prepare("""
                SELECT account_id, op_type, entity_type, entity_id, issue
                FROM outbox
                WHERE id = ?1
                LIMIT 1;
                """)
                try linkedStmt.bind(existingOutboxID, at: 1)
                guard try linkedStmt.step() == .row,
                      linkedStmt.text(at: 0) == accountID else {
                    throw VaultStorageError.stepFailed("Passkey import outbox link mismatch")
                }
                guard linkedStmt.isNull(at: 4) else {
                    throw VaultStorageError.stepFailed(
                        "Resolve the pending outbox issue before importing a passkey"
                    )
                }

                let tupleMatches = linkedStmt.text(at: 1) == operation.opType.rawValue
                    && linkedStmt.text(at: 2) == operation.entityType.rawValue
                    && linkedStmt.text(at: 3) == operation.entityID

                if !tupleMatches {
                    guard coalesceExistingEntity else {
                        throw VaultStorageError.stepFailed("Passkey import outbox link mismatch")
                    }
                    let destinationRows = try outboxRowsForEntity(
                        accountID: accountID,
                        entityType: operation.entityType,
                        entityID: operation.entityID
                    )
                    guard destinationRows.allSatisfy({ $0.issue == nil }) else {
                        throw VaultStorageError.stepFailed(
                            "Resolve the pending outbox issue before importing a passkey"
                        )
                    }
                    let rewrite = try prepareWrite("""
                    UPDATE outbox
                    SET op_type = ?1,
                        entity_type = ?2,
                        entity_id = ?3,
                        folder_id = ?4,
                        payload_json = ?5,
                        last_known_revision_date = ?6,
                        base_payload_json = ?7
                    WHERE id = ?8 AND account_id = ?9;
                    """)
                    try rewrite.bind(operation.opType.rawValue, at: 1)
                    try rewrite.bind(operation.entityType.rawValue, at: 2)
                    try rewrite.bind(operation.entityID, at: 3)
                    try rewrite.bind(folderID, at: 4)
                    try rewrite.bind(operation.payloadJSON, at: 5)
                    try rewrite.bind(operation.lastKnownRevisionDate, at: 6)
                    try rewrite.bind(operation.basePayloadJSON, at: 7)
                    try rewrite.bind(existingOutboxID, at: 8)
                    try rewrite.bind(accountID, at: 9)
                    try rewrite.stepDone()
                }
                return true
            }
        }

        if coalesceExistingEntity {
            let incompleteStmt = try prepare("""
            SELECT 1
            FROM passkey_import_receipt AS r
            JOIN outbox AS o ON o.id = r.outbox_id
            WHERE r.account_id = ?1 AND r.completed = 0
              AND o.entity_type = ?2 AND o.entity_id = ?3
            LIMIT 1;
            """)
            try incompleteStmt.bind(accountID, at: 1)
            try incompleteStmt.bind(operation.entityType.rawValue, at: 2)
            try incompleteStmt.bind(operation.entityID, at: 3)
            if try incompleteStmt.step() == .row {
                throw VaultStorageError.stepFailed(
                    "Older passkey import must recover before coalescing"
                )
            }

            if try hasPendingOutbox(
                accountID: accountID,
                entityType: operation.entityType,
                entityID: operation.entityID
            ) {
                _ = try insertOutboxInCurrentTransaction(operation, folderID: folderID)
                try normalizeOutboxEntityInCurrentTransaction(
                    accountID: accountID,
                    entityType: operation.entityType,
                    entityID: operation.entityID
                )
                if let existingOutboxID = try outboxRowsForEntity(
                    accountID: accountID,
                    entityType: operation.entityType,
                    entityID: operation.entityID
                ).first?.id {
                    // Detach any already-completed prior receipt pointing at this coalesced row
                    // so `UNIQUE(outbox_id)` allows linking the newly coalesced receipt cleanly.
                    let detachCompleted = try prepareWrite("""
                    UPDATE passkey_import_receipt
                    SET outbox_id = NULL
                    WHERE account_id = ?1 AND outbox_id = ?2 AND completed = 1;
                    """)
                    try detachCompleted.bind(accountID, at: 1)
                    try detachCompleted.bind(existingOutboxID, at: 2)
                    try detachCompleted.stepDone()

                    let linkStmt = try prepareWrite("""
                    UPDATE passkey_import_receipt
                    SET outbox_id = ?1
                    WHERE id = ?2 AND account_id = ?3;
                    """)
                    try linkStmt.bind(existingOutboxID, at: 1)
                    try linkStmt.bind(receiptID, at: 2)
                    try linkStmt.bind(accountID, at: 3)
                    try linkStmt.stepDone()
                }
                return true
            }
        }

        let outboxID = try insertOutboxInCurrentTransaction(operation, folderID: folderID)
        let linkStmt = try prepareWrite("""
        UPDATE passkey_import_receipt
        SET outbox_id = ?1
        WHERE id = ?2 AND account_id = ?3;
        """)
        try linkStmt.bind(outboxID, at: 1)
        try linkStmt.bind(receiptID, at: 2)
        try linkStmt.bind(accountID, at: 3)
        try linkStmt.stepDone()
        return true
    }
}
