import Foundation
import VaultProtocol

extension VaultDatabase {
    private struct OutboxStoredRow {
        let row: OutboxRow
        let folderID: String?
    }

    // MARK: - Enqueue & Coalesce

    /// Appends a single outbound mutation to the `outbox` table and returns its row ID.
    @discardableResult
    public func enqueueOutbox(_ op: OutboxDraft, folderID: String? = nil) throws -> Int64 {
        try transaction {
            let resolvedFolder = resolveOutboxFolderID(explicit: folderID, localCipher: nil, operation: op)
            return try insertOutboxInCurrentTransaction(op, folderID: resolvedFolder)
        }
    }

    /// Atomically enqueues `op`, updates/deletes the optional optimistic `localCipher`, and
    /// coalesces existing unblocked outbox rows for the same entity:
    /// - `create + update` -> single `create` with latest payload and `folder_id`
    /// - `create + delete` -> cancels both (and deletes local cipher)
    /// - `update + update` -> single `update` preserving the first row's `lastKnownRevisionDate`
    /// - `update + delete` -> single `delete`
    public func enqueueAndCoalesceOutbox(
        _ op: OutboxDraft,
        folderID: String? = nil,
        localCipher: CipherRow? = nil
    ) throws {
        if let localCipher {
            guard op.entityType == .cipher,
                  op.opType != .delete,
                  localCipher.accountID == op.accountID,
                  localCipher.id == op.entityID else {
                throw VaultStorageError.stepFailed("Offline cipher mutation mismatch")
            }
        }

        try transaction {
            let pendingReceipt = try prepare("""
            SELECT 1
            FROM passkey_import_receipt AS r
            JOIN outbox AS o ON o.id = r.outbox_id
            WHERE r.account_id = ?1 AND r.completed = 0
              AND o.entity_type = ?2 AND o.entity_id = ?3
            LIMIT 1;
            """)
            try pendingReceipt.bind(op.accountID, at: 1)
            try pendingReceipt.bind(op.entityType.rawValue, at: 2)
            try pendingReceipt.bind(op.entityID, at: 3)
            if try pendingReceipt.step() == .row {
                throw VaultStorageError.stepFailed(
                    "Pending passkey import must recover before another mutation"
                )
            }

            if op.opType == .create && op.entityType == .cipher {
                let clearAlias = try prepareWrite("""
                DELETE FROM entity_id_alias
                WHERE account_id = ?1 AND local_id = ?2;
                """)
                try clearAlias.bind(op.accountID, at: 1)
                try clearAlias.bind(op.entityID, at: 2)
                try clearAlias.stepDone()
            }

            let resolvedFolder = resolveOutboxFolderID(
                explicit: folderID,
                localCipher: localCipher,
                operation: op
            )
            _ = try insertOutboxInCurrentTransaction(op, folderID: resolvedFolder)

            if let localCipher {
                try upsertCiphersInCurrentTransaction([localCipher])
            } else if op.opType == .delete && op.entityType == .cipher {
                let removeCipher = try prepareWrite("""
                DELETE FROM cipher WHERE account_id = ?1 AND id = ?2;
                """)
                try removeCipher.bind(op.accountID, at: 1)
                try removeCipher.bind(op.entityID, at: 2)
                try removeCipher.stepDone()
            }

            try normalizeOutboxEntityInCurrentTransaction(
                accountID: op.accountID,
                entityType: op.entityType,
                entityID: op.entityID
            )
        }
    }

    // MARK: - Queries

    /// Returns all pending outbox rows for `accountID`, ordered FIFO by row ID.
    public func outbox(accountID: String) throws -> [OutboxRow] {
        let sql = """
        SELECT id, account_id, op_type, entity_type, entity_id, payload_json,
               last_known_revision_date, issue, created_at, folder_id
        FROM outbox
        WHERE account_id = ?1
        ORDER BY id ASC;
        """
        let stmt = try prepare(sql)
        try stmt.bind(accountID, at: 1)
        return try collectOutboxRows(from: stmt).map(\.row)
    }

    /// Reads the explicit relational `folder_id` column of an outbox row.
    public func outboxFolderID(id: Int64, accountID: String) throws -> String? {
        let stmt = try prepare("""
        SELECT folder_id FROM outbox WHERE id = ?1 AND account_id = ?2 LIMIT 1;
        """)
        try stmt.bind(id, at: 1)
        try stmt.bind(accountID, at: 2)
        guard try stmt.step() == .row else {
            throw VaultStorageError.notFound
        }
        return stmt.text(at: 0)
    }

    /// Returns the set of entity IDs with pending outbox rows for `(accountID, entityType)`.
    public func pendingEntityIDs(
        accountID: String,
        entityType: OutboxEntityType
    ) throws -> Set<String> {
        let stmt = try prepare("""
        SELECT DISTINCT entity_id
        FROM outbox
        WHERE account_id = ?1 AND entity_type = ?2;
        """)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(entityType.rawValue, at: 2)
        var ids = Set<String>()
        while try stmt.step() == .row {
            if let entityID = stmt.text(at: 0) {
                ids.insert(entityID)
            }
        }
        return ids
    }

    /// Returns `true` if any outbox row exists for `(accountID, entityType, entityID)`.
    public func hasPendingOutbox(
        accountID: String,
        entityType: OutboxEntityType,
        entityID: String
    ) throws -> Bool {
        let stmt = try prepare("""
        SELECT 1
        FROM outbox
        WHERE account_id = ?1 AND entity_type = ?2 AND entity_id = ?3
        LIMIT 1;
        """)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(entityType.rawValue, at: 2)
        try stmt.bind(entityID, at: 3)
        return try stmt.step() == .row
    }

    // MARK: - Issue Tracking & Clearing

    /// Unconditionally updates the `issue` column on an outbox row.
    public func setOutboxIssue(id: Int64, accountID: String, issue: OutboxIssue?) throws {
        try transaction {
            let stmt = try prepareWrite("""
            UPDATE outbox SET issue = ?3 WHERE id = ?1 AND account_id = ?2;
            """)
            try stmt.bind(id, at: 1)
            try stmt.bind(accountID, at: 2)
            try stmt.bind(issue?.rawValue, at: 3)
            try stmt.stepDone()
            if try changes() == 0 {
                throw VaultStorageError.notFound
            }
        }
    }

    /// Compare-and-swap update of an outbox row's `issue` field, verifying the entire
    /// expected row snapshot still matches before mutating.
    @discardableResult
    public func setOutboxIssue(expected: OutboxRow, issue: OutboxIssue?) throws -> Bool {
        try transaction {
            let stmt = try prepareWrite("""
            UPDATE outbox
            SET issue = ?9
            WHERE id = ?1
              AND account_id = ?2
              AND op_type = ?3
              AND entity_type = ?4
              AND entity_id = ?5
              AND payload_json = ?6
              AND last_known_revision_date IS ?7
              AND issue IS ?8;
            """)
            try stmt.bind(expected.id, at: 1)
            try stmt.bind(expected.accountID, at: 2)
            try stmt.bind(expected.opType.rawValue, at: 3)
            try stmt.bind(expected.entityType.rawValue, at: 4)
            try stmt.bind(expected.entityID, at: 5)
            try stmt.bind(expected.payloadJSON, at: 6)
            try stmt.bind(expected.lastKnownRevisionDate, at: 7)
            try stmt.bind(expected.issue?.rawValue, at: 8)
            try stmt.bind(issue?.rawValue, at: 9)
            try stmt.stepDone()
            return try changes() == 1
        }
    }

    /// Marks every queued outbox row for `accountID` with `.accountKeyChanged` so stale
    /// ciphertexts encrypted under a rotated user key are never flushed automatically.
    public func parkOutboxForChangedAccountKey(accountID: String) throws {
        try transaction {
            let stmt = try prepareWrite("""
            UPDATE outbox
            SET issue = ?1
            WHERE account_id = ?2;
            """)
            try stmt.bind(OutboxIssue.accountKeyChanged.rawValue, at: 1)
            try stmt.bind(accountID, at: 2)
            try stmt.stepDone()
        }
    }

    /// Deletes a single outbox row by `(id, accountID)`.
    public func clearOutbox(id: Int64, accountID: String) throws {
        try transaction {
            try deleteOutboxInCurrentTransaction(id: id, accountID: accountID)
            if try changes() == 0 {
                throw VaultStorageError.notFound
            }
        }
    }

    // MARK: - Finalize & Conflict Resolution

    /// Atomically reconciles a successful server create/update response with its queued outbox
    /// row: swaps placeholder ID -> server ID, records an `entity_id_alias`, remaps `recent_use`,
    /// preserves or updates blind indexes, completes any linked `passkey_import_receipt`, remaps
    /// any subsequent outbox rows, and deletes the finalized outbox row.
    public func finalizeOutboxWrite(
        id: Int64,
        accountID: String,
        localEntityID: String,
        serverCipher: CipherRow,
        blindIndexes: [BlindIndexEntry]? = nil
    ) throws {
        try transaction {
            try finalizeOutboxWriteInCurrentTransaction(
                id: id,
                accountID: accountID,
                localEntityID: localEntityID,
                serverCipher: serverCipher,
                blindIndexes: blindIndexes
            )
        }
    }

    func finalizeOutboxWriteInCurrentTransaction(
        id: Int64,
        accountID: String,
        localEntityID: String,
        serverCipher: CipherRow,
        blindIndexes: [BlindIndexEntry]?
    ) throws {
        guard serverCipher.accountID == accountID else {
            throw VaultStorageError.stepFailed("Outbox finalize account mismatch")
        }

        let queuedStmt = try prepare("""
        SELECT op_type, entity_type, entity_id
        FROM outbox
        WHERE id = ?1 AND account_id = ?2
        LIMIT 1;
        """)
        try queuedStmt.bind(id, at: 1)
        try queuedStmt.bind(accountID, at: 2)
        guard try queuedStmt.step() == .row else {
            throw VaultStorageError.notFound
        }

        let rawOp = queuedStmt.text(at: 0) ?? ""
        let rawEntity = queuedStmt.text(at: 1) ?? ""
        let entityID = queuedStmt.text(at: 2) ?? ""
        guard rawEntity == OutboxEntityType.cipher.rawValue,
              entityID == localEntityID,
              rawOp == OutboxOpType.create.rawValue || rawOp == OutboxOpType.update.rawValue else {
            throw VaultStorageError.stepFailed("Outbox result does not match queued write")
        }

        if serverCipher.id != localEntityID {
            guard rawOp == OutboxOpType.create.rawValue,
                  try !hasPendingOutbox(accountID: accountID, entityType: .cipher, entityID: serverCipher.id) else {
                throw VaultStorageError.stepFailed("Outbox result would overwrite other pending work")
            }
        }

        let laterStmt = try prepare("""
        SELECT 1
        FROM outbox
        WHERE account_id = ?1 AND entity_type = 'cipher' AND entity_id = ?2 AND id <> ?3
        LIMIT 1;
        """)
        try laterStmt.bind(accountID, at: 1)
        try laterStmt.bind(localEntityID, at: 2)
        try laterStmt.bind(id, at: 3)
        let hasLaterMutation = try laterStmt.step() == .row

        let rowToPersist: CipherRow
        if hasLaterMutation,
           let optimistic = try cipher(id: localEntityID, accountID: accountID) {
            rowToPersist = CipherRow(
                id: serverCipher.id,
                accountID: accountID,
                type: optimistic.type,
                folderID: optimistic.folderID,
                organizationID: optimistic.organizationID,
                favorite: optimistic.favorite,
                reprompt: optimistic.reprompt,
                edit: optimistic.edit,
                viewPassword: optimistic.viewPassword,
                revisionDate: serverCipher.revisionDate,
                creationDate: serverCipher.creationDate,
                deletedDate: optimistic.deletedDate,
                archivedDate: optimistic.archivedDate,
                encName: optimistic.encName,
                encNotes: optimistic.encNotes,
                encBlob: optimistic.encBlob,
                encCipherKey: optimistic.encCipherKey
            )
        } else {
            rowToPersist = serverCipher
        }

        try upsertCiphersInCurrentTransaction([rowToPersist])

        if let blindIndexes {
            try replaceBlindIndexesInCurrentTransaction(
                accountID: accountID,
                cipherID: rowToPersist.id,
                entries: blindIndexes
            )
        } else if serverCipher.id != localEntityID {
            let copyBlind = try prepareWrite("""
            INSERT OR IGNORE INTO cipher_blind_index (account_id, cipher_id, scope, token_hash)
            SELECT account_id, ?1, scope, token_hash
            FROM cipher_blind_index
            WHERE account_id = ?2 AND cipher_id = ?3;
            """)
            try copyBlind.bind(serverCipher.id, at: 1)
            try copyBlind.bind(accountID, at: 2)
            try copyBlind.bind(localEntityID, at: 3)
            try copyBlind.stepDone()
        }

        if serverCipher.id != localEntityID {
            let aliasStmt = try prepareWrite("""
            INSERT INTO entity_id_alias (account_id, local_id, server_id)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(account_id, local_id) DO UPDATE SET
                server_id = excluded.server_id,
                created_at = CURRENT_TIMESTAMP;
            """)
            try aliasStmt.bind(accountID, at: 1)
            try aliasStmt.bind(localEntityID, at: 2)
            try aliasStmt.bind(serverCipher.id, at: 3)
            try aliasStmt.stepDone()

            let remapUsage = try prepareWrite("""
            UPDATE OR IGNORE recent_use
            SET cipher_id = ?1
            WHERE account_id = ?2 AND cipher_id = ?3;
            """)
            try remapUsage.bind(serverCipher.id, at: 1)
            try remapUsage.bind(accountID, at: 2)
            try remapUsage.bind(localEntityID, at: 3)
            try remapUsage.stepDone()

            let removePlaceholder = try prepareWrite("""
            DELETE FROM cipher WHERE id = ?1 AND account_id = ?2;
            """)
            try removePlaceholder.bind(localEntityID, at: 1)
            try removePlaceholder.bind(accountID, at: 2)
            try removePlaceholder.stepDone()
        }

        let remapOutbox = try prepareWrite("""
        UPDATE outbox
        SET entity_id = ?1,
            last_known_revision_date = CASE
                WHEN op_type = 'update' THEN ?2
                ELSE last_known_revision_date
            END
        WHERE account_id = ?3 AND entity_type = 'cipher' AND entity_id = ?4 AND id <> ?5;
        """)
        try remapOutbox.bind(serverCipher.id, at: 1)
        try remapOutbox.bind(serverCipher.revisionDate, at: 2)
        try remapOutbox.bind(accountID, at: 3)
        try remapOutbox.bind(localEntityID, at: 4)
        try remapOutbox.bind(id, at: 5)
        try remapOutbox.stepDone()

        // Complete any linked passkey receipt BEFORE deleting the outbox row so the FK
        // `ON DELETE SET NULL` never leaves a pending receipt unlinked.
        let completeReceipt = try prepareWrite("""
        UPDATE passkey_import_receipt
        SET completed = 1
        WHERE outbox_id = ?1 AND account_id = ?2;
        """)
        try completeReceipt.bind(id, at: 1)
        try completeReceipt.bind(accountID, at: 2)
        try completeReceipt.stepDone()

        try deleteOutboxInCurrentTransaction(id: id, accountID: accountID)
    }

    /// Atomically resolves a conflicted cipher outbox row using either:
    /// - Use Server: `copy == nil && copyOperation == nil` (restores `serverCipher` or deletes local row)
    /// - Keep Local Copy: `copy != nil && copyOperation != nil` (restores `serverCipher`, saves `copy`
    ///   under a new local ID, and queues `copyOperation` as a fresh `create`).
    public func resolveCipherOutbox(
        expected: OutboxRow,
        serverCipher: CipherRow?,
        copy: CipherRow? = nil,
        copyOperation: OutboxDraft? = nil,
        copyFolderID: String? = nil
    ) throws {
        guard expected.entityType == .cipher,
              (copy == nil) == (copyOperation == nil),
              serverCipher == nil || (serverCipher?.id == expected.entityID
                  && serverCipher?.accountID == expected.accountID) else {
            throw VaultStorageError.stepFailed("Outbox resolution mismatch")
        }

        try transaction {
            let accountID = expected.accountID
            let storedRows = try outboxStoredRows(
                accountID: accountID,
                entityType: .cipher,
                entityID: expected.entityID
            )
            guard storedRows.count == 1 else {
                if storedRows.isEmpty {
                    throw VaultStorageError.notFound
                }
                throw VaultStorageError.stepFailed("Ambiguous outbox resolution")
            }
            guard storedRows[0].row == expected else {
                throw VaultStorageError.notFound
            }

            let newOutboxID: Int64?
            if let copy, let copyOperation {
                guard copy.id != expected.entityID,
                      copy.accountID == accountID,
                      copyOperation.accountID == accountID,
                      copyOperation.opType == .create,
                      copyOperation.entityType == .cipher,
                      copyOperation.entityID == copy.id,
                      copyOperation.lastKnownRevisionDate == nil,
                      copyOperation.issue == nil,
                      try cipher(id: copy.id, accountID: accountID) == nil,
                      try resolveCipherID(copy.id, accountID: accountID) == copy.id,
                      try !hasPendingOutbox(accountID: accountID, entityType: .cipher, entityID: copy.id) else {
                    throw VaultStorageError.stepFailed("Outbox copy must use a fresh cipher ID")
                }
                try upsertCiphersInCurrentTransaction([copy])
                let resolvedFolder = resolveOutboxFolderID(
                    explicit: copyFolderID,
                    localCipher: copy,
                    operation: copyOperation
                )
                newOutboxID = try insertOutboxInCurrentTransaction(copyOperation, folderID: resolvedFolder)
            } else {
                newOutboxID = nil
            }

            if let serverCipher {
                try upsertCiphersInCurrentTransaction([serverCipher])
            } else {
                let deleteLocal = try prepareWrite("""
                DELETE FROM cipher WHERE id = ?1 AND account_id = ?2;
                """)
                try deleteLocal.bind(expected.entityID, at: 1)
                try deleteLocal.bind(accountID, at: 2)
                try deleteLocal.stepDone()
            }

            let updateReceipt = try prepareWrite("""
            UPDATE passkey_import_receipt
            SET completed = 1, outbox_id = ?3
            WHERE outbox_id = ?1 AND account_id = ?2;
            """)
            try updateReceipt.bind(expected.id, at: 1)
            try updateReceipt.bind(accountID, at: 2)
            try updateReceipt.bind(newOutboxID, at: 3)
            try updateReceipt.stepDone()

            try deleteOutboxInCurrentTransaction(id: expected.id, accountID: accountID)
        }
    }

    // MARK: - Internal Helpers

    func resolveOutboxFolderID(
        explicit: String?,
        localCipher: CipherRow?,
        operation: OutboxDraft
    ) -> String? {
        if let explicit {
            return explicit
        }
        if let localCipher {
            return localCipher.folderID
        }
        if operation.entityType == .cipher && operation.opType != .delete {
            return (try? OutboxCipherPayload.decode(from: operation.payloadJSON))?.folderId
        }
        return nil
    }

    @discardableResult
    func insertOutboxInCurrentTransaction(
        _ op: OutboxDraft,
        folderID: String?,
        createdAt: Date = Date()
    ) throws -> Int64 {
        let stmt = try prepareWrite("""
        INSERT INTO outbox (
            account_id, op_type, entity_type, entity_id, folder_id,
            payload_json, last_known_revision_date, issue, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);
        """)
        try stmt.bind(op.accountID, at: 1)
        try stmt.bind(op.opType.rawValue, at: 2)
        try stmt.bind(op.entityType.rawValue, at: 3)
        try stmt.bind(op.entityID, at: 4)
        try stmt.bind(folderID, at: 5)
        try stmt.bind(op.payloadJSON, at: 6)
        try stmt.bind(op.lastKnownRevisionDate, at: 7)
        try stmt.bind(op.issue?.rawValue, at: 8)
        try stmt.bind(createdAt, at: 9)
        try stmt.stepDone()
        return try lastInsertRowID()
    }

    func deleteOutboxInCurrentTransaction(id: Int64, accountID: String) throws {
        let stmt = try prepareWrite("DELETE FROM outbox WHERE id = ?1 AND account_id = ?2;")
        try stmt.bind(id, at: 1)
        try stmt.bind(accountID, at: 2)
        try stmt.stepDone()
    }

    func outboxRowsForEntity(
        accountID: String,
        entityType: OutboxEntityType,
        entityID: String
    ) throws -> [OutboxRow] {
        try outboxStoredRows(accountID: accountID, entityType: entityType, entityID: entityID).map(\.row)
    }

    private func outboxStoredRows(
        accountID: String,
        entityType: OutboxEntityType,
        entityID: String
    ) throws -> [OutboxStoredRow] {
        let sql = """
        SELECT id, account_id, op_type, entity_type, entity_id, payload_json,
               last_known_revision_date, issue, created_at, folder_id
        FROM outbox
        WHERE account_id = ?1 AND entity_type = ?2 AND entity_id = ?3
        ORDER BY id ASC;
        """
        let stmt = try prepare(sql)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(entityType.rawValue, at: 2)
        try stmt.bind(entityID, at: 3)
        return try collectOutboxRows(from: stmt)
    }

    func normalizeOutboxEntityInCurrentTransaction(
        accountID: String,
        entityType: OutboxEntityType,
        entityID: String
    ) throws {
        let rows = try outboxStoredRows(
            accountID: accountID,
            entityType: entityType,
            entityID: entityID
        )
        guard let first = rows.first else { return }
        let firstID = first.row.id

        guard rows.count == 1 || rows.allSatisfy({ $0.row.issue == nil }) else {
            throw VaultStorageError.stepFailed("Resolve the pending outbox issue before editing")
        }

        let createRows = rows.filter { $0.row.opType == .create }
        if !createRows.isEmpty {
            guard first.row.opType == .create, createRows.count == 1 else {
                throw VaultStorageError.stepFailed("Ambiguous create sequence in outbox")
            }
            if rows.contains(where: { $0.row.opType == .delete }) {
                try deleteOutboxEntityRowsInCurrentTransaction(
                    accountID: accountID,
                    entityType: entityType,
                    entityID: entityID,
                    keepingID: nil
                )
                if entityType == .cipher {
                    let remove = try prepareWrite("""
                    DELETE FROM cipher WHERE account_id = ?1 AND id = ?2;
                    """)
                    try remove.bind(accountID, at: 1)
                    try remove.bind(entityID, at: 2)
                    try remove.stepDone()
                }
                return
            }

            let latest = rows[rows.count - 1]
            try updateOutboxRowInCurrentTransaction(
                id: firstID,
                accountID: accountID,
                opType: .create,
                folderID: latest.folderID,
                payloadJSON: latest.row.payloadJSON,
                lastKnownRevisionDate: nil
            )
        } else if let deletion = rows.last(where: { $0.row.opType == .delete }) {
            try updateOutboxRowInCurrentTransaction(
                id: firstID,
                accountID: accountID,
                opType: .delete,
                folderID: nil,
                payloadJSON: deletion.row.payloadJSON,
                lastKnownRevisionDate: nil
            )
        } else if let latest = rows.last {
            try updateOutboxRowInCurrentTransaction(
                id: firstID,
                accountID: accountID,
                opType: .update,
                folderID: latest.folderID,
                payloadJSON: latest.row.payloadJSON,
                lastKnownRevisionDate: first.row.lastKnownRevisionDate
            )
        }

        try deleteOutboxEntityRowsInCurrentTransaction(
            accountID: accountID,
            entityType: entityType,
            entityID: entityID,
            keepingID: firstID
        )
    }

    private func updateOutboxRowInCurrentTransaction(
        id: Int64,
        accountID: String,
        opType: OutboxOpType,
        folderID: String?,
        payloadJSON: String,
        lastKnownRevisionDate: String?
    ) throws {
        let stmt = try prepareWrite("""
        UPDATE outbox
        SET op_type = ?1, folder_id = ?2, payload_json = ?3, last_known_revision_date = ?4
        WHERE id = ?5 AND account_id = ?6;
        """)
        try stmt.bind(opType.rawValue, at: 1)
        try stmt.bind(folderID, at: 2)
        try stmt.bind(payloadJSON, at: 3)
        try stmt.bind(lastKnownRevisionDate, at: 4)
        try stmt.bind(id, at: 5)
        try stmt.bind(accountID, at: 6)
        try stmt.stepDone()
    }

    private func deleteOutboxEntityRowsInCurrentTransaction(
        accountID: String,
        entityType: OutboxEntityType,
        entityID: String,
        keepingID: Int64?
    ) throws {
        let sql: String = if keepingID == nil {
            """
            DELETE FROM outbox
            WHERE account_id = ?1 AND entity_type = ?2 AND entity_id = ?3;
            """
        } else {
            """
            DELETE FROM outbox
            WHERE account_id = ?1 AND entity_type = ?2 AND entity_id = ?3 AND id <> ?4;
            """
        }
        let stmt = try prepareWrite(sql)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(entityType.rawValue, at: 2)
        try stmt.bind(entityID, at: 3)
        if let keepingID {
            try stmt.bind(keepingID, at: 4)
        }
        try stmt.stepDone()
    }

    private func collectOutboxRows(from stmt: SQLiteStatement) throws -> [OutboxStoredRow] {
        var rows: [OutboxStoredRow] = []
        while try stmt.step() == .row {
            let rawOp = stmt.text(at: 2) ?? ""
            let rawEntity = stmt.text(at: 3) ?? ""
            let rawIssue = stmt.text(at: 7)

            guard let opType = OutboxOpType(rawValue: rawOp) else {
                throw VaultStorageError.stepFailed("Unknown outbox op_type: \(rawOp)")
            }
            guard let entityType = OutboxEntityType(rawValue: rawEntity) else {
                throw VaultStorageError.stepFailed("Unknown outbox entity_type: \(rawEntity)")
            }
            let issue: OutboxIssue?
            if let rawIssue {
                guard let parsed = OutboxIssue(rawValue: rawIssue) else {
                    throw VaultStorageError.stepFailed("Unknown outbox issue: \(rawIssue)")
                }
                issue = parsed
            } else {
                issue = nil
            }

            let row = OutboxRow(
                id: stmt.int64(at: 0) ?? 0,
                accountID: stmt.text(at: 1) ?? "",
                opType: opType,
                entityType: entityType,
                entityID: stmt.text(at: 4) ?? "",
                payloadJSON: stmt.text(at: 5) ?? "",
                lastKnownRevisionDate: stmt.text(at: 6),
                issue: issue,
                createdAt: stmt.date(at: 8)
            )
            rows.append(OutboxStoredRow(row: row, folderID: stmt.text(at: 9)))
        }
        return rows
    }
}
