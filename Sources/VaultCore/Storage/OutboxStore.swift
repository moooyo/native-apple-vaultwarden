import Foundation
import VaultPrimitives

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
            let id = try insertOutboxInCurrentTransaction(op, folderID: resolvedFolder)
            if op.entityType == .cipher { try bumpSourceRevisionInCurrentTransaction(accountID: op.accountID) }
            return id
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

            let resolvedFolder = resolveOutboxFolderID(
                explicit: folderID,
                localCipher: localCipher,
                operation: op
            )
            _ = try insertOutboxInCurrentTransaction(op, folderID: resolvedFolder)

            if let localCipher {
                try upsertCiphersInCurrentTransaction([localCipher])
            } else if op.opType == .delete && op.entityType == .cipher {
                let wasRecent = try hasRecentUseInCurrentTransaction(cipherID: op.entityID, accountID: op.accountID)
                let removeCipher = try prepareWrite("""
                DELETE FROM cipher WHERE account_id = ?1 AND id = ?2;
                """)
                try removeCipher.bind(op.accountID, at: 1)
                try removeCipher.bind(op.entityID, at: 2)
                try removeCipher.stepDone()
                try bumpVaultRevisionInCurrentTransaction(
                    accountID: op.accountID, dirtyTargets: wasRecent ? .all : .allCipherProjections, changedIDs: [op.entityID]
                )
            } else if op.entityType == .cipher {
                try bumpSourceRevisionInCurrentTransaction(accountID: op.accountID)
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
               last_known_revision_date, base_payload_json, issue, created_at, folder_id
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
            try bumpSourceRevisionInCurrentTransaction(accountID: accountID)
        }
    }

    /// Compare-and-swap update of an outbox row's `issue` field, verifying the entire
    /// expected row snapshot still matches before mutating.
    @discardableResult
    public func setOutboxIssue(expected: OutboxRow, issue: OutboxIssue?) throws -> Bool {
        try setOutboxIssueInternal(
            expected: expected,
            checkFolderID: false,
            expectedFolderID: nil,
            issue: issue
        )
    }

    /// Compare-and-swap update of an outbox row's `issue` field, also verifying the relational
    /// `folder_id` column (`folder_id IS ?`) so a concurrent folder deletion clearing `folder_id`
    /// is detected by CAS.
    @discardableResult
    public func setOutboxIssue(
        expected: OutboxRow,
        expectedFolderID: String?,
        issue: OutboxIssue?
    ) throws -> Bool {
        try setOutboxIssueInternal(
            expected: expected,
            checkFolderID: true,
            expectedFolderID: expectedFolderID,
            issue: issue
        )
    }

    private func setOutboxIssueInternal(
        expected: OutboxRow,
        checkFolderID: Bool,
        expectedFolderID: String?,
        issue: OutboxIssue?
    ) throws -> Bool {
        try transaction {
            let folderPredicate = checkFolderID ? "\n              AND folder_id IS ?11" : ""
            let stmt = try prepareWrite("""
            UPDATE outbox
            SET issue = ?10
            WHERE id = ?1
              AND account_id = ?2
              AND op_type = ?3
              AND entity_type = ?4
              AND entity_id = ?5
              AND payload_json = ?6
              AND last_known_revision_date IS ?7
              AND base_payload_json IS ?8
              AND issue IS ?9\(folderPredicate);
            """)
            try stmt.bind(expected.id, at: 1)
            try stmt.bind(expected.accountID, at: 2)
            try stmt.bind(expected.opType.rawValue, at: 3)
            try stmt.bind(expected.entityType.rawValue, at: 4)
            try stmt.bind(expected.entityID, at: 5)
            try stmt.bind(expected.payloadJSON, at: 6)
            try stmt.bind(expected.lastKnownRevisionDate, at: 7)
            try stmt.bind(expected.basePayloadJSON, at: 8)
            try stmt.bind(expected.issue?.rawValue, at: 9)
            try stmt.bind(issue?.rawValue, at: 10)
            if checkFolderID {
                try stmt.bind(expectedFolderID, at: 11)
            }
            try stmt.stepDone()
            guard try changes() == 1 else { return false }
            if expected.entityType == .cipher, expected.issue != issue {
                try bumpSourceRevisionInCurrentTransaction(accountID: expected.accountID)
            }
            return true
        }
    }

    /// Atomically applies the result of a field-level 3-way merge onto a queued cipher update
    /// outbox row using strict compare-and-swap against `expected`.
    ///
    /// Updates the outbox row's `payload_json`, `folder_id`, `last_known_revision_date`, and
    /// `base_payload_json` (rebased onto the merged remote ancestor), upserts `mergedCipherRow`,
    /// and replaces its blind indexes inside a single transaction. Returns `false` without
    /// modifying any table if a concurrent local edit modified the outbox row in the meantime.
    @discardableResult
    public func applyMergedCipherOutbox(
        expected: OutboxRow,
        mergedPayloadJSON: String,
        mergedFolderID: String?,
        newLastKnownRevisionDate: String,
        newBasePayloadJSON: String,
        mergedCipherRow: CipherRow,
        blindIndexes: [BlindIndexEntry]? = nil
    ) throws -> Bool {
        try applyMergedCipherOutboxInternal(
            expected: expected,
            checkFolderID: false,
            expectedFolderID: nil,
            mergedPayloadJSON: mergedPayloadJSON,
            mergedFolderID: mergedFolderID,
            newLastKnownRevisionDate: newLastKnownRevisionDate,
            newBasePayloadJSON: newBasePayloadJSON,
            mergedCipherRow: mergedCipherRow,
            blindIndexes: blindIndexes
        )
    }

    /// Atomically applies a field-level 3-way merge onto a queued cipher update outbox row
    /// while also checking the relational `folder_id` column (`folder_id IS ?`) via CAS so a
    /// concurrent folder deletion clearing `folder_id` fails CAS cleanly.
    @discardableResult
    public func applyMergedCipherOutbox(
        expected: OutboxRow,
        expectedFolderID: String?,
        mergedPayloadJSON: String,
        mergedFolderID: String?,
        newLastKnownRevisionDate: String,
        newBasePayloadJSON: String,
        mergedCipherRow: CipherRow,
        blindIndexes: [BlindIndexEntry]? = nil
    ) throws -> Bool {
        try applyMergedCipherOutboxInternal(
            expected: expected,
            checkFolderID: true,
            expectedFolderID: expectedFolderID,
            mergedPayloadJSON: mergedPayloadJSON,
            mergedFolderID: mergedFolderID,
            newLastKnownRevisionDate: newLastKnownRevisionDate,
            newBasePayloadJSON: newBasePayloadJSON,
            mergedCipherRow: mergedCipherRow,
            blindIndexes: blindIndexes
        )
    }

    private func applyMergedCipherOutboxInternal(
        expected: OutboxRow,
        checkFolderID: Bool,
        expectedFolderID: String?,
        mergedPayloadJSON: String,
        mergedFolderID: String?,
        newLastKnownRevisionDate: String,
        newBasePayloadJSON: String,
        mergedCipherRow: CipherRow,
        blindIndexes: [BlindIndexEntry]?
    ) throws -> Bool {
        guard expected.entityType == .cipher,
              expected.opType == .update,
              mergedCipherRow.accountID == expected.accountID,
              mergedCipherRow.id == expected.entityID else {
            throw VaultStorageError.stepFailed("Merged outbox cipher mismatch")
        }

        return try transaction {
            let folderPredicate = checkFolderID ? "\n              AND folder_id IS ?14" : ""
            let updateStmt = try prepareWrite("""
            UPDATE outbox
            SET payload_json = ?10,
                folder_id = ?11,
                last_known_revision_date = ?12,
                base_payload_json = ?13,
                issue = NULL
            WHERE id = ?1
              AND account_id = ?2
              AND op_type = ?3
              AND entity_type = ?4
              AND entity_id = ?5
              AND payload_json = ?6
              AND last_known_revision_date IS ?7
              AND base_payload_json IS ?8
              AND issue IS ?9\(folderPredicate);
            """)
            try updateStmt.bind(expected.id, at: 1)
            try updateStmt.bind(expected.accountID, at: 2)
            try updateStmt.bind(expected.opType.rawValue, at: 3)
            try updateStmt.bind(expected.entityType.rawValue, at: 4)
            try updateStmt.bind(expected.entityID, at: 5)
            try updateStmt.bind(expected.payloadJSON, at: 6)
            try updateStmt.bind(expected.lastKnownRevisionDate, at: 7)
            try updateStmt.bind(expected.basePayloadJSON, at: 8)
            try updateStmt.bind(expected.issue?.rawValue, at: 9)
            try updateStmt.bind(mergedPayloadJSON, at: 10)
            try updateStmt.bind(mergedFolderID, at: 11)
            try updateStmt.bind(newLastKnownRevisionDate, at: 12)
            try updateStmt.bind(newBasePayloadJSON, at: 13)
            if checkFolderID {
                try updateStmt.bind(expectedFolderID, at: 14)
            }
            try updateStmt.stepDone()

            guard try changes() == 1 else {
                return false
            }

            try upsertCiphersInCurrentTransaction([mergedCipherRow])
            if let blindIndexes {
                try replaceBlindIndexesInCurrentTransaction(
                    accountID: expected.accountID,
                    cipherID: mergedCipherRow.id,
                    entries: blindIndexes
                )
            }
            return true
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
            if try changes() != 0 { try bumpSourceRevisionInCurrentTransaction(accountID: accountID) }
        }
    }

    /// Deletes a single outbox row by `(id, accountID)`.
    public func clearOutbox(id: Int64, accountID: String) throws {
        try transaction {
            try deleteOutboxInCurrentTransaction(id: id, accountID: accountID)
            if try changes() == 0 {
                throw VaultStorageError.notFound
            }
            try bumpSourceRevisionInCurrentTransaction(accountID: accountID)
        }
    }

    // MARK: - Finalize & Conflict Resolution

    /// Record the wire identity and confirmed base without rewriting any local
    /// primary or foreign keys. The response folder is already in local space.
    public func finalizeOutboxWrite(
        id: Int64,
        accountID: String,
        localEntityID: String,
        serverCipher: CipherRow,
        blindIndexes: [BlindIndexEntry]? = nil,
        expectedPayloadJSON: String? = nil
    ) throws {
        try transaction {
            try finalizeOutboxWriteInCurrentTransaction(
                id: id,
                accountID: accountID,
                localEntityID: localEntityID,
                serverCipher: serverCipher,
                blindIndexes: blindIndexes,
                expectedPayloadJSON: expectedPayloadJSON
            )
        }
    }

    func finalizeOutboxWriteInCurrentTransaction(
        id: Int64,
        accountID: String,
        localEntityID: String,
        serverCipher: CipherRow,
        blindIndexes: [BlindIndexEntry]?,
        expectedPayloadJSON: String? = nil
    ) throws {
        guard serverCipher.accountID == accountID else {
            throw VaultStorageError.stepFailed("Outbox finalize account mismatch")
        }

        let queuedStmt = try prepare("""
        SELECT op_type, entity_type, entity_id, payload_json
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
        let storedPayloadJSON = queuedStmt.text(at: 3) ?? ""
        guard rawEntity == OutboxEntityType.cipher.rawValue,
              entityID == localEntityID else {
            throw VaultStorageError.stepFailed("Outbox result does not match queued write")
        }

        let supersededInPlace: Bool
        if let expectedPayloadJSON {
            supersededInPlace = storedPayloadJSON != expectedPayloadJSON || rawOp == OutboxOpType.delete.rawValue
        } else {
            supersededInPlace = false
        }

        if !supersededInPlace {
            guard rawOp == OutboxOpType.create.rawValue || rawOp == OutboxOpType.update.rawValue else {
                throw VaultStorageError.stepFailed("Outbox result does not match queued write")
            }
        }

        if rawOp == OutboxOpType.create.rawValue || (supersededInPlace && rawOp == OutboxOpType.delete.rawValue) {
            try bindEntity(accountID: accountID, kind: .cipher, localID: localEntityID, remoteID: serverCipher.id)
        } else if try resolveCipherID(localEntityID, accountID: accountID) != serverCipher.id {
            throw VaultStorageError.constraintViolation("Unexpected update response identity")
        }
        let successors = try outboxRowsForEntity(accountID: accountID, entityType: .cipher, entityID: localEntityID)
            .filter { $0.id > id }
        let deleted = rawOp == OutboxOpType.delete.rawValue || successors.contains { $0.opType == .delete }
        let preserve = !successors.isEmpty || supersededInPlace
        var confirmed = serverCipher
        confirmed.id = localEntityID
        if !deleted {
            let working: CipherRow
            if preserve {
                guard let local = try cipher(id: localEntityID, accountID: accountID) else { throw VaultStorageError.notFound }
                working = CipherRow(
                    id: localEntityID, accountID: accountID, type: local.type, folderID: local.folderID,
                    organizationID: local.organizationID, favorite: local.favorite, reprompt: local.reprompt,
                    edit: local.edit, viewPassword: local.viewPassword, revisionDate: confirmed.revisionDate,
                    creationDate: confirmed.creationDate, deletedDate: local.deletedDate, archivedDate: local.archivedDate,
                    encName: local.encName, encNotes: local.encNotes, encBlob: local.encBlob, encCipherKey: local.encCipherKey
                )
            } else { working = confirmed }
            try upsertCiphersInCurrentTransaction([working])
            if !preserve, let blindIndexes {
                try replaceBlindIndexesInCurrentTransaction(accountID: accountID, cipherID: localEntityID, entries: blindIndexes)
            }
        }

        // The command ID and dependency keys stay put. Only the acknowledged
        // revision and encrypted common ancestor advance for a later mutation.
        if preserve {
            let rebase = try prepareWrite("""
                UPDATE outbox SET last_known_revision_date = ?1,
                    base_payload_json = CASE WHEN op_type IN ('update', 'create') THEN ?2 ELSE base_payload_json END,
                    op_type = CASE WHEN op_type = 'create' THEN 'update' ELSE op_type END,
                    issue = CASE WHEN id = ?3 THEN NULL ELSE issue END
                WHERE account_id = ?4 AND entity_type = 'cipher' AND entity_id = ?5 AND id >= ?6;
                """)
            try rebase.bind(confirmed.revisionDate, at: 1)
            try rebase.bind(Self.makeBasePayloadJSON(from: confirmed), at: 2)
            try rebase.bind(id, at: 3)
            try rebase.bind(accountID, at: 4)
            try rebase.bind(localEntityID, at: 5)
            try rebase.bind(supersededInPlace ? id : id + 1, at: 6)
            try rebase.stepDone()
        }
        guard !supersededInPlace else { return }
        let complete = try prepareWrite("UPDATE passkey_import_receipt SET completed = 1 WHERE outbox_id = ? AND account_id = ?;")
        try complete.bind(id, at: 1)
        try complete.bind(accountID, at: 2)
        try complete.stepDone()
        try deleteOutboxInCurrentTransaction(id: id, accountID: accountID)
    }

    /// Identify uncertain creates before translating the folder references of
    /// incoming items. The planned bindings are committed with the pull, not here.
    func folderCreateMatches(accountID: String, remote: [FolderResponse], clean: Bool,
                             bindings: IncomingEntityMap) throws -> (matches: [(OutboxRow, FolderRow)], deferred: Set<String>) {
        let queued = try outbox(accountID: accountID).filter {
            $0.entityType == .folder && $0.opType == .create && $0.issue == .unconfirmedCreate
        }
        guard !queued.isEmpty else { return ([], []) }
        let existing = Set(try folders(accountID: accountID).map(\.id))
        let candidates = Dictionary(grouping: remote.filter {
            bindings.folders[$0.id] == nil && !existing.contains($0.id)
        }, by: { $0.name.stringValue })
        let byName = Dictionary(grouping: queued) { try? OutboxFolderPayload.decode(from: $0.payloadJSON).name.stringValue }
        var matches: [(OutboxRow, FolderRow)] = []
        var deferred = Set<String>()
        for (name, group) in byName {
            guard let name, let possible = candidates[name] else { continue }
            guard clean, group.count == 1, let command = group.first,
                  possible.count == 1, let match = possible.first else {
                deferred.formUnion(possible.map(\.id))
                continue
            }
            matches.append((command, FolderRow(id: match.id, accountID: accountID, encName: name,
                                              revisionDate: BitwardenJSON.formatISO8601Date(match.revisionDate))))
        }
        return (matches, deferred)
    }

    public func finalizeFolderOutboxWrite(
        expected: OutboxRow,
        serverFolder: FolderRow
    ) throws {
        guard expected.entityType == .folder,
              serverFolder.accountID == expected.accountID else {
            throw VaultStorageError.stepFailed("Folder outbox finalize mismatch")
        }

        try transaction {
            let accountID = expected.accountID
            let localID = expected.entityID
            let commands = try outboxRowsForEntity(accountID: accountID, entityType: .folder, entityID: localID)
            // A replayed acknowledgement is not evidence of a local deletion.
            guard let current = commands.first(where: { $0.id == expected.id }) else { return }
            if expected.opType == .create {
                try bindEntity(accountID: accountID, kind: .folder, localID: localID, remoteID: serverFolder.id)
            } else if try resolveFolderID(localID, accountID: accountID) != serverFolder.id {
                throw VaultStorageError.constraintViolation("Unexpected folder response identity")
            }
            let superseded = current.opType != expected.opType || current.payloadJSON != expected.payloadJSON
            let deleted = commands.contains { $0.opType == .delete }
            if deleted {
                try deleteFolderInCurrentTransaction(id: localID, accountID: accountID, requireExisting: false)
            } else {
                let name: String?
                if superseded || commands.count > 1 {
                    guard let local = try folder(id: localID, accountID: accountID) else { throw VaultStorageError.notFound }
                    name = local.encName
                } else { name = serverFolder.encName }
                try upsertFoldersInCurrentTransaction([FolderRow(id: localID, accountID: accountID, encName: name,
                                                                 revisionDate: serverFolder.revisionDate)])
            }
            if superseded || commands.count > 1 {
                let advance = try prepareWrite("""
                    UPDATE outbox SET last_known_revision_date = ?1,
                        op_type = CASE WHEN op_type = 'create' THEN 'update' ELSE op_type END,
                        issue = CASE WHEN id = ?2 THEN NULL ELSE issue END
                    WHERE account_id = ?3 AND entity_type = 'folder' AND entity_id = ?4 AND id >= ?5;
                    """)
                try advance.bind(serverFolder.revisionDate, at: 1)
                try advance.bind(expected.id, at: 2)
                try advance.bind(accountID, at: 3)
                try advance.bind(localID, at: 4)
                try advance.bind(superseded ? expected.id : expected.id + 1, at: 5)
                try advance.stepDone()
            }
            if !superseded { try deleteOutboxInCurrentTransaction(id: expected.id, accountID: accountID) }
        }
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
            guard storedRows.contains(where: { $0.row == expected }) else { throw VaultStorageError.notFound }
            let others = storedRows.filter { $0.row.id != expected.id }
            let visibility: Set<OutboxOpType> = [.trash, .restore, .archive, .unarchive]
            guard others.allSatisfy({ visibility.contains($0.row.opType) }),
                  others.isEmpty || serverCipher != nil else {
                throw VaultStorageError.stepFailed("Ambiguous outbox resolution")
            }
            let working = try cipher(id: expected.entityID, accountID: accountID)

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
                if let working, !others.isEmpty {
                    let trash = others.contains { $0.row.opType == .trash || $0.row.opType == .restore }
                    let archive = others.contains { $0.row.opType == .archive || $0.row.opType == .unarchive }
                    try setCipherVisibilityInCurrentTransaction(
                        id: expected.entityID, accountID: accountID,
                        deletedDate: trash ? working.deletedDate : serverCipher.deletedDate,
                        archivedDate: archive ? working.archivedDate : serverCipher.archivedDate
                    )
                }
            } else {
                let deleteLocal = try prepareWrite("""
                DELETE FROM cipher WHERE id = ?1 AND account_id = ?2;
                """)
                try deleteLocal.bind(expected.entityID, at: 1)
                try deleteLocal.bind(accountID, at: 2)
                try deleteLocal.stepDone()
                try bumpVaultRevisionInCurrentTransaction(accountID: accountID, dirtyTargets: .allCipherProjections,
                                                          changedIDs: [expected.entityID])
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

    private static func makeBasePayloadJSON(from serverCipher: CipherRow) -> String? {
        guard let cipherType = CipherType(rawValue: serverCipher.type),
              let rawName = serverCipher.encName,
              let encName = try? EncString(parsing: rawName) else {
            return nil
        }

        let encNotes: EncString?
        if let rawNotes = serverCipher.encNotes {
            guard let parsed = try? EncString(parsing: rawNotes) else { return nil }
            encNotes = parsed
        } else {
            encNotes = nil
        }

        let encKey: EncString?
        if let rawKey = serverCipher.encCipherKey {
            guard let parsed = try? EncString(parsing: rawKey) else { return nil }
            encKey = parsed
        } else {
            encKey = nil
        }

        let payload: CipherPayload
        if let rawBlob = serverCipher.encBlob, !rawBlob.isEmpty {
            guard let decoded = try? CipherPayload.decode(from: rawBlob) else { return nil }
            payload = decoded
        } else {
            payload = CipherPayload()
        }

        let base = OutboxCipherPayload(
            type: cipherType,
            name: encName,
            notes: encNotes,
            folderId: serverCipher.folderID,
            organizationId: serverCipher.organizationID,
            favorite: serverCipher.favorite,
            reprompt: serverCipher.reprompt,
            key: encKey,
            payload: payload
        )
        return try? base.encodedJSON()
    }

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
        if operation.entityType == .cipher
            && (operation.opType == .create || operation.opType == .update) {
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
        try validateCommandIdentity(op, folderID: folderID)
        let stmt = try prepareWrite("""
        INSERT INTO outbox (
            account_id, op_type, entity_type, entity_id, folder_id,
            payload_json, last_known_revision_date, base_payload_json, issue, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);
        """)
        try stmt.bind(op.accountID, at: 1)
        try stmt.bind(op.opType.rawValue, at: 2)
        try stmt.bind(op.entityType.rawValue, at: 3)
        try stmt.bind(op.entityID, at: 4)
        try stmt.bind(folderID, at: 5)
        try stmt.bind(op.payloadJSON, at: 6)
        try stmt.bind(op.lastKnownRevisionDate, at: 7)
        try stmt.bind(op.basePayloadJSON, at: 8)
        try stmt.bind(op.issue?.rawValue, at: 9)
        try stmt.bind(createdAt, at: 10)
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
               last_known_revision_date, base_payload_json, issue, created_at, folder_id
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

        // A claimed creation has immutable bytes. A quick trash/archive is a
        // successor just like an edit, even when the response missed the fast
        // save window. Coalesce only unsent successors, never the claimed POST.
        if entityType == .cipher || entityType == .folder, first.row.opType == .create,
           first.row.issue == .unconfirmedCreate, rows.count > 1 {
            let successors = rows.dropFirst()
            guard successors.allSatisfy({ $0.row.issue == nil && $0.row.opType != .create }) else {
                throw VaultStorageError.stepFailed("Resolve the pending outbox issue before editing")
            }
            var keep: Set<Int64> = [firstID]
            if let deletion = successors.last(where: { $0.row.opType == .delete }) {
                keep.insert(deletion.row.id)
            } else {
                if let update = successors.last(where: { $0.row.opType == .update }) { keep.insert(update.row.id) }
                keep.formUnion(Self.coalescedCommandRowIDs(from: Array(successors)))
            }
            try deleteOutboxEntityRowsExceptInCurrentTransaction(
                accountID: accountID, entityType: entityType, entityID: entityID, keepingIDs: keep
            )
            return
        }
        guard rows.count == 1 || rows.allSatisfy({ $0.row.issue == nil }) else {
            throw VaultStorageError.stepFailed("Resolve the pending outbox issue before editing")
        }

        // 1. Permanent `.delete`: cancels an un-synced `.create` outright, or collapses all
        //    earlier mutations/commands for an existing server entity into one `.delete`.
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
                } else if entityType == .send {
                    let remove = try prepareWrite("""
                    DELETE FROM send WHERE account_id = ?1 AND id = ?2;
                    """)
                    try remove.bind(accountID, at: 1)
                    try remove.bind(entityID, at: 2)
                    try remove.stepDone()
                }
                return
            }

            // Fold any `.update` rows into the `.create` row, then coalesce trailing commands
            // (`.trash`/`.restore`, `.archive`/`.unarchive`, `.updateCollections`, `.removePassword`).
            let updateRows = rows.filter { $0.row.opType == .update }
            let createSource = updateRows.last ?? first
            try updateOutboxRowInCurrentTransaction(
                id: firstID,
                accountID: accountID,
                opType: .create,
                folderID: createSource.folderID,
                payloadJSON: createSource.row.payloadJSON,
                lastKnownRevisionDate: nil,
                basePayloadJSON: nil
            )
            let trailingCommands = rows.dropFirst().filter { $0.row.opType != .update }
            let keptCommandIDs = Self.coalescedCommandRowIDs(from: Array(trailingCommands))
            var keepSet = Set<Int64>([firstID])
            keepSet.formUnion(keptCommandIDs)
            try deleteOutboxEntityRowsExceptInCurrentTransaction(
                accountID: accountID,
                entityType: entityType,
                entityID: entityID,
                keepingIDs: keepSet
            )
            return
        }

        if let deletion = rows.last(where: { $0.row.opType == .delete }) {
            try updateOutboxRowInCurrentTransaction(
                id: firstID,
                accountID: accountID,
                opType: .delete,
                folderID: nil,
                payloadJSON: deletion.row.payloadJSON,
                lastKnownRevisionDate: deletion.row.lastKnownRevisionDate,
                basePayloadJSON: nil
            )
            try deleteOutboxEntityRowsInCurrentTransaction(
                accountID: accountID,
                entityType: entityType,
                entityID: entityID,
                keepingID: firstID
            )
            return
        }

        // 2. Existing server entity (no `.create`, no `.delete`):
        //    - Coalesce multiple `.update` rows into the first `.update` slot (preserving the
        //      earliest `lastKnownRevisionDate` and `basePayloadJSON` for 3-way merge).
        //    - Coalesce orthogonal commands (trash/restore, archive/unarchive, updateCollections,
        //      removePassword) independently so opposite transitions cancel cleanly.
        var keepSet = Set<Int64>()
        let updateRows = rows.filter { $0.row.opType == .update }
        if let firstUpdate = updateRows.first, let latestUpdate = updateRows.last {
            if updateRows.count > 1 {
                try updateOutboxRowInCurrentTransaction(
                    id: firstUpdate.row.id,
                    accountID: accountID,
                    opType: .update,
                    folderID: latestUpdate.folderID,
                    payloadJSON: latestUpdate.row.payloadJSON,
                    lastKnownRevisionDate: firstUpdate.row.lastKnownRevisionDate,
                    basePayloadJSON: firstUpdate.row.basePayloadJSON
                )
            }
            keepSet.insert(firstUpdate.row.id)
        }

        let commandRows = rows.filter { $0.row.opType != .update }
        keepSet.formUnion(Self.coalescedCommandRowIDs(from: commandRows))

        try deleteOutboxEntityRowsExceptInCurrentTransaction(
            accountID: accountID,
            entityType: entityType,
            entityID: entityID,
            keepingIDs: keepSet
        )
    }

    /// Coalesces lifecycle & auxiliary commands for one entity:
    /// - `.trash` + `.restore` (or `.restore` + `.trash`) cancel each other out.
    /// - `.archive` + `.unarchive` (or `.unarchive` + `.archive`) cancel each other out.
    /// - Duplicate `.trash`/`.restore`/`.archive`/`.unarchive`/`.updateCollections`/`.removePassword`
    ///   keep only the latest row for that command axis.
    private static func coalescedCommandRowIDs(from commands: [OutboxStoredRow]) -> Set<Int64> {
        var trashAxis: OutboxStoredRow?
        var archiveAxis: OutboxStoredRow?
        var latestCollections: OutboxStoredRow?
        var latestRemovePassword: OutboxStoredRow?

        for item in commands {
            switch item.row.opType {
            case .trash:
                if trashAxis?.row.opType == .restore {
                    trashAxis = nil
                } else {
                    trashAxis = item
                }
            case .restore:
                if trashAxis?.row.opType == .trash {
                    trashAxis = nil
                } else {
                    trashAxis = item
                }
            case .archive:
                if archiveAxis?.row.opType == .unarchive {
                    archiveAxis = nil
                } else {
                    archiveAxis = item
                }
            case .unarchive:
                if archiveAxis?.row.opType == .archive {
                    archiveAxis = nil
                } else {
                    archiveAxis = item
                }
            case .updateCollections:
                latestCollections = item
            case .removePassword:
                latestRemovePassword = item
            case .create, .update, .delete:
                break
            }
        }

        var kept = Set<Int64>()
        if let trashAxis { kept.insert(trashAxis.row.id) }
        if let archiveAxis { kept.insert(archiveAxis.row.id) }
        if let latestCollections { kept.insert(latestCollections.row.id) }
        if let latestRemovePassword { kept.insert(latestRemovePassword.row.id) }
        return kept
    }

    private func deleteOutboxEntityRowsExceptInCurrentTransaction(
        accountID: String,
        entityType: OutboxEntityType,
        entityID: String,
        keepingIDs: Set<Int64>
    ) throws {
        if keepingIDs.isEmpty {
            try deleteOutboxEntityRowsInCurrentTransaction(
                accountID: accountID,
                entityType: entityType,
                entityID: entityID,
                keepingID: nil
            )
            return
        }
        let sortedKeep = keepingIDs.sorted()
        let placeholders = (0..<sortedKeep.count).map { "?\($0 + 4)" }.joined(separator: ",")
        let sql = """
        DELETE FROM outbox
        WHERE account_id = ?1 AND entity_type = ?2 AND entity_id = ?3
          AND id NOT IN (\(placeholders));
        """
        let stmt = try prepareWrite(sql)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(entityType.rawValue, at: 2)
        try stmt.bind(entityID, at: 3)
        for (idx, rowID) in sortedKeep.enumerated() {
            try stmt.bind(rowID, at: Int32(idx + 4))
        }
        try stmt.stepDone()
    }

    private func updateOutboxRowInCurrentTransaction(
        id: Int64,
        accountID: String,
        opType: OutboxOpType,
        folderID: String?,
        payloadJSON: String,
        lastKnownRevisionDate: String?,
        basePayloadJSON: String?
    ) throws {
        let stmt = try prepareWrite("""
        UPDATE outbox
        SET op_type = ?1,
            folder_id = ?2,
            payload_json = ?3,
            last_known_revision_date = ?4,
            base_payload_json = ?5
        WHERE id = ?6 AND account_id = ?7;
        """)
        try stmt.bind(opType.rawValue, at: 1)
        try stmt.bind(folderID, at: 2)
        try stmt.bind(payloadJSON, at: 3)
        try stmt.bind(lastKnownRevisionDate, at: 4)
        try stmt.bind(basePayloadJSON, at: 5)
        try stmt.bind(id, at: 6)
        try stmt.bind(accountID, at: 7)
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
            let rawIssue = stmt.text(at: 8)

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
                basePayloadJSON: stmt.text(at: 7),
                issue: issue,
                createdAt: stmt.date(at: 9)
            )
            rows.append(OutboxStoredRow(row: row, folderID: stmt.text(at: 10)))
        }
        return rows
    }
}
