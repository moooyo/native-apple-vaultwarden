import Foundation
import VaultPrimitives

extension VaultDatabase {
    /// Returns the monotonic Send cache generation counter for `accountID` (0 if uninitialized).
    public func sendCacheGeneration(accountID: String) throws -> Int64 {
        let stmt = try prepare("SELECT generation FROM send_cache_state WHERE account_id = ?1 LIMIT 1;")
        try stmt.bind(accountID, at: 1)
        guard try stmt.step() == .row else { return 0 }
        return stmt.int64(at: 0) ?? 0
    }

    /// Persists Send responses into the encrypted cache with optional generation CAS fencing.
    /// Returns the new generation on success, or `nil` when `ifUnchangedSince` did not match.
    @discardableResult
    public func cacheSends(
        _ sends: [SendResponse],
        accountID: String,
        update: SendCacheUpdate,
        ifUnchangedSince generation: Int64? = nil
    ) throws -> Int64? {
        try transaction {
            try cacheSendsInCurrentTransaction(
                sends,
                accountID: accountID,
                update: update,
                ifUnchangedSince: generation
            )
        }
    }

    @discardableResult
    func cacheSendsInCurrentTransaction(
        _ sends: [SendResponse],
        accountID: String,
        update: SendCacheUpdate,
        ifUnchangedSince generation: Int64? = nil
    ) throws -> Int64? {
        let previous = try sendCacheGeneration(accountID: accountID)
        if let generation, generation != previous {
            return nil
        }

        if update == .completeListing {
            try removeCachedSendsInCurrentTransaction(accountID: accountID)
        }

        let encoder = BitwardenJSON.encoder(sortedKeys: true)
        let insert = try prepareWrite("""
        INSERT INTO send (id, account_id, enc_blob)
        VALUES (?1, ?2, ?3)
        ON CONFLICT(account_id, id) DO UPDATE SET
            enc_blob = excluded.enc_blob;
        """)
        for send in sends {
            let blob = String(decoding: try encoder.encode(send), as: UTF8.self)
            try insert.bind(send.id, at: 1)
            try insert.bind(accountID, at: 2)
            try insert.bind(blob, at: 3)
            try insert.stepDone()
            try insert.reset()
        }

        let completeFlag: Bool? = switch update {
        case .completeListing: true
        case .partialListing: false
        case .mutation: nil
        }
        try advanceSendCacheInCurrentTransaction(accountID: accountID, complete: completeFlag)
        return previous + 1
    }

    /// Returns cached Sends only when the cache represents a complete listing (and optionally
    /// matches `ifUnchangedSince`). Returns `nil` when incomplete or generation mismatched.
    public func completeCachedSends(
        accountID: String,
        ifUnchangedSince generation: Int64? = nil
    ) throws -> [SendResponse]? {
        let stmt = try prepare("""
        SELECT s.id, s.enc_blob
        FROM send_cache_state AS state
        LEFT JOIN send AS s ON s.account_id = state.account_id
        WHERE state.account_id = ?1
          AND state.is_complete = 1
          AND (?2 IS NULL OR state.generation = ?2)
        ORDER BY s.id ASC;
        """)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(generation, at: 2)

        let decoder = BitwardenJSON.decoder()
        var isComplete = false
        var results: [SendResponse] = []
        while try stmt.step() == .row {
            isComplete = true
            guard !stmt.isNull(at: 0) else { continue }
            guard let blob = stmt.text(at: 1) else {
                throw VaultStorageError.stepFailed("Missing cached Send payload")
            }
            let decoded = try decoder.decode(SendResponse.self, from: Data(blob.utf8))
            results.append(decoded)
        }
        return isComplete ? results : nil
    }

    /// Returns raw persisted `SendRow` entries for `accountID`.
    public func sendRows(accountID: String) throws -> [SendRow] {
        let stmt = try prepare("""
        SELECT id, account_id, enc_blob
        FROM send
        WHERE account_id = ?1
        ORDER BY id ASC;
        """)
        try stmt.bind(accountID, at: 1)
        var rows: [SendRow] = []
        while try stmt.step() == .row {
            rows.append(SendRow(
                id: stmt.text(at: 0) ?? "",
                accountID: stmt.text(at: 1) ?? "",
                encBlob: stmt.text(at: 2) ?? ""
            ))
        }
        return rows
    }

    /// Removes a single cached Send and advances the Send cache generation counter.
    public func evictSend(id: String, accountID: String) throws {
        try transaction {
            let stmt = try prepareWrite("DELETE FROM send WHERE id = ?1 AND account_id = ?2;")
            try stmt.bind(id, at: 1)
            try stmt.bind(accountID, at: 2)
            try stmt.stepDone()
            try advanceSendCacheInCurrentTransaction(accountID: accountID, complete: nil)
        }
    }

    /// Clears rebuildable cached Sends for `accountID`, preserving any Send working copies that
    /// still have pending local `.send` outbox commands, marks the cache incomplete, and advances
    /// the generation counter.
    public func clearSendCache(accountID: String) throws {
        try transaction {
            try removeRebuildableCachedSendsInCurrentTransaction(accountID: accountID)
            let revoke = try prepareWrite("""
            INSERT INTO send_cache_state (account_id, generation, is_complete)
            SELECT id, 1, 0 FROM account WHERE id = ?1
            ON CONFLICT(account_id) DO UPDATE SET
                generation = generation + 1,
                is_complete = 0;
            """)
            try revoke.bind(accountID, at: 1)
            try revoke.stepDone()
        }
    }

    private func removeCachedSendsInCurrentTransaction(accountID: String) throws {
        try removeRebuildableCachedSendsInCurrentTransaction(accountID: accountID)
    }

    private func removeRebuildableCachedSendsInCurrentTransaction(accountID: String) throws {
        let stmt = try prepareWrite("""
        DELETE FROM send
        WHERE account_id = ?1
          AND NOT EXISTS (
              SELECT 1
              FROM outbox
              WHERE outbox.account_id = send.account_id
                AND outbox.entity_type = 'send'
                AND outbox.entity_id = send.id
          );
        """)
        try stmt.bind(accountID, at: 1)
        try stmt.stepDone()
    }

    private func advanceSendCacheInCurrentTransaction(accountID: String, complete: Bool?) throws {
        let stmt = try prepareWrite("""
        INSERT INTO send_cache_state (account_id, generation, is_complete)
        VALUES (?1, 1, COALESCE(?2, 0))
        ON CONFLICT(account_id) DO UPDATE SET
            generation = generation + 1,
            is_complete = COALESCE(?2, is_complete);
        """)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(complete, at: 2)
        try stmt.stepDone()
    }

    // MARK: - Transactional Send Commands, Receipts & Reconciliation (v5 R5)

    /// Derives the authoritative `SendPublicationState` and optional `OutboxIssue` from a cached
    /// `SendResponse` and all persisted outbox rows targeting that Send.
    public static func deriveSendPublicationState(
        send: SendResponse,
        outboxRows: [OutboxRow]
    ) -> (state: SendPublicationState, issue: OutboxIssue?) {
        if let createRow = outboxRows.first(where: { $0.opType == .create }) {
            if createRow.issue == .unconfirmedCreate {
                return (.publishUncertain, .unconfirmedCreate)
            }
            if let issue = createRow.issue {
                return (.publishFailed, issue)
            }
            return (.draftPendingPublish, nil)
        }

        if let deleteRow = outboxRows.first(where: { $0.opType == .delete }) {
            if let issue = deleteRow.issue {
                return (.revocationFailed, issue)
            }
            return (.revocationPending, nil)
        }

        let editRows = outboxRows.filter { $0.opType == .update || $0.opType == .removePassword }
        if !editRows.isEmpty {
            if let issue = editRows.compactMap(\.issue).first {
                return (.updateFailed, issue)
            }
            return (.updatePending, nil)
        }

        if send.accessId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return (.draftPendingPublish, nil)
        }
        return (.published, nil)
    }

    /// Computes strict 1-to-1 exact-ciphertext reconciliations for parked `.send` `.unconfirmedCreate`
    /// outbox rows against a clean, complete remote Send listing.
    ///
    /// Ambiguous cases (0 matches, multiple remote matches for one local row, or two local rows
    /// matching the same remote Send) are deliberately excluded so uncertain creates are never
    /// reconciled erroneously or blindly duplicated.
    public static func computeUniqueUnconfirmedSendCreateReconciliations(
        outbox: [OutboxRow],
        remoteSends: [SendResponse]
    ) -> [SendUnconfirmedCreateReconciliation] {
        let unconfirmedCreates = outbox.filter {
            $0.entityType == .send
                && $0.opType == .create
                && $0.issue == .unconfirmedCreate
        }
        guard !unconfirmedCreates.isEmpty else { return [] }

        let pendingSendIDs = Set(outbox.filter { $0.entityType == .send }.map(\.entityID))
        let eligibleRemoteSends = remoteSends.filter { !pendingSendIDs.contains($0.id) }

        var provisional: [SendUnconfirmedCreateReconciliation] = []
        var matchCountsByRemoteID: [String: Int] = [:]

        for row in unconfirmedCreates {
            guard let payload = try? OutboxSendPayload.decode(from: row.payloadJSON) else {
                continue
            }
            let matches = eligibleRemoteSends.filter { payload.matchesForCreateReconciliation($0) }
            guard matches.count == 1, let uniqueRemote = matches.first else {
                continue
            }
            provisional.append(
                SendUnconfirmedCreateReconciliation(
                    expectedOutboxRow: row,
                    serverSend: uniqueRemote
                )
            )
            matchCountsByRemoteID[uniqueRemote.id, default: 0] += 1
        }

        return provisional.filter { matchCountsByRemoteID[$0.serverSend.id] == 1 }
    }

    /// Returns a single cached `SendResponse` for `(accountID, id)`, if present.
    public func cachedSend(id: String, accountID: String) throws -> SendResponse? {
        try cachedSendInCurrentTransaction(id: id, accountID: accountID)
    }

    /// Returns all pending `.send` outbox rows for `accountID`, grouped by `entityID` in FIFO order.
    public func sendOutboxRowsBySendID(accountID: String) throws -> [String: [OutboxRow]] {
        try sendOutboxRowsBySendIDInCurrentTransaction(accountID: accountID)
    }

    /// Reads a consistent snapshot of cached Sends, their pending outbox rows, and cache generation.
    /// When `requireComplete` is `true`, returns `nil` if `send_cache_state.is_complete == 0`.
    public func sendStateSnapshot(
        accountID: String,
        requireComplete: Bool
    ) throws -> (sends: [SendResponse], outboxBySendID: [String: [OutboxRow]], cacheGeneration: Int64)? {
        try transaction {
            let generation = try sendCacheGeneration(accountID: accountID)
            let sends: [SendResponse]
            if requireComplete {
                guard let complete = try completeCachedSends(accountID: accountID) else {
                    return nil
                }
                sends = complete
            } else {
                sends = try allCachedSendsInCurrentTransaction(accountID: accountID)
            }
            let outboxBySendID = try sendOutboxRowsBySendIDInCurrentTransaction(accountID: accountID)
            return (sends, outboxBySendID, generation)
        }
    }

    /// Atomically persists a new Send `.create` outbox command and its local optimistic draft
    /// (which must carry an empty `accessId` so no provisional share URL can be formed).
    public func stageSendCreate(
        accountID: String,
        draft: OutboxDraft,
        optimisticSend: SendResponse
    ) throws -> (row: OutboxRow, receipt: SendLocalCommitReceipt) {
        guard draft.entityType == .send,
              draft.opType == .create,
              draft.accountID == accountID,
              draft.entityID == optimisticSend.id,
              optimisticSend.accessId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw VaultStorageError.stepFailed("Invalid Send create stage payload")
        }

        return try transaction {
            let createdAt = Date()
            let rowID = try insertOutboxInCurrentTransaction(
                draft,
                folderID: nil,
                createdAt: createdAt
            )
            guard let generation = try cacheSendsInCurrentTransaction(
                [optimisticSend],
                accountID: accountID,
                update: .mutation
            ) else {
                throw VaultStorageError.stepFailed("Failed to cache staged Send draft")
            }

            let row = OutboxRow(
                id: rowID,
                accountID: draft.accountID,
                opType: draft.opType,
                entityType: draft.entityType,
                entityID: draft.entityID,
                payloadJSON: draft.payloadJSON,
                lastKnownRevisionDate: draft.lastKnownRevisionDate,
                basePayloadJSON: draft.basePayloadJSON,
                issue: draft.issue,
                createdAt: createdAt
            )
            let derived = Self.deriveSendPublicationState(send: optimisticSend, outboxRows: [row])
            let receipt = SendLocalCommitReceipt(
                accountID: accountID,
                sendID: optimisticSend.id,
                cacheGeneration: generation,
                outboxRowID: rowID,
                publicationState: derived.state,
                pendingIssue: derived.issue
            )
            return (row, receipt)
        }
    }

    /// Atomically enqueues a Send `.update`, `.removePassword`, or `.delete` command together with
    /// its optimistic cache transition:
    /// - Preserves `.unconfirmedCreate` barriers without coalescing them away; trailing edits or
    ///   deletes are queued behind the uncertain create and wait for reconciliation.
    /// - Retains cached published Sends when `.delete` is queued so revocation remains visibly
    ///   pending until server confirmation.
    /// - Cancels unattempted local drafts cleanly on `create + delete`.
    public func enqueueSendMutation(
        accountID: String,
        draft: OutboxDraft,
        optimisticSend: SendResponse?
    ) throws -> SendLocalCommitReceipt {
        guard draft.entityType == .send,
              draft.accountID == accountID,
              draft.opType == .update || draft.opType == .removePassword || draft.opType == .delete else {
            throw VaultStorageError.stepFailed("Invalid Send mutation draft")
        }
        if let optimisticSend {
            guard optimisticSend.id == draft.entityID else {
                throw VaultStorageError.stepFailed("Send optimistic cache ID mismatch")
            }
        }

        return try transaction {
            let existingRows = try outboxRowsForEntity(
                accountID: accountID,
                entityType: .send,
                entityID: draft.entityID
            )

            // Preserve `.unconfirmedCreate` without coalescing it away.
            if let unconfirmedCreate = existingRows.first(where: {
                $0.opType == .create && $0.issue == .unconfirmedCreate
            }) {
                let otherBlocking = existingRows.contains {
                    $0.id != unconfirmedCreate.id && $0.issue != nil
                }
                guard !otherBlocking else {
                    throw VaultStorageError.stepFailed("Resolve the pending outbox issue before modifying this Send")
                }

                let insertedID = try insertOutboxInCurrentTransaction(draft, folderID: nil)
                let trailingRows = try outboxRowsForEntity(
                    accountID: accountID,
                    entityType: .send,
                    entityID: draft.entityID
                ).filter { $0.id != unconfirmedCreate.id }

                switch draft.opType {
                case .delete:
                    for trailing in trailingRows where trailing.id != insertedID {
                        try deleteOutboxInCurrentTransaction(id: trailing.id, accountID: accountID)
                    }
                case .update:
                    let trailingUpdates = trailingRows.filter { $0.opType == .update }
                    if trailingUpdates.count > 1, let firstUpdate = trailingUpdates.first {
                        let updateStmt = try prepareWrite("""
                        UPDATE outbox
                        SET payload_json = ?1
                        WHERE id = ?2 AND account_id = ?3;
                        """)
                        try updateStmt.bind(draft.payloadJSON, at: 1)
                        try updateStmt.bind(firstUpdate.id, at: 2)
                        try updateStmt.bind(accountID, at: 3)
                        try updateStmt.stepDone()
                        for duplicate in trailingUpdates.dropFirst() {
                            try deleteOutboxInCurrentTransaction(id: duplicate.id, accountID: accountID)
                        }
                    }
                case .removePassword:
                    let trailingRemovals = trailingRows.filter { $0.opType == .removePassword }
                    for older in trailingRemovals where older.id != insertedID {
                        try deleteOutboxInCurrentTransaction(id: older.id, accountID: accountID)
                    }
                default:
                    break
                }

                let generation: Int64
                if let optimisticSend, draft.opType != .delete {
                    let sanitized = Self.withEmptyAccessID(optimisticSend)
                    guard let nextGen = try cacheSendsInCurrentTransaction(
                        [sanitized],
                        accountID: accountID,
                        update: .mutation
                    ) else {
                        throw VaultStorageError.stepFailed("Failed to cache optimistic Send update")
                    }
                    generation = nextGen
                } else {
                    try advanceSendCacheInCurrentTransaction(accountID: accountID, complete: nil)
                    generation = try sendCacheGeneration(accountID: accountID)
                }

                let afterRows = try outboxRowsForEntity(
                    accountID: accountID,
                    entityType: .send,
                    entityID: draft.entityID
                )
                return SendLocalCommitReceipt(
                    accountID: accountID,
                    sendID: draft.entityID,
                    cacheGeneration: generation,
                    outboxRowID: afterRows.last?.id,
                    publicationState: .publishUncertain,
                    pendingIssue: .unconfirmedCreate
                )
            }

            // Do not overwrite or bypass an unresolved conflict/rejection on this Send.
            if existingRows.contains(where: { $0.issue != nil }) {
                throw VaultStorageError.stepFailed("Resolve the pending outbox issue before modifying this Send")
            }

            _ = try insertOutboxInCurrentTransaction(draft, folderID: nil)
            try normalizeOutboxEntityInCurrentTransaction(
                accountID: accountID,
                entityType: .send,
                entityID: draft.entityID
            )

            let afterRows = try outboxRowsForEntity(
                accountID: accountID,
                entityType: .send,
                entityID: draft.entityID
            )

            if draft.opType == .delete {
                if afterRows.isEmpty {
                    // Unattempted `create + delete` cancelled cleanly.
                    try advanceSendCacheInCurrentTransaction(accountID: accountID, complete: nil)
                    let generation = try sendCacheGeneration(accountID: accountID)
                    return SendLocalCommitReceipt(
                        accountID: accountID,
                        sendID: draft.entityID,
                        cacheGeneration: generation,
                        outboxRowID: nil,
                        publicationState: .published,
                        pendingIssue: nil
                    )
                }

                // Published Send queued for revocation: retain cached Send row so UI truthfully
                // displays pending revocation until server confirmation.
                let generation: Int64
                if let optimisticSend {
                    guard let nextGen = try cacheSendsInCurrentTransaction(
                        [optimisticSend],
                        accountID: accountID,
                        update: .mutation
                    ) else {
                        throw VaultStorageError.stepFailed("Failed to retain cached Send for revocation")
                    }
                    generation = nextGen
                } else {
                    try advanceSendCacheInCurrentTransaction(accountID: accountID, complete: nil)
                    generation = try sendCacheGeneration(accountID: accountID)
                }

                return SendLocalCommitReceipt(
                    accountID: accountID,
                    sendID: draft.entityID,
                    cacheGeneration: generation,
                    outboxRowID: afterRows.first?.id,
                    publicationState: .revocationPending,
                    pendingIssue: nil
                )
            }

            guard let optimisticSend else {
                throw VaultStorageError.stepFailed("Optimistic Send payload is required for update/removePassword")
            }
            let hasCreate = afterRows.contains { $0.opType == .create }
            let toPersist = hasCreate ? Self.withEmptyAccessID(optimisticSend) : optimisticSend
            guard let generation = try cacheSendsInCurrentTransaction(
                [toPersist],
                accountID: accountID,
                update: .mutation
            ) else {
                throw VaultStorageError.stepFailed("Failed to cache optimistic Send")
            }
            let derived = Self.deriveSendPublicationState(send: toPersist, outboxRows: afterRows)
            return SendLocalCommitReceipt(
                accountID: accountID,
                sendID: draft.entityID,
                cacheGeneration: generation,
                outboxRowID: afterRows.last?.id,
                publicationState: derived.state,
                pendingIssue: derived.issue
            )
        }
    }

    /// Atomically persists an online server-confirmed Send update or password removal, clearing
    /// superseded unblocked outbox commands of `clearOpTypes` while preserving orthogonal commands.
    public func commitConfirmedSendUpdate(
        accountID: String,
        serverSend: SendResponse,
        clearOpTypes: Set<OutboxOpType>
    ) throws -> SendLocalCommitReceipt {
        try transaction {
            let existingRows = try outboxRowsForEntity(
                accountID: accountID,
                entityType: .send,
                entityID: serverSend.id
            )
            for row in existingRows where row.issue == nil && clearOpTypes.contains(row.opType) {
                try deleteOutboxInCurrentTransaction(id: row.id, accountID: accountID)
            }

            let remainingRows = try outboxRowsForEntity(
                accountID: accountID,
                entityType: .send,
                entityID: serverSend.id
            )
            let rowToCache = try mergeServerSendWithRemainingOutboxInCurrentTransaction(
                serverSend: serverSend,
                localID: serverSend.id,
                accountID: accountID,
                remainingRows: remainingRows,
                clearedOpTypes: clearOpTypes
            )

            guard let generation = try cacheSendsInCurrentTransaction(
                [rowToCache],
                accountID: accountID,
                update: .mutation
            ) else {
                throw VaultStorageError.stepFailed("Failed to cache confirmed Send update")
            }
            let derived = Self.deriveSendPublicationState(send: rowToCache, outboxRows: remainingRows)
            return SendLocalCommitReceipt(
                accountID: accountID,
                sendID: serverSend.id,
                cacheGeneration: generation,
                outboxRowID: remainingRows.first?.id,
                publicationState: derived.state,
                pendingIssue: derived.issue
            )
        }
    }

    /// Atomically finalizes a confirmed `.send` `.create` outbox row (whether from live POST or
    /// unique reconciliation): swaps placeholder ID -> `serverSend.id`, preserves any concurrent
    /// local edits queued behind the create, remaps all trailing outbox rows to `serverSend.id`,
    /// and clears the `.create` row.
    @discardableResult
    public func finalizeSendOutboxCreate(
        expected: OutboxRow,
        serverSend: SendResponse
    ) throws -> SendLocalCommitReceipt? {
        try transaction {
            try finalizeSendOutboxCreateInCurrentTransaction(
                expected: expected,
                serverSend: serverSend
            )
        }
    }

    /// Atomically finalizes a confirmed `.send` `.update` or `.removePassword` outbox row without
    /// clobbering concurrent local edits that arrived while the request was in flight.
    @discardableResult
    public func finalizeSendOutboxMutation(
        expected: OutboxRow,
        serverSend: SendResponse
    ) throws -> SendLocalCommitReceipt? {
        guard expected.entityType == .send,
              expected.opType == .update || expected.opType == .removePassword else {
            throw VaultStorageError.stepFailed("Invalid Send mutation finalize target")
        }

        return try transaction {
            let accountID = expected.accountID
            let rows = try outboxRowsForEntity(
                accountID: accountID,
                entityType: .send,
                entityID: expected.entityID
            )
            guard let stored = rows.first(where: { $0.id == expected.id }) else {
                return nil
            }
            guard stored.opType == expected.opType else {
                return nil
            }

            if expected.opType == .update && stored.payloadJSON != expected.payloadJSON {
                // Concurrent local edit superseded this update in place while in flight:
                // keep the newer optimistic cache and outbox payload queued for delivery.
                let clearIssue = try prepareWrite("""
                UPDATE outbox SET issue = NULL WHERE id = ?1 AND account_id = ?2;
                """)
                try clearIssue.bind(expected.id, at: 1)
                try clearIssue.bind(accountID, at: 2)
                try clearIssue.stepDone()
                try advanceSendCacheInCurrentTransaction(accountID: accountID, complete: nil)
                let generation = try sendCacheGeneration(accountID: accountID)
                return SendLocalCommitReceipt(
                    accountID: accountID,
                    sendID: expected.entityID,
                    cacheGeneration: generation,
                    outboxRowID: expected.id,
                    publicationState: .updatePending,
                    pendingIssue: nil
                )
            }

            try deleteOutboxInCurrentTransaction(id: expected.id, accountID: accountID)
            let remainingRows = rows.filter { $0.id != expected.id }
            let rowToCache = try mergeServerSendWithRemainingOutboxInCurrentTransaction(
                serverSend: serverSend,
                localID: expected.entityID,
                accountID: accountID,
                remainingRows: remainingRows,
                clearedOpTypes: [expected.opType]
            )

            guard let generation = try cacheSendsInCurrentTransaction(
                [rowToCache],
                accountID: accountID,
                update: .mutation
            ) else {
                throw VaultStorageError.stepFailed("Failed to cache finalized Send mutation")
            }
            let derived = Self.deriveSendPublicationState(send: rowToCache, outboxRows: remainingRows)
            return SendLocalCommitReceipt(
                accountID: accountID,
                sendID: rowToCache.id,
                cacheGeneration: generation,
                outboxRowID: remainingRows.first?.id,
                publicationState: derived.state,
                pendingIssue: derived.issue
            )
        }
    }

    /// Atomically finalizes a confirmed `.send` `.delete` outbox row by removing the outbox row
    /// and evicting the cached Send in one transaction.
    @discardableResult
    public func finalizeSendOutboxDelete(expected: OutboxRow) throws -> SendLocalCommitReceipt? {
        guard expected.entityType == .send, expected.opType == .delete else {
            throw VaultStorageError.stepFailed("Invalid Send delete finalize target")
        }

        return try transaction {
            let rows = try outboxRowsForEntity(
                accountID: expected.accountID,
                entityType: .send,
                entityID: expected.entityID
            )
            guard rows.contains(where: { $0.id == expected.id && $0.opType == .delete }) else {
                return nil
            }

            try deleteOutboxInCurrentTransaction(id: expected.id, accountID: expected.accountID)
            try deleteCachedSendInCurrentTransaction(id: expected.entityID, accountID: expected.accountID)
            try advanceSendCacheInCurrentTransaction(accountID: expected.accountID, complete: nil)
            let generation = try sendCacheGeneration(accountID: expected.accountID)
            return SendLocalCommitReceipt(
                accountID: expected.accountID,
                sendID: expected.entityID,
                cacheGeneration: generation,
                outboxRowID: nil,
                publicationState: .published,
                pendingIssue: nil
            )
        }
    }

    /// Reconciles all uniquely matched `.send` `.unconfirmedCreate` outbox rows against a clean,
    /// complete remote Send listing inside one transaction.
    @discardableResult
    public func reconcileUnconfirmedSendCreates(
        remoteSends: [SendResponse],
        accountID: String
    ) throws -> [SendLocalCommitReceipt] {
        try transaction {
            try reconcileUnconfirmedSendCreatesInCurrentTransaction(
                remoteSends: remoteSends,
                accountID: accountID
            )
        }
    }

    /// Atomically reconciles `.unconfirmedCreate` Sends and merges a clean remote Send listing
    /// into the local cache without clobbering any remaining pending Send drafts, edits, or
    /// pending revocations.
    public func reconcileRemoteSendsPreservingPending(
        remoteSends: [SendResponse],
        accountID: String,
        ifUnchangedSince generation: Int64? = nil
    ) throws -> (
        sends: [SendResponse],
        outboxBySendID: [String: [OutboxRow]],
        cacheGeneration: Int64,
        reconciledCount: Int
    ) {
        try transaction {
            let currentGeneration = try sendCacheGeneration(accountID: accountID)
            if let generation, generation != currentGeneration {
                let currentSends = try allCachedSendsInCurrentTransaction(accountID: accountID)
                let outboxBySendID = try sendOutboxRowsBySendIDInCurrentTransaction(accountID: accountID)
                return (currentSends, outboxBySendID, currentGeneration, 0)
            }

            let reconciledReceipts = try reconcileUnconfirmedSendCreatesInCurrentTransaction(
                remoteSends: remoteSends,
                accountID: accountID
            )

            let outboxBySendID = try sendOutboxRowsBySendIDInCurrentTransaction(accountID: accountID)
            let localCached = try allCachedSendsInCurrentTransaction(accountID: accountID)
            let localByID = Dictionary(uniqueKeysWithValues: localCached.map { ($0.id, $0) })

            var mergedByID: [String: SendResponse] = [:]
            mergedByID.reserveCapacity(remoteSends.count + localCached.count)

            for remote in remoteSends {
                if let pendingRows = outboxBySendID[remote.id],
                   pendingRows.contains(where: { $0.opType == .update || $0.opType == .removePassword }),
                   let local = localByID[remote.id] {
                    mergedByID[remote.id] = Self.preserveOptimisticFields(
                        local: local,
                        server: remote,
                        clearPassword: pendingRows.contains { $0.opType == .removePassword }
                    )
                } else {
                    mergedByID[remote.id] = remote
                }
            }

            for (localID, local) in localByID where outboxBySendID[localID] != nil {
                if mergedByID[localID] == nil {
                    mergedByID[localID] = local
                }
            }

            let merged = mergedByID.values.sorted { $0.id < $1.id }
            guard let nextGeneration = try cacheSendsInCurrentTransaction(
                merged,
                accountID: accountID,
                update: .completeListing
            ) else {
                throw VaultStorageError.stepFailed("Failed to persist reconciled Send listing")
            }
            return (merged, outboxBySendID, nextGeneration, reconciledReceipts.count)
        }
    }

    // MARK: - Private Transactional Helpers

    private func reconcileUnconfirmedSendCreatesInCurrentTransaction(
        remoteSends: [SendResponse],
        accountID: String
    ) throws -> [SendLocalCommitReceipt] {
        let allSendOutbox = try sendOutboxRowsBySendIDInCurrentTransaction(accountID: accountID)
            .values
            .flatMap { $0 }
            .sorted { $0.id < $1.id }
        let matches = Self.computeUniqueUnconfirmedSendCreateReconciliations(
            outbox: allSendOutbox,
            remoteSends: remoteSends
        )
        var receipts: [SendLocalCommitReceipt] = []
        receipts.reserveCapacity(matches.count)
        for match in matches {
            if let receipt = try finalizeSendOutboxCreateInCurrentTransaction(
                expected: match.expectedOutboxRow,
                serverSend: match.serverSend
            ) {
                receipts.append(receipt)
            }
        }
        return receipts
    }

    private func finalizeSendOutboxCreateInCurrentTransaction(
        expected: OutboxRow,
        serverSend: SendResponse
    ) throws -> SendLocalCommitReceipt? {
        guard expected.entityType == .send,
              expected.opType == .create,
              !serverSend.accessId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw VaultStorageError.stepFailed("Invalid Send create finalize payload")
        }

        let accountID = expected.accountID
        let localID = expected.entityID
        let serverID = serverSend.id

        let existingRows = try outboxRowsForEntity(
            accountID: accountID,
            entityType: .send,
            entityID: localID
        )
        guard let storedCreate = existingRows.first(where: { $0.id == expected.id }) else {
            return nil
        }
        guard storedCreate.opType == .create else {
            return nil
        }

        if serverID != localID {
            guard try !hasPendingOutbox(accountID: accountID, entityType: .send, entityID: serverID) else {
                throw VaultStorageError.stepFailed("Send create finalization would clobber unrelated pending work")
            }
        }

        let supersededInPlace = storedCreate.payloadJSON != expected.payloadJSON
        let trailingRows = existingRows.filter { $0.id != expected.id }
        let hasTrailingEdit = trailingRows.contains { $0.opType == .update || $0.opType == .removePassword }

        let rowToPersist: SendResponse
        if (hasTrailingEdit || supersededInPlace),
           let local = try cachedSendInCurrentTransaction(id: localID, accountID: accountID) {
            rowToPersist = Self.preserveOptimisticFields(
                local: local,
                server: serverSend,
                clearPassword: trailingRows.contains { $0.opType == .removePassword }
            )
        } else {
            rowToPersist = serverSend
        }

        if serverID != localID {
            let bind = try prepareWrite("INSERT INTO send_alias(account_id, local_id, server_id) VALUES (?, ?, ?);")
            try bind.bind(accountID, at: 1)
            try bind.bind(localID, at: 2)
            try bind.bind(serverID, at: 3)
            try bind.stepDone()
            try deleteCachedSendInCurrentTransaction(id: localID, accountID: accountID)
        }
        guard let generation = try cacheSendsInCurrentTransaction(
            [rowToPersist],
            accountID: accountID,
            update: .mutation
        ) else {
            throw VaultStorageError.stepFailed("Failed to cache confirmed Send")
        }

        if serverID != localID, !trailingRows.isEmpty {
            let remapStmt = try prepareWrite("""
            UPDATE outbox
            SET entity_id = ?1
            WHERE account_id = ?2 AND entity_type = 'send' AND entity_id = ?3 AND id <> ?4;
            """)
            try remapStmt.bind(serverID, at: 1)
            try remapStmt.bind(accountID, at: 2)
            try remapStmt.bind(localID, at: 3)
            try remapStmt.bind(expected.id, at: 4)
            try remapStmt.stepDone()
        }

        if supersededInPlace {
            let convertStmt = try prepareWrite("""
            UPDATE outbox
            SET op_type = 'update', entity_id = ?1, issue = NULL
            WHERE id = ?2 AND account_id = ?3;
            """)
            try convertStmt.bind(serverID, at: 1)
            try convertStmt.bind(expected.id, at: 2)
            try convertStmt.bind(accountID, at: 3)
            try convertStmt.stepDone()
        } else {
            try deleteOutboxInCurrentTransaction(id: expected.id, accountID: accountID)
        }

        let remainingRows = try outboxRowsForEntity(
            accountID: accountID,
            entityType: .send,
            entityID: serverID
        )
        let derived = Self.deriveSendPublicationState(send: rowToPersist, outboxRows: remainingRows)
        return SendLocalCommitReceipt(
            accountID: accountID,
            sendID: serverID,
            cacheGeneration: generation,
            outboxRowID: remainingRows.first?.id,
            publicationState: derived.state,
            pendingIssue: derived.issue
        )
    }

    private func mergeServerSendWithRemainingOutboxInCurrentTransaction(
        serverSend: SendResponse,
        localID: String,
        accountID: String,
        remainingRows: [OutboxRow],
        clearedOpTypes: Set<OutboxOpType>
    ) throws -> SendResponse {
        if remainingRows.contains(where: { $0.opType == .update }),
           let local = try cachedSendInCurrentTransaction(id: localID, accountID: accountID) {
            return Self.preserveOptimisticFields(
                local: local,
                server: serverSend,
                clearPassword: clearedOpTypes.contains(.removePassword)
                    || remainingRows.contains(where: { $0.opType == .removePassword })
            )
        }
        if remainingRows.contains(where: { $0.opType == .removePassword }) {
            return SendResponse(
                id: serverSend.id,
                accessId: serverSend.accessId,
                type: serverSend.type,
                key: serverSend.key,
                name: serverSend.name,
                notes: serverSend.notes,
                text: serverSend.text,
                file: serverSend.file,
                password: nil,
                authType: serverSend.authType,
                emails: serverSend.emails,
                maxAccessCount: serverSend.maxAccessCount,
                accessCount: serverSend.accessCount,
                disabled: serverSend.disabled,
                hideEmail: serverSend.hideEmail,
                revisionDate: serverSend.revisionDate,
                expirationDate: serverSend.expirationDate,
                deletionDate: serverSend.deletionDate
            )
        }
        return serverSend
    }

    private func cachedSendInCurrentTransaction(id: String, accountID: String) throws -> SendResponse? {
        let stmt = try prepare("""
        SELECT enc_blob
        FROM send
        WHERE id = ?1 AND account_id = ?2
        LIMIT 1;
        """)
        try stmt.bind(id, at: 1)
        try stmt.bind(accountID, at: 2)
        guard try stmt.step() == .row, let blob = stmt.text(at: 0) else {
            return nil
        }
        return try BitwardenJSON.decoder().decode(SendResponse.self, from: Data(blob.utf8))
    }

    private func allCachedSendsInCurrentTransaction(accountID: String) throws -> [SendResponse] {
        let stmt = try prepare("""
        SELECT enc_blob
        FROM send
        WHERE account_id = ?1
        ORDER BY id ASC;
        """)
        try stmt.bind(accountID, at: 1)
        let decoder = BitwardenJSON.decoder()
        var results: [SendResponse] = []
        while try stmt.step() == .row {
            guard let blob = stmt.text(at: 0) else {
                throw VaultStorageError.stepFailed("Missing cached Send payload")
            }
            results.append(try decoder.decode(SendResponse.self, from: Data(blob.utf8)))
        }
        return results
    }

    private func deleteCachedSendInCurrentTransaction(id: String, accountID: String) throws {
        let stmt = try prepareWrite("DELETE FROM send WHERE id = ?1 AND account_id = ?2;")
        try stmt.bind(id, at: 1)
        try stmt.bind(accountID, at: 2)
        try stmt.stepDone()
    }

    private func sendOutboxRowsBySendIDInCurrentTransaction(accountID: String) throws -> [String: [OutboxRow]] {
        let stmt = try prepare("""
        SELECT id, account_id, op_type, entity_type, entity_id, payload_json,
               last_known_revision_date, base_payload_json, issue, created_at
        FROM outbox
        WHERE account_id = ?1 AND entity_type = 'send'
        ORDER BY id ASC;
        """)
        try stmt.bind(accountID, at: 1)
        var grouped: [String: [OutboxRow]] = [:]
        while try stmt.step() == .row {
            let rawOp = stmt.text(at: 2) ?? ""
            let rawIssue = stmt.text(at: 8)
            guard let opType = OutboxOpType(rawValue: rawOp) else {
                throw VaultStorageError.stepFailed("Unknown outbox op_type: \(rawOp)")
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
                entityType: .send,
                entityID: stmt.text(at: 4) ?? "",
                payloadJSON: stmt.text(at: 5) ?? "",
                lastKnownRevisionDate: stmt.text(at: 6),
                basePayloadJSON: stmt.text(at: 7),
                issue: issue,
                createdAt: stmt.date(at: 9)
            )
            grouped[row.entityID, default: []].append(row)
        }
        return grouped
    }

    private static func withEmptyAccessID(_ send: SendResponse) -> SendResponse {
        guard !send.accessId.isEmpty else { return send }
        return SendResponse(
            id: send.id,
            accessId: "",
            type: send.type,
            key: send.key,
            name: send.name,
            notes: send.notes,
            text: send.text,
            file: send.file,
            password: send.password,
            authType: send.authType,
            emails: send.emails,
            maxAccessCount: send.maxAccessCount,
            accessCount: send.accessCount,
            disabled: send.disabled,
            hideEmail: send.hideEmail,
            revisionDate: send.revisionDate,
            expirationDate: send.expirationDate,
            deletionDate: send.deletionDate
        )
    }

    private static func preserveOptimisticFields(
        local: SendResponse,
        server: SendResponse,
        clearPassword: Bool
    ) -> SendResponse {
        SendResponse(
            id: server.id,
            accessId: server.accessId,
            type: local.type,
            key: local.key,
            name: local.name,
            notes: local.notes,
            text: local.text,
            file: server.file ?? local.file,
            password: clearPassword ? nil : local.password,
            authType: local.authType ?? server.authType,
            emails: local.emails ?? server.emails,
            maxAccessCount: local.maxAccessCount,
            accessCount: server.accessCount,
            disabled: local.disabled,
            hideEmail: local.hideEmail,
            revisionDate: server.revisionDate,
            expirationDate: local.expirationDate,
            deletionDate: local.deletionDate
        )
    }
}
