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

        let merged = try mergeRemoteSendsPreservingPendingInCurrentTransaction(
            sends,
            accountID: accountID,
            includeOmittedPending: update == .completeListing
        )
        return try persistLocalSendsInCurrentTransaction(
            merged.sends,
            accountID: accountID,
            update: update,
            ifUnchangedSince: previous
        )
    }

    @discardableResult
    private func persistLocalSendsInCurrentTransaction(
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
            if let deleteRow = outboxRows.first(where: { $0.opType == .delete }) {
                if let issue = deleteRow.issue {
                    return (.revocationFailed, issue)
                }
                return (.revocationPending, nil)
            }
            return (.draftPendingPublish, nil)
        }

        if let deleteRow = outboxRows.first(where: { $0.opType == .delete }) {
            if let issue = deleteRow.issue ?? outboxRows.compactMap(\.issue).first {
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
            guard let generation = try persistLocalSendsInCurrentTransaction(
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

            // Do not overwrite or bypass an unresolved conflict/rejection on this Send.
            // An `.unconfirmedCreate` head remains a frozen prefix so trailing intents can queue behind it.
            let hasBlockingIssue = existingRows.contains {
                $0.issue != nil && !($0.opType == .create && $0.issue == .unconfirmedCreate)
            }
            guard !hasBlockingIssue else {
                throw VaultStorageError.stepFailed("Resolve the pending outbox issue before modifying this Send")
            }

            if existingRows.contains(where: { $0.opType == .delete }) {
                guard draft.opType == .delete else {
                    throw VaultStorageError.stepFailed("Cannot modify a Send while revocation is pending")
                }
                // Idempotent delete while revocation is already queued: do not append a duplicate delete.
                let generation: Int64
                let currentSend: SendResponse?
                if let optimisticSend {
                    let hasCreate = existingRows.contains { $0.opType == .create }
                    let toPersist = hasCreate ? Self.withEmptyAccessID(optimisticSend) : optimisticSend
                    guard let nextGen = try persistLocalSendsInCurrentTransaction(
                        [toPersist],
                        accountID: accountID,
                        update: .mutation
                    ) else {
                        throw VaultStorageError.stepFailed("Failed to retain cached Send for revocation")
                    }
                    generation = nextGen
                    currentSend = toPersist
                } else {
                    try advanceSendCacheInCurrentTransaction(accountID: accountID, complete: nil)
                    generation = try sendCacheGeneration(accountID: accountID)
                    currentSend = try cachedSendInCurrentTransaction(id: draft.entityID, accountID: accountID)
                }
                let derived = currentSend.map { Self.deriveSendPublicationState(send: $0, outboxRows: existingRows) }
                    ?? (state: .revocationPending, issue: nil)
                return SendLocalCommitReceipt(
                    accountID: accountID,
                    sendID: draft.entityID,
                    cacheGeneration: generation,
                    outboxRowID: existingRows.last?.id,
                    publicationState: derived.state,
                    pendingIssue: derived.issue
                )
            }

            // Use the single shared outbox normalizer so claimed/attempted heads and
            // `.unconfirmedCreate` prefixes are frozen uniformly and non-commutative
            // Send suffixes (`update` vs `removePassword`) are never reordered.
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
                    // Unattempted (or pre-connect retired) `create + delete` cancelled cleanly.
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

                // Retain cached Send row so UI truthfully displays pending revocation
                // or uncertain publish until server confirmation.
                let generation: Int64
                let currentSend: SendResponse?
                if let optimisticSend {
                    let hasCreate = afterRows.contains { $0.opType == .create }
                    let toPersist = hasCreate ? Self.withEmptyAccessID(optimisticSend) : optimisticSend
                    guard let nextGen = try persistLocalSendsInCurrentTransaction(
                        [toPersist],
                        accountID: accountID,
                        update: .mutation
                    ) else {
                        throw VaultStorageError.stepFailed("Failed to retain cached Send for revocation")
                    }
                    generation = nextGen
                    currentSend = toPersist
                } else {
                    try advanceSendCacheInCurrentTransaction(accountID: accountID, complete: nil)
                    generation = try sendCacheGeneration(accountID: accountID)
                    currentSend = try cachedSendInCurrentTransaction(id: draft.entityID, accountID: accountID)
                }

                let derived = currentSend.map { Self.deriveSendPublicationState(send: $0, outboxRows: afterRows) }
                    ?? (state: .revocationPending, issue: nil)
                return SendLocalCommitReceipt(
                    accountID: accountID,
                    sendID: draft.entityID,
                    cacheGeneration: generation,
                    outboxRowID: afterRows.last?.id,
                    publicationState: derived.state,
                    pendingIssue: derived.issue
                )
            }

            guard let optimisticSend else {
                throw VaultStorageError.stepFailed("Optimistic Send payload is required for update/removePassword")
            }
            let hasCreate = afterRows.contains { $0.opType == .create }
            let toPersist = hasCreate ? Self.withEmptyAccessID(optimisticSend) : optimisticSend
            guard let generation = try persistLocalSendsInCurrentTransaction(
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
    /// `serverSend` is a raw wire `SendResponse` whose ID is resolved to its permanent local ID.
    public func commitConfirmedSendUpdate(
        accountID: String,
        serverSend: SendResponse,
        clearOpTypes: Set<OutboxOpType>
    ) throws -> SendLocalCommitReceipt {
        try transaction {
            let localID = try resolveIncomingSendIDInCurrentTransaction(
                wireID: serverSend.id,
                accountID: accountID
            )
            let localizedServerSend = Self.withID(localID, send: serverSend)

            let existingRows = try outboxRowsForEntity(
                accountID: accountID,
                entityType: .send,
                entityID: localID
            )
            if !clearOpTypes.isEmpty {
                for row in existingRows {
                    // Never cascade-delete a claimed/attempted command or leapfrog a protected prefix.
                    if try row.issue != nil || hasAttempt(commandID: row.id) {
                        break
                    }
                    if clearOpTypes.contains(row.opType) {
                        try deleteOutboxInCurrentTransaction(id: row.id, accountID: accountID)
                    }
                }
            }

            let remainingRows = try outboxRowsForEntity(
                accountID: accountID,
                entityType: .send,
                entityID: localID
            )
            let rowToCache = try mergeServerSendWithRemainingOutboxInCurrentTransaction(
                serverSend: localizedServerSend,
                localID: localID,
                accountID: accountID,
                remainingRows: remainingRows,
                clearedOpTypes: clearOpTypes
            )

            guard let generation = try persistLocalSendsInCurrentTransaction(
                [rowToCache],
                accountID: accountID,
                update: .mutation
            ) else {
                throw VaultStorageError.stepFailed("Failed to cache confirmed Send update")
            }
            let derived = Self.deriveSendPublicationState(send: rowToCache, outboxRows: remainingRows)
            return SendLocalCommitReceipt(
                accountID: accountID,
                sendID: localID,
                cacheGeneration: generation,
                outboxRowID: remainingRows.first?.id,
                publicationState: derived.state,
                pendingIssue: derived.issue
            )
        }
    }

    /// Atomically finalizes a confirmed `.send` `.create` outbox row (whether from live POST or
    /// unique reconciliation): binds permanent `localID -> serverSend.id`, retains `localID` as
    /// `send.id`, cached `SendResponse.id`, and all trailing outbox `entity_id`s, preserves any
    /// concurrent local edits queued behind the create, and clears the `.create` row.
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
    /// `serverSend` is a raw wire `SendResponse` whose ID must map to `expected.entityID`.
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
            let localID = expected.entityID
            let resolvedLocalID = try resolveIncomingSendIDInCurrentTransaction(
                wireID: serverSend.id,
                accountID: accountID
            )
            guard resolvedLocalID == localID else {
                throw VaultStorageError.constraintViolation("Confirmed Send mutation ID mismatch")
            }
            let localizedServerSend = Self.withID(localID, send: serverSend)

            let rows = try outboxRowsForEntity(
                accountID: accountID,
                entityType: .send,
                entityID: localID
            )
            guard let stored = rows.first(where: { $0.id == expected.id }) else {
                return nil
            }
            guard rows.first?.id == expected.id else {
                throw VaultStorageError.constraintViolation("Send mutation command is not at chain head")
            }

            let superseded = stored.opType != expected.opType
                || stored.payloadJSON != expected.payloadJSON
                || stored.lastKnownRevisionDate != expected.lastKnownRevisionDate
                || stored.basePayloadJSON != expected.basePayloadJSON
            if superseded, try hasAttempt(commandID: expected.id) {
                throw VaultStorageError.constraintViolation("Claimed Send command changed")
            }
            guard stored.opType == expected.opType else {
                return nil
            }

            if expected.opType == .update && superseded {
                // Storage-only unclaimed CAS fallback: never runs for a claimed attempt.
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
                    sendID: localID,
                    cacheGeneration: generation,
                    outboxRowID: expected.id,
                    publicationState: .updatePending,
                    pendingIssue: nil
                )
            }

            try deleteOutboxInCurrentTransaction(id: expected.id, accountID: accountID)
            let remainingRows = rows.filter { $0.id != expected.id }
            if !remainingRows.isEmpty {
                try rebaseNextSendCommandInCurrentTransaction(
                    accountID: accountID,
                    localID: localID,
                    after: expected.id,
                    confirmedRevisionDate: localizedServerSend.revisionDate
                )
            }
            let rowToCache = try mergeServerSendWithRemainingOutboxInCurrentTransaction(
                serverSend: localizedServerSend,
                localID: localID,
                accountID: accountID,
                remainingRows: remainingRows,
                clearedOpTypes: [expected.opType]
            )

            guard let generation = try persistLocalSendsInCurrentTransaction(
                [rowToCache],
                accountID: accountID,
                update: .mutation
            ) else {
                throw VaultStorageError.stepFailed("Failed to cache finalized Send mutation")
            }
            let derived = Self.deriveSendPublicationState(send: rowToCache, outboxRows: remainingRows)
            return SendLocalCommitReceipt(
                accountID: accountID,
                sendID: localID,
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
            guard let stored = rows.first(where: { $0.id == expected.id }) else {
                return nil
            }
            guard rows.first?.id == expected.id else {
                throw VaultStorageError.constraintViolation("Send delete command is not at chain head")
            }
            let superseded = stored.opType != .delete || stored.payloadJSON != expected.payloadJSON
            if superseded, try hasAttempt(commandID: expected.id) {
                throw VaultStorageError.constraintViolation("Claimed Send delete command changed")
            }
            guard stored.opType == .delete else {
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

            let merged = try mergeRemoteSendsPreservingPendingInCurrentTransaction(
                remoteSends,
                accountID: accountID,
                includeOmittedPending: true
            )
            guard let nextGeneration = try persistLocalSendsInCurrentTransaction(
                merged.sends,
                accountID: accountID,
                update: .completeListing
            ) else {
                throw VaultStorageError.stepFailed("Failed to persist reconciled Send listing")
            }
            return (merged.sends, merged.outboxBySendID, nextGeneration, reconciledReceipts.count)
        }
    }

    // MARK: - Private Transactional Helpers

    private func mergeRemoteSendsPreservingPendingInCurrentTransaction(
        _ remoteSends: [SendResponse],
        accountID: String,
        includeOmittedPending: Bool
    ) throws -> (sends: [SendResponse], outboxBySendID: [String: [OutboxRow]]) {
        let localizedRemoteSends = try localizeRemoteSendsInCurrentTransaction(
            remoteSends,
            accountID: accountID
        )
        let outboxBySendID = try sendOutboxRowsBySendIDInCurrentTransaction(accountID: accountID)
        let unconfirmedPayloads = Self.unconfirmedSendCreatePayloads(from: outboxBySendID)
        let localCached = outboxBySendID.isEmpty ? [] : try allCachedSendsInCurrentTransaction(accountID: accountID)
        let localByID = Dictionary(uniqueKeysWithValues: localCached.map { ($0.id, $0) })

        var mergedByID: [String: SendResponse] = [:]
        mergedByID.reserveCapacity(localizedRemoteSends.count + localCached.count)

        for remote in localizedRemoteSends {
            // Do not pre-cache an unbound remote Send that matches a still-ambiguous
            // `.unconfirmedCreate` as a remote-origin row, or `bindEntity` would reject
            // a subsequent unique match once the ambiguity clears.
            if !unconfirmedPayloads.isEmpty,
               localByID[remote.id] == nil,
               try resolveSendID(remote.id, accountID: accountID) == remote.id,
               unconfirmedPayloads.contains(where: { $0.matchesForCreateReconciliation(remote) }) {
                continue
            }
            if let pendingRows = outboxBySendID[remote.id],
               pendingRows.contains(where: { $0.opType == .update || $0.opType == .removePassword || $0.opType == .delete }),
               let local = localByID[remote.id] {
                mergedByID[remote.id] = Self.preserveOptimisticFields(
                    local: local,
                    server: remote,
                    clearPassword: Self.shouldClearPassword(after: pendingRows, initiallyCleared: false)
                )
            } else {
                mergedByID[remote.id] = remote
            }
        }

        if includeOmittedPending {
            for (localID, local) in localByID where outboxBySendID[localID] != nil {
                if mergedByID[localID] == nil {
                    mergedByID[localID] = local
                }
            }
        }

        let merged = mergedByID.values.sorted { $0.id < $1.id }
        return (merged, outboxBySendID)
    }

    private func resolveIncomingSendIDInCurrentTransaction(
        wireID: String,
        accountID: String
    ) throws -> String {
        guard !wireID.isEmpty else {
            throw VaultStorageError.constraintViolation("Empty remote Send identity")
        }
        let localID = try localSendID(wireID, accountID: accountID)
        if localID == wireID,
           try hasPendingCreate(accountID: accountID, kind: .send, localID: wireID) {
            throw VaultStorageError.constraintViolation("Ambiguous remote Send identity")
        }
        return localID
    }

    private static func unconfirmedSendCreatePayloads(
        from outboxBySendID: [String: [OutboxRow]]
    ) -> [OutboxSendPayload] {
        var payloads: [OutboxSendPayload] = []
        for rows in outboxBySendID.values {
            for row in rows where row.entityType == .send && row.opType == .create && row.issue == .unconfirmedCreate {
                if let payload = try? OutboxSendPayload.decode(from: row.payloadJSON) {
                    payloads.append(payload)
                }
            }
        }
        return payloads
    }

    private func localizeRemoteSendsInCurrentTransaction(
        _ sends: [SendResponse],
        accountID: String
    ) throws -> [SendResponse] {
        var localized: [SendResponse] = []
        localized.reserveCapacity(sends.count)
        var seenWireIDs = Set<String>()
        seenWireIDs.reserveCapacity(sends.count)
        var seenLocalIDs = Set<String>()
        seenLocalIDs.reserveCapacity(sends.count)
        for send in sends {
            guard seenWireIDs.insert(send.id).inserted else {
                throw VaultStorageError.constraintViolation("Duplicate remote Send identity")
            }
            let localID = try resolveIncomingSendIDInCurrentTransaction(
                wireID: send.id,
                accountID: accountID
            )
            guard seenLocalIDs.insert(localID).inserted else {
                throw VaultStorageError.constraintViolation("Ambiguous remote Send identity")
            }
            localized.append(Self.withID(localID, send: send))
        }
        return localized
    }

    private func reconcileUnconfirmedSendCreatesInCurrentTransaction(
        remoteSends: [SendResponse],
        accountID: String
    ) throws -> [SendLocalCommitReceipt] {
        let allSendOutbox = try sendOutboxRowsBySendIDInCurrentTransaction(accountID: accountID)
            .values
            .flatMap { $0 }
            .sorted { $0.id < $1.id }
        let hasUnconfirmedCreates = allSendOutbox.contains {
            $0.entityType == .send && $0.opType == .create && $0.issue == .unconfirmedCreate
        }
        guard hasUnconfirmedCreates else { return [] }

        let pendingSendIDs = Set(allSendOutbox.map(\.entityID))
        var seenWireIDs = Set<String>()
        seenWireIDs.reserveCapacity(remoteSends.count)
        var candidateRemoteSends: [SendResponse] = []
        candidateRemoteSends.reserveCapacity(remoteSends.count)
        for remote in remoteSends {
            guard !remote.id.isEmpty else {
                throw VaultStorageError.constraintViolation("Empty remote Send identity")
            }
            guard seenWireIDs.insert(remote.id).inserted else {
                throw VaultStorageError.constraintViolation("Duplicate remote Send identity")
            }
            let mappedLocalID = try localSendID(remote.id, accountID: accountID)
            // Exclude Sends already bound to another local ID, carrying pending outbox rows,
            // or already established as local cached remote-origin rows.
            if mappedLocalID != remote.id || pendingSendIDs.contains(mappedLocalID) {
                continue
            }
            if try cachedSendInCurrentTransaction(id: remote.id, accountID: accountID) != nil {
                continue
            }
            candidateRemoteSends.append(remote)
        }

        let matches = Self.computeUniqueUnconfirmedSendCreateReconciliations(
            outbox: allSendOutbox,
            remoteSends: candidateRemoteSends
        )
        var receipts: [SendLocalCommitReceipt] = []
        receipts.reserveCapacity(matches.count)
        for match in matches {
            // Never steal a live in-flight POST attempt; its owner will finalize when the reply returns.
            if try hasActiveAttempt(commandID: match.expectedOutboxRow.id) {
                continue
            }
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
        guard existingRows.first?.id == expected.id else {
            throw VaultStorageError.constraintViolation("Send create command is not at chain head")
        }

        let supersededInPlace = storedCreate.opType != .create || storedCreate.payloadJSON != expected.payloadJSON
        if supersededInPlace, try hasAttempt(commandID: expected.id) {
            throw VaultStorageError.constraintViolation("Claimed Send create command changed")
        }
        guard storedCreate.opType == .create else {
            return nil
        }

        // Bind permanent localID <-> serverID before persisting the confirmed Send.
        // `bindEntity` enforces strict 1:1 mappings and rejects cross-namespace collisions
        // (including an already-cached or outbox-referenced remote ID).
        try bindEntity(
            accountID: accountID,
            kind: .send,
            localID: localID,
            remoteID: serverID
        )

        let localizedServerSend = Self.withID(localID, send: serverSend)
        let trailingRows = existingRows.filter { $0.id != expected.id }

        let rowToPersist: SendResponse
        if (!trailingRows.isEmpty || supersededInPlace),
           let local = try cachedSendInCurrentTransaction(id: localID, accountID: accountID) {
            rowToPersist = Self.preserveOptimisticFields(
                local: local,
                server: localizedServerSend,
                clearPassword: Self.shouldClearPassword(after: trailingRows, initiallyCleared: false)
            )
        } else {
            rowToPersist = localizedServerSend
        }

        guard let generation = try persistLocalSendsInCurrentTransaction(
            [rowToPersist],
            accountID: accountID,
            update: .mutation
        ) else {
            throw VaultStorageError.stepFailed("Failed to cache confirmed Send")
        }

        if supersededInPlace {
            let convertStmt = try prepareWrite("""
            UPDATE outbox
            SET op_type = 'update', issue = NULL
            WHERE id = ?1 AND account_id = ?2;
            """)
            try convertStmt.bind(expected.id, at: 1)
            try convertStmt.bind(accountID, at: 2)
            try convertStmt.stepDone()
        } else {
            try deleteOutboxInCurrentTransaction(id: expected.id, accountID: accountID)
        }

        if !trailingRows.isEmpty {
            try rebaseNextSendCommandInCurrentTransaction(
                accountID: accountID,
                localID: localID,
                after: expected.id,
                confirmedRevisionDate: localizedServerSend.revisionDate
            )
        }

        let remainingRows = try outboxRowsForEntity(
            accountID: accountID,
            entityType: .send,
            entityID: localID
        )
        let derived = Self.deriveSendPublicationState(send: rowToPersist, outboxRows: remainingRows)
        return SendLocalCommitReceipt(
            accountID: accountID,
            sendID: localID,
            cacheGeneration: generation,
            outboxRowID: remainingRows.first?.id,
            publicationState: derived.state,
            pendingIssue: derived.issue
        )
    }

    private func rebaseNextSendCommandInCurrentTransaction(
        accountID: String,
        localID: String,
        after commandID: Int64,
        confirmedRevisionDate: Date
    ) throws {
        let stmt = try prepareWrite("""
        UPDATE outbox
        SET last_known_revision_date = ?1
        WHERE account_id = ?2
          AND entity_type = 'send'
          AND entity_id = ?3
          AND id = (SELECT min(id) FROM outbox WHERE account_id = ?2
                    AND entity_type = 'send' AND entity_id = ?3 AND id > ?4)
          AND NOT EXISTS (SELECT 1 FROM command_attempt WHERE command_id = outbox.id);
        """)
        try stmt.bind(BitwardenJSON.formatISO8601Date(confirmedRevisionDate), at: 1)
        try stmt.bind(accountID, at: 2)
        try stmt.bind(localID, at: 3)
        try stmt.bind(commandID, at: 4)
        try stmt.stepDone()
    }

    private func mergeServerSendWithRemainingOutboxInCurrentTransaction(
        serverSend: SendResponse,
        localID: String,
        accountID: String,
        remainingRows: [OutboxRow],
        clearedOpTypes: Set<OutboxOpType>
    ) throws -> SendResponse {
        let clearPassword = Self.shouldClearPassword(
            after: remainingRows,
            initiallyCleared: clearedOpTypes.contains(.removePassword)
        )
        if remainingRows.contains(where: { $0.opType == .update || $0.opType == .delete }),
           let local = try cachedSendInCurrentTransaction(id: localID, accountID: accountID) {
            return Self.preserveOptimisticFields(
                local: local,
                server: serverSend,
                clearPassword: clearPassword
            )
        }
        if clearPassword {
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

    /// Evaluates the net password-removal effect of `rows` in FIFO order:
    /// `.removePassword` clears the password, while a subsequent `.update` carrying
    /// a non-nil `request.password` sets a new password and overrides earlier removals.
    private static func shouldClearPassword(
        after rows: [OutboxRow],
        initiallyCleared: Bool
    ) -> Bool {
        var cleared = initiallyCleared
        for row in rows {
            switch row.opType {
            case .removePassword:
                cleared = true
            case .update:
                if let payload = try? OutboxSendPayload.decode(from: row.payloadJSON),
                   let pw = payload.request.password,
                   !pw.isEmpty {
                    cleared = false
                }
            default:
                break
            }
        }
        return cleared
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

    private static func withID(_ id: String, send: SendResponse) -> SendResponse {
        guard send.id != id else { return send }
        return SendResponse(
            id: id,
            accessId: send.accessId,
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
            id: local.id,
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
