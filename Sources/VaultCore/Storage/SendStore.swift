import Foundation
import VaultPrimitives

/// Read-only encrypted Send cache backed by SQLCipher (`send` + `send_cache_state`).
/// Text Sends are online-only; file Sends use `FileUploadRecovery` for staged binary uploads.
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
            let clear = try prepareWrite("DELETE FROM send WHERE account_id = ?1;")
            try clear.bind(accountID, at: 1)
            try clear.stepDone()
        }

        let encoder = BitwardenJSON.encoder(sortedKeys: true)
        let insert = try prepareWrite("""
        INSERT INTO send (id, account_id, enc_blob)
        VALUES (?1, ?2, ?3)
        ON CONFLICT(account_id, id) DO UPDATE SET
            enc_blob = excluded.enc_blob;
        """)
        for send in sends {
            let localID = try localSendID(send.id, accountID: accountID)
            let localized = send.id == localID ? send : SendResponse(
                id: localID,
                accessId: send.accessId,
                type: send.type,
                key: send.key,
                name: send.name,
                notes: send.notes,
                text: send.text,
                file: send.file,
                password: send.password,
                maxAccessCount: send.maxAccessCount,
                accessCount: send.accessCount,
                disabled: send.disabled,
                hideEmail: send.hideEmail,
                revision: send.revision,
                expirationDate: send.expirationDate,
                deletionDate: send.deletionDate
            )
            let blob = String(decoding: try encoder.encode(localized), as: UTF8.self)
            try insert.bind(localized.id, at: 1)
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

    /// Returns a single cached `SendResponse` for `(id, accountID)`, if present.
    public func cachedSend(id: String, accountID: String) throws -> SendResponse? {
        let stmt = try prepare("SELECT enc_blob FROM send WHERE id = ?1 AND account_id = ?2 LIMIT 1;")
        try stmt.bind(id, at: 1)
        try stmt.bind(accountID, at: 2)
        guard try stmt.step() == .row, let blob = stmt.text(at: 0) else { return nil }
        return try BitwardenJSON.decoder().decode(SendResponse.self, from: Data(blob.utf8))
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

    /// Clears all cached Sends for `accountID`, marks the cache incomplete, and advances generation.
    public func clearSendCache(accountID: String) throws {
        try transaction {
            let stmt = try prepareWrite("DELETE FROM send WHERE account_id = ?1;")
            try stmt.bind(accountID, at: 1)
            try stmt.stepDone()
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
}
