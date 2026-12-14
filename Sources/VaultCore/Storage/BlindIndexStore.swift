import Foundation
import VaultPrimitives

extension VaultDatabase {
    private static let blindTokenChunkSize = 500

    /// Atomically replaces all blind-index tokens associated with `(accountID, cipherID)`.
    public func replaceBlindIndexes(
        accountID: String,
        cipherID: String,
        entries: [BlindIndexEntry]
    ) throws {
        try transaction {
            try replaceBlindIndexesInCurrentTransaction(
                accountID: accountID,
                cipherID: cipherID,
                entries: entries
            )
        }
    }

    func replaceBlindIndexesInCurrentTransaction(
        accountID: String,
        cipherID: String,
        entries: [BlindIndexEntry]
    ) throws {
        let deleteStmt = try prepareWrite("""
        DELETE FROM cipher_blind_index
        WHERE account_id = ?1 AND cipher_id = ?2;
        """)
        try deleteStmt.bind(accountID, at: 1)
        try deleteStmt.bind(cipherID, at: 2)
        try deleteStmt.stepDone()

        guard !entries.isEmpty else { return }

        let insertStmt = try prepareWrite("""
        INSERT OR IGNORE INTO cipher_blind_index (account_id, cipher_id, scope, token_hash)
        VALUES (?1, ?2, ?3, ?4);
        """)
        for entry in Set(entries) {
            try insertStmt.bind(accountID, at: 1)
            try insertStmt.bind(cipherID, at: 2)
            try insertStmt.bind(entry.scope.rawValue, at: 3)
            try insertStmt.bind(entry.tokenHash, at: 4)
            try insertStmt.stepDone()
            try insertStmt.reset()
        }
    }

    /// Indexed lookup returning distinct cipher IDs matching any of `tokenHashes` under `scope`.
    /// Executes via covering index `idx_blind_lookup(account_id, scope, token_hash)`.
    public func cipherIDsMatchingBlindTokens(
        accountID: String,
        scope: BlindIndexScope,
        tokenHashes: [Data]
    ) throws -> [String] {
        let uniqueTokens = deduplicatedTokens(tokenHashes)
        guard !uniqueTokens.isEmpty else { return [] }

        var matched = Set<String>()
        var offset = 0
        while offset < uniqueTokens.count {
            let end = min(offset + Self.blindTokenChunkSize, uniqueTokens.count)
            let chunk = uniqueTokens[offset..<end]
            let placeholders = (0..<chunk.count).map { "?\($0 + 3)" }.joined(separator: ",")
            let sql = """
            SELECT DISTINCT cipher_id
            FROM cipher_blind_index
            WHERE account_id = ?1 AND scope = ?2 AND token_hash IN (\(placeholders));
            """
            let stmt = try prepare(sql)
            try stmt.bind(accountID, at: 1)
            try stmt.bind(scope.rawValue, at: 2)
            for (idx, token) in chunk.enumerated() {
                try stmt.bind(token, at: Int32(idx + 3))
            }
            while try stmt.step() == .row {
                if let cipherID = stmt.text(at: 0) {
                    matched.insert(cipherID)
                }
            }
            offset = end
        }
        return matched.sorted()
    }

    /// Indexed lookup returning ciphers matching any of `tokenHashes` under `scope`.
    /// Drives lookup from `idx_blind_lookup` before joining `cipher` by primary key `(account_id, id)`.
    public func ciphersMatchingBlindTokens(
        accountID: String,
        scope: BlindIndexScope,
        tokenHashes: [Data],
        scopeFilter: VaultScope = .active
    ) throws -> [CipherRow] {
        let uniqueTokens = deduplicatedTokens(tokenHashes)
        guard !uniqueTokens.isEmpty else { return [] }

        let visibilityPredicate = Self.scopePredicate(for: scopeFilter, tableAlias: "c")

        if uniqueTokens.count <= Self.blindTokenChunkSize {
            let placeholders = (0..<uniqueTokens.count).map { "?\($0 + 3)" }.joined(separator: ",")
            let sql = """
            SELECT DISTINCT
                c.id, c.account_id, c.type, c.folder_id, c.organization_id, c.favorite,
                c.reprompt, c.edit, c.view_password, c.revision_date, c.creation_date,
                c.deleted_date, c.archived_date, c.enc_name, c.enc_notes, c.enc_blob,
                c.enc_cipher_key
            FROM cipher_blind_index AS b
            CROSS JOIN cipher AS c ON c.account_id = b.account_id AND c.id = b.cipher_id
            WHERE b.account_id = ?1 AND b.scope = ?2 AND b.token_hash IN (\(placeholders))
              AND \(visibilityPredicate)
            ORDER BY revision_order(c.revision_date) DESC, c.id ASC;
            """
            let stmt = try prepare(sql)
            try stmt.bind(accountID, at: 1)
            try stmt.bind(scope.rawValue, at: 2)
            for (idx, token) in uniqueTokens.enumerated() {
                try stmt.bind(token, at: Int32(idx + 3))
            }
            return try collectCipherRows(from: stmt)
        }

        // Chunked path when caller supplies more than 500 blind tokens.
        var rowsByID: [String: CipherRow] = [:]
        var offset = 0
        while offset < uniqueTokens.count {
            let end = min(offset + Self.blindTokenChunkSize, uniqueTokens.count)
            let chunk = Array(uniqueTokens[offset..<end])
            let chunkRows = try ciphersMatchingBlindTokens(
                accountID: accountID,
                scope: scope,
                tokenHashes: chunk,
                scopeFilter: scopeFilter
            )
            for row in chunkRows {
                rowsByID[row.id] = row
            }
            offset = end
        }
        return rowsByID.values.sorted { lhs, rhs in
            let left = RevisionTimestamp.orderingKey(lhs.revisionDate)
            let right = RevisionTimestamp.orderingKey(rhs.revisionDate)
            if left != right { return left > right }
            return lhs.id < rhs.id
        }
    }

    /// Returns all blind-index entries for active ciphers belonging to `accountID`
    /// so Core can compile an immutable AutoFill snapshot in a single read pass.
    public func allActiveBlindIndexes(
        accountID: String
    ) throws -> [(cipherID: String, scope: BlindIndexScope, tokenHash: Data)] {
        let sql = """
        SELECT b.cipher_id, b.scope, b.token_hash
        FROM cipher_blind_index AS b
        INNER JOIN cipher AS c
            ON c.account_id = b.account_id AND c.id = b.cipher_id
        WHERE b.account_id = ?1
          AND c.deleted_date IS NULL
          AND c.archived_date IS NULL;
        """
        let stmt = try prepare(sql)
        try stmt.bind(accountID, at: 1)
        var results: [(cipherID: String, scope: BlindIndexScope, tokenHash: Data)] = []
        while try stmt.step() == .row {
            guard let cipherID = stmt.text(at: 0),
                  let rawScope = stmt.text(at: 1),
                  let scope = BlindIndexScope(rawValue: rawScope),
                  let tokenHash = stmt.data(at: 2),
                  tokenHash.count == 16 else {
                continue
            }
            results.append((cipherID: cipherID, scope: scope, tokenHash: tokenHash))
        }
        return results
    }

    /// Returns all blind-index entries belonging to a single `(accountID, cipherID)` for O(1)
    /// incremental `.ovdel v3` snapshot delta publishing.
    public func blindIndexes(
        accountID: String,
        cipherID: String
    ) throws -> [(cipherID: String, scope: BlindIndexScope, tokenHash: Data)] {
        let sql = """
        SELECT scope, token_hash
        FROM cipher_blind_index
        WHERE account_id = ?1 AND cipher_id = ?2;
        """
        let stmt = try prepare(sql)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(cipherID, at: 2)
        var results: [(cipherID: String, scope: BlindIndexScope, tokenHash: Data)] = []
        while try stmt.step() == .row {
            guard let rawScope = stmt.text(at: 0),
                  let scope = BlindIndexScope(rawValue: rawScope),
                  let tokenHash = stmt.data(at: 1),
                  tokenHash.count == 16 else {
                continue
            }
            results.append((cipherID: cipherID, scope: scope, tokenHash: tokenHash))
        }
        return results
    }

    private func deduplicatedTokens(_ tokens: [Data]) -> [Data] {
        var seen = Set<Data>()
        var result: [Data] = []
        result.reserveCapacity(tokens.count)
        for token in tokens where seen.insert(token).inserted {
            result.append(token)
        }
        return result
    }
}
