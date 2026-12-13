import Foundation
import SQLCipher
import VaultPrimitives

/// Shared deterministic text-folding helper for search indexing and short-token matching.
public enum SearchTextFolding {
    private static let posixLocale = Locale(identifier: "en_US_POSIX")

    /// Folds `value` case- and diacritic-insensitively using a stable locale.
    public static func fold(_ value: String) -> String {
        value.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: posixLocale)
    }
}

/// Encrypted-at-rest full-field search document persisted into `cipher_fts` and `cipher_search_meta`.
///
/// Only strictly allowlisted non-secret fields may populate this struct; passwords, TOTP seeds,
/// CVVs, full card numbers, SSNs, passport/license numbers, private keys, hidden custom fields,
/// password history, and `reprompt != 0` notes/fields MUST NEVER be included.
public struct CipherSearchIndexEntry: Sendable, Equatable {
    public let cipherID: String
    public let contentHash: Data
    public let name: String
    public let subtitle: String
    public let uris: String
    public let folder: String
    public let fields: String
    public let notes: String
    public let nameFolded: String
    public let subtitleFolded: String
    public let domainsFolded: String

    public init(
        cipherID: String,
        contentHash: Data,
        name: String,
        subtitle: String = "",
        uris: String = "",
        folder: String = "",
        fields: String = "",
        notes: String = "",
        nameFolded: String? = nil,
        subtitleFolded: String? = nil,
        domainsFolded: String = ""
    ) {
        self.cipherID = cipherID
        self.contentHash = contentHash
        self.name = name
        self.subtitle = subtitle
        self.uris = uris
        self.folder = folder
        self.fields = fields
        self.notes = notes
        self.nameFolded = nameFolded ?? SearchTextFolding.fold(name)
        self.subtitleFolded = subtitleFolded ?? SearchTextFolding.fold(subtitle)
        self.domainsFolded = domainsFolded
    }
}

extension VaultDatabase {
    // MARK: - Search Index Persistence

    /// Returns all persisted `(cipherID -> contentHash)` pairs from `cipher_search_meta` for `accountID`.
    public func searchIndexContentHashes(accountID: String) throws -> [String: Data] {
        let stmt = try prepare("""
        SELECT cipher_id, content_hash
        FROM cipher_search_meta
        WHERE account_id = ?1;
        """)
        try stmt.bind(accountID, at: 1)
        var hashes: [String: Data] = [:]
        while try stmt.step() == .row {
            if let cipherID = stmt.text(at: 0), let hash = stmt.data(at: 1) {
                hashes[cipherID] = hash
            }
        }
        return hashes
    }

    /// Atomically upserts `entries` and removes `removingCipherIDs` from both `cipher_fts` and
    /// `cipher_search_meta` in a single transaction, synchronizing `rowid` across both tables for
    /// O(1) incremental updates and deletes.
    public func upsertSearchIndexEntries(
        accountID: String,
        entries: [CipherSearchIndexEntry],
        removingCipherIDs: [String] = []
    ) throws {
        _ = try requireOpenHandle()
        try requireReadWrite()
        guard !entries.isEmpty || !removingCipherIDs.isEmpty else { return }

        try transaction {
            let lookupRowID = try prepare("""
            SELECT rowid
            FROM cipher_search_meta
            WHERE account_id = ?1 AND cipher_id = ?2
            LIMIT 1;
            """)
            let deleteFTSByRowID = try prepareWrite("""
            DELETE FROM cipher_fts WHERE rowid = ?1;
            """)
            let deleteMetaByRowID = try prepareWrite("""
            DELETE FROM cipher_search_meta WHERE rowid = ?1;
            """)

            if !removingCipherIDs.isEmpty {
                for cipherID in removingCipherIDs {
                    try lookupRowID.bind(accountID, at: 1)
                    try lookupRowID.bind(cipherID, at: 2)
                    let existingRowID: Int64?
                    if try lookupRowID.step() == .row {
                        existingRowID = lookupRowID.int64(at: 0)
                    } else {
                        existingRowID = nil
                    }
                    try lookupRowID.reset()

                    if let existingRowID {
                        try deleteFTSByRowID.bind(existingRowID, at: 1)
                        try deleteFTSByRowID.stepDone()
                        try deleteFTSByRowID.reset()

                        try deleteMetaByRowID.bind(existingRowID, at: 1)
                        try deleteMetaByRowID.stepDone()
                        try deleteMetaByRowID.reset()
                    }
                }
            }

            guard !entries.isEmpty else { return }

            let upsertMeta = try prepareWrite("""
            INSERT INTO cipher_search_meta (
                account_id, cipher_id, content_hash, name_folded, subtitle_folded, domains_folded
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(account_id, cipher_id) DO UPDATE SET
                content_hash = excluded.content_hash,
                name_folded = excluded.name_folded,
                subtitle_folded = excluded.subtitle_folded,
                domains_folded = excluded.domains_folded
            RETURNING rowid;
            """)
            let insertFTS = try prepareWrite("""
            INSERT INTO cipher_fts (
                rowid, account_id, cipher_id, name, subtitle, uris, folder, fields, notes
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);
            """)

            for entry in entries {
                try lookupRowID.bind(accountID, at: 1)
                try lookupRowID.bind(entry.cipherID, at: 2)
                let existingRowID: Int64?
                if try lookupRowID.step() == .row {
                    existingRowID = lookupRowID.int64(at: 0)
                } else {
                    existingRowID = nil
                }
                try lookupRowID.reset()

                if let existingRowID {
                    try deleteFTSByRowID.bind(existingRowID, at: 1)
                    try deleteFTSByRowID.stepDone()
                    try deleteFTSByRowID.reset()
                }

                try upsertMeta.bind(accountID, at: 1)
                try upsertMeta.bind(entry.cipherID, at: 2)
                try upsertMeta.bind(entry.contentHash, at: 3)
                try upsertMeta.bind(entry.nameFolded, at: 4)
                try upsertMeta.bind(entry.subtitleFolded, at: 5)
                try upsertMeta.bind(entry.domainsFolded, at: 6)

                guard try upsertMeta.step() == .row, let metaRowID = upsertMeta.int64(at: 0) else {
                    try upsertMeta.reset()
                    throw VaultStorageError.stepFailed("Failed to obtain rowid for cipher_search_meta")
                }
                _ = try upsertMeta.step()
                try upsertMeta.reset()

                if existingRowID == nil {
                    // Defensive guard in case a stale unlinked FTS row occupied the reused rowid.
                    try deleteFTSByRowID.bind(metaRowID, at: 1)
                    try deleteFTSByRowID.stepDone()
                    try deleteFTSByRowID.reset()
                }

                try insertFTS.bind(metaRowID, at: 1)
                try insertFTS.bind(accountID, at: 2)
                try insertFTS.bind(entry.cipherID, at: 3)
                try insertFTS.bind(entry.name, at: 4)
                try insertFTS.bind(entry.subtitle, at: 5)
                try insertFTS.bind(entry.uris, at: 6)
                try insertFTS.bind(entry.folder, at: 7)
                try insertFTS.bind(entry.fields, at: 8)
                try insertFTS.bind(entry.notes, at: 9)
                try insertFTS.stepDone()
                try insertFTS.reset()
            }
        }
    }

    /// Wipes all `cipher_fts` and `cipher_search_meta` rows for `accountID` inside a single
    /// atomic transaction under `PRAGMA secure_delete = ON`.
    public func clearSearchIndex(accountID: String) throws {
        try transaction {
            let deleteFTSByMeta = try prepareWrite("""
            DELETE FROM cipher_fts
            WHERE rowid IN (
                SELECT rowid FROM cipher_search_meta WHERE account_id = ?1
            );
            """)
            try deleteFTSByMeta.bind(accountID, at: 1)
            try deleteFTSByMeta.stepDone()

            let deleteFTSResidual = try prepareWrite("""
            DELETE FROM cipher_fts WHERE account_id = ?1;
            """)
            try deleteFTSResidual.bind(accountID, at: 1)
            try deleteFTSResidual.stepDone()

            let deleteMeta = try prepareWrite("""
            DELETE FROM cipher_search_meta WHERE account_id = ?1;
            """)
            try deleteMeta.bind(accountID, at: 1)
            try deleteMeta.stepDone()
        }
    }

    // MARK: - Concurrent WAL Full-Field Search

    /// Searches indexed ciphers for `accountID` using FTS5 trigram BM25 ranking (when all query
    /// tokens have length >= 3) or folded `cipher_search_meta` fallback (when any token has
    /// length 1–2). Executes on the concurrent WAL read-connection pool when available so searches
    /// never block behind writer transactions.
    nonisolated public func searchCipherIDs(
        accountID: String,
        query: String,
        scope: VaultScope,
        typeFilter: CipherType?,
        folderID: String?,
        unfiledOnly: Bool = false,
        collectionID: String? = nil,
        limit: Int = 200
    ) async throws -> [String] {
        let boundedLimit = min(max(limit, 0), 1_000)
        guard boundedLimit > 0 else { return [] }

        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let rawTokens = trimmed
            .split(whereSeparator: \.isWhitespace)
            .map { String($0).replacingOccurrences(of: "\0", with: "") }
            .filter { !$0.isEmpty }
        guard !rawTokens.isEmpty else { return [] }

        let foldedTokens = rawTokens
            .map(SearchTextFolding.fold)
            .filter { !$0.isEmpty }
        guard !foldedTokens.isEmpty else { return [] }

        let canUseFTS5Trigram = rawTokens.count == foldedTokens.count
            && zip(rawTokens, foldedTokens).allSatisfy { raw, folded in
                raw.count >= 3 && folded.count >= 3 && folded.unicodeScalars.count >= 3
            }

        let foldedFullQuery = SearchTextFolding.fold(trimmed)

        return try await withReadConnection { _, stmtCache in
            if canUseFTS5Trigram {
                return try Self.executeFTS5TrigramSearch(
                    statementCache: stmtCache,
                    accountID: accountID,
                    rawTokens: rawTokens,
                    scope: scope,
                    typeFilter: typeFilter,
                    folderID: folderID,
                    unfiledOnly: unfiledOnly,
                    collectionID: collectionID,
                    limit: boundedLimit
                )
            } else {
                return try Self.executeShortTokenMetaSearch(
                    statementCache: stmtCache,
                    accountID: accountID,
                    foldedTokens: foldedTokens,
                    foldedFullQuery: foldedFullQuery,
                    scope: scope,
                    typeFilter: typeFilter,
                    folderID: folderID,
                    unfiledOnly: unfiledOnly,
                    collectionID: collectionID,
                    limit: boundedLimit
                )
            }
        }
    }

    // MARK: - Private Search Executors

    private enum BindValue {
        case text(String)
        case int(Int)
    }

    private nonisolated static func appendCipherFilterPredicates(
        to clauses: inout [String],
        bindings: inout [BindValue],
        scope: VaultScope,
        typeFilter: CipherType?,
        folderID: String?,
        unfiledOnly: Bool,
        collectionID: String?
    ) {
        clauses.append(scopePredicate(for: scope, tableAlias: "c"))

        if let typeFilter {
            clauses.append("c.type = ?")
            bindings.append(.int(typeFilter.rawValue))
        }

        if let folderID {
            clauses.append("c.folder_id = ?")
            bindings.append(.text(folderID))
        } else if unfiledOnly {
            clauses.append("(c.folder_id IS NULL OR c.folder_id = '')")
        }

        if let collectionID {
            clauses.append("""
            c.enc_blob IS NOT NULL
            AND json_valid(c.enc_blob)
            AND json_type(c.enc_blob, '$.collectionIds') = 'array'
            AND EXISTS (
                SELECT 1
                FROM json_each(c.enc_blob, '$.collectionIds')
                WHERE value = ?
            )
            """)
            bindings.append(.text(collectionID))
        }
    }

    private nonisolated static func bindValues(
        _ values: [BindValue],
        to stmt: SQLiteStatement
    ) throws {
        for (offset, value) in values.enumerated() {
            let index = Int32(offset + 1)
            switch value {
            case .text(let string):
                try stmt.bind(string, at: index)
            case .int(let intValue):
                try stmt.bind(intValue, at: index)
            }
        }
    }

    private nonisolated static func buildSafeFTS5Query(tokens: [String]) -> String {
        tokens.map { token in
            let escaped = token.replacingOccurrences(of: "\"", with: "\"\"")
            return "\"\(escaped)\""
        }.joined(separator: " AND ")
    }

    private nonisolated static func executeFTS5TrigramSearch(
        statementCache: SQLiteStatementCache,
        accountID: String,
        rawTokens: [String],
        scope: VaultScope,
        typeFilter: CipherType?,
        folderID: String?,
        unfiledOnly: Bool,
        collectionID: String?,
        limit: Int
    ) throws -> [String] {
        let ftsQuery = buildSafeFTS5Query(tokens: rawTokens)

        var clauses: [String] = [
            "cipher_fts.account_id = ?",
            "cipher_fts MATCH ?",
        ]
        var bindings: [BindValue] = [
            .text(accountID),
            .text(ftsQuery),
        ]

        appendCipherFilterPredicates(
            to: &clauses,
            bindings: &bindings,
            scope: scope,
            typeFilter: typeFilter,
            folderID: folderID,
            unfiledOnly: unfiledOnly,
            collectionID: collectionID
        )
        bindings.append(.int(limit))

        let sql = """
        SELECT cipher_fts.cipher_id
        FROM cipher_fts
        JOIN cipher AS c
          ON c.account_id = cipher_fts.account_id AND c.id = cipher_fts.cipher_id
        WHERE \(clauses.joined(separator: " AND "))
        ORDER BY (bm25(cipher_fts, 0.0, 0.0, 10.0, 6.0, 5.0, 3.0, 2.0, 1.0)
                  - (CASE WHEN c.favorite != 0 THEN 2.0 ELSE 0.0 END)) ASC,
                 c.id ASC
        LIMIT ?;
        """

        let stmt = try statementCache.statement(for: sql)
        try bindValues(bindings, to: stmt)

        var ids: [String] = []
        while try stmt.step() == .row {
            if let id = stmt.text(at: 0) {
                ids.append(id)
            }
        }
        return ids
    }

    private nonisolated static func executeShortTokenMetaSearch(
        statementCache: SQLiteStatementCache,
        accountID: String,
        foldedTokens: [String],
        foldedFullQuery: String,
        scope: VaultScope,
        typeFilter: CipherType?,
        folderID: String?,
        unfiledOnly: Bool,
        collectionID: String?,
        limit: Int
    ) throws -> [String] {
        var clauses: [String] = [
            "m.account_id = ?",
        ]
        var bindings: [BindValue] = [
            .text(accountID),
        ]

        appendCipherFilterPredicates(
            to: &clauses,
            bindings: &bindings,
            scope: scope,
            typeFilter: typeFilter,
            folderID: folderID,
            unfiledOnly: unfiledOnly,
            collectionID: collectionID
        )

        for token in foldedTokens {
            clauses.append("(instr(m.name_folded, ?) > 0 OR instr(m.subtitle_folded, ?) > 0 OR instr(m.domains_folded, ?) > 0)")
            bindings.append(.text(token))
            bindings.append(.text(token))
            bindings.append(.text(token))
        }

        let sql = """
        SELECT m.cipher_id, m.name_folded, m.subtitle_folded, m.domains_folded, c.favorite
        FROM cipher_search_meta AS m
        JOIN cipher AS c
          ON c.account_id = m.account_id AND c.id = m.cipher_id
        WHERE \(clauses.joined(separator: " AND "));
        """

        let stmt = try statementCache.statement(for: sql)
        try bindValues(bindings, to: stmt)

        var scored: [(id: String, nameFolded: String, rank: Int)] = []
        while try stmt.step() == .row {
            guard let cipherID = stmt.text(at: 0) else { continue }
            let nameFolded = stmt.text(at: 1) ?? ""
            let subtitleFolded = stmt.text(at: 2) ?? ""
            let domainsFolded = stmt.text(at: 3) ?? ""
            let favorite = stmt.bool(at: 4) ?? false

            var rank = 0
            if nameFolded == foldedFullQuery {
                rank += 100
            } else if nameFolded.hasPrefix(foldedFullQuery) {
                rank += 60
            } else if nameFolded.contains(foldedFullQuery) {
                rank += 40
            } else if foldedTokens.allSatisfy({ nameFolded.contains($0) }) {
                rank += 30
            }

            let domainParts = domainsFolded.split(separator: " ").map(String.init)
            if domainParts.contains(where: { $0 == foldedFullQuery }) {
                rank += 35
            } else if domainParts.contains(where: { $0.hasPrefix(foldedFullQuery) }) {
                rank += 25
            } else if domainsFolded.contains(foldedFullQuery) {
                rank += 15
            }

            if subtitleFolded == foldedFullQuery {
                rank += 25
            } else if subtitleFolded.hasPrefix(foldedFullQuery) {
                rank += 18
            } else if subtitleFolded.contains(foldedFullQuery) {
                rank += 12
            }

            if favorite {
                rank += 5
            }

            scored.append((cipherID, nameFolded, rank))
        }

        scored.sort { lhs, rhs in
            if lhs.rank != rhs.rank {
                return lhs.rank > rhs.rank
            }
            if lhs.nameFolded != rhs.nameFolded {
                return lhs.nameFolded < rhs.nameFolded
            }
            return lhs.id < rhs.id
        }

        return Array(scored.prefix(limit).map(\.id))
    }
}
