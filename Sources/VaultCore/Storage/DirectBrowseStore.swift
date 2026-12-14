import Foundation
import VaultCoreAPI
import VaultPrimitives

/// A bounded read of authoritative encrypted rows. Direct pages never query the
/// derived index or scan/decrypt item names to approximate text search.
struct DirectBrowsePage: Sendable {
    let rows: [CipherRow]
    let revision: UInt64
    let total: Int
    let cursor: SummaryPageCursor?
    let restarted: Bool
}

struct DirectOverviewCounts: Sendable {
    var active = 0
    var pinned = 0
    var codes = 0
    var unfiled = 0
    var archived = 0
    var trashed = 0
    var byType: [CipherType: Int] = [:]
    var byFolder: [String: Int] = [:]
}

extension VaultDatabase {
    // Only inspect presence of encrypted metadata, never the contents of a seed.
    private static let hasCode = """
        type = \(CipherType.login.rawValue) AND CASE WHEN json_valid(enc_blob)
        THEN json_type(enc_blob, '$.login.totp') = 'text' ELSE 0 END
        """

    func overviewPendingCounts(accountID: String) throws -> (pending: Int, issues: Int) {
        let stmt = try prepare("SELECT count(*), count(issue) FROM outbox WHERE account_id = ?;")
        try stmt.bind(accountID, at: 1)
        guard try stmt.step() == .row else { throw VaultStorageError.notFound }
        return (stmt.int(at: 0) ?? 0, stmt.int(at: 1) ?? 0)
    }

    func directPendingFlags(accountID: String, ids: [String]) throws -> (ids: Set<String>, issues: [String: OutboxIssue]) {
        let stmt = try prepare("""
            SELECT entity_id, issue FROM outbox WHERE account_id = ? AND entity_type = 'cipher'
            AND entity_id IN (SELECT value FROM json_each(?)) ORDER BY id;
            """)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(String(decoding: JSONEncoder().encode(ids), as: UTF8.self), at: 2)
        var pending: Set<String> = []
        var issues: [String: OutboxIssue] = [:]
        while try stmt.step() == .row {
            guard let id = stmt.text(at: 0) else { throw VaultStorageError.notFound }
            pending.insert(id)
            if let raw = stmt.text(at: 1) { issues[id] = OutboxIssue(rawValue: raw) }
        }
        return (pending, issues)
    }

    func directOverviewCounts(accountID: String) throws -> DirectOverviewCounts {
        let stmt = try prepare("""
            SELECT deleted_date IS NOT NULL, archived_date IS NOT NULL, type, folder_id,
                   count(*), sum(favorite != 0), sum(\(Self.hasCode))
            FROM cipher WHERE account_id = ? GROUP BY 1, 2, 3, 4;
            """)
        try stmt.bind(accountID, at: 1)
        var result = DirectOverviewCounts()
        while try stmt.step() == .row {
            let count = stmt.int(at: 4) ?? 0
            if stmt.bool(at: 0) == true { result.trashed += count; continue }
            if stmt.bool(at: 1) == true { result.archived += count; continue }
            result.active += count
            result.pinned += stmt.int(at: 5) ?? 0
            result.codes += stmt.int(at: 6) ?? 0
            if let type = stmt.int(at: 2).flatMap(CipherType.init(rawValue:)) { result.byType[type, default: 0] += count }
            if let folder = stmt.text(at: 3), !folder.isEmpty { result.byFolder[folder, default: 0] += count }
            else { result.unfiled += count }
        }
        return result
    }

    func directBrowse(lease: AccountSessionLease, request: SummaryQueryRequest) throws -> DirectBrowsePage {
        let id = lease.accountID
        guard try accepts(lease) else { throw VaultCoreError.locked }
        guard request.searchQuery?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty != false else {
            throw VaultCoreError.invalidInput("Text search requires a ready index.")
        }
        let revision = try vaultRevisionState(accountID: id).revision
        let fingerprint = "direct:\(lease.sessionID):\(lease.generation):" + VaultSearchIndexDatabase.queryFingerprint(for: request, trimmedQuery: "")
        var predicates = ["account_id = ?1", Self.scopePredicate(for: request.scope)]
        var values = [id]
        func bind(_ value: String) -> String {
            values.append(value)
            return "?\(values.count)"
        }
        if let type = request.typeFilter { predicates.append("type = \(type.rawValue)") }
        if let folder = request.folderID {
            predicates.append("folder_id = \(bind(folder))")
        } else if request.unfiledOnly { predicates.append("(folder_id IS NULL OR folder_id = '')") }
        if request.favoritesOnly { predicates.append("favorite != 0") }
        if request.codesOnly { predicates.append(Self.hasCode) }
        if let org = request.organizationID { predicates.append("organization_id = \(bind(org))") }
        if let collection = request.collectionID {
            predicates.append("""
                EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(enc_blob) THEN enc_blob END, '$.collectionIds')
                        WHERE value = \(bind(collection)))
                """)
        }
        let filter = predicates.joined(separator: " AND ")
        let count = try prepare("SELECT count(*) FROM cipher WHERE \(filter);")
        for (i, value) in values.enumerated() { try count.bind(value, at: Int32(i + 1)) }
        guard try count.step() == .row, let total = count.int(at: 0) else { throw VaultStorageError.notFound }
        var after = ""
        if case let .bound(owner, key, version, position) = request.cursor {
            guard owner == id else { throw VaultCoreError.invalidInput("Account changed during pagination.") }
            if key == fingerprint, UInt64(bitPattern: version) == revision,
               case let .direct(date, lastID) = position {
                let boundary = bind(RevisionTimestamp.orderingKey(date))
                after = " AND (revision_order(revision_date) < \(boundary) OR (revision_order(revision_date) = \(boundary) AND id > \(bind(lastID))))"
            }
        }
        let limit = min(max(request.limit, 1), SummaryQueryRequest.maximumPageSize)
        let stmt = try prepare("""
            \(Self.cipherSelectColumns) WHERE \(filter)\(after)
            ORDER BY revision_order(revision_date) DESC, id ASC LIMIT ?\(values.count + 1);
            """)
        for (i, value) in values.enumerated() { try stmt.bind(value, at: Int32(i + 1)) }
        try stmt.bind(limit + 1, at: Int32(values.count + 1))
        var rows = try collectCipherRows(from: stmt)
        var next: SummaryPageCursor?
        if rows.count > limit {
            rows.removeLast()
            let last = rows[limit - 1]
            next = .bound(accountID: id, fingerprint: fingerprint, revision: Int64(bitPattern: revision),
                          position: .direct(revisionDate: last.revisionDate, cipherID: last.id))
        }
        return DirectBrowsePage(rows: rows, revision: revision, total: total, cursor: next,
                                restarted: request.cursor != nil && after.isEmpty)
    }

    /// The writer is released between backfill batches. No encrypted payloads
    /// from earlier batches need to remain in memory.
    func searchBackfillRows(accountID: String, afterID: String?, limit: Int) throws -> [CipherRow] {
        let after = afterID == nil ? "" : " AND id > ?3"
        let stmt = try prepare("\(Self.cipherSelectColumns) WHERE account_id = ?1\(after) ORDER BY id LIMIT ?2;")
        try stmt.bind(accountID, at: 1)
        try stmt.bind(limit, at: 2)
        if let afterID { try stmt.bind(afterID, at: 3) }
        return try collectCipherRows(from: stmt)
    }

    func searchRowCount(accountID: String) throws -> Int {
        let stmt = try prepare("SELECT count(*) FROM cipher WHERE account_id = ?;")
        try stmt.bind(accountID, at: 1)
        guard try stmt.step() == .row, let count = stmt.int(at: 0) else { throw VaultStorageError.notFound }
        return count
    }
}
