import CryptoKit
import Foundation
import VaultPrimitives

/// Persisted identity and covered source watermark of a derived `VaultSearchIndexDatabase`.
///
/// All three components are validated together against the host `VaultDatabase` cursor state
/// before a bounded delta fast path or warm reopen can be certified:
/// - `materializationID`: non-zero 31-bit identity stored in derived `PRAGMA application_id`.
/// - `indexRevision`: monotonic pagination revision stored in `search_index_meta.index_revision`.
/// - `sourceRevision`: covered host `search_source_required` revision stored in
///   `search_index_meta.source_revision` (NULL whenever a partial or uncertified write ran).
public struct SearchIndexStamp: Sendable, Equatable, Hashable {
    public let materializationID: UInt32
    public let indexRevision: Int64
    public let sourceRevision: UInt64?

    public init(materializationID: UInt32, indexRevision: Int64, sourceRevision: UInt64?) {
        self.materializationID = materializationID
        self.indexRevision = indexRevision
        self.sourceRevision = sourceRevision
    }
}

/// Authoritative coverage plan computed under a single host `VaultDatabase` snapshot for
/// `(account, lease, materialization, applied low, required high]`.
public enum SearchCoveragePlan: Sendable, Equatable {
    /// Derived stamp matches the host cursor triple and already covers `requiredRevision`.
    case upToDate(stamp: SearchIndexStamp, requiredRevision: UInt64)
    /// Derived stamp matches the host cursor triple and the search journal proves the complete
    /// bounded set of local cipher IDs mutated in `(low, high]`.
    case delta(expectedStamp: SearchIndexStamp, low: UInt64, high: UInt64, changedIDs: [String])
    /// Journal is absent, compacted beyond proof, contains a structural marker, or the derived
    /// stamp does not match the host cursor state; a full rebuild with exact membership check
    /// is required.
    case rebuild(targetRevision: UInt64)
}

/// Outcome of conditionally advancing the host search applied cursor after a derived commit.
public struct SearchCursorAdvanceResult: Sendable, Equatable {
    public let advanced: Bool
    public let currentRequired: UInt64

    public init(advanced: Bool, currentRequired: UInt64) {
        self.advanced = advanced
        self.currentRequired = currentRequired
    }
}

/// Streaming O(1)-memory SHA-256 membership digest over cipher IDs in ascending `cipher_id` order.
/// Used by full rebuilds to verify exact membership (not merely equal row counts) before
/// certifying a materialization.
struct SearchMembershipDigest: Sendable {
    private static let domainTag = Data("ov-search-membership-v1".utf8)
    private var hasher: SHA256
    private(set) var count: Int = 0

    init() {
        var hasher = SHA256()
        hasher.update(data: Self.domainTag)
        self.hasher = hasher
    }

    mutating func append(cipherID: String) {
        let utf8 = Data(cipherID.utf8)
        var lengthLE = UInt64(utf8.count).littleEndian
        withUnsafeBytes(of: &lengthLE) { hasher.update(bufferPointer: $0) }
        hasher.update(data: utf8)
        count += 1
    }

    func finalize() -> Data {
        var copy = hasher
        var countLE = UInt64(count).littleEndian
        withUnsafeBytes(of: &countLE) { copy.update(bufferPointer: $0) }
        return Data(copy.finalize())
    }

    static func digest(for ids: [String]) -> Data {
        var builder = SearchMembershipDigest()
        for id in ids.sorted() {
            builder.append(cipherID: id)
        }
        return builder.finalize()
    }
}

extension VaultDatabase {
    /// Dedicated `projection_change.target` namespace for the per-account search change journal.
    /// Kept strictly separate from `ProjectionTarget` external targets and `search_source_required`.
    static let searchChangeJournalTarget = "search_index"
    /// Dedicated `projection_cursor.target` keys for the certified search applied prefix and
    /// materialization identity (never reused for `search_source_required` or AutoFill cursors).
    static let searchAppliedRevisionCursorKey = "search_index_applied"
    static let searchMaterializationCursorKey = "search_index_materialization"
    static let searchDerivedRevisionCursorKey = "search_index_derived_rev"
    /// Maximum distinct local IDs retained in a bounded search/projection journal before compacting
    /// into a single structural rebuild marker (`""`).
    static let boundedJournalMaxDistinctIDs = 64

    /// Reads the host-side certified search cursor triple for `accountID`, or `nil` if the account
    /// has not yet completed a certified search materialization.
    public func searchHostCursorState(
        accountID: String
    ) throws -> (applied: UInt64, materializationID: UInt32, derivedIndexRevision: Int64)? {
        let stmt = try prepare("""
        SELECT target, applied_revision
        FROM projection_cursor
        WHERE account_id = ?1
          AND target IN (?2, ?3, ?4);
        """)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(Self.searchAppliedRevisionCursorKey, at: 2)
        try stmt.bind(Self.searchMaterializationCursorKey, at: 3)
        try stmt.bind(Self.searchDerivedRevisionCursorKey, at: 4)

        var applied: UInt64?
        var materializationRaw: UInt64?
        var derivedRevRaw: UInt64?
        while try stmt.step() == .row {
            guard let target = stmt.text(at: 0), let raw = stmt.int64(at: 1) else { continue }
            let unsigned = UInt64(bitPattern: raw)
            switch target {
            case Self.searchAppliedRevisionCursorKey:
                applied = UInt64(max(0, raw))
            case Self.searchMaterializationCursorKey:
                materializationRaw = unsigned
            case Self.searchDerivedRevisionCursorKey:
                derivedRevRaw = unsigned
            default:
                break
            }
        }
        try stmt.reset()

        guard let applied,
              let materializationRaw,
              materializationRaw > 0,
              materializationRaw <= UInt64(Int32.max),
              let derivedRevRaw else {
            return nil
        }
        return (
            applied: applied,
            materializationID: UInt32(materializationRaw),
            derivedIndexRevision: Int64(bitPattern: derivedRevRaw)
        )
    }

    /// Returns `true` when the search change journal currently holds a structural rebuild marker
    /// for `accountID`.
    public func searchJournalHasRebuildMarker(accountID: String) throws -> Bool {
        let stmt = try prepare("""
        SELECT 1
        FROM projection_change
        WHERE account_id = ?1 AND target = ?2 AND cipher_id = ''
        LIMIT 1;
        """)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(Self.searchChangeJournalTarget, at: 2)
        let hasMarker = try stmt.step() == .row
        try stmt.reset()
        return hasMarker
    }

    /// Returns the distinct non-empty local IDs currently recorded in the search change journal for
    /// `accountID` (or `nil` when a structural rebuild marker is present).
    public func searchJournalChangedIDs(accountID: String) throws -> [String]? {
        let stmt = try prepare("""
        SELECT cipher_id
        FROM projection_change
        WHERE account_id = ?1 AND target = ?2
        ORDER BY cipher_id ASC;
        """)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(Self.searchChangeJournalTarget, at: 2)
        var ids: [String] = []
        while try stmt.step() == .row {
            guard let id = stmt.text(at: 0), !id.isEmpty else {
                try stmt.reset()
                return nil
            }
            ids.append(id)
        }
        try stmt.reset()
        return ids
    }

    /// Computes a certified coverage plan under a single host writer turn for
    /// `(accountID, lease, derivedStamp, applied low, required high]`.
    ///
    /// Never assumes a missing journal row represents an empty delta: whenever `applied < required`,
    /// the journal must contain a non-empty bounded set of IDs with `max(revision) == required`
    /// and no structural rebuild marker, otherwise `.rebuild` is returned.
    public func planSearchCoverage(
        accountID: String,
        lease: AccountSessionLease,
        derivedStamp: SearchIndexStamp
    ) throws -> SearchCoveragePlan {
        guard lease.accountID == accountID, try accepts(lease) else {
            throw VaultCoreError.locked
        }
        let required = try searchRequiredRevision(accountID: accountID)

        guard derivedStamp.materializationID != 0,
              let derivedSource = derivedStamp.sourceRevision,
              let host = try searchHostCursorState(accountID: accountID),
              derivedStamp.materializationID == host.materializationID,
              derivedStamp.indexRevision == host.derivedIndexRevision,
              derivedSource == host.applied,
              host.applied <= required else {
            return .rebuild(targetRevision: required)
        }

        let query = try prepare("""
        SELECT cipher_id, revision
        FROM projection_change
        WHERE account_id = ?1 AND target = ?2
        ORDER BY cipher_id ASC
        LIMIT ?3;
        """)
        try query.bind(accountID, at: 1)
        try query.bind(Self.searchChangeJournalTarget, at: 2)
        try query.bind(Self.boundedJournalMaxDistinctIDs + 1, at: 3)

        var deltaIDs: [String] = []
        var maxDeltaRevision: UInt64 = 0
        var totalRows = 0
        while try query.step() == .row {
            totalRows += 1
            guard let cipherID = query.text(at: 0),
                  !cipherID.isEmpty,
                  totalRows <= Self.boundedJournalMaxDistinctIDs else {
                try query.reset()
                return .rebuild(targetRevision: required)
            }
            let rowRevision = UInt64(max(0, query.int64(at: 1) ?? 0))
            if rowRevision > host.applied {
                deltaIDs.append(cipherID)
                if rowRevision > maxDeltaRevision {
                    maxDeltaRevision = rowRevision
                }
            }
        }
        try query.reset()

        if host.applied == required {
            guard deltaIDs.isEmpty else {
                return .rebuild(targetRevision: required)
            }
            return .upToDate(stamp: derivedStamp, requiredRevision: required)
        }

        // host.applied < required: require positive journal proof through `required`.
        guard !deltaIDs.isEmpty,
              deltaIDs.count <= Self.boundedJournalMaxDistinctIDs,
              maxDeltaRevision == required else {
            return .rebuild(targetRevision: required)
        }

        return .delta(
            expectedStamp: derivedStamp,
            low: host.applied,
            high: required,
            changedIDs: deltaIDs
        )
    }

    /// Conditionally advances the host search applied cursor and materialization identity after
    /// the derived store commits `newStamp`, pruning ONLY the captured covered prefix
    /// (`revision <= coveredHigh`) so any later concurrent write survives and remains pending.
    public func advanceSearchAppliedCursor(
        accountID: String,
        lease: AccountSessionLease,
        expectedLow: UInt64?,
        expectedStamp: SearchIndexStamp?,
        newStamp: SearchIndexStamp,
        at date: Date = Date()
    ) throws -> SearchCursorAdvanceResult {
        guard !accountID.isEmpty else {
            return SearchCursorAdvanceResult(advanced: false, currentRequired: 0)
        }
        guard newStamp.materializationID != 0,
              newStamp.materializationID <= UInt32(Int32.max),
              let coveredHigh = newStamp.sourceRevision else {
            throw VaultStorageError.constraintViolation("Cannot advance search cursor without a certified stamp")
        }

        return try transaction {
            guard lease.accountID == accountID, try accepts(lease) else {
                throw VaultCoreError.locked
            }
            let currentRequired = try searchRequiredRevision(accountID: accountID)
            guard coveredHigh <= currentRequired else {
                return SearchCursorAdvanceResult(advanced: false, currentRequired: currentRequired)
            }

            if let expectedStamp {
                guard let host = try searchHostCursorState(accountID: accountID),
                      host.applied == (expectedLow ?? expectedStamp.sourceRevision),
                      host.materializationID == expectedStamp.materializationID,
                      host.derivedIndexRevision == expectedStamp.indexRevision else {
                    return SearchCursorAdvanceResult(advanced: false, currentRequired: currentRequired)
                }
            }

            let upsertCursor = try prepareWrite("""
            INSERT INTO projection_cursor (account_id, target, applied_revision, updated_at)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(account_id, target) DO UPDATE SET
                applied_revision = excluded.applied_revision,
                updated_at = excluded.updated_at;
            """)
            let cursorEntries: [(String, Int64)] = [
                (Self.searchAppliedRevisionCursorKey, Int64(bitPattern: coveredHigh)),
                (Self.searchMaterializationCursorKey, Int64(newStamp.materializationID)),
                (Self.searchDerivedRevisionCursorKey, newStamp.indexRevision),
            ]
            for (targetKey, value) in cursorEntries {
                try upsertCursor.bind(accountID, at: 1)
                try upsertCursor.bind(targetKey, at: 2)
                try upsertCursor.bind(value, at: 3)
                try upsertCursor.bind(date.timeIntervalSince1970, at: 4)
                try upsertCursor.stepDone()
                try upsertCursor.reset()
            }

            let prune = try prepareWrite("""
            DELETE FROM projection_change
            WHERE account_id = ?1 AND target = ?2 AND revision <= ?3;
            """)
            try prune.bind(accountID, at: 1)
            try prune.bind(Self.searchChangeJournalTarget, at: 2)
            try prune.bind(Int64(bitPattern: coveredHigh), at: 3)
            try prune.stepDone()
            try prune.reset()

            return SearchCursorAdvanceResult(advanced: true, currentRequired: currentRequired)
        }
    }

    /// Bounded batch read of authoritative cipher rows for a certified delta plan.
    func searchDeltaRows(accountID: String, ids: [String]) throws -> [CipherRow] {
        guard !ids.isEmpty else { return [] }
        let encodedIDs = try String(decoding: JSONEncoder().encode(ids), as: UTF8.self)
        let stmt = try prepare("""
        \(Self.cipherSelectColumns)
        WHERE account_id = ?1
          AND id IN (SELECT value FROM json_each(?2))
        ORDER BY id ASC;
        """)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(encodedIDs, at: 2)
        return try collectCipherRows(from: stmt)
    }
}
