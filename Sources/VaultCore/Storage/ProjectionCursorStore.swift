import Foundation
import VaultPrimitives

/// External derived projection targets driven by `vault_revision` / `projection_cursor`.
public enum ProjectionTarget: String, CaseIterable, Sendable, Codable, Hashable {
    /// Immutable AES-256-GCM `.ovsnap` AutoFill snapshot in the shared App Group.
    case autofillSnapshot = "autofill_snapshot"
    /// Hot `< 8 KiB` `recents.ovrec` usage recency sidecar in the shared App Group.
    case autofillRecents = "autofill_recents"
    /// Core-private `ssh/identities.bin` public-key projection served over `core-ssh`.
    case sshIdentities = "ssh_identities"
    /// System `ASCredentialIdentityStore` QuickType / AutoFill identity index.
    case osCredentialStore = "os_credential_store"
}

/// Bitmask of external projection targets dirtied by a SQLCipher write transaction.
public struct ProjectionTargetSet: OptionSet, Sendable, Equatable, Hashable {
    public let rawValue: UInt8

    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    public static let autofillSnapshot = ProjectionTargetSet(rawValue: 1 << 0)
    public static let autofillRecents = ProjectionTargetSet(rawValue: 1 << 1)
    public static let sshIdentities = ProjectionTargetSet(rawValue: 1 << 2)
    public static let osCredentialStore = ProjectionTargetSet(rawValue: 1 << 3)

    /// Standard set dirtied by cipher/organization mutations (excluding standalone recents).
    public static let allCipherProjections: ProjectionTargetSet = [
        .autofillSnapshot,
        .sshIdentities,
        .osCredentialStore,
    ]

    public static let all: ProjectionTargetSet = [
        .autofillSnapshot,
        .autofillRecents,
        .sshIdentities,
        .osCredentialStore,
    ]
}

/// Durable per-account revision state persisted in `vault_revision`.
public struct VaultRevisionState: Sendable, Equatable {
    public let accountID: String
    public let revision: UInt64
    public let autofillSnapshotRevision: UInt64
    public let autofillRecentsRevision: UInt64
    public let sshIdentitiesRevision: UInt64
    public let osCredentialStoreRevision: UInt64

    public init(
        accountID: String,
        revision: UInt64 = 0,
        autofillSnapshotRevision: UInt64 = 0,
        autofillRecentsRevision: UInt64 = 0,
        sshIdentitiesRevision: UInt64 = 0,
        osCredentialStoreRevision: UInt64 = 0
    ) {
        self.accountID = accountID
        self.revision = revision
        self.autofillSnapshotRevision = autofillSnapshotRevision
        self.autofillRecentsRevision = autofillRecentsRevision
        self.sshIdentitiesRevision = sshIdentitiesRevision
        self.osCredentialStoreRevision = osCredentialStoreRevision
    }

    public func requiredRevision(for target: ProjectionTarget) -> UInt64 {
        switch target {
        case .autofillSnapshot: return autofillSnapshotRevision
        case .autofillRecents: return autofillRecentsRevision
        case .sshIdentities: return sshIdentitiesRevision
        case .osCredentialStore: return osCredentialStoreRevision
        }
    }
}

extension VaultDatabase {
    static let searchSourceRevisionCursorKey = "search_source_required"

    /// Advances the durable source and search revision for `accountID` inside the current
    /// transaction without dirtying external AutoFill, SSH, or OS credential projections.
    /// Passing an empty `changedIDs` records a structural rebuild marker for search.
    @discardableResult
    func bumpSourceRevisionInCurrentTransaction(
        accountID: String,
        changedIDs: [String] = [],
        at date: Date = Date()
    ) throws -> UInt64 {
        try bumpVaultRevisionInCurrentTransaction(
            accountID: accountID,
            dirtyTargets: [],
            changedIDs: changedIDs,
            affectsSearch: true,
            at: date
        )
    }

    /// Atomically advances the durable source and search revision for `accountID` in its own
    /// transaction without dirtying external AutoFill, SSH, or OS credential projections.
    @discardableResult
    public func bumpSourceRevision(
        accountID: String,
        changedIDs: [String] = [],
        at date: Date = Date()
    ) throws -> UInt64 {
        try transaction {
            try bumpSourceRevisionInCurrentTransaction(
                accountID: accountID,
                changedIDs: changedIDs,
                at: date
            )
        }
    }

    /// Returns the durable source revision required by the per-account search and summary index.
    /// Recent-use-only and equivalent-domain-only updates do not advance this watermark.
    public func searchRequiredRevision(accountID: String) throws -> UInt64 {
        let stmt = try prepare("""
        SELECT applied_revision
        FROM projection_cursor
        WHERE account_id = ?1 AND target = ?2
        LIMIT 1;
        """)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(Self.searchSourceRevisionCursorKey, at: 2)
        if try stmt.step() == .row {
            return UInt64(max(0, stmt.int64(at: 0) ?? 0))
        }
        return try vaultRevisionState(accountID: accountID).revision
    }

    /// Monotonically increments `vault_revision.revision` for `accountID` (once per outer SQL
    /// transaction) and advances ONLY the target-specific required revision columns specified in
    /// `dirtyTargets`, plus the durable search coverage watermark when `affectsSearch` holds.
    /// Must be invoked inside an active write transaction when paired with data mutations.
    @discardableResult
    func bumpVaultRevisionInCurrentTransaction(
        accountID: String,
        dirtyTargets: ProjectionTargetSet,
        changedIDs: [String] = [],
        affectsSearch: Bool? = nil,
        at date: Date = Date()
    ) throws -> UInt64 {
        guard !accountID.isEmpty else { return 0 }
        let marksSearchDirty = affectsSearch ?? (dirtyTargets != [.autofillRecents])
        guard !dirtyTargets.isEmpty || marksSearchDirty else { return 0 }
        guard isInTransaction else {
            return try transaction {
                try bumpVaultRevisionInCurrentTransaction(
                    accountID: accountID,
                    dirtyTargets: dirtyTargets,
                    changedIDs: changedIDs,
                    affectsSearch: marksSearchDirty,
                    at: date
                )
            }
        }

        let readStmt = try prepare("""
        SELECT revision, autofill_snapshot_rev, autofill_recents_rev,
               ssh_identities_rev, os_credential_store_rev
        FROM vault_revision
        WHERE account_id = ?1
        LIMIT 1;
        """)
        try readStmt.bind(accountID, at: 1)

        var currentRev: UInt64 = 0
        var snapRev: UInt64 = 0
        var recentsRev: UInt64 = 0
        var sshRev: UInt64 = 0
        var osStoreRev: UInt64 = 0
        if try readStmt.step() == .row {
            currentRev = UInt64(max(0, readStmt.int64(at: 0) ?? 0))
            snapRev = UInt64(max(0, readStmt.int64(at: 1) ?? 0))
            recentsRev = UInt64(max(0, readStmt.int64(at: 2) ?? 0))
            sshRev = UInt64(max(0, readStmt.int64(at: 3) ?? 0))
            osStoreRev = UInt64(max(0, readStmt.int64(at: 4) ?? 0))
        }
        try readStmt.reset()

        let nextRev = transactionRevisions[accountID] ?? (currentRev + 1)
        transactionRevisions[accountID] = nextRev
        if dirtyTargets.contains(.autofillSnapshot) { snapRev = nextRev }
        if dirtyTargets.contains(.autofillRecents) { recentsRev = nextRev }
        if dirtyTargets.contains(.sshIdentities) { sshRev = nextRev }
        if dirtyTargets.contains(.osCredentialStore) { osStoreRev = nextRev }

        let upsert = try prepareWrite("""
        INSERT INTO vault_revision (
            account_id, revision, autofill_snapshot_rev, autofill_recents_rev,
            ssh_identities_rev, os_credential_store_rev, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
        ON CONFLICT(account_id) DO UPDATE SET
            revision = excluded.revision,
            autofill_snapshot_rev = excluded.autofill_snapshot_rev,
            autofill_recents_rev = excluded.autofill_recents_rev,
            ssh_identities_rev = excluded.ssh_identities_rev,
            os_credential_store_rev = excluded.os_credential_store_rev,
            updated_at = excluded.updated_at;
        """)
        try upsert.bind(accountID, at: 1)
        try upsert.bind(Int64(bitPattern: nextRev), at: 2)
        try upsert.bind(Int64(bitPattern: snapRev), at: 3)
        try upsert.bind(Int64(bitPattern: recentsRev), at: 4)
        try upsert.bind(Int64(bitPattern: sshRev), at: 5)
        try upsert.bind(Int64(bitPattern: osStoreRev), at: 6)
        try upsert.bind(date.timeIntervalSince1970, at: 7)
        try upsert.stepDone()
        try upsert.reset()

        if marksSearchDirty {
            let searchStamp = try prepareWrite("""
            INSERT INTO projection_cursor (account_id, target, applied_revision, updated_at)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(account_id, target) DO UPDATE SET
                applied_revision = MAX(projection_cursor.applied_revision, excluded.applied_revision),
                updated_at = excluded.updated_at;
            """)
            try searchStamp.bind(accountID, at: 1)
            try searchStamp.bind(Self.searchSourceRevisionCursorKey, at: 2)
            try searchStamp.bind(Int64(bitPattern: nextRev), at: 3)
            try searchStamp.bind(date.timeIntervalSince1970, at: 4)
            try searchStamp.stepDone()
            try searchStamp.reset()
            transactionSearchRevisions[accountID] = nextRev
            try recordChanges(
                accountID: accountID,
                targetRawValue: Self.searchChangeJournalTarget,
                revision: nextRev,
                ids: changedIDs
            )
        } else {
            // Pin the search watermark at the prior revision when an update only touches
            // non-search targets (such as recent-use ordering or equivalent domains).
            let pinSearch = try prepareWrite("""
            INSERT OR IGNORE INTO projection_cursor (account_id, target, applied_revision, updated_at)
            VALUES (?1, ?2, ?3, ?4);
            """)
            try pinSearch.bind(accountID, at: 1)
            try pinSearch.bind(Self.searchSourceRevisionCursorKey, at: 2)
            try pinSearch.bind(Int64(bitPattern: currentRev), at: 3)
            try pinSearch.bind(date.timeIntervalSince1970, at: 4)
            try pinSearch.stepDone()
            try pinSearch.reset()
        }

        for (mask, target) in [(ProjectionTargetSet.autofillSnapshot, ProjectionTarget.autofillSnapshot),
                               (.osCredentialStore, .osCredentialStore)] where dirtyTargets.contains(mask) {
            try recordChanges(accountID: accountID, target: target, revision: nextRev, ids: changedIDs)
        }
        return nextRev
    }

    /// Atomically bumps `vault_revision` for `accountID` and `dirtyTargets` in its own transaction.
    @discardableResult
    public func bumpVaultRevision(
        accountID: String,
        dirtyTargets: ProjectionTargetSet,
        at date: Date = Date()
    ) throws -> UInt64 {
        try transaction {
            try bumpVaultRevisionInCurrentTransaction(
                accountID: accountID,
                dirtyTargets: dirtyTargets,
                at: date
            )
        }
    }

    /// Reads the durable `VaultRevisionState` for `accountID` (returns zeroed state if none exists).
    public func vaultRevisionState(accountID: String) throws -> VaultRevisionState {
        let stmt = try prepare("""
        SELECT revision, autofill_snapshot_rev, autofill_recents_rev,
               ssh_identities_rev, os_credential_store_rev
        FROM vault_revision
        WHERE account_id = ?1
        LIMIT 1;
        """)
        try stmt.bind(accountID, at: 1)
        guard try stmt.step() == .row else {
            return VaultRevisionState(accountID: accountID)
        }
        return VaultRevisionState(
            accountID: accountID,
            revision: UInt64(max(0, stmt.int64(at: 0) ?? 0)),
            autofillSnapshotRevision: UInt64(max(0, stmt.int64(at: 1) ?? 0)),
            autofillRecentsRevision: UInt64(max(0, stmt.int64(at: 2) ?? 0)),
            sshIdentitiesRevision: UInt64(max(0, stmt.int64(at: 3) ?? 0)),
            osCredentialStoreRevision: UInt64(max(0, stmt.int64(at: 4) ?? 0))
        )
    }

    /// Returns all persisted `projection_cursor` applied revisions for `accountID`.
    public func projectionCursors(accountID: String) throws -> [ProjectionTarget: UInt64] {
        let stmt = try prepare("""
        SELECT target, applied_revision
        FROM projection_cursor
        WHERE account_id = ?1;
        """)
        try stmt.bind(accountID, at: 1)
        var result: [ProjectionTarget: UInt64] = [:]
        while try stmt.step() == .row {
            if let rawTarget = stmt.text(at: 0),
               let target = ProjectionTarget(rawValue: rawTarget) {
                result[target] = UInt64(max(0, stmt.int64(at: 1) ?? 0))
            }
        }
        return result
    }

    /// Monotonically advances `projection_cursor.applied_revision` for `(accountID, target)`.
    public func advanceProjectionCursor(
        accountID: String,
        target: ProjectionTarget,
        appliedRevision: UInt64,
        at date: Date = Date(),
        lease: AccountSessionLease? = nil
    ) throws {
        guard !accountID.isEmpty else { return }
        try transaction {
            if let lease {
                guard lease.accountID == accountID, try accepts(lease) else { throw VaultStorageError.notFound }
            }
            let required = try vaultRevisionState(accountID: accountID).requiredRevision(for: target)
            let boundedApplied = min(appliedRevision, required)
            let stmt = try prepareWrite("""
            INSERT INTO projection_cursor (account_id, target, applied_revision, updated_at)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(account_id, target) DO UPDATE SET
                applied_revision = MAX(projection_cursor.applied_revision, excluded.applied_revision),
                updated_at = excluded.updated_at;
            """)
            try stmt.bind(accountID, at: 1)
            try stmt.bind(target.rawValue, at: 2)
            try stmt.bind(Int64(bitPattern: boundedApplied), at: 3)
            try stmt.bind(date.timeIntervalSince1970, at: 4)
            try stmt.stepDone()
            let prune = try prepareWrite("DELETE FROM projection_change WHERE account_id = ? AND target = ? AND revision <= ?;")
            try prune.bind(accountID, at: 1)
            try prune.bind(target.rawValue, at: 2)
            try prune.bind(Int64(bitPattern: boundedApplied), at: 3)
            try prune.stepDone()
        }
    }

    /// The empty ID is a structural rebuild marker. A newer change to the same item
    /// supersedes the older row; pruning an in-flight prefix cannot erase that change.
    private func recordChanges(accountID: String, target: ProjectionTarget, revision: UInt64, ids: [String]) throws {
        try recordChanges(accountID: accountID, targetRawValue: target.rawValue, revision: revision, ids: ids)
    }

    private func recordChanges(accountID: String, targetRawValue: String, revision: UInt64, ids: [String]) throws {
        var uniqueIDs: [String] = []
        var seen = Set<String>()
        var containsRebuildMarker = false
        for id in ids {
            if id.isEmpty {
                containsRebuildMarker = true
                break
            }
            if seen.insert(id).inserted {
                uniqueIDs.append(id)
            }
        }

        let stmt = try prepareWrite("""
            INSERT INTO projection_change(account_id, target, revision, cipher_id) VALUES (?, ?, ?, ?)
            ON CONFLICT(account_id, target, cipher_id) DO UPDATE SET revision = excluded.revision;
            """)
        // Once an account exceeds 64 distinct IDs (or receives a structural marker), retain just
        // one rebuild obligation and move it forward on every subsequent change. Repeated edits to
        // already-journaled IDs keep the exact distinct count at or below 64 without compacting.
        let size = try prepare("""
            SELECT count(*), min(cipher_id) FROM projection_change WHERE account_id = ? AND target = ?;
            """)
        try size.bind(accountID, at: 1)
        try size.bind(targetRawValue, at: 2)
        guard try size.step() == .row else { throw VaultStorageError.stepFailed("Projection count failed") }
        let existingHasRebuild = size.text(at: 1) == ""
        try size.reset()

        let immediateRebuild = containsRebuildMarker
            || uniqueIDs.isEmpty
            || existingHasRebuild
            || uniqueIDs.count > Self.boundedJournalMaxDistinctIDs
        if immediateRebuild {
            let discard = try prepareWrite("DELETE FROM projection_change WHERE account_id = ? AND target = ?;")
            try discard.bind(accountID, at: 1)
            try discard.bind(targetRawValue, at: 2)
            try discard.stepDone()
            try discard.reset()
            try stmt.bind(accountID, at: 1)
            try stmt.bind(targetRawValue, at: 2)
            try stmt.bind(Int64(bitPattern: revision), at: 3)
            try stmt.bind("", at: 4)
            try stmt.stepDone()
            try stmt.reset()
            return
        }

        for id in uniqueIDs {
            try stmt.bind(accountID, at: 1)
            try stmt.bind(targetRawValue, at: 2)
            try stmt.bind(Int64(bitPattern: revision), at: 3)
            try stmt.bind(id, at: 4)
            try stmt.stepDone()
            try stmt.reset()
        }

        try size.bind(accountID, at: 1)
        try size.bind(targetRawValue, at: 2)
        guard try size.step() == .row else { throw VaultStorageError.stepFailed("Projection count failed") }
        let updatedCount = size.int(at: 0) ?? 0
        try size.reset()

        if updatedCount > Self.boundedJournalMaxDistinctIDs {
            let discard = try prepareWrite("DELETE FROM projection_change WHERE account_id = ? AND target = ?;")
            try discard.bind(accountID, at: 1)
            try discard.bind(targetRawValue, at: 2)
            try discard.stepDone()
            try discard.reset()
            try stmt.bind(accountID, at: 1)
            try stmt.bind(targetRawValue, at: 2)
            try stmt.bind(Int64(bitPattern: revision), at: 3)
            try stmt.bind("", at: 4)
            try stmt.stepDone()
            try stmt.reset()
        }
    }

    /// Returns `true` when `projection_change` currently holds a structural rebuild marker
    /// for `(accountID, target)`.
    func projectionHasRebuildMarker(accountID: String, target: ProjectionTarget) throws -> Bool {
        let stmt = try prepare("""
            SELECT 1 FROM projection_change WHERE account_id = ?1 AND target = ?2 AND cipher_id = '' LIMIT 1;
            """)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(target.rawValue, at: 2)
        return try stmt.step() == .row
    }

    /// A nil result requires a full reconcile. If a newer transaction already
    /// superseded a captured change, do not use a partial delta for the old prefix.
    func projectionDelta(accountID: String, target: ProjectionTarget, through high: UInt64) throws -> [String]? {
        guard try vaultRevisionState(accountID: accountID).requiredRevision(for: target) == high else { return nil }
        let query = try prepare("""
            SELECT cipher_id FROM projection_change WHERE account_id = ? AND target = ? LIMIT 65;
            """)
        try query.bind(accountID, at: 1)
        try query.bind(target.rawValue, at: 2)
        var ids: [String] = []
        while try query.step() == .row {
            guard ids.count < 64, let id = query.text(at: 0), !id.isEmpty else { return nil }
            ids.append(id)
        }
        return ids.isEmpty ? nil : ids
    }

    /// Returns all projection targets for `accountID` whose required revision exceeds their
    /// durably applied cursor (`required > applied`), mapped to their required revision.
    public func pendingProjectionTargets(accountID: String) throws -> [ProjectionTarget: UInt64] {
        let state = try vaultRevisionState(accountID: accountID)
        let cursors = try projectionCursors(accountID: accountID)
        var pending: [ProjectionTarget: UInt64] = [:]
        for target in ProjectionTarget.allCases {
            let required = state.requiredRevision(for: target)
            let applied = cursors[target] ?? 0
            if required > applied {
                pending[target] = required
            }
        }
        return pending
    }

    // MARK: - Persisted Multi-Account Published Credential Identities

    /// Persists the committed `PublishedCredentialIdentity` set for `accountID` so cold-launch
    /// `MultiAccountIdentityCoordinator` reconciliation preserves other signed-in accounts'
    /// OS AutoFill identities even while those accounts remain locked.
    public func savePublishedCredentialIdentities(
        accountID: String,
        identities: Set<PublishedCredentialIdentity>,
        at date: Date = Date()
    ) throws {
        guard !accountID.isEmpty else { return }
        let payload = try JSONEncoder().encode(Array(identities))
        try transaction {
            let stmt = try prepareWrite("""
            INSERT INTO published_credential_identities (account_id, payload_json, updated_at)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(account_id) DO UPDATE SET
                payload_json = excluded.payload_json,
                updated_at = excluded.updated_at;
            """)
            try stmt.bind(accountID, at: 1)
            try stmt.bind(payload, at: 2)
            try stmt.bind(date.timeIntervalSince1970, at: 3)
            try stmt.stepDone()
        }
    }

    /// Removes the persisted published identity cache for `accountID` (called on sign-out).
    public func clearPublishedCredentialIdentities(accountID: String) throws {
        guard !accountID.isEmpty else { return }
        try transaction {
            let stmt = try prepareWrite("""
            DELETE FROM published_credential_identities
            WHERE account_id = ?1;
            """)
            try stmt.bind(accountID, at: 1)
            try stmt.stepDone()
        }
    }

    /// Loads all persisted per-account published credential identities across signed-in accounts.
    public func loadAllPublishedCredentialIdentities() throws -> [String: Set<PublishedCredentialIdentity>] {
        let stmt = try prepare("""
        SELECT account_id, payload_json
        FROM published_credential_identities;
        """)
        var result: [String: Set<PublishedCredentialIdentity>] = [:]
        let decoder = JSONDecoder()
        while try stmt.step() == .row {
            guard let accountID = stmt.text(at: 0),
                  let blob = stmt.data(at: 1),
                  let items = try? decoder.decode([PublishedCredentialIdentity].self, from: blob) else {
                throw VaultStorageError.stepFailed("Unable to recover the published identity inventory")
            }
            result[accountID] = Set(items)
        }
        return result
    }

    // MARK: - Persisted Equivalent Domains (`/api/sync` `DomainsResponse`)

    /// Replaces the persisted equivalent-domain groups for `accountID` inside the active transaction
    /// and marks `.autofillSnapshot` for a structural rebuild without forcing a search index rebuild.
    func setEquivalentDomainsInCurrentTransaction(
        accountID: String,
        equivalentDomains: [[String]],
        at date: Date = Date()
    ) throws {
        guard !accountID.isEmpty else { return }
        let payload = try JSONEncoder().encode(equivalentDomains)
        let stmt = try prepareWrite("""
        INSERT INTO account_equivalent_domains (account_id, domains_json, updated_at)
        VALUES (?1, ?2, ?3)
        ON CONFLICT(account_id) DO UPDATE SET
            domains_json = excluded.domains_json,
            updated_at = excluded.updated_at;
        """)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(payload, at: 2)
        try stmt.bind(date.timeIntervalSince1970, at: 3)
        try stmt.stepDone()
        try bumpVaultRevisionInCurrentTransaction(
            accountID: accountID,
            dirtyTargets: [.autofillSnapshot],
            changedIDs: [],
            affectsSearch: false,
            at: date
        )
    }

    /// Replaces the persisted equivalent-domain groups for `accountID`.
    public func setEquivalentDomains(
        accountID: String,
        equivalentDomains: [[String]],
        at date: Date = Date()
    ) throws {
        try transaction {
            try setEquivalentDomainsInCurrentTransaction(
                accountID: accountID,
                equivalentDomains: equivalentDomains,
                at: date
            )
        }
    }

    /// Loads the persisted equivalent-domain groups for `accountID` (empty when none synced yet).
    public func equivalentDomains(accountID: String) throws -> [[String]] {
        guard !accountID.isEmpty else { return [] }
        let stmt = try prepare("""
        SELECT domains_json
        FROM account_equivalent_domains
        WHERE account_id = ?1;
        """)
        try stmt.bind(accountID, at: 1)
        guard try stmt.step() == .row,
              let blob = stmt.data(at: 0),
              let groups = try? JSONDecoder().decode([[String]].self, from: blob) else {
            return []
        }
        return groups
    }
}
