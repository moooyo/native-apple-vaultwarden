import Foundation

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
    /// Monotonically increments `vault_revision.revision` for `accountID` and advances ONLY
    /// the target-specific required revision columns specified in `dirtyTargets`.
    /// Must be invoked inside an active write transaction when paired with data mutations.
    @discardableResult
    func bumpVaultRevisionInCurrentTransaction(
        accountID: String,
        dirtyTargets: ProjectionTargetSet,
        at date: Date = Date()
    ) throws -> UInt64 {
        guard !accountID.isEmpty, !dirtyTargets.isEmpty else { return 0 }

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

        let nextRev = currentRev &+ 1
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
        at date: Date = Date()
    ) throws {
        guard !accountID.isEmpty else { return }
        try transaction {
            let stmt = try prepareWrite("""
            INSERT INTO projection_cursor (account_id, target, applied_revision, updated_at)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(account_id, target) DO UPDATE SET
                applied_revision = MAX(projection_cursor.applied_revision, excluded.applied_revision),
                updated_at = excluded.updated_at;
            """)
            try stmt.bind(accountID, at: 1)
            try stmt.bind(target.rawValue, at: 2)
            try stmt.bind(Int64(bitPattern: appliedRevision), at: 3)
            try stmt.bind(date.timeIntervalSince1970, at: 4)
            try stmt.stepDone()
        }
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
}
