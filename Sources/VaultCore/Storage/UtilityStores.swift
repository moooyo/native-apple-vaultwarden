import Foundation
import VaultPrimitives

extension VaultDatabase {
    // MARK: - Recent Use

    /// Records usage of a live local cipher and trims the
    /// account's recent-use log to the 100 most recent entries.
    public func recordUse(
        of cipherID: String,
        accountID: String,
        context: String = "",
        at usedAt: Date = Date()
    ) throws {
        try transaction {
            let insert = try prepare("""
            INSERT INTO recent_use (account_id, cipher_id, context, used_at)
            SELECT account_id, id, ?3, ?4
            FROM cipher
            WHERE account_id = ?1 AND id = ?2
              AND deleted_date IS NULL AND archived_date IS NULL
            ON CONFLICT(account_id, cipher_id, context) DO UPDATE SET
                used_at = excluded.used_at;
            """)
            try insert.bind(accountID, at: 1)
            try insert.bind(cipherID, at: 2)
            try insert.bind(context, at: 3)
            try insert.bind(usedAt, at: 4)
            try insert.stepDone()
            let updatedRecent = try changes() > 0

            let trim = try prepare("""
            DELETE FROM recent_use
            WHERE account_id = ?1
              AND rowid NOT IN (
                  SELECT rowid FROM recent_use
                  WHERE account_id = ?1
                  ORDER BY used_at DESC, rowid DESC
                  LIMIT 100
              );
            """)
            try trim.bind(accountID, at: 1)
            try trim.stepDone()

            if updatedRecent {
                bumpRevisionInCurrentTransaction(accountID: accountID, affectsSearch: false)
            }
        }
    }

    /// Returns distinct recently used active cipher IDs for `accountID`, most recent first.
    public func recentItemIDs(accountID: String, limit: Int) throws -> [String] {
        let boundedLimit = min(max(limit, 0), 100)
        guard boundedLimit > 0 else { return [] }
        let stmt = try prepare("""
        SELECT u.cipher_id
        FROM recent_use AS u
        JOIN cipher AS c ON c.account_id = u.account_id AND c.id = u.cipher_id
        WHERE u.account_id = ?1
          AND c.deleted_date IS NULL AND c.archived_date IS NULL
        GROUP BY u.cipher_id
        ORDER BY MAX(u.used_at) DESC, MAX(u.rowid) DESC
        LIMIT ?2;
        """)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(boundedLimit, at: 2)
        var ids: [String] = []
        while try stmt.step() == .row {
            if let id = stmt.text(at: 0) {
                ids.append(id)
            }
        }
        return ids
    }

    /// Returns recent credential-context uses (non-empty `context`) for active ciphers.
    public func recentCredentialUses(accountID: String) throws -> [RecentUseRow] {
        let stmt = try prepare("""
        SELECT u.account_id, u.cipher_id, u.context, u.used_at
        FROM recent_use AS u
        JOIN cipher AS c ON c.account_id = u.account_id AND c.id = u.cipher_id
        WHERE u.account_id = ?1
          AND u.context <> ''
          AND c.deleted_date IS NULL AND c.archived_date IS NULL
        ORDER BY u.used_at DESC, u.rowid DESC
        LIMIT 100;
        """)
        try stmt.bind(accountID, at: 1)
        var rows: [RecentUseRow] = []
        while try stmt.step() == .row {
            rows.append(RecentUseRow(
                accountID: stmt.text(at: 0) ?? "",
                cipherID: stmt.text(at: 1) ?? "",
                context: stmt.text(at: 2) ?? "",
                usedAt: stmt.date(at: 3) ?? Date(timeIntervalSince1970: 0)
            ))
        }
        return rows
    }

    // MARK: - Generator History

    /// Persists an encrypted password-generator history entry and trims history to `limit`.
    public func insertGeneration(
        _ payload: String,
        id: UUID,
        accountID: String,
        limit: Int
    ) throws {
        let boundedLimit = max(limit, 0)
        try transaction {
            if boundedLimit > 0 {
                let insert = try prepare("""
                INSERT OR IGNORE INTO generator_history (account_id, id, payload)
                VALUES (?1, ?2, ?3);
                """)
                try insert.bind(accountID, at: 1)
                try insert.bind(id.uuidString, at: 2)
                try insert.bind(payload, at: 3)
                try insert.stepDone()
            }

            let trim = try prepare("""
            DELETE FROM generator_history
            WHERE account_id = ?1
              AND rowid NOT IN (
                  SELECT rowid FROM generator_history
                  WHERE account_id = ?1
                  ORDER BY rowid DESC
                  LIMIT ?2
              );
            """)
            try trim.bind(accountID, at: 1)
            try trim.bind(boundedLimit, at: 2)
            try trim.stepDone()
        }
    }

    /// Returns encrypted generator history payloads for `accountID`, newest first.
    public func encryptedGenerationHistory(accountID: String) throws -> [String] {
        let stmt = try prepare("""
        SELECT payload
        FROM generator_history
        WHERE account_id = ?1
        ORDER BY rowid DESC;
        """)
        try stmt.bind(accountID, at: 1)
        var payloads: [String] = []
        while try stmt.step() == .row {
            guard let value = stmt.text(at: 0) else {
                throw VaultStorageError.stepFailed("Missing generator history payload")
            }
            payloads.append(value)
        }
        return payloads
    }

    /// Clears all encrypted generator history entries for `accountID`.
    public func clearGenerationHistory(accountID: String) throws {
        try transaction {
            let stmt = try prepare("DELETE FROM generator_history WHERE account_id = ?1;")
            try stmt.bind(accountID, at: 1)
            try stmt.stepDone()
        }
    }

    // MARK: - SSH Agent Public Identity Cache

    /// Atomically replaces cached SSH public identities for `accountID`.
    /// Entries are automatically invalidated by SQLite triggers when the backing `cipher`
    /// or `organization` changes.
    public func replaceSSHPublicIdentities(
        _ entries: [SSHPublicIdentityRow],
        accountID: String
    ) throws {
        guard entries.allSatisfy({ $0.accountID == accountID }) else {
            throw VaultStorageError.stepFailed("SSH public identity account ID mismatch")
        }

        try transaction {
            let clear = try prepare("""
            DELETE FROM ssh_agent_public_identity WHERE account_id = ?1;
            """)
            try clear.bind(accountID, at: 1)
            try clear.stepDone()

            guard !entries.isEmpty else { return }

            let insert = try prepare("""
            INSERT INTO ssh_agent_public_identity (account_id, cipher_id, name, public_key)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(account_id, cipher_id) DO UPDATE SET
                name = excluded.name,
                public_key = excluded.public_key;
            """)
            for entry in entries {
                try insert.bind(entry.accountID, at: 1)
                try insert.bind(entry.cipherID, at: 2)
                try insert.bind(entry.name, at: 3)
                try insert.bind(entry.publicKey, at: 4)
                try insert.stepDone()
                try insert.reset()
            }
        }
    }

    /// Returns cached SSH public identities for active, eligible SSH key ciphers of `accountID`.
    public func sshPublicIdentities(accountID: String) throws -> [SSHPublicIdentityRow] {
        let stmt = try prepare("""
        SELECT idx.account_id, idx.cipher_id, idx.name, idx.public_key
        FROM ssh_agent_public_identity AS idx
        JOIN cipher AS c ON c.account_id = idx.account_id AND c.id = idx.cipher_id
        WHERE idx.account_id = ?1
          AND c.type = ?2
          AND c.deleted_date IS NULL
          AND c.archived_date IS NULL
          AND c.view_password = 1
          AND c.reprompt = 0
        ORDER BY c.revision_order_key DESC, c.id ASC;
        """)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(CipherType.sshKey.rawValue, at: 2)
        var rows: [SSHPublicIdentityRow] = []
        while try stmt.step() == .row {
            rows.append(SSHPublicIdentityRow(
                accountID: stmt.text(at: 0) ?? "",
                cipherID: stmt.text(at: 1) ?? "",
                name: stmt.text(at: 2) ?? "",
                publicKey: stmt.text(at: 3) ?? ""
            ))
        }
        return rows
    }

    // MARK: - Core Policy Preferences (`app_preference`)

    /// Reads the raw JSON value stored for `key` in `app_preference`.
    public func preferenceJSON(forKey key: String) throws -> String? {
        let stmt = try prepare("SELECT value_json FROM app_preference WHERE key = ?1;")
        try stmt.bind(key, at: 1)
        guard try stmt.step() == .row else { return nil }
        return stmt.text(at: 0)
    }

    /// Upserts a JSON-encoded preference value into `app_preference`.
    public func setPreferenceJSON(
        _ valueJSON: String,
        forKey key: String,
        at updatedAt: Date = Date()
    ) throws {
        try transaction {
            let stmt = try prepare("""
            INSERT INTO app_preference (key, value_json, updated_at)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(key) DO UPDATE SET
                value_json = excluded.value_json,
                updated_at = excluded.updated_at;
            """)
            try stmt.bind(key, at: 1)
            try stmt.bind(valueJSON, at: 2)
            try stmt.bind(BitwardenJSON.formatISO8601Date(updatedAt), at: 3)
            try stmt.stepDone()
        }
    }

    /// Returns all persisted preference key-value JSON pairs.
    public func allPreferences() throws -> [String: String] {
        let stmt = try prepare("SELECT key, value_json FROM app_preference;")
        var result: [String: String] = [:]
        while try stmt.step() == .row {
            if let key = stmt.text(at: 0), let val = stmt.text(at: 1) {
                result[key] = val
            }
        }
        return result
    }

    // MARK: - Sync State

    /// Reads the sync watermark row for `accountID`.
    public func syncState(accountID: String) throws -> SyncStateRow? {
        let stmt = try prepare("""
        SELECT account_id, last_revision_date, last_security_stamp, last_full_sync_at
        FROM sync_state
        WHERE account_id = ?1
        LIMIT 1;
        """)
        try stmt.bind(accountID, at: 1)
        guard try stmt.step() == .row else { return nil }
        return SyncStateRow(
            accountID: stmt.text(at: 0) ?? "",
            lastRevisionDate: stmt.text(at: 1),
            lastSecurityStamp: stmt.text(at: 2),
            lastFullSyncAt: stmt.text(at: 3)
        )
    }

    /// Upserts the sync watermark row for `state.accountID`.
    public func setSyncState(_ state: SyncStateRow) throws {
        try transaction {
            try setSyncStateInCurrentTransaction(state)
        }
    }

    func setSyncStateInCurrentTransaction(_ state: SyncStateRow) throws {
        let stmt = try prepare("""
        INSERT INTO sync_state (
            account_id, last_revision_date, last_security_stamp, last_full_sync_at
        ) VALUES (?1, ?2, ?3, ?4)
        ON CONFLICT(account_id) DO UPDATE SET
            last_revision_date = excluded.last_revision_date,
            last_security_stamp = excluded.last_security_stamp,
            last_full_sync_at = excluded.last_full_sync_at;
        """)
        try stmt.bind(state.accountID, at: 1)
        try stmt.bind(state.lastRevisionDate, at: 2)
        try stmt.bind(state.lastSecurityStamp, at: 3)
        try stmt.bind(state.lastFullSyncAt, at: 4)
        try stmt.stepDone()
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
            let stmt = try prepare("""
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
            let stmt = try prepare("""
            DELETE FROM published_credential_identities
            WHERE account_id = ?1;
            """)
            try stmt.bind(accountID, at: 1)
            try stmt.stepDone()
        }
    }

    /// Atomically removes all persisted published credential identities across every account.
    public func clearAllPublishedCredentialIdentities() throws {
        try transaction {
            let stmt = try prepare("DELETE FROM published_credential_identities;")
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

    /// Replaces the persisted equivalent-domain groups for `accountID` inside the active transaction.
    func setEquivalentDomainsInCurrentTransaction(
        accountID: String,
        equivalentDomains: [[String]],
        at date: Date = Date()
    ) throws {
        guard !accountID.isEmpty else { return }
        let payload = try JSONEncoder().encode(equivalentDomains)
        let stmt = try prepare("""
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
        bumpRevisionInCurrentTransaction(accountID: accountID, affectsSearch: false)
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
