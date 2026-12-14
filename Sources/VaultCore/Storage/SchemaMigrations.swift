import Foundation
import SQLCipher
import VaultPrimitives

/// Deterministic `PRAGMA user_version`-driven schema migration engine for `VaultDatabase`.
public enum SchemaMigrations {
    /// Current schema version expected by `VaultStorage`.
    public static let currentVersion: Int = 11

    /// Reads the database's `PRAGMA user_version`.
    static func userVersion(of db: OpaquePointer) throws -> Int {
        let stmt = try SQLiteStatement(db: db, sql: "PRAGMA user_version;")
        guard try stmt.step() == .row, let version = stmt.int(at: 0) else {
            throw VaultStorageError.migrationFailed(0, "Unable to read PRAGMA user_version")
        }
        return version
    }

    /// Migrates `db` forward from its current `PRAGMA user_version` to `currentVersion`.
    /// Each version step executes inside an atomic `BEGIN IMMEDIATE` transaction.
    static func migrate(_ db: OpaquePointer) throws {
        let existing = try userVersion(of: db)
        if existing == currentVersion {
            return
        }
        if existing > currentVersion {
            throw VaultStorageError.migrationFailed(
                existing,
                "Database schema version \(existing) is newer than supported version \(currentVersion)"
            )
        }

        for targetVersion in (existing + 1)...currentVersion {
            try applyMigration(version: targetVersion, to: db)
        }
    }

    private static func applyMigration(version: Int, to db: OpaquePointer) throws {
        do {
            try VaultDatabase.exec(db, "BEGIN IMMEDIATE TRANSACTION;")
        } catch {
            throw VaultStorageError.migrationFailed(version, "Failed to begin migration transaction: \(error)")
        }

        do {
            switch version {
            case 1:
                try applyV1Schema(db)
            case 2:
                try applyV2Schema(db)
            case 3:
                try applyV3Schema(db)
            case 4:
                try applyV4Schema(db)
            case 5:
                try applyV5Schema(db)
            case 6:
                try applyV6Schema(db)
            case 7:
                try applyV7Schema(db)
            case 8:
                try applyV8Schema(db)
            case 9:
                try applyV9Schema(db)
            case 10:
                try applyV10Schema(db)
            case 11:
                try applyV11Schema(db)
            default:
                throw VaultStorageError.migrationFailed(version, "Unknown migration version \(version)")
            }
            try VaultDatabase.exec(db, "PRAGMA user_version = \(version);")
            try VaultDatabase.exec(db, "COMMIT;")
        } catch let error as VaultStorageError {
            try? VaultDatabase.exec(db, "ROLLBACK;")
            if case .migrationFailed = error {
                throw error
            }
            throw VaultStorageError.migrationFailed(version, "\(error)")
        } catch {
            try? VaultDatabase.exec(db, "ROLLBACK;")
            throw VaultStorageError.migrationFailed(version, "\(error)")
        }
    }

    private static func applyV1Schema(_ db: OpaquePointer) throws {
        let sshType = CipherType.sshKey.rawValue

        let ddl = """
        CREATE TABLE IF NOT EXISTS account (
            id TEXT PRIMARY KEY,
            email TEXT,
            server_url TEXT,
            identity_url TEXT,
            api_url TEXT,
            kdf_type INTEGER,
            kdf_iterations INTEGER,
            kdf_memory INTEGER,
            kdf_parallelism INTEGER,
            revision_date TEXT,
            security_stamp TEXT,
            enc_user_key TEXT,
            enc_private_key TEXT
        );

        CREATE TABLE IF NOT EXISTS account_session (
            account_id TEXT PRIMARY KEY NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            session_id TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 0 CHECK(is_active IN (0, 1)),
            updated_at REAL NOT NULL
        );

        CREATE UNIQUE INDEX IF NOT EXISTS idx_account_session_single_active
            ON account_session(is_active) WHERE is_active = 1;

        CREATE TABLE IF NOT EXISTS cipher (
            id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            type INTEGER NOT NULL,
            folder_id TEXT,
            organization_id TEXT,
            favorite INTEGER NOT NULL DEFAULT 0,
            reprompt INTEGER NOT NULL DEFAULT 0,
            edit INTEGER NOT NULL DEFAULT 1,
            view_password INTEGER NOT NULL DEFAULT 1,
            revision_date TEXT NOT NULL,
            creation_date TEXT NOT NULL,
            deleted_date TEXT,
            archived_date TEXT,
            enc_name TEXT,
            enc_notes TEXT,
            enc_blob TEXT,
            enc_cipher_key TEXT,
            PRIMARY KEY(account_id, id),
            FOREIGN KEY(account_id) REFERENCES account(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_cipher_account
            ON cipher(account_id);
        CREATE INDEX IF NOT EXISTS idx_cipher_folder
            ON cipher(account_id, folder_id);
        CREATE INDEX IF NOT EXISTS idx_cipher_scope
            ON cipher(account_id, deleted_date, archived_date, revision_date DESC);
        CREATE INDEX IF NOT EXISTS idx_cipher_organization
            ON cipher(account_id, organization_id);

        CREATE TABLE IF NOT EXISTS cipher_blind_index (
            account_id TEXT NOT NULL,
            cipher_id TEXT NOT NULL,
            scope TEXT NOT NULL,
            token_hash BLOB NOT NULL,
            PRIMARY KEY(account_id, cipher_id, scope, token_hash),
            FOREIGN KEY(account_id, cipher_id) REFERENCES cipher(account_id, id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_blind_lookup
            ON cipher_blind_index(account_id, scope, token_hash, cipher_id);

        CREATE TABLE IF NOT EXISTS folder (
            id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            enc_name TEXT,
            revision_date TEXT NOT NULL,
            PRIMARY KEY(account_id, id),
            FOREIGN KEY(account_id) REFERENCES account(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_folder_account
            ON folder(account_id);

        CREATE TABLE IF NOT EXISTS organization (
            id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            name TEXT,
            enc_org_key TEXT,
            status INTEGER NOT NULL DEFAULT 2,
            enabled INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY(account_id, id),
            FOREIGN KEY(account_id) REFERENCES account(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_organization_account
            ON organization(account_id);

        CREATE TABLE IF NOT EXISTS collection (
            id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            organization_id TEXT NOT NULL,
            enc_name TEXT,
            PRIMARY KEY(account_id, id),
            FOREIGN KEY(account_id) REFERENCES account(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_collection_account
            ON collection(account_id, organization_id);

        CREATE TABLE IF NOT EXISTS attachment (
            id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            cipher_id TEXT NOT NULL,
            enc_key TEXT,
            enc_file_name TEXT,
            file_size INTEGER,
            url TEXT,
            PRIMARY KEY(account_id, cipher_id, id),
            FOREIGN KEY(account_id, cipher_id) REFERENCES cipher(account_id, id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_attachment_cipher
            ON attachment(account_id, cipher_id);

        CREATE TABLE IF NOT EXISTS send (
            id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            enc_blob TEXT NOT NULL,
            PRIMARY KEY(account_id, id),
            FOREIGN KEY(account_id) REFERENCES account(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS send_cache_state (
            account_id TEXT PRIMARY KEY NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            generation INTEGER NOT NULL,
            is_complete INTEGER NOT NULL CHECK(is_complete IN (0, 1))
        );

        CREATE TABLE IF NOT EXISTS sync_state (
            account_id TEXT PRIMARY KEY NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            last_revision_date TEXT,
            last_security_stamp TEXT,
            last_full_sync_at TEXT
        );

        CREATE TABLE IF NOT EXISTS entity_id_alias (
            account_id TEXT NOT NULL,
            local_id TEXT NOT NULL,
            server_id TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(account_id, local_id),
            FOREIGN KEY(account_id) REFERENCES account(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS outbox (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account_id TEXT NOT NULL,
            op_type TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            folder_id TEXT,
            payload_json TEXT NOT NULL,
            last_known_revision_date TEXT,
            base_payload_json TEXT,
            issue TEXT,
            created_at REAL NOT NULL,
            FOREIGN KEY(account_id) REFERENCES account(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_outbox_account
            ON outbox(account_id, id);
        CREATE INDEX IF NOT EXISTS idx_outbox_entity
            ON outbox(account_id, entity_type, entity_id);
        CREATE INDEX IF NOT EXISTS idx_outbox_folder
            ON outbox(account_id, folder_id);

        CREATE TABLE IF NOT EXISTS passkey_import_receipt (
            id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            outbox_id INTEGER,
            completed INTEGER NOT NULL DEFAULT 0 CHECK(completed IN (0, 1)),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(account_id, id),
            UNIQUE(outbox_id),
            FOREIGN KEY(account_id) REFERENCES account(id) ON DELETE CASCADE,
            FOREIGN KEY(outbox_id) REFERENCES outbox(id) ON DELETE SET NULL
        );

        CREATE TABLE IF NOT EXISTS recent_use (
            account_id TEXT NOT NULL,
            cipher_id TEXT NOT NULL,
            context TEXT NOT NULL,
            used_at REAL NOT NULL,
            UNIQUE(account_id, cipher_id, context),
            FOREIGN KEY(account_id, cipher_id) REFERENCES cipher(account_id, id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_recent_use_account
            ON recent_use(account_id, used_at DESC);

        CREATE TABLE IF NOT EXISTS generator_history (
            account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            id TEXT NOT NULL,
            payload TEXT NOT NULL,
            PRIMARY KEY(account_id, id)
        );

        CREATE TABLE IF NOT EXISTS ssh_agent_public_identity (
            account_id TEXT NOT NULL,
            cipher_id TEXT NOT NULL,
            name TEXT NOT NULL,
            public_key TEXT NOT NULL,
            PRIMARY KEY(account_id, cipher_id),
            FOREIGN KEY(account_id, cipher_id) REFERENCES cipher(account_id, id) ON DELETE CASCADE
        );

        CREATE TRIGGER IF NOT EXISTS ssh_agent_invalidate_cipher AFTER UPDATE ON cipher
        WHEN OLD.type = \(sshType) AND (
            OLD.enc_blob IS NOT NEW.enc_blob
            OR OLD.enc_name IS NOT NEW.enc_name
            OR OLD.enc_cipher_key IS NOT NEW.enc_cipher_key
            OR OLD.revision_date IS NOT NEW.revision_date
            OR OLD.deleted_date IS NOT NEW.deleted_date
            OR OLD.archived_date IS NOT NEW.archived_date
            OR OLD.view_password IS NOT NEW.view_password
            OR OLD.reprompt IS NOT NEW.reprompt
            OR OLD.organization_id IS NOT NEW.organization_id
            OR OLD.type IS NOT NEW.type
        ) BEGIN
            DELETE FROM ssh_agent_public_identity
            WHERE account_id = OLD.account_id AND cipher_id = OLD.id;
        END;

        CREATE TRIGGER IF NOT EXISTS ssh_agent_invalidate_organization_update AFTER UPDATE ON organization
        WHEN OLD.enc_org_key IS NOT NEW.enc_org_key
          OR OLD.enabled IS NOT NEW.enabled
          OR OLD.status IS NOT NEW.status BEGIN
            DELETE FROM ssh_agent_public_identity
            WHERE account_id = OLD.account_id AND cipher_id IN (
                SELECT id FROM cipher
                WHERE account_id = OLD.account_id AND organization_id = OLD.id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS ssh_agent_invalidate_organization_delete AFTER DELETE ON organization BEGIN
            DELETE FROM ssh_agent_public_identity
            WHERE account_id = OLD.account_id AND cipher_id IN (
                SELECT id FROM cipher
                WHERE account_id = OLD.account_id AND organization_id = OLD.id
            );
        END;
        """

        try VaultDatabase.exec(db, ddl)
    }

    private static func applyV2Schema(_ db: OpaquePointer) throws {
        let ddl = """
        CREATE TABLE IF NOT EXISTS app_preference (
            key TEXT PRIMARY KEY NOT NULL,
            value_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """
        try VaultDatabase.exec(db, ddl)
    }

    /// V3 least-privilege hardening: removes OAuth `refresh_token` from `account_session`
    /// and drops `remembered_device` so read-only AutoFill extensions never gain access to
    /// long-lived session credentials stored in SQLCipher.
    private static func applyV3Schema(_ db: OpaquePointer) throws {
        try VaultDatabase.exec(db, "DROP TABLE IF EXISTS remembered_device;")

        // Check whether an older dev database still carries legacy columns on `account_session`.
        let pragmaStmt = try SQLiteStatement(db: db, sql: "PRAGMA table_info(account_session);")
        var hasLegacyColumn = false
        while try pragmaStmt.step() == .row {
            let name = pragmaStmt.text(at: 1)
            if name == "refresh_token" || name == "biometric_envelope" {
                hasLegacyColumn = true
                break
            }
        }
        guard hasLegacyColumn else { return }

        let rebuild = """
        CREATE TABLE account_session_v3 (
            account_id TEXT PRIMARY KEY NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            session_id TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 0 CHECK(is_active IN (0, 1)),
            updated_at REAL NOT NULL
        );
        INSERT INTO account_session_v3 (account_id, session_id, is_active, updated_at)
        SELECT account_id, session_id, is_active, updated_at
        FROM account_session;
        DROP TABLE account_session;
        ALTER TABLE account_session_v3 RENAME TO account_session;
        CREATE UNIQUE INDEX IF NOT EXISTS idx_account_session_single_active
            ON account_session(is_active) WHERE is_active = 1;
        """
        try VaultDatabase.exec(db, rebuild)
    }

    /// V4 schema fix: scopes `attachment` primary key to `(account_id, cipher_id, id)` so two
    /// ciphers in the same account that share an attachment identifier do not overwrite each other.
    private static func applyV4Schema(_ db: OpaquePointer) throws {
        let pragmaStmt = try SQLiteStatement(db: db, sql: "PRAGMA table_info(attachment);")
        var pkColumns: [(order: Int, name: String)] = []
        while try pragmaStmt.step() == .row {
            if let name = pragmaStmt.text(at: 1),
               let pkOrder = pragmaStmt.int(at: 5),
               pkOrder > 0 {
                pkColumns.append((pkOrder, name))
            }
        }
        let orderedPK = pkColumns.sorted { $0.order < $1.order }.map(\.name)
        if orderedPK == ["account_id", "cipher_id", "id"] {
            return
        }

        let rebuild = """
        CREATE TABLE attachment_v4 (
            id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            cipher_id TEXT NOT NULL,
            enc_key TEXT,
            enc_file_name TEXT,
            file_size INTEGER,
            url TEXT,
            PRIMARY KEY(account_id, cipher_id, id),
            FOREIGN KEY(account_id, cipher_id) REFERENCES cipher(account_id, id) ON DELETE CASCADE
        );
        INSERT INTO attachment_v4 (id, account_id, cipher_id, enc_key, enc_file_name, file_size, url)
        SELECT id, account_id, cipher_id, enc_key, enc_file_name, file_size, url
        FROM attachment;
        DROP TABLE attachment;
        ALTER TABLE attachment_v4 RENAME TO attachment;
        CREATE INDEX IF NOT EXISTS idx_attachment_cipher
            ON attachment(account_id, cipher_id);
        """
        try VaultDatabase.exec(db, rebuild)
    }

    /// V5 schema upgrade (historical): previously added FTS5 tables to the main DB.
    /// Superseded by V6 which moves decrypted search metadata into a per-account
    /// `HKDF(UserKey)`-encrypted `VaultSearchIndexDatabase`.
    private static func applyV5Schema(_ db: OpaquePointer) throws {
        _ = db
    }

    /// V6 schema upgrade: purges any legacy plaintext `cipher_fts` / `cipher_search_meta` tables
    /// and triggers from the device-Keychain-encrypted main database (under `PRAGMA secure_delete = ON`)
    /// so decrypted titles, usernames, URIs, and notes live strictly inside the per-account
    /// `HKDF(UserKey)`-encrypted `VaultSearchIndexDatabase`.
    private static func applyV6Schema(_ db: OpaquePointer) throws {
        let cleanupDDL = """
        DROP TRIGGER IF EXISTS cipher_search_cleanup_on_cipher_delete;
        DROP TRIGGER IF EXISTS cipher_search_cleanup_on_account_delete;
        DROP TABLE IF EXISTS cipher_fts;
        DROP TABLE IF EXISTS cipher_search_meta;
        """
        try VaultDatabase.exec(db, cleanupDDL)
    }

    /// V7 schema upgrade: adds durable per-account `vault_revision` and `projection_cursor`
    /// control tables so all derived projections (`.ovsnap`, `recents.ovrec`, SSH `identities.bin`,
    /// and `ASCredentialIdentityStore`) reconcile deterministically and self-heal after crashes.
    private static func applyV7Schema(_ db: OpaquePointer) throws {
        let projectionControlDDL = """
        CREATE TABLE IF NOT EXISTS vault_revision (
            account_id TEXT PRIMARY KEY NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            revision INTEGER NOT NULL DEFAULT 0,
            autofill_snapshot_rev INTEGER NOT NULL DEFAULT 0,
            autofill_recents_rev INTEGER NOT NULL DEFAULT 0,
            ssh_identities_rev INTEGER NOT NULL DEFAULT 0,
            os_credential_store_rev INTEGER NOT NULL DEFAULT 0,
            updated_at REAL NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS projection_cursor (
            account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            target TEXT NOT NULL,
            applied_revision INTEGER NOT NULL DEFAULT 0,
            updated_at REAL NOT NULL DEFAULT 0,
            PRIMARY KEY(account_id, target)
        );
        """
        try VaultDatabase.exec(db, projectionControlDDL)
    }

    /// V8 schema upgrade:
    /// - Persists per-account published OS AutoFill credential identities inside the app-private
    ///   SQLCipher database so cold-launch `replaceAll` for one unlocked account preserves
    ///   already-published QuickType identities belonging to other signed-in (even locked) accounts.
    /// - Persists per-account Bitwarden equivalent-domain groups from `/api/sync` so `.ovsnap v3`
    ///   snapshots propagate them into `VaultReader`'s `EquivalentDomainMatcher`.
    private static func applyV8Schema(_ db: OpaquePointer) throws {
        let ddl = """
        CREATE TABLE IF NOT EXISTS published_credential_identities (
            account_id TEXT PRIMARY KEY NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            payload_json BLOB NOT NULL,
            updated_at REAL NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS account_equivalent_domains (
            account_id TEXT PRIMARY KEY NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            domains_json BLOB NOT NULL,
            updated_at REAL NOT NULL DEFAULT 0
        );
        """
        try VaultDatabase.exec(db, ddl)
    }

    // Keep existing local primary keys and all encrypted payloads in place. New accounts
    // get independently allocated IDs. Never combine subjects across server profiles.
    private static func applyV9Schema(_ db: OpaquePointer) throws {
        try VaultDatabase.exec(db, """
        CREATE TABLE server_profile (
            id TEXT PRIMARY KEY NOT NULL,
            base_url TEXT NOT NULL,
            identity_url TEXT NOT NULL,
            api_url TEXT NOT NULL,
            UNIQUE(base_url, identity_url, api_url)
        );
        CREATE TABLE account_binding (
            local_id TEXT PRIMARY KEY NOT NULL,
            profile_id TEXT NOT NULL REFERENCES server_profile(id),
            remote_id TEXT NOT NULL,
            UNIQUE(profile_id, remote_id)
        );
        INSERT INTO server_profile (id, base_url, identity_url, api_url)
        SELECT lower(hex(randomblob(16))), base, auth, api FROM (
            SELECT DISTINCT rtrim(server_url, '/') AS base,
                   coalesce(rtrim(nullif(identity_url, ''), '/'), rtrim(server_url, '/') || '/identity') AS auth,
                   coalesce(rtrim(nullif(api_url, ''), '/'), rtrim(server_url, '/') || '/api') AS api
            FROM account WHERE server_url IS NOT NULL
        );
        INSERT INTO account_binding (local_id, profile_id, remote_id)
        SELECT a.id, p.id, a.id FROM account a JOIN server_profile p
          ON p.base_url = rtrim(a.server_url, '/')
         AND p.identity_url = coalesce(rtrim(nullif(a.identity_url, ''), '/'), p.base_url || '/identity')
         AND p.api_url = coalesce(rtrim(nullif(a.api_url, ''), '/'), p.base_url || '/api');
        CREATE TRIGGER forget_binding AFTER DELETE ON account BEGIN
            DELETE FROM account_binding WHERE local_id = old.id;
        END;
        CREATE TABLE import_folder_receipt (
            account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            receipt_id TEXT NOT NULL,
            local_id TEXT NOT NULL,
            PRIMARY KEY(account_id, receipt_id)
        ) WITHOUT ROWID;
        CREATE TABLE command_attempt (
            command_id INTEGER PRIMARY KEY REFERENCES outbox(id) ON DELETE CASCADE,
            attempt_id TEXT NOT NULL, attempt_count INTEGER NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('inFlight', 'retryScheduled', 'uncertain')),
            next_attempt_at REAL
        );
        CREATE TABLE removal_cleanup (local_id TEXT PRIMARY KEY NOT NULL);
        CREATE TABLE send_alias (
            account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            local_id TEXT NOT NULL,
            server_id TEXT NOT NULL,
            PRIMARY KEY(account_id, local_id), UNIQUE(account_id, server_id)
        ) WITHOUT ROWID;
        CREATE TABLE folder_alias (
            account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            local_id TEXT NOT NULL,
            server_id TEXT NOT NULL,
            PRIMARY KEY(account_id, local_id)
        ) WITHOUT ROWID;
        CREATE UNIQUE INDEX IF NOT EXISTS cipher_remote_binding ON entity_id_alias(account_id, server_id);
        CREATE UNIQUE INDEX folder_remote_binding ON folder_alias(account_id, server_id);
        CREATE TABLE projection_change (
            account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            target TEXT NOT NULL,
            revision INTEGER NOT NULL,
            cipher_id TEXT NOT NULL,
            PRIMARY KEY(account_id, target, cipher_id)
        ) WITHOUT ROWID;
        CREATE INDEX projection_change_range ON projection_change(account_id, target, revision);
        DELETE FROM projection_cursor WHERE target IN ('autofill_snapshot', 'os_credential_store');
        """)
    }

    private static func applyV10Schema(_ db: OpaquePointer) throws {
        try VaultDatabase.exec(db, """
        CREATE TABLE file_upload (
            account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            id TEXT NOT NULL,
            phase TEXT NOT NULL,
            created_at REAL NOT NULL,
            byte_count INTEGER NOT NULL CHECK(byte_count > 0),
            document BLOB NOT NULL,
            PRIMARY KEY(account_id, id)
        ) WITHOUT ROWID;
        CREATE TABLE upload_chunk (
            account_id TEXT NOT NULL, job_id TEXT NOT NULL,
            ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
            bytes BLOB NOT NULL CHECK(length(bytes) BETWEEN 1 AND 524288),
            PRIMARY KEY(account_id, job_id, ordinal),
            FOREIGN KEY(account_id, job_id) REFERENCES file_upload(account_id, id) ON DELETE CASCADE
        ) WITHOUT ROWID;
        CREATE TABLE unverified_send_file (
            account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
            encrypted_key TEXT NOT NULL,
            PRIMARY KEY(account_id, encrypted_key)
        ) WITHOUT ROWID;
        """)
    }

    private static func applyV11Schema(_ db: OpaquePointer) throws {
        // A wire-keyed development store with prior remaps is not an empty
        // binding graph. Never reinterpret, erase or partially convert it.
        let previous = try SQLiteStatement(db: db, sql: """
            SELECT 1 FROM entity_id_alias UNION ALL SELECT 1 FROM folder_alias
            UNION ALL SELECT 1 FROM send_alias LIMIT 1;
            """)
        guard try previous.step() == .done else {
            throw VaultStorageError.migrationFailed(11, "This development store contains remapped entity IDs. Open it with its matching build; a separate data conversion is required.")
        }
        try VaultDatabase.exec(db, """
            DROP TABLE entity_id_alias;
            DROP TABLE folder_alias;
            DROP TABLE send_alias;
            CREATE TABLE entity_binding (
                account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
                entity_type TEXT NOT NULL CHECK(entity_type IN ('cipher','folder','send')),
                local_id TEXT NOT NULL CHECK(length(local_id) > 0),
                server_id TEXT NOT NULL CHECK(length(server_id) > 0),
                PRIMARY KEY(account_id, entity_type, local_id),
                UNIQUE(account_id, entity_type, server_id)
            ) WITHOUT ROWID;
            CREATE TRIGGER immutable_entity_binding BEFORE UPDATE ON entity_binding BEGIN
                SELECT RAISE(ABORT, 'Entity bindings cannot be reassigned');
            END;
            CREATE TRIGGER immutable_command_target BEFORE UPDATE OF entity_id, entity_type, account_id ON outbox
            WHEN NEW.entity_id <> OLD.entity_id OR NEW.entity_type <> OLD.entity_type OR NEW.account_id <> OLD.account_id BEGIN
                SELECT RAISE(ABORT, 'Command targets cannot be reassigned');
            END;
            """)
    }
}
