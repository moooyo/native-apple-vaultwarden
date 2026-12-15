import Foundation
import SQLCipher
import VaultPrimitives

/// Clean baseline schema initializer for `VaultDatabase`.
/// Local SQLCipher tables are a rebuildable encrypted cache backed by Vaultwarden as source of truth.
public enum SchemaMigrations {
    /// Current schema version expected by `VaultStorage`.
    public static let currentVersion: Int = 1

    /// Reads the database's `PRAGMA user_version`.
    static func userVersion(of db: OpaquePointer) throws -> Int {
        let stmt = try SQLiteStatement(db: db, sql: "PRAGMA user_version;")
        guard try stmt.step() == .row, let version = stmt.int(at: 0) else {
            throw VaultStorageError.migrationFailed(0, "Unable to read PRAGMA user_version")
        }
        return version
    }

    /// Initializes the baseline schema when `PRAGMA user_version == 0`, rejecting newer versions.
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

        do {
            try VaultDatabase.exec(db, "BEGIN IMMEDIATE TRANSACTION;")
        } catch {
            throw VaultStorageError.migrationFailed(currentVersion, "Failed to begin migration transaction: \(error)")
        }

        do {
            try applyBaselineSchema(db)
            try VaultDatabase.exec(db, "PRAGMA user_version = \(currentVersion);")
            try VaultDatabase.exec(db, "COMMIT;")
        } catch let error as VaultStorageError {
            try? VaultDatabase.exec(db, "ROLLBACK;")
            if case .migrationFailed = error {
                throw error
            }
            throw VaultStorageError.migrationFailed(currentVersion, "\(error)")
        } catch {
            try? VaultDatabase.exec(db, "ROLLBACK;")
            throw VaultStorageError.migrationFailed(currentVersion, "\(error)")
        }
    }

    private static func applyBaselineSchema(_ db: OpaquePointer) throws {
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

        CREATE TABLE IF NOT EXISTS server_profile (
            id TEXT PRIMARY KEY NOT NULL,
            base_url TEXT NOT NULL,
            identity_url TEXT NOT NULL,
            api_url TEXT NOT NULL,
            UNIQUE(base_url, identity_url, api_url)
        );

        CREATE TABLE IF NOT EXISTS account_binding (
            local_id TEXT PRIMARY KEY NOT NULL,
            profile_id TEXT NOT NULL REFERENCES server_profile(id),
            remote_id TEXT NOT NULL,
            UNIQUE(profile_id, remote_id)
        );

        CREATE TRIGGER IF NOT EXISTS forget_binding AFTER DELETE ON account BEGIN
            DELETE FROM account_binding WHERE local_id = OLD.id;
        END;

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

        CREATE TABLE IF NOT EXISTS passkey_import_receipt (
            id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            completed INTEGER NOT NULL DEFAULT 0 CHECK(completed IN (0, 1)),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(account_id, id),
            FOREIGN KEY(account_id) REFERENCES account(id) ON DELETE CASCADE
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

        CREATE TABLE IF NOT EXISTS app_preference (
            key TEXT PRIMARY KEY NOT NULL,
            value_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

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
}
