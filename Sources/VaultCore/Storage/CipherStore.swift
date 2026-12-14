import Foundation
import VaultPrimitives

extension VaultDatabase {
    static let cipherSelectColumns = """
    SELECT id, account_id, type, folder_id, organization_id, favorite, reprompt, edit,
           view_password, revision_date, creation_date, deleted_date, archived_date,
           enc_name, enc_notes, enc_blob, enc_cipher_key
    FROM cipher
    """

    static func scopePredicate(for scope: VaultScope, tableAlias: String? = nil) -> String {
        let prefix = tableAlias.map { "\($0)." } ?? ""
        switch scope {
        case .active:
            return "\(prefix)deleted_date IS NULL AND \(prefix)archived_date IS NULL"
        case .archived:
            return "\(prefix)deleted_date IS NULL AND \(prefix)archived_date IS NOT NULL"
        case .trashed:
            return "\(prefix)deleted_date IS NOT NULL"
        case .all:
            return "1 = 1"
        }
    }

    // MARK: - Ciphers

    /// Inserts or updates cipher rows atomically.
    public func upsertCiphers(_ rows: [CipherRow]) throws {
        guard !rows.isEmpty else { return }
        try transaction {
            try upsertCiphersInCurrentTransaction(rows)
        }
    }

    func hasRecentUseInCurrentTransaction(cipherID: String, accountID: String) throws -> Bool {
        let stmt = try prepare("""
        SELECT 1
        FROM recent_use
        WHERE account_id = ?1 AND cipher_id = ?2
        LIMIT 1;
        """)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(cipherID, at: 2)
        let exists = try stmt.step() == .row
        try stmt.reset()
        return exists
    }

    func recentUseCipherIDsInCurrentTransaction(accountID: String) throws -> Set<String> {
        let stmt = try prepare("""
        SELECT cipher_id
        FROM recent_use
        WHERE account_id = ?1;
        """)
        try stmt.bind(accountID, at: 1)
        var ids = Set<String>()
        while try stmt.step() == .row {
            if let cipherID = stmt.text(at: 0) {
                ids.insert(cipherID)
            }
        }
        try stmt.reset()
        return ids
    }

    func upsertCiphersInCurrentTransaction(_ rows: [CipherRow]) throws {
        guard !rows.isEmpty else { return }
        let groupedByAccount = Dictionary(grouping: rows, by: \.accountID)
        var recentCipherIDsByAccount: [String: Set<String>] = [:]
        if rows.count > 1 {
            for accountID in groupedByAccount.keys {
                recentCipherIDsByAccount[accountID] = try recentUseCipherIDsInCurrentTransaction(accountID: accountID)
            }
        }

        // Primary-keyed O(log N) lookup avoids full-table scans on single-row acknowledgements
        // and multi-batch imports while still detecting SSH type changes and recent-use visibility changes.
        let singlePriorStmt = rows.count == 1 ? try prepare("""
        SELECT type, (deleted_date IS NULL AND archived_date IS NULL),
               EXISTS(SELECT 1 FROM recent_use WHERE account_id = ?1 AND cipher_id = ?2)
        FROM cipher
        WHERE account_id = ?1 AND id = ?2
        LIMIT 1;
        """) : nil
        let batchPriorStmt = rows.count > 1 ? try prepare("""
        SELECT type, (deleted_date IS NULL AND archived_date IS NULL)
        FROM cipher
        WHERE account_id = ?1 AND id = ?2
        LIMIT 1;
        """) : nil

        let sql = """
        INSERT INTO cipher (
            id, account_id, type, folder_id, organization_id, favorite, reprompt, edit,
            view_password, revision_date, creation_date, deleted_date, archived_date,
            enc_name, enc_notes, enc_blob, enc_cipher_key
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
        ON CONFLICT(account_id, id) DO UPDATE SET
            type = excluded.type,
            folder_id = excluded.folder_id,
            organization_id = excluded.organization_id,
            favorite = excluded.favorite,
            reprompt = excluded.reprompt,
            edit = excluded.edit,
            view_password = excluded.view_password,
            revision_date = excluded.revision_date,
            creation_date = excluded.creation_date,
            deleted_date = excluded.deleted_date,
            archived_date = excluded.archived_date,
            enc_name = excluded.enc_name,
            enc_notes = excluded.enc_notes,
            enc_blob = excluded.enc_blob,
            enc_cipher_key = excluded.enc_cipher_key;
        """
        let stmt = try prepareWrite(sql)
        var dirtyByAccount: [String: ProjectionTargetSet] = [:]
        for row in rows {
            var targets = dirtyByAccount[row.accountID] ?? [.autofillSnapshot, .osCredentialStore]
            if row.type == CipherType.sshKey.rawValue {
                targets.insert(.sshIdentities)
            }
            if let singlePriorStmt {
                try singlePriorStmt.bind(row.accountID, at: 1)
                try singlePriorStmt.bind(row.id, at: 2)
                if try singlePriorStmt.step() == .row {
                    if singlePriorStmt.int(at: 0) == CipherType.sshKey.rawValue {
                        targets.insert(.sshIdentities)
                    }
                    if singlePriorStmt.bool(at: 2) == true, let wasActive = singlePriorStmt.bool(at: 1) {
                        let isActive = row.deletedDate == nil && row.archivedDate == nil
                        if wasActive != isActive {
                            targets.insert(.autofillRecents)
                        }
                    }
                }
                try singlePriorStmt.reset()
            } else if let batchPriorStmt {
                let checkPreviousSSH = !targets.contains(.sshIdentities)
                let checkRecentVisibility = !targets.contains(.autofillRecents)
                    && (recentCipherIDsByAccount[row.accountID]?.contains(row.id) == true)
                if checkPreviousSSH || checkRecentVisibility {
                    try batchPriorStmt.bind(row.accountID, at: 1)
                    try batchPriorStmt.bind(row.id, at: 2)
                    if try batchPriorStmt.step() == .row {
                        if checkPreviousSSH, batchPriorStmt.int(at: 0) == CipherType.sshKey.rawValue {
                            targets.insert(.sshIdentities)
                        }
                        if checkRecentVisibility, let wasActive = batchPriorStmt.bool(at: 1) {
                            let isActive = row.deletedDate == nil && row.archivedDate == nil
                            if wasActive != isActive {
                                targets.insert(.autofillRecents)
                            }
                        }
                    }
                    try batchPriorStmt.reset()
                }
            }

            try stmt.bind(row.id, at: 1)
            try stmt.bind(row.accountID, at: 2)
            try stmt.bind(row.type, at: 3)
            try stmt.bind(row.folderID, at: 4)
            try stmt.bind(row.organizationID, at: 5)
            try stmt.bind(row.favorite, at: 6)
            try stmt.bind(row.reprompt, at: 7)
            try stmt.bind(row.edit, at: 8)
            try stmt.bind(row.viewPassword, at: 9)
            try stmt.bind(row.revisionDate, at: 10)
            try stmt.bind(row.creationDate, at: 11)
            try stmt.bind(row.deletedDate, at: 12)
            try stmt.bind(row.archivedDate, at: 13)
            try stmt.bind(row.encName, at: 14)
            try stmt.bind(row.encNotes, at: 15)
            try stmt.bind(row.encBlob, at: 16)
            try stmt.bind(row.encCipherKey, at: 17)
            try stmt.stepDone()
            try stmt.reset()

            dirtyByAccount[row.accountID] = targets
        }

        for (accountID, targets) in dirtyByAccount {
            try bumpVaultRevisionInCurrentTransaction(
                accountID: accountID,
                dirtyTargets: targets,
                changedIDs: groupedByAccount[accountID]?.map(\.id) ?? []
            )
        }
    }

    /// Fetches a single cipher row scoped to `accountID`.
    public func cipher(id: String, accountID: String) throws -> CipherRow? {
        let sql = "\(Self.cipherSelectColumns) WHERE id = ?1 AND account_id = ?2 LIMIT 1;"
        let stmt = try prepare(sql)
        try stmt.bind(id, at: 1)
        try stmt.bind(accountID, at: 2)
        guard try stmt.step() == .row else { return nil }
        return readCipherRow(from: stmt)
    }

    /// Returns ciphers for `accountID` filtered by `scope`, ordered by revision date descending.
    public func ciphers(accountID: String, scope: VaultScope = .active) throws -> [CipherRow] {
        let predicate = Self.scopePredicate(for: scope)
        let sql = """
        \(Self.cipherSelectColumns)
        WHERE account_id = ?1 AND \(predicate)
        ORDER BY revision_order(revision_date) DESC, id ASC;
        """
        let stmt = try prepare(sql)
        try stmt.bind(accountID, at: 1)
        return try collectCipherRows(from: stmt)
    }

    /// Bounded login cipher query ordered by recent usage for memory-constrained extensions.
    public func recentLoginCiphers(
        accountID: String,
        limit: Int,
        maximumBlobBytes: Int = 131_072
    ) throws -> [CipherRow] {
        let boundedLimit = min(max(limit, 0), 500)
        let boundedBlobBytes = min(max(maximumBlobBytes, 1), 1_048_576)
        guard boundedLimit > 0 else { return [] }
        let sql = """
        \(Self.cipherSelectColumns)
        WHERE account_id = ?1 AND type = ?2
          AND deleted_date IS NULL AND archived_date IS NULL
          AND length(CAST(COALESCE(enc_blob, '') AS BLOB)) <= ?4
          AND length(CAST(COALESCE(enc_name, '') AS BLOB)) <= 16384
          AND length(CAST(COALESCE(enc_cipher_key, '') AS BLOB)) <= 16384
        ORDER BY (
            SELECT MAX(u.used_at)
            FROM recent_use AS u
            WHERE u.account_id = cipher.account_id
              AND u.cipher_id = cipher.id
              AND u.context <> ''
        ) DESC, revision_order(revision_date) DESC, id ASC
        LIMIT ?3;
        """
        let stmt = try prepare(sql)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(CipherType.login.rawValue, at: 2)
        try stmt.bind(boundedLimit, at: 3)
        try stmt.bind(boundedBlobBytes, at: 4)
        return try collectCipherRows(from: stmt)
    }

    /// Deletes a cipher row (and cascades blind indexes, attachments, recent uses, SSH index).
    /// Throws `VaultStorageError.notFound` if no matching row exists.
    public func deleteCipher(id: String, accountID: String) throws {
        try transaction {
            let hadRecentUse = try hasRecentUseInCurrentTransaction(cipherID: id, accountID: accountID)
            let stmt = try prepareWrite("DELETE FROM cipher WHERE id = ?1 AND account_id = ?2;")
            try stmt.bind(id, at: 1)
            try stmt.bind(accountID, at: 2)
            try stmt.stepDone()
            if try changes() == 0 {
                throw VaultStorageError.notFound
            }
            var dirtyTargets: ProjectionTargetSet = .allCipherProjections
            if hadRecentUse {
                dirtyTargets.insert(.autofillRecents)
            }
            try bumpVaultRevisionInCurrentTransaction(
                accountID: accountID,
                dirtyTargets: dirtyTargets,
                changedIDs: [id]
            )
        }
    }

    /// Updates `deleted_date` and `archived_date` visibility timestamps on a cipher.
    public func setCipherVisibility(
        id: String,
        accountID: String,
        deletedDate: String?,
        archivedDate: String?
    ) throws {
        try transaction {
            try setCipherVisibilityInCurrentTransaction(
                id: id,
                accountID: accountID,
                deletedDate: deletedDate,
                archivedDate: archivedDate
            )
        }
    }

    func setCipherVisibilityInCurrentTransaction(
        id: String,
        accountID: String,
        deletedDate: String?,
        archivedDate: String?
    ) throws {
        let priorStmt = try prepare("""
        SELECT (deleted_date IS NULL AND archived_date IS NULL),
               EXISTS(SELECT 1 FROM recent_use WHERE account_id = ?2 AND cipher_id = ?1)
        FROM cipher
        WHERE id = ?1 AND account_id = ?2
        LIMIT 1;
        """)
        try priorStmt.bind(id, at: 1)
        try priorStmt.bind(accountID, at: 2)
        let wasActive: Bool?
        let hasRecentUse: Bool
        if try priorStmt.step() == .row {
            wasActive = priorStmt.bool(at: 0)
            hasRecentUse = priorStmt.bool(at: 1) ?? false
        } else {
            wasActive = nil
            hasRecentUse = false
        }
        try priorStmt.reset()

        let stmt = try prepareWrite("""
        UPDATE cipher
        SET deleted_date = ?3, archived_date = ?4
        WHERE id = ?1 AND account_id = ?2;
        """)
        try stmt.bind(id, at: 1)
        try stmt.bind(accountID, at: 2)
        try stmt.bind(deletedDate, at: 3)
        try stmt.bind(archivedDate, at: 4)
        try stmt.stepDone()
        if try changes() == 0 {
            throw VaultStorageError.notFound
        }
        let isActive = deletedDate == nil && archivedDate == nil
        var dirtyTargets: ProjectionTargetSet = .allCipherProjections
        if let wasActive, wasActive != isActive, hasRecentUse {
            dirtyTargets.insert(.autofillRecents)
        }
        try bumpVaultRevisionInCurrentTransaction(
            accountID: accountID,
            dirtyTargets: dirtyTargets,
            changedIDs: [id]
        )
    }

    /// Updates `folder_id` and `favorite` classification fields on a cipher.
    public func setCipherClassification(
        id: String,
        accountID: String,
        folderID: String?,
        favorite: Bool
    ) throws {
        try transaction {
            try setCipherClassificationInCurrentTransaction(
                id: id,
                accountID: accountID,
                folderID: folderID,
                favorite: favorite
            )
        }
    }

    func setCipherClassificationInCurrentTransaction(
        id: String,
        accountID: String,
        folderID: String?,
        favorite: Bool
    ) throws {
        let stmt = try prepareWrite("""
        UPDATE cipher
        SET folder_id = ?3, favorite = ?4
        WHERE id = ?1 AND account_id = ?2;
        """)
        try stmt.bind(id, at: 1)
        try stmt.bind(accountID, at: 2)
        try stmt.bind(folderID, at: 3)
        try stmt.bind(favorite, at: 4)
        try stmt.stepDone()
        if try changes() == 0 {
            throw VaultStorageError.notFound
        }
        try bumpVaultRevisionInCurrentTransaction(
            accountID: accountID,
            dirtyTargets: [.autofillSnapshot, .osCredentialStore], changedIDs: [id]
        )
    }

    func collectCipherRows(from stmt: SQLiteStatement) throws -> [CipherRow] {
        var rows: [CipherRow] = []
        while try stmt.step() == .row {
            rows.append(readCipherRow(from: stmt))
        }
        return rows
    }

    func readCipherRow(from stmt: SQLiteStatement) -> CipherRow {
        CipherRow(
            id: stmt.text(at: 0) ?? "",
            accountID: stmt.text(at: 1) ?? "",
            type: stmt.int(at: 2) ?? 0,
            folderID: stmt.text(at: 3),
            organizationID: stmt.text(at: 4),
            favorite: stmt.bool(at: 5) ?? false,
            reprompt: stmt.int(at: 6) ?? 0,
            edit: stmt.bool(at: 7) ?? true,
            viewPassword: stmt.bool(at: 8) ?? true,
            revisionDate: stmt.text(at: 9) ?? "",
            creationDate: stmt.text(at: 10) ?? "",
            deletedDate: stmt.text(at: 11),
            archivedDate: stmt.text(at: 12),
            encName: stmt.text(at: 13),
            encNotes: stmt.text(at: 14),
            encBlob: stmt.text(at: 15),
            encCipherKey: stmt.text(at: 16)
        )
    }

    // MARK: - Folders

    /// Inserts or updates folder rows atomically.
    public func upsertFolders(_ rows: [FolderRow]) throws {
        guard !rows.isEmpty else { return }
        try transaction {
            try upsertFoldersInCurrentTransaction(rows)
        }
    }

    func upsertFoldersInCurrentTransaction(_ rows: [FolderRow]) throws {
        guard !rows.isEmpty else { return }
        let sql = """
        INSERT INTO folder (id, account_id, enc_name, revision_date)
        VALUES (?1, ?2, ?3, ?4)
        ON CONFLICT(account_id, id) DO UPDATE SET
            enc_name = excluded.enc_name,
            revision_date = excluded.revision_date;
        """
        let stmt = try prepareWrite(sql)
        var accounts = Set<String>()
        for row in rows {
            try stmt.bind(row.id, at: 1)
            try stmt.bind(row.accountID, at: 2)
            try stmt.bind(row.encName, at: 3)
            try stmt.bind(row.revisionDate, at: 4)
            try stmt.stepDone()
            try stmt.reset()
            accounts.insert(row.accountID)
        }
        for accountID in accounts {
            try bumpSourceRevisionInCurrentTransaction(accountID: accountID)
        }
    }

    /// Returns all folders for `accountID` ordered by revision date descending.
    func exportSourceRows(accountID: String) throws -> ([CipherRow], [FolderRow]) {
        try (ciphers(accountID: accountID, scope: .all), folders(accountID: accountID))
    }

    public func folders(accountID: String) throws -> [FolderRow] {
        let sql = """
        SELECT id, account_id, enc_name, revision_date
        FROM folder
        WHERE account_id = ?1
        ORDER BY revision_order(revision_date) DESC, id ASC;
        """
        let stmt = try prepare(sql)
        try stmt.bind(accountID, at: 1)
        var rows: [FolderRow] = []
        while try stmt.step() == .row {
            rows.append(FolderRow(
                id: stmt.text(at: 0) ?? "",
                accountID: stmt.text(at: 1) ?? "",
                encName: stmt.text(at: 2),
                revisionDate: stmt.text(at: 3) ?? ""
            ))
        }
        return rows
    }

    /// Fetches a single folder row scoped to `accountID`.
    public func folder(id: String, accountID: String) throws -> FolderRow? {
        let sql = """
        SELECT id, account_id, enc_name, revision_date
        FROM folder
        WHERE id = ?1 AND account_id = ?2
        LIMIT 1;
        """
        let stmt = try prepare(sql)
        try stmt.bind(id, at: 1)
        try stmt.bind(accountID, at: 2)
        guard try stmt.step() == .row else { return nil }
        return FolderRow(
            id: stmt.text(at: 0) ?? "",
            accountID: stmt.text(at: 1) ?? "",
            encName: stmt.text(at: 2),
            revisionDate: stmt.text(at: 3) ?? ""
        )
    }

    /// Deletes a folder and cleanly nullifies `cipher.folder_id` and `outbox.folder_id`
    /// directly via relational columns without touching JSON blobs.
    public func deleteFolder(id: String, accountID: String) throws {
        try transaction {
            try deleteFolderInCurrentTransaction(id: id, accountID: accountID, requireExisting: true)
        }
    }

    func deleteFolderInCurrentTransaction(
        id: String,
        accountID: String,
        requireExisting: Bool,
        remoteOmission: Bool = false
    ) throws {
        // A local delete must wait. An authoritative omission, however, must
        // not wedge every future pull. Keep the exact reference for review.
        let frozen = """
            (issue IS NOT NULL OR EXISTS (SELECT 1 FROM command_attempt WHERE command_id = outbox.id)
             OR EXISTS (SELECT 1 FROM passkey_import_receipt WHERE outbox_id = outbox.id))
            """
        let protected = try prepare("SELECT 1 FROM outbox WHERE account_id = ?1 AND folder_id = ?2 AND \(frozen) LIMIT 1;")
        try protected.bind(accountID, at: 1)
        try protected.bind(id, at: 2)
        if try protected.step() == .row {
            try protected.reset()
            guard remoteOmission else {
                throw VaultCoreError.conflict("Sync or resolve pending items before removing this folder.")
            }
            let park = try prepareWrite("""
                UPDATE outbox SET issue = 'updateConflict'
                WHERE account_id = ?1 AND folder_id = ?2 AND issue IS NULL AND \(frozen);
                """)
            try park.bind(accountID, at: 1)
            try park.bind(id, at: 2)
            try park.stepDone()
        }
        let remove = try prepareWrite("DELETE FROM folder WHERE id = ?1 AND account_id = ?2;")
        try remove.bind(id, at: 1)
        try remove.bind(accountID, at: 2)
        try remove.stepDone()
        let removedFolderCount = try changes()
        if requireExisting, removedFolderCount == 0 {
            throw VaultStorageError.notFound
        }

        let detachCiphers = try prepareWrite("""
        UPDATE cipher
        SET folder_id = NULL
        WHERE account_id = ?2 AND folder_id = ?1;
        """)
        try detachCiphers.bind(id, at: 1)
        try detachCiphers.bind(accountID, at: 2)
        try detachCiphers.stepDone()
        let detachedCipherCount = try changes()

        let detachOutbox = try prepareWrite("""
        UPDATE outbox
        SET folder_id = NULL
        WHERE account_id = ?2
          AND folder_id = ?1 AND NOT \(frozen);
        """)
        try detachOutbox.bind(id, at: 1)
        try detachOutbox.bind(accountID, at: 2)
        try detachOutbox.stepDone()
        let detachedOutboxCount = try changes()

        if removedFolderCount > 0 || detachedCipherCount > 0 || detachedOutboxCount > 0 {
            try bumpSourceRevisionInCurrentTransaction(accountID: accountID)
        }
    }

    // MARK: - Organizations

    /// Inserts or updates organization membership rows atomically.
    public func upsertOrganizations(_ rows: [OrganizationRow]) throws {
        guard !rows.isEmpty else { return }
        try transaction {
            try upsertOrganizationsInCurrentTransaction(rows)
        }
    }

    func upsertOrganizationsInCurrentTransaction(_ rows: [OrganizationRow]) throws {
        guard !rows.isEmpty else { return }
        let sql = """
        INSERT INTO organization (id, account_id, name, enc_org_key, status, enabled)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6)
        ON CONFLICT(account_id, id) DO UPDATE SET
            name = excluded.name,
            enc_org_key = excluded.enc_org_key,
            status = excluded.status,
            enabled = excluded.enabled;
        """
        let stmt = try prepareWrite(sql)
        var accounts = Set<String>()
        for row in rows {
            try stmt.bind(row.id, at: 1)
            try stmt.bind(row.accountID, at: 2)
            try stmt.bind(row.name, at: 3)
            try stmt.bind(row.encOrgKey, at: 4)
            try stmt.bind(row.status, at: 5)
            try stmt.bind(row.enabled, at: 6)
            try stmt.stepDone()
            try stmt.reset()
            accounts.insert(row.accountID)
        }
        // Organization key/status changes can affect any number of organization ciphers;
        // record a structural rebuild obligation for all cipher-derived projections.
        for accountID in accounts {
            try bumpVaultRevisionInCurrentTransaction(
                accountID: accountID,
                dirtyTargets: .allCipherProjections
            )
        }
    }

    /// Returns all organization rows for `accountID`.
    public func organizations(accountID: String) throws -> [OrganizationRow] {
        let sql = """
        SELECT id, account_id, name, enc_org_key, status, enabled
        FROM organization
        WHERE account_id = ?1
        ORDER BY id ASC;
        """
        let stmt = try prepare(sql)
        try stmt.bind(accountID, at: 1)
        var rows: [OrganizationRow] = []
        while try stmt.step() == .row {
            rows.append(OrganizationRow(
                id: stmt.text(at: 0) ?? "",
                accountID: stmt.text(at: 1) ?? "",
                name: stmt.text(at: 2),
                encOrgKey: stmt.text(at: 3),
                status: stmt.int(at: 4) ?? 2,
                enabled: stmt.bool(at: 5) ?? true
            ))
        }
        return rows
    }

    /// Deletes an organization row for `accountID`.
    public func deleteOrganization(id: String, accountID: String) throws {
        try transaction {
            let stmt = try prepareWrite("DELETE FROM organization WHERE id = ?1 AND account_id = ?2;")
            try stmt.bind(id, at: 1)
            try stmt.bind(accountID, at: 2)
            try stmt.stepDone()
            if try changes() == 0 {
                throw VaultStorageError.notFound
            }
            try bumpVaultRevisionInCurrentTransaction(
                accountID: accountID,
                dirtyTargets: .allCipherProjections
            )
        }
    }

    // MARK: - Collections

    /// Inserts or updates organization collection rows atomically.
    public func upsertCollections(_ rows: [CollectionRow]) throws {
        guard !rows.isEmpty else { return }
        try transaction {
            try upsertCollectionsInCurrentTransaction(rows)
        }
    }

    func upsertCollectionsInCurrentTransaction(_ rows: [CollectionRow]) throws {
        guard !rows.isEmpty else { return }
        let sql = """
        INSERT INTO collection (id, account_id, organization_id, enc_name)
        VALUES (?1, ?2, ?3, ?4)
        ON CONFLICT(account_id, id) DO UPDATE SET
            organization_id = excluded.organization_id,
            enc_name = excluded.enc_name;
        """
        let stmt = try prepareWrite(sql)
        var accounts = Set<String>()
        for row in rows {
            try stmt.bind(row.id, at: 1)
            try stmt.bind(row.accountID, at: 2)
            try stmt.bind(row.organizationID, at: 3)
            try stmt.bind(row.encName, at: 4)
            try stmt.stepDone()
            try stmt.reset()
            accounts.insert(row.accountID)
        }
        for accountID in accounts {
            try bumpSourceRevisionInCurrentTransaction(accountID: accountID)
        }
    }

    /// Returns all collection rows for `accountID`.
    public func collections(accountID: String) throws -> [CollectionRow] {
        let sql = """
        SELECT id, account_id, organization_id, enc_name
        FROM collection
        WHERE account_id = ?1
        ORDER BY organization_id ASC, id ASC;
        """
        let stmt = try prepare(sql)
        try stmt.bind(accountID, at: 1)
        var rows: [CollectionRow] = []
        while try stmt.step() == .row {
            rows.append(CollectionRow(
                id: stmt.text(at: 0) ?? "",
                accountID: stmt.text(at: 1) ?? "",
                organizationID: stmt.text(at: 2) ?? "",
                encName: stmt.text(at: 3)
            ))
        }
        return rows
    }

    // MARK: - Attachments

    /// Inserts or updates attachment rows atomically.
    public func upsertAttachments(_ rows: [AttachmentRow]) throws {
        guard !rows.isEmpty else { return }
        try transaction {
            try upsertAttachmentsInCurrentTransaction(rows)
        }
    }

    func upsertAttachmentsInCurrentTransaction(_ rows: [AttachmentRow]) throws {
        guard !rows.isEmpty else { return }
        let sql = """
        INSERT INTO attachment (id, account_id, cipher_id, enc_key, enc_file_name, file_size, url)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
        ON CONFLICT(account_id, cipher_id, id) DO UPDATE SET
            enc_key = excluded.enc_key,
            enc_file_name = excluded.enc_file_name,
            file_size = excluded.file_size,
            url = excluded.url;
        """
        let stmt = try prepareWrite(sql)
        var cipherIDsByAccount: [String: [String]] = [:]
        for row in rows {
            try stmt.bind(row.id, at: 1)
            try stmt.bind(row.accountID, at: 2)
            try stmt.bind(row.cipherID, at: 3)
            try stmt.bind(row.encKey, at: 4)
            try stmt.bind(row.encFileName, at: 5)
            try stmt.bind(row.fileSize, at: 6)
            try stmt.bind(row.url, at: 7)
            try stmt.stepDone()
            try stmt.reset()
            cipherIDsByAccount[row.accountID, default: []].append(row.cipherID)
        }
        for (accountID, cipherIDs) in cipherIDsByAccount {
            try bumpSourceRevisionInCurrentTransaction(accountID: accountID, changedIDs: cipherIDs)
        }
    }

    /// Replaces all attachment rows for `(accountID, cipherID)` atomically.
    public func replaceAttachments(
        accountID: String,
        cipherID: String,
        rows: [AttachmentRow]
    ) throws {
        try transaction {
            let deleteStmt = try prepareWrite(
                "DELETE FROM attachment WHERE account_id = ?1 AND cipher_id = ?2;"
            )
            try deleteStmt.bind(accountID, at: 1)
            try deleteStmt.bind(cipherID, at: 2)
            try deleteStmt.stepDone()
            let removedCount = try changes()

            if !rows.isEmpty {
                try upsertAttachmentsInCurrentTransaction(rows)
            } else if removedCount > 0 {
                try bumpSourceRevisionInCurrentTransaction(accountID: accountID, changedIDs: [cipherID])
            }
        }
    }

    /// Deletes a single attachment row for `(accountID, cipherID, id)`.
    public func deleteAttachment(id: String, cipherID: String, accountID: String) throws {
        try transaction {
            let stmt = try prepareWrite(
                "DELETE FROM attachment WHERE account_id = ?1 AND cipher_id = ?2 AND id = ?3;"
            )
            try stmt.bind(accountID, at: 1)
            try stmt.bind(cipherID, at: 2)
            try stmt.bind(id, at: 3)
            try stmt.stepDone()
            if try changes() > 0 {
                try bumpSourceRevisionInCurrentTransaction(accountID: accountID, changedIDs: [cipherID])
            }
        }
    }

    /// Returns all attachment rows for `(accountID, cipherID)`.
    public func attachments(accountID: String, cipherID: String) throws -> [AttachmentRow] {
        let sql = """
        SELECT id, account_id, cipher_id, enc_key, enc_file_name, file_size, url
        FROM attachment
        WHERE account_id = ?1 AND cipher_id = ?2
        ORDER BY id ASC;
        """
        let stmt = try prepare(sql)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(cipherID, at: 2)
        var rows: [AttachmentRow] = []
        while try stmt.step() == .row {
            rows.append(AttachmentRow(
                id: stmt.text(at: 0) ?? "",
                accountID: stmt.text(at: 1) ?? "",
                cipherID: stmt.text(at: 2) ?? "",
                encKey: stmt.text(at: 3),
                encFileName: stmt.text(at: 4),
                fileSize: stmt.int64(at: 5),
                url: stmt.text(at: 6)
            ))
        }
        return rows
    }
}
