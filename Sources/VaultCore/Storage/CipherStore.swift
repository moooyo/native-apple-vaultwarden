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

    /// Inserts or updates cipher rows atomically, rejecting stale revisions via SQL `revision_order_key` guard.
    public func upsertCiphers(_ rows: [CipherRow]) throws {
        guard !rows.isEmpty else { return }
        try transaction {
            _ = try upsertCiphersInCurrentTransaction(rows)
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

    @discardableResult
    func upsertCiphersInCurrentTransaction(_ rows: [CipherRow]) throws -> [CipherRow] {
        guard !rows.isEmpty else { return [] }

        let sql = """
        INSERT INTO cipher (
            id, account_id, type, folder_id, organization_id, favorite, reprompt, edit,
            view_password, revision_date, revision_order_key, creation_date, deleted_date, archived_date,
            enc_name, enc_notes, enc_blob, enc_cipher_key
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
        ON CONFLICT(account_id, id) DO UPDATE SET
            type = excluded.type,
            folder_id = excluded.folder_id,
            organization_id = excluded.organization_id,
            favorite = excluded.favorite,
            reprompt = excluded.reprompt,
            edit = excluded.edit,
            view_password = excluded.view_password,
            revision_date = excluded.revision_date,
            revision_order_key = excluded.revision_order_key,
            creation_date = excluded.creation_date,
            deleted_date = excluded.deleted_date,
            archived_date = excluded.archived_date,
            enc_name = excluded.enc_name,
            enc_notes = excluded.enc_notes,
            enc_blob = excluded.enc_blob,
            enc_cipher_key = excluded.enc_cipher_key
        WHERE excluded.revision_order_key >= cipher.revision_order_key;
        """
        let stmt = try prepareWrite(sql)
        var appliedRows: [CipherRow] = []
        appliedRows.reserveCapacity(rows.count)
        var accounts = Set<String>()
        for row in rows {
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
            try stmt.bind(RevisionTimestamp.orderingKey(row.revisionDate), at: 11)
            try stmt.bind(row.creationDate, at: 12)
            try stmt.bind(row.deletedDate, at: 13)
            try stmt.bind(row.archivedDate, at: 14)
            try stmt.bind(row.encName, at: 15)
            try stmt.bind(row.encNotes, at: 16)
            try stmt.bind(row.encBlob, at: 17)
            try stmt.bind(row.encCipherKey, at: 18)
            try stmt.stepDone()
            let applied = try changes() > 0
            try stmt.reset()
            if applied {
                appliedRows.append(row)
                accounts.insert(row.accountID)
            }
        }

        for accountID in accounts {
            bumpRevisionInCurrentTransaction(accountID: accountID)
        }
        return appliedRows
    }

    static func fetchCipher(
        id: String,
        accountID: String,
        prepare: (String) throws -> SQLiteStatement
    ) throws -> CipherRow? {
        let sql = "\(cipherSelectColumns) WHERE id = ?1 AND account_id = ?2 LIMIT 1;"
        let stmt = try prepare(sql)
        try stmt.bind(id, at: 1)
        try stmt.bind(accountID, at: 2)
        guard try stmt.step() == .row else { return nil }
        return readCipherRow(from: stmt)
    }

    /// Fetches a single cipher row scoped to `accountID`.
    public nonisolated func cipher(id: String, accountID: String) async throws -> CipherRow? {
        try await performRead { prepare in
            try Self.fetchCipher(id: id, accountID: accountID, prepare: prepare)
        }
    }

    @_disfavoredOverload
    public func cipher(id: String, accountID: String) throws -> CipherRow? {
        try Self.fetchCipher(id: id, accountID: accountID, prepare: prepare)
    }

    static func fetchCiphers(
        accountID: String,
        scope: VaultScope,
        prepare: (String) throws -> SQLiteStatement
    ) throws -> [CipherRow] {
        let predicate = scopePredicate(for: scope)
        let sql = """
        \(cipherSelectColumns)
        WHERE account_id = ?1 AND \(predicate)
        ORDER BY revision_order_key DESC, id ASC;
        """
        let stmt = try prepare(sql)
        try stmt.bind(accountID, at: 1)
        return try collectCipherRows(from: stmt)
    }

    /// Returns ciphers for `accountID` filtered by `scope`, ordered by revision date descending.
    public nonisolated func ciphers(accountID: String, scope: VaultScope = .active) async throws -> [CipherRow] {
        try await performRead { prepare in
            try Self.fetchCiphers(accountID: accountID, scope: scope, prepare: prepare)
        }
    }

    @_disfavoredOverload
    public func ciphers(accountID: String, scope: VaultScope = .active) throws -> [CipherRow] {
        try Self.fetchCiphers(accountID: accountID, scope: scope, prepare: prepare)
    }

    static func fetchRecentLoginCiphers(
        accountID: String,
        limit: Int,
        maximumBlobBytes: Int,
        prepare: (String) throws -> SQLiteStatement
    ) throws -> [CipherRow] {
        let boundedLimit = min(max(limit, 0), 500)
        let boundedBlobBytes = min(max(maximumBlobBytes, 1), 1_048_576)
        guard boundedLimit > 0 else { return [] }
        let sql = """
        \(cipherSelectColumns)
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
        ) DESC, revision_order_key DESC, id ASC
        LIMIT ?3;
        """
        let stmt = try prepare(sql)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(CipherType.login.rawValue, at: 2)
        try stmt.bind(boundedLimit, at: 3)
        try stmt.bind(boundedBlobBytes, at: 4)
        return try collectCipherRows(from: stmt)
    }

    /// Bounded login cipher query ordered by recent usage for memory-constrained extensions.
    public nonisolated func recentLoginCiphers(
        accountID: String,
        limit: Int,
        maximumBlobBytes: Int = 131_072
    ) async throws -> [CipherRow] {
        guard limit > 0 else { return [] }
        return try await performRead { prepare in
            try Self.fetchRecentLoginCiphers(
                accountID: accountID,
                limit: limit,
                maximumBlobBytes: maximumBlobBytes,
                prepare: prepare
            )
        }
    }

    @_disfavoredOverload
    public func recentLoginCiphers(
        accountID: String,
        limit: Int,
        maximumBlobBytes: Int = 131_072
    ) throws -> [CipherRow] {
        try Self.fetchRecentLoginCiphers(
            accountID: accountID,
            limit: limit,
            maximumBlobBytes: maximumBlobBytes,
            prepare: prepare
        )
    }

    /// Deletes a cipher row (and cascades blind indexes, attachments, recent uses, SSH index).
    /// Throws `VaultStorageError.notFound` if no matching row exists.
    public func deleteCipher(id: String, accountID: String) throws {
        try transaction {
            let stmt = try prepareWrite("DELETE FROM cipher WHERE id = ?1 AND account_id = ?2;")
            try stmt.bind(id, at: 1)
            try stmt.bind(accountID, at: 2)
            try stmt.stepDone()
            if try changes() == 0 {
                throw VaultStorageError.notFound
            }
            bumpRevisionInCurrentTransaction(accountID: accountID)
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
        bumpRevisionInCurrentTransaction(accountID: accountID)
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
        bumpRevisionInCurrentTransaction(accountID: accountID)
    }

    static func collectCipherRows(from stmt: SQLiteStatement) throws -> [CipherRow] {
        var rows: [CipherRow] = []
        while try stmt.step() == .row {
            rows.append(readCipherRow(from: stmt))
        }
        return rows
    }

    static func readCipherRow(from stmt: SQLiteStatement) -> CipherRow {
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

    /// Inserts or updates folder rows atomically, rejecting stale revisions via SQL `revision_order_key` guard.
    public func upsertFolders(_ rows: [FolderRow]) throws {
        guard !rows.isEmpty else { return }
        try transaction {
            _ = try upsertFoldersInCurrentTransaction(rows)
        }
    }

    @discardableResult
    func upsertFoldersInCurrentTransaction(_ rows: [FolderRow]) throws -> [FolderRow] {
        guard !rows.isEmpty else { return [] }
        let sql = """
        INSERT INTO folder (id, account_id, enc_name, revision_date, revision_order_key)
        VALUES (?1, ?2, ?3, ?4, ?5)
        ON CONFLICT(account_id, id) DO UPDATE SET
            enc_name = excluded.enc_name,
            revision_date = excluded.revision_date,
            revision_order_key = excluded.revision_order_key
        WHERE excluded.revision_order_key >= folder.revision_order_key;
        """
        let stmt = try prepareWrite(sql)
        var appliedRows: [FolderRow] = []
        appliedRows.reserveCapacity(rows.count)
        var accounts = Set<String>()
        for row in rows {
            try stmt.bind(row.id, at: 1)
            try stmt.bind(row.accountID, at: 2)
            try stmt.bind(row.encName, at: 3)
            try stmt.bind(row.revisionDate, at: 4)
            try stmt.bind(RevisionTimestamp.orderingKey(row.revisionDate), at: 5)
            try stmt.stepDone()
            let applied = try changes() > 0
            try stmt.reset()
            if applied {
                appliedRows.append(row)
                accounts.insert(row.accountID)
            }
        }
        for accountID in accounts {
            bumpRevisionInCurrentTransaction(accountID: accountID)
        }
        return appliedRows
    }

    /// Reads all ciphers and folders for `accountID` in a single consistent WAL read snapshot.
    nonisolated func exportSourceRows(accountID: String) async throws -> ([CipherRow], [FolderRow]) {
        try await performConsistentRead { prepare in
            try (
                Self.fetchCiphers(accountID: accountID, scope: .all, prepare: prepare),
                Self.fetchFolders(accountID: accountID, prepare: prepare)
            )
        }
    }

    @_disfavoredOverload
    func exportSourceRows(accountID: String) throws -> ([CipherRow], [FolderRow]) {
        try (
            Self.fetchCiphers(accountID: accountID, scope: .all, prepare: prepare),
            Self.fetchFolders(accountID: accountID, prepare: prepare)
        )
    }

    static func fetchFolders(
        accountID: String,
        prepare: (String) throws -> SQLiteStatement
    ) throws -> [FolderRow] {
        let sql = """
        SELECT id, account_id, enc_name, revision_date
        FROM folder
        WHERE account_id = ?1
        ORDER BY revision_order_key DESC, id ASC;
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

    /// Returns all folders for `accountID` ordered by revision date descending.
    public nonisolated func folders(accountID: String) async throws -> [FolderRow] {
        try await performRead { prepare in
            try Self.fetchFolders(accountID: accountID, prepare: prepare)
        }
    }

    @_disfavoredOverload
    public func folders(accountID: String) throws -> [FolderRow] {
        try Self.fetchFolders(accountID: accountID, prepare: prepare)
    }

    static func fetchFolder(
        id: String,
        accountID: String,
        prepare: (String) throws -> SQLiteStatement
    ) throws -> FolderRow? {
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

    /// Fetches a single folder row scoped to `accountID`.
    public nonisolated func folder(id: String, accountID: String) async throws -> FolderRow? {
        try await performRead { prepare in
            try Self.fetchFolder(id: id, accountID: accountID, prepare: prepare)
        }
    }

    @_disfavoredOverload
    public func folder(id: String, accountID: String) throws -> FolderRow? {
        try Self.fetchFolder(id: id, accountID: accountID, prepare: prepare)
    }

    /// Deletes a folder and cleanly nullifies `cipher.folder_id`.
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
        _ = remoteOmission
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

        if removedFolderCount > 0 || detachedCipherCount > 0 {
            bumpRevisionInCurrentTransaction(accountID: accountID)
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
        for accountID in accounts {
            bumpRevisionInCurrentTransaction(accountID: accountID)
        }
    }

    static func fetchOrganizations(
        accountID: String,
        prepare: (String) throws -> SQLiteStatement
    ) throws -> [OrganizationRow] {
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

    /// Returns all organization rows for `accountID`.
    public nonisolated func organizations(accountID: String) async throws -> [OrganizationRow] {
        try await performRead { prepare in
            try Self.fetchOrganizations(accountID: accountID, prepare: prepare)
        }
    }

    @_disfavoredOverload
    public func organizations(accountID: String) throws -> [OrganizationRow] {
        try Self.fetchOrganizations(accountID: accountID, prepare: prepare)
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
            bumpRevisionInCurrentTransaction(accountID: accountID)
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
            bumpRevisionInCurrentTransaction(accountID: accountID)
        }
    }

    static func fetchCollections(
        accountID: String,
        prepare: (String) throws -> SQLiteStatement
    ) throws -> [CollectionRow] {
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

    /// Returns all collection rows for `accountID`.
    public nonisolated func collections(accountID: String) async throws -> [CollectionRow] {
        try await performRead { prepare in
            try Self.fetchCollections(accountID: accountID, prepare: prepare)
        }
    }

    @_disfavoredOverload
    public func collections(accountID: String) throws -> [CollectionRow] {
        try Self.fetchCollections(accountID: accountID, prepare: prepare)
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
        for accountID in cipherIDsByAccount.keys {
            bumpRevisionInCurrentTransaction(accountID: accountID)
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
                bumpRevisionInCurrentTransaction(accountID: accountID)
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
                bumpRevisionInCurrentTransaction(accountID: accountID)
            }
        }
    }

    static func fetchAttachments(
        accountID: String,
        cipherID: String,
        prepare: (String) throws -> SQLiteStatement
    ) throws -> [AttachmentRow] {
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

    /// Returns all attachment rows for `(accountID, cipherID)`.
    public nonisolated func attachments(accountID: String, cipherID: String) async throws -> [AttachmentRow] {
        try await performRead { prepare in
            try Self.fetchAttachments(accountID: accountID, cipherID: cipherID, prepare: prepare)
        }
    }

    @_disfavoredOverload
    public func attachments(accountID: String, cipherID: String) throws -> [AttachmentRow] {
        try Self.fetchAttachments(accountID: accountID, cipherID: cipherID, prepare: prepare)
    }
}
