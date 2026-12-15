import Foundation
import VaultCoreAPI
import VaultPrimitives

/// Single-pass personal vault export snapshot captured in one database turn.
struct PersonalExportSnapshot: Sendable {
    let sourceRevision: UInt64
    let folderRows: [FolderRow]
    let activePersonalCipherRows: [CipherRow]
    let excludedTrashCount: Int
}

extension VaultDatabase {
    private static func fetchPersonalExportSnapshot(
        accountID: String,
        sourceRevision: UInt64,
        prepare: (String) throws -> SQLiteStatement
    ) throws -> PersonalExportSnapshot {
        let folderStmt = try prepare("""
            SELECT id, account_id, enc_name, revision_date
            FROM folder
            WHERE account_id = ?1
            ORDER BY id ASC;
            """)
        try folderStmt.bind(accountID, at: 1)
        var folderRows: [FolderRow] = []
        while try folderStmt.step() == .row {
            folderRows.append(FolderRow(
                id: folderStmt.text(at: 0) ?? "",
                accountID: folderStmt.text(at: 1) ?? "",
                encName: folderStmt.text(at: 2),
                revisionDate: folderStmt.text(at: 3) ?? ""
            ))
        }

        let cipherStmt = try prepare("""
            \(cipherSelectColumns)
            WHERE account_id = ?1
              AND (organization_id IS NULL OR organization_id = '')
              AND deleted_date IS NULL
            ORDER BY id ASC;
            """)
        try cipherStmt.bind(accountID, at: 1)
        let activePersonalCipherRows = try collectCipherRows(from: cipherStmt)

        let trashStmt = try prepare("""
            SELECT count(*)
            FROM cipher
            WHERE account_id = ?1
              AND (organization_id IS NULL OR organization_id = '')
              AND deleted_date IS NOT NULL;
            """)
        try trashStmt.bind(accountID, at: 1)
        let excludedTrashCount = (try trashStmt.step() == .row) ? (trashStmt.int(at: 0) ?? 0) : 0

        return PersonalExportSnapshot(
            sourceRevision: sourceRevision,
            folderRows: folderRows,
            activePersonalCipherRows: activePersonalCipherRows,
            excludedTrashCount: excludedTrashCount
        )
    }

    /// Reads all folders and non-trashed personal cipher rows for `accountID` in one
    /// consistent `BEGIN DEFERRED` WAL read snapshot, excluding organization items and
    /// counting trashed personal items.
    nonisolated func loadPersonalExportSnapshot(accountID: String) async throws -> PersonalExportSnapshot {
        try await performConsistentRead { prepare in
            let sourceRevision = self.committedRevisionSync(accountID: accountID)
            return try Self.fetchPersonalExportSnapshot(
                accountID: accountID,
                sourceRevision: sourceRevision,
                prepare: prepare
            )
        }
    }

    @_disfavoredOverload
    func loadPersonalExportSnapshot(accountID: String) throws -> PersonalExportSnapshot {
        try Self.fetchPersonalExportSnapshot(
            accountID: accountID,
            sourceRevision: currentRevision(accountID: accountID),
            prepare: prepare
        )
    }

    /// Validates that a destination folder exists and belongs to `accountID`.
    nonisolated func validateImportDestinationFolder(accountID: String, folderID: String) async throws -> Bool {
        try await folder(id: folderID, accountID: accountID) != nil
    }

    @_disfavoredOverload
    func validateImportDestinationFolder(accountID: String, folderID: String) throws -> Bool {
        try Self.fetchFolder(id: folderID, accountID: accountID, prepare: prepare) != nil
    }
}
