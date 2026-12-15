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
    /// Reads all folders and non-trashed personal cipher rows for `accountID` in one
    /// atomic database turn, excluding organization items and counting trashed personal items.
    func loadPersonalExportSnapshot(accountID: String) throws -> PersonalExportSnapshot {
        let sourceRevision = try vaultRevisionState(accountID: accountID).revision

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
            \(Self.cipherSelectColumns)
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

    /// Validates that a destination folder exists and belongs to `accountID`.
    func validateImportDestinationFolder(accountID: String, folderID: String) throws -> Bool {
        try folder(id: folderID, accountID: accountID) != nil
    }
}
