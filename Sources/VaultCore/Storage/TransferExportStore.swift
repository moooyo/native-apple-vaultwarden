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
    /// Reads all folders and non-trashed personal cipher rows for `lease.accountID` in one
    /// atomic database turn, excluding organization items and counting trashed personal items.
    func loadPersonalExportSnapshot(lease: AccountSessionLease) throws -> PersonalExportSnapshot {
        let accountID = lease.accountID
        guard try accepts(lease) else {
            throw VaultCoreError.locked
        }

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

    /// Returns the subset of `receiptIDs` already persisted in `passkey_import_receipt` for `accountID`.
    /// Queries in bounded batches so resumption reconciliation never builds unbounded SQL statements.
    func existingImportRowReceipts(accountID: String, receiptIDs: [String]) throws -> Set<String> {
        guard !receiptIDs.isEmpty else { return [] }
        let prefix = "transfer-row:"
        let encoder = JSONEncoder()
        var found: Set<String> = []
        let chunkLimit = TransferImportLimits.maxBatchSize
        var start = 0
        while start < receiptIDs.count {
            let end = min(start + chunkLimit, receiptIDs.count)
            let prefixedChunk = receiptIDs[start..<end].map { prefix + $0 }
            let json = String(decoding: try encoder.encode(prefixedChunk), as: UTF8.self)
            let stmt = try prepare("""
                SELECT id FROM passkey_import_receipt
                WHERE account_id = ?1
                  AND id IN (SELECT value FROM json_each(?2));
                """)
            try stmt.bind(accountID, at: 1)
            try stmt.bind(json, at: 2)
            while try stmt.step() == .row {
                if let storedID = stmt.text(at: 0), storedID.hasPrefix(prefix) {
                    found.insert(String(storedID.dropFirst(prefix.count)))
                }
            }
            start = end
        }
        return found
    }

    /// Returns already-persisted folder receipt mappings (`receipt_id -> local_id`) for `accountID`.
    func existingImportFolderReceipts(accountID: String, receiptIDs: [String]) throws -> [String: String] {
        guard !receiptIDs.isEmpty else { return [:] }
        let encoder = JSONEncoder()
        var found: [String: String] = [:]
        let chunkLimit = TransferImportLimits.maxBatchSize
        var start = 0
        while start < receiptIDs.count {
            let end = min(start + chunkLimit, receiptIDs.count)
            let chunk = Array(receiptIDs[start..<end])
            let json = String(decoding: try encoder.encode(chunk), as: UTF8.self)
            let stmt = try prepare("""
                SELECT receipt_id, local_id FROM import_folder_receipt
                WHERE account_id = ?1
                  AND receipt_id IN (SELECT value FROM json_each(?2));
                """)
            try stmt.bind(accountID, at: 1)
            try stmt.bind(json, at: 2)
            while try stmt.step() == .row {
                if let receiptID = stmt.text(at: 0), let localID = stmt.text(at: 1) {
                    found[receiptID] = localID
                }
            }
            start = end
        }
        return found
    }
}
