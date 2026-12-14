import Foundation
import VaultCoreAPI
import VaultPrimitives

/// Pinned, immutable source context for a consistent paged personal vault export.
///
/// Folder changes and item changes now advance the same authoritative
/// revision. Never rebuild a complete folder inventory for each page.
struct TransferExportSourceContext: Sendable, Equatable {
    let lease: AccountSessionLease
    let sourceRevision: UInt64
    let bindingRemoteID: String

    var accountID: String { lease.accountID }
}

/// The primary key provides a stable, indexed traversal of the pinned view.
struct TransferExportPageCursor: Sendable, Equatable {
    let cipherID: String
}

/// Initial metadata header returned by `VaultDatabase.beginPersonalExportSnapshot`.
/// Carries only required folder metadata and pre-aggregated counts, never all cipher rows.
struct TransferExportSnapshotHeader: Sendable {
    let context: TransferExportSourceContext
    let folderRows: [FolderRow]
    let excludedTrashCount: Int
    let activePersonalCipherCount: Int
}

/// Single bounded page of personal cipher rows returned by `VaultDatabase.nextPersonalExportPage`.
struct TransferExportPage: Sendable {
    let rows: [CipherRow]
    let rawBytes: Int
    let nextCursor: TransferExportPageCursor?
}

/// Result of a guarded paged export read against a pinned `TransferExportSourceContext`.
enum TransferExportPageResult: Sendable {
    case page(TransferExportPage)
    case sourceChanged(currentRevision: UInt64)
}

extension VaultDatabase {
    /// Conservative UTF-8 byte estimate for a single encrypted `CipherRow`.
    static func estimatedExportRowBytes(_ row: CipherRow) -> Int {
        row.id.utf8.count
            + row.accountID.utf8.count
            + (row.folderID?.utf8.count ?? 0)
            + (row.organizationID?.utf8.count ?? 0)
            + row.revisionDate.utf8.count
            + row.creationDate.utf8.count
            + (row.deletedDate?.utf8.count ?? 0)
            + (row.archivedDate?.utf8.count ?? 0)
            + (row.encName?.utf8.count ?? 0)
            + (row.encNotes?.utf8.count ?? 0)
            + (row.encBlob?.utf8.count ?? 0)
            + (row.encCipherKey?.utf8.count ?? 0)
    }

    /// Conservative UTF-8 byte estimate for a single encrypted `FolderRow`.
    static func estimatedFolderRowBytes(_ row: FolderRow) -> Int {
        row.id.utf8.count
            + row.accountID.utf8.count
            + (row.encName?.utf8.count ?? 0)
            + row.revisionDate.utf8.count
    }

    /// Captures a pinned source context, minimal folder metadata, and personal cipher counts in
    /// one short actor turn without loading cipher payloads into memory.
    func beginPersonalExportSnapshot(
        lease: AccountSessionLease,
        maxFolderCount: Int = TransferExportLimits.maxFolderCount,
        maxFolderBytes: Int = TransferExportLimits.maxFolderBytes,
        maxRecordBytes: Int = TransferExportLimits.defaultMaxRecordBytes
    ) throws -> TransferExportSnapshotHeader {
        let accountID = lease.accountID
        guard try accepts(lease) else {
            throw VaultCoreError.locked
        }

        let sourceRevision = try vaultRevisionState(accountID: accountID).revision
        let bindingRemoteID = try remoteUserID(for: accountID)

        let folderStmt = try prepare("""
            SELECT id, account_id, enc_name, revision_date
            FROM folder
            WHERE account_id = ?1
            ORDER BY id ASC;
            """)
        try folderStmt.bind(accountID, at: 1)

        var folderRows: [FolderRow] = []
        var totalFolderBytes = 0
        while try folderStmt.step() == .row {
            let row = FolderRow(
                id: folderStmt.text(at: 0) ?? "",
                accountID: folderStmt.text(at: 1) ?? "",
                encName: folderStmt.text(at: 2),
                revisionDate: folderStmt.text(at: 3) ?? ""
            )
            let rowBytes = Self.estimatedFolderRowBytes(row)
            guard rowBytes <= maxRecordBytes else {
                throw TransferError.recordTooLarge(maxBytes: maxRecordBytes)
            }
            guard folderRows.count < maxFolderCount, totalFolderBytes + rowBytes <= maxFolderBytes else {
                throw TransferError.fileTooLarge
            }
            folderRows.append(row)
            totalFolderBytes += rowBytes
        }

        let statsStmt = try prepare("""
            SELECT
                coalesce(sum(CASE WHEN deleted_date IS NOT NULL THEN 1 ELSE 0 END), 0),
                coalesce(sum(CASE WHEN deleted_date IS NULL THEN 1 ELSE 0 END), 0)
            FROM cipher
            WHERE account_id = ?1
              AND (organization_id IS NULL OR organization_id = '');
            """)
        try statsStmt.bind(accountID, at: 1)
        guard try statsStmt.step() == .row else {
            throw VaultStorageError.notFound
        }

        let excludedTrashCount = statsStmt.int(at: 0) ?? 0
        let activePersonalCipherCount = statsStmt.int(at: 1) ?? 0

        let context = TransferExportSourceContext(
            lease: lease,
            sourceRevision: sourceRevision,
            bindingRemoteID: bindingRemoteID
        )
        return TransferExportSnapshotHeader(
            context: context,
            folderRows: folderRows,
            excludedTrashCount: excludedTrashCount,
            activePersonalCipherCount: activePersonalCipherCount
        )
    }

    /// Reads the next bounded page of non-trashed personal cipher rows while validating that
    /// the pinned account incarnation, binding and source revision are unchanged.
    func nextPersonalExportPage(
        context: TransferExportSourceContext,
        after cursor: TransferExportPageCursor?,
        maxRows: Int = TransferExportLimits.defaultChunkSize,
        maxBytes: Int = TransferExportLimits.defaultMaxChunkBytes,
        maxRecordBytes: Int = TransferExportLimits.defaultMaxRecordBytes
    ) throws -> TransferExportPageResult {
        let accountID = context.accountID
        guard try accepts(context.lease) else {
            throw VaultCoreError.locked
        }
        let currentBinding = try remoteUserID(for: accountID)
        guard currentBinding == context.bindingRemoteID else {
            throw VaultCoreError.locked
        }

        let currentRevision = try vaultRevisionState(accountID: accountID).revision
        guard currentRevision == context.sourceRevision else {
            return .sourceChanged(currentRevision: currentRevision)
        }
        let boundedMaxRows = max(1, min(maxRows, TransferExportLimits.maxChunkRows))
        let boundedMaxBytes = max(1, maxBytes)
        let boundedMaxRecordBytes = max(1, maxRecordBytes)

        let afterClause: String
        if cursor != nil {
            afterClause = " AND id > ?2"
        } else {
            afterClause = ""
        }

        let limitBindIndex: Int32 = (cursor != nil) ? 3 : 2
        let sql = """
            \(Self.cipherSelectColumns)
            WHERE account_id = ?1
              AND (organization_id IS NULL OR organization_id = '')
              AND deleted_date IS NULL\(afterClause)
            ORDER BY id ASC
            LIMIT ?\(limitBindIndex);
            """
        let stmt = try prepare(sql)
        try stmt.bind(accountID, at: 1)
        if let cursor {
            try stmt.bind(cursor.cipherID, at: 2)
        }
        try stmt.bind(boundedMaxRows + 1, at: limitBindIndex)

        var rows: [CipherRow] = []
        rows.reserveCapacity(boundedMaxRows)
        var rawBytes = 0
        var hasMore = false

        while try stmt.step() == .row {
            let row = readCipherRow(from: stmt)
            let rowBytes = Self.estimatedExportRowBytes(row)
            guard rowBytes <= boundedMaxRecordBytes else {
                throw TransferError.recordTooLarge(maxBytes: boundedMaxRecordBytes)
            }
            if !rows.isEmpty && (rows.count >= boundedMaxRows || rawBytes + rowBytes > boundedMaxBytes) {
                hasMore = true
                break
            }
            rows.append(row)
            rawBytes += rowBytes
        }

        let nextCursor: TransferExportPageCursor?
        if hasMore, let last = rows.last {
            nextCursor = TransferExportPageCursor(cipherID: last.id)
        } else {
            nextCursor = nil
        }

        return .page(TransferExportPage(rows: rows, rawBytes: rawBytes, nextCursor: nextCursor))
    }

    /// Re-verifies that the pinned account incarnation, binding, vault revision, and folder state
    /// have not changed before finalizing and exposing a staged export file.
    func verifyPersonalExportContext(_ context: TransferExportSourceContext) throws -> Bool {
        let accountID = context.accountID
        guard try accepts(context.lease) else {
            throw VaultCoreError.locked
        }
        let currentBinding = try remoteUserID(for: accountID)
        guard currentBinding == context.bindingRemoteID else {
            throw VaultCoreError.locked
        }
        let currentRevision = try vaultRevisionState(accountID: accountID).revision
        return currentRevision == context.sourceRevision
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
