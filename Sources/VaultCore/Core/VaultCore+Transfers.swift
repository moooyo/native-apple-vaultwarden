import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

extension VaultContainer {
    public nonisolated func importVault(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportSummary {
        let report = try await importVaultWithReport(
            accountID: accountID,
            data: data,
            format: format,
            password: password,
            destinationFolderID: destinationFolderID
        )
        return report.toImportSummary()
    }

    /// Executes a resumable, bounded-batch local-first vault import (at most 250 ciphers and
    /// `maxBatchBytes` per atomic local transaction) and returns a detailed job report.
    public nonisolated func importVaultWithReport(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?,
        batchSize: Int = TransferImportLimits.defaultBatchSize,
        maxBatchBytes: Int = TransferImportLimits.defaultMaxBatchBytes,
        maxRecordBytes: Int = TransferImportLimits.defaultMaxRecordBytes,
        resumeIfAvailable: Bool = true,
        onProgress: (@Sendable (TransferImportProgress) async -> Void)? = nil
    ) async throws -> TransferImportJobReport {
        let lease = try await activeLease(for: accountID)
        return try await accountEngine(for: accountID).importGate.run {
            try await self.performImportVault(
                accountID: accountID, lease: lease,
                data: data,
                format: format,
                password: password,
                destinationFolderID: destinationFolderID,
                batchSize: batchSize,
                maxBatchBytes: maxBatchBytes,
                maxRecordBytes: maxRecordBytes,
                resumeIfAvailable: resumeIfAvailable,
                onProgress: onProgress
            )
        }
    }

    /// Returns any unfinished import checkpoints persisted for `accountID`.
    public nonisolated func incompleteImportCheckpoints(
        accountID: String
    ) -> [TransferImportCheckpoint] {
        transferCheckpointStore()?.listIncomplete(accountID: accountID) ?? []
    }

    /// Explicitly discards an unfinished import checkpoint for `accountID`.
    public nonisolated func discardImportCheckpoint(
        accountID: String,
        sourceFingerprint: String
    ) {
        transferCheckpointStore()?.remove(
            accountID: accountID,
            sourceFingerprint: sourceFingerprint
        )
    }

    /// Removes all persisted import checkpoints for `accountID` (for confirmed account removal cleanup).
    public nonisolated func removeAllImportCheckpoints(accountID: String) {
        transferCheckpointStore()?.removeAll(accountID: accountID)
        _ = TransferExportStagingRegistry.shared.releaseAll(accountID: accountID)
    }

    nonisolated func transferCheckpointStore() -> TransferImportCheckpointStore? {
        let dbURL = database.databaseURL
        guard dbURL.isFileURL,
              !dbURL.path.isEmpty,
              dbURL.path != ":memory:" else {
            return nil
        }
        let dir = dbURL
            .deletingLastPathComponent()
            .appendingPathComponent("transfer-checkpoints", isDirectory: true)
        return TransferImportCheckpointStore(directoryURL: dir)
    }

    private nonisolated func performImportVault(
        accountID: String, lease: AccountSessionLease,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?,
        batchSize: Int,
        maxBatchBytes: Int,
        maxRecordBytes: Int,
        resumeIfAvailable: Bool,
        onProgress: (@Sendable (TransferImportProgress) async -> Void)?
    ) async throws -> TransferImportJobReport {
        try Task.checkCancellation()
        try await requireUnlocked(accountID: accountID)

        let plan = try await prepareImportPlan(
            accountID: accountID, data: data, format: format, password: password,
            destinationFolderID: destinationFolderID, batchSize: batchSize,
            maxBatchBytes: maxBatchBytes, maxRecordBytes: maxRecordBytes
        )
        guard try await database.accepts(lease) else { throw VaultCoreError.locked }
        do {
            return try await TransferImportRunner.execute(
                accountID: accountID,
                plan: plan,
                checkpointStore: transferCheckpointStore(),
                resumeIfAvailable: resumeIfAvailable,
                now: now,
                loadExistingReceipts: { [self] _, rowReceiptIDs, folderReceiptIDs in
                    try Task.checkCancellation()
                    guard try await self.database.accepts(lease) else {
                        throw VaultCoreError.locked
                    }
                    let committedRows = try await self.database.existingImportRowReceipts(
                        accountID: accountID,
                        receiptIDs: rowReceiptIDs
                    )
                    let committedFolders = try await self.database.existingImportFolderReceipts(
                        accountID: accountID,
                        receiptIDs: folderReceiptIDs
                    )
                    return TransferImportRunner.ExistingReceipts(
                        committedRowReceiptIDs: committedRows,
                        committedFolderIDsByReceipt: committedFolders
                    )
                },
                createFolder: { [self] folder, receipt in
                    try Task.checkCancellation()
                    try await self.requireUnlocked(accountID: accountID)
                    let summary = try await self.saveFolder(accountID: accountID, folderID: nil, name: folder.name, receipt: receipt, expectedLease: lease)
                    return summary.id
                },
                commitCipherBatch: { [self] drafts, rowReceiptIDs in
                    try Task.checkCancellation()
                    try await self.requireUnlocked(accountID: accountID)
                    try await self.commitImportedCiphers(
                        accountID: accountID,
                        drafts: drafts,
                        rowReceiptIDs: rowReceiptIDs, expectedLease: lease
                    )
                },
                onProgress: onProgress
            )
        } catch is CancellationError {
            throw CancellationError()
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public nonisolated func exportVault(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?
    ) async throws -> TransferExportPayload {
        try await accountEngine(for: accountID).run { _ in
            try await self.runConsistentPagedExportPayload(
                accountID: accountID,
                masterPassword: masterPassword,
                format: format,
                exportPassword: exportPassword,
                chunkSize: TransferExportLimits.defaultChunkSize
            )
        }
    }

    /// Streams a personal vault export into a private `0600` temporary file using consistent
    /// bounded paging and chunk decryption, removing partial output automatically on error,
    /// lock, revision change, or cancellation.
    package nonisolated func exportVaultToTemporaryFile(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?,
        chunkSize: Int = TransferExportLimits.defaultChunkSize,
        maxChunkBytes: Int = TransferExportLimits.defaultMaxChunkBytes,
        maxRecordBytes: Int = TransferExportLimits.defaultMaxRecordBytes,
        maxOutputBytes: Int? = nil,
        maxSnapshotRestarts: Int = TransferExportLimits.defaultMaxSnapshotRestarts,
        temporaryDirectory: URL? = nil
    ) async throws -> StagedTransferExportFile {
        try await runConsistentPagedExportToFile(
            accountID: accountID,
            masterPassword: masterPassword,
            format: format,
            exportPassword: exportPassword,
            chunkSize: chunkSize,
            maxChunkBytes: maxChunkBytes,
            maxRecordBytes: maxRecordBytes,
            maxOutputBytes: maxOutputBytes,
            maxSnapshotRestarts: maxSnapshotRestarts,
            temporaryDirectory: temporaryDirectory
        )
    }
}
