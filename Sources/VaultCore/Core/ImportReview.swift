import Foundation
import VaultCoreAPI
import VaultPrimitives

extension VaultContainer: ImportReviewServicing {
    nonisolated func prepareImportPlan(
        accountID: String, data: Data, format: TransferImportFormat, password: String?,
        destinationFolderID: String?, batchSize: Int,
        maxBatchBytes: Int = TransferImportLimits.defaultMaxBatchBytes,
        maxRecordBytes: Int = TransferImportLimits.defaultMaxRecordBytes
    ) async throws -> TransferImportPlan {
        try await requireUnlocked(accountID: accountID)
        let normalizedDestination = TransferHelpers.nonEmptyTrimmed(destinationFolderID)
        if let normalizedDestination {
            let exists: Bool
            do {
                exists = try await database.validateImportDestinationFolder(
                    accountID: accountID,
                    folderID: normalizedDestination
                )
            } catch {
                throw VaultCoreError.map(error)
            }
            guard exists else {
                throw VaultCoreError.invalidInput("The selected destination folder no longer exists.")
            }
        }
        let plan: TransferImportPlan
        do {
            let accountKey: SymmetricCryptoKey?
            if format == .bitwardenEncryptedJSON {
                accountKey = try? await keyring.exportUserKeyForWrapping(accountID: accountID)
            } else {
                accountKey = nil
            }
            defer { accountKey?.erase() }

            let effectiveBatchSize = TransferImportPlan.clampedBatchSize(batchSize)
            plan = try await computePool.run(priority: .maintenance, accountID: accountID) {
                try TransferImportPlan.build(
                    from: data,
                    format: format,
                    password: password,
                    accountKey: accountKey,
                    destinationFolderID: normalizedDestination,
                    batchSize: effectiveBatchSize,
                    maxBatchBytes: maxBatchBytes,
                    maxRecordBytes: maxRecordBytes
                )
            }
        } catch is CancellationError {
            throw CancellationError()
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }

        try await requireUnlocked(accountID: accountID)
        return plan
    }

    public nonisolated func reviewImport(
        accountID: String, data: Data, format: TransferImportFormat, password: String?, destination: String?
    ) async throws -> ImportReview {
        let plan = try await prepareImportPlan(
            accountID: accountID, data: data, format: format, password: password,
            destinationFolderID: destination, batchSize: TransferImportLimits.defaultBatchSize
        )
        let preview = plan.preview
        var previouslyCommitted = 0
        if let checkpoint = try transferCheckpointStore()?.readCheckpoint(
            accountID: accountID, sourceFingerprint: preview.sourceFingerprint
        ), checkpoint.isResumable {
            do {
                try TransferImportRunner.validateCheckpoint(checkpoint, accountID: accountID, against: plan)
            } catch {
                throw VaultCoreError.map(error)
            }
            var committedRowIDs = Set(checkpoint.committedRowIDs)
            let pendingRows = plan.rows.filter { !committedRowIDs.contains($0.rowID) }
            if !pendingRows.isEmpty {
                let pendingReceipts = pendingRows.map {
                    TransferImportRunner.rowReceiptID(jobID: checkpoint.jobID, rowID: $0.rowID)
                }
                let persisted = try await database.existingImportRowReceipts(
                    accountID: accountID,
                    receiptIDs: pendingReceipts
                )
                for row in pendingRows {
                    let receiptID = TransferImportRunner.rowReceiptID(jobID: checkpoint.jobID, rowID: row.rowID)
                    if persisted.contains(receiptID) {
                        committedRowIDs.insert(row.rowID)
                    }
                }
            }
            previouslyCommitted = committedRowIDs.count
        }
        return ImportReview(
            items: preview.cipherCount,
            folders: preview.folderCount,
            skipped: preview.skippedCount,
            organizationBindingsRemoved: preview.strippedOrganizationBindingCount,
            previouslyCommitted: previouslyCommitted,
            sourceFingerprint: plan.sourceFingerprint,
            format: plan.format,
            destinationFolderID: plan.destinationFolderID,
            maxBatchRows: plan.batchSize,
            maxBatchBytes: plan.maxBatchBytes,
            maxRecordBytes: plan.maxRecordBytes
        )
    }

    public nonisolated func unfinishedImports(accountID: String) async throws -> [UnfinishedImport] {
        try await requireUnlocked(accountID: accountID)
        return try transferCheckpointStore()?.checkedIncomplete(accountID: accountID).map {
            UnfinishedImport(id: $0.jobID, format: $0.format, remaining: $0.remainingCipherCount, updatedAt: $0.updatedAt)
        } ?? []
    }

    public nonisolated func forgetImport(accountID: String, jobID: String) async throws {
        let lease = try await activeLease(for: accountID)
        let engine = accountEngine(for: accountID)
        try await engine.importGate.run { [self] in
            guard await engine.currentSessionLease()?.matches(lease) == true,
                  let store = transferCheckpointStore(),
                  let job = try store.checkedIncomplete(accountID: accountID).first(where: { $0.jobID == jobID }) else {
                throw VaultCoreError.invalidInput("Import is no longer pending.")
            }
            store.remove(accountID: accountID, sourceFingerprint: job.sourceFingerprint)
            guard try store.readCheckpoint(accountID: accountID, sourceFingerprint: job.sourceFingerprint) == nil else {
                throw VaultCoreError.storage("Could not remove the import checkpoint.")
            }
        }
    }

    public nonisolated func importWithProgress(
        accountID: String, data: Data, format: TransferImportFormat, password: String?, destination: String?,
        progress: @escaping @Sendable (Int, Int) async -> Void
    ) async throws -> TransferImportSummary {
        try await importVaultWithReport(
            accountID: accountID, data: data, format: format, password: password, destinationFolderID: destination
        ) { value in
            await progress(value.committedCipherCount, value.totalCipherCount)
        }.toImportSummary()
    }
}
