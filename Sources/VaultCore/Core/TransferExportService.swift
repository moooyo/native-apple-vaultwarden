import Foundation
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives

extension VaultContainer: TransferExportServicing {
    /// Private staging directory for finalized and in-progress protected export files.
    package nonisolated func exportStagingDirectory() -> URL {
        let dbURL = database.databaseURL
        if dbURL.isFileURL,
           !dbURL.path.isEmpty,
           dbURL.path != ":memory:" {
            return dbURL
                .deletingLastPathComponent()
                .appendingPathComponent("transfer-exports", isDirectory: true)
        }
        return FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-transfer-exports", isDirectory: true)
    }

    /// Exports the personal vault into a protected (`0600`) temporary file and returns a
    /// single-owner `TransferExportFile` handle for UI/platform handoff.
    public nonisolated func exportVaultToFile(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?
    ) async throws -> TransferExportFile {
        let staged = try await exportVaultToTemporaryFile(
            accountID: accountID,
            masterPassword: masterPassword,
            format: format,
            exportPassword: exportPassword,
            temporaryDirectory: nil
        )
        return staged.toTransferExportFile()
    }

    /// Releases a single-owner staged export file lease and unlinks its private artifact.
    public nonisolated func releaseExportFile(id: UUID) async {
        _ = TransferExportStagingRegistry.shared.release(id: id)
    }

    /// Sweeps any orphaned `.in-progress-*.tmp` or unowned `export-*` files left behind by an
    /// interrupted export without disturbing active in-process export leases.
    @discardableResult
    public nonisolated func sweepInterruptedExportFiles() async -> Int {
        TransferExportStagingRegistry.shared.sweepInterrupted(in: exportStagingDirectory())
    }

    /// Single-pass personal vault export to an atomically staged `0600` temporary file.
    package nonisolated func runPersonalExportToFile(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?,
        maxOutputBytes: Int? = nil,
        temporaryDirectory: URL? = nil
    ) async throws -> StagedTransferExportFile {
        try await accountEngine(for: accountID).run { _ in
            do {
                let lease = try await self.authorizeExportRequest(
                    accountID: accountID,
                    masterPassword: masterPassword,
                    format: format,
                    exportPassword: exportPassword
                )

                var prepared = try await self.preparePersonalExport(
                    accountID: accountID,
                    lease: lease,
                    format: format,
                    exportPassword: exportPassword
                )
                defer { prepared.data.withUnsafeMutableBytes(SecureBytes.erase) }

                if let maxOutputBytes, prepared.data.count > maxOutputBytes {
                    throw TransferError.fileTooLarge
                }

                let stagingDir = temporaryDirectory ?? self.exportStagingDirectory()
                let (exportID, finalURL) = try TransferExportStagingRegistry.shared.stageAtomically(
                    data: prepared.data,
                    accountID: accountID,
                    in: stagingDir,
                    fileExtension: prepared.metadata.suggestedFileExtension
                )

                let staged = StagedTransferExportFile(
                    id: exportID,
                    fileURL: finalURL,
                    metadata: prepared.metadata,
                    sourceRevision: prepared.sourceRevision,
                    metrics: prepared.metrics
                )

                // Re-verify unlock and session lease after finalize so a concurrent lock or
                // sign-out never exposes a finalized export file.
                do {
                    try Task.checkCancellation()
                    try await self.requireUnlocked(accountID: accountID)
                    try await self.database.requireSyncPermit(.session(lease))
                    return staged
                } catch {
                    staged.cleanup()
                    throw error
                }
            } catch is CancellationError {
                throw CancellationError()
            } catch let error as VaultCoreError {
                throw error
            } catch {
                throw VaultCoreError.map(error)
            }
        }
    }

    /// Single-pass personal vault export returning an in-memory `TransferExportPayload`.
    package nonisolated func runPersonalExportPayload(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?
    ) async throws -> TransferExportPayload {
        do {
            let lease = try await authorizeExportRequest(
                accountID: accountID,
                masterPassword: masterPassword,
                format: format,
                exportPassword: exportPassword
            )

            var prepared = try await preparePersonalExport(
                accountID: accountID,
                lease: lease,
                format: format,
                exportPassword: exportPassword
            )
            var completed = false
            defer {
                if !completed {
                    prepared.data.withUnsafeMutableBytes(SecureBytes.erase)
                }
            }

            try Task.checkCancellation()
            try await requireUnlocked(accountID: accountID)
            try await database.requireSyncPermit(.session(lease))

            completed = true
            return TransferExportPayload(
                data: prepared.data,
                suggestedFileExtension: prepared.metadata.suggestedFileExtension,
                isEncrypted: prepared.metadata.isEncrypted,
                excludedAttachmentsCount: prepared.metadata.excludedAttachmentsCount,
                excludedTrashCount: prepared.metadata.excludedTrashCount,
                excludedUnsupportedTypesCount: prepared.metadata.excludedUnsupportedTypesCount
            )
        } catch is CancellationError {
            throw CancellationError()
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    // MARK: - Single-Pass Export Helpers

    private struct PreparedPersonalExport: Sendable {
        var data: Data
        let metadata: TransferExportMetadata
        let sourceRevision: UInt64
        let metrics: TransferExportPipelineMetrics
    }

    private nonisolated func preparePersonalExport(
        accountID: String,
        lease: AccountSessionLease,
        format: TransferExportFormat,
        exportPassword: String?
    ) async throws -> PreparedPersonalExport {
        try Task.checkCancellation()
        try await requireUnlocked(accountID: accountID)

        let snapshot = try await database.loadPersonalExportSnapshot(lease: lease)
        let folders = try await decryptExportFolderRows(
            accountID: accountID,
            folderRows: snapshot.folderRows
        )
        let ciphers = try await decryptExportCipherRows(
            accountID: accountID,
            rows: snapshot.activePersonalCipherRows,
            lease: lease
        )

        try Task.checkCancellation()
        try await requireUnlocked(accountID: accountID)
        guard try await database.accepts(lease) else {
            throw VaultCoreError.locked
        }

        let payload: TransferExportPayload
        if format == .bitwardenEncryptedJSON {
            payload = try await computePool.run(priority: .maintenance, accountID: accountID) {
                try TransferEngine.exportVault(
                    ciphers: ciphers,
                    folders: folders,
                    format: format,
                    password: exportPassword
                )
            }
        } else {
            payload = try TransferEngine.exportVault(
                ciphers: ciphers,
                folders: folders,
                format: format,
                password: exportPassword
            )
        }

        let outputData = payload.data
        let totalExcludedTrash = snapshot.excludedTrashCount + payload.excludedTrashCount
        let exportedCipherCount = max(
            0,
            ciphers.count - payload.excludedTrashCount - payload.excludedUnsupportedTypesCount
        )
        let metadata = TransferExportMetadata(
            suggestedFileExtension: payload.suggestedFileExtension,
            isEncrypted: payload.isEncrypted,
            excludedAttachmentsCount: payload.excludedAttachmentsCount,
            excludedTrashCount: totalExcludedTrash,
            excludedUnsupportedTypesCount: payload.excludedUnsupportedTypesCount,
            byteCount: outputData.count
        )
        let metrics = TransferExportPipelineMetrics(
            maxBufferedRows: snapshot.activePersonalCipherRows.count,
            maxBufferedBytes: outputData.count,
            pagesRead: 1,
            exportedCipherCount: exportedCipherCount,
            snapshotRestarts: 0,
            temporaryBytes: outputData.count
        )
        return PreparedPersonalExport(
            data: outputData,
            metadata: metadata,
            sourceRevision: snapshot.sourceRevision,
            metrics: metrics
        )
    }

    private nonisolated func authorizeExportRequest(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?
    ) async throws -> AccountSessionLease {
        try Task.checkCancellation()
        try await requireUnlocked(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        try await verifyMasterPassword(accountID: accountID, password: masterPassword)
        // Re-check lease after slow KDF verification so lock/sign-out/account switch fences cleanly.
        try Task.checkCancellation()
        try await requireUnlocked(accountID: accountID)
        guard try await database.accepts(lease) else {
            throw VaultCoreError.locked
        }

        if format == .bitwardenEncryptedJSON {
            guard let exportPassword,
                  !exportPassword.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw VaultCoreError.map(TransferError.passwordRequired)
            }
        }
        return lease
    }

    private nonisolated func decryptExportFolderRows(
        accountID: String,
        folderRows: [FolderRow]
    ) async throws -> [PlaintextFolder] {
        guard !folderRows.isEmpty else { return [] }
        let folderInputs: [(id: String, encName: EncString?, revisionDate: Date)] = folderRows.map { row in
            (
                id: row.id,
                encName: row.encName.flatMap { try? EncString(parsing: $0) },
                revisionDate: BitwardenJSON.parseISO8601Date(row.revisionDate) ?? Date(timeIntervalSince1970: 0)
            )
        }

        let summaries = try await keyring.decryptFolderNames(
            accountID: accountID,
            folders: folderInputs
        )
        return summaries.map {
            PlaintextFolder(id: $0.id, name: $0.name, revisionDate: $0.revisionDate)
        }
    }

    private nonisolated func decryptExportCipherRows(
        accountID: String,
        rows: [CipherRow],
        lease: AccountSessionLease
    ) async throws -> [PlaintextCipher] {
        var decrypted: [PlaintextCipher] = []
        decrypted.reserveCapacity(rows.count)
        for row in rows {
            try Task.checkCancellation()
            guard try await database.accepts(lease) else {
                throw VaultCoreError.locked
            }
            decrypted.append(try await decryptSingleRow(accountID: accountID, row: row))
        }
        return decrypted
    }
}
