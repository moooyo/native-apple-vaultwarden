import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

/// Dedicated single-pass transfer orchestrator performing in-memory import preview,
/// 50-item batched online import serialized on `AccountRuntime.importGate`, and
/// `0600` staged personal export.
final class TransferService: Sendable {
    private static let importBatchSize = 50

    private let database: VaultDatabase
    private let keyring: VaultKeyring
    private let computePool: NonCooperativeWorkerPool

    init(
        database: VaultDatabase,
        keyring: VaultKeyring,
        computePool: NonCooperativeWorkerPool
    ) {
        self.database = database
        self.keyring = keyring
        self.computePool = computePool
    }

    func exportStagingDirectory() -> URL {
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

    // MARK: - Import

    struct ParsedImportPayload: Sendable {
        let folders: [PlaintextFolder]
        let ciphers: [PlaintextCipher]
        let skippedCount: Int
        let warnings: [String]
        let strippedOrgBindingCount: Int
        let effectiveDestinationFolderID: String?
    }

    func previewImport(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?,
        host: any TransferHostDelegate
    ) async throws -> TransferImportPreview {
        let parsed = try await parseImportPayload(
            accountID: accountID,
            data: data,
            format: format,
            password: password,
            destinationFolderID: destinationFolderID,
            host: host
        )
        return TransferImportPreview(
            itemCount: parsed.ciphers.count,
            folderCount: parsed.effectiveDestinationFolderID == nil ? parsed.folders.count : 0,
            skippedCount: parsed.skippedCount,
            organizationBindingsRemoved: parsed.strippedOrgBindingCount
        )
    }

    func importVault(
        context: AccountExecutionContext,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?,
        host: any TransferHostDelegate
    ) async throws -> TransferImportSummary {
        try await context.importGate.run {
            let parsed = try await self.parseImportPayload(
                accountID: context.accountID,
                data: data,
                format: format,
                password: password,
                destinationFolderID: destinationFolderID,
                host: host
            )
            try context.requireActiveLease()

            var folderIDMap: [String: String] = [:]
            var importedFolderCount = 0
            if parsed.effectiveDestinationFolderID == nil {
                for folder in parsed.folders {
                    try Task.checkCancellation()
                    try context.requireActiveLease()
                    let created = try await host.createFolder(accountID: context.accountID, name: folder.name)
                    folderIDMap[folder.id] = created.id
                    importedFolderCount += 1
                }
            }

            let resolvedCiphers: [PlaintextCipher] = parsed.ciphers.map { cipher in
                var copy = cipher
                if let fixedFolder = parsed.effectiveDestinationFolderID {
                    copy.folderID = fixedFolder
                } else if let srcFolder = cipher.folderID {
                    copy.folderID = folderIDMap[srcFolder]
                }
                return copy
            }

            var createdIDs: [String] = []
            createdIDs.reserveCapacity(resolvedCiphers.count)
            var start = 0
            while start < resolvedCiphers.count {
                try Task.checkCancellation()
                try context.requireActiveLease()
                let end = min(start + Self.importBatchSize, resolvedCiphers.count)
                let batchIDs = try await host.commitImportedCiphers(
                    accountID: context.accountID,
                    drafts: Array(resolvedCiphers[start..<end]),
                    expectedLease: context.lease,
                    refreshAfterCommit: false
                )
                createdIDs.append(contentsOf: batchIDs)
                start = end
            }

            if !createdIDs.isEmpty {
                let importedTypes = resolvedCiphers.map(\.type)
                await host.postVaultMutationRefresh(
                    accountID: context.accountID,
                    changedCipherIDs: createdIDs,
                    mutatedCipherTypes: importedTypes.isEmpty ? nil : importedTypes,
                    delta: nil,
                    skipIndexPatch: true,
                    lease: context.lease
                )
            }

            return TransferImportSummary(
                importedFolderCount: importedFolderCount,
                importedCipherCount: createdIDs.count,
                skippedCount: parsed.skippedCount,
                warnings: parsed.warnings
            )
        }
    }

    private func parseImportPayload(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?,
        host: any TransferHostDelegate
    ) async throws -> ParsedImportPayload {
        try Task.checkCancellation()
        try await host.requireUnlocked(accountID: accountID)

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

        let accountKey: SymmetricCryptoKey?
        if format == .bitwardenEncryptedJSON {
            accountKey = try? await keyring.exportUserKeyForWrapping(accountID: accountID)
        } else {
            accountKey = nil
        }
        defer { accountKey?.erase() }

        let result: TransferImportResult
        do {
            result = try await computePool.run {
                try TransferEngine.importData(
                    data,
                    format: format,
                    password: password,
                    accountKey: accountKey,
                    destinationFolderID: normalizedDestination
                )
            }
        } catch is CancellationError {
            throw CancellationError()
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }

        try await host.requireUnlocked(accountID: accountID)

        var strippedCount = 0
        var sanitizedCiphers: [PlaintextCipher] = []
        sanitizedCiphers.reserveCapacity(result.ciphers.count)
        for var cipher in result.ciphers {
            if cipher.organizationID != nil || !cipher.collectionIDs.isEmpty {
                strippedCount += 1
                cipher.organizationID = nil
                cipher.collectionIDs = []
            }
            sanitizedCiphers.append(cipher)
        }

        return ParsedImportPayload(
            folders: result.folders,
            ciphers: sanitizedCiphers,
            skippedCount: result.skippedCount,
            warnings: result.warnings,
            strippedOrgBindingCount: strippedCount,
            effectiveDestinationFolderID: normalizedDestination
        )
    }

    // MARK: - Staged Personal Export

    func exportPersonalVaultToFile(
        context: AccountExecutionContext,
        format: TransferExportFormat,
        exportPassword: String?,
        maxOutputBytes: Int?,
        temporaryDirectory: URL?,
        host: any TransferHostDelegate
    ) async throws -> StagedTransferExportFile {
        if format == .bitwardenEncryptedJSON {
            guard let exportPassword,
                  !exportPassword.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw VaultCoreError.map(TransferError.passwordRequired)
            }
        }

        try Task.checkCancellation()
        try await context.requireUnlocked()
        try context.requireActiveLease()

        let snapshot = try await database.loadPersonalExportSnapshot(accountID: context.accountID)
        let folders = try await decryptExportFolderRows(
            accountID: context.accountID,
            folderRows: snapshot.folderRows
        )

        let stagingDir = temporaryDirectory ?? exportStagingDirectory()

        // True O(1)-RAM streaming export for unencrypted CSV & Bitwarden JSON formats:
        // decrypt and flush one cipher at a time directly to a private 0600 staged file.
        if format == .bitwardenCSV || format == .bitwardenJSON {
            let staged: StagedTransferExportFile
            if format == .bitwardenCSV {
                let writer = try StreamingCSVExportWriter(
                    directoryURL: stagingDir,
                    folders: folders,
                    maxBytes: maxOutputBytes ?? TransferExportLimits.maxUnencryptedExportBytes
                )
                var exportedCount = 0
                do {
                    for row in snapshot.activePersonalCipherRows {
                        try Task.checkCancellation()
                        try context.requireActiveLease()
                        let plaintext = try await host.decryptSingleRow(accountID: context.accountID, row: row)
                        try writer.append(plaintext)
                        if plaintext.deletedDate == nil && (plaintext.type == .login || plaintext.type == .secureNote) {
                            exportedCount += 1
                        }
                    }
                    try Task.checkCancellation()
                    try await context.requireUnlocked()
                    try context.requireActiveLease()
                    let rawStaged = try writer.finish(
                        sourceRevision: snapshot.sourceRevision,
                        metrics: TransferExportPipelineMetrics(
                            maxBufferedRows: snapshot.activePersonalCipherRows.isEmpty ? 0 : 1,
                            maxBufferedBytes: 64 * 1024,
                            pagesRead: snapshot.activePersonalCipherRows.isEmpty ? 0 : 1,
                            exportedCipherCount: exportedCount,
                            snapshotRestarts: 0,
                            temporaryBytes: 0
                        )
                    )
                    let mergedMeta = TransferExportMetadata(
                        suggestedFileExtension: rawStaged.metadata.suggestedFileExtension,
                        isEncrypted: false,
                        excludedAttachmentsCount: rawStaged.metadata.excludedAttachmentsCount,
                        excludedTrashCount: snapshot.excludedTrashCount + rawStaged.metadata.excludedTrashCount,
                        excludedUnsupportedTypesCount: rawStaged.metadata.excludedUnsupportedTypesCount,
                        byteCount: rawStaged.metadata.byteCount
                    )
                    staged = StagedTransferExportFile(
                        id: rawStaged.id,
                        fileURL: rawStaged.fileURL,
                        metadata: mergedMeta,
                        sourceRevision: rawStaged.sourceRevision,
                        metrics: TransferExportPipelineMetrics(
                            maxBufferedRows: rawStaged.metrics.maxBufferedRows,
                            maxBufferedBytes: min(rawStaged.metadata.byteCount, 64 * 1024),
                            pagesRead: rawStaged.metrics.pagesRead,
                            exportedCipherCount: exportedCount,
                            snapshotRestarts: 0,
                            temporaryBytes: rawStaged.metadata.byteCount
                        )
                    )
                } catch {
                    writer.cancel()
                    throw error
                }
            } else {
                let writer = try StreamingBitwardenJSONExportWriter(
                    directoryURL: stagingDir,
                    folders: folders,
                    mode: .unencrypted,
                    maxBytes: maxOutputBytes ?? TransferExportLimits.maxUnencryptedExportBytes
                )
                var exportedCount = 0
                do {
                    for row in snapshot.activePersonalCipherRows {
                        try Task.checkCancellation()
                        try context.requireActiveLease()
                        let plaintext = try await host.decryptSingleRow(accountID: context.accountID, row: row)
                        try writer.append(plaintext)
                        if plaintext.deletedDate == nil {
                            exportedCount += 1
                        }
                    }
                    try Task.checkCancellation()
                    try await context.requireUnlocked()
                    try context.requireActiveLease()
                    let rawStaged = try writer.finish(
                        sourceRevision: snapshot.sourceRevision,
                        metrics: TransferExportPipelineMetrics(
                            maxBufferedRows: snapshot.activePersonalCipherRows.isEmpty ? 0 : 1,
                            maxBufferedBytes: 64 * 1024,
                            pagesRead: snapshot.activePersonalCipherRows.isEmpty ? 0 : 1,
                            exportedCipherCount: exportedCount,
                            snapshotRestarts: 0,
                            temporaryBytes: 0
                        )
                    )
                    let mergedMeta = TransferExportMetadata(
                        suggestedFileExtension: rawStaged.metadata.suggestedFileExtension,
                        isEncrypted: false,
                        excludedAttachmentsCount: rawStaged.metadata.excludedAttachmentsCount,
                        excludedTrashCount: snapshot.excludedTrashCount + rawStaged.metadata.excludedTrashCount,
                        excludedUnsupportedTypesCount: rawStaged.metadata.excludedUnsupportedTypesCount,
                        byteCount: rawStaged.metadata.byteCount
                    )
                    staged = StagedTransferExportFile(
                        id: rawStaged.id,
                        fileURL: rawStaged.fileURL,
                        metadata: mergedMeta,
                        sourceRevision: rawStaged.sourceRevision,
                        metrics: TransferExportPipelineMetrics(
                            maxBufferedRows: rawStaged.metrics.maxBufferedRows,
                            maxBufferedBytes: min(rawStaged.metadata.byteCount, 64 * 1024),
                            pagesRead: rawStaged.metrics.pagesRead,
                            exportedCipherCount: exportedCount,
                            snapshotRestarts: 0,
                            temporaryBytes: rawStaged.metadata.byteCount
                        )
                    )
                } catch {
                    writer.cancel()
                    throw error
                }
            }

            do {
                try Task.checkCancellation()
                try await context.requireUnlocked()
                try context.requireActiveLease()
                return staged
            } catch {
                staged.cleanup()
                throw error
            }
        }

        var ciphers: [PlaintextCipher] = []
        ciphers.reserveCapacity(snapshot.activePersonalCipherRows.count)
        for row in snapshot.activePersonalCipherRows {
            try Task.checkCancellation()
            try context.requireActiveLease()
            ciphers.append(try await host.decryptSingleRow(accountID: context.accountID, row: row))
        }

        try Task.checkCancellation()
        try await context.requireUnlocked()
        try context.requireActiveLease()

        let immutableCiphers = ciphers
        let payload = try await computePool.run {
            try TransferEngine.exportVault(
                ciphers: immutableCiphers,
                folders: folders,
                format: format,
                password: exportPassword
            )
        }

        var outputData = payload.data
        defer { outputData.withUnsafeMutableBytes(SecureBytes.erase) }

        if let maxOutputBytes, outputData.count > maxOutputBytes {
            throw TransferError.fileTooLarge
        }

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

        let (exportID, finalURL) = try TransferExportStaging.writePrivateFile(
            data: outputData,
            in: stagingDir,
            fileExtension: metadata.suggestedFileExtension
        )

        let staged = StagedTransferExportFile(
            id: exportID,
            fileURL: finalURL,
            metadata: metadata,
            sourceRevision: snapshot.sourceRevision,
            metrics: metrics
        )

        do {
            try Task.checkCancellation()
            try await context.requireUnlocked()
            try context.requireActiveLease()
            return staged
        } catch {
            staged.cleanup()
            throw error
        }
    }

    private func decryptExportFolderRows(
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
}
