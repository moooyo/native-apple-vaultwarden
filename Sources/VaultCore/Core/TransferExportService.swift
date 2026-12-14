import Foundation
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives

/// Internal signal raised when the pinned vault revision changes mid-export.
private struct ExportSnapshotChangedSignal: Error, Sendable {
    let observedRevision: UInt64
}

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

    /// Streams a consistent, paged personal vault export into a protected (`0600`) temporary file
    /// and returns a single-owner `TransferExportFile` handle for UI/platform handoff.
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
            chunkSize: TransferExportLimits.defaultChunkSize,
            maxChunkBytes: TransferExportLimits.defaultMaxChunkBytes,
            maxRecordBytes: TransferExportLimits.defaultMaxRecordBytes,
            maxSnapshotRestarts: TransferExportLimits.defaultMaxSnapshotRestarts,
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

    /// Paged, source-pinned temporary file export with injectable ceilings and test hooks.
    package nonisolated func runConsistentPagedExportToFile(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?,
        chunkSize: Int = TransferExportLimits.defaultChunkSize,
        maxChunkBytes: Int = TransferExportLimits.defaultMaxChunkBytes,
        maxRecordBytes: Int = TransferExportLimits.defaultMaxRecordBytes,
        maxOutputBytes: Int? = nil,
        maxSnapshotRestarts: Int = TransferExportLimits.defaultMaxSnapshotRestarts,
        temporaryDirectory: URL? = nil,
        onBeforePageRead: (@Sendable (_ pageIndex: Int, _ attempt: Int) async throws -> Void)? = nil,
        writeChunkToFile: (@Sendable (FileHandle, Data) throws -> Void)? = nil
    ) async throws -> StagedTransferExportFile {
        try await accountEngine(for: accountID).run { _ in
            let lease = try await self.authorizeExportRequest(
                accountID: accountID,
                masterPassword: masterPassword,
                format: format,
                exportPassword: exportPassword
            )

            let stagingDir = temporaryDirectory ?? self.exportStagingDirectory()
            let allowedRestarts = max(0, maxSnapshotRestarts)
            var restartCount = 0

            while true {
                try Task.checkCancellation()
                try await self.requireUnlocked(accountID: accountID)

                let header: TransferExportSnapshotHeader
                do {
                    header = try await self.database.beginPersonalExportSnapshot(
                        lease: lease,
                        maxRecordBytes: maxRecordBytes
                    )
                } catch let error as VaultCoreError {
                    throw error
                } catch {
                    throw VaultCoreError.map(error)
                }

                try Self.enforceUpfrontMaterializationLimit(
                    format: format,
                    activePersonalCipherCount: header.activePersonalCipherCount,
                    maxOutputBytes: maxOutputBytes
                )

                let decryptedFolders = try await self.decryptExportFolderRows(
                    accountID: accountID,
                    folderRows: header.folderRows
                )
                let context = header.context
                let attemptNumber = restartCount

                actor PageCounter {
                    var value = 0
                    func next() -> Int {
                        defer { value += 1 }
                        return value
                    }
                }
                let pageCounter = PageCounter()

                do {
                    let staged = try await TransferStreamingExporter.exportPagedToTemporaryFile(
                        accountID: accountID,
                        sourceRevision: context.sourceRevision,
                        folders: decryptedFolders,
                        initialExcludedTrashCount: header.excludedTrashCount,
                        format: format,
                        password: exportPassword,
                        maxChunkRows: chunkSize,
                        maxChunkBytes: maxChunkBytes,
                        maxRecordBytes: maxRecordBytes,
                        maxOutputBytes: maxOutputBytes,
                        temporaryDirectory: stagingDir,
                        sweepInterruptedBeforeStart: attemptNumber == 0,
                        snapshotRestarts: restartCount,
                        fetchNextPage: { [self] (cursor: TransferExportPageCursor?) in
                            let pageIndex = await pageCounter.next()
                            if let onBeforePageRead {
                                try await onBeforePageRead(pageIndex, attemptNumber)
                            }
                            let pageResult = try await self.database.nextPersonalExportPage(
                                context: context,
                                after: cursor,
                                maxRows: chunkSize,
                                maxBytes: maxChunkBytes,
                                maxRecordBytes: maxRecordBytes
                            )
                            switch pageResult {
                            case .page(let page):
                                return TransferStreamingExporter.PagedBatch(
                                    rows: page.rows,
                                    rawBytes: page.rawBytes,
                                    nextCursor: page.nextCursor
                                )
                            case .sourceChanged(let observedRevision):
                                throw ExportSnapshotChangedSignal(observedRevision: observedRevision)
                            }
                        },
                        classifyRow: { row in
                            Self.classifyPersonalExportRow(row, format: format)
                        },
                        checkActive: { [self] in
                            try Task.checkCancellation()
                            try await self.requireUnlocked(accountID: accountID)
                            guard try await self.database.accepts(lease) else {
                                throw VaultCoreError.locked
                            }
                        },
                        verifyConsistentBeforeFinalize: { [self] in
                            let stillConsistent = try await self.database.verifyPersonalExportContext(context)
                            guard stillConsistent else {
                                let rev = (try? await self.database.vaultRevisionState(accountID: accountID).revision) ?? context.sourceRevision
                                throw ExportSnapshotChangedSignal(observedRevision: rev)
                            }
                        },
                        decryptChunk: { [self] chunkRows in
                            try await self.decryptExportChunk(accountID: accountID, rows: chunkRows)
                        },
                        runCrypto: { [computePool] work in
                            try await computePool.run(priority: .maintenance, accountID: accountID, work)
                        },
                        writeChunkToFile: writeChunkToFile
                    )
                    // Lock may have raced the final rename after the last page.
                    do {
                        try Task.checkCancellation()
                        try await self.database.requireSyncPermit(.session(lease))
                        return staged
                    } catch {
                        staged.cleanup()
                        throw error
                    }
                } catch is ExportSnapshotChangedSignal {
                    if restartCount < allowedRestarts {
                        restartCount += 1
                        continue
                    }
                    throw VaultCoreError.conflict("The vault changed while exporting. Please try again.")
                } catch is CancellationError {
                    throw CancellationError()
                } catch let error as VaultCoreError {
                    throw error
                } catch {
                    throw VaultCoreError.map(error)
                }
            }
        }
    }

    /// Paged, source-pinned in-memory export backing the legacy `VaultToolsServicing.exportVault` API.
    package nonisolated func runConsistentPagedExportPayload(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?,
        chunkSize: Int = TransferExportLimits.defaultChunkSize,
        maxChunkBytes: Int = TransferExportLimits.defaultMaxChunkBytes,
        maxRecordBytes: Int = TransferExportLimits.defaultMaxRecordBytes,
        maxSnapshotRestarts: Int = TransferExportLimits.defaultMaxSnapshotRestarts
    ) async throws -> TransferExportPayload {
        let lease = try await authorizeExportRequest(
            accountID: accountID,
            masterPassword: masterPassword,
            format: format,
            exportPassword: exportPassword
        )

        let allowedRestarts = max(0, maxSnapshotRestarts)
        var restartCount = 0

        while true {
            try Task.checkCancellation()
            try await requireUnlocked(accountID: accountID)

            let header: TransferExportSnapshotHeader
            do {
                header = try await database.beginPersonalExportSnapshot(
                    lease: lease,
                    maxRecordBytes: maxRecordBytes
                )
            } catch let error as VaultCoreError {
                throw error
            } catch {
                throw VaultCoreError.map(error)
            }

            try Self.enforceUpfrontMaterializationLimit(
                format: format,
                activePersonalCipherCount: header.activePersonalCipherCount,
                maxOutputBytes: nil
            )

            let decryptedFolders = try await decryptExportFolderRows(
                accountID: accountID,
                folderRows: header.folderRows
            )
            let context = header.context

            do {
                return try await TransferStreamingExporter.exportPagedChunked(
                    folders: decryptedFolders,
                    initialExcludedTrashCount: header.excludedTrashCount,
                    format: format,
                    password: exportPassword,
                    maxChunkRows: chunkSize,
                    maxChunkBytes: maxChunkBytes,
                    maxRecordBytes: maxRecordBytes,
                    fetchNextPage: { [self] (cursor: TransferExportPageCursor?) in
                        let pageResult = try await self.database.nextPersonalExportPage(
                            context: context,
                            after: cursor,
                            maxRows: chunkSize,
                            maxBytes: maxChunkBytes,
                            maxRecordBytes: maxRecordBytes
                        )
                        switch pageResult {
                        case .page(let page):
                            return TransferStreamingExporter.PagedBatch(
                                rows: page.rows,
                                rawBytes: page.rawBytes,
                                nextCursor: page.nextCursor
                            )
                        case .sourceChanged(let observedRevision):
                            throw ExportSnapshotChangedSignal(observedRevision: observedRevision)
                        }
                    },
                    classifyRow: { row in
                        Self.classifyPersonalExportRow(row, format: format)
                    },
                    checkActive: { [self] in
                        try Task.checkCancellation()
                        try await self.requireUnlocked(accountID: accountID)
                        guard try await self.database.accepts(lease) else {
                            throw VaultCoreError.locked
                        }
                    },
                    verifyConsistentBeforeFinalize: { [self] in
                        let stillConsistent = try await self.database.verifyPersonalExportContext(context)
                        guard stillConsistent else {
                            let rev = (try? await self.database.vaultRevisionState(accountID: accountID).revision) ?? context.sourceRevision
                            throw ExportSnapshotChangedSignal(observedRevision: rev)
                        }
                    },
                    decryptChunk: { [self] chunkRows in
                        try await self.decryptExportChunk(accountID: accountID, rows: chunkRows)
                    },
                    runCrypto: { [computePool] work in
                        try await computePool.run(priority: .maintenance, accountID: accountID, work)
                    }
                )
            } catch is ExportSnapshotChangedSignal {
                if restartCount < allowedRestarts {
                    restartCount += 1
                    continue
                }
                throw VaultCoreError.conflict("The vault changed while exporting. Please try again.")
            } catch is CancellationError {
                throw CancellationError()
            } catch let error as VaultCoreError {
                throw error
            } catch {
                throw VaultCoreError.map(error)
            }
        }
    }

    // MARK: - Export Helpers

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

    /// Rejects encrypted JSON exports before staging when even minimal per-item JSON framing
    /// exceeds the disclosed 24 MiB plaintext materialization ceiling.
    private static func enforceUpfrontMaterializationLimit(
        format: TransferExportFormat,
        activePersonalCipherCount: Int,
        maxOutputBytes: Int?
    ) throws {
        guard format.requiresFullMaterialization else { return }
        let limit = maxOutputBytes ?? TransferExportLimits.maxEncryptedExportPlaintextBytes
        // Minimal serialized Bitwarden JSON item framing (`{"favorite":false,"id":"...","name":"","reprompt":0,"type":1}`) is >= 64 bytes.
        let minimumFramingBytes = activePersonalCipherCount * 64
        if minimumFramingBytes > limit {
            throw VaultCoreError.map(TransferError.fileTooLarge)
        }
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

        do {
            let summaries = try await keyring.decryptFolderNames(
                accountID: accountID,
                folders: folderInputs
            )
            return summaries.map {
                PlaintextFolder(id: $0.id, name: $0.name, revisionDate: $0.revisionDate)
            }
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    private nonisolated func decryptExportChunk(
        accountID: String,
        rows: [CipherRow]
    ) async throws -> [PlaintextCipher] {
        var decrypted: [PlaintextCipher] = []
        decrypted.reserveCapacity(rows.count)
        for row in rows {
            try Task.checkCancellation()
            let detail = try await decryptSingleRow(accountID: accountID, row: row)
            decrypted.append(detail)
        }
        return decrypted
    }

    private static func classifyPersonalExportRow(
        _ row: CipherRow,
        format: TransferExportFormat
    ) -> TransferExportRowClassification {
        if row.deletedDate != nil {
            return .excludedTrash
        }
        if format == .bitwardenCSV,
           row.type != CipherType.login.rawValue,
           row.type != CipherType.secureNote.rawValue {
            if let rawBlob = row.encBlob, !rawBlob.isEmpty {
                // Count encrypted attachment metadata without decrypting card/identity/SSH secrets;
                // fall back to `.include` if the blob is malformed so export fails loudly.
                if let payload = try? CipherPayload.decode(from: rawBlob) {
                    return .excludedUnsupportedType(attachmentCount: payload.attachments?.count ?? 0)
                }
                return .include
            }
            return .excludedUnsupportedType(attachmentCount: 0)
        }
        return .include
    }
}
