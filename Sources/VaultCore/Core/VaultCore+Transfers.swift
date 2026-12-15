import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

extension VaultContainer {
    private static let importBatchSize = 50

    /// Parses an import file in memory and returns a redacted preview without mutating the vault.
    public nonisolated func previewImport(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportPreview {
        let parsed = try await parseImportPayload(
            accountID: accountID,
            data: data,
            format: format,
            password: password,
            destinationFolderID: destinationFolderID
        )
        return TransferImportPreview(
            itemCount: parsed.ciphers.count,
            folderCount: parsed.effectiveDestinationFolderID == nil ? parsed.folders.count : 0,
            skippedCount: parsed.skippedCount,
            organizationBindingsRemoved: parsed.strippedOrgBindingCount
        )
    }

    /// Executes a single-pass online import (parse -> create folders -> create ciphers online -> refresh cache).
    public nonisolated func importVault(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportSummary {
        let lease = try await activeLease(for: accountID)
        return try await accountEngine(for: accountID).importGate.run {
            try await self.performSinglePassImport(
                accountID: accountID,
                lease: lease,
                data: data,
                format: format,
                password: password,
                destinationFolderID: destinationFolderID
            )
        }
    }

    private struct ParsedImportPayload: Sendable {
        let folders: [PlaintextFolder]
        let ciphers: [PlaintextCipher]
        let skippedCount: Int
        let warnings: [String]
        let strippedOrgBindingCount: Int
        let effectiveDestinationFolderID: String?
    }

    private nonisolated func parseImportPayload(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> ParsedImportPayload {
        try Task.checkCancellation()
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

        let accountKey: SymmetricCryptoKey?
        if format == .bitwardenEncryptedJSON {
            accountKey = try? await keyring.exportUserKeyForWrapping(accountID: accountID)
        } else {
            accountKey = nil
        }
        defer { accountKey?.erase() }

        let result: TransferImportResult
        do {
            result = try await computePool.run(priority: .maintenance, accountID: accountID) {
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

        try await requireUnlocked(accountID: accountID)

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

    private nonisolated func performSinglePassImport(
        accountID: String,
        lease: AccountSessionLease,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportSummary {
        let parsed = try await parseImportPayload(
            accountID: accountID,
            data: data,
            format: format,
            password: password,
            destinationFolderID: destinationFolderID
        )
        try await requireActiveLease(lease)

        var folderIDMap: [String: String] = [:]
        var importedFolderCount = 0
        if parsed.effectiveDestinationFolderID == nil {
            for folder in parsed.folders {
                try Task.checkCancellation()
                try await requireActiveLease(lease)
                let created = try await createFolder(accountID: accountID, name: folder.name)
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
            try await requireActiveLease(lease)
            let end = min(start + Self.importBatchSize, resolvedCiphers.count)
            let batchIDs = try await commitImportedCiphers(
                accountID: accountID,
                drafts: Array(resolvedCiphers[start..<end]),
                expectedLease: lease,
                refreshAfterCommit: false
            )
            createdIDs.append(contentsOf: batchIDs)
            start = end
        }

        if !createdIDs.isEmpty {
            await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: createdIDs)
        }

        return TransferImportSummary(
            importedFolderCount: importedFolderCount,
            importedCipherCount: createdIDs.count,
            skippedCount: parsed.skippedCount,
            warnings: parsed.warnings
        )
    }

    public nonisolated func exportVault(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?
    ) async throws -> TransferExportPayload {
        try await accountEngine(for: accountID).run { _ in
            try await self.runPersonalExportPayload(
                accountID: accountID,
                masterPassword: masterPassword,
                format: format,
                exportPassword: exportPassword
            )
        }
    }

    /// Exports the personal vault into a private `0600` temporary file using a single-pass read,
    /// decrypt, encode, and atomic write, removing partial output automatically on error, lock,
    /// or cancellation.
    package nonisolated func exportVaultToTemporaryFile(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?,
        maxOutputBytes: Int? = nil,
        temporaryDirectory: URL? = nil
    ) async throws -> StagedTransferExportFile {
        try await runPersonalExportToFile(
            accountID: accountID,
            masterPassword: masterPassword,
            format: format,
            exportPassword: exportPassword,
            maxOutputBytes: maxOutputBytes,
            temporaryDirectory: temporaryDirectory
        )
    }
}
