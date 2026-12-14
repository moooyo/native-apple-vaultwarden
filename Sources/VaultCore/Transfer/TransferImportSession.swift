import CryptoKit
import Foundation
import VaultPrimitives

/// Bounded batching constants for local-first vault imports.
public enum TransferImportLimits {
    /// Maximum number of ciphers committed in a single local transaction batch.
    public static let maxBatchSize: Int = 250

    /// Default batch size used by `VaultContainer.importVault` and `TransferImportPlan`.
    public static let defaultBatchSize: Int = 250
}

/// A sanitized import row paired with a deterministic source-row identifier scoped to its
/// `TransferImportPlan.sourceFingerprint`.
public struct TransferImportSourceRow: Sendable, Equatable {
    public let rowID: String
    public let cipher: PlaintextCipher

    public init(rowID: String, cipher: PlaintextCipher) {
        self.rowID = rowID
        self.cipher = cipher
    }
}

/// Redacted, zero-secret preview summarizing an import plan before committing items.
public struct TransferImportPreview: Sendable, Equatable {
    public let sourceFingerprint: String
    public let format: TransferImportFormat
    public let folderCount: Int
    public let cipherCount: Int
    public let cipherCountsByType: [CipherType: Int]
    public let skippedCount: Int
    public let warningCount: Int
    public let warnings: [String]
    public let estimatedBatchCount: Int
    public let strippedOrganizationBindingCount: Int

    public init(
        sourceFingerprint: String,
        format: TransferImportFormat,
        folderCount: Int,
        cipherCount: Int,
        cipherCountsByType: [CipherType: Int],
        skippedCount: Int,
        warningCount: Int,
        warnings: [String],
        estimatedBatchCount: Int,
        strippedOrganizationBindingCount: Int
    ) {
        self.sourceFingerprint = sourceFingerprint
        self.format = format
        self.folderCount = folderCount
        self.cipherCount = cipherCount
        self.cipherCountsByType = cipherCountsByType
        self.skippedCount = skippedCount
        self.warningCount = warningCount
        self.warnings = warnings
        self.estimatedBatchCount = estimatedBatchCount
        self.strippedOrganizationBindingCount = strippedOrganizationBindingCount
    }
}

/// Parsed, sanitized, deterministically indexed import plan ready for bounded batch commits.
public struct TransferImportPlan: Sendable, Equatable {
    public let sourceFingerprint: String
    public let format: TransferImportFormat
    public let destinationFolderID: String?
    public let folders: [PlaintextFolder]
    public let rows: [TransferImportSourceRow]
    public let skippedCount: Int
    public let warnings: [String]
    public let strippedOrganizationBindingCount: Int
    public let batchSize: Int

    public init(
        sourceFingerprint: String,
        format: TransferImportFormat,
        destinationFolderID: String?,
        folders: [PlaintextFolder],
        rows: [TransferImportSourceRow],
        skippedCount: Int,
        warnings: [String],
        strippedOrganizationBindingCount: Int,
        batchSize: Int = TransferImportLimits.defaultBatchSize
    ) {
        self.sourceFingerprint = sourceFingerprint
        self.format = format
        self.destinationFolderID = destinationFolderID
        self.folders = folders
        self.rows = rows
        self.skippedCount = skippedCount
        self.warnings = warnings
        self.strippedOrganizationBindingCount = strippedOrganizationBindingCount
        self.batchSize = Self.clampedBatchSize(batchSize)
    }

    /// Clamps any caller-supplied batch size into `1...TransferImportLimits.maxBatchSize`.
    public static func clampedBatchSize(_ requested: Int) -> Int {
        max(1, min(requested, TransferImportLimits.maxBatchSize))
    }

    /// Computes a deterministic SHA-256 fingerprint for the raw import input, format, and target folder.
    /// Contains no plaintext secrets and is safe to persist in import checkpoints.
    public static func computeSourceFingerprint(
        data: Data,
        format: TransferImportFormat,
        destinationFolderID: String?
    ) -> String {
        var hasher = SHA256()
        hasher.update(data: Data(format.rawValue.utf8))
        hasher.update(data: Data([0]))
        if let destination = TransferHelpers.nonEmptyTrimmed(destinationFolderID) {
            hasher.update(data: Data(destination.utf8))
        }
        hasher.update(data: Data([0]))
        hasher.update(data: data)
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// Parses raw transfer bytes via `TransferEngine.importData` and builds a sanitized,
    /// deterministically indexed `TransferImportPlan`.
    public static func build(
        from data: Data,
        format: TransferImportFormat,
        password: String? = nil,
        accountKey: SymmetricCryptoKey? = nil,
        destinationFolderID: String? = nil,
        batchSize: Int = TransferImportLimits.defaultBatchSize
    ) throws -> TransferImportPlan {
        let parsed = try TransferEngine.importData(
            data,
            format: format,
            password: password,
            accountKey: accountKey,
            destinationFolderID: destinationFolderID
        )
        let normalizedDestination = TransferHelpers.nonEmptyTrimmed(destinationFolderID)
        let fingerprint = computeSourceFingerprint(
            data: data,
            format: format,
            destinationFolderID: normalizedDestination
        )

        var strippedOrgCount = 0
        var rows: [TransferImportSourceRow] = []
        rows.reserveCapacity(parsed.ciphers.count)

        for (index, rawCipher) in parsed.ciphers.enumerated() {
            var cipher = rawCipher
            cipher.id = nil
            if (cipher.organizationID != nil && !(cipher.organizationID?.isEmpty ?? true))
                || !cipher.collectionIDs.isEmpty {
                strippedOrgCount += 1
            }
            // Strip foreign organization/collection bindings on personal vault import so imports
            // never fail with missing organization keys or collection authorization errors.
            cipher.organizationID = nil
            cipher.collectionIDs = []
            rows.append(
                TransferImportSourceRow(
                    rowID: "row-\(index)",
                    cipher: cipher
                )
            )
        }

        return TransferImportPlan(
            sourceFingerprint: fingerprint,
            format: format,
            destinationFolderID: normalizedDestination,
            folders: parsed.folders,
            rows: rows,
            skippedCount: parsed.skippedCount,
            warnings: parsed.warnings,
            strippedOrganizationBindingCount: strippedOrgCount,
            batchSize: batchSize
        )
    }

    /// Redacted preview suitable for pre-commit inspection and diagnostics.
    public var preview: TransferImportPreview {
        var countsByType: [CipherType: Int] = [:]
        for row in rows {
            countsByType[row.cipher.type, default: 0] += 1
        }
        let estimatedBatches = rows.isEmpty ? 0 : ((rows.count + batchSize - 1) / batchSize)
        return TransferImportPreview(
            sourceFingerprint: sourceFingerprint,
            format: format,
            folderCount: folders.count,
            cipherCount: rows.count,
            cipherCountsByType: countsByType,
            skippedCount: skippedCount,
            warningCount: warnings.count,
            warnings: warnings,
            estimatedBatchCount: estimatedBatches,
            strippedOrganizationBindingCount: strippedOrganizationBindingCount
        )
    }

    /// Resolves the final personal-vault draft for `row`, applying mapped folder IDs or the
    /// explicit destination folder override.
    public func resolvedDraft(
        for row: TransferImportSourceRow,
        folderIDMap: [String: String]
    ) -> PlaintextCipher {
        var draft = row.cipher
        draft.id = nil
        draft.organizationID = nil
        draft.collectionIDs = []
        if let oldFolderID = draft.folderID, let mappedFolderID = folderIDMap[oldFolderID] {
            draft.folderID = mappedFolderID
        } else if let destinationFolderID, !destinationFolderID.isEmpty {
            draft.folderID = destinationFolderID
        } else {
            draft.folderID = nil
        }
        return draft
    }
}

/// Strictly non-sensitive durable progress checkpoint for resumable batch imports.
///
/// Persists only opaque source-row IDs, opaque folder ID mappings, counts, and job status —
/// never item names, folder names, URLs, credentials, or raw file content.
public struct TransferImportCheckpoint: Codable, Sendable, Equatable {
    public enum State: String, Codable, Sendable, Equatable {
        case inProgress
        case cancelled
        case failed
        case completed
    }

    public let jobID: String
    public let accountID: String
    public let sourceFingerprint: String
    public let format: TransferImportFormat
    public let destinationFolderID: String?
    public let totalFolderCount: Int
    public let totalCipherCount: Int
    public let batchSize: Int
    public var folderIDMap: [String: String]
    public var committedRowIDs: [String]
    public let skippedCount: Int
    public var state: State
    public var updatedAt: Date

    public init(
        jobID: String = UUID().uuidString.lowercased(),
        accountID: String,
        sourceFingerprint: String,
        format: TransferImportFormat,
        destinationFolderID: String?,
        totalFolderCount: Int,
        totalCipherCount: Int,
        batchSize: Int,
        folderIDMap: [String: String] = [:],
        committedRowIDs: [String] = [],
        skippedCount: Int = 0,
        state: State = .inProgress,
        updatedAt: Date = Date()
    ) {
        self.jobID = jobID
        self.accountID = accountID
        self.sourceFingerprint = sourceFingerprint
        self.format = format
        self.destinationFolderID = destinationFolderID
        self.totalFolderCount = totalFolderCount
        self.totalCipherCount = totalCipherCount
        self.batchSize = TransferImportPlan.clampedBatchSize(batchSize)
        self.folderIDMap = folderIDMap
        self.committedRowIDs = committedRowIDs
        self.skippedCount = skippedCount
        self.state = state
        self.updatedAt = updatedAt
    }

    public var committedFolderCount: Int {
        folderIDMap.count
    }

    public var committedCipherCount: Int {
        committedRowIDs.count
    }

    public var remainingCipherCount: Int {
        max(0, totalCipherCount - committedRowIDs.count)
    }

    public var isResumable: Bool {
        state != .completed
            && (remainingCipherCount > 0 || committedFolderCount < totalFolderCount)
    }
}

/// Snapshot of incremental progress emitted after each committed batch.
public struct TransferImportProgress: Sendable, Equatable {
    public let jobID: String
    public let committedFolderCount: Int
    public let totalFolderCount: Int
    public let committedCipherCount: Int
    public let totalCipherCount: Int
    public let remainingCipherCount: Int
    public let completedBatchesInRun: Int
    public let totalBatchesInRun: Int

    public init(
        jobID: String,
        committedFolderCount: Int,
        totalFolderCount: Int,
        committedCipherCount: Int,
        totalCipherCount: Int,
        remainingCipherCount: Int,
        completedBatchesInRun: Int,
        totalBatchesInRun: Int
    ) {
        self.jobID = jobID
        self.committedFolderCount = committedFolderCount
        self.totalFolderCount = totalFolderCount
        self.committedCipherCount = committedCipherCount
        self.totalCipherCount = totalCipherCount
        self.remainingCipherCount = remainingCipherCount
        self.completedBatchesInRun = completedBatchesInRun
        self.totalBatchesInRun = totalBatchesInRun
    }
}

/// Detailed terminal report returned by `TransferImportRunner` and `VaultContainer.importVaultWithReport`.
public struct TransferImportJobReport: Sendable, Equatable {
    public let jobID: String
    public let status: TransferImportCheckpoint.State
    public let resumedFromCheckpoint: Bool
    public let previouslyCommittedFolderCount: Int
    public let newlyCommittedFolderCount: Int
    public let totalCommittedFolderCount: Int
    public let previouslyCommittedCipherCount: Int
    public let newlyCommittedCipherCount: Int
    public let totalCommittedCipherCount: Int
    public let remainingCipherCount: Int
    public let skippedCount: Int
    public let batchesCommittedInRun: Int
    public let warnings: [String]

    public init(
        jobID: String,
        status: TransferImportCheckpoint.State,
        resumedFromCheckpoint: Bool,
        previouslyCommittedFolderCount: Int,
        newlyCommittedFolderCount: Int,
        totalCommittedFolderCount: Int,
        previouslyCommittedCipherCount: Int,
        newlyCommittedCipherCount: Int,
        totalCommittedCipherCount: Int,
        remainingCipherCount: Int,
        skippedCount: Int,
        batchesCommittedInRun: Int,
        warnings: [String]
    ) {
        self.jobID = jobID
        self.status = status
        self.resumedFromCheckpoint = resumedFromCheckpoint
        self.previouslyCommittedFolderCount = previouslyCommittedFolderCount
        self.newlyCommittedFolderCount = newlyCommittedFolderCount
        self.totalCommittedFolderCount = totalCommittedFolderCount
        self.previouslyCommittedCipherCount = previouslyCommittedCipherCount
        self.newlyCommittedCipherCount = newlyCommittedCipherCount
        self.totalCommittedCipherCount = totalCommittedCipherCount
        self.remainingCipherCount = remainingCipherCount
        self.skippedCount = skippedCount
        self.batchesCommittedInRun = batchesCommittedInRun
        self.warnings = warnings
    }

    public func toImportSummary() -> TransferImportSummary {
        TransferImportSummary(
            importedFolderCount: totalCommittedFolderCount,
            importedCipherCount: totalCommittedCipherCount,
            skippedCount: skippedCount,
            warnings: warnings
        )
    }
}

/// Atomic, file-backed store for non-sensitive `TransferImportCheckpoint` records.
///
/// Files are keyed strictly by `SHA256(accountID || 0x00 || sourceFingerprint)` so different
/// accounts never collide and neither account IDs nor vault data appear in filenames.
public struct TransferImportCheckpointStore: Sendable {
    public let directoryURL: URL

    public init(directoryURL: URL) {
        self.directoryURL = directoryURL
    }

    func readCheckpoint(accountID: String, sourceFingerprint: String) throws -> TransferImportCheckpoint? {
        let url = fileURL(accountID: accountID, sourceFingerprint: sourceFingerprint)
        let data: Data
        do { data = try Data(contentsOf: url) }
        catch CocoaError.fileReadNoSuchFile { return nil }
        let checkpoint = try BitwardenJSON.decoder().decode(TransferImportCheckpoint.self, from: data)
        guard checkpoint.accountID == accountID, checkpoint.sourceFingerprint == sourceFingerprint else {
            throw TransferError.invalidFormat("Import checkpoint does not match this job.")
        }
        return checkpoint
    }

    public func load(accountID: String, sourceFingerprint: String) -> TransferImportCheckpoint? {
        try? readCheckpoint(accountID: accountID, sourceFingerprint: sourceFingerprint)
    }

    public func save(_ checkpoint: TransferImportCheckpoint) throws {
        let fm = FileManager.default
        if !fm.fileExists(atPath: directoryURL.path) {
            try fm.createDirectory(
                at: directoryURL,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        }

        let encoder = BitwardenJSON.encoder(sortedKeys: true)
        let data = try encoder.encode(checkpoint)

        let destination = fileURL(
            accountID: checkpoint.accountID,
            sourceFingerprint: checkpoint.sourceFingerprint
        )
        let tempURL = directoryURL.appendingPathComponent(".\(UUID().uuidString.lowercased()).tmp")
        defer {
            if fm.fileExists(atPath: tempURL.path) {
                try? fm.removeItem(at: tempURL)
            }
        }

        #if os(iOS) || os(macOS)
        try data.write(to: tempURL, options: [.atomic, .completeFileProtection])
        #else
        try data.write(to: tempURL, options: [.atomic])
        #endif
        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tempURL.path)

        if fm.fileExists(atPath: destination.path) {
            _ = try fm.replaceItemAt(destination, withItemAt: tempURL)
        } else {
            try fm.moveItem(at: tempURL, to: destination)
        }
        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destination.path)
    }

    public func remove(accountID: String, sourceFingerprint: String) {
        let url = fileURL(accountID: accountID, sourceFingerprint: sourceFingerprint)
        try? FileManager.default.removeItem(at: url)
    }

    public func listIncomplete(accountID: String) -> [TransferImportCheckpoint] {
        (try? checkedIncomplete(accountID: accountID)) ?? []
    }

    func checkedIncomplete(accountID: String) throws -> [TransferImportCheckpoint] {
        let contents: [URL]
        do {
            contents = try FileManager.default.contentsOfDirectory(
                at: directoryURL, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles]
            )
        } catch CocoaError.fileReadNoSuchFile { return [] }

        let decoder = BitwardenJSON.decoder()
        var results: [TransferImportCheckpoint] = []
        for url in contents where url.pathExtension == "json" {
            let data = try Data(contentsOf: url)
            let checkpoint = try decoder.decode(TransferImportCheckpoint.self, from: data)
            guard checkpoint.accountID == accountID,
                  checkpoint.isResumable else {
                continue
            }
            results.append(checkpoint)
        }
        return results.sorted { $0.updatedAt > $1.updatedAt }
    }

    public func removeAll(accountID: String) {
        for checkpoint in listIncomplete(accountID: accountID) {
            remove(accountID: accountID, sourceFingerprint: checkpoint.sourceFingerprint)
        }
    }

    private func fileURL(accountID: String, sourceFingerprint: String) -> URL {
        var hasher = SHA256()
        hasher.update(data: Data(accountID.utf8))
        hasher.update(data: Data([0]))
        hasher.update(data: Data(sourceFingerprint.utf8))
        let digest = hasher.finalize().map { String(format: "%02x", $0) }.joined()
        return directoryURL.appendingPathComponent("\(digest).json")
    }
}

/// Resumable, bounded-batch import orchestrator.
///
/// Guarantees:
/// 1. Each batch contains at most `min(plan.batchSize, 250)` personal ciphers.
/// 2. Already-committed folders and source rows recorded in a durable checkpoint are skipped
///    on resume so interrupted imports never create duplicate items or folders.
/// 3. Cooperative cancellation is checked before folders and before every batch; cancelling
///    after N committed batches preserves those N batches and records remaining work without
///    returning a false completed summary.
/// 4. Once all folders and batches succeed, the checkpoint is removed so future intentional
///    re-imports preserve standard non-merging semantics.
public enum TransferImportRunner {
    /// Builds a stable, non-sensitive `(jobID, sourceRowID)` receipt identifier suitable for
    /// transactional replay protection in `VaultContainer.commitImportedCiphers`.
    public static func rowReceiptID(jobID: String, rowID: String) -> String {
        "import:\(jobID):\(rowID)"
    }

    public static func execute(
        accountID: String,
        plan: TransferImportPlan,
        checkpointStore: TransferImportCheckpointStore? = nil,
        resumeIfAvailable: Bool = true,
        now: @escaping @Sendable () -> Date = { Date() },
        createFolder: @escaping @Sendable (PlaintextFolder, String) async throws -> String,
        commitCipherBatch: @escaping @Sendable ([PlaintextCipher], [String]) async throws -> Void,
        onProgress: (@Sendable (TransferImportProgress) async -> Void)? = nil
    ) async throws -> TransferImportJobReport {
        try Task.checkCancellation()

        var checkpoint: TransferImportCheckpoint
        let resumedFromCheckpoint: Bool
        if resumeIfAvailable,
           let existing = try checkpointStore?.readCheckpoint(
               accountID: accountID,
               sourceFingerprint: plan.sourceFingerprint
           ),
           existing.isResumable,
           existing.totalFolderCount == plan.folders.count,
           existing.totalCipherCount == plan.rows.count {
            checkpoint = existing
            checkpoint.state = .inProgress
            checkpoint.updatedAt = now()
            resumedFromCheckpoint = true
        } else {
            checkpoint = TransferImportCheckpoint(
                accountID: accountID,
                sourceFingerprint: plan.sourceFingerprint,
                format: plan.format,
                destinationFolderID: plan.destinationFolderID,
                totalFolderCount: plan.folders.count,
                totalCipherCount: plan.rows.count,
                batchSize: plan.batchSize,
                skippedCount: plan.skippedCount,
                state: .inProgress,
                updatedAt: now()
            )
            resumedFromCheckpoint = false
        }

        let previouslyCommittedFolderCount = checkpoint.committedFolderCount
        let previouslyCommittedCipherCount = checkpoint.committedCipherCount
        var newlyCommittedFolderCount = 0
        var newlyCommittedCipherCount = 0
        var batchesCommittedInRun = 0
        func persistCheckpoint(state: TransferImportCheckpoint.State) throws {
            checkpoint.state = state
            checkpoint.updatedAt = now()
            try checkpointStore?.save(checkpoint)
        }

        // Persist the job identity before the first local write so that even if the process
        // terminates after a SQLCipher batch commit and before the post-batch checkpoint write,
        // resuming reuses the same `jobID` and transactional row receipts prevent duplicates.
        if !plan.folders.isEmpty || !plan.rows.isEmpty {
            try persistCheckpoint(state: .inProgress)
        }

        // 1. Folder phase: create only folders not yet mapped in the checkpoint.
        for folder in plan.folders {
            if checkpoint.folderIDMap[folder.id] != nil {
                continue
            }
            do {
                try Task.checkCancellation()
                let createdID = try await createFolder(folder, "import-folder:\(checkpoint.jobID):\(folder.id)")
                checkpoint.folderIDMap[folder.id] = createdID
                newlyCommittedFolderCount += 1
                try persistCheckpoint(state: .inProgress)
            } catch is CancellationError {
                try? persistCheckpoint(state: .cancelled)
                throw CancellationError()
            } catch {
                try? persistCheckpoint(state: .failed)
                throw error
            }
        }

        // 2. Cipher batch phase: skip rows already committed in a prior interrupted attempt.
        var committedSet = Set(checkpoint.committedRowIDs)
        let remainingRows = plan.rows.filter { !committedSet.contains($0.rowID) }
        let batchSize = TransferImportPlan.clampedBatchSize(plan.batchSize)
        let totalBatchesInRun = remainingRows.isEmpty
            ? 0
            : ((remainingRows.count + batchSize - 1) / batchSize)

        var startIndex = 0
        while startIndex < remainingRows.count {
            let endIndex = min(startIndex + batchSize, remainingRows.count)
            let slice = remainingRows[startIndex..<endIndex]

            do {
                try Task.checkCancellation()
            } catch {
                try? persistCheckpoint(state: .cancelled)
                throw error
            }

            let drafts = slice.map { plan.resolvedDraft(for: $0, folderIDMap: checkpoint.folderIDMap) }
            let rowReceiptIDs = slice.map { row in
                Self.rowReceiptID(jobID: checkpoint.jobID, rowID: row.rowID)
            }

            do {
                try await commitCipherBatch(drafts, rowReceiptIDs)
            } catch is CancellationError {
                try? persistCheckpoint(state: .cancelled)
                throw CancellationError()
            } catch {
                try? persistCheckpoint(state: .failed)
                throw error
            }

            for row in slice where committedSet.insert(row.rowID).inserted {
                checkpoint.committedRowIDs.append(row.rowID)
            }
            newlyCommittedCipherCount += slice.count
            batchesCommittedInRun += 1

            let hasMoreBatches = endIndex < remainingRows.count
            if hasMoreBatches {
                try persistCheckpoint(state: .inProgress)
            }

            if let onProgress {
                await onProgress(
                    TransferImportProgress(
                        jobID: checkpoint.jobID,
                        committedFolderCount: checkpoint.committedFolderCount,
                        totalFolderCount: checkpoint.totalFolderCount,
                        committedCipherCount: checkpoint.committedCipherCount,
                        totalCipherCount: checkpoint.totalCipherCount,
                        remainingCipherCount: checkpoint.remainingCipherCount,
                        completedBatchesInRun: batchesCommittedInRun,
                        totalBatchesInRun: totalBatchesInRun
                    )
                )
            }

            startIndex = endIndex
        }

        // 3. Complete: remove durable checkpoint so future intentional re-imports are not suppressed.
        checkpointStore?.remove(accountID: accountID, sourceFingerprint: plan.sourceFingerprint)

        var warnings = plan.warnings
        if resumedFromCheckpoint
            && (previouslyCommittedCipherCount > 0 || previouslyCommittedFolderCount > 0) {
            warnings.append(
                "Resumed interrupted import from checkpoint (\(previouslyCommittedCipherCount) already committed, \(newlyCommittedCipherCount) committed in this pass)."
            )
        }

        return TransferImportJobReport(
            jobID: checkpoint.jobID,
            status: .completed,
            resumedFromCheckpoint: resumedFromCheckpoint,
            previouslyCommittedFolderCount: previouslyCommittedFolderCount,
            newlyCommittedFolderCount: newlyCommittedFolderCount,
            totalCommittedFolderCount: checkpoint.committedFolderCount,
            previouslyCommittedCipherCount: previouslyCommittedCipherCount,
            newlyCommittedCipherCount: newlyCommittedCipherCount,
            totalCommittedCipherCount: checkpoint.committedCipherCount,
            remainingCipherCount: 0,
            skippedCount: plan.skippedCount,
            batchesCommittedInRun: batchesCommittedInRun,
            warnings: warnings
        )
    }
}
