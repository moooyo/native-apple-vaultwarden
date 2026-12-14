import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

// MARK: - Transfer

/// Vault import and master-password-gated export ViewModel.
@MainActor
@Observable
public final class TransferViewModel {
    public var selectedImportFormat: TransferImportFormat = .bitwardenJSON
    public var importPassword: String = ""
    public var destinationFolderID: String?
    public private(set) var isImporting: Bool = false
    public private(set) var lastImportResult: TransferImportSummary?
    public private(set) var review: ImportReview?
    public private(set) var unfinished: [UnfinishedImport] = []
    public private(set) var progress: (completed: Int, total: Int)?
    @ObservationIgnored private var reviewedInput: (account: String, data: Data, format: TransferImportFormat, destination: String?, fingerprint: String)?

    public var selectedExportFormat: TransferExportFormat = .bitwardenJSON
    public var exportMasterPassword: String = ""
    public var exportEncryptionPassword: String = ""
    public private(set) var isExporting: Bool = false
    public private(set) var lastExportPayload: TransferExportPayload?
    public private(set) var activeExportFile: TransferExportFile?

    public var errorMessage: String?

    private let core: any VaultTransferServicing
    private var generation: UInt64 = 0
    private var reviewGeneration: UInt64 = 0
    private var activeImportTask: Task<TransferImportSummary, Error>?
    private var activeExportTask: Task<TransferExportPayload, Error>?
    private var fileRequestID: UUID?
    private var activeFileExportTask: Task<TransferExportFile, Error>?

    public init(core: any VaultTransferServicing) {
        self.core = core
    }

    public func refreshJobs(accountID: String) async {
        if let fileService = core as? any TransferExportServicing {
            _ = await fileService.sweepInterruptedExportFiles()
        }
        guard let service = core as? any ImportReviewServicing else { return }
        let captured = generation
        do {
            let jobs = try await service.unfinishedImports(accountID: accountID)
            if generation == captured { unfinished = jobs }
        } catch { if generation == captured { errorMessage = error.localizedDescription } }
    }

    public func forgetJob(accountID: String, jobID: String) async {
        guard !isImporting, let service = core as? any ImportReviewServicing else { return }
        do {
            try await service.forgetImport(accountID: accountID, jobID: jobID)
            await refreshJobs(accountID: accountID)
        } catch { errorMessage = error.localizedDescription }
    }

    func prepareReview(accountID: String, data: Data) async throws {
        guard let service = core as? any ImportReviewServicing else {
            throw VaultCoreError.invalidInput("Import preview unavailable.")
        }
        cancelReview()
        let captured = reviewGeneration
        let format = selectedImportFormat
        let destination = destinationFolderID
        let preview = try await service.reviewImport(
            accountID: accountID, data: data, format: format,
            password: importPassword.isEmpty ? nil : importPassword, destination: destination
        )
        guard captured == reviewGeneration, !Task.isCancelled, format == selectedImportFormat, destination == destinationFolderID else {
            throw CancellationError()
        }
        reviewedInput = (accountID, data, format, destination, preview.sourceFingerprint)
        review = preview
    }

    func cancelReview() {
        reviewGeneration &+= 1
        reviewedInput = nil
        review = nil
    }

    func confirmReview(accountID: String) async {
        guard let input = reviewedInput,
              let activeReview = review,
              accountID == input.account,
              selectedImportFormat == input.format,
              destinationFolderID == input.destination,
              activeReview.sourceFingerprint == input.fingerprint,
              (activeReview.format == nil || activeReview.format == input.format),
              (activeReview.destinationFolderID == input.destination || activeReview.destinationFolderID == nil && (input.destination?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)) else {
            return
        }
        cancelReview()
        _ = try? await importVault(accountID: accountID, data: input.data)
        await refreshJobs(accountID: accountID)
    }

    private func setProgress(_ committed: Int, total: Int, captured: UInt64) {
        guard captured == generation, isImporting else { return }
        progress = (committed, total)
    }

    /// Imports vault items from raw file `data` using `selectedImportFormat`.
    /// Clears `importPassword` immediately before suspension and supports cooperative cancellation.
    @discardableResult
    public func importVault(accountID: String, data: Data) async throws -> TransferImportSummary {
        let capturedPassword = importPassword
        importPassword = ""
        errorMessage = nil

        let format = selectedImportFormat
        let destination = destinationFolderID

        if format == .bitwardenEncryptedJSON && capturedPassword.isEmpty {
            let error = VaultCoreError.transfer("A non-empty password is required for encrypted transfers.")
            errorMessage = error.localizedDescription
            throw error
        }

        let opGeneration = generation
        isImporting = true
        let core = self.core
        progress = nil
        let task = Task<TransferImportSummary, Error> { [weak self] in
            if let service = core as? any ImportReviewServicing {
                return try await service.importWithProgress(
                    accountID: accountID, data: data, format: format,
                    password: capturedPassword.isEmpty ? nil : capturedPassword, destination: destination
                ) { [weak self] completed, total in
                    await self?.setProgress(completed, total: total, captured: opGeneration)
                }
            }
            return try await core.importVault(
                accountID: accountID,
                data: data,
                format: format,
                password: capturedPassword.isEmpty ? nil : capturedPassword,
                destinationFolderID: destination
            )
        }
        activeImportTask?.cancel()
        activeImportTask = task

        defer {
            if generation == opGeneration {
                isImporting = false
                activeImportTask = nil
            }
        }

        do {
            let result = try await withTaskCancellationHandler {
                try await task.value
            } onCancel: {
                task.cancel()
            }
            if generation == opGeneration {
                lastImportResult = result
            }
            return result
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Cooperatively cancels any in-flight import job. Already committed batches remain persisted.
    public func cancelImport() {
        activeImportTask?.cancel()
        activeImportTask = nil
    }

    /// Exports the vault after verifying the master password.
    /// Clears both `exportMasterPassword` and `exportEncryptionPassword` before suspension
    /// and supports cooperative cancellation with immediate plaintext release.
    @discardableResult
    public func exportVault(accountID: String) async throws -> TransferExportPayload {
        let capturedMasterPassword = exportMasterPassword
        let capturedExportPassword = exportEncryptionPassword
        exportMasterPassword = ""
        exportEncryptionPassword = ""
        errorMessage = nil

        let format = selectedExportFormat

        guard !capturedMasterPassword.isEmpty else {
            let error = VaultCoreError.invalidInput("Master password is required to export the vault.")
            errorMessage = error.localizedDescription
            throw error
        }
        if format == .bitwardenEncryptedJSON && capturedExportPassword.isEmpty {
            let error = VaultCoreError.transfer("A non-empty password is required for encrypted transfers.")
            errorMessage = error.localizedDescription
            throw error
        }

        let opGeneration = generation
        isExporting = true
        let core = self.core
        let task = Task<TransferExportPayload, Error> {
            try await core.exportVault(
                accountID: accountID,
                masterPassword: capturedMasterPassword,
                format: format,
                exportPassword: capturedExportPassword.isEmpty ? nil : capturedExportPassword
            )
        }
        activeExportTask?.cancel()
        activeExportTask = task

        defer {
            if generation == opGeneration {
                isExporting = false
                activeExportTask = nil
            }
        }

        do {
            let payload = try await withTaskCancellationHandler {
                try await task.value
            } onCancel: {
                task.cancel()
            }
            guard generation == opGeneration else {
                throw VaultCoreError.locked
            }
            lastExportPayload = payload
            return payload
        } catch is CancellationError {
            clearExportPayload()
            throw CancellationError()
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Streams a personal vault export into a protected temporary file without materializing
    /// unencrypted exports in UI memory. Enforces single-owner file lifetime and scrubs secrets
    /// before suspension.
    @discardableResult
    public func exportVaultToFile(accountID: String) async throws -> TransferExportFile {
        let capturedMasterPassword = exportMasterPassword
        let capturedExportPassword = exportEncryptionPassword
        exportMasterPassword = ""
        exportEncryptionPassword = ""
        errorMessage = nil

        let format = selectedExportFormat

        guard !capturedMasterPassword.isEmpty else {
            let error = VaultCoreError.invalidInput("Master password is required to export the vault.")
            errorMessage = error.localizedDescription
            throw error
        }
        if format == .bitwardenEncryptedJSON && capturedExportPassword.isEmpty {
            let error = VaultCoreError.transfer("A non-empty password is required for encrypted transfers.")
            errorMessage = error.localizedDescription
            throw error
        }

        guard let fileService = core as? any TransferExportServicing else {
            let error = VaultCoreError.invalidInput("File export is unavailable.")
            errorMessage = error.localizedDescription
            throw error
        }

        releaseExportFile()
        clearExportPayload()

        let requestID = UUID()
        fileRequestID = requestID
        let opGeneration = generation
        isExporting = true
        let task = Task<TransferExportFile, Error> {
            try await fileService.exportVaultToFile(
                accountID: accountID,
                masterPassword: capturedMasterPassword,
                format: format,
                exportPassword: capturedExportPassword.isEmpty ? nil : capturedExportPassword
            )
        }
        activeFileExportTask?.cancel()
        activeFileExportTask = task

        defer {
            if generation == opGeneration, fileRequestID == requestID {
                isExporting = false
                activeFileExportTask = nil
                fileRequestID = nil
            }
        }

        do {
            let file = try await withTaskCancellationHandler {
                try await task.value
            } onCancel: {
                task.cancel()
            }
            guard generation == opGeneration, fileRequestID == requestID, !Task.isCancelled else {
                releaseExportFile(file)
                if Task.isCancelled {
                    throw CancellationError()
                }
                throw VaultCoreError.locked
            }
            activeExportFile = file
            return file
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            if generation == opGeneration, fileRequestID == requestID {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Releases and removes a single-owner staged export file.
    public func releaseExportFile(_ file: TransferExportFile? = nil) {
        guard let target = file ?? activeExportFile else { return }
        if activeExportFile?.id == target.id {
            activeExportFile = nil
        }
        TransferFileHandoff.secureDelete(at: target.fileURL)
        if let fileService = core as? any TransferExportServicing {
            let id = target.id
            Task { await fileService.releaseExportFile(id: id) }
        }
    }

    /// Sweeps any interrupted temporary export files left by a prior terminated process.
    @discardableResult
    public func sweepInterruptedExports() async -> Int {
        guard let fileService = core as? any TransferExportServicing else { return 0 }
        return await fileService.sweepInterruptedExportFiles()
    }

    /// Cooperatively cancels any in-flight export and releases buffered export bytes or staged files immediately.
    public func cancelExport() {
        activeExportTask?.cancel()
        activeExportTask = nil
        activeFileExportTask?.cancel()
        activeFileExportTask = nil
        fileRequestID = nil
        isExporting = false
        clearExportPayload()
        releaseExportFile()
    }

    /// Scrubs entered credentials, cancels any in-flight export, and releases buffered export bytes
    /// and staged temporary files when the scene leaves the foreground.
    public func handleSceneDeactivation() {
        cancelReview()
        importPassword = ""
        exportMasterPassword = ""
        exportEncryptionPassword = ""
        cancelExport()
    }

    /// Releases the in-memory export payload bytes once saved to disk.
    public func clearExportPayload() {
        lastExportPayload = nil
    }

    public func clear() {
        cancelReview()
        unfinished = []
        progress = nil
        generation &+= 1
        activeImportTask?.cancel()
        activeImportTask = nil
        cancelExport()
        importPassword = ""
        exportMasterPassword = ""
        exportEncryptionPassword = ""
        destinationFolderID = nil
        isImporting = false
        isExporting = false
        lastImportResult = nil
        lastExportPayload = nil
        errorMessage = nil
    }
}
