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
    @ObservationIgnored private var reviewedInput: (account: String, data: Data, format: TransferImportFormat, destination: String?)?

    public var selectedExportFormat: TransferExportFormat = .bitwardenJSON
    public var exportMasterPassword: String = ""
    public var exportEncryptionPassword: String = ""
    public private(set) var isExporting: Bool = false
    public private(set) var lastExportPayload: TransferExportPayload?

    public var errorMessage: String?

    private let core: any VaultCoreServicing
    private var generation: UInt64 = 0
    private var reviewGeneration: UInt64 = 0
    private var activeImportTask: Task<TransferImportSummary, Error>?
    private var activeExportTask: Task<TransferExportPayload, Error>?

    public init(core: any VaultCoreServicing) {
        self.core = core
    }

    public func refreshJobs(accountID: String) async {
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
        reviewedInput = (accountID, data, format, destination)
        review = preview
    }

    func cancelReview() {
        reviewGeneration &+= 1
        reviewedInput = nil
        review = nil
    }

    func confirmReview(accountID: String) async {
        guard let input = reviewedInput, accountID == input.account,
              selectedImportFormat == input.format, destinationFolderID == input.destination else { return }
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

    /// Cooperatively cancels any in-flight export and releases buffered export bytes immediately.
    public func cancelExport() {
        activeExportTask?.cancel()
        activeExportTask = nil
        clearExportPayload()
    }

    /// Scrubs entered credentials, cancels any in-flight export, and releases buffered export bytes
    /// when the scene leaves the foreground so plaintext exports never linger while backgrounded.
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
        activeExportTask?.cancel()
        activeExportTask = nil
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
