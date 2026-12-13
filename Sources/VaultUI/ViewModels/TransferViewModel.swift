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

    public var selectedExportFormat: TransferExportFormat = .bitwardenJSON
    public var exportMasterPassword: String = ""
    public var exportEncryptionPassword: String = ""
    public private(set) var isExporting: Bool = false
    public private(set) var lastExportPayload: TransferExportPayload?

    public var errorMessage: String?

    private let core: any VaultCoreServicing
    private var generation: UInt64 = 0

    public init(core: any VaultCoreServicing) {
        self.core = core
    }

    /// Imports vault items from raw file `data` using `selectedImportFormat`.
    /// Clears `importPassword` immediately before suspension.
    @discardableResult
    public func importVault(accountID: String, data: Data) async throws -> TransferImportSummary {
        let capturedPassword = importPassword
        importPassword = ""
        errorMessage = nil

        if selectedImportFormat == .bitwardenEncryptedJSON && capturedPassword.isEmpty {
            let error = VaultCoreError.transfer("A non-empty password is required for encrypted transfers.")
            errorMessage = error.localizedDescription
            throw error
        }

        let opGeneration = generation
        isImporting = true
        defer {
            if generation == opGeneration {
                isImporting = false
            }
        }

        do {
            let result = try await core.importVault(
                accountID: accountID,
                data: data,
                format: selectedImportFormat,
                password: capturedPassword.isEmpty ? nil : capturedPassword,
                destinationFolderID: destinationFolderID
            )
            if generation == opGeneration {
                lastImportResult = result
            }
            return result
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Exports the vault after verifying the master password.
    /// Clears both `exportMasterPassword` and `exportEncryptionPassword` before suspension.
    @discardableResult
    public func exportVault(accountID: String) async throws -> TransferExportPayload {
        let capturedMasterPassword = exportMasterPassword
        let capturedExportPassword = exportEncryptionPassword
        exportMasterPassword = ""
        exportEncryptionPassword = ""
        errorMessage = nil

        guard !capturedMasterPassword.isEmpty else {
            let error = VaultCoreError.invalidInput("Master password is required to export the vault.")
            errorMessage = error.localizedDescription
            throw error
        }
        if selectedExportFormat == .bitwardenEncryptedJSON && capturedExportPassword.isEmpty {
            let error = VaultCoreError.transfer("A non-empty password is required for encrypted transfers.")
            errorMessage = error.localizedDescription
            throw error
        }

        let opGeneration = generation
        isExporting = true
        defer {
            if generation == opGeneration {
                isExporting = false
            }
        }

        do {
            let payload = try await core.exportVault(
                accountID: accountID,
                masterPassword: capturedMasterPassword,
                format: selectedExportFormat,
                exportPassword: capturedExportPassword.isEmpty ? nil : capturedExportPassword
            )
            guard generation == opGeneration else {
                throw VaultCoreError.locked
            }
            lastExportPayload = payload
            return payload
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Releases the in-memory export payload bytes once saved to disk.
    public func clearExportPayload() {
        lastExportPayload = nil
    }

    public func clear() {
        generation &+= 1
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
