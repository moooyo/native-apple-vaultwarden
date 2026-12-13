import Foundation
import VaultPrimitives

/// Unified entry point for importing and exporting vaults across all supported formats.
public enum TransferEngine {
    /// Maximum accepted import or export payload size (32 MiB).
    public static let maxFileSizeBytes: Int = TransferLimits.maxPayloadBytes

    /// Imports raw transfer data in the requested format.
    ///
    /// Enforces the 32 MB size guard up front and isolates any incomplete SSH key items
    /// with per-item warnings rather than aborting the entire vault import.
    public static func importData(
        _ data: Data,
        format: TransferImportFormat,
        password: String? = nil,
        accountKey: SymmetricCryptoKey? = nil,
        destinationFolderID: String? = nil
    ) throws -> TransferImportResult {
        guard data.count <= maxFileSizeBytes else {
            throw TransferError.fileTooLarge
        }

        var result: TransferImportResult
        switch format {
        case .bitwardenJSON:
            result = try BitwardenJSONTransfer.importUnencrypted(
                data,
                destinationFolderID: destinationFolderID
            )
        case .bitwardenEncryptedJSON:
            result = try BitwardenJSONTransfer.importEncrypted(
                data,
                password: password,
                accountKey: accountKey,
                destinationFolderID: destinationFolderID
            )
        case .bitwardenCSV:
            result = try CSVTransfer.importBitwardenCSV(
                data,
                destinationFolderID: destinationFolderID
            )
        case .applePasswordsCSV:
            result = try CSVTransfer.importApplePasswordsCSV(
                data,
                destinationFolderID: destinationFolderID
            )
        case .browserCSV:
            result = try CSVTransfer.importBrowserCSV(
                data,
                destinationFolderID: destinationFolderID
            )
        case .onePassword1PUX:
            result = try OnePasswordTransfer.import1PUX(
                data,
                destinationFolderID: destinationFolderID
            )
        case .credentialExchangeJSON:
            result = try CXFTransfer.importCXF(
                data,
                destinationFolderID: destinationFolderID
            )
        }

        TransferHelpers.isolateIncompleteSSHKeys(
            in: &result.ciphers,
            skippedCount: &result.skippedCount,
            warnings: &result.warnings
        )
        return result
    }

    /// Exports non-trashed vault ciphers and folders in the requested format.
    public static func exportVault(
        ciphers: [PlaintextCipher],
        folders: [PlaintextFolder],
        format: TransferExportFormat,
        password: String? = nil,
        kdf: KdfParameters = .pbkdf2(iterations: KDF.recommendedPBKDF2Iterations)
    ) throws -> TransferExportPayload {
        switch format {
        case .bitwardenJSON:
            return try BitwardenJSONTransfer.exportUnencrypted(
                ciphers: ciphers,
                folders: folders
            )
        case .bitwardenEncryptedJSON:
            return try BitwardenJSONTransfer.exportEncrypted(
                ciphers: ciphers,
                folders: folders,
                password: password,
                kdf: kdf
            )
        case .bitwardenCSV:
            return try CSVTransfer.exportBitwardenCSV(
                ciphers: ciphers,
                folders: folders
            )
        }
    }
}
