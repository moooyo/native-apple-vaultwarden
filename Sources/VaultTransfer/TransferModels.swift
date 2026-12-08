import Foundation
import VaultProtocol

/// Supported import formats handled by `VaultTransfer`.
public enum TransferImportFormat: String, Sendable, CaseIterable, Codable {
    case bitwardenJSON
    case bitwardenEncryptedJSON
    case bitwardenCSV
    case applePasswordsCSV
    case browserCSV
    case onePassword1PUX
}

/// Supported export formats handled by `VaultTransfer`.
public enum TransferExportFormat: String, Sendable, CaseIterable, Codable {
    case bitwardenJSON
    case bitwardenEncryptedJSON
    case bitwardenCSV
}

/// Domain errors thrown during vault import and export operations.
public enum TransferError: Error, Equatable, Sendable {
    case fileTooLarge
    case invalidFormat(String)
    case passwordRequired
    case decryptionFailed
    case incompleteSSHKey(itemName: String)
    case unsupportedArchive(String)
    case emptyImport
}

extension TransferError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .fileTooLarge:
            return "The transfer payload exceeds the 32 MB size limit."
        case .invalidFormat(let detail):
            return "Invalid transfer format: \(detail)"
        case .passwordRequired:
            return "A non-empty password is required for encrypted transfers."
        case .decryptionFailed:
            return "Unable to decrypt the export payload with the supplied password."
        case .incompleteSSHKey(let itemName):
            return "SSH key item '\(itemName)' is missing a private key, public key, or fingerprint."
        case .unsupportedArchive(let detail):
            return "Unsupported archive: \(detail)"
        case .emptyImport:
            return "The import file does not contain any importable vault items."
        }
    }
}

/// Decoded vault folders and ciphers produced by an import operation.
public struct TransferImportResult: Sendable, Equatable {
    public var folders: [PlaintextFolder]
    public var ciphers: [PlaintextCipher]
    public var skippedCount: Int
    public var warnings: [String]

    public init(
        folders: [PlaintextFolder] = [],
        ciphers: [PlaintextCipher] = [],
        skippedCount: Int = 0,
        warnings: [String] = []
    ) {
        self.folders = folders
        self.ciphers = ciphers
        self.skippedCount = skippedCount
        self.warnings = warnings
    }
}

/// Serialized export bytes and metadata produced by an export operation.
public struct TransferExportPayload: Sendable, Equatable {
    public let data: Data
    public let suggestedFileExtension: String
    public let isEncrypted: Bool
    public let excludedAttachmentsCount: Int
    public let excludedTrashCount: Int

    public init(
        data: Data,
        suggestedFileExtension: String,
        isEncrypted: Bool,
        excludedAttachmentsCount: Int,
        excludedTrashCount: Int
    ) {
        self.data = data
        self.suggestedFileExtension = suggestedFileExtension
        self.isEncrypted = isEncrypted
        self.excludedAttachmentsCount = excludedAttachmentsCount
        self.excludedTrashCount = excludedTrashCount
    }
}

enum TransferLimits {
    /// Maximum accepted input or uncompressed archive payload size (32 MiB).
    static let maxPayloadBytes = 32 * 1_024 * 1_024
}

enum TransferHelpers {
    /// Strips a leading UTF-8 BOM (`EF BB BF`) if present.
    static func strippingUTF8BOM(_ data: Data) -> Data {
        guard data.count >= 3,
              data[data.startIndex] == 0xEF,
              data[data.index(data.startIndex, offsetBy: 1)] == 0xBB,
              data[data.index(data.startIndex, offsetBy: 2)] == 0xBF else {
            return data
        }
        return data.dropFirst(3)
    }

    /// Returns `nil` when `value` is `nil` or empty after trimming whitespace/newlines.
    static func nonEmptyTrimmed(_ value: String?) -> String? {
        guard let value else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    /// Returns `nil` when `value` is `nil` or empty (preserving meaningful whitespace such as passwords).
    static func nonEmpty(_ value: String?) -> String? {
        guard let value, !value.isEmpty else { return nil }
        return value
    }

    /// Validates that every SSH key cipher carries a complete private key, public key, and fingerprint.
    static func validateSSHKeys(in ciphers: [PlaintextCipher]) throws {
        for cipher in ciphers where cipher.type == .sshKey {
            guard let sshKey = cipher.sshKey, sshKey.isComplete else {
                throw TransferError.incompleteSSHKey(itemName: cipher.name)
            }
        }
    }

    /// Applies an explicit destination folder override when supplied by the caller.
    static func applyDestinationFolder(
        _ destinationFolderID: String?,
        folders: inout [PlaintextFolder],
        ciphers: inout [PlaintextCipher]
    ) {
        guard let destination = nonEmptyTrimmed(destinationFolderID) else { return }
        folders = []
        for index in ciphers.indices {
            ciphers[index].folderID = destination
        }
    }
}
