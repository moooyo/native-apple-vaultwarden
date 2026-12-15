import Foundation
import VaultPrimitives

/// Supported import formats handled by `VaultTransfer`.
public enum TransferImportFormat: String, Sendable, CaseIterable, Codable {
    case bitwardenJSON
    case bitwardenEncryptedJSON
    case bitwardenCSV
    case applePasswordsCSV
    case browserCSV
    case onePassword1PUX
    case credentialExchangeJSON
}

/// Supported export formats handled by `VaultTransfer`.
public enum TransferExportFormat: String, Sendable, CaseIterable, Codable {
    case bitwardenJSON
    case bitwardenEncryptedJSON
    case bitwardenCSV
}

/// Redacted, UI-safe summary returned after importing vault items.
/// Never carries decrypted `[PlaintextCipher]` secrets across the core/XPC boundary.
public struct TransferImportSummary: Codable, Sendable, Equatable {
    public let importedFolderCount: Int
    public let importedCipherCount: Int
    public let skippedCount: Int
    public let warnings: [String]

    public init(
        importedFolderCount: Int = 0,
        importedCipherCount: Int = 0,
        skippedCount: Int = 0,
        warnings: [String] = []
    ) {
        self.importedFolderCount = importedFolderCount
        self.importedCipherCount = importedCipherCount
        self.skippedCount = skippedCount
        self.warnings = warnings
    }
}

/// Serialized export bytes and metadata produced by an export operation.
public struct TransferExportPayload: Codable, Sendable, Equatable {
    public let data: Data
    public let suggestedFileExtension: String
    public let isEncrypted: Bool
    public let excludedAttachmentsCount: Int
    public let excludedTrashCount: Int
    public let excludedUnsupportedTypesCount: Int

    public init(
        data: Data,
        suggestedFileExtension: String,
        isEncrypted: Bool,
        excludedAttachmentsCount: Int,
        excludedTrashCount: Int,
        excludedUnsupportedTypesCount: Int = 0
    ) {
        self.data = data
        self.suggestedFileExtension = suggestedFileExtension
        self.isEncrypted = isEncrypted
        self.excludedAttachmentsCount = excludedAttachmentsCount
        self.excludedTrashCount = excludedTrashCount
        self.excludedUnsupportedTypesCount = excludedUnsupportedTypesCount
    }

    private enum CodingKeys: String, CodingKey {
        case data
        case suggestedFileExtension
        case isEncrypted
        case excludedAttachmentsCount
        case excludedTrashCount
        case excludedUnsupportedTypesCount
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.data = try container.decode(Data.self, forKey: .data)
        self.suggestedFileExtension = try container.decode(String.self, forKey: .suggestedFileExtension)
        self.isEncrypted = try container.decode(Bool.self, forKey: .isEncrypted)
        self.excludedAttachmentsCount = try container.decode(Int.self, forKey: .excludedAttachmentsCount)
        self.excludedTrashCount = try container.decode(Int.self, forKey: .excludedTrashCount)
        self.excludedUnsupportedTypesCount =
            try container.decodeIfPresent(Int.self, forKey: .excludedUnsupportedTypesCount) ?? 0
    }
}
