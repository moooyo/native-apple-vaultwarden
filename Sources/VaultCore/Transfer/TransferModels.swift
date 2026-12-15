import Foundation
import VaultPrimitives

/// Domain errors thrown during vault import and export operations.
public enum TransferError: Error, Equatable, Sendable {
    case fileTooLarge
    case recordTooLarge(maxBytes: Int)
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
        case .recordTooLarge(let maxBytes):
            return "A single vault record exceeds the maximum transfer size limit (\(maxBytes) bytes)."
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

/// Decoded vault folders and ciphers produced internally by `TransferEngine`.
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

enum TransferLimits {
    /// Maximum accepted input or uncompressed archive payload size (32 MiB).
    static let maxPayloadBytes = 32 * 1_024 * 1_024

    /// Maximum number of vault items accepted in a single import payload.
    static let maxItemCount = 50_000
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

    /// Enforces `TransferLimits.maxItemCount` while importing items.
    static func enforceItemLimit(currentCount: Int) throws {
        guard currentCount < TransferLimits.maxItemCount else {
            throw TransferError.invalidFormat(
                "Import exceeds maximum supported item count (\(TransferLimits.maxItemCount))."
            )
        }
    }

    /// Appends a deduplicated `PlaintextFolder` by ID and returns the resolved folder ID.
    @discardableResult
    static func appendUniqueFolder(
        id rawID: String?,
        name: String,
        into folders: inout [PlaintextFolder],
        seenIDs: inout Set<String>
    ) -> String {
        let folderID = nonEmptyTrimmed(rawID) ?? UUID().uuidString.lowercased()
        if seenIDs.insert(folderID).inserted {
            folders.append(PlaintextFolder(id: folderID, name: name))
        }
        return folderID
    }

    /// Normalizes common payment card brand aliases across import formats.
    static func normalizeCardBrand(_ raw: String) -> String {
        switch raw.lowercased() {
        case "visa": return "Visa"
        case "mc", "mastercard": return "Mastercard"
        case "amex", "american express", "american-express": return "Amex"
        case "discover": return "Discover"
        case "diners", "diners club", "diners-club": return "Diners Club"
        case "jcb": return "JCB"
        case "maestro": return "Maestro"
        case "unionpay": return "UnionPay"
        default: return raw
        }
    }

    /// Derives a fallback item title from candidate URLs, passkey RP ID, or username.
    static func fallbackItemTitle(
        urls: [String] = [],
        username: String? = nil,
        rpID: String? = nil
    ) -> String {
        if let firstURL = urls.first {
            if let host = URL(string: firstURL)?.host, !host.isEmpty {
                return host
            }
            if let host = URL(string: "https://\(firstURL)")?.host, !host.isEmpty {
                return host
            }
            return firstURL
        }
        if let rpID = nonEmptyTrimmed(rpID) {
            return rpID
        }
        if let username = nonEmptyTrimmed(username) {
            return username
        }
        return "Untitled"
    }

    /// Validates that every SSH key cipher carries a complete private key, public key, and fingerprint.
    static func validateSSHKeys(in ciphers: [PlaintextCipher]) throws {
        for cipher in ciphers where cipher.type == .sshKey {
            guard let sshKey = cipher.sshKey, sshKey.isComplete else {
                throw TransferError.incompleteSSHKey(itemName: cipher.name)
            }
        }
    }

    /// Returns `true` if `cipher` is not an incomplete SSH key; otherwise records a warning,
    /// increments `skippedCount`, and returns `false`.
    static func acceptOrSkipIncompleteSSHKey(
        _ cipher: PlaintextCipher,
        skippedCount: inout Int,
        warnings: inout [String]
    ) -> Bool {
        if cipher.type == .sshKey, !(cipher.sshKey?.isComplete ?? false) {
            skippedCount += 1
            warnings.append(
                "Skipped incomplete SSH key item '\(cipher.name)' (missing private key, public key, or fingerprint)."
            )
            return false
        }
        return true
    }

    /// Isolates malformed or incomplete SSH key items by skipping them with a human-readable
    /// warning and incrementing `skippedCount`, rather than aborting the entire vault import.
    static func isolateIncompleteSSHKeys(
        in ciphers: inout [PlaintextCipher],
        skippedCount: inout Int,
        warnings: inout [String]
    ) {
        var valid: [PlaintextCipher] = []
        valid.reserveCapacity(ciphers.count)
        for cipher in ciphers {
            if acceptOrSkipIncompleteSSHKey(cipher, skippedCount: &skippedCount, warnings: &warnings) {
                valid.append(cipher)
            }
        }
        ciphers = valid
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
