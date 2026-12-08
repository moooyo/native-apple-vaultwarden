import Foundation

/// Errors thrown by `VaultStorage` operations.
public enum VaultStorageError: Error, Equatable, Sendable {
    case openFailed(String)
    case invalidPassphrase
    case encryptionUnavailable
    case keyFailed(String)
    case keyValidationFailed(String)
    case prepareFailed(String)
    case stepFailed(String)
    case migrationFailed(Int, String)
    case notFound
    case readOnlyDatabase
    case suspended
    case constraintViolation(String)
}
