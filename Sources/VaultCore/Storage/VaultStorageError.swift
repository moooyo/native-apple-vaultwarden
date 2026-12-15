import Foundation

/// Errors thrown by `VaultStorage` operations.
public enum VaultStorageError: Error, Equatable, Sendable {
    case openFailed(String)
    case prepareFailed(String)
    case stepFailed(String)
    case migrationFailed(Int, String)
    case notFound
    case suspended
    case constraintViolation(String)
}
