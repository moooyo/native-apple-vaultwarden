import Foundation
import VaultKeyring
import VaultNetwork
import VaultProtocol
import VaultStorage

/// Domain errors raised by `VaultSync` coordination and synchronization logic.
public enum SyncError: Error, Sendable, Equatable {
    /// The supplied session lease does not match the target account identifier.
    case leaseAccountMismatch(expected: String, actual: String)
    /// The server sync profile returned a different account identifier than requested.
    case profileAccountMismatch(expected: String, actual: String)
    /// The target account is not currently unlocked in `VaultKeyring`.
    case accountLocked(String)
    /// An outbox mutation payload could not be decoded or validated.
    case invalidOutboxPayload(String)
    /// The sync operation was cancelled.
    case cancelled
    /// Underlying network error.
    case networking(NetworkingError)
    /// Underlying storage error.
    case storage(VaultStorageError)
    /// Underlying keyring error.
    case keyring(VaultKeyringError)
}

extension SyncError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .leaseAccountMismatch(let expected, let actual):
            return "Session lease account mismatch (expected \(LogRedaction.redact(expected)), got \(LogRedaction.redact(actual)))."
        case .profileAccountMismatch(let expected, let actual):
            return "Sync profile account mismatch (expected \(LogRedaction.redact(expected)), got \(LogRedaction.redact(actual)))."
        case .accountLocked(let accountID):
            return "Account \(LogRedaction.redact(accountID)) is locked."
        case .invalidOutboxPayload(let detail):
            return "Invalid outbox payload: \(LogRedaction.redact(detail))"
        case .cancelled:
            return "Sync operation was cancelled."
        case .networking(let error):
            return error.errorDescription.map(LogRedaction.redact)
        case .storage(let error):
            return "Storage error during sync: \(LogRedaction.redact(String(describing: error)))"
        case .keyring(let error):
            return "Keyring error during sync: \(LogRedaction.redact(String(describing: error)))"
        }
    }
}
