import Foundation

/// Unified error surface for Keychain, Secure Enclave, local Touch ID wrapping,
/// database key provisioning, AutoFill session leases, and passkey handoff operations.
public enum SecurityBridgeError: Error, Equatable, Sendable {
    case notFound
    case duplicate
    case userCanceled
    case authenticationFailed
    case passwordFallback
    case unavailable
    case invalidUserKey
    case existingDatabaseKeyMissing
    case invalidHandoffEnvelope
    case unsupportedSnapshotVersion
    case storageUnavailable
    case unexpected(Int32)
}

extension SecurityBridgeError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .notFound:
            return "The requested security item was not found."
        case .duplicate:
            return "A security item with the same identifier already exists."
        case .userCanceled:
            return "Authentication was canceled."
        case .authenticationFailed:
            return "Biometric authentication failed."
        case .passwordFallback:
            return "Fallback to master password was requested."
        case .unavailable:
            return "The requested security service is unavailable."
        case .invalidUserKey:
            return "The unwrapped user key is invalid."
        case .existingDatabaseKeyMissing:
            return "The encryption key for the existing vault database was not found in the Keychain. No data was modified."
        case .invalidHandoffEnvelope:
            return "The passkey handoff payload or envelope is invalid."
        case .unsupportedSnapshotVersion:
            return "The AutoFill snapshot version is unsupported and must be republished by OpenVault."
        case .storageUnavailable:
            return "Shared secure handoff storage is unavailable."
        case .unexpected(let status):
            return "Unexpected Security framework status (\(status))."
        }
    }
}
