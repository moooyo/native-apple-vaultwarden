import Foundation

/// Unified error surface for Keychain, Secure Enclave biometric wrapping,
/// and shared AutoFill handoff operations.
public enum SecurityBridgeError: Error, Equatable, Sendable {
    case notFound
    case duplicate
    case userCanceled
    case authenticationFailed
    case passwordFallback
    case biometricInvalidated
    case unavailable
    case invalidUserKey
    case invalidHandoffEnvelope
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
        case .biometricInvalidated:
            return "Biometric enrollment changed. Re-enable Touch ID or Face ID in OpenVault."
        case .unavailable:
            return "The requested security service is unavailable."
        case .invalidUserKey:
            return "The unwrapped user key is invalid."
        case .invalidHandoffEnvelope:
            return "The AutoFill handoff payload or envelope is invalid."
        case .storageUnavailable:
            return "Shared secure storage is unavailable."
        case .unexpected(let status):
            return "Unexpected Security framework status (\(status))."
        }
    }
}
