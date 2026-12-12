import Foundation

/// Structured error surface for `VaultCore` suitable for both in-process callers and
/// lossless JSON-over-XPC serialization between `OpenVault.app` and `OpenVaultCore.xpc`.
///
/// Preserves HTTP status codes, conflict boundaries, biometric outcomes, and authentication
/// states rather than flattening errors into unstructured strings.
public enum VaultCoreError: Error, Equatable, Sendable, LocalizedError, Codable {
    case locked
    case notAuthenticated
    case accountNotFound
    case invalidCredentials
    case twoFactorRequired
    case network(statusCode: Int?, message: String)
    case offline
    case conflict(String)
    case keyChanged
    case biometricUnavailable
    case biometricCanceled
    case biometricFallbackToPassword
    case biometricFailed
    case storage(String)
    case crypto(String)
    case transfer(String)
    case invalidInput(String)
    case sshAgentError(String)

    public var errorDescription: String? {
        switch self {
        case .locked:
            return "Vault is locked."
        case .notAuthenticated:
            return "Account is not authenticated."
        case .accountNotFound:
            return "Account was not found."
        case .invalidCredentials:
            return "Invalid email or master password."
        case .twoFactorRequired:
            return "Two-factor authentication is required."
        case .network(let statusCode, let message):
            if let statusCode {
                return "Network error (HTTP \(statusCode)): \(message)"
            }
            return "Network error: \(message)"
        case .offline:
            return "Network connection is offline."
        case .conflict(let detail):
            return "Conflict: \(detail)"
        case .keyChanged:
            return "Account encryption key has changed on the server."
        case .biometricUnavailable:
            return "Biometric unlock is unavailable."
        case .biometricCanceled:
            return "Biometric authentication was canceled."
        case .biometricFallbackToPassword:
            return "Switched to master password authentication."
        case .biometricFailed:
            return "Biometric authentication failed."
        case .storage(let detail):
            return "Storage error: \(detail)"
        case .crypto(let detail):
            return "Cryptographic error: \(detail)"
        case .transfer(let detail):
            return "Transfer error: \(detail)"
        case .invalidInput(let detail):
            return "Invalid input: \(detail)"
        case .sshAgentError(let detail):
            return "SSH agent error: \(detail)"
        }
    }
}
