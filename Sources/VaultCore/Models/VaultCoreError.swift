import Foundation
import VaultAutoFillEngine
import VaultPrimitives

/// Unified error type surfaced by `VaultSession` and `VaultCore` services.
public enum VaultCoreError: Error, LocalizedError, Sendable, Equatable {
    case locked
    case accountNotFound
    case itemNotFound
    case invalidCredentials
    case invalidMasterPassword
    case repromptRequired
    case keyChanged
    case twoFactorRequired(TwoFactorChallenge)
    case reauthenticationRequired
    case biometricUnavailable
    case biometricCancelled
    case invalidInput(String)
    case network(String)
    case offline
    case serverError(statusCode: Int, message: String)
    case conflict(String)
    case crypto(String)
    case storage(String)
    case unsupported(String)
    case cancelled

    public var errorDescription: String? {
        switch self {
        case .locked:
            return "Vault is locked. Unlock to continue."
        case .accountNotFound:
            return "Account not found."
        case .itemNotFound:
            return "Item not found."
        case .invalidCredentials:
            return "Invalid email or master password."
        case .invalidMasterPassword:
            return "Master password is incorrect."
        case .repromptRequired:
            return "Master password confirmation is required for this item."
        case .keyChanged:
            return "Your encryption key changed on the server. Unlock again with your master password."
        case .twoFactorRequired:
            return "Two-factor authentication is required."
        case .reauthenticationRequired:
            return "Your session has expired. Please sign in again."
        case .biometricUnavailable:
            return "Biometric unlock is not available on this device."
        case .biometricCancelled:
            return "Biometric authentication was cancelled."
        case .invalidInput(let message):
            return message
        case .network(let message):
            return message
        case .offline:
            return "Unable to reach the server. Check your internet connection and try again."
        case .serverError(let code, let message):
            return message.isEmpty ? "Server returned HTTP \(code)." : message
        case .conflict(let message):
            return message
        case .crypto(let message):
            return message
        case .storage(let message):
            return message
        case .unsupported(let message):
            return message
        case .cancelled:
            return "Operation was cancelled."
        }
    }

    /// Maps lower-level domain, network, crypto, and storage errors into `VaultCoreError`.
    public static func map(_ error: any Error) -> VaultCoreError {
        if let coreError = error as? VaultCoreError {
            return coreError
        }
        if error is CancellationError {
            return .cancelled
        }
        if let netError = error as? NetworkingError {
            return mapNetworkingError(netError)
        }
        if let keyringError = error as? VaultKeyringError {
            switch keyringError {
            case .locked:
                return .locked
            case .unlockFailed:
                return .invalidMasterPassword
            case .invalidUserKey, .decryptionFailed, .encryptionFailed:
                return .crypto("Unable to decrypt or encrypt vault item.")
            case .unsupportedEncryptionType(let raw):
                return .unsupported("Unsupported Bitwarden encryption type (\(raw)).")
            }
        }
        if let bridgeError = error as? SecurityBridgeError {
            switch bridgeError {
            case .userCanceled, .passwordFallback:
                return .biometricCancelled
            case .authenticationFailed, .notFound, .unavailable:
                return .biometricUnavailable
            default:
                return .storage(bridgeError.localizedDescription)
            }
        }
        if let storeError = error as? VaultFileStoreError {
            return .storage(storeError.localizedDescription)
        }
        return .storage(error.localizedDescription)
    }

    public static func mapNetworkingError(_ error: NetworkingError) -> VaultCoreError {
        switch error {
        case .invalidServerURL:
            return .invalidInput("Server URL is invalid. Use an HTTPS address.")
        case .insecureScheme:
            return .invalidInput("Server URL must use HTTPS.")
        case .invalidPathComponent:
            return .invalidInput("Request contains an invalid path component.")
        case .accessTokenUnavailable, .unauthorized:
            return .reauthenticationRequired
        case .twoFactorRequired(let providers, let details):
            return .twoFactorRequired(TwoFactorChallenge(providers: providers, details: details))
        case .redirectBlocked:
            return .network("Server redirected the request unexpectedly.")
        case .cipherCreateUnconfirmed:
            return .conflict("Item creation could not be confirmed. Sync before retrying.")
        case .paginationUnsupported:
            return .unsupported("Server returned paginated results that are not supported.")
        case .httpStatus(let code, let rawMessage, _):
            let message = rawMessage ?? ""
            if code == 400 || code == 401 {
                let lower = message.lowercased()
                if lower.contains("invalid_username_or_password") || lower.contains("username or password is incorrect") {
                    return .invalidCredentials
                }
                if code == 400 && (lower.contains("outdated") || lower.contains("lastknownrevisiondate")) {
                    return .conflict(message.isEmpty ? "Item was modified on another device. Sync and try again." : message)
                }
            }
            if code == 404 {
                return .itemNotFound
            }
            if code == 409 {
                return .conflict(message.isEmpty ? "Item was modified on another device. Sync and try again." : message)
            }
            return .serverError(statusCode: code, message: message)
        case .offline:
            return .offline
        case .transport(_, let description):
            return .network(description)
        case .encodingFailed(let message), .decodingFailed(let message):
            return .network("Unable to process server response: \(message)")
        case .cancelled:
            return .cancelled
        }
    }
}
