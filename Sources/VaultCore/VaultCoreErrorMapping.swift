@_exported import VaultCoreAPI
import Foundation
import SSHAgentCore
import VaultCrypto
import VaultGenerators
import VaultKeyring
import VaultNetwork
import VaultProtocol
import VaultSecurityBridge
import VaultStorage
import VaultSync
import VaultTransfer

extension VaultCoreError {
    /// Maps lower-layer domain errors into structured `VaultCoreError` values without losing
    /// HTTP status codes, conflict states, or authentication classifications.
    static func map(_ error: any Error) -> VaultCoreError {
        if let coreError = error as? VaultCoreError {
            return coreError
        }
        if let keyringError = error as? VaultKeyringError {
            return mapKeyringError(keyringError)
        }
        if let networkingError = error as? NetworkingError {
            return mapNetworkingError(networkingError)
        }
        if let syncError = error as? SyncError {
            return mapSyncError(syncError)
        }
        if let securityError = error as? SecurityBridgeError {
            return mapSecurityBridgeError(securityError)
        }
        if let storageError = error as? VaultStorageError {
            return mapStorageError(storageError)
        }
        if let cryptoError = error as? CryptoError {
            return .crypto(LogRedaction.redact(String(describing: cryptoError)))
        }
        if let transferError = error as? TransferError {
            return .transfer(LogRedaction.redact(transferError.errorDescription ?? String(describing: transferError)))
        }
        if let sshError = error as? SSHAgentError {
            if sshError == .vaultLocked {
                return .locked
            }
            return .sshAgentError(LogRedaction.redact(sshError.errorDescription ?? String(describing: sshError)))
        }
        if let patchError = error as? CipherPatchError {
            return .invalidInput(LogRedaction.redact(patchError.errorDescription ?? String(describing: patchError)))
        }
        if let totpError = error as? TOTPError {
            return .invalidInput(LogRedaction.redact("Invalid TOTP configuration: \(totpError)"))
        }
        return .storage(LogRedaction.redact(error.localizedDescription))
    }

    private static func mapKeyringError(_ error: VaultKeyringError) -> VaultCoreError {
        switch error {
        case .locked:
            return .locked
        case .unlockFailed:
            return .invalidCredentials
        case .invalidUserKey:
            return .crypto("Invalid user key material.")
        case .organizationKeyUnavailable(let orgID):
            return .crypto("Organization key unavailable for \(LogRedaction.redact(orgID)).")
        case .privateKeyUnavailable:
            return .crypto("Account private key is unavailable.")
        case .decryptionFailed:
            return .crypto("Decryption failed.")
        case .encryptionFailed:
            return .crypto("Encryption failed.")
        case .unsupportedEncryptionType(let raw):
            return .crypto("Unsupported encryption type \(raw).")
        }
    }

    static func mapNetworkingError(_ error: NetworkingError) -> VaultCoreError {
        switch error {
        case .offline:
            return .offline
        case .accessTokenUnavailable:
            return .notAuthenticated
        case .unauthorized(let message):
            let detail = LogRedaction.redact(message ?? "Unauthorized")
            return .network(statusCode: 401, message: detail)
        case .twoFactorRequired:
            return .twoFactorRequired
        case .httpStatus(let code, let message, _):
            let detail = LogRedaction.redact(message ?? "HTTP \(code)")
            if code == 409 {
                return .conflict(detail)
            }
            return .network(statusCode: code, message: detail)
        case .invalidServerURL:
            return .invalidInput("Invalid server URL.")
        case .insecureScheme:
            return .invalidInput("Server URL must use HTTPS.")
        case .invalidPathComponent(let component):
            return .invalidInput("Invalid path component: \(LogRedaction.redact(component))")
        case .redirectBlocked:
            return .network(statusCode: nil, message: "HTTP redirect was blocked.")
        case .pinningFailed:
            return .network(statusCode: nil, message: "TLS certificate pinning failed.")
        case .cipherCreateUnconfirmed:
            return .conflict("Cipher creation could not be confirmed after transmission.")
        case .decodingFailed(let detail):
            return .network(statusCode: nil, message: "Decoding failed: \(LogRedaction.redact(detail))")
        case .encodingFailed(let detail):
            return .invalidInput("Encoding failed: \(LogRedaction.redact(detail))")
        case .transport(_, let description):
            return .network(statusCode: nil, message: LogRedaction.redact(description))
        case .cancelled:
            return .network(statusCode: nil, message: "Request was canceled.")
        case .paginationUnsupported:
            return .network(statusCode: nil, message: "Server returned unsupported pagination.")
        }
    }

    private static func mapSyncError(_ error: SyncError) -> VaultCoreError {
        switch error {
        case .leaseAccountMismatch:
            return .notAuthenticated
        case .profileAccountMismatch(let expected, let actual):
            return .conflict(
                "Profile account mismatch (expected \(LogRedaction.redact(expected)), actual \(LogRedaction.redact(actual)))."
            )
        case .accountLocked:
            return .locked
        case .invalidOutboxPayload(let detail):
            return .invalidInput(LogRedaction.redact(detail))
        case .cancelled:
            return .network(statusCode: nil, message: "Sync was canceled.")
        case .networking(let netError):
            return mapNetworkingError(netError)
        case .storage(let storageError):
            return mapStorageError(storageError)
        case .keyring(let keyringError):
            return mapKeyringError(keyringError)
        }
    }

    static func mapSecurityBridgeError(_ error: SecurityBridgeError) -> VaultCoreError {
        switch error {
        case .userCanceled:
            return .biometricCanceled
        case .passwordFallback:
            return .biometricFallbackToPassword
        case .authenticationFailed, .invalidUserKey:
            return .biometricFailed
        case .unavailable, .notFound:
            return .biometricUnavailable
        case .duplicate, .existingDatabaseKeyMissing, .invalidHandoffEnvelope, .storageUnavailable, .unexpected:
            return .storage(LogRedaction.redact(error.errorDescription ?? String(describing: error)))
        }
    }

    private static func mapStorageError(_ error: VaultStorageError) -> VaultCoreError {
        switch error {
        case .notFound:
            return .storage("Requested record was not found.")
        case .invalidPassphrase, .keyValidationFailed:
            return .crypto("Database passphrase validation failed.")
        case .openFailed(let detail),
             .keyFailed(let detail),
             .prepareFailed(let detail),
             .stepFailed(let detail),
             .constraintViolation(let detail):
            return .storage(LogRedaction.redact(detail))
        case .migrationFailed(let version, let detail):
            return .storage("Migration v\(version) failed: \(LogRedaction.redact(detail))")
        case .encryptionUnavailable:
            return .storage("SQLCipher encryption is unavailable.")
        case .readOnlyDatabase:
            return .storage("Database is opened in read-only mode.")
        case .suspended:
            return .storage("Database is currently suspended for background.")
        }
    }
}
