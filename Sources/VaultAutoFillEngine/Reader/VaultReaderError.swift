import Foundation
import VaultPrimitives

/// Errors thrown by the hybrid SQLite-backed AutoFill `VaultReader` facade.
public enum VaultReaderError: Error, Equatable, Sendable {
    /// The reader has not been unlocked or has been locked.
    case locked
    /// The user explicitly canceled the biometric authentication prompt.
    case userCanceled
    /// Biometric enrollment changed (`.biometryCurrentSet` invalidated) and must be re-enabled in OpenVault.
    case biometricInvalidated
    /// Biometric authentication is unavailable, not configured, or failed.
    case biometricUnavailable
    /// The requested credential or passkey could not be found in the active vault.
    case notFound
    /// The vault item requires Master Password re-prompt and cannot be filled directly via AutoFill.
    case repromptRequired
    /// The opaque v4 `ASCredentialIdentity.recordIdentifier` failed verification or no longer
    /// matches the live cipher row.
    case invalidRecordIdentifier
    /// None of the relying party's requested COSE algorithms are supported.
    case unsupportedAlgorithm
    /// A credential listed in WebAuthn `excludeCredentials` already exists in the vault
    /// or pending passkey outbox queue.
    case excludedCredentialExists
    /// Stored or supplied cryptographic credential material is malformed or unusable.
    case invalidCredentialMaterial
    /// Underlying SQLite storage or handoff persistence failed.
    case storageError(String)
}

extension VaultReaderError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .locked:
            return "The vault is locked."
        case .userCanceled:
            return "Authentication was canceled."
        case .biometricInvalidated:
            return "Biometric enrollment changed. Open OpenVault and re-enable Face ID or Touch ID."
        case .biometricUnavailable:
            return "Biometric authentication is unavailable or not enabled for this account."
        case .notFound:
            return "The requested credential was not found."
        case .repromptRequired:
            return "This item requires Master Password verification in OpenVault."
        case .invalidRecordIdentifier:
            return "The credential record identifier is invalid or no longer matches the vault item."
        case .unsupportedAlgorithm:
            return "No requested WebAuthn signing algorithm is supported."
        case .excludedCredentialExists:
            return "An excluded passkey credential already exists for this relying party."
        case .invalidCredentialMaterial:
            return "The credential cryptographic material is invalid."
        case .storageError(let message):
            return "Vault storage error: \(LogRedaction.redact(message))"
        }
    }
}
