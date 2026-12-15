import Foundation
import VaultPrimitives

/// Errors thrown by the least-privilege AutoFill `VaultReader` facade.
public enum VaultReaderError: Error, Equatable, Sendable {
    /// The reader has not been unlocked or has been locked.
    case locked
    /// The cross-process AutoFill session lease is missing, expired, reboot-invalidated,
    /// switched to another account/session, or explicitly revoked.
    case leaseRevoked
    /// Biometric authentication is unavailable, not configured, canceled, or failed.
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
    /// or pending passkey handoff queue.
    case excludedCredentialExists
    /// Stored or supplied cryptographic credential material is malformed or unusable.
    case invalidCredentialMaterial
    /// The on-disk AutoFill snapshot uses an outdated format version and must be republished by OpenVault.
    case snapshotUpgradeRequired
    /// Underlying read-only snapshot storage or handoff persistence failed.
    case storageError(String)
}

extension VaultReaderError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .locked:
            return "The vault is locked."
        case .leaseRevoked:
            return "The AutoFill session lease has been revoked or expired."
        case .biometricUnavailable:
            return "Biometric authentication is unavailable or failed."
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
        case .snapshotUpgradeRequired:
            return "Open OpenVault to update your AutoFill snapshot."
        case .storageError(let message):
            return "Vault storage error: \(LogRedaction.redact(message))"
        }
    }
}
