import Foundation

/// Errors thrown by `VaultKeyring` key-lifecycle and cryptographic operations.
public enum VaultKeyringError: Error, Equatable, Sendable {
    /// The target account is not currently unlocked in the keyring.
    case locked
    /// Master password derivation or protected user key decryption failed.
    case unlockFailed
    /// Supplied or decrypted user key material is invalid (wrong length or zeroed).
    case invalidUserKey
    /// The symmetric key for the requested organization has not been installed.
    case organizationKeyUnavailable(String)
    /// The account's RSA private key has not been installed.
    case privateKeyUnavailable
    /// Decryption or MAC verification failed.
    case decryptionFailed
    /// Encryption failed.
    case encryptionFailed
    /// Encountered an `EncString` encryption type not supported by the requested operation.
    case unsupportedEncryptionType(Int)
}
