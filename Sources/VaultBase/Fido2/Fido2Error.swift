import Foundation

/// Errors thrown by the WebAuthn / FIDO2 software authenticator and codecs.
public enum Fido2Error: Error, Sendable, Equatable {
    // MARK: - Keys and Cryptographic Operations

    /// Key material could not be parsed or failed format validation.
    case invalidKey
    /// The provided key's algorithm does not match the requested algorithm.
    case algorithmMismatch(expected: COSEAlgorithm, actual: COSEAlgorithm)
    /// Signing a payload failed.
    case signingFailed

    // MARK: - Authenticator Data and WebAuthn Parameters

    /// Relying party identifier is empty or invalid.
    case invalidRelyingPartyID
    /// Client data hash must be a 32-byte SHA-256 digest.
    case invalidClientDataHashLength(Int)
    /// AAGUID must be exactly 16 bytes.
    case invalidAAGUIDLength(Int)
    /// Credential ID must be between 1 and 65,535 bytes.
    case invalidCredentialIDLength(Int)
    /// Authenticator flags violate WebAuthn invariants (for example BS set without BE).
    case invalidFlags
    /// Authenticator data is truncated, malformed, or inconsistent with its flags.
    case invalidAuthenticatorData
    /// Incrementing the signature counter would overflow `UInt32.max`.
    case signCountOverflow
}
