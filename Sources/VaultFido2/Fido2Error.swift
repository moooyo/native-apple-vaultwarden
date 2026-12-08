import Foundation

/// Errors thrown by the WebAuthn / FIDO2 software authenticator and codecs.
public enum Fido2Error: Error, Sendable, Equatable {
    // MARK: - Keys and Cryptographic Operations

    /// Key material could not be parsed or failed format validation.
    case invalidKey
    /// Generating a new credential key pair failed.
    case keyGenerationFailed
    /// The provided key's algorithm does not match the requested algorithm.
    case algorithmMismatch(expected: COSEAlgorithm, actual: COSEAlgorithm)
    /// Signing a payload failed.
    case signingFailed
    /// Signature verification failed due to malformed input or cryptographic error.
    case verificationFailed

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
    /// Extension map is empty or not a valid CBOR map.
    case invalidExtensions
    /// Incrementing the signature counter would overflow `UInt32.max`.
    case signCountOverflow

    // MARK: - CBOR

    /// Input ended unexpectedly while decoding CBOR.
    case cborUnexpectedEndOfInput
    /// Encountered an unsupported or reserved CBOR additional information value.
    case cborUnsupportedAdditionalInfo(UInt8)
    /// Encountered an unsupported CBOR major type.
    case cborUnsupportedMajorType(UInt8)
    /// Encountered invalid UTF-8 bytes in a CBOR text string.
    case cborInvalidUTF8
    /// Encountered duplicate keys in a CBOR map.
    case cborDuplicateMapKey
    /// Input is not in RFC 8949 core deterministic encoding.
    case cborNonCanonicalEncoding
    /// Trailing bytes remained after decoding a complete CBOR item.
    case cborTrailingBytes
    /// CBOR nesting depth exceeded the safety limit.
    case cborDepthLimitExceeded
    /// CBOR length or count overflowed integer bounds.
    case cborIntegerOverflow
}
