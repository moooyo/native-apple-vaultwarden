import Foundation

/// Errors produced by `SSHAgentCore` key parsing, cryptographic operations,
/// OpenSSH wire protocol handling, peer authentication, and socket server lifecycle.
public enum SSHAgentError: Error, Sendable, Equatable, LocalizedError {
    // Key parsing & encoding
    case invalidKeyFormat
    case encryptedKeyUnsupported
    case unsupportedKeyAlgorithm(String)
    case invalidPublicKey
    case invalidPrivateKey
    case invalidRSAKeyParameters
    case rsaKeySizeOutOfRange(Int)

    // Signing & verification
    case unsupportedSignatureFlags(UInt32)
    case signatureFailed
    case signatureVerificationFailed
    case publicKeyMismatch

    // Protocol & framing
    case packetTooLarge(Int)
    case malformedPacket
    case truncatedPacket
    case unsupportedMessageType(UInt8)
    case unsupportedExtension(String)
    case forwardingRejected
    case sessionBindingFailed
    case userAuthValidationFailed

    // Peer identity & socket server
    case peerAuthenticationFailed
    case socketPathTooLong
    case socketDirectoryInsecure
    case socketInUse
    case socketBindFailed(Int32)
    case socketIOFailed(Int32)
    case symlinkCreationFailed(Int32)
    case symlinkOwnershipMismatch
    case serverAlreadyRunning
    case serverStopped

    // Vault & approval
    case vaultLocked
    case identityNotFound
    case approvalDenied
    case approvalTimedOut
    case decryptionFailed

    public var errorDescription: String? {
        switch self {
        case .invalidKeyFormat:
            return "Invalid SSH key format"
        case .encryptedKeyUnsupported:
            return "Encrypted SSH private keys are not supported"
        case .unsupportedKeyAlgorithm(let algorithm):
            return "Unsupported SSH key algorithm: \(algorithm)"
        case .invalidPublicKey:
            return "Invalid SSH public key"
        case .invalidPrivateKey:
            return "Invalid SSH private key"
        case .invalidRSAKeyParameters:
            return "RSA private key failed algebraic CRT validation"
        case .rsaKeySizeOutOfRange(let bits):
            return "RSA key size \(bits) bits is outside the supported 1024–8192 bit range"
        case .unsupportedSignatureFlags(let flags):
            return "Unsupported SSH signature flags: \(flags)"
        case .signatureFailed:
            return "SSH signature generation failed"
        case .signatureVerificationFailed:
            return "SSH signature verification failed"
        case .publicKeyMismatch:
            return "SSH private key does not match the requested public key"
        case .packetTooLarge(let size):
            return "SSH agent packet size \(size) exceeds maximum allowed limit"
        case .malformedPacket:
            return "Malformed SSH agent wire packet"
        case .truncatedPacket:
            return "Truncated SSH agent wire packet"
        case .unsupportedMessageType(let type):
            return "Unsupported SSH agent message type: \(type)"
        case .unsupportedExtension(let name):
            return "Unsupported SSH agent extension: \(name)"
        case .forwardingRejected:
            return "Forwarded SSH agent connections are rejected"
        case .sessionBindingFailed:
            return "OpenSSH session-bind verification failed"
        case .userAuthValidationFailed:
            return "SSH userauth request failed session binding validation"
        case .peerAuthenticationFailed:
            return "SSH agent peer authentication failed"
        case .socketPathTooLong:
            return "Unix domain socket path exceeds platform sun_path limit"
        case .socketDirectoryInsecure:
            return "Unix domain socket directory has insecure ownership or permissions"
        case .socketInUse:
            return "Unix domain socket path is already in use"
        case .socketBindFailed(let code):
            return "Failed to bind Unix domain socket (errno \(code))"
        case .socketIOFailed(let code):
            return "Unix domain socket I/O failed (errno \(code))"
        case .symlinkCreationFailed(let code):
            return "Failed to create compatibility symlink (errno \(code))"
        case .symlinkOwnershipMismatch:
            return "Compatibility symlink path failed ownership verification"
        case .serverAlreadyRunning:
            return "SSH agent server is already running"
        case .serverStopped:
            return "SSH agent server is stopped"
        case .vaultLocked:
            return "Vault is locked"
        case .identityNotFound:
            return "Requested SSH identity was not found"
        case .approvalDenied:
            return "SSH signing request was denied"
        case .approvalTimedOut:
            return "SSH signing approval timed out"
        case .decryptionFailed:
            return "Failed to decrypt SSH key material from vault"
        }
    }
}
