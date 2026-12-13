import Foundation
import VaultPrimitives

/// Structured error surface produced by `VaultNetwork`.
public enum NetworkingError: Error, Equatable, Sendable {
    /// Server base URL is syntactically invalid or contains disallowed components (userinfo, query, fragment).
    case invalidServerURL
    /// Server URL uses a disallowed scheme (non-HTTPS without explicit loopback test override).
    case insecureScheme
    /// A dynamic URL path component failed traversal or character validation.
    case invalidPathComponent(String)
    /// An HTTP redirect (3xx) or unexpected response URL mismatch was blocked.
    case redirectBlocked
    /// TLS SPKI SHA-256 certificate pinning verification failed.
    case pinningFailed
    /// No valid access grant or matching session lease is available for the requested account.
    case accessTokenUnavailable
    /// The server rejected authentication (HTTP 401 or revoked refresh grant).
    case unauthorized(message: String?)
    /// Login requires a second factor from one of the server-advertised providers.
    case twoFactorRequired(providers: [TwoFactorProvider], details: [String: String])
    /// The server returned a non-2xx HTTP status code.
    case httpStatus(Int, message: String?, retryAfter: TimeInterval?)
    /// A non-idempotent cipher creation failed after the request may have reached the server.
    case cipherCreateUnconfirmed
    /// Decoding a server response payload failed.
    case decodingFailed(String)
    /// Encoding an outgoing request payload failed.
    case encodingFailed(String)
    /// Underlying URLSession transport error.
    case transport(code: Int, description: String)
    /// Device appears offline or unable to reach the network before connecting.
    case offline
    /// The request or task was cancelled.
    case cancelled
    /// The server returned a pagination continuation token on an endpoint where pagination is unsupported.
    case paginationUnsupported
}

extension NetworkingError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .invalidServerURL:
            return "Invalid server URL."
        case .insecureScheme:
            return "Server URL must use HTTPS."
        case .invalidPathComponent(let component):
            return "Invalid URL path component: \(LogRedaction.redact(component))"
        case .redirectBlocked:
            return "HTTP redirect was blocked."
        case .pinningFailed:
            return "TLS certificate pinning verification failed."
        case .accessTokenUnavailable:
            return "Access token is unavailable for the active session lease."
        case .unauthorized(let message):
            if let message, !message.isEmpty {
                return "Unauthorized: \(LogRedaction.redact(message))"
            }
            return "Unauthorized."
        case .twoFactorRequired(let providers, _):
            let rawList = providers.map { String($0.rawValue) }.joined(separator: ", ")
            return "Two-factor authentication required (providers: \(rawList))."
        case .httpStatus(let code, let message, _):
            if let message, !message.isEmpty {
                return "HTTP \(code): \(LogRedaction.redact(message))"
            }
            return "HTTP \(code)."
        case .cipherCreateUnconfirmed:
            return "Cipher creation could not be confirmed after transmission."
        case .decodingFailed(let detail):
            return "Failed to decode response: \(LogRedaction.redact(detail))"
        case .encodingFailed(let detail):
            return "Failed to encode request: \(LogRedaction.redact(detail))"
        case .transport(let code, let description):
            return "Network transport error (\(code)): \(LogRedaction.redact(description))"
        case .offline:
            return "Network connection is offline."
        case .cancelled:
            return "Network request was cancelled."
        case .paginationUnsupported:
            return "Server returned paginated results that are not supported."
        }
    }
}
