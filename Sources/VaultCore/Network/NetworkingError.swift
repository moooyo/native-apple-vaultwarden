import Foundation
import VaultBase

/// Structured error surface produced by `VaultCore` networking.
public enum NetworkingError: Error, Equatable, Sendable {
    case invalidServerURL
    case insecureScheme
    case invalidPathComponent(String)
    case redirectBlocked
    case accessTokenUnavailable
    case unauthorized(message: String?)
    case twoFactorRequired(
        providers: [TwoFactorProvider],
        details: [String: String],
        webAuthn: WebAuthnTwoFactorChallenge? = nil
    )
    case httpStatus(Int, message: String?, retryAfter: TimeInterval?)
    case decodingFailed(String)
    case encodingFailed(String)
    case transport(code: Int, description: String)
    case offline
    case cancelled
}

extension NetworkingError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .invalidServerURL: return "Invalid server URL."
        case .insecureScheme: return "Server URL must use HTTPS."
        case .invalidPathComponent(let component):
            return "Invalid URL path component: \(LogRedaction.redact(component))"
        case .redirectBlocked: return "HTTP redirect was blocked."
        case .accessTokenUnavailable: return "Access token is unavailable."
        case .unauthorized(let message):
            if let message, !message.isEmpty { return "Unauthorized: \(LogRedaction.redact(message))" }
            return "Unauthorized."
        case .twoFactorRequired(let providers, _, _):
            let rawList = providers.map { String($0.rawValue) }.joined(separator: ", ")
            return "Two-factor authentication required (providers: \(rawList))."
        case .httpStatus(let code, let message, _):
            if let message, !message.isEmpty { return "HTTP \(code): \(LogRedaction.redact(message))" }
            return "HTTP \(code)."
        case .decodingFailed(let detail): return "Failed to decode response: \(LogRedaction.redact(detail))"
        case .encodingFailed(let detail): return "Failed to encode request: \(LogRedaction.redact(detail))"
        case .transport(let code, let description):
            return "Network transport error (\(code)): \(LogRedaction.redact(description))"
        case .offline: return "Network connection is offline."
        case .cancelled: return "Network request was cancelled."
        }
    }
}
