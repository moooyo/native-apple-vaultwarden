import CryptoKit
import Foundation

/// Stable per-install device metadata sent to Bitwarden/Vaultwarden servers.
public struct DeviceMetadata: Codable, Sendable, Equatable, Hashable {
    /// Bitwarden `DeviceType` raw values used by OpenVault.
    public enum DeviceType {
        public static let iOS = 1
        public static let macOSDesktop = 7
    }

    /// Bitwarden `DeviceType` integer (`1` for iOS, `7` for macOS Desktop).
    public let type: Int
    /// Stable UUID persisted per installation.
    public let identifier: String
    /// Human-readable device name.
    public let name: String

    public init(type: Int, identifier: String, name: String) {
        self.type = type
        self.identifier = identifier
        self.name = name
    }
}

/// Compact account-scoped `ASCredentialIdentity.recordIdentifier` codec (`ov1|<accountTag>|<cipherID>`).
///
/// Uses a truncated SHA-256 account tag so raw account UUIDs are never exposed to the OS store,
/// while the AutoFill extension verifies the decoded `cipherID` against live cipher domain/RP metadata.
public enum CredentialRecordIdentifier {
    public enum Kind: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
        case password
        case oneTimeCode
        case passkey
    }

    private static let version = "ov1"

    public static func accountTag(for accountID: String) -> String {
        let digest = SHA256.hash(data: Data("OpenVault.AccountTag.v1:\(accountID)".utf8))
        return digest.prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    public static func encode(
        accountID: String,
        cipherID: String,
        kind: Kind = .password,
        serviceIdentifier: String = "",
        user: String = ""
    ) -> String {
        _ = (kind, serviceIdentifier, user)
        guard !accountID.isEmpty, !cipherID.isEmpty else { return "" }
        return "\(version)|\(accountTag(for: accountID))|\(cipherID)"
    }

    public static func decode(
        _ value: String,
        expectedAccountID: String,
        expectedKind: Kind = .password,
        expectedServiceIdentifier: String = "",
        expectedUser: String = ""
    ) -> String? {
        _ = (expectedKind, expectedServiceIdentifier, expectedUser)
        guard !expectedAccountID.isEmpty else { return nil }
        let parts = value.split(separator: "|", omittingEmptySubsequences: false)
        guard parts.count == 3,
              parts[0] == Substring(version),
              parts[1] == Substring(accountTag(for: expectedAccountID)),
              !parts[2].isEmpty else {
            return nil
        }
        return String(parts[2])
    }
}

/// Conservative log redactor ensuring tokens, `EncString` values, JWTs, and raw key
/// material are stripped before strings reach unified logging or diagnostics.
public enum LogRedaction {
    private struct CompiledRule: @unchecked Sendable {
        let regex: NSRegularExpression
        let template: String
    }

    private static let placeholder = "<redacted>"

    private static let compiledRules: [CompiledRule] = {
        let definitions: [(pattern: String, template: String)] = [
            // EncString wire format: "<type>.<base64...>" optionally followed by "|<base64...>" segments.
            (#"\b[0-9]\.[A-Za-z0-9+/=]{12,}(?:\|[A-Za-z0-9+/=]+)*"#, placeholder),
            // Bearer / Basic authorization tokens.
            (#"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9\-._~+/]+=*"#, placeholder),
            // OAuth and 2FA query / form parameter secrets.
            (#"(?i)\b(access_token|refresh_token|twoFactorToken)=[^&\s"'<>]+"#, "$1=\(placeholder)"),
            // JWT-shaped tokens: three base64url segments separated by dots.
            (#"\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+"#, placeholder),
            // Long base64 / base64url / hex key material blobs.
            (#"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{40,}={0,2}"#, placeholder),
        ]
        return definitions.compactMap { entry in
            guard let regex = try? NSRegularExpression(pattern: entry.pattern) else {
                return nil
            }
            return CompiledRule(regex: regex, template: entry.template)
        }
    }()

    /// Returns a log-safe copy of `input` with likely secrets replaced by `<redacted>`.
    public static func redact(_ input: String) -> String {
        var result = input
        for rule in compiledRules {
            let range = NSRange(result.startIndex..<result.endIndex, in: result)
            result = rule.regex.stringByReplacingMatches(
                in: result,
                range: range,
                withTemplate: rule.template
            )
        }
        return result
    }
}
