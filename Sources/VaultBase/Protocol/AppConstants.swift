import Foundation

/// Stable per-install device metadata sent to Bitwarden/Vaultwarden servers.
public struct DeviceMetadata: Codable, Sendable, Equatable, Hashable {
    public enum DeviceType {
        public static let iOS = 1
        public static let macOSDesktop = 7
    }

    public let type: Int
    public let identifier: String
    public let name: String

    public init(type: Int, identifier: String, name: String) {
        self.type = type
        self.identifier = identifier
        self.name = name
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
            (#"\b[0-9]\.[A-Za-z0-9+/=]{12,}(?:\|[A-Za-z0-9+/=]+)*"#, placeholder),
            (#"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9\-._~+/]+=*"#, placeholder),
            (#"(?i)"(access_token|refresh_token|twoFactorToken|masterPasswordHash|password)"\s*:\s*"(?:[^"\\]|\\.)*""#, "\"$1\":\"\(placeholder)\""),
            (#"(?i)\b(access_token|refresh_token|twoFactorToken|masterPasswordHash|password)=[^&\s"'<>]+"#, "$1=\(placeholder)"),
            (#"(?i)(#/send/[A-Za-z0-9\-_]+/)[A-Za-z0-9\-_+/=]+"#, "$1\(placeholder)"),
            (#"\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+"#, placeholder),
            (#"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{40,}={0,2}"#, placeholder),
        ]
        return definitions.compactMap { entry in
            guard let regex = try? NSRegularExpression(pattern: entry.pattern) else { return nil }
            return CompiledRule(regex: regex, template: entry.template)
        }
    }()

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
