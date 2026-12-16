import Foundation
import VaultCore

// MARK: - Validation Errors

/// Validation errors surfaced by the Homelab network configuration form.
public enum HomelabNetworkValidationError: Error, Equatable, Sendable, LocalizedError {
    case invalidEndpointURL
    case invalidHeaderFormat
    case reservedHeader(String)

    public var errorDescription: String? {
        localizedMessage(locale: nil)
    }

    public func localizedMessage(locale: Locale?) -> String {
        switch self {
        case .invalidEndpointURL:
            return VaultSharedStrings.localized(
                "Enter a valid https:// URL (or loopback http:// URL) for each custom endpoint.",
                locale: locale
            )
        case .invalidHeaderFormat:
            return VaultSharedStrings.localized(
                "Each custom header must use the format 'Name: Value' with a valid header name.",
                locale: locale
            )
        case .reservedHeader(let name):
            let format = VaultSharedStrings.localized(
                "Custom header '%@' cannot override reserved HTTP headers.",
                locale: locale
            )
            return String(format: format, name)
        }
    }
}

// MARK: - Homelab Network Validation

/// Client-side validators matching `VaultCore`'s `ServerEnvironment` and `VaultSession` rules
/// so custom endpoint or HTTP header mistakes surface immediately inside the configuration sheet.
public enum HomelabNetworkValidation: Sendable {
    private static let reservedHeaderNames: Set<String> = [
        "authorization",
        "content-type",
        "host",
        "content-length",
        "transfer-encoding",
        "cookie",
    ]

    /// Validates an optional custom endpoint URL (`identityURL`, `apiURL`).
    /// Empty strings are valid (meaning derive from `serverURL`). Non-empty values must be valid
    /// `https://` URLs (or loopback `http://` URLs with an explicit port) without credentials, query, or fragment.
    public static func isValidOptionalEndpointURL(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return true }
        guard let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              let host = components.host,
              !host.isEmpty,
              components.user == nil,
              components.password == nil,
              components.query == nil,
              components.fragment == nil else {
            return false
        }

        if scheme == "https" {
            return true
        }
        if scheme == "http" {
            let lowerHost = host.lowercased()
            let isLoopback = lowerHost == "localhost" || lowerHost == "127.0.0.1" || lowerHost == "::1" || lowerHost == "[::1]"
            if isLoopback, let port = components.port, (1...65535).contains(port) {
                return true
            }
        }
        return false
    }

    /// Parses and validates multiline `Name: Value` custom HTTP headers, rejecting malformed lines,
    /// invalid header tokens/values, and reserved HTTP headers.
    public static func validateCustomHeadersText(_ raw: String) throws -> [String: String] {
        var parsed: [String: String] = [:]
        for line in raw.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            guard let colon = trimmed.firstIndex(of: ":") else {
                throw HomelabNetworkValidationError.invalidHeaderFormat
            }
            let key = String(trimmed[..<colon]).trimmingCharacters(in: .whitespacesAndNewlines)
            let value = String(trimmed[trimmed.index(after: colon)...]).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !key.isEmpty, isValidHeaderName(key), isValidHeaderValue(value) else {
                throw HomelabNetworkValidationError.invalidHeaderFormat
            }
            if reservedHeaderNames.contains(key.lowercased()) {
                throw HomelabNetworkValidationError.reservedHeader(key)
            }
            parsed[key] = value
        }
        return parsed
    }

    private static func isValidHeaderName(_ name: String) -> Bool {
        let delimiters: Set<Unicode.Scalar> = Set("()<>@,;:\\\"/[]?={}".unicodeScalars)
        for scalar in name.unicodeScalars {
            if scalar.value <= 0x20 || scalar.value >= 0x7F || delimiters.contains(scalar) {
                return false
            }
        }
        return !name.isEmpty
    }

    private static func isValidHeaderValue(_ value: String) -> Bool {
        for scalar in value.unicodeScalars {
            if scalar.value == 0x0D || scalar.value == 0x0A || scalar.value == 0x00 {
                return false
            }
        }
        return true
    }
}

// MARK: - Redacted Summary Formatting

/// Formats a localized, redacted summary of active custom endpoint and HTTP header overrides.
/// Never includes secret custom header values.
public enum HomelabNetworkSummary: Sendable {
    public static func summaryText(
        identityURL: String? = nil,
        apiURL: String? = nil,
        config: HomelabNetworkConfig,
        locale: Locale? = nil
    ) -> String {
        var parts: [String] = []
        if let identity = trimmedNonEmpty(identityURL) {
            let format = VaultSharedStrings.localized("Identity: %@", locale: locale)
            parts.append(String(format: format, displayHost(identity)))
        }
        if let api = trimmedNonEmpty(apiURL) {
            let format = VaultSharedStrings.localized("API: %@", locale: locale)
            parts.append(String(format: format, displayHost(api)))
        }
        let headerNames = config.customHeaders.keys.sorted()
        if !headerNames.isEmpty {
            let format = VaultSharedStrings.localized("Headers: %@", locale: locale)
            parts.append(String(format: format, headerNames.joined(separator: ", ")))
        }
        if parts.isEmpty {
            return VaultSharedStrings.localized("Default endpoints & headers", locale: locale)
        }
        return parts.joined(separator: " · ")
    }

    private static func trimmedNonEmpty(_ raw: String?) -> String? {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }

    private static func displayHost(_ rawURL: String) -> String {
        if let host = URL(string: rawURL)?.host, !host.isEmpty {
            return host
        }
        return rawURL
    }
}
