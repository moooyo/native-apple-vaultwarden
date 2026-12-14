import Foundation
#if canImport(Security)
import Security
#endif
import VaultCoreAPI

// MARK: - Validation Errors

/// Validation errors surfaced by the Homelab network configuration form and certificate importer.
public enum HomelabNetworkValidationError: Error, Equatable, Sendable, LocalizedError {
    case invalidEndpointURL
    case invalidSPKIPins
    case invalidHeaderFormat
    case reservedHeader(String)
    case invalidCertificateFileSize
    case invalidCertificateFormat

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
        case .invalidSPKIPins:
            return VaultSharedStrings.localized(
                "One or more SPKI SHA-256 certificate pins are invalid. Enter 32-byte Base64 (optional sha256/ prefix) or 64-character hex digests.",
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
        case .invalidCertificateFileSize:
            return VaultSharedStrings.localized(
                "Certificate file must be non-empty and under 256 KiB.",
                locale: locale
            )
        case .invalidCertificateFormat:
            return VaultSharedStrings.localized(
                "Certificate file does not contain a valid DER or PEM X.509 certificate.",
                locale: locale
            )
        }
    }
}

// MARK: - Homelab Network Validation

/// Client-side validators matching `VaultCore`'s `ServerEnvironment` and `VaultContainer` rules
/// so Homelab networking mistakes surface immediately inside the configuration sheet.
public enum HomelabNetworkValidation: Sendable {
    private static let reservedHeaderNames: Set<String> = [
        "authorization",
        "content-type",
        "host",
    ]

    /// Validates an optional custom endpoint URL (`identityURL`, `apiURL`, `notificationsURL`, `iconsURL`).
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

    /// Validates a single Base64 (optional `sha256/` prefix) or 64-character hex (optional `:` separators)
    /// SPKI SHA-256 certificate pin string.
    public static func isValidSPKIPin(_ raw: String) -> Bool {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        if trimmed.lowercased().hasPrefix("sha256/") {
            trimmed = String(trimmed.dropFirst("sha256/".count))
        }
        if let decoded = Data(base64Encoded: trimmed), decoded.count == 32 {
            return true
        }
        let hexClean = trimmed.replacingOccurrences(of: ":", with: "")
        guard hexClean.count == 64 else { return false }
        var index = hexClean.startIndex
        while index < hexClean.endIndex {
            let next = hexClean.index(index, offsetBy: 2)
            guard UInt8(hexClean[index..<next], radix: 16) != nil else { return false }
            index = next
        }
        return true
    }

    /// Validates every pin returned by `LoginViewModel.parseSPKIPins(_:)`.
    public static func validateSPKIPins(_ pins: [String]) throws {
        for pin in pins {
            guard isValidSPKIPin(pin) else {
                throw HomelabNetworkValidationError.invalidSPKIPins
            }
        }
    }

    /// Parses and validates multiline `Name: Value` custom HTTP headers, rejecting malformed lines,
    /// invalid header tokens/values, and reserved HTTP headers (`Authorization`, `Content-Type`, `Host`).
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

// MARK: - Certificate Import Helpers

/// Parses imported DER or PEM Root CA files and validates PKCS#12 mTLS archives.
public enum HomelabCertificateImport: Sendable {
    public static let maxFileSizeBytes = 262_144

    private static let pemBeginMarker = "-----BEGIN CERTIFICATE-----"
    private static let pemEndMarker = "-----END CERTIFICATE-----"

    /// Extracts one or more DER-encoded X.509 certificates from raw `.der`/`.cer`/`.crt`/`.pem` bytes.
    public static func parseRootCACertificates(
        from data: Data,
        validateX509: Bool = true
    ) throws -> [Data] {
        guard !data.isEmpty, data.count <= maxFileSizeBytes else {
            throw HomelabNetworkValidationError.invalidCertificateFileSize
        }

        let certificates: [Data]
        if let text = String(data: data, encoding: .utf8),
           text.contains("-----BEGIN ") {
            let extracted = try extractPEMCertificates(from: text)
            guard !extracted.isEmpty else {
                throw HomelabNetworkValidationError.invalidCertificateFormat
            }
            certificates = extracted
        } else {
            certificates = [data]
        }

        if validateX509 {
            #if canImport(Security)
            for der in certificates {
                guard SecCertificateCreateWithData(nil, der as CFData) != nil else {
                    throw HomelabNetworkValidationError.invalidCertificateFormat
                }
            }
            #endif
        }

        return certificates
    }

    /// Validates that an imported PKCS#12 archive is non-empty and within the 256 KiB limit.
    public static func validatePKCS12Archive(_ data: Data) throws -> Data {
        guard !data.isEmpty, data.count <= maxFileSizeBytes else {
            throw HomelabNetworkValidationError.invalidCertificateFileSize
        }
        return data
    }

    private static func extractPEMCertificates(from text: String) throws -> [Data] {
        var results: [Data] = []
        var searchStart = text.startIndex
        while let beginRange = text.range(of: pemBeginMarker, range: searchStart..<text.endIndex) {
            guard let endRange = text.range(of: pemEndMarker, range: beginRange.upperBound..<text.endIndex) else {
                throw HomelabNetworkValidationError.invalidCertificateFormat
            }
            let base64Body = text[beginRange.upperBound..<endRange.lowerBound]
                .filter { !$0.isWhitespace }
            guard !base64Body.isEmpty, let der = Data(base64Encoded: base64Body), !der.isEmpty else {
                throw HomelabNetworkValidationError.invalidCertificateFormat
            }
            results.append(der)
            searchStart = endRange.upperBound
        }
        return results
    }
}

// MARK: - Redacted Summary Formatting

/// Formats a localized, redacted summary of active Homelab network overrides.
/// Never includes secret custom header values, PKCS#12 bytes, or certificate passphrases.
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
        if let notif = trimmedNonEmpty(config.notificationsURL) {
            let format = VaultSharedStrings.localized("Push: %@", locale: locale)
            parts.append(String(format: format, displayHost(notif)))
        }
        if let icons = trimmedNonEmpty(config.iconsURL) {
            let format = VaultSharedStrings.localized("Icons: %@", locale: locale)
            parts.append(String(format: format, displayHost(icons)))
        }
        if !config.pinnedSPKISHA256.isEmpty {
            let format = VaultSharedStrings.localized("%lld SPKI pin(s)", locale: locale)
            parts.append(String(format: format, Int64(config.pinnedSPKISHA256.count)))
        }
        if !config.customRootCADER.isEmpty {
            let format = VaultSharedStrings.localized("%lld Root CA(s)", locale: locale)
            parts.append(String(format: format, Int64(config.customRootCADER.count)))
        }
        if !config.customHeaderNames.isEmpty {
            let format = VaultSharedStrings.localized("Headers: %@", locale: locale)
            parts.append(String(format: format, config.customHeaderNames.joined(separator: ", ")))
        }
        if config.hasClientCertificate {
            parts.append(VaultSharedStrings.localized("mTLS client cert", locale: locale))
        }
        if parts.isEmpty {
            return VaultSharedStrings.localized("Default TLS & endpoints", locale: locale)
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
