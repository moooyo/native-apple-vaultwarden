import Foundation

/// Inspects decrypted login URIs for cleartext `http://` endpoints while excluding
/// local loopback targets (`localhost`, `*.localhost`, `127.0.0.0/8`, and `[::1]`).
public enum LoginURIInspector {
    /// Returns the trimmed URI when it uses cleartext `http://` to a non-localhost host,
    /// or `nil` when the URI is secure, non-HTTP, malformed, or targets a loopback host.
    public static func insecureHTTPURI(from rawURI: String) -> String? {
        let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        guard let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              scheme == "http" else {
            return nil
        }

        guard let rawHost = components.host, !rawHost.isEmpty else {
            return nil
        }

        let normalizedHost = normalizeHost(rawHost)
        guard !normalizedHost.isEmpty else { return nil }

        if isLoopbackHost(normalizedHost) {
            return nil
        }

        return trimmed
    }

    /// Returns `true` when `rawURI` is a cleartext `http://` URI targeting a non-localhost host.
    public static func isInsecureHTTP(_ rawURI: String) -> Bool {
        insecureHTTPURI(from: rawURI) != nil
    }

    /// Returns the trimmed URI when it uses `https://` to a non-localhost host,
    /// or `nil` otherwise.
    public static func httpsURI(from rawURI: String) -> String? {
        let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        guard let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              scheme == "https" else {
            return nil
        }

        guard let rawHost = components.host, !rawHost.isEmpty else {
            return nil
        }

        let normalizedHost = normalizeHost(rawHost)
        guard !normalizedHost.isEmpty else { return nil }

        if isLoopbackHost(normalizedHost) {
            return nil
        }

        return trimmed
    }

    private static func normalizeHost(_ host: String) -> String {
        var normalized = host.lowercased()
        if normalized.hasPrefix("[") && normalized.hasSuffix("]") && normalized.count >= 2 {
            normalized.removeFirst()
            normalized.removeLast()
        }
        while normalized.hasSuffix(".") {
            normalized.removeLast()
        }
        return normalized
    }

    private static func isLoopbackHost(_ host: String) -> Bool {
        if host == "localhost" || host.hasSuffix(".localhost") {
            return true
        }
        if host == "::1" || host == "0:0:0:0:0:0:0:1" {
            return true
        }
        return isIPv4Loopback(host)
    }

    private static func isIPv4Loopback(_ host: String) -> Bool {
        let octets = host.split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4 else { return false }

        var values: [Int] = []
        values.reserveCapacity(4)
        for octet in octets {
            guard !octet.isEmpty,
                  octet.allSatisfy({ $0 >= "0" && $0 <= "9" }),
                  let value = Int(octet),
                  (0...255).contains(value) else {
                return false
            }
            values.append(value)
        }

        return values[0] == 127
    }
}
