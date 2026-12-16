import Foundation
import Synchronization

/// Full Mozilla Public Suffix List (ICANN + PRIVATE, including wildcard `*` and exception `!`
/// rules) loaded lazily from `Bundle.module/public_suffix_list.txt`, paired with Apple
/// Foundation / ICU UTS #46 IDNA hostname normalization.
///
/// The rule table can be evicted via `evictCache()` on memory warnings (e.g., inside the iOS
/// AutoFill extension) and reloads transparently on next lookup.
public enum PublicSuffixList {
    private struct RuleTable: Sendable {
        let exact: Set<String>
        let wildcards: Set<String>   // Stored without leading "*."
        let exceptions: Set<String>  // Stored without leading "!"

        static func load() -> RuleTable {
            guard let url = Bundle.module.url(forResource: "public_suffix_list", withExtension: "txt"),
                  let raw = try? String(contentsOf: url, encoding: .utf8) else {
                return RuleTable(exact: [], wildcards: [], exceptions: [])
            }
            var exact = Set<String>()
            var wildcards = Set<String>()
            var exceptions = Set<String>()
            exact.reserveCapacity(10_500)

            raw.enumerateLines { line, _ in
                guard !line.isEmpty, !line.hasPrefix("//") else { return }
                if line.hasPrefix("!") {
                    exceptions.insert(String(line.dropFirst()))
                } else if line.hasPrefix("*.") {
                    wildcards.insert(String(line.dropFirst(2)))
                } else {
                    exact.insert(line)
                }
            }
            return RuleTable(exact: exact, wildcards: wildcards, exceptions: exceptions)
        }
    }

    private static let cache = Mutex<RuleTable?>(nil)

    private static func currentTable() -> RuleTable {
        if let existing = cache.withLock({ $0 }) {
            return existing
        }
        let loaded = RuleTable.load()
        return cache.withLock { slot in
            if let existing = slot {
                return existing
            }
            slot = loaded
            return loaded
        }
    }

    /// Releases the cached PSL rule table to reclaim RAM under memory pressure.
    public static func evictCache() {
        cache.withLock { $0 = nil }
    }

    /// Returns the public-suffix label count for lowercase ASCII/Punycode `labels` (left-to-right),
    /// implementing the full Mozilla PSL precedence (exception `!` > exact / wildcard `*` > default 1).
    public static func publicSuffixLabelCount(for labels: [String]) -> Int {
        guard !labels.isEmpty else { return 0 }
        let table = currentTable()
        let count = labels.count
        var bestMatch = 1

        for len in stride(from: count, through: 1, by: -1) {
            let suffix = labels.suffix(len).joined(separator: ".")
            if table.exceptions.contains(suffix) {
                return max(1, len - 1)
            }
            if bestMatch == 1 {
                if table.exact.contains(suffix) {
                    bestMatch = len
                } else if len >= 2 {
                    let parent = labels.suffix(len - 1).joined(separator: ".")
                    if table.wildcards.contains(parent) {
                        bestMatch = len
                    }
                }
            }
        }
        return bestMatch
    }

    // MARK: - ICU UTS #46 IDNA Hostname Normalization

    /// Normalizes a hostname (including fullwidth ASCII, Unicode/IDN labels, and ideographic dots)
    /// into canonical lowercase ASCII / Punycode form (`xn--...`) via Foundation's ICU UTS #46
    /// implementation, enforcing RFC 1035 DNS length and LDH character bounds.
    public static func toASCIIHostname(_ rawHost: String) -> String? {
        guard !rawHost.isEmpty else { return nil }
        for scalar in rawHost.unicodeScalars {
            if scalar.value <= 0x20 || scalar.value == 0x7F || scalar == "%" ||
                CharacterSet.whitespacesAndNewlines.contains(scalar) {
                return nil
            }
        }

        var normalized: String
        if rawHost.utf8.allSatisfy({ $0 < 0x80 }) {
            normalized = rawHost.lowercased()
        } else {
            var components = URLComponents()
            components.scheme = "https"
            components.host = rawHost
            guard let encoded = components.encodedHost, !encoded.isEmpty else {
                return nil
            }
            normalized = encoded.lowercased()
        }

        while normalized.hasSuffix(".") {
            normalized.removeLast()
        }
        guard validateASCIIHostname(normalized) else { return nil }
        return normalized
    }

    private static func validateASCIIHostname(_ host: String) -> Bool {
        let utf8 = host.utf8
        guard !utf8.isEmpty, utf8.count <= 253 else { return false }

        var currentLabelLength = 0
        var lastByte: UInt8 = 0
        for byte in utf8 {
            if byte == 0x2E { // '.'
                guard currentLabelLength >= 1, currentLabelLength <= 63, lastByte != 0x2D else {
                    return false
                }
                currentLabelLength = 0
                lastByte = 0
            } else {
                let isLower = byte >= 0x61 && byte <= 0x7A
                let isDigit = byte >= 0x30 && byte <= 0x39
                let isHyphen = byte == 0x2D
                let isUnderscore = byte == 0x5F
                guard isLower || isDigit || isHyphen || isUnderscore else {
                    return false
                }
                if currentLabelLength == 0 && isHyphen {
                    return false
                }
                currentLabelLength += 1
                if currentLabelLength > 63 {
                    return false
                }
                lastByte = byte
            }
        }
        return currentLabelLength >= 1 && currentLabelLength <= 63 && lastByte != 0x2D
    }
}
