#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Foundation
import Synchronization

/// Full Mozilla Public Suffix List (ICANN + PRIVATE, including wildcard `*` and exception `!`
/// rules) loaded lazily from `Bundle.module/public_suffix_list.txt`, paired with Apple
/// Foundation / ICU UTS #46 IDNA hostname normalization.
///
/// The rule table is stored as a single contiguous UTF-8 byte buffer with sorted span tables
/// and searched via zero-allocation binary search directly on UTF-8 slices. It can be evicted
/// via `evictCache()` on memory warnings (e.g., inside the iOS AutoFill extension) and reloads
/// transparently on next lookup.
public enum PublicSuffixList {
    private struct RuleSpan: Sendable {
        let offset: UInt32
        let length: UInt16
    }

    private struct RuleTable: Sendable {
        let storage: Data
        let exact: [RuleSpan]
        let wildcards: [RuleSpan]   // Stored without leading "*."
        let exceptions: [RuleSpan]  // Stored without leading "!"
        let maxExceptionLabels: Int

        static func load() -> RuleTable {
            guard let url = Bundle.module.url(forResource: "public_suffix_list", withExtension: "txt"),
                  let data = try? Data(contentsOf: url),
                  !data.isEmpty else {
                return RuleTable(storage: Data(), exact: [], wildcards: [], exceptions: [], maxExceptionLabels: 0)
            }

            var exact: [RuleSpan] = []
            var wildcards: [RuleSpan] = []
            var exceptions: [RuleSpan] = []
            var maxExceptionLabels = 0
            exact.reserveCapacity(10_500)
            wildcards.reserveCapacity(256)
            exceptions.reserveCapacity(32)

            data.withUnsafeBytes { raw in
                guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return }
                let total = raw.count
                var lineStart = 0

                while lineStart < total {
                    var lineEnd = lineStart
                    while lineEnd < total && base[lineEnd] != 0x0A { // '\n'
                        lineEnd += 1
                    }
                    var trimmedEnd = lineEnd
                    if trimmedEnd > lineStart && base[trimmedEnd - 1] == 0x0D { // '\r'
                        trimmedEnd -= 1
                    }
                    let lineLen = trimmedEnd - lineStart
                    if lineLen > 0 {
                        let first = base[lineStart]
                        let isComment = lineLen >= 2 && first == 0x2F && base[lineStart + 1] == 0x2F // "//"
                        if !isComment {
                            if first == 0x21 { // '!'
                                let ruleStart = lineStart + 1
                                let ruleLen = lineLen - 1
                                if ruleLen > 0, let uOffset = UInt32(exactly: ruleStart), let uLen = UInt16(exactly: ruleLen) {
                                    exceptions.append(RuleSpan(offset: uOffset, length: uLen))
                                    var labels = 1
                                    var i = ruleStart
                                    while i < trimmedEnd {
                                        if base[i] == 0x2E { labels += 1 }
                                        i += 1
                                    }
                                    if labels > maxExceptionLabels { maxExceptionLabels = labels }
                                }
                            } else if lineLen > 2 && first == 0x2A && base[lineStart + 1] == 0x2E { // "*."
                                let ruleStart = lineStart + 2
                                let ruleLen = lineLen - 2
                                if let uOffset = UInt32(exactly: ruleStart), let uLen = UInt16(exactly: ruleLen) {
                                    wildcards.append(RuleSpan(offset: uOffset, length: uLen))
                                }
                            } else if let uOffset = UInt32(exactly: lineStart), let uLen = UInt16(exactly: lineLen) {
                                exact.append(RuleSpan(offset: uOffset, length: uLen))
                            }
                        }
                    }
                    lineStart = lineEnd + 1
                }

                Self.ensureSorted(&exact, base: base)
                Self.ensureSorted(&wildcards, base: base)
                Self.ensureSorted(&exceptions, base: base)
            }

            return RuleTable(
                storage: data,
                exact: exact,
                wildcards: wildcards,
                exceptions: exceptions,
                maxExceptionLabels: maxExceptionLabels
            )
        }

        private static func compareSpans(_ a: RuleSpan, _ b: RuleSpan, base: UnsafePointer<UInt8>) -> Int32 {
            let aLen = Int(a.length)
            let bLen = Int(b.length)
            let minLen = min(aLen, bLen)
            let cmp = memcmp(base.advanced(by: Int(a.offset)), base.advanced(by: Int(b.offset)), minLen)
            if cmp != 0 { return cmp }
            if aLen < bLen { return -1 }
            if aLen > bLen { return 1 }
            return 0
        }

        private static func ensureSorted(_ spans: inout [RuleSpan], base: UnsafePointer<UInt8>) {
            guard spans.count > 1 else { return }
            var sorted = true
            for i in 1..<spans.count {
                if compareSpans(spans[i - 1], spans[i], base: base) > 0 {
                    sorted = false
                    break
                }
            }
            if !sorted {
                spans.sort { compareSpans($0, $1, base: base) < 0 }
            }
        }

        func contains(_ target: UnsafeBufferPointer<UInt8>, in spans: [RuleSpan]) -> Bool {
            guard !spans.isEmpty, let targetBase = target.baseAddress else { return false }
            let targetLen = target.count
            return storage.withUnsafeBytes { raw in
                guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return false }
                return spans.withUnsafeBufferPointer { spanBuf in
                    var lo = 0
                    var hi = spanBuf.count - 1
                    while lo <= hi {
                        let mid = lo + ((hi - lo) >> 1)
                        let span = spanBuf[mid]
                        let spanLen = Int(span.length)
                        let minLen = min(spanLen, targetLen)
                        let cmp = memcmp(base.advanced(by: Int(span.offset)), targetBase, minLen)
                        if cmp < 0 || (cmp == 0 && spanLen < targetLen) {
                            lo = mid + 1
                        } else if cmp > 0 || (cmp == 0 && spanLen > targetLen) {
                            hi = mid - 1
                        } else {
                            return true
                        }
                    }
                    return false
                }
            }
        }
    }

    private static let cache = Mutex<RuleTable?>(nil)

    package static var isCacheLoadedForTesting: Bool {
        cache.withLock { $0 != nil }
    }

    private static func currentTable() -> RuleTable {
        if let existing = cache.withLock({ $0 }) {
            return existing
        }
        let loaded = RuleTable.load()
        // Never permanently cache an empty table on transient load failure.
        guard !loaded.exact.isEmpty else {
            return loaded
        }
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
        return publicSuffixLabelCount(forHost: labels.joined(separator: "."))
    }

    /// Returns the public-suffix label count directly from a normalized lowercase ASCII/Punycode
    /// hostname without allocating an intermediate `[String]` label array or per-suffix `String`s.
    public static func publicSuffixLabelCount(forHost host: String) -> Int {
        guard !host.isEmpty else { return 0 }
        var copy = host
        return copy.withUTF8 { utf8 in
            let labelStarts = labelStartOffsets(in: utf8)
            return publicSuffixLabelCount(in: utf8, labelStarts: labelStarts)
        }
    }

    private static func labelStartOffsets(in utf8: UnsafeBufferPointer<UInt8>) -> [Int] {
        var starts: [Int] = [0]
        var i = 0
        let count = utf8.count
        while i < count {
            if utf8[i] == 0x2E { // '.'
                starts.append(i + 1)
            }
            i += 1
        }
        return starts
    }

    private static func publicSuffixLabelCount(
        in utf8: UnsafeBufferPointer<UInt8>,
        labelStarts: [Int]
    ) -> Int {
        let table = currentTable()
        let count = labelStarts.count
        let totalLen = utf8.count
        guard let base = utf8.baseAddress else { return 1 }

        var bestMatch = 1
        for len in stride(from: count, through: 1, by: -1) {
            let startOffset = labelStarts[count - len]
            let currentSlice = UnsafeBufferPointer(start: base.advanced(by: startOffset), count: totalLen - startOffset)

            if len <= table.maxExceptionLabels, table.contains(currentSlice, in: table.exceptions) {
                return max(1, len - 1)
            }
            if bestMatch == 1 {
                if table.contains(currentSlice, in: table.exact) {
                    bestMatch = len
                } else if len >= 2 {
                    let parentOffset = labelStarts[count - len + 1]
                    let parentSlice = UnsafeBufferPointer(start: base.advanced(by: parentOffset), count: totalLen - parentOffset)
                    if table.contains(parentSlice, in: table.wildcards) {
                        bestMatch = len
                    }
                }
            }
        }
        return bestMatch
    }

    /// Extracts the registrable domain (eTLD+1) directly from a validated lowercase ASCII hostname.
    static func registrableDomain(forHost host: String) -> String {
        var copy = host
        let startOffset: Int? = copy.withUTF8 { utf8 in
            let labelStarts = labelStartOffsets(in: utf8)
            let suffixLabels = publicSuffixLabelCount(in: utf8, labelStarts: labelStarts)
            if labelStarts.count <= suffixLabels {
                return nil
            }
            return labelStarts[labelStarts.count - suffixLabels - 1]
        }
        guard let startOffset else { return host }
        let startIdx = host.utf8.index(host.startIndex, offsetBy: startOffset)
        return String(host[startIdx...])
    }

    // MARK: - ICU UTS #46 IDNA Hostname Normalization

    /// Normalizes a hostname (including fullwidth ASCII, Unicode/IDN labels, and ideographic dots)
    /// into canonical lowercase ASCII / Punycode form (`xn--...`) via Foundation's ICU UTS #46
    /// implementation, enforcing RFC 1035 DNS length and LDH character bounds.
    public static func toASCIIHostname(_ rawHost: String) -> String? {
        guard !rawHost.isEmpty else { return nil }
        var isAllASCII = true
        var hasUppercaseASCII = false
        for byte in rawHost.utf8 {
            if byte >= 0x80 {
                isAllASCII = false
                break
            }
            if byte <= 0x20 || byte == 0x7F || byte == 0x25 { // control/space/DEL/'%'
                return nil
            }
            if byte >= 0x41 && byte <= 0x5A {
                hasUppercaseASCII = true
            }
        }

        var normalized: String
        if isAllASCII {
            normalized = hasUppercaseASCII ? rawHost.lowercased() : rawHost
        } else {
            for scalar in rawHost.unicodeScalars {
                if scalar.value <= 0x20 || scalar.value == 0x7F || scalar == "%" ||
                    CharacterSet.whitespacesAndNewlines.contains(scalar) {
                    return nil
                }
            }
            var components = URLComponents()
            components.scheme = "https"
            components.host = rawHost
            guard let encoded = components.encodedHost, !encoded.isEmpty else {
                return nil
            }
            normalized = encoded.lowercased()
        }

        if normalized.hasSuffix(".") {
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
