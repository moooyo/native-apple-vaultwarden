import Foundation

/// Full Mozilla Public Suffix List (ICANN + PRIVATE, wildcard `*` and exception `!` rules)
/// compiled at build time into `Resources/psl.bin`, paired with RFC 3492 IDNA Punycode label
/// normalization.
public enum PublicSuffixList {
    private static let magic: UInt32 = 0x5350_564F // "OVPS" little-endian
    private static let supportedVersion: UInt16 = 1
    private static let headerBytes = 24
    private static let nodeBytes = 8
    private static let flagIsRule: UInt32 = 0x01
    private static let flagIsException: UInt32 = 0x02

    /// Compiled reversed-label trie loaded once from `Bundle.module/psl.bin`.
    private final class CompiledTrie: @unchecked Sendable {
        let storage: Data
        let nodeCount: Int
        let poolOffset: Int
        let poolLength: Int
        let ruleCount: Int

        init?(data: Data) {
            guard data.count >= PublicSuffixList.headerBytes else { return nil }
            let magic = Self.readUInt32(data, at: 0)
            let version = Self.readUInt16(data, at: 4)
            guard magic == PublicSuffixList.magic,
                  version == PublicSuffixList.supportedVersion else {
                return nil
            }
            let nodeCount = Int(Self.readUInt32(data, at: 8))
            let poolLength = Int(Self.readUInt32(data, at: 12))
            let ruleCount = Int(Self.readUInt32(data, at: 16))
            let (nodeTableBytes, mulOverflow) = nodeCount.multipliedReportingOverflow(by: PublicSuffixList.nodeBytes)
            guard !mulOverflow else { return nil }
            let (poolOffset, addOverflow1) = PublicSuffixList.headerBytes.addingReportingOverflow(nodeTableBytes)
            guard !addOverflow1 else { return nil }
            let (expectedSize, addOverflow2) = poolOffset.addingReportingOverflow(poolLength)
            guard !addOverflow2, nodeCount > 0, data.count == expectedSize else {
                return nil
            }

            // Validate every trie node's child range and label-pool slice up front so runtime
            // traversal can never perform out-of-bounds reads or cycle infinitely.
            let isValid: Bool = data.withUnsafeBytes { raw in
                let bytes = raw.bindMemory(to: UInt8.self).span
                for nodeIndex in 0..<nodeCount {
                    let off = PublicSuffixList.headerBytes + (nodeIndex * PublicSuffixList.nodeBytes)
                    let word0 = Self.readUInt32(bytes, at: off)
                    let word1 = Self.readUInt32(bytes, at: off + 4)

                    let lblOff = Int(word0 & 0xFFFFF)
                    let lblLen = Int((word0 >> 20) & 0x3F)
                    let (lblEnd, lblOverflow) = lblOff.addingReportingOverflow(lblLen)
                    guard !lblOverflow, lblEnd <= poolLength else {
                        return false
                    }

                    let firstChild = Int(word1 & 0x3FFFF)
                    let childCount = Int((word1 >> 18) & 0x3FFF)
                    if childCount > 0 {
                        let (childEnd, childOverflow) = firstChild.addingReportingOverflow(childCount)
                        guard !childOverflow,
                              firstChild > nodeIndex,
                              childEnd <= nodeCount else {
                            return false
                        }
                    }
                }
                return true
            }
            guard isValid else { return nil }

            self.storage = data
            self.nodeCount = nodeCount
            self.poolOffset = poolOffset
            self.poolLength = poolLength
            self.ruleCount = ruleCount
        }

        /// Returns the public-suffix label count for `labels` (left-to-right lowercase ASCII/Punycode).
        /// Per Mozilla PSL semantics:
        /// - Matching rules include exact labels, wildcard (`*`) labels, and exception (`!`) labels.
        /// - Exception rules take precedence over any non-exception rule and strip one label from the match.
        /// - Otherwise the longest matching rule wins; implicit default rule is `*` (1 label).
        func publicSuffixLabelCount(for labels: [String]) -> Int {
            guard !labels.isEmpty else { return 0 }

            var bestRuleDepth = 0
            var bestExceptionDepth = 0
            let wildcard: InlineArray<1, UInt8> = [0x2A] // '*'

            storage.withUnsafeBytes { raw in
                let bytes = raw.bindMemory(to: UInt8.self).span
                explore(
                    bytes: bytes,
                    wildcard: wildcard.span,
                    labels: labels,
                    nodeIndex: 0,
                    depth: 0,
                    bestRuleDepth: &bestRuleDepth,
                    bestExceptionDepth: &bestExceptionDepth
                )
            }

            if bestExceptionDepth > 0 {
                return max(1, bestExceptionDepth - 1)
            }
            if bestRuleDepth > 0 {
                return bestRuleDepth
            }
            // Implicit prevailing "*" rule per Mozilla PSL specification.
            return 1
        }

        private func explore(
            bytes: Span<UInt8>,
            wildcard: Span<UInt8>,
            labels: [String],
            nodeIndex: Int,
            depth: Int,
            bestRuleDepth: inout Int,
            bestExceptionDepth: inout Int
        ) {
            let labelCount = labels.count
            guard depth < labelCount else { return }
            let (firstChild, childCount) = readChildren(bytes: bytes, nodeIndex: nodeIndex)
            guard childCount > 0 else { return }

            // 1. Exact label match via binary search directly over UTF-8 Span<UInt8>.
            let exactIndex: Int? = Self.withUTF8Span(labels[labelCount - 1 - depth]) { target in
                findChild(
                    bytes: bytes,
                    firstChild: firstChild,
                    childCount: childCount,
                    target: target
                )
            }
            if let exactIndex {
                let flags = readFlags(bytes: bytes, nodeIndex: exactIndex)
                let matchedDepth = depth + 1
                if (flags & PublicSuffixList.flagIsException) != 0 {
                    bestExceptionDepth = max(bestExceptionDepth, matchedDepth)
                } else if (flags & PublicSuffixList.flagIsRule) != 0 {
                    bestRuleDepth = max(bestRuleDepth, matchedDepth)
                }
                explore(
                    bytes: bytes,
                    wildcard: wildcard,
                    labels: labels,
                    nodeIndex: exactIndex,
                    depth: matchedDepth,
                    bestRuleDepth: &bestRuleDepth,
                    bestExceptionDepth: &bestExceptionDepth
                )
            }

            // 2. Wildcard "*" child match (e.g., `*.ck`, `*.kawasaki.jp`, `*.s3.amazonaws.com`).
            if let wildcardIndex = findChild(
                bytes: bytes,
                firstChild: firstChild,
                childCount: childCount,
                target: wildcard
            ) {
                let flags = readFlags(bytes: bytes, nodeIndex: wildcardIndex)
                let matchedDepth = depth + 1
                if (flags & PublicSuffixList.flagIsException) != 0 {
                    bestExceptionDepth = max(bestExceptionDepth, matchedDepth)
                } else if (flags & PublicSuffixList.flagIsRule) != 0 {
                    bestRuleDepth = max(bestRuleDepth, matchedDepth)
                }
                explore(
                    bytes: bytes,
                    wildcard: wildcard,
                    labels: labels,
                    nodeIndex: wildcardIndex,
                    depth: matchedDepth,
                    bestRuleDepth: &bestRuleDepth,
                    bestExceptionDepth: &bestExceptionDepth
                )
            }
        }

        @inline(__always)
        private static func withUTF8Span<R>(_ string: String, _ body: (Span<UInt8>) -> R) -> R {
            if let result = string.utf8.withContiguousStorageIfAvailable({ body($0.span) }) {
                return result
            }
            var copy = string
            return copy.withUTF8 { body($0.span) }
        }

        @inline(__always)
        private func readFlags(bytes: Span<UInt8>, nodeIndex: Int) -> UInt32 {
            let off = PublicSuffixList.headerBytes + (nodeIndex * PublicSuffixList.nodeBytes)
            let word0 = Self.readUInt32(bytes, at: off)
            return (word0 >> 26) & 0x3
        }

        @inline(__always)
        private func readChildren(bytes: Span<UInt8>, nodeIndex: Int) -> (Int, Int) {
            let off = PublicSuffixList.headerBytes + (nodeIndex * PublicSuffixList.nodeBytes) + 4
            let word1 = Self.readUInt32(bytes, at: off)
            let first = Int(word1 & 0x3FFFF)
            let count = Int((word1 >> 18) & 0x3FFF)
            return (first, count)
        }

        private func findChild(
            bytes: Span<UInt8>,
            firstChild: Int,
            childCount: Int,
            target: Span<UInt8>
        ) -> Int? {
            var low = 0
            var high = childCount - 1
            while low <= high {
                let mid = low + ((high - low) >> 1)
                let candidateIdx = firstChild + mid
                let cmp = compareLabel(bytes: bytes, nodeIndex: candidateIdx, target: target)
                if cmp == 0 {
                    return candidateIdx
                } else if cmp < 0 {
                    low = mid + 1
                } else {
                    high = mid - 1
                }
            }
            return nil
        }

        private func compareLabel(
            bytes: Span<UInt8>,
            nodeIndex: Int,
            target: Span<UInt8>
        ) -> Int {
            let off = PublicSuffixList.headerBytes + (nodeIndex * PublicSuffixList.nodeBytes)
            let word0 = Self.readUInt32(bytes, at: off)
            let lblOff = Int(word0 & 0xFFFFF)
            let lblLen = Int((word0 >> 20) & 0x3F)
            let poolStart = poolOffset + lblOff
            let labelSpan = bytes.extracting(poolStart..<(poolStart + lblLen))
            let common = min(lblLen, target.count)
            for i in 0..<common {
                let a = labelSpan[unchecked: i]
                let b = target[unchecked: i]
                if a != b {
                    return a < b ? -1 : 1
                }
            }
            if lblLen == target.count { return 0 }
            return lblLen < target.count ? -1 : 1
        }

        private static func readUInt16(_ data: Data, at offset: Int) -> UInt16 {
            data.withUnsafeBytes { raw in
                let bytes = raw.bindMemory(to: UInt8.self).span
                return UInt16(bytes[offset]) | (UInt16(bytes[offset + 1]) << 8)
            }
        }

        private static func readUInt32(_ data: Data, at offset: Int) -> UInt32 {
            data.withUnsafeBytes { raw in
                readUInt32(raw.bindMemory(to: UInt8.self).span, at: offset)
            }
        }

        @inline(__always)
        private static func readUInt32(_ bytes: Span<UInt8>, at offset: Int) -> UInt32 {
            UInt32(bytes[unchecked: offset])
                | (UInt32(bytes[unchecked: offset + 1]) << 8)
                | (UInt32(bytes[unchecked: offset + 2]) << 16)
                | (UInt32(bytes[unchecked: offset + 3]) << 24)
        }
    }

    private static let sharedTrie: CompiledTrie? = {
        guard let url = Bundle.module.url(forResource: "psl", withExtension: "bin"),
              let data = try? Data(contentsOf: url) else {
            return nil
        }
        return CompiledTrie(data: data)
    }()

    /// Supplemental multi-tenant cloud, SaaS, and tunneling suffixes not yet listed in upstream PSL
    /// so distinct tenants are never collapsed onto a shared parent domain.
    private static let supplementalMultiTenantSuffixes: Set<String> = [
        "asuscomm.com",
        "blogspot.co.uk", "blogspot.jp", "blogspot.de", "blogspot.fr",
        "blogspot.ca", "blogspot.com.au", "blogspot.com.br", "blogspot.in",
        "blogspot.it", "blogspot.nl", "blogspot.es", "blogspot.kr",
        "blogspot.tw", "blogspot.hk", "blogspot.sg",
        "trycloudflare.com",
        "ts.net",
        "devtunnels.ms",
        "app.github.dev",
        "nip.io",
        "sslip.io",
        "up.railway.app",
        "railway.app",
        "blob.core.windows.net",
        "azurecontainerapps.io",
        "cloudapp.azure.com",
        "ngrok-free.app",
        "ngrok.io",
        "ngrok.app",
        "sharepoint.com",
        "my.salesforce.com",
        "force.com",
        "zendesk.com",
        "supabase.co",
        "notion.site",
        "substack.com",
        "ghost.io",
        "wixsite.com",
        "webflow.io",
        "squarespace.com",
        "koyeb.app",
        "zeabur.app",
    ]

    /// Number of compiled Mozilla PSL rules loaded from `psl.bin` (0 if resource failed to load).
    public static var loadedRuleCount: Int {
        sharedTrie?.ruleCount ?? 0
    }

    /// Validates a compiled `psl.bin` trie image (header, size, every node's label-pool range,
    /// and every node's child range). Returns `false` if any offset is out of bounds or cyclic.
    public static func validateCompiledTrie(_ data: Data) -> Bool {
        CompiledTrie(data: data) != nil
    }

    /// Computes the public suffix label count for normalized lowercase ASCII/Punycode `labels`.
    ///
    /// Fails closed when `psl.bin` is unavailable or invalid (returning `labels.count` so distinct
    /// subdomains are never silently collapsed). By default uses standard Mozilla PSL ICANN + PRIVATE
    /// rules; pass `includeSupplementalMultiTenant: true` to opt into strict supplemental SaaS isolation.
    public static func publicSuffixLabelCount(
        for labels: [String],
        includeSupplementalMultiTenant: Bool = false
    ) -> Int {
        guard !labels.isEmpty else { return 0 }
        guard let trie = sharedTrie else {
            // Fail closed: never degrade to matched = 1 when psl.bin fails validation.
            return labels.count
        }
        return suffixLabelCount(
            for: labels,
            using: trie,
            includeSupplementalMultiTenant: includeSupplementalMultiTenant
        )
    }

    /// Evaluates `publicSuffixLabelCount` against a caller-supplied compiled `psl.bin` payload,
    /// returning `nil` (fail closed) if the payload fails load-time bounds validation.
    static func publicSuffixLabelCount(
        for labels: [String],
        trieData: Data,
        includeSupplementalMultiTenant: Bool = false
    ) -> Int? {
        guard let trie = CompiledTrie(data: trieData) else { return nil }
        guard !labels.isEmpty else { return 0 }
        return suffixLabelCount(
            for: labels,
            using: trie,
            includeSupplementalMultiTenant: includeSupplementalMultiTenant
        )
    }

    private static func suffixLabelCount(
        for labels: [String],
        using trie: CompiledTrie,
        includeSupplementalMultiTenant: Bool
    ) -> Int {
        var matched = trie.publicSuffixLabelCount(for: labels)

        if includeSupplementalMultiTenant {
            let maxCheck = min(labels.count, 4)
            if maxCheck >= 2 {
                for suffixLen in stride(from: maxCheck, through: 2, by: -1) where suffixLen > matched {
                    let candidate = labels.suffix(suffixLen).joined(separator: ".")
                    if supplementalMultiTenantSuffixes.contains(candidate) {
                        matched = suffixLen
                        break
                    }
                }
            }
        }
        return matched
    }

    // MARK: - IDNA / UTS #46 & RFC 3492 Punycode Normalization

    /// Normalizes a hostname (possibly containing fullwidth ASCII, Unicode / IDN labels, or
    /// ideographic dots) into canonical lowercase ASCII / Punycode form (`xn--...`).
    /// Returns `nil` if the total hostname exceeds 253 bytes, any label is empty or exceeds
    /// 63 bytes, or the hostname contains spaces or ASCII control characters.
    public static func toASCIIHostname(_ rawHost: String) -> String? {
        guard !rawHost.isEmpty else { return nil }

        // Map UTS #46 label separators (ideographic/fullwidth full stops) and fullwidth ASCII
        // (U+FF01...U+FF5E) to canonical ASCII before NFC normalization and case-folding.
        var mappedScalars = String.UnicodeScalarView()
        mappedScalars.reserveCapacity(rawHost.unicodeScalars.count)
        for scalar in rawHost.unicodeScalars {
            switch scalar.value {
            case 0x3002, 0xFF0E, 0xFF61:
                mappedScalars.append(UnicodeScalar(0x2E))
            case 0xFF01...0xFF5E:
                if let ascii = UnicodeScalar(scalar.value - 0xFEE0) {
                    mappedScalars.append(ascii)
                } else {
                    return nil
                }
            default:
                mappedScalars.append(scalar)
            }
        }
        var normalized = String(mappedScalars)
            .precomposedStringWithCanonicalMapping
            .lowercased()

        while normalized.hasSuffix(".") {
            normalized.removeLast()
        }
        guard !normalized.isEmpty else { return nil }

        // Fast path for pure ASCII hostnames with full DNS label and character validation.
        if normalized.utf8.allSatisfy({ $0 < 0x80 }) {
            return validateASCIIHostname(normalized) ? normalized : nil
        }

        let rawLabels = normalized.split(separator: ".", omittingEmptySubsequences: false)
        var asciiLabels: [String] = []
        asciiLabels.reserveCapacity(rawLabels.count)

        for sub in rawLabels {
            let label = String(sub)
            guard !label.isEmpty else { return nil }
            for scalar in label.unicodeScalars {
                if scalar.value <= 0x20 || scalar.value == 0x7F || CharacterSet.whitespacesAndNewlines.contains(scalar) {
                    return nil
                }
            }
            let asciiLabel: String
            if label.utf8.allSatisfy({ $0 < 0x80 }) {
                asciiLabel = label
            } else {
                guard let encoded = encodePunycode(label) else { return nil }
                asciiLabel = "xn--\(encoded)"
            }
            guard asciiLabel.utf8.count >= 1, asciiLabel.utf8.count <= 63 else { return nil }
            asciiLabels.append(asciiLabel)
        }

        let joined = asciiLabels.joined(separator: ".")
        guard joined.utf8.count <= 253 else { return nil }
        return joined
    }

    private static func validateASCIIHostname(_ host: String) -> Bool {
        let utf8 = host.utf8
        guard !utf8.isEmpty, utf8.count <= 253 else { return false }

        var currentLabelLength = 0
        for byte in utf8 {
            if byte == 0x2E { // '.'
                guard currentLabelLength >= 1, currentLabelLength <= 63 else {
                    return false
                }
                currentLabelLength = 0
            } else {
                // Reject spaces (0x20) and all ASCII control characters (0x00...0x1F, 0x7F).
                guard byte > 0x20, byte < 0x7F else {
                    return false
                }
                currentLabelLength += 1
                if currentLabelLength > 63 {
                    return false
                }
            }
        }
        return currentLabelLength >= 1 && currentLabelLength <= 63
    }

    /// RFC 3492 Punycode encoder for a single Unicode DNS label (without `xn--` prefix).
    public static func encodePunycode(_ input: String) -> String? {
        let base: UInt32 = 36
        let tmin: UInt32 = 1
        let tmax: UInt32 = 26
        let skew: UInt32 = 38
        let damp: UInt32 = 700
        let initialBias: UInt32 = 72
        let initialN: UInt32 = 128

        let scalars = Array(input.unicodeScalars.map(\.value))
        var output: [UInt8] = []
        output.reserveCapacity(scalars.count * 2)

        for scalar in scalars where scalar < 0x80 {
            output.append(UInt8(scalar))
        }

        let basicCount = UInt32(output.count)
        var handled = basicCount
        if basicCount > 0 {
            output.append(0x2D) // '-'
        }

        var n = initialN
        var delta: UInt32 = 0
        var bias = initialBias

        func encodeDigit(_ d: UInt32) -> UInt8 {
            if d < 26 {
                return UInt8(0x61 + d) // 'a'..'z'
            }
            return UInt8(0x30 + (d - 26)) // '0'..'9'
        }

        func adapt(delta initialDelta: UInt32, numPoints: UInt32, firstTime: Bool) -> UInt32 {
            var d = firstTime ? (initialDelta / damp) : (initialDelta >> 1)
            d += d / numPoints
            var k: UInt32 = 0
            while d > ((base - tmin) * tmax) / 2 {
                d /= (base - tmin)
                k += base
            }
            return k + (((base - tmin + 1) * d) / (d + skew))
        }

        while handled < UInt32(scalars.count) {
            var minScalar = UInt32.max
            for s in scalars where s >= n && s < minScalar {
                minScalar = s
            }
            guard minScalar != UInt32.max else { return nil }

            let diff = minScalar - n
            let step = handled + 1
            let (mul, overflow1) = diff.multipliedReportingOverflow(by: step)
            let (newDelta, overflow2) = delta.addingReportingOverflow(mul)
            guard !overflow1, !overflow2 else { return nil }
            delta = newDelta
            n = minScalar

            for s in scalars {
                if s < n {
                    let (inc, overflow) = delta.addingReportingOverflow(1)
                    guard !overflow else { return nil }
                    delta = inc
                } else if s == n {
                    var q = delta
                    var k = base
                    while true {
                        let t: UInt32
                        if k <= bias {
                            t = tmin
                        } else if k >= bias + tmax {
                            t = tmax
                        } else {
                            t = k - bias
                        }
                        if q < t { break }
                        let digit = t + ((q - t) % (base - t))
                        output.append(encodeDigit(digit))
                        q = (q - t) / (base - t)
                        k += base
                    }
                    output.append(encodeDigit(q))
                    bias = adapt(delta: delta, numPoints: handled + 1, firstTime: handled == basicCount)
                    delta = 0
                    handled += 1
                }
            }

            delta += 1
            n += 1
        }

        return String(decoding: output, as: UTF8.self)
    }
}
