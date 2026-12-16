import Foundation

/// Compact public suffix table covering common multi-part ccTLDs and multi-tenant
/// hosting/homelab domains, paired with UTS #46 / RFC 3492 IDNA Punycode normalization.
public enum PublicSuffixList {
    /// Common 2- and 3-label public suffixes for personal web & homelab AutoFill matching.
    private static let multiLabelSuffixes: Set<String> = [
        // Common multi-part ccTLDs
        "ac.jp", "ac.uk", "co.id", "co.il", "co.in", "co.jp", "co.kr", "co.nz", "co.th", "co.uk", "co.za",
        "com.ar", "com.au", "com.br", "com.cn", "com.co", "com.eg", "com.es", "com.hk", "com.mx", "com.my",
        "com.ng", "com.pe", "com.ph", "com.pk", "com.pl", "com.ru", "com.sa", "com.sg", "com.tr", "com.tw",
        "com.ua", "com.vn",
        "edu.au", "edu.cn", "edu.hk", "edu.sg", "edu.tw",
        "go.jp", "gov.au", "gov.br", "gov.cn", "gov.hk", "gov.in", "gov.sg", "gov.tw", "gov.uk",
        "me.uk", "ne.jp", "net.au", "net.br", "net.cn", "net.hk", "net.in", "net.nz", "net.sg", "net.tw", "net.uk",
        "or.jp", "org.au", "org.br", "org.cn", "org.hk", "org.in", "org.nz", "org.sg", "org.tw", "org.uk",
        // Common multi-tenant PaaS, cloud, developer tunnel & homelab/DDNS suffixes
        "asuscomm.com",
        "azurecontainerapps.io",
        "azurewebsites.net",
        "blob.core.windows.net",
        "blogspot.co.uk",
        "blogspot.com",
        "cloudfront.net",
        "ddns.net",
        "devtunnels.ms",
        "duckdns.org",
        "firebaseapp.com",
        "fly.dev",
        "github.io",
        "gitlab.io",
        "herokuapp.com",
        "koyeb.app",
        "myqnapcloud.com",
        "netlify.app",
        "nip.io",
        "onrender.com",
        "pages.dev",
        "run.app",
        "s3.amazonaws.com",
        "sslip.io",
        "synology.me",
        "trycloudflare.com",
        "ts.net",
        "up.railway.app",
        "vercel.app",
        "web.app",
        "workers.dev",
    ]

    /// Returns the public-suffix label count for lowercase ASCII/Punycode `labels` (left-to-right).
    public static func publicSuffixLabelCount(for labels: [String]) -> Int {
        guard !labels.isEmpty else { return 0 }
        let maxLen = min(labels.count, 4)
        if maxLen >= 2 {
            for len in stride(from: maxLen, through: 2, by: -1) {
                let candidate = labels.suffix(len).joined(separator: ".")
                if multiLabelSuffixes.contains(candidate) {
                    return len
                }
            }
        }
        return 1
    }

    // MARK: - IDNA / UTS #46 & RFC 3492 Punycode Normalization

    /// Normalizes a hostname (possibly containing fullwidth ASCII, Unicode / IDN labels, or
    /// ideographic dots) into canonical lowercase ASCII / Punycode form (`xn--...`).
    /// Returns `nil` if the total hostname exceeds 253 bytes, any label is empty or exceeds
    /// 63 bytes, or the hostname contains spaces or ASCII control characters.
    public static func toASCIIHostname(_ rawHost: String) -> String? {
        guard !rawHost.isEmpty else { return nil }

        var mappedScalars = String.UnicodeScalarView()
        mappedScalars.reserveCapacity(rawHost.unicodeScalars.count)
        for scalar in rawHost.unicodeScalars {
            switch scalar.value {
            case 0x3002, 0xFF0E, 0xFF61:
                mappedScalars.append(UnicodeScalar(0x2E))
            case 0xFF01...0xFF5E:
                guard let ascii = UnicodeScalar(scalar.value - 0xFEE0) else { return nil }
                mappedScalars.append(ascii)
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
            d < 26 ? UInt8(0x61 + d) : UInt8(0x30 + (d - 26))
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
