import Foundation
import Testing
@testable import VaultPrimitives

@Suite("Phase 3 Track 3C: UTS #46 PSL and DomainNormalizer Normalization")
struct Phase3ProtocolInteropAndLinearRegexTests {
    // MARK: - UTS #46 Fullwidth IDN, ASCII DNS Validation, & psl.bin Bounds Validation

    @Test("UTS #46 normalizes fullwidth ASCII and Unicode dots, and validates ASCII DNS bounds")
    func uts46AndASCIIDNSValidation() {
        // Fullwidth ASCII letters, digits, hyphens, and full stops map cleanly to canonical ASCII.
        #expect(PublicSuffixList.toASCIIHostname("Ｅｘａｍｐｌｅ．ＣＯＭ") == "example.com")
        #expect(PublicSuffixList.toASCIIHostname("ｌｏｇｉｎ。ｅｘａｍｐｌｅ－１．ｃｏｍ｡") == "login.example-1.com")
        #expect(
            DomainNormalizer.normalizeDomain("https://ＬＯＧＩＮ．ＥＸＡＭＰＬＥ．ＣＯＭ/signin")
                == NormalizedDomain(host: "login.example.com", registrableDomain: "example.com")
        )

        // ASCII fast-path DNS validation rejects empty labels, spaces, control characters, and overlong labels/hosts.
        #expect(PublicSuffixList.toASCIIHostname("a..b.com") == nil)
        #expect(PublicSuffixList.toASCIIHostname(".leading.com") == nil)
        #expect(PublicSuffixList.toASCIIHostname("has space.com") == nil)
        #expect(PublicSuffixList.toASCIIHostname("ctrl\u{0007}.com") == nil)
        #expect(PublicSuffixList.toASCIIHostname("del\u{007F}.com") == nil)

        let maxLabel = String(repeating: "a", count: 63)
        let tooLongLabel = String(repeating: "a", count: 64)
        #expect(PublicSuffixList.toASCIIHostname("\(maxLabel).com") == "\(maxLabel).com")
        #expect(PublicSuffixList.toASCIIHostname("\(tooLongLabel).com") == nil)

        // Total hostname > 253 bytes rejected (4 * 63 + 3 dots = 255 bytes).
        let overlongHost = [maxLabel, maxLabel, maxLabel, maxLabel].joined(separator: ".")
        #expect(overlongHost.utf8.count == 255)
        #expect(PublicSuffixList.toASCIIHostname(overlongHost) == nil)
    }

    @Test("Standard compact PSL SaaS behavior, bare colons in path, app schemes, and IPv6 canonicalization")
    func blindIndexProtocolParity() {
        // First-party SaaS subdomains share registrable domain under standard Mozilla PSL.
        let sqLogin = DomainNormalizer.normalizeDomain("https://login.squarespace.com")
        let sqAccount = DomainNormalizer.normalizeDomain("https://account.squarespace.com")
        #expect(sqLogin?.registrableDomain == "squarespace.com")
        #expect(sqAccount?.registrableDomain == "squarespace.com")

        // Bare URI with colon in path or `://` in query extracts host cleanly.
        #expect(
            DomainNormalizer.normalizeDomain("en.wikipedia.org/wiki/Special:UserLogin")
                == NormalizedDomain(host: "en.wikipedia.org", registrableDomain: "wikipedia.org")
        )
        #expect(
            DomainNormalizer.normalizeDomain("example.com/go?redirect=https://other.example.org")
                == NormalizedDomain(host: "example.com", registrableDomain: "example.com")
        )

        // Mobile app schemes (`iosapp://`, `androidapp://`) extract normalized bundle/package identifiers.
        #expect(
            DomainNormalizer.normalizeURI("iosapp://com.MyBank.App")
                == NormalizedDomain(host: "com.mybank.app", registrableDomain: "com.mybank.app")
        )
        #expect(
            DomainNormalizer.normalizeURI("androidapp://com.google.android.gm/inbox")
                == NormalizedDomain(host: "com.google.android.gm", registrableDomain: "com.google.android.gm")
        )
        #expect(
            DomainNormalizer.normalizeDomain("iosapp://com.apple.mobilemail", includeAppSchemes: true)
                == NormalizedDomain(host: "com.apple.mobilemail", registrableDomain: "com.apple.mobilemail")
        )

        // POSIX inet_pton + inet_ntop canonicalization makes expanded & compressed IPv6 identical.
        let expandedLoopback = DomainNormalizer.normalizeDomain("http://[0:0:0:0:0:0:0:1]:8080/admin")
        let compactLoopback = DomainNormalizer.normalizeDomain("http://[::1]:8080/admin")
        #expect(expandedLoopback == NormalizedDomain(host: "::1", registrableDomain: "::1"))
        #expect(expandedLoopback == compactLoopback)

        let expandedV6 = DomainNormalizer.normalizeDomain("https://[2001:0DB8:0000:0000:0000:0000:0000:0001]/")
        let compactV6 = DomainNormalizer.normalizeDomain("https://[2001:db8::1]/")
        #expect(expandedV6 == NormalizedDomain(host: "2001:db8::1", registrableDomain: "2001:db8::1"))
        #expect(expandedV6 == compactV6)

        // Bracketed non-IP hostnames must never be accepted.
        #expect(DomainNormalizer.normalizeDomain("http://[not-an-ip]/") == nil)
    }
}
