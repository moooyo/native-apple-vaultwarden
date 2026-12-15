import Foundation
import Testing
@testable import VaultPrimitives

@Suite("Phase 3 Track 3C: UTS #46 PSL and BlindIndex Normalization")
struct Phase3ProtocolInteropAndLinearRegexTests {
    // MARK: - UTS #46 Fullwidth IDN, ASCII DNS Validation, & psl.bin Bounds Validation

    @Test("UTS #46 normalizes fullwidth ASCII and Unicode dots, and validates ASCII DNS bounds")
    func uts46AndASCIIDNSValidation() {
        // Fullwidth ASCII letters, digits, hyphens, and full stops map cleanly to canonical ASCII.
        #expect(PublicSuffixList.toASCIIHostname("Ｅｘａｍｐｌｅ．ＣＯＭ") == "example.com")
        #expect(PublicSuffixList.toASCIIHostname("ｌｏｇｉｎ。ｅｘａｍｐｌｅ－１．ｃｏｍ｡") == "login.example-1.com")
        #expect(
            BlindIndex.normalizeDomain("https://ＬＯＧＩＮ．ＥＸＡＭＰＬＥ．ＣＯＭ/signin")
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

    @Test("psl.bin load-time trie validation rejects out-of-bounds child/label offsets and cycles")
    func pslBinBoundsValidationFailsClosed() {
        func makeTrieBinary(nodes: [(lblOff: UInt32, lblLen: UInt32, flags: UInt32, firstChild: UInt32, childCount: UInt32)], pool: Data) -> Data {
            var data = Data()
            func appendU32(_ value: UInt32) {
                var le = value.littleEndian
                withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
            }
            func appendU16(_ value: UInt16) {
                var le = value.littleEndian
                withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
            }
            // 24-byte header
            appendU32(0x5350_564F) // "OVPS"
            appendU16(1)           // version
            appendU16(0)           // reserved
            appendU32(UInt32(nodes.count))
            appendU32(UInt32(pool.count))
            appendU32(1)           // ruleCount
            appendU32(0)           // reserved
            for node in nodes {
                let w0 = (node.lblOff & 0xFFFFF) | ((node.lblLen & 0x3F) << 20) | ((node.flags & 0x3) << 26)
                let w1 = (node.firstChild & 0x3FFFF) | ((node.childCount & 0x3FFF) << 18)
                appendU32(w0)
                appendU32(w1)
            }
            data.append(pool)
            return data
        }

        // Valid minimal trie: root -> "com" (rule).
        let valid = makeTrieBinary(
            nodes: [
                (lblOff: 0, lblLen: 0, flags: 0, firstChild: 1, childCount: 1),
                (lblOff: 0, lblLen: 3, flags: 1, firstChild: 0, childCount: 0),
            ],
            pool: Data("com".utf8)
        )
        #expect(PublicSuffixList.validateCompiledTrie(valid) == true)
        #expect(PublicSuffixList.publicSuffixLabelCount(for: ["example", "com"], trieData: valid) == 1)

        // OOB child range: firstChild + childCount > nodeCount.
        let oobChild = makeTrieBinary(
            nodes: [
                (lblOff: 0, lblLen: 0, flags: 0, firstChild: 1, childCount: 5),
                (lblOff: 0, lblLen: 3, flags: 1, firstChild: 0, childCount: 0),
            ],
            pool: Data("com".utf8)
        )
        #expect(PublicSuffixList.validateCompiledTrie(oobChild) == false)
        #expect(PublicSuffixList.publicSuffixLabelCount(for: ["example", "com"], trieData: oobChild) == nil)

        // OOB label pool range: lblOff + lblLen > poolLength.
        let oobLabel = makeTrieBinary(
            nodes: [
                (lblOff: 0, lblLen: 0, flags: 0, firstChild: 1, childCount: 1),
                (lblOff: 2, lblLen: 5, flags: 1, firstChild: 0, childCount: 0),
            ],
            pool: Data("com".utf8)
        )
        #expect(PublicSuffixList.validateCompiledTrie(oobLabel) == false)
        #expect(PublicSuffixList.publicSuffixLabelCount(for: ["example", "com"], trieData: oobLabel) == nil)

        // Cyclic child pointer: firstChild <= nodeIndex.
        let cyclic = makeTrieBinary(
            nodes: [
                (lblOff: 0, lblLen: 0, flags: 0, firstChild: 0, childCount: 1),
            ],
            pool: Data()
        )
        #expect(PublicSuffixList.validateCompiledTrie(cyclic) == false)
    }

    @Test("Decoupled supplemental multi-tenant suffixes, bare colons in path, app schemes, and IPv6 canonicalization")
    func blindIndexProtocolParity() {
        // First-party SaaS subdomains share registrable domain under default Mozilla PSL,
        // while strict multi-tenant isolation is available via opt-in.
        let sqLogin = BlindIndex.normalizeDomain("https://login.squarespace.com")
        let sqAccount = BlindIndex.normalizeDomain("https://account.squarespace.com")
        #expect(sqLogin?.registrableDomain == "squarespace.com")
        #expect(sqAccount?.registrableDomain == "squarespace.com")
        #expect(
            BlindIndex.normalizeDomain("https://login.squarespace.com", includeSupplementalMultiTenant: true)?.registrableDomain
                == "login.squarespace.com"
        )

        // Bare URI with colon in path or `://` in query extracts host cleanly.
        #expect(
            BlindIndex.normalizeDomain("en.wikipedia.org/wiki/Special:UserLogin")
                == NormalizedDomain(host: "en.wikipedia.org", registrableDomain: "wikipedia.org")
        )
        #expect(
            BlindIndex.normalizeDomain("example.com/go?redirect=https://other.example.org")
                == NormalizedDomain(host: "example.com", registrableDomain: "example.com")
        )

        // Mobile app schemes (`iosapp://`, `androidapp://`) extract normalized bundle/package identifiers.
        #expect(
            BlindIndex.normalizeURI("iosapp://com.MyBank.App")
                == NormalizedDomain(host: "com.mybank.app", registrableDomain: "com.mybank.app")
        )
        #expect(
            BlindIndex.normalizeURI("androidapp://com.google.android.gm/inbox")
                == NormalizedDomain(host: "com.google.android.gm", registrableDomain: "com.google.android.gm")
        )
        #expect(
            BlindIndex.normalizeDomain("iosapp://com.apple.mobilemail", includeAppSchemes: true)
                == NormalizedDomain(host: "com.apple.mobilemail", registrableDomain: "com.apple.mobilemail")
        )

        // POSIX inet_pton + inet_ntop canonicalization makes expanded & compressed IPv6 identical.
        let expandedLoopback = BlindIndex.normalizeDomain("http://[0:0:0:0:0:0:0:1]:8080/admin")
        let compactLoopback = BlindIndex.normalizeDomain("http://[::1]:8080/admin")
        #expect(expandedLoopback == NormalizedDomain(host: "::1", registrableDomain: "::1"))
        #expect(expandedLoopback == compactLoopback)

        let expandedV6 = BlindIndex.normalizeDomain("https://[2001:0DB8:0000:0000:0000:0000:0000:0001]/")
        let compactV6 = BlindIndex.normalizeDomain("https://[2001:db8::1]/")
        #expect(expandedV6 == NormalizedDomain(host: "2001:db8::1", registrableDomain: "2001:db8::1"))
        #expect(expandedV6 == compactV6)

        // Bracketed non-IP hostnames must never be accepted.
        #expect(BlindIndex.normalizeDomain("http://[not-an-ip]/") == nil)
    }
}
