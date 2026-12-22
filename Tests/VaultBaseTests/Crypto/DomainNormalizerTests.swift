import Foundation
import Testing
@testable import VaultBase

@Suite("DomainNormalizer")
struct DomainNormalizerTests {
    // MARK: - DomainNormalizer

    @Test("Domain and RP ID normalization")
    func domainAndRPIDNormalization() {
        #expect(
            DomainNormalizer.normalizeDomain("https://Login.Accounts.Example.COM:8443/signin?next=/")
                == NormalizedDomain(host: "login.accounts.example.com", registrableDomain: "example.com")
        )
        #expect(
            DomainNormalizer.normalizeDomain("https://app.service.co.uk/path")
                == NormalizedDomain(host: "app.service.co.uk", registrableDomain: "service.co.uk")
        )
        #expect(
            DomainNormalizer.normalizeDomain("my-site.github.io.")
                == NormalizedDomain(host: "my-site.github.io", registrableDomain: "my-site.github.io")
        )
        #expect(
            DomainNormalizer.normalizeDomain("sub.my-site.github.io")
                == NormalizedDomain(host: "sub.my-site.github.io", registrableDomain: "my-site.github.io")
        )
        #expect(
            DomainNormalizer.normalizeDomain("bucket.s3.amazonaws.com")
                == NormalizedDomain(host: "bucket.s3.amazonaws.com", registrableDomain: "bucket.s3.amazonaws.com")
        )
        #expect(
            DomainNormalizer.normalizeDomain("https://s3.amazonaws.com")
                == NormalizedDomain(host: "s3.amazonaws.com", registrableDomain: "s3.amazonaws.com")
        )
        #expect(
            DomainNormalizer.normalizeDomain("https://tenant-a.firebaseapp.com/login")
                == NormalizedDomain(host: "tenant-a.firebaseapp.com", registrableDomain: "tenant-a.firebaseapp.com")
        )
        #expect(
            DomainNormalizer.normalizeDomain("localhost:8080")
                == NormalizedDomain(host: "localhost", registrableDomain: "localhost")
        )
        #expect(
            DomainNormalizer.normalizeDomain("http://192.168.1.10:8000/admin")
                == NormalizedDomain(host: "192.168.1.10", registrableDomain: "192.168.1.10")
        )
        #expect(
            DomainNormalizer.normalizeDomain("http://[::1]:8080/")
                == NormalizedDomain(host: "::1", registrableDomain: "::1")
        )
        #expect(DomainNormalizer.normalizeDomain("") == nil)
        #expect(DomainNormalizer.normalizeDomain("mailto:user@example.com") == nil)
        #expect(DomainNormalizer.normalizeDomain("androidapp://com.google.android.gm") == nil)
        #expect(DomainNormalizer.normalizeDomain("iosapp://com.mybank.app") == nil)
        #expect(DomainNormalizer.normalizeDomain("ssh://git.example.com") == nil)

        // RP ID normalization
        #expect(DomainNormalizer.normalizeRPID("  Accounts.Example.COM. ") == "accounts.example.com")
        #expect(DomainNormalizer.normalizeRPID("https://Passkeys.Example.com") == "passkeys.example.com")
        #expect(DomainNormalizer.normalizeRPID("https://Passkeys.Example.com/") == "passkeys.example.com")
        #expect(DomainNormalizer.normalizeRPID("https://Passkeys.Example.com/login") == nil)
        #expect(DomainNormalizer.normalizeRPID("example.com:443") == nil)
        #expect(DomainNormalizer.normalizeRPID("example.com/path") == nil)
        #expect(DomainNormalizer.normalizeRPID("192.168.1.1") == nil)
        #expect(DomainNormalizer.normalizeRPID("-bad.example.com") == nil)
        #expect(DomainNormalizer.normalizeRPID("") == nil)
    }

    @Test("Multi-tenant PSL isolation and non-canonical IPv4 rejection")
    func multiTenantPSLIsolationAndIPv4Rejection() {
        // Multi-tenant PaaS / Cloud / Tunneling isolation
        let victimRun = DomainNormalizer.normalizeDomain("https://victim.run.app/login")
        let evilRun = DomainNormalizer.normalizeDomain("https://evil.run.app/login")
        #expect(victimRun?.registrableDomain == "victim.run.app")
        #expect(evilRun?.registrableDomain == "evil.run.app")
        #expect(victimRun?.registrableDomain != evilRun?.registrableDomain)

        #expect(
            DomainNormalizer.normalizeDomain("https://tenant-a.up.railway.app")?.registrableDomain
                == "tenant-a.up.railway.app"
        )
        #expect(
            DomainNormalizer.normalizeDomain("https://acct-a.blob.core.windows.net/container")?.registrableDomain
                == "acct-a.blob.core.windows.net"
        )
        #expect(
            DomainNormalizer.normalizeDomain("https://demo.trycloudflare.com")?.registrableDomain
                == "demo.trycloudflare.com"
        )
        #expect(
            DomainNormalizer.normalizeDomain("https://site.blogspot.co.uk")?.registrableDomain
                == "site.blogspot.co.uk"
        )

        // Expanded ccTLD isolation (e.g. .com.pk)
        let bankPK = DomainNormalizer.normalizeDomain("https://portal.bank.com.pk")
        let evilPK = DomainNormalizer.normalizeDomain("https://portal.evil.com.pk")
        #expect(bankPK?.registrableDomain == "bank.com.pk")
        #expect(evilPK?.registrableDomain == "evil.com.pk")
        #expect(bankPK?.registrableDomain != evilPK?.registrableDomain)

        // Octal, hex, and integer IPv4 literals must be recognized as IP addresses.
        for ipLiteral in ["0177.0.0.1", "0x7f000001", "2130706433"] {
            #expect(DomainNormalizer.isIPAddress(ipLiteral) == true)
            #expect(DomainNormalizer.normalizeRPID(ipLiteral) == nil)
        }
        // Octal IPv4 canonicalizes to dotted-decimal 127.0.0.1 and never collapses to a bogus domain like "0.1".
        #expect(
            DomainNormalizer.normalizeDomain("http://0177.0.0.1/login")
                == NormalizedDomain(host: "127.0.0.1", registrableDomain: "127.0.0.1")
        )
        #expect(DomainNormalizer.isIPAddress("example.com") == false)
    }

    @Test("Compact PSL supports self-hosted DDNS, developer tunnels, and IDNA Punycode")
    func compactPSLAndIDNANormalization() {
        // Self-hosted NAS / DDNS / developer tunnels isolate distinct tenants.
        let nasA = DomainNormalizer.normalizeDomain("https://alice.synology.me:5001")
        let nasB = DomainNormalizer.normalizeDomain("https://bob.synology.me:5001")
        #expect(nasA?.registrableDomain == "alice.synology.me")
        #expect(nasB?.registrableDomain == "bob.synology.me")
        #expect(nasA?.registrableDomain != nasB?.registrableDomain)

        #expect(DomainNormalizer.normalizeDomain("https://nas.myqnapcloud.com")?.registrableDomain == "nas.myqnapcloud.com")
        #expect(DomainNormalizer.normalizeDomain("https://router.asuscomm.com")?.registrableDomain == "router.asuscomm.com")
        #expect(DomainNormalizer.normalizeDomain("https://vault.tail1234.ts.net")?.registrableDomain == "tail1234.ts.net")
        #expect(DomainNormalizer.normalizeDomain("https://demo.devtunnels.ms")?.registrableDomain == "demo.devtunnels.ms")
        #expect(DomainNormalizer.normalizeDomain("https://app.1-2-3-4.nip.io")?.registrableDomain == "1-2-3-4.nip.io")

        // Full Mozilla PSL multi-tenant, wildcard (*), and exception (!) rules.
        #expect(DomainNormalizer.normalizeDomain("https://a.ngrok-free.app")?.registrableDomain == "a.ngrok-free.app")
        #expect(DomainNormalizer.normalizeDomain("https://b.ngrok-free.app")?.registrableDomain == "b.ngrok-free.app")
        #expect(DomainNormalizer.normalizeDomain("https://pub-123.r2.dev")?.registrableDomain == "pub-123.r2.dev")
        #expect(DomainNormalizer.normalizeDomain("https://demo.hf.space")?.registrableDomain == "demo.hf.space")
        #expect(DomainNormalizer.normalizeDomain("https://sub.foo.ck")?.registrableDomain == "sub.foo.ck") // *.ck wildcard
        #expect(DomainNormalizer.normalizeDomain("https://sub.www.ck")?.registrableDomain == "www.ck")     // !www.ck exception

        // ICU UTS #46 IDNA: non-transitional ß and ignored soft hyphen U+00AD.
        #expect(PublicSuffixList.toASCIIHostname("faß.de") == "xn--fa-hia.de")
        #expect(PublicSuffixList.toASCIIHostname("ex\u{00AD}ample.com") == "example.com")

        // IDNA / RFC 3492 Punycode equivalence (Unicode and ASCII produce identical normalized host & eTLD+1).
        let idnURL = DomainNormalizer.normalizeDomain("https://login.münchen.de/signin")
        let asciiURL = DomainNormalizer.normalizeDomain("https://login.xn--mnchen-3ya.de/signin")
        #expect(idnURL == NormalizedDomain(host: "login.xn--mnchen-3ya.de", registrableDomain: "xn--mnchen-3ya.de"))
        #expect(idnURL == asciiURL)

        // Ideographic full-stop separator and Unicode RP IDs normalize to Punycode.
        #expect(DomainNormalizer.normalizeDomain("例え。jp") == NormalizedDomain(host: "xn--r8jz45g.jp", registrableDomain: "xn--r8jz45g.jp"))
        #expect(DomainNormalizer.normalizeRPID("MÜnchen.de") == "xn--mnchen-3ya.de")
    }

    @Test("Hardening: backslash authority, trailing-dot/fullwidth IP bypass, RP ID URL restrictions, non-hierarchical URIs, multi-dot, IPv4 bounds, and PSL-free extractHost")
    func domainNormalizerHardening() {
        // Backslash authority confusion (WHATWG vs RFC 3986) must be rejected.
        #expect(DomainNormalizer.normalizeDomain("https://evil.com\\@victim.com") == nil)
        #expect(DomainNormalizer.normalizeDomain("http://evil.com\\path") == nil)
        #expect(DomainNormalizer.normalizeDomain("evil.com\\path") == nil)
        #expect(DomainNormalizer.normalizeRPID("https://evil.com\\@victim.com") == nil)

        // Trailing-dot and fullwidth IP literals must still be detected as IP addresses.
        #expect(DomainNormalizer.normalizeDomain("127.0.0.1.") == NormalizedDomain(host: "127.0.0.1", registrableDomain: "127.0.0.1"))
        #expect(DomainNormalizer.normalizeRPID("127.0.0.1.") == nil)
        #expect(DomainNormalizer.normalizeRPID("https://127.0.0.1.") == nil)
        #expect(DomainNormalizer.normalizeDomain("１２７．０．０．１") == NormalizedDomain(host: "127.0.0.1", registrableDomain: "127.0.0.1"))
        #expect(DomainNormalizer.normalizeRPID("１２７．０．０．１") == nil)

        // normalizeRPID rejects userinfo, ports, queries, fragments, non-trivial paths, and non-HTTP schemes.
        #expect(DomainNormalizer.normalizeRPID("https://user@example.com") == nil)
        #expect(DomainNormalizer.normalizeRPID("https://user:pass@example.com") == nil)
        #expect(DomainNormalizer.normalizeRPID("https://example.com:443") == nil)
        #expect(DomainNormalizer.normalizeRPID("https://example.com:") == nil)
        #expect(DomainNormalizer.normalizeRPID("https://example.com?a=1") == nil)
        #expect(DomainNormalizer.normalizeRPID("https://example.com#frag") == nil)
        #expect(DomainNormalizer.normalizeRPID("https://example.com/login") == nil)
        #expect(DomainNormalizer.normalizeRPID("ftp://example.com") == nil)
        #expect(DomainNormalizer.normalizeRPID("example.com://foo") == nil)
        #expect(DomainNormalizer.normalizeRPID("HTTP://Example.COM/") == "example.com")

        // Non-hierarchical numeric URIs must be rejected; underscore bare hosts with valid ports allowed.
        #expect(DomainNormalizer.normalizeDomain("tel:1234567890") == nil)
        #expect(DomainNormalizer.normalizeDomain("tel:1234") == nil)
        #expect(DomainNormalizer.normalizeDomain("sms:12345") == nil)
        #expect(DomainNormalizer.normalizeDomain("urn:12345") == nil)
        #expect(DomainNormalizer.normalizeDomain("data:12345") == nil)
        #expect(DomainNormalizer.normalizeDomain("example.com:0") == nil)
        #expect(DomainNormalizer.normalizeDomain("example.com:65536") == nil)
        #expect(DomainNormalizer.normalizeDomain("my_host.local:8080") == NormalizedDomain(host: "my_host.local", registrableDomain: "my_host.local"))

        // Multiple trailing dots must be rejected.
        #expect(DomainNormalizer.normalizeDomain("example.com..") == nil)
        #expect(DomainNormalizer.normalizeURI("iosapp://com.example.app...") == nil)
        #expect(DomainNormalizer.normalizeURI("iosapp://com.example.app.") == NormalizedDomain(host: "com.example.app", registrableDomain: "com.example.app"))

        // IPv4 invalid octal (`08.0.0.1`) and >32-bit integers (`4294967296`, `0x17f000001`) must be rejected
        // by canonicalizeIPAddress AND by normalizeRPID / normalizeDomain / extractHost (WHATWG URL §3.5 "ends in a number").
        #expect(DomainNormalizer.canonicalizeIPAddress("08.0.0.1") == nil)
        #expect(DomainNormalizer.canonicalizeIPAddress("4294967296") == nil)
        #expect(DomainNormalizer.canonicalizeIPAddress("0x17f000001") == nil)
        #expect(DomainNormalizer.canonicalizeIPAddress("127.0.0.256") == nil)
        #expect(DomainNormalizer.canonicalizeIPAddress("0x7f000001") == "127.0.0.1")
        #expect(DomainNormalizer.canonicalizeIPAddress("fe80::1%EN0") == "fe80::1%en0")
        #expect(DomainNormalizer.canonicalizeIPAddress("fe80::1%") == nil)
        #expect(DomainNormalizer.canonicalizeIPAddress("fe80::1%bad/zone") == nil)

        #expect(DomainNormalizer.normalizeRPID("4294967296") == nil)
        #expect(DomainNormalizer.normalizeRPID("0x17f000001") == nil)
        #expect(DomainNormalizer.normalizeRPID("08.0.0.1") == nil)
        #expect(DomainNormalizer.normalizeRPID("127.0.0.256") == nil)
        #expect(DomainNormalizer.normalizeRPID("https://08.0.0.1") == nil)
        #expect(DomainNormalizer.normalizeRPID("https://4294967296") == nil)
        #expect(DomainNormalizer.normalizeRPID("example.0x1") == nil)
        #expect(DomainNormalizer.normalizeRPID("example.123") == nil)
        #expect(DomainNormalizer.normalizeDomain("https://08.0.0.1") == nil)
        #expect(DomainNormalizer.normalizeDomain("https://4294967296") == nil)
        #expect(DomainNormalizer.normalizeDomain("https://0x17f000001") == nil)
        #expect(DomainNormalizer.normalizeDomain("https://127.0.0.256") == nil)
        #expect(DomainNormalizer.extractHost("https://08.0.0.1") == nil)
        // Numeric / hex non-terminal labels remain valid DNS hostnames and RP IDs.
        #expect(DomainNormalizer.normalizeRPID("123.example.com") == "123.example.com")
        #expect(DomainNormalizer.normalizeRPID("0xdeadbeef.example.com") == "0xdeadbeef.example.com")

        // extractHost extracts normalized host, canonical IPs, and optional app IDs cleanly.
        #expect(DomainNormalizer.extractHost("https://Login.GitHub.COM:443/signin") == "login.github.com")
        #expect(DomainNormalizer.extractHost("iosapp://com.example.app") == nil)
        #expect(DomainNormalizer.extractHost("iosapp://com.example.app", includeAppSchemes: true) == "com.example.app")
        #expect(DomainNormalizer.extractHost("https://127.0.0.1./") == "127.0.0.1")
        #expect(DomainNormalizer.extractHost("https://evil.com\\@bank.com") == nil)
    }
}
