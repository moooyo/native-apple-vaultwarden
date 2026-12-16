import Foundation
import Testing
@testable import VaultPrimitives

@Suite("DomainNormalizer and SendCryptography")
struct BlindIndexSendExportTests {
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
        #expect(DomainNormalizer.normalizeRPID("https://Passkeys.Example.com/login") == "passkeys.example.com")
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

    // MARK: - SendCryptography

    @Test("SendCryptography contentKey and passwordVerifier")
    func sendKeyAndVerifier() throws {
        let secret = Data(0..<16)
        let k1 = try SendCryptography.contentKey(secret: secret)
        let k2 = try SendCryptography.contentKey(secret: secret)
        #expect(k1 == k2)

        let v1 = try SendCryptography.passwordVerifier("send-pass", secret: secret)
        let v2 = try SendCryptography.passwordVerifier("send-pass", secret: secret)
        let v3 = try SendCryptography.passwordVerifier("other-pass", secret: secret)
        #expect(Data(base64Encoded: v1)?.count == 32)
        #expect(v1 == v2)
        #expect(v1 != v3)

        #expect(throws: CryptoError.invalidKeyLength) {
            _ = try SendCryptography.contentKey(secret: Data(count: 15))
        }
        #expect(throws: CryptoError.invalidKeyLength) {
            _ = try SendCryptography.passwordVerifier("pass", secret: Data(count: 32))
        }
    }
}
