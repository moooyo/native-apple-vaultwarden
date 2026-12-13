import CommonCrypto
import CryptoKit
import Foundation
import Testing
@testable import VaultPrimitives

@Suite("Phase 3 Track 3C: CipherEnvelope, UTS #46 PSL, BlindIndex, and LinearRegex")
struct Phase3ProtocolInteropAndLinearRegexTests {
    // MARK: - Independent Legacy Encryption Vector Helpers

    private static func aesCBCEncrypt(plaintext: Data, key: Data, iv: Data) throws -> Data {
        var out = Data(count: plaintext.count + kCCBlockSizeAES128)
        let outCapacity = out.count
        var moved = 0
        let status = out.withUnsafeMutableBytes { outPtr in
            plaintext.withUnsafeBytes { ptPtr in
                key.withUnsafeBytes { keyPtr in
                    iv.withUnsafeBytes { ivPtr in
                        CCCrypt(
                            CCOperation(kCCEncrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionPKCS7Padding),
                            keyPtr.baseAddress, key.count,
                            ivPtr.baseAddress,
                            ptPtr.baseAddress, plaintext.count,
                            outPtr.baseAddress, outCapacity,
                            &moved
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess else {
            throw CryptoError.encryptionFailed
        }
        out.removeSubrange(moved..<outCapacity)
        return out
    }

    private static func makeType0EncString(plaintext: Data, key32: Data) throws -> EncString {
        let iv = try SecureRandom.bytes(16)
        let ciphertext = try aesCBCEncrypt(plaintext: plaintext, key: key32, iv: iv)
        return EncString(type: .aesCbc256_B64, iv: iv, ciphertext: ciphertext, mac: nil)
    }

    private static func makeType1EncString(plaintext: Data, key32: Data) throws -> EncString {
        let iv = try SecureRandom.bytes(16)
        let encKey16 = Data(key32.prefix(16))
        let macKey16 = Data(key32.suffix(16))
        let ciphertext = try aesCBCEncrypt(plaintext: plaintext, key: encKey16, iv: iv)
        var hmac = HMAC<SHA256>(key: SymmetricKey(data: macKey16))
        hmac.update(data: iv)
        hmac.update(data: ciphertext)
        let mac = Data(hmac.finalize())
        return EncString(type: .aesCbc128_HmacSha256_B64, iv: iv, ciphertext: ciphertext, mac: mac)
    }

    // MARK: - CipherEnvelope 0...7

    @Test("CipherEnvelope decrypts legacy Type 0, Type 1, Type 2, and rejects Type 7 COSE Encrypt0 cleanly")
    func cipherEnvelopeSymmetricGenerations() throws {
        let legacyKey32 = try SecureRandom.bytes(32)
        let macKey32 = try SecureRandom.bytes(32)
        let combined64 = try SymmetricCryptoKey(encKey: legacyKey32, macKey: macKey32)
        defer { combined64.erase() }

        let plaintext = Data("Bitwarden legacy & modern envelope payload!".utf8)

        // Type 0: AES-256-CBC without HMAC (both 32-byte raw key and 64-byte SymmetricCryptoKey).
        let type0 = try Self.makeType0EncString(plaintext: plaintext, key32: legacyKey32)
        let parsedType0 = try EncString(parsing: type0.stringValue)
        #expect(try CipherEnvelope.decrypt(parsedType0, usingRawKey: legacyKey32) == plaintext)
        #expect(try CipherEnvelope.decrypt(parsedType0, using: combined64) == plaintext)
        #expect(try CipherEnvelope.decryptString(parsedType0, using: combined64) == String(decoding: plaintext, as: UTF8.self))

        // Type 1: AES-128-CBC + HMAC-SHA256 (16B enc + 16B mac from 32-byte key).
        let type1 = try Self.makeType1EncString(plaintext: plaintext, key32: legacyKey32)
        let parsedType1 = try EncString(parsing: type1.stringValue)
        #expect(try CipherEnvelope.decrypt(parsedType1, usingRawKey: legacyKey32) == plaintext)
        #expect(try CipherEnvelope.decrypt(parsedType1, using: combined64) == plaintext)

        // Tampered Type 1 MAC fails constant-time verification with macMismatch.
        var badMAC = try #require(type1.mac)
        badMAC[0] ^= 0xFF
        let tamperedType1 = EncString(type: .aesCbc128_HmacSha256_B64, iv: type1.iv, ciphertext: type1.ciphertext, mac: badMAC)
        #expect(throws: CryptoError.macMismatch) {
            _ = try CipherEnvelope.decrypt(tamperedType1, usingRawKey: legacyKey32)
        }

        // Type 2: Standard AES-256-CBC + HMAC-SHA256.
        let type2 = try SymmetricCrypto.encrypt(plaintext, using: combined64)
        #expect(try CipherEnvelope.decrypt(type2, using: combined64) == plaintext)
        #expect(throws: CryptoError.invalidKeyLength) {
            _ = try CipherEnvelope.decrypt(type2, usingRawKey: legacyKey32)
        }

        // Type 7: COSE_Encrypt0 encrypts/decrypts via CipherEnvelope, and rejects unknown COSE algorithms.
        let type7 = try COSEEncrypt0.encrypt(plaintext, using: combined64, algorithm: .a256GCM)
        let parsedType7 = try EncString(parsing: type7.stringValue)
        #expect(parsedType7.type == .coseEncrypt0_B64)
        #expect(CipherEnvelope(type: .coseEncrypt0_B64) == .coseEncrypt0)
        #expect(try CipherEnvelope.decrypt(parsedType7, using: combined64) == plaintext)

        // Unknown COSE algorithm ID (-999) throws unsupportedEncStringType(7).
        let unknownAlgProtected = CBOR.map([.int(1): .int(-999)]).encoded()
        let unknownAlgEnvelope = CBOR.tagged(16, .array([
            .bytes(unknownAlgProtected),
            .map([.int(5): .bytes(Data(repeating: 0x01, count: 12))]),
            .bytes(Data(repeating: 0x02, count: 24)),
        ])).encoded()
        let badAlgType7 = EncString(type: .coseEncrypt0_B64, iv: nil, ciphertext: unknownAlgEnvelope, mac: nil)
        #expect(throws: CryptoError.unsupportedEncStringType(7)) {
            _ = try CipherEnvelope.decrypt(badAlgType7, using: combined64)
        }
    }

    @Test("CipherEnvelope unwraps RSA Types 3, 4, 5, and 6 with optional HMAC verification")
    func cipherEnvelopeRSAGenerations() throws {
        let keyPair = try RSACrypto.generateKeyPair()
        let orgKeyBytes = try SecureRandom.bytes(64)
        let macKey = try SecureRandom.bytes(32)

        // Type 3 & 4 (RSA-OAEP without HMAC)
        let type3 = try RSACrypto.encrypt(orgKeyBytes, publicKeySPKI: keyPair.publicKeySPKI, type: .rsa2048_OaepSha256_B64)
        let type4 = try RSACrypto.encrypt(orgKeyBytes, publicKeySPKI: keyPair.publicKeySPKI, type: .rsa2048_OaepSha1_B64)
        #expect(try CipherEnvelope.decryptRSA(type3, privateKeyPKCS8: keyPair.privateKeyPKCS8) == orgKeyBytes)
        #expect(try CipherEnvelope.decryptRSA(type4, privateKeyPKCS8: keyPair.privateKeyPKCS8) == orgKeyBytes)

        // Type 5 & 6 (RSA-OAEP + HMAC-SHA256 over ciphertext)
        let mac5 = Data(HMAC<SHA256>.authenticationCode(for: type3.ciphertext, using: SymmetricKey(data: macKey)))
        let mac6 = Data(HMAC<SHA256>.authenticationCode(for: type4.ciphertext, using: SymmetricKey(data: macKey)))
        let type5 = try EncString(parsing: EncString(type: .rsa2048_OaepSha256_HmacSha256_B64, iv: nil, ciphertext: type3.ciphertext, mac: mac5).stringValue)
        let type6 = try EncString(parsing: EncString(type: .rsa2048_OaepSha1_HmacSha256_B64, iv: nil, ciphertext: type4.ciphertext, mac: mac6).stringValue)

        // Unwrap with MAC verification succeeds; omitting macKey fails closed with invalidKeyLength.
        #expect(try CipherEnvelope.decryptRSA(type5, privateKeyPKCS8: keyPair.privateKeyPKCS8, macKey: macKey) == orgKeyBytes)
        #expect(try CipherEnvelope.decryptRSA(type6, privateKeyPKCS8: keyPair.privateKeyPKCS8, macKey: macKey) == orgKeyBytes)
        #expect(throws: CryptoError.invalidKeyLength) {
            _ = try CipherEnvelope.decryptRSA(type5, privateKeyPKCS8: keyPair.privateKeyPKCS8, macKey: Data?.none)
        }
        #expect(throws: CryptoError.invalidKeyLength) {
            _ = try CipherEnvelope.decryptRSA(type6, privateKeyPKCS8: keyPair.privateKeyPKCS8, macKey: Data?.none)
        }

        // Wrong MAC key rejects Type 5 and Type 6 with macMismatch.
        let wrongMACKey = try SecureRandom.bytes(32)
        #expect(throws: CryptoError.macMismatch) {
            _ = try CipherEnvelope.decryptRSA(type5, privateKeyPKCS8: keyPair.privateKeyPKCS8, macKey: wrongMACKey)
        }
        #expect(throws: CryptoError.macMismatch) {
            _ = try CipherEnvelope.decryptRSA(type6, privateKeyPKCS8: keyPair.privateKeyPKCS8, macKey: wrongMACKey)
        }

        // Type 7 on RSA path throws unsupportedEncStringType(7).
        let type7 = EncString(type: .coseEncrypt0_B64, iv: nil, ciphertext: Data([0x01, 0x02]), mac: nil)
        #expect(throws: CryptoError.unsupportedEncStringType(7)) {
            _ = try CipherEnvelope.decryptRSA(type7, privateKeyPKCS8: keyPair.privateKeyPKCS8)
        }
    }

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

    // MARK: - LinearRegex Thompson NFA & ReDoS Immunity

    @Test("LinearRegex supports case-insensitive URI regex syntax and rejects invalid/unsupported constructs")
    func linearRegexURISyntaxAndCaseInsensitivity() throws {
        // Default case-insensitive matching (Bitwarden parity).
        let uriRegex = try LinearRegex(pattern: #"^https://(?:sso|auth)\d{1,2}\.corp\.[a-z0-9._-]+\.com(?:/login|/oauth\?id=\w+)?$"#)
        #expect(uriRegex.caseInsensitive == true)
        #expect(uriRegex.matches("https://SSO12.CORP.example-1.COM/LOGIN") == true)
        #expect(uriRegex.matches("https://auth1.corp.dev_ops.com/oauth?id=abc_42") == true)
        #expect(uriRegex.matches("https://sso123.corp.example.com/login") == false)
        #expect(uriRegex.matches("http://sso1.corp.example.com/login") == false)

        // Case-sensitive mode.
        let sensitive = try LinearRegex(pattern: "^https://Example\\.com$", caseInsensitive: false)
        #expect(sensitive.matches("https://Example.com") == true)
        #expect(sensitive.matches("https://example.com") == false)

        // Negated character classes, escaped punctuation, and bounded quantifiers.
        let negClass = try LinearRegex(pattern: #"^[^/]+://[^/\s]+/v[0-9]{2,3}/items$"#)
        #expect(negClass.matches("https://api.example.com/v12/items") == true)
        #expect(negClass.matches("https://api.example.com/v1/items") == false)
        #expect(negClass.matches("https://api example.com/v12/items") == false)

        // Unsupported features (backreferences & lookarounds) and excessive state blowup fail cleanly.
        #expect(throws: LinearRegexError.unsupportedFeature("backreference")) {
            _ = try LinearRegex(pattern: #"([a-z]+)\1"#)
        }
        #expect(throws: LinearRegexError.unsupportedFeature("extended group syntax '(?...'")) {
            _ = try LinearRegex(pattern: #"(?=https://)https://example\.com"#)
        }
        #expect(throws: LinearRegexError.stateLimitExceeded) {
            _ = try LinearRegex(pattern: #"a{1000}"#)
        }
        #expect(throws: LinearRegexError.emptyPattern) {
            _ = try LinearRegex(pattern: "")
        }
    }

    @Test("LinearRegex is immune to exponential and polynomial ReDoS (< 5 ms on 200-char adversarial inputs)")
    func linearRegexReDoSImmunity() throws {
        let adversarialA = String(repeating: "a", count: 200) + "b"
        let adversarialB = String(repeating: "a", count: 200)

        let expRegex = try LinearRegex(pattern: #"(a|aa)+$"#)
        let polyRegex = try LinearRegex(pattern: #".*.*.*.*.*X"#)
        let nestedRegex = try LinearRegex(pattern: #"((a+)+)+$"#)

        let clock = ContinuousClock()
        let start = clock.now
        #expect(expRegex.matches(adversarialA) == false)
        #expect(polyRegex.matches(adversarialB) == false)
        #expect(nestedRegex.matches(adversarialA) == false)
        let elapsed = start.duration(to: clock.now)

        #expect(elapsed < .milliseconds(5))

        // Positive matches still succeed accurately on the same patterns.
        #expect(expRegex.matches(String(repeating: "a", count: 200)) == true)
        #expect(polyRegex.matches(adversarialB + "x") == true) // case-insensitive by default
    }
}
