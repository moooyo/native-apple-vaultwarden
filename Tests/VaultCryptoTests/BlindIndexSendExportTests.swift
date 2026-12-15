import Foundation
import Testing
@testable import VaultPrimitives

@Suite("BlindIndex, SendCryptography, and PasswordProtectedExport")
struct BlindIndexSendExportTests {
    // MARK: - BlindIndex

    @Test("Domain and RP ID normalization")
    func domainAndRPIDNormalization() {
        #expect(
            BlindIndex.normalizeDomain("https://Login.Accounts.Example.COM:8443/signin?next=/")
                == NormalizedDomain(host: "login.accounts.example.com", registrableDomain: "example.com")
        )
        #expect(
            BlindIndex.normalizeDomain("https://app.service.co.uk/path")
                == NormalizedDomain(host: "app.service.co.uk", registrableDomain: "service.co.uk")
        )
        #expect(
            BlindIndex.normalizeDomain("my-site.github.io.")
                == NormalizedDomain(host: "my-site.github.io", registrableDomain: "my-site.github.io")
        )
        #expect(
            BlindIndex.normalizeDomain("sub.my-site.github.io")
                == NormalizedDomain(host: "sub.my-site.github.io", registrableDomain: "my-site.github.io")
        )
        #expect(
            BlindIndex.normalizeDomain("bucket.s3.amazonaws.com")
                == NormalizedDomain(host: "bucket.s3.amazonaws.com", registrableDomain: "bucket.s3.amazonaws.com")
        )
        #expect(
            BlindIndex.normalizeDomain("https://s3.amazonaws.com")
                == NormalizedDomain(host: "s3.amazonaws.com", registrableDomain: "s3.amazonaws.com")
        )
        #expect(
            BlindIndex.normalizeDomain("https://tenant-a.firebaseapp.com/login")
                == NormalizedDomain(host: "tenant-a.firebaseapp.com", registrableDomain: "tenant-a.firebaseapp.com")
        )
        #expect(
            BlindIndex.normalizeDomain("localhost:8080")
                == NormalizedDomain(host: "localhost", registrableDomain: "localhost")
        )
        #expect(
            BlindIndex.normalizeDomain("http://192.168.1.10:8000/admin")
                == NormalizedDomain(host: "192.168.1.10", registrableDomain: "192.168.1.10")
        )
        #expect(
            BlindIndex.normalizeDomain("http://[::1]:8080/")
                == NormalizedDomain(host: "::1", registrableDomain: "::1")
        )
        #expect(BlindIndex.normalizeDomain("") == nil)
        #expect(BlindIndex.normalizeDomain("mailto:user@example.com") == nil)
        #expect(BlindIndex.normalizeDomain("androidapp://com.google.android.gm") == nil)
        #expect(BlindIndex.normalizeDomain("iosapp://com.mybank.app") == nil)
        #expect(BlindIndex.normalizeDomain("ssh://git.example.com") == nil)

        // RP ID normalization
        #expect(BlindIndex.normalizeRPID("  Accounts.Example.COM. ") == "accounts.example.com")
        #expect(BlindIndex.normalizeRPID("https://Passkeys.Example.com/login") == "passkeys.example.com")
        #expect(BlindIndex.normalizeRPID("example.com:443") == nil)
        #expect(BlindIndex.normalizeRPID("example.com/path") == nil)
        #expect(BlindIndex.normalizeRPID("192.168.1.1") == nil)
        #expect(BlindIndex.normalizeRPID("-bad.example.com") == nil)
        #expect(BlindIndex.normalizeRPID("") == nil)
    }

    @Test("Multi-tenant PSL isolation, regional AWS wildcards, and non-canonical IPv4 rejection")
    func multiTenantPSLIsolationAndIPv4Rejection() {
        // Multi-tenant PaaS / Cloud / Tunneling isolation
        let victimRun = BlindIndex.normalizeDomain("https://victim.run.app/login")
        let evilRun = BlindIndex.normalizeDomain("https://evil.run.app/login")
        #expect(victimRun?.registrableDomain == "victim.run.app")
        #expect(evilRun?.registrableDomain == "evil.run.app")
        #expect(victimRun?.registrableDomain != evilRun?.registrableDomain)

        #expect(
            BlindIndex.normalizeDomain("https://tenant-a.up.railway.app")?.registrableDomain
                == "tenant-a.up.railway.app"
        )
        #expect(
            BlindIndex.normalizeDomain("https://acct-a.blob.core.windows.net/container")?.registrableDomain
                == "acct-a.blob.core.windows.net"
        )
        #expect(
            BlindIndex.normalizeDomain("https://demo.trycloudflare.com")?.registrableDomain
                == "demo.trycloudflare.com"
        )
        #expect(
            BlindIndex.normalizeDomain("https://site.blogspot.co.uk")?.registrableDomain
                == "site.blogspot.co.uk"
        )

        // Expanded ccTLD isolation (e.g. .com.pk)
        let bankPK = BlindIndex.normalizeDomain("https://portal.bank.com.pk")
        let evilPK = BlindIndex.normalizeDomain("https://portal.evil.com.pk")
        #expect(bankPK?.registrableDomain == "bank.com.pk")
        #expect(evilPK?.registrableDomain == "evil.com.pk")
        #expect(bankPK?.registrableDomain != evilPK?.registrableDomain)

        // Regional AWS multi-tenant wildcard isolation
        let attackerS3 = BlindIndex.normalizeDomain("https://attacker.s3.us-east-1.amazonaws.com/index.html")
        let victimS3 = BlindIndex.normalizeDomain("https://victim.s3.us-east-1.amazonaws.com/index.html")
        #expect(attackerS3?.registrableDomain == "attacker.s3.us-east-1.amazonaws.com")
        #expect(victimS3?.registrableDomain == "victim.s3.us-east-1.amazonaws.com")
        #expect(attackerS3?.registrableDomain != victimS3?.registrableDomain)

        #expect(
            BlindIndex.normalizeDomain("https://site.s3-website-us-east-1.amazonaws.com")?.registrableDomain
                == "site.s3-website-us-east-1.amazonaws.com"
        )
        #expect(
            BlindIndex.normalizeDomain("https://site.s3-website.eu-west-1.amazonaws.com")?.registrableDomain
                == "site.s3-website.eu-west-1.amazonaws.com"
        )
        #expect(
            BlindIndex.normalizeDomain("https://bucket.s3.dualstack.us-west-2.amazonaws.com")?.registrableDomain
                == "bucket.s3.dualstack.us-west-2.amazonaws.com"
        )
        #expect(
            BlindIndex.normalizeDomain("https://api123.execute-api.us-east-1.amazonaws.com")?.registrableDomain
                == "api123.execute-api.us-east-1.amazonaws.com"
        )
        #expect(
            BlindIndex.normalizeDomain("https://ec2-1-2-3-4.us-east-1.compute.amazonaws.com")?.registrableDomain
                == "ec2-1-2-3-4.us-east-1.compute.amazonaws.com"
        )
        #expect(
            BlindIndex.normalizeDomain("https://lb-123.us-east-1.elb.amazonaws.com")?.registrableDomain
                == "lb-123.us-east-1.elb.amazonaws.com"
        )
        #expect(
            BlindIndex.normalizeDomain("https://app-a.us-east-1.elasticbeanstalk.com")?.registrableDomain
                == "app-a.us-east-1.elasticbeanstalk.com"
        )

        // Octal, hex, and integer IPv4 literals must be recognized as IP addresses.
        for ipLiteral in ["0177.0.0.1", "0x7f000001", "2130706433"] {
            #expect(BlindIndex.isIPAddress(ipLiteral) == true)
            #expect(BlindIndex.normalizeRPID(ipLiteral) == nil)
        }
        // Octal IPv4 canonicalizes to dotted-decimal 127.0.0.1 and never collapses to a bogus domain like "0.1".
        #expect(
            BlindIndex.normalizeDomain("http://0177.0.0.1/login")
                == NormalizedDomain(host: "127.0.0.1", registrableDomain: "127.0.0.1")
        )
        #expect(BlindIndex.isIPAddress("example.com") == false)
    }

    @Test("Full Mozilla PSL loads compiled rules with wildcard, exception, self-hosted DDNS, and IDNA Punycode support")
    func fullMozillaPSLAndIDNANormalization() {
        #expect(PublicSuffixList.loadedRuleCount > 9_000)

        // PSL wildcard (*) and exception (!) rules.
        #expect(
            BlindIndex.normalizeDomain("https://sub.tenant.anything.ck")?.registrableDomain
                == "tenant.anything.ck"
        )
        #expect(
            BlindIndex.normalizeDomain("https://sub.www.ck")?.registrableDomain
                == "www.ck"
        )
        #expect(
            BlindIndex.normalizeDomain("https://portal.city.kawasaki.jp")?.registrableDomain
                == "city.kawasaki.jp"
        )
        #expect(
            BlindIndex.normalizeDomain("https://portal.ward.kawasaki.jp")?.registrableDomain
                == "portal.ward.kawasaki.jp"
        )
        #expect(
            BlindIndex.normalizeDomain("https://mail.primary.essex.sch.uk")?.registrableDomain
                == "primary.essex.sch.uk"
        )

        // Self-hosted NAS / DDNS / developer tunnels must isolate distinct tenants.
        let nasA = BlindIndex.normalizeDomain("https://alice.synology.me:5001")
        let nasB = BlindIndex.normalizeDomain("https://bob.synology.me:5001")
        #expect(nasA?.registrableDomain == "alice.synology.me")
        #expect(nasB?.registrableDomain == "bob.synology.me")
        #expect(nasA?.registrableDomain != nasB?.registrableDomain)

        #expect(BlindIndex.normalizeDomain("https://nas.myqnapcloud.com")?.registrableDomain == "nas.myqnapcloud.com")
        #expect(BlindIndex.normalizeDomain("https://router.asuscomm.com")?.registrableDomain == "router.asuscomm.com")
        #expect(BlindIndex.normalizeDomain("https://vault.tail1234.ts.net")?.registrableDomain == "tail1234.ts.net")
        #expect(BlindIndex.normalizeDomain("https://demo.devtunnels.ms")?.registrableDomain == "demo.devtunnels.ms")
        #expect(BlindIndex.normalizeDomain("https://app.1-2-3-4.nip.io")?.registrableDomain == "1-2-3-4.nip.io")

        // IDNA / RFC 3492 Punycode equivalence (Unicode and ASCII produce identical normalized host & eTLD+1).
        let idnURL = BlindIndex.normalizeDomain("https://login.münchen.de/signin")
        let asciiURL = BlindIndex.normalizeDomain("https://login.xn--mnchen-3ya.de/signin")
        #expect(idnURL == NormalizedDomain(host: "login.xn--mnchen-3ya.de", registrableDomain: "xn--mnchen-3ya.de"))
        #expect(idnURL == asciiURL)

        // Ideographic full-stop separator and Unicode RP IDs normalize to Punycode.
        #expect(BlindIndex.normalizeDomain("例え。jp") == NormalizedDomain(host: "xn--r8jz45g.jp", registrableDomain: "xn--r8jz45g.jp"))
        #expect(BlindIndex.normalizeRPID("MÜnchen.de") == "xn--mnchen-3ya.de")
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

    @Test("SendCryptography streaming file encrypt/decrypt round-trip and tamper detection")
    func sendStreamingRoundTripAndTamper() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("VaultCryptoSendTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let key = try SendCryptography.contentKey(secret: try SecureRandom.bytes(16))

        // Test empty, small, exact block, and multi-chunk (> 128 KiB) payloads.
        let sizes = [0, 1, 16, 4097, 150_000]
        for size in sizes {
            let plaintext = try SecureRandom.bytes(size)
            let inURL = tempDir.appendingPathComponent("in-\(size).bin")
            let encURL = tempDir.appendingPathComponent("enc-\(size).bin")
            let outURL = tempDir.appendingPathComponent("out-\(size).bin")

            try plaintext.write(to: inURL)
            FileManager.default.createFile(atPath: encURL.path, contents: nil)
            FileManager.default.createFile(atPath: outURL.path, contents: nil)

            let inHandle = try FileHandle(forReadingFrom: inURL)
            let encWriteHandle = try FileHandle(forUpdating: encURL)
            let encryptedCount = try SendCryptography.writeEncryptedFile(
                from: inHandle,
                to: encWriteHandle,
                using: key,
                maximumBytes: 200_000
            )
            try inHandle.close()
            try encWriteHandle.close()

            let encData = try Data(contentsOf: encURL)
            #expect(encryptedCount == encData.count)
            #expect(encData.first == 2)

            let encReadHandle = try FileHandle(forReadingFrom: encURL)
            let outWriteHandle = try FileHandle(forUpdating: outURL)
            let decryptedCount = try SendCryptography.readDecryptedFile(
                from: encReadHandle,
                to: outWriteHandle,
                using: key,
                maximumBytes: 200_000
            )
            try encReadHandle.close()
            try outWriteHandle.close()

            let recovered = try Data(contentsOf: outURL)
            #expect(decryptedCount == size)
            #expect(recovered == plaintext)
        }

        // Tampered ciphertext must fail MAC verification WITHOUT writing any bytes to output.
        let encURL = tempDir.appendingPathComponent("enc-150000.bin")
        var tampered = try Data(contentsOf: encURL)
        tampered[tampered.count - 1] ^= 0xFF
        let tamperedURL = tempDir.appendingPathComponent("tampered.bin")
        let emptyOutURL = tempDir.appendingPathComponent("empty-out.bin")
        try tampered.write(to: tamperedURL)
        FileManager.default.createFile(atPath: emptyOutURL.path, contents: nil)

        let tamperedRead = try FileHandle(forReadingFrom: tamperedURL)
        let emptyOutWrite = try FileHandle(forUpdating: emptyOutURL)
        defer {
            try? tamperedRead.close()
            try? emptyOutWrite.close()
        }

        #expect(throws: CryptoError.macMismatch) {
            _ = try SendCryptography.readDecryptedFile(
                from: tamperedRead,
                to: emptyOutWrite,
                using: key,
                maximumBytes: 200_000
            )
        }
        #expect(try Data(contentsOf: emptyOutURL).isEmpty)

        // Pass-2 TOCTOU tamper detection: modifying ciphertext between Pass 1 (verified MAC)
        // and Pass 2 must throw `CryptoError.macMismatch` and truncate `output` back to start.
        let toctouEncURL = tempDir.appendingPathComponent("toctou-enc.bin")
        let toctouOutURL = tempDir.appendingPathComponent("toctou-out.bin")
        try Data(contentsOf: encURL).write(to: toctouEncURL)
        let sentinelPrefix = Data("PREFIX:".utf8)
        try sentinelPrefix.write(to: toctouOutURL)

        let toctouRead = try FileHandle(forReadingFrom: toctouEncURL)
        let toctouOut = try FileHandle(forUpdating: toctouOutURL)
        try toctouOut.seekToEnd()
        defer {
            try? toctouRead.close()
            try? toctouOut.close()
        }

        #expect(throws: CryptoError.macMismatch) {
            _ = try SendCryptography.readDecryptedFile(
                from: toctouRead,
                to: toctouOut,
                using: key,
                maximumBytes: 200_000,
                beforePass2: {
                    let mutator = try FileHandle(forUpdating: toctouEncURL)
                    defer { try? mutator.close() }
                    try mutator.seek(toOffset: 49 + 10)
                    guard let byte = try mutator.read(upToCount: 1), let first = byte.first else {
                        return
                    }
                    try mutator.seek(toOffset: 49 + 10)
                    try mutator.write(contentsOf: Data([first ^ 0xAA]))
                }
            )
        }
        #expect(try Data(contentsOf: toctouOutURL) == sentinelPrefix)
        #expect(try toctouOut.offset() == UInt64(sentinelPrefix.count))

        // `writeEncryptedFile` rollback: failing mid-stream (e.g. exceeding `maximumBytes`)
        // must truncate `output` back to `startOffset` and rewind the file offset.
        let rollbackInURL = tempDir.appendingPathComponent("in-4097.bin")
        let rollbackOutURL = tempDir.appendingPathComponent("rollback-out.bin")
        try sentinelPrefix.write(to: rollbackOutURL)

        let rollbackIn = try FileHandle(forReadingFrom: rollbackInURL)
        let rollbackOut = try FileHandle(forUpdating: rollbackOutURL)
        try rollbackOut.seekToEnd()
        defer {
            try? rollbackIn.close()
            try? rollbackOut.close()
        }

        #expect(throws: CocoaError(.fileReadTooLarge)) {
            _ = try SendCryptography.writeEncryptedFile(
                from: rollbackIn,
                to: rollbackOut,
                using: key,
                maximumBytes: 128
            )
        }
        #expect(try Data(contentsOf: rollbackOutURL) == sentinelPrefix)
        #expect(try rollbackOut.offset() == UInt64(sentinelPrefix.count))

        // Erased keys must be rejected by both writeEncryptedFile and readDecryptedFile.
        let erasedKey = key.isolatedCopy()
        erasedKey.erase()

        let erasedInURL = tempDir.appendingPathComponent("in-16.bin")
        let erasedOutURL = tempDir.appendingPathComponent("erased-out.bin")
        let erasedDecURL = tempDir.appendingPathComponent("erased-dec.bin")
        FileManager.default.createFile(atPath: erasedOutURL.path, contents: nil)
        FileManager.default.createFile(atPath: erasedDecURL.path, contents: nil)

        let erasedInHandle = try FileHandle(forReadingFrom: erasedInURL)
        let erasedOutHandle = try FileHandle(forUpdating: erasedOutURL)
        let validEncHandle = try FileHandle(forReadingFrom: tempDir.appendingPathComponent("enc-16.bin"))
        let erasedDecHandle = try FileHandle(forUpdating: erasedDecURL)
        defer {
            try? erasedInHandle.close()
            try? erasedOutHandle.close()
            try? validEncHandle.close()
            try? erasedDecHandle.close()
        }

        #expect(throws: CryptoError.keyErased) {
            _ = try SendCryptography.writeEncryptedFile(
                from: erasedInHandle,
                to: erasedOutHandle,
                using: erasedKey,
                maximumBytes: 200_000
            )
        }

        // Multi-chunk 1 MiB + unaligned tail streaming round-trip (exercises POSIX raw-buffer
        // zero-CoW loop across 17+ 64 KiB iterations).
        let largeSize = 1_048_576 + 37
        let largePlaintext = Data((0..<largeSize).map { UInt8(($0 &* 131 &+ 17) & 0xFF) })
        let largeInURL = tempDir.appendingPathComponent("large-in.bin")
        let largeEncURL = tempDir.appendingPathComponent("large-enc.bin")
        let largeOutURL = tempDir.appendingPathComponent("large-out.bin")
        try largePlaintext.write(to: largeInURL)
        FileManager.default.createFile(atPath: largeEncURL.path, contents: nil)
        FileManager.default.createFile(atPath: largeOutURL.path, contents: nil)

        do {
            let inH = try FileHandle(forReadingFrom: largeInURL)
            let encH = try FileHandle(forUpdating: largeEncURL)
            defer {
                try? inH.close()
                try? encH.close()
            }
            let encBytes = try SendCryptography.writeEncryptedFile(
                from: inH,
                to: encH,
                using: key,
                maximumBytes: largeSize
            )
            #expect(encBytes == 1 + 16 + 32 + ((largeSize / 16) + 1) * 16)
        }
        do {
            let encH = try FileHandle(forReadingFrom: largeEncURL)
            let outH = try FileHandle(forUpdating: largeOutURL)
            defer {
                try? encH.close()
                try? outH.close()
            }
            let decBytes = try SendCryptography.readDecryptedFile(
                from: encH,
                to: outH,
                using: key,
                maximumBytes: largeSize
            )
            #expect(decBytes == largeSize)
        }
        #expect(try Data(contentsOf: largeOutURL) == largePlaintext)
        #expect(throws: CryptoError.keyErased) {
            _ = try SendCryptography.readDecryptedFile(
                from: validEncHandle,
                to: erasedDecHandle,
                using: erasedKey,
                maximumBytes: 200_000
            )
        }
    }

    // MARK: - PasswordProtectedExport

    @Test("PasswordProtectedExport independent PBKDF2 vector and error cases")
    func exportPBKDF2VectorAndErrors() throws {
        let password = " Backup-\u{2603}! "
        let plaintext = Data(#"{"encrypted":false,"folders":[],"items":[]}"#.utf8)
        let validation = "2.ICEiIyQlJicoKSorLC0uLw==|2NdHvOU3rfL0zMz8qhUTHhOU5Ww7X4ucwMnMKRlhWXChylx+FJkFrJ+PTAgyx4kh|d7ekK0fo0z1R2hPaJKQRD+q6cc1Hzwdr168PkX8B+tM="
        let payload = "2.MDEyMzQ1Njc4OTo7PD0+Pw==|9AcvaXsM+85/jajoY9VINRKTsa6gqY2niHecS96hMPXQ3CdIVzSa0GM2Ht/WO+H2|zqUxfOLTKmtNm9fXg+FNzvtdqNtEc9KHJ2BU7ICX95M="
        let fields: [String: Any] = [
            "encrypted": true,
            "passwordProtected": true,
            "salt": "ABEiM0RVZneImaq7zN3u/w==",
            "kdfType": 0,
            "kdfIterations": 5_000,
            "encKeyValidation_DO_NOT_EDIT": validation,
            "data": payload,
        ]
        func fixture(_ overrides: [String: Any] = [:]) throws -> Data {
            try JSONSerialization.data(withJSONObject: fields.merging(overrides) { _, new in new })
        }

        #expect(try PasswordProtectedExport.decrypt(fixture(), password: password) == plaintext)

        // PBKDF2 round-trip with explicit low cost for test speed.
        let exported = try PasswordProtectedExport.encrypt(
            plaintext,
            password: password,
            kdf: .pbkdf2(iterations: 5_000)
        )
        let envelope = try JSONSerialization.jsonObject(with: exported) as? [String: Any]
        #expect(envelope?["kdfType"] as? Int == 0)
        #expect(envelope?["kdfIterations"] as? Int == 5_000)
        #expect(envelope?["passwordProtected"] as? Bool == true)
        #expect(try PasswordProtectedExport.decrypt(exported, password: password) == plaintext)

        // Error cases
        #expect(throws: PasswordProtectedExportError.authenticationFailed) {
            _ = try PasswordProtectedExport.decrypt(fixture(), password: password.trimmingCharacters(in: .whitespaces))
        }
        #expect(throws: PasswordProtectedExportError.authenticationFailed) {
            let altered = payload.replacingOccurrences(of: "|zqU", with: "|AqU")
            _ = try PasswordProtectedExport.decrypt(fixture(["data": altered]), password: password)
        }
        #expect(throws: PasswordProtectedExportError.authenticationFailed) {
            _ = try PasswordProtectedExport.decrypt(fixture(["encKeyValidation_DO_NOT_EDIT": payload]), password: password)
        }
        #expect(throws: PasswordProtectedExportError.unsupportedFormat) {
            let account = Data(#"{"encrypted":true,"folders":[],"items":[]}"#.utf8)
            _ = try PasswordProtectedExport.decrypt(account, password: password)
        }
        #expect(throws: PasswordProtectedExportError.unsupportedKDF) {
            _ = try PasswordProtectedExport.decrypt(fixture(["kdfType": 99]), password: password)
        }
        for iterations in [4_999, 2_000_001, Int.max] {
            #expect(throws: PasswordProtectedExportError.unsupportedIterations) {
                _ = try PasswordProtectedExport.decrypt(fixture(["kdfIterations": iterations]), password: password)
            }
        }
        #expect(throws: PasswordProtectedExportError.invalidEnvelope) {
            _ = try PasswordProtectedExport.decrypt(
                fixture(["data": "2." + String(repeating: "|", count: 5_000)]),
                password: password
            )
        }
        #expect(throws: PasswordProtectedExportError.emptyPassword) {
            _ = try PasswordProtectedExport.encrypt(plaintext, password: "   ")
        }
    }

    @Test("PasswordProtectedExport Argon2id round-trip and parameter validation")
    func exportArgon2idRoundTrip() throws {
        let password = "Argon2-Export-Password!"
        let plaintext = Data(#"{"encrypted":false,"folders":[],"items":[{"name":"Vault Item"}]}"#.utf8)

        let kdf = KdfParameters.argon2id(iterations: 2, memoryMiB: 16, parallelism: 2)
        let exported = try PasswordProtectedExport.encrypt(plaintext, password: password, kdf: kdf)

        let json = try JSONSerialization.jsonObject(with: exported) as? [String: Any]
        #expect(json?["encrypted"] as? Bool == true)
        #expect(json?["passwordProtected"] as? Bool == true)
        #expect(json?["kdfType"] as? Int == 1)
        #expect(json?["kdfIterations"] as? Int == 2)
        #expect(json?["kdfMemory"] as? Int == 16)
        #expect(json?["kdfParallelism"] as? Int == 2)

        #expect(try PasswordProtectedExport.decrypt(exported, password: password) == plaintext)

        #expect(throws: PasswordProtectedExportError.authenticationFailed) {
            _ = try PasswordProtectedExport.decrypt(exported, password: "wrong-password")
        }

        // Missing Argon2id memory/parallelism is rejected as invalidEnvelope.
        var missingMemory = json!
        missingMemory.removeValue(forKey: "kdfMemory")
        let missingMemoryData = try JSONSerialization.data(withJSONObject: missingMemory)
        #expect(throws: PasswordProtectedExportError.invalidEnvelope) {
            _ = try PasswordProtectedExport.decrypt(missingMemoryData, password: password)
        }

        // Out-of-bounds Argon2id memory is rejected as unsupportedIterations.
        var badMemory = json!
        badMemory["kdfMemory"] = 14
        let badMemoryData = try JSONSerialization.data(withJSONObject: badMemory)
        #expect(throws: PasswordProtectedExportError.unsupportedIterations) {
            _ = try PasswordProtectedExport.decrypt(badMemoryData, password: password)
        }

        // Excessive combined Argon2id work (iterations * memory > 4096 MiB-passes) maps to
        // PasswordProtectedExportError.unsupportedIterations rather than leaking raw CryptoError.
        var excessiveWork = json!
        excessiveWork["kdfIterations"] = 100
        excessiveWork["kdfMemory"] = 100
        let excessiveWorkData = try JSONSerialization.data(withJSONObject: excessiveWork)
        #expect(throws: PasswordProtectedExportError.unsupportedIterations) {
            _ = try PasswordProtectedExport.decrypt(excessiveWorkData, password: password)
        }
    }
}
