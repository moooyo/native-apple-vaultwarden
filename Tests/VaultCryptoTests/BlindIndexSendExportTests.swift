import Foundation
import Testing
@testable import VaultCrypto

@Suite("BlindIndex, SendCryptography, and PasswordProtectedExport")
struct BlindIndexSendExportTests {
    // MARK: - BlindIndex

    @Test("BlindIndexKey generates 16-byte scoped tokens and supports erasure")
    func blindIndexKeyTokens() throws {
        let key1 = try SymmetricCryptoKey.random()
        let key2 = try SymmetricCryptoKey.random()

        let bi1 = BlindIndexKey(derivingFrom: key1)
        let bi1Copy = bi1.isolatedCopy()
        let bi2 = BlindIndexKey(derivingFrom: key2)

        #expect(bi1 == bi1Copy)
        #expect(bi1 != bi2)

        let t1 = bi1.token(scope: "domain", value: "example.com")
        let t1Again = bi1.token(scope: "domain", value: "example.com")
        let t2 = bi2.token(scope: "domain", value: "example.com")
        let tOtherScope = bi1.token(scope: "rpid", value: "example.com")

        #expect(t1.count == 16)
        #expect(t1 == t1Again)
        #expect(t1 != t2)
        #expect(t1 != tOtherScope)

        // Length-prefixed framing prevents ("a", "bc") vs ("ab", "c") collisions.
        #expect(bi1.token(scope: "a", value: "bc") != bi1.token(scope: "ab", value: "c"))

        bi1.erase()
        #expect(bi1 != bi1Copy)
        #expect(bi1.token(scope: "domain", value: "example.com") != t1)
        #expect(bi1Copy.token(scope: "domain", value: "example.com") == t1)
    }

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
    }
}
