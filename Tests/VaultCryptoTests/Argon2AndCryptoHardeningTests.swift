import CryptoKit
import Foundation
import Testing
@testable import VaultPrimitives

private func hexString(_ box: borrowing SecretBox) -> String {
    box.withUnsafeBytes { bytes in
        bytes.map { String(format: "%02x", $0) }.joined()
    }
}

@Suite("Phase 3 Track 3B: Multi-Threaded NEON Argon2id and Crypto Hardening")
struct Phase3Argon2AndCryptoHardeningTests {
    // MARK: - 1. Multi-Threaded NEON CArgon2 Verification & Concurrency Stress

    @Test("RFC 9106 Section 5.3 official Argon2id vector and bit-for-bit reference digests across p = 1, 2, 4")
    func rfc9106AndParallelismReferenceDigests() throws {
        // Official RFC 9106 Section 5.3 Argon2id vector (t=3, m=32 KiB, p=4)
        let rfcTag = try KDF.argon2idRaw(
            iterations: 3,
            memoryKiB: 32,
            parallelism: 4,
            password: Data(repeating: 0x01, count: 32),
            salt: Data(repeating: 0x02, count: 16),
            secret: Data(repeating: 0x03, count: 8),
            associatedData: Data(repeating: 0x04, count: 12),
            hashLength: 32
        )
        let rfcTagHex = hexString(rfcTag)
        #expect(rfcTagHex == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")

        // Reference digests computed from scalar single-threaded RFC 9106 Argon2id
        // for t=3, m=1024 KiB across p=1, p=2, and p=4.
        let password = Data("correct-horse-battery-staple".utf8)
        let salt = Data("0123456789abcdef".utf8)
        let expected: [(parallelism: UInt32, hex: String)] = [
            (1, "ade5d5d609c434b577bd228704445abb572d62202c3d0898b7fd901a1b44d476"),
            (2, "696c9a02b90d612b8057987c768e4fff392406fd6ef787cdc768d3df3415558e"),
            (4, "a19f2ec2fabc1ac9bf76713d21a20837578c70b392b81146c1c47c86b46ae7ee"),
        ]

        for entry in expected {
            let derived = try KDF.argon2idRaw(
                iterations: 3,
                memoryKiB: 1024,
                parallelism: entry.parallelism,
                password: password,
                salt: salt,
                hashLength: 32
            )
            let derivedHex = hexString(derived)
            #expect(derivedHex == entry.hex)
        }
    }

    @Test("High-concurrency multi-threaded Argon2id p=4 stress test produces deterministic digests")
    func highConcurrencyArgon2idStress() async throws {
        let password = Data("correct-horse-battery-staple".utf8)
        let salt = Data("0123456789abcdef".utf8)
        let expectedP4Hex = "a19f2ec2fabc1ac9bf76713d21a20837578c70b392b81146c1c47c86b46ae7ee"

        let results = try await withThrowingTaskGroup(of: String.self) { group in
            for _ in 0..<8 {
                group.addTask {
                    let tag = try KDF.argon2idRaw(
                        iterations: 3,
                        memoryKiB: 1024,
                        parallelism: 4,
                        password: password,
                        salt: salt,
                        hashLength: 32
                    )
                    return hexString(tag)
                }
            }

            var collected: [String] = []
            for try await digest in group {
                collected.append(digest)
            }
            return collected
        }

        #expect(results.count == 8)
        for digest in results {
            #expect(digest == expectedP4Hex)
        }
    }

    // MARK: - 2. KDF Extension-Safe Memory Cap & Zero-Copy Master Password Hash

    @Test("KDF.extensionSafeMaximumMemoryKiB enforces 64 MiB cap while preserving default 1 GiB cap")
    func kdfExtensionSafeMemoryCap() throws {
        #expect(KDF.extensionSafeMaximumMemoryKiB == 64 * 1024)
        #expect(KDF.defaultMaximumMemoryKiB == 1024 * 1024)

        let safeParams = KdfParameters.argon2id(iterations: 2, memoryMiB: 64, parallelism: 4)
        let overCapParams = KdfParameters.argon2id(iterations: 2, memoryMiB: 65, parallelism: 4)

        try KDF.validate(safeParams, maximumMemoryKiB: KDF.extensionSafeMaximumMemoryKiB)
        try KDF.validate(overCapParams)

        #expect(throws: CryptoError.excessiveKdfParameters) {
            try KDF.validate(overCapParams, maximumMemoryKiB: KDF.extensionSafeMaximumMemoryKiB)
        }
        #expect(throws: CryptoError.excessiveKdfParameters) {
            _ = try KDF.deriveMasterKey(
                password: "secret-password",
                email: "user@example.com",
                parameters: overCapParams,
                maximumMemoryKiB: KDF.extensionSafeMaximumMemoryKiB
            )
        }

        // Low-memory Argon2id within the extension cap succeeds and derives a valid master password hash.
        let smallParams = KdfParameters.argon2id(iterations: 1, memoryMiB: 16, parallelism: 2)
        let mk = try KDF.deriveMasterKey(
            password: "secret-password",
            email: "user@example.com",
            parameters: smallParams,
            maximumMemoryKiB: KDF.extensionSafeMaximumMemoryKiB
        )
        let hash = try KDF.masterPasswordHash(masterKey: mk, password: "secret-password")
        let decodedHash = try #require(Data(base64Encoded: hash))
        #expect(decodedHash.count == 32)
    }

    // MARK: - 3. SecureBytes.constantTimeEqual (timingsafe_bcmp)

    @Test("SecureBytes.constantTimeEqual handles empty, equal, length-mismatched, and single-bit diffs")
    func constantTimeEqualVerification() {
        let a: [UInt8] = Array(0..<32)
        let b: [UInt8] = Array(0..<32)
        var diffFirst = a
        diffFirst[0] ^= 0x01
        var diffMiddle = a
        diffMiddle[15] ^= 0x80
        var diffLast = a
        diffLast[31] ^= 0x01
        let shorter: [UInt8] = Array(0..<31)
        let empty: [UInt8] = []

        a.withUnsafeBytes { aRaw in
            b.withUnsafeBytes { bRaw in
                #expect(SecureBytes.constantTimeEqual(aRaw, bRaw))
            }
            diffFirst.withUnsafeBytes { dfRaw in
                #expect(!SecureBytes.constantTimeEqual(aRaw, dfRaw))
            }
            diffMiddle.withUnsafeBytes { dmRaw in
                #expect(!SecureBytes.constantTimeEqual(aRaw, dmRaw))
            }
            diffLast.withUnsafeBytes { dlRaw in
                #expect(!SecureBytes.constantTimeEqual(aRaw, dlRaw))
            }
            shorter.withUnsafeBytes { sRaw in
                #expect(!SecureBytes.constantTimeEqual(aRaw, sRaw))
            }
        }
        empty.withUnsafeBytes { eRaw in
            #expect(SecureBytes.constantTimeEqual(eRaw, eRaw))
        }

        // Verify Span<UInt8> and SecretBox.constantTimeEquals paths too.
        let boxA = SecretBox(copying: a)
        let boxB = SecretBox(copying: b)
        let boxDiff = SecretBox(copying: diffLast)
        let eqAB = boxA.constantTimeEquals(boxB)
        let eqADiff = boxA.constantTimeEquals(boxDiff)
        #expect(eqAB)
        #expect(!eqADiff)
    }

    // MARK: - 4. Legacy Type-0 Binary Attachment Decryption & Overflow Guard in SendCryptography

    @Test("SendCryptography decrypts legacy Bitwarden type-0 binary attachments and guards Int.max overflow")
    func sendLegacyType0AttachmentDecryption() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("Phase3SendLegacyTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let key = try SymmetricCryptoKey.random()

        // Test empty (33-byte total file < 49-byte type-2 header), small, and multi-chunk payloads.
        for size in [0, 11, 16, 70_000] {
            let plaintext = try SecureRandom.bytes(size)
            let enc = try SymmetricCrypto.encrypt(plaintext, using: key)
            let iv = try #require(enc.iv)

            var legacyBinary = Data([UInt8(EncryptionType.aesCbc256_B64.rawValue)])
            legacyBinary.append(iv)
            legacyBinary.append(enc.ciphertext)

            let inURL = tempDir.appendingPathComponent("legacy-\(size).bin")
            let outURL = tempDir.appendingPathComponent("out-\(size).bin")
            try legacyBinary.write(to: inURL)
            FileManager.default.createFile(atPath: outURL.path, contents: nil)

            let inHandle = try FileHandle(forReadingFrom: inURL)
            let outHandle = try FileHandle(forUpdating: outURL)
            defer {
                try? inHandle.close()
                try? outHandle.close()
            }

            // By default, unauthenticated legacy type-0 files are rejected (prevents downgrade).
            #expect(throws: CryptoError.unsupportedEncStringType(0)) {
                _ = try SendCryptography.readDecryptedFile(
                    from: inHandle,
                    to: outHandle,
                    using: key,
                    maximumBytes: Int.max
                )
            }
            try inHandle.seek(toOffset: 0)

            // Passing Int.max verifies maximumBytes + kCCBlockSizeAES128 does not overflow
            // when legacy type-0 support is explicitly opted in.
            let decryptedBytes = try SendCryptography.readDecryptedFile(
                from: inHandle,
                to: outHandle,
                using: key,
                maximumBytes: Int.max,
                allowLegacyUnauthenticatedType0: true
            )

            let recovered = try Data(contentsOf: outURL)
            #expect(decryptedBytes == size)
            #expect(recovered == plaintext)
        }
    }

    // MARK: - 6. EncString Validation & LogRedaction Caching

    @Test("EncString throwing initializer rejects missing required components")
    func encStringValidationInvariants() throws {
        let ct = Data([0x01, 0x02, 0x03])
        let iv = Data(repeating: 0xAA, count: 16)
        let mac = Data(repeating: 0xBB, count: 32)

        #expect(throws: CryptoError.invalidEncString) {
            _ = try EncString(validating: .aesCbc256_HmacSha256_B64, iv: nil, ciphertext: ct, mac: mac)
        }
        #expect(throws: CryptoError.invalidEncString) {
            _ = try EncString(validating: .aesCbc256_HmacSha256_B64, iv: iv, ciphertext: ct, mac: nil)
        }
        #expect(throws: CryptoError.invalidEncString) {
            _ = try EncString(validating: .rsa2048_OaepSha256_B64, iv: iv, ciphertext: ct, mac: nil)
        }

        let valid = try EncString(validating: .aesCbc256_HmacSha256_B64, iv: iv, ciphertext: ct, mac: mac)
        #expect(try EncString(parsing: valid.stringValue) == valid)
    }

    @Test("LogRedaction cached regexes redact all secret classes deterministically under concurrency")
    func logRedactionCachingAndConcurrency() async {
        let sample = """
        cipher=2.ICEiIyQlJicoKSorLC0uLw==|2NdHvOU3rfL0zMz8qhUTHhOU5Ww7|d7ekK0fo0z1R2hPaJKQRD+q6cc1Hzwdr168PkX8B+tM= \
        auth=Bearer secret_token_value_12345 \
        query=access_token=tok_abc&refresh_token=ref_xyz&twoFactorToken=2fa_999 \
        jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signature_segment_value \
        blob=0123456789abcdef0123456789abcdef0123456789abcdef
        """

        let first = LogRedaction.redact(sample)
        #expect(!first.contains("ICEiIyQlJicoKSorLC0uLw=="))
        #expect(!first.contains("secret_token_value_12345"))
        #expect(!first.contains("tok_abc"))
        #expect(!first.contains("ref_xyz"))
        #expect(!first.contains("2fa_999"))
        #expect(!first.contains("eyJhbGciOiJIUzI1NiJ9"))
        #expect(!first.contains("0123456789abcdef0123456789abcdef0123456789abcdef"))
        #expect(first.contains("<redacted>"))

        let results = await withTaskGroup(of: String.self) { group in
            for _ in 0..<16 {
                group.addTask {
                    LogRedaction.redact(sample)
                }
            }
            var out: [String] = []
            for await r in group {
                out.append(r)
            }
            return out
        }
        #expect(results.allSatisfy { $0 == first })

        // Verify CredentialRecordIdentifier delegates cleanly to VaultCrypto Base64URL & constantTimeEqual.
        let recordID = CredentialRecordIdentifier.encode(
            accountID: "acct-1",
            cipherID: "cipher-uuid-42",
            kind: .password,
            serviceIdentifier: "example.com",
            user: "alice@example.com"
        )
        let decoded = CredentialRecordIdentifier.decode(
            recordID,
            expectedAccountID: "acct-1",
            expectedKind: .password,
            expectedServiceIdentifier: "example.com",
            expectedUser: "alice@example.com"
        )
        #expect(decoded == "cipher-uuid-42")
    }

    // MARK: - 8. Expanded COSEAlgorithm & COSEKey Verification (ES384 / ES512)

    @Test("COSEAlgorithm includes ES384, ES512, PS256, RS384, RS512 and COSEKey verifies ES384/ES512")
    func expandedCOSEAlgorithmsAndVerification() throws {
        #expect(COSEAlgorithm.es384.rawValue == -35)
        #expect(COSEAlgorithm.es512.rawValue == -36)
        #expect(COSEAlgorithm.ps256.rawValue == -37)
        #expect(COSEAlgorithm.rs384.rawValue == -258)
        #expect(COSEAlgorithm.rs512.rawValue == -259)

        let payload = Data("webauthn-authenticatorData-and-clientDataHash".utf8)

        let p384Key = P384.Signing.PrivateKey()
        let cose384 = COSEKey.es384(publicKey: p384Key.publicKey)
        let decoded384 = try COSEKey.decode(try cose384.encoded(), strictCanonical: true)
        #expect(decoded384 == cose384)
        let sig384 = try p384Key.signature(for: payload).derRepresentation
        #expect(try decoded384.verify(signature: sig384, for: payload))

        let p521Key = P521.Signing.PrivateKey()
        let cose512 = COSEKey.es512(publicKey: p521Key.publicKey)
        let decoded512 = try COSEKey.decode(try cose512.encoded(), strictCanonical: true)
        #expect(decoded512 == cose512)
        let sig512 = try p521Key.signature(for: payload).derRepresentation
        #expect(try decoded512.verify(signature: sig512, for: payload))

        // Unsupported CredentialKey generation throws explicit keyGenerationFailed.
        #expect(throws: Fido2Error.keyGenerationFailed) {
            _ = try CredentialKey.generate(algorithm: .es384)
        }
    }
}
