import CryptoKit
import Foundation
import Testing
@testable import VaultPrimitives

private func hexString(_ box: borrowing SecretBox) -> String {
    box.withUnsafeBytes { bytes in
        bytes.map { String(format: "%02x", $0) }.joined()
    }
}

private func derLength(_ length: Int) -> [UInt8] {
    if length < 0x80 {
        return [UInt8(length)]
    } else if length <= 0xFF {
        return [0x81, UInt8(length)]
    } else if length <= 0xFFFF {
        return [0x82, UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)]
    } else {
        return [
            0x83,
            UInt8((length >> 16) & 0xFF),
            UInt8((length >> 8) & 0xFF),
            UInt8(length & 0xFF),
        ]
    }
}

private func derSequence(_ body: Data) -> Data {
    var out = Data([0x30])
    out.append(contentsOf: derLength(body.count))
    out.append(body)
    return out
}

private func stripOuterDERSequence(_ der: Data) throws -> Data {
    let bytes = Array(der)
    guard bytes.count >= 4, bytes[0] == 0x30 else {
        throw CryptoError.invalidRSAKey
    }
    var offset = 1
    let firstLen = bytes[offset]
    offset += 1
    let length: Int
    if firstLen < 0x80 {
        length = Int(firstLen)
    } else {
        let lenBytes = Int(firstLen & 0x7F)
        var decoded = 0
        for _ in 0..<lenBytes {
            decoded = (decoded << 8) | Int(bytes[offset])
            offset += 1
        }
        length = decoded
    }
    guard offset + length == bytes.count else {
        throw CryptoError.invalidRSAKey
    }
    return Data(bytes[offset..<(offset + length)])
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

    // MARK: - 4. RFC 5958 PKCS#8 v1 Unwrap & RSACrypto.encryptOAEP256

    @Test("RSACrypto unwraps RFC 5958 PKCS#8 v1 with optional [0] Attributes and [1] PublicKey")
    func rsaPKCS8Version1Unwrap() throws {
        let pair = try RSACrypto.generateKeyPair()
        let plaintext = Data("organization-symmetric-key-material-64-bytes-0123456789abcdef!!!".utf8)
        let encrypted = try RSACrypto.encryptOAEP256(plaintext, publicKeySPKI: pair.publicKeySPKI)
        #expect(encrypted.type == .rsa2048_OaepSha256_B64)

        // Extract inner SEQUENCE content of generated PKCS#8 v0 key.
        let pkcs8V0 = pair.privateKeyPKCS8.withUnsafeBytes { Data($0) }
        let innerV0 = try stripOuterDERSequence(pkcs8V0)
        // First 3 bytes of innerV0 are INTEGER 0: [0x02, 0x01, 0x00].
        #expect(Array(innerV0.prefix(3)) == [0x02, 0x01, 0x00])
        let restAfterVersion = innerV0.dropFirst(3)

        let attributesTLV = Data([0xA0, 0x02, 0x05, 0x00]) // [0] IMPLICIT Attributes
        let publicKeyTLV = Data([0x81, 0x05, 0x00, 0xDE, 0xAD, 0xBE, 0xEF]) // [1] IMPLICIT PublicKey

        // 1. version == 1 with both [0] Attributes and [1] PublicKey -> succeeds.
        var v1Body = Data([0x02, 0x01, 0x01])
        v1Body.append(restAfterVersion)
        v1Body.append(attributesTLV)
        v1Body.append(publicKeyTLV)
        let v1Box = SecretBox(copying: derSequence(v1Body))
        let decryptedV1 = try RSACrypto.decrypt(encrypted, privateKeyPKCS8: v1Box)
        #expect(decryptedV1 == plaintext)

        // 2. version == 0 with optional [0] Attributes -> succeeds.
        var v0WithAttrsBody = Data([0x02, 0x01, 0x00])
        v0WithAttrsBody.append(restAfterVersion)
        v0WithAttrsBody.append(attributesTLV)
        let v0AttrsBox = SecretBox(copying: derSequence(v0WithAttrsBody))
        let decryptedV0Attrs = try RSACrypto.decrypt(encrypted, privateKeyPKCS8: v0AttrsBox)
        #expect(decryptedV0Attrs == plaintext)

        // 3. version == 0 with [1] PublicKey (disallowed by RFC 5958) -> throws invalidRSAKey.
        var v0WithPubKeyBody = Data([0x02, 0x01, 0x00])
        v0WithPubKeyBody.append(restAfterVersion)
        v0WithPubKeyBody.append(publicKeyTLV)
        let v0PubKeyBox = SecretBox(copying: derSequence(v0WithPubKeyBody))
        #expect(throws: CryptoError.invalidRSAKey) {
            _ = try RSACrypto.decrypt(encrypted, privateKeyPKCS8: v0PubKeyBox)
        }

        // 4. version == 2 (unsupported) -> throws invalidRSAKey.
        var v2Body = Data([0x02, 0x01, 0x02])
        v2Body.append(restAfterVersion)
        let v2Box = SecretBox(copying: derSequence(v2Body))
        #expect(throws: CryptoError.invalidRSAKey) {
            _ = try RSACrypto.decrypt(encrypted, privateKeyPKCS8: v2Box)
        }
    }

    // MARK: - 5. Legacy Type-0 Binary Attachment Decryption & Overflow Guard in SendCryptography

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

    // MARK: - 6. PasswordProtectedExport Non-UUID Validation String Round-Trip

    @Test("PasswordProtectedExport accepts non-UUID MAC-authenticated validation strings and rejects empty validation")
    func passwordProtectedExportNonUUIDValidation() throws {
        let password = "Export-NonUUID-Password-2026!"
        let salt = "MDEyMzQ1Njc4OWFiY2RlZg=="
        let iterations = 5_000
        let kdf = KdfParameters.pbkdf2(iterations: iterations)
        let payloadPlaintext = Data(#"{"encrypted":false,"folders":[],"items":[{"name":"Imported"}]}"#.utf8)

        let masterKey = try KDF.deriveKey(password: password, rawSalt: Data(salt.utf8), parameters: kdf)
        let exportKey = KeyStretch.stretchMasterKey(masterKey)
        defer { exportKey.erase() }

        let customValidation = try SymmetricCrypto.encrypt("bitwarden-custom-validation-check", using: exportKey).stringValue
        let encryptedPayload = try SymmetricCrypto.encrypt(payloadPlaintext, using: exportKey).stringValue

        let envelope: [String: Any] = [
            "encrypted": true,
            "passwordProtected": true,
            "salt": salt,
            "kdfType": 0,
            "kdfIterations": iterations,
            "encKeyValidation_DO_NOT_EDIT": customValidation,
            "data": encryptedPayload,
        ]
        let envelopeData = try JSONSerialization.data(withJSONObject: envelope)

        let decrypted = try PasswordProtectedExport.decrypt(envelopeData, password: password)
        #expect(decrypted == payloadPlaintext)

        // Empty validation plaintext must still be rejected.
        let emptyValidation = try SymmetricCrypto.encrypt(Data(), using: exportKey).stringValue
        var emptyEnv = envelope
        emptyEnv["encKeyValidation_DO_NOT_EDIT"] = emptyValidation
        let emptyEnvData = try JSONSerialization.data(withJSONObject: emptyEnv)
        #expect(throws: PasswordProtectedExportError.authenticationFailed) {
            _ = try PasswordProtectedExport.decrypt(emptyEnvData, password: password)
        }
    }

    // MARK: - 7. EncString Validation & LogRedaction Caching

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
