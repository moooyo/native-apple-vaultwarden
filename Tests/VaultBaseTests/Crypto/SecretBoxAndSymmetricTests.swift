import Foundation
import Testing
@testable import VaultBase

@Suite("SecretBox, Base64URL, KeyStretch, SymmetricCrypto, and Checksum")
struct SecretBoxAndSymmetricTests {
    @Test("SecretBox erasure zeroes memory while preserving isolated copies")
    func secretBoxErasure() {
        let rawBytes: [UInt8] = Array(1...32)
        let box = SecretBox(copying: Data(rawBytes))
        let copy = box.isolatedCopy()

        #expect(box.count == 32)
        let initiallyEqual = box.constantTimeEquals(copy)
        #expect(initiallyEqual)

        box.erase()

        let allZero = box.withUnsafeBytes { bytes in
            bytes.allSatisfy { $0 == 0 }
        }
        #expect(allZero)
        let equalAfterErase = box.constantTimeEquals(copy)
        #expect(!equalAfterErase)

        let copyIntact = copy.withUnsafeBytes { bytes in
            Array(bytes) == rawBytes
        }
        #expect(copyIntact)
    }

    @Test("SecretBox erased mutable access throws keyErased instead of crashing")
    func secretBoxErasedMutableThrows() {
        let original = Data([0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44])
        let buf = SecretBox(copying: original)
        let copy = buf.isolatedCopy()

        buf.erase()

        let cleared = buf.withUnsafeBytes { $0.allSatisfy { $0 == 0 } }
        #expect(cleared)
        let intact = copy.withUnsafeBytes { Data($0) == original }
        #expect(intact)
        #expect(throws: CryptoError.keyErased) {
            try buf.withLiveBytes { _ in }
        }
    }

    @Test("SecureRandom produces non-zero unique outputs")
    func secureRandom() throws {
        let d1 = try SecureRandom.bytes(32)
        let d2 = try SecureRandom.bytes(32)
        #expect(d1.count == 32)
        #expect(d2.count == 32)
        #expect(d1 != d2)
        #expect(try SecureRandom.bytes(0).isEmpty)

        let b1 = try SecureRandom.secretBox(32)
        let b2 = try SecureRandom.secretBox(32)
        #expect(b1.count == 32)
        let boxesEqual = b1.constantTimeEquals(b2)
        #expect(!boxesEqual)
    }

    @Test("Base64URL canonical encode and strict decode")
    func base64URL() {
        // RFC 4648 test vectors (unpadded) + URL-safe '-' and '_' characters.
        let vectors: [(Data, String)] = [
            (Data(), ""),
            (Data("f".utf8), "Zg"),
            (Data("fo".utf8), "Zm8"),
            (Data("foo".utf8), "Zm9v"),
            (Data("foob".utf8), "Zm9vYg"),
            (Data("fooba".utf8), "Zm9vYmE"),
            (Data("foobar".utf8), "Zm9vYmFy"),
            (Data([0xFB, 0xEF, 0xFF]), "--__"),
        ]

        for (raw, expected) in vectors {
            #expect(Base64URL.encode(raw) == expected)
            #expect(Base64URL.decode(expected) == raw)
        }

        // Strict rejections: padding, standard base64 chars, whitespace, invalid length, non-canonical trailing bits.
        #expect(Base64URL.decode("Zg==") == nil)
        #expect(Base64URL.decode("Zm8=") == nil)
        #expect(Base64URL.decode("++//") == nil)
        #expect(Base64URL.decode("Zm9v\n") == nil)
        #expect(Base64URL.decode("A") == nil)
        // 'Zh' has lower 4 bits of 'h' (index 33 = 0b100001) non-zero -> non-canonical!
        #expect(Base64URL.decode("Zh") == nil)
        // 'Zm9' has lower 2 bits of '9' (index 61 = 0b111101) non-zero -> non-canonical!
        #expect(Base64URL.decode("Zm9") == nil)
    }

    @Test("SymmetricCryptoKey constructors, equality, and erasure")
    func symmetricCryptoKey() throws {
        let key1 = try SymmetricCryptoKey.random()
        let key2 = key1.isolatedCopy()
        #expect(key1 == key2)

        // Construct from encKey + macKey and from SecretBox.
        let enc = try SecureRandom.bytes(32)
        let mac = try SecureRandom.bytes(32)
        let combined = enc + mac
        let fromParts = try SymmetricCryptoKey(encKey: enc, macKey: mac)
        let fromData = try SymmetricCryptoKey(combined: combined)
        let box = SecretBox(copying: combined)
        let fromBox = try SymmetricCryptoKey(combined: box)
        #expect(fromParts == fromData)
        #expect(fromData == fromBox)

        #expect(throws: CryptoError.invalidKeyLength) {
            _ = try SymmetricCryptoKey(combined: Data(count: 32))
        }
        #expect(throws: CryptoError.invalidKeyLength) {
            _ = try SymmetricCryptoKey(encKey: Data(count: 16), macKey: mac)
        }

        let liveCombined = try fromParts.withLiveCombinedBytes { Data($0) }
        #expect(liveCombined == combined)

        key1.erase()
        #expect(key1 != key2)
        #expect(throws: CryptoError.keyErased) {
            _ = try key1.withLiveCombinedBytes { Data($0) }
        }
        #expect(key1.isZeroizedForTesting())
    }

    @Test("SymmetricCrypto AES-256-CBC + HMAC-SHA256 round-trip and tamper rejection")
    func symmetricCryptoRoundTripAndTamper() throws {
        let key = try SymmetricCryptoKey.random()
        let otherKey = try SymmetricCryptoKey.random()

        let payloads: [Data] = [
            Data(),
            Data("a".utf8),
            Data(repeating: 0x41, count: 15),
            Data(repeating: 0x42, count: 16),
            Data(repeating: 0x43, count: 17),
            Data(repeating: 0x5A, count: 4096),
        ]

        for payload in payloads {
            let enc = try SymmetricCrypto.encrypt(payload, using: key)
            #expect(enc.type == .aesCbc256_HmacSha256_B64)
            #expect(enc.iv?.count == 16)
            #expect(enc.mac?.count == 32)
            let wire = enc.stringValue
            let reparsed = try EncString(parsing: wire)
            #expect(try SymmetricCrypto.decrypt(reparsed, using: key) == payload)
        }

        let text = "Hello, OpenVault! 🔐 密码"
        let encText = try SymmetricCrypto.encrypt(text, using: key)
        #expect(try SymmetricCrypto.decryptString(encText, using: key) == text)

        // Wrong key fails MAC check.
        #expect(throws: CryptoError.macMismatch) {
            _ = try SymmetricCrypto.decrypt(encText, using: otherKey)
        }

        // Flipping a bit in MAC, IV, or ciphertext fails MAC check.
        var badMac = encText.mac!
        badMac[0] ^= 0x01
        #expect(throws: CryptoError.macMismatch) {
            _ = try SymmetricCrypto.decrypt(
                EncString(type: encText.type, iv: encText.iv, ciphertext: encText.ciphertext, mac: badMac),
                using: key
            )
        }

        var badIV = encText.iv!
        badIV[0] ^= 0x80
        #expect(throws: CryptoError.macMismatch) {
            _ = try SymmetricCrypto.decrypt(
                EncString(type: encText.type, iv: badIV, ciphertext: encText.ciphertext, mac: encText.mac),
                using: key
            )
        }

        var badCT = encText.ciphertext
        badCT[0] ^= 0x04
        #expect(throws: CryptoError.macMismatch) {
            _ = try SymmetricCrypto.decrypt(
                EncString(type: encText.type, iv: encText.iv, ciphertext: badCT, mac: encText.mac),
                using: key
            )
        }

        // Unsupported type rejected.
        let type0 = EncString(type: .aesCbc256_B64, iv: encText.iv, ciphertext: encText.ciphertext, mac: nil)
        #expect(throws: CryptoError.unsupportedEncStringType(0)) {
            _ = try SymmetricCrypto.decrypt(type0, using: key)
        }

        // Invalid UTF-8 rejected by decryptString.
        let invalidUTF8 = Data([0xFF, 0xFE, 0xFD])
        let encInvalidUTF8 = try SymmetricCrypto.encrypt(invalidUTF8, using: key)
        #expect(throws: CryptoError.decryptionFailed) {
            _ = try SymmetricCrypto.decryptString(encInvalidUTF8, using: key)
        }
    }

    @Test("LoginURIChecksum produces Base64 SHA-256 of UTF-8 URI")
    func loginURIChecksum() {
        // Exact known SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
        #expect(LoginURIChecksum.encoded("abc") == "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=")

        // Verify URI checksum is a 32-byte Base64 digest and sensitive to URI changes.
        let uriChecksum = LoginURIChecksum.encoded("https://example.com/login")
        #expect(Data(base64Encoded: uriChecksum)?.count == 32)
        #expect(uriChecksum != LoginURIChecksum.encoded("https://example.com/logout"))
    }

    @Test("SymmetricCrypto rejects use-after-erase keys with CryptoError.keyErased")
    func symmetricCryptoRejectsErasedKey() throws {
        let key = try SymmetricCryptoKey.random()
        let ciphertext = try SymmetricCrypto.encrypt(Data("secret".utf8), using: key)
        #expect(key.isErased == false)

        key.erase()
        #expect(key.isErased == true)

        #expect(throws: CryptoError.keyErased) {
            _ = try SymmetricCrypto.encrypt(Data("new-secret".utf8), using: key)
        }
        #expect(throws: CryptoError.keyErased) {
            _ = try SymmetricCrypto.decrypt(ciphertext, using: key)
        }

        // An isolated copy of an already-erased key must remain erased and unusable.
        let copy = key.isolatedCopy()
        #expect(copy.isErased == true)
        #expect(throws: CryptoError.keyErased) {
            _ = try SymmetricCrypto.encrypt(Data("copy-secret".utf8), using: copy)
        }
        #expect(throws: CryptoError.keyErased) {
            _ = try SymmetricCrypto.decryptString(ciphertext, using: key)
        }
        #expect(throws: CryptoError.keyErased) {
            _ = try key.withLiveCombinedBytes { $0.count }
        }
    }

    @Test("SecretBox concurrent Mutex erase safety")
    func secretBoxConcurrency() async throws {
        // Concurrent readers racing with Mutex-guarded erase() must never see a partial wipe (zero TOCTOU).
        for _ in 0..<20 {
            let pattern = Data(repeating: 0xA5, count: 64)
            let shared = SecretBox(copying: pattern)

            await withTaskGroup(of: Bool.self) { group in
                for _ in 0..<6 {
                    group.addTask {
                        for _ in 0..<250 {
                            do {
                                let valid = try shared.withLiveBytes { bytes -> Bool in
                                    guard bytes.count == 64 else { return false }
                                    for i in 0..<64 {
                                        if bytes[i] != 0xA5 { return false }
                                    }
                                    return true
                                }
                                if !valid { return false }
                            } catch CryptoError.keyErased {
                                return true
                            } catch {
                                return false
                            }
                        }
                        return true
                    }
                }
                group.addTask {
                    await Task.yield()
                    shared.erase()
                    return true
                }

                for await ok in group {
                    #expect(ok)
                }
            }

            #expect(shared.isErased)
            #expect(throws: CryptoError.keyErased) {
                _ = try shared.withLiveBytes { $0.count }
            }
            let wiped = shared.withUnsafeBytes { bytes in
                bytes.allSatisfy { $0 == 0 }
            }
            #expect(wiped)
        }
    }

    @Test("SymmetricCryptoKey equality, live access, and erasure")
    func symmetricCryptoKeyAPIs() throws {
        let raw = try SecureRandom.bytes(64)
        let keyA = try SymmetricCryptoKey(combined: raw)
        let keyB = try SymmetricCryptoKey(combined: raw)
        #expect(keyA == keyB)

        let combinedOK = try keyA.withLiveCombinedBytes { bytes in
            raw.withUnsafeBytes { SecureBytes.constantTimeEqual(bytes, $0) }
        }
        #expect(combinedOK)

        let short = try SecureRandom.bytes(32)
        #expect(throws: CryptoError.invalidKeyLength) {
            _ = try SymmetricCryptoKey(combined: short)
        }

        keyA.erase()
        #expect(keyA != keyB)
        #expect(throws: CryptoError.keyErased) {
            _ = try keyA.withLiveCombinedBytes { $0.count }
        }
    }

    @Test("EncString parsingUTF8, parsing, and stringValue round-trip across all EncryptionTypes and malformed inputs")
    func encStringSpanParsingAndEdgeCases() throws {
        // Test every EncryptionType case with lengths 1, 2, 3, 16, 32, 33 to cover all Base64 padding mod-3 paths.
        let sampleLengths = [1, 2, 3, 4, 15, 16, 17, 32, 33]
        for len in sampleLengths {
            let ivData = Data((0..<len).map { UInt8(($0 &* 13 &+ 5) & 0xFF) })
            let ctData = Data((0..<(len + 1)).map { UInt8(($0 &* 29 &+ 11) & 0xFF) })
            let macData = Data((0..<(len + 2)).map { UInt8(($0 &* 47 &+ 19) & 0xFF) })

            let ivB64 = ivData.base64EncodedString()
            let ctB64 = ctData.base64EncodedString()
            let macB64 = macData.base64EncodedString()

            for type in EncryptionType.allCases {
                let enc: EncString
                let expectedWire: String
                switch type {
                case .aesCbc256_B64:
                    enc = EncString(type: type, iv: ivData, ciphertext: ctData, mac: nil)
                    expectedWire = "\(type.rawValue).\(ivB64)|\(ctB64)"
                case .aesCbc128_HmacSha256_B64, .aesCbc256_HmacSha256_B64:
                    enc = EncString(type: type, iv: ivData, ciphertext: ctData, mac: macData)
                    expectedWire = "\(type.rawValue).\(ivB64)|\(ctB64)|\(macB64)"
                case .rsa2048_OaepSha256_B64, .rsa2048_OaepSha1_B64, .coseEncrypt0_B64:
                    enc = EncString(type: type, iv: nil, ciphertext: ctData, mac: nil)
                    expectedWire = "\(type.rawValue).\(ctB64)"
                case .rsa2048_OaepSha256_HmacSha256_B64, .rsa2048_OaepSha1_HmacSha256_B64:
                    enc = EncString(type: type, iv: nil, ciphertext: ctData, mac: macData)
                    expectedWire = "\(type.rawValue).\(ctB64)|\(macB64)"
                }

                #expect(enc.stringValue == expectedWire)

                let parsedFromString = try EncString(parsing: expectedWire)
                #expect(parsedFromString == enc)
                #expect(parsedFromString.stringValue == expectedWire)
            }
        }

        // Strict invalid input rejections
        let invalidInputs: [String] = [
            "",
            ".",
            ".Zm9v",
            "2",
            "2.",
            "3.",
            "-2.Zm9v|Zm9v|Zm9v",
            "+2.Zm9v|Zm9v|Zm9v",
            "2a.Zm9v|Zm9v|Zm9v",
            " 2.Zm9v|Zm9v|Zm9v",
            "2 .Zm9v|Zm9v|Zm9v",
            "99999999999999999999999999.Zm9v",
            // Wrong part counts & trailing/empty pipes
            "0.Zm9v",
            "0.Zm9v|Zm9v|Zm9v",
            "0.Zm9v|Zm9v|",
            "2.Zm9v|Zm9v",
            "2.Zm9v|Zm9v|Zm9v|",
            "2.Zm9v|Zm9v|Zm9v|Zm9v",
            "2.|Zm9v|Zm9v",
            "2.Zm9v||Zm9v",
            "2.Zm9v|Zm9v|",
            "3.Zm9v|",
            "3.Zm9v|Zm9v",
            "5.Zm9v",
            "5.Zm9v|Zm9v|",
            // Malformed Base64 length, padding, alphabet, whitespace, non-ASCII, non-canonical bits
            "3.Z",
            "3.Zg",
            "3.Zm8",
            "3.====",
            "3.A===",
            "3.AA=A",
            "3.Zg==Zg==",
            "3.Zh==",       // non-zero lower 4 trailing bits
            "3.Zm9=",       // non-zero lower 2 trailing bits
            "3.Zm9v ",      // trailing whitespace
            "3. Zm9v",      // leading whitespace
            "3.Zm9v\n",     // newline
            "3.Zm-_",       // Base64URL chars instead of standard Base64
            "3.Zm9!",       // invalid ASCII
            "3.Zm9é",       // non-ASCII UTF-8
        ]

        for bad in invalidInputs {
            #expect(throws: CryptoError.invalidEncString) {
                _ = try EncString(parsing: bad)
            }
        }

        // Unknown numeric wire type throws `.unsupportedEncStringType(rawType)` rather than `.invalidEncString`.
        #expect(throws: CryptoError.unsupportedEncStringType(99)) {
            _ = try EncString(parsing: "99.Zm9v|Zm9v|Zm9v")
        }
    }

    @Test("Base64URL encode and decode with strict canonical rejections")
    func base64URLAPIs() {
        let vectors: [([UInt8], String)] = [
            ([], ""),
            ([0x66], "Zg"),
            ([0x66, 0x6F], "Zm8"),
            ([0x66, 0x6F, 0x6F], "Zm9v"),
            ([0xFB, 0xEF, 0xFF, 0x00, 0x01], "--__AAE"),
            (Array(0..<64), Data(0..<64).base64EncodedString()
                .replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")),
        ]

        for (raw, expected) in vectors {
            #expect(Base64URL.encode(Data(raw)) == expected)
            #expect(Base64URL.decode(expected) == Data(raw))
        }

        let invalidInputs: [String] = [
            "Zg==",
            "Zm8=",
            "++//",
            "Zm9v ",
            "Zm9v\r\n",
            "A",
            "Zh",
            "Zm9",
            "éAA",
        ]

        for bad in invalidInputs {
            #expect(Base64URL.decode(bad) == nil)
        }
    }

    @Test("SymmetricCrypto short plaintexts (0...16 bytes) round-trip via decrypt, decryptToSecretBox, and decryptString")
    func symmetricCryptoShortPlaintexts() throws {
        let key = try SymmetricCryptoKey.random()
        defer { key.erase() }

        for length in 0...16 {
            let payload = Data((0..<length).map { UInt8(0x61 + ($0 % 26)) })
            let text = String(decoding: payload, as: UTF8.self)
            let enc = try SymmetricCrypto.encrypt(text, using: key)
            #expect(enc.ciphertext.count == ((length / 16) + 1) * 16)
            #expect(try SymmetricCrypto.decrypt(enc, using: key) == payload)
            #expect(try SymmetricCrypto.decryptString(enc, using: key) == text)
            let box = try SymmetricCrypto.decryptToSecretBox(enc, using: key)
            defer { box.erase() }
            #expect(box.count == length)
            let boxMatches = try box.withLiveBytes { Data($0) == payload }
            #expect(boxMatches)
        }
    }

    @Test("KeyStretch, SymmetricCryptoKey(combined:/taking:), and EncString leading-zero hardening")
    func keyStretchAndEncStringHardening() throws {
        // KeyStretch enforces 32-byte master key.
        let shortMK = SecretBox(count: 16)
        #expect(throws: CryptoError.invalidKeyLength) {
            _ = try KeyStretch.stretchMasterKey(shortMK)
        }

        // SymmetricCryptoKey(combined:) throws keyErased on an already-erased SecretBox.
        let erasedBox = SecretBox(count: 64)
        erasedBox.erase()
        #expect(throws: CryptoError.keyErased) {
            _ = try SymmetricCryptoKey(combined: erasedBox)
        }
        #expect(throws: CryptoError.keyErased) {
            _ = try SymmetricCryptoKey(taking: erasedBox)
        }

        // SymmetricCryptoKey(taking:) validates length and takes ownership cleanly.
        let wrongLenBox = SecretBox(count: 32)
        #expect(throws: CryptoError.invalidKeyLength) {
            _ = try SymmetricCryptoKey(taking: wrongLenBox)
        }
        let raw64 = try SecureRandom.bytes(64)
        let owned = SecretBox(copying: raw64)
        let takenKey = try SymmetricCryptoKey(taking: owned)
        let copiedKey = try SymmetricCryptoKey(combined: raw64)
        #expect(takenKey == copiedKey)
        takenKey.erase()
        copiedKey.erase()

        // EncString rejects non-canonical leading zeros in encryption type prefix.
        for nonCanonical in ["02.Zm9v|Zm9v|Zm9v", "000.Zm9v|Zm9v", "00.Zm9v|Zm9v"] {
            #expect(throws: CryptoError.invalidEncString) {
                _ = try EncString(parsing: nonCanonical)
            }
        }
    }
}
