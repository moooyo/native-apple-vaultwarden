import Foundation
import Testing
@testable import VaultPrimitives

@Suite("SecretBox, Base64URL, KeyStretch, SymmetricCrypto, and Checksum")
struct SecretBoxAndSymmetricTests {
    @Test("SecretBox erasure zeroes memory while preserving isolated copies")
    func secretBoxErasure() {
        let rawBytes: [UInt8] = Array(1...32)
        let box = SecretBox(copying: rawBytes)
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
            try buf.withLiveMutableBytes { _ in }
        }
        #expect(throws: CryptoError.keyErased) {
            try buf.withLiveMutableSpan { _ in }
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

    @Test("SymmetricCryptoKey constructors, scoping, equality, and erasure")
    func symmetricCryptoKey() throws {
        let key1 = try SymmetricCryptoKey.random()
        let key2 = key1.isolatedCopy()
        #expect(key1 == key2)

        let scopedA = try key1.deriveScopedKey(info: "scope-a")
        let scopedB = try key1.deriveScopedKey(info: "scope-b")
        #expect(scopedA != scopedB)
        #expect(scopedA == (try key2.deriveScopedKey(info: "scope-a")))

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

        let liveEnc = try fromParts.withLiveEncryptionBytes { Data($0) }
        let liveMac = try fromParts.withLiveAuthenticationBytes { Data($0) }
        let liveCombined = try fromParts.withLiveCombinedBytes { Data($0) }
        #expect(liveEnc == enc)
        #expect(liveMac == mac)
        #expect(liveCombined == combined)

        key1.erase()
        #expect(key1 != key2)
        #expect(throws: CryptoError.keyErased) {
            _ = try key1.withLiveEncryptionBytes { Data($0) }
        }
        #expect(throws: CryptoError.keyErased) {
            _ = try key1.withLiveAuthenticationBytes { Data($0) }
        }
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
            _ = try key.deriveScopedKey(info: "OpenVault.TestScope.v1")
        }
        #expect(throws: CryptoError.keyErased) {
            _ = try key.withLiveCombinedBytes { $0.count }
        }
    }

    @Test("SecureBytes Span, MutableSpan, and RawSpan erase and constantTimeEqual")
    func secureBytesSpanAPIs() {
        var inlineA = InlineArray<32, UInt8>(repeating: 0)
        var inlineB = InlineArray<32, UInt8>(repeating: 0)
        var inlineDiff = InlineArray<32, UInt8>(repeating: 0)
        for i in 0..<32 {
            let value = UInt8((i &* 7 &+ 3) & 0xFF)
            inlineA[i] = value
            inlineB[i] = value
            inlineDiff[i] = value
        }
        inlineDiff[31] ^= 0x01

        // Span<UInt8> constantTimeEqual
        let spanEqual = SecureBytes.constantTimeEqual(inlineA.span, inlineB.span)
        let spanDiff = SecureBytes.constantTimeEqual(inlineA.span, inlineDiff.span)
        let spanShort = SecureBytes.constantTimeEqual(inlineA.span, inlineB.span.extracting(0..<16))
        let spanEmpty = SecureBytes.constantTimeEqual(
            inlineA.span.extracting(0..<0),
            inlineB.span.extracting(0..<0)
        )
        #expect(spanEqual)
        #expect(!spanDiff)
        #expect(!spanShort)
        #expect(spanEmpty)

        // RawSpan constantTimeEqual
        let rawEqual = SecureBytes.constantTimeEqual(inlineA.span.bytes, inlineB.span.bytes)
        let rawDiff = SecureBytes.constantTimeEqual(inlineA.span.bytes, inlineDiff.span.bytes)
        let rawShort = SecureBytes.constantTimeEqual(
            inlineA.span.bytes,
            inlineB.span.extracting(0..<31).bytes
        )
        #expect(rawEqual)
        #expect(!rawDiff)
        #expect(!rawShort)

        // MutableSpan<UInt8> erase
        var mutableSpanA = inlineA.mutableSpan
        SecureBytes.erase(&mutableSpanA)
        for i in 0..<32 {
            #expect(inlineA[i] == 0)
        }

        // MutableRawSpan erase
        var rawTarget: [UInt8] = Array(1...24)
        rawTarget.withUnsafeMutableBytes { rawBuf in
            var rawSpan = rawBuf.mutableBytes
            SecureBytes.erase(&rawSpan)
        }
        #expect(rawTarget.allSatisfy { $0 == 0 })

        // Empty span erase is a safe no-op
        var empty: [UInt8] = []
        empty.withUnsafeMutableBytes { rawBuf in
            var rawSpan = rawBuf.mutableBytes
            SecureBytes.erase(&rawSpan)
        }
    }

    @Test("SecretBox Span APIs and concurrent Mutex erase safety")
    func secretBoxSpansAndConcurrency() async throws {
        let seed: [UInt8] = Array(1...48)

        // SecretBox Span and RawSpan initializers + withSpan / withMutableSpan
        let boxFromSpan = SecretBox(copying: seed.span)
        let boxFromRaw = SecretBox(copying: seed.span.bytes)
        #expect(boxFromSpan.count == 48)
        #expect(boxFromRaw.count == 48)
        let boxesInitiallyEqual = boxFromSpan.constantTimeEquals(boxFromRaw)
        #expect(boxesInitiallyEqual)

        let spanMatchesSeed = boxFromSpan.withSpan { span in
            SecureBytes.constantTimeEqual(span, seed.span)
        }
        #expect(spanMatchesSeed)

        boxFromSpan.withMutableSpan { span in
            span[0] ^= 0xFF
        }
        let boxesEqualAfterMutate = boxFromSpan.constantTimeEquals(boxFromRaw)
        #expect(!boxesEqualAfterMutate)

        // Empty SecretBox from Span
        let emptyBytes: [UInt8] = []
        let emptyBox = SecretBox(copying: emptyBytes.span)
        let emptyBoxIsEmpty = emptyBox.isEmpty
        #expect(emptyBoxIsEmpty)
        let emptySpanIsEmpty = emptyBox.withSpan { $0.isEmpty }
        #expect(emptySpanIsEmpty)

        // SecretBox live span check
        let buffer = SecretBox(copying: seed.span)
        let liveMatches = try buffer.withLiveSpan { span in
            SecureBytes.constantTimeEqual(span, seed.span)
        }
        #expect(liveMatches)

        // Concurrent readers racing with Mutex-guarded erase() must never see a partial wipe (zero TOCTOU).
        for _ in 0..<20 {
            let pattern: [UInt8] = Array(repeating: 0xA5, count: 64)
            let shared = SecretBox(copying: pattern.span)

            await withTaskGroup(of: Bool.self) { group in
                for _ in 0..<6 {
                    group.addTask {
                        for _ in 0..<250 {
                            do {
                                let valid = try shared.withLiveSpan { span -> Bool in
                                    guard span.count == 64 else { return false }
                                    for i in 0..<64 {
                                        if span[i] != 0xA5 { return false }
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
                _ = try shared.withLiveSpan { $0.count }
            }
            let wiped = shared.withSpan { span in
                for i in 0..<span.count {
                    if span[i] != 0 { return false }
                }
                return true
            }
            #expect(wiped)
        }
    }

    @Test("SecureRandom fill and inlineBytes produce unique non-zero stack bytes")
    func secureRandomSpanAndInline() throws {
        var buf = InlineArray<32, UInt8>(repeating: 0)
        var mutableSpan = buf.mutableSpan
        try SecureRandom.fill(&mutableSpan)
        let nonZeroFilled = (0..<32).contains { buf[$0] != 0 }
        #expect(nonZeroFilled)

        let r1: InlineArray<16, UInt8> = try SecureRandom.inlineBytes()
        let r2: InlineArray<16, UInt8> = try SecureRandom.inlineBytes()
        let sameRandom = SecureBytes.constantTimeEqual(r1.span, r2.span)
        #expect(!sameRandom)

        let empty: InlineArray<0, UInt8> = try SecureRandom.inlineBytes()
        let emptyIsEmpty = empty.span.isEmpty
        #expect(emptyIsEmpty)
    }

    @Test("SymmetricCryptoKey Span APIs and stack-allocated equality")
    func symmetricCryptoKeySpanAPIs() throws {
        let raw: InlineArray<64, UInt8> = try SecureRandom.inlineBytes()
        let keyFromSpan = try SymmetricCryptoKey(combined: raw.span)
        let keyFromData = try SymmetricCryptoKey(combined: raw.span.withUnsafeBytes { Data($0) })
        #expect(keyFromSpan == keyFromData)

        let combinedOK = try keyFromSpan.withLiveCombinedSpan { span in
            SecureBytes.constantTimeEqual(span, raw.span)
        }
        let encOK = try keyFromSpan.withLiveEncryptionSpan { span in
            span.count == 32 && SecureBytes.constantTimeEqual(span, raw.span.extracting(0..<32))
        }
        let authOK = try keyFromSpan.withLiveAuthenticationSpan { span in
            span.count == 32 && SecureBytes.constantTimeEqual(span, raw.span.extracting(32..<64))
        }
        #expect(combinedOK)
        #expect(encOK)
        #expect(authOK)

        let short: InlineArray<32, UInt8> = try SecureRandom.inlineBytes()
        #expect(throws: CryptoError.invalidKeyLength) {
            _ = try SymmetricCryptoKey(combined: short.span)
        }

        keyFromSpan.erase()
        #expect(keyFromSpan != keyFromData)
        #expect(throws: CryptoError.keyErased) {
            _ = try keyFromSpan.withLiveCombinedSpan { $0.count }
        }
        #expect(throws: CryptoError.keyErased) {
            _ = try keyFromSpan.withLiveEncryptionSpan { $0.count }
        }
        #expect(throws: CryptoError.keyErased) {
            _ = try keyFromSpan.withLiveAuthenticationSpan { $0.count }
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

                let utf8Bytes = Array(expectedWire.utf8)
                let parsedFromSpan = try utf8Bytes.withUnsafeBufferPointer { buf in
                    try EncString(parsingUTF8: buf.span)
                }
                #expect(parsedFromSpan == enc)
                #expect(parsedFromSpan.stringValue == expectedWire)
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
            let rawBytes = Array(bad.utf8)
            #expect(throws: CryptoError.invalidEncString) {
                _ = try rawBytes.withUnsafeBufferPointer { buf in
                    try EncString(parsingUTF8: buf.span)
                }
            }
        }

        // Unknown numeric wire type throws `.unsupportedEncStringType(rawType)` rather than `.invalidEncString`.
        #expect(throws: CryptoError.unsupportedEncStringType(99)) {
            _ = try EncString(parsing: "99.Zm9v|Zm9v|Zm9v")
        }
    }

    @Test("Base64URL Span encode and UTF-8 Span decode with strict rejections")
    func base64URLSpanAPIs() {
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
            let encoded = raw.withUnsafeBufferPointer { Base64URL.encode($0.span) }
            #expect(encoded == expected)

            let expectedUTF8 = Array(expected.utf8)
            let decoded = expectedUTF8.withUnsafeBufferPointer { Base64URL.decode(utf8: $0.span) }
            #expect(decoded == Data(raw))
        }

        let invalidUTF8: [[UInt8]] = [
            Array("Zg==".utf8),
            Array("Zm8=".utf8),
            Array("++//".utf8),
            Array("Zm9v ".utf8),
            Array("Zm9v\r\n".utf8),
            Array("A".utf8),
            Array("Zh".utf8),
            Array("Zm9".utf8),
            [0xC3, 0xA9, 0x41, 0x41],
        ]

        for bad in invalidUTF8 {
            let result = bad.withUnsafeBufferPointer { Base64URL.decode(utf8: $0.span) }
            #expect(result == nil)
        }
    }
}
