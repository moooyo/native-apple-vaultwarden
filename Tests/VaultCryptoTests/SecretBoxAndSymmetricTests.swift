import Foundation
import Testing
@testable import VaultCrypto

@Suite("SecretBox, Base64URL, KeyStretch, SymmetricCrypto, and Checksum")
struct SecretBoxAndSymmetricTests {
    @Test("SecretBox erasure zeroes memory while preserving isolated copies")
    func secretBoxErasure() {
        let rawBytes: [UInt8] = Array(1...32)
        var box = SecretBox(copying: rawBytes)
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

    @Test("ErasableBuffer erasure and isolation")
    func erasableBufferErasure() {
        let original = Data([0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44])
        let buf = ErasableBuffer(copying: original)
        let copy = buf.isolatedCopy()

        buf.erase()

        let cleared = buf.withUnsafeBytes { $0.allSatisfy { $0 == 0 } }
        #expect(cleared)
        let intact = copy.withUnsafeBytes { Data($0) == original }
        #expect(intact)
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

        key1.erase()
        #expect(key1 != key2)
        let allZero = key1.withCombinedBytes { $0.allSatisfy { $0 == 0 } }
        #expect(allZero)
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
}
