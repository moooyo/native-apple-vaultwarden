import CryptoKit
import Foundation
import Testing
@testable import VaultPrimitives

@Suite("RSACrypto")
struct RSACryptoTests {
    @Test("RSA-2048 OAEP-SHA1 and OAEP-SHA256 encrypt/decrypt round-trip")
    func rsaRoundTripBothAlgorithms() throws {
        let keyPair = try RSACrypto.generateKeyPair()
        #expect(keyPair.publicKeySPKI.first == 0x30)
        let privateStartsWithSequence = keyPair.privateKeyPKCS8.withUnsafeBytes { $0.first == 0x30 }
        #expect(privateStartsWithSequence)

        let orgKey = try SecureRandom.bytes(64)

        // Type 4: RSA-2048 OAEP-SHA1
        let encSha1 = try RSACrypto.encrypt(orgKey, publicKeySPKI: keyPair.publicKeySPKI, type: .rsa2048_OaepSha1_B64)
        #expect(encSha1.type == .rsa2048_OaepSha1_B64)
        #expect(encSha1.iv == nil)
        #expect(encSha1.mac == nil)
        #expect(encSha1.ciphertext.count == 256)
        let reparsedSha1 = try EncString(parsing: encSha1.stringValue)
        #expect(try RSACrypto.decrypt(reparsedSha1, privateKeyPKCS8: keyPair.privateKeyPKCS8) == orgKey)

        // Type 3: RSA-2048 OAEP-SHA256
        let encSha256 = try RSACrypto.encrypt(orgKey, publicKeySPKI: keyPair.publicKeySPKI, type: .rsa2048_OaepSha256_B64)
        #expect(encSha256.type == .rsa2048_OaepSha256_B64)
        #expect(encSha256.ciphertext.count == 256)
        let reparsedSha256 = try EncString(parsing: encSha256.stringValue)
        #expect(try RSACrypto.decrypt(reparsedSha256, privateKeyPKCS8: keyPair.privateKeyPKCS8) == orgKey)

        // Mismatched algorithm fails decryption.
        let mislabeled = EncString(
            type: .rsa2048_OaepSha1_B64,
            iv: nil,
            ciphertext: encSha256.ciphertext,
            mac: nil
        )
        #expect(throws: CryptoError.rsaOperationFailed) {
            _ = try RSACrypto.decrypt(mislabeled, privateKeyPKCS8: keyPair.privateKeyPKCS8)
        }
    }

    @Test("RSA rejects wrong private key, invalid DER keys, and unsupported types")
    func rsaErrorCases() throws {
        let pair1 = try RSACrypto.generateKeyPair()
        let pair2 = try RSACrypto.generateKeyPair()

        let encrypted = try RSACrypto.encrypt(
            Data("secret".utf8),
            publicKeySPKI: pair1.publicKeySPKI,
            type: .rsa2048_OaepSha256_B64
        )
        #expect(throws: CryptoError.rsaOperationFailed) {
            _ = try RSACrypto.decrypt(encrypted, privateKeyPKCS8: pair2.privateKeyPKCS8)
        }

        #expect(throws: CryptoError.invalidRSAKey) {
            _ = try RSACrypto.encrypt(Data("x".utf8), publicKeySPKI: Data([0x30, 0x03, 0x01, 0x02, 0x03]))
        }

        let badPrivate = SecretBox(copying: [0x30, 0x03, 0x01, 0x02, 0x03])
        #expect(throws: CryptoError.invalidRSAKey) {
            _ = try RSACrypto.decrypt(encrypted, privateKeyPKCS8: badPrivate)
        }

        #expect(throws: CryptoError.unsupportedEncStringType(2)) {
            _ = try RSACrypto.encrypt(
                Data("x".utf8),
                publicKeySPKI: pair1.publicKeySPKI,
                type: .aesCbc256_HmacSha256_B64
            )
        }
    }

    @Test("Bitwarden public-key fingerprint digest, hex, and 5-word indices")
    func publicKeyFingerprint() throws {
        let pair1 = try RSACrypto.generateKeyPair()
        let pair2 = try RSACrypto.generateKeyPair()
        let pub1 = pair1.publicKeySPKI
        let pub2 = pair2.publicKeySPKI

        let email = "alice@example.com"
        let digest = RSACrypto.fingerprintDigest(publicKeySPKI: pub1, material: email)
        let hex = RSACrypto.fingerprintHex(publicKeySPKI: pub1, material: email)

        // Independently verify HKDF-Expand(PRK = SHA-256(publicKeySPKI), info = UTF-8(email), len = 32).
        let expectedHash = SHA256.hash(data: pub1)
        let expected = HKDF<SHA256>.expand(
            pseudoRandomKey: SymmetricKey(data: expectedHash),
            info: Data(email.utf8),
            outputByteCount: 32
        ).withUnsafeBytes { Data($0) }

        #expect(digest == expected)
        #expect(hex.count == 64)
        #expect(hex == digest.map { String(format: "%02x", $0) }.joined())

        // Changing either the key or the email changes the fingerprint.
        #expect(RSACrypto.fingerprintHex(publicKeySPKI: pub2, material: email) != hex)
        #expect(RSACrypto.fingerprintHex(publicKeySPKI: pub1, material: "bob@example.com") != hex)

        // 5-word indices for EFF 7,776-word list at 64-bit minimum entropy.
        let indices = RSACrypto.fingerprintWordIndices(publicKeySPKI: pub1, material: email)
        #expect(indices.count == 5)
        #expect(indices.allSatisfy { (0..<7776).contains($0) })

        let syntheticWordlist = (0..<7776).map { "word\($0)" }
        let phrase = RSACrypto.fingerprintPhrase(
            publicKeySPKI: pub1,
            material: email,
            wordlist: syntheticWordlist
        )
        #expect(phrase.count == 5)
        #expect(phrase == indices.map { "word\($0)" })
    }
}
