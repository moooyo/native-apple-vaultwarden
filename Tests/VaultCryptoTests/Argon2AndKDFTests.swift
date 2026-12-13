import CryptoKit
import Foundation
import Testing
@testable import VaultPrimitives

private func hexString(_ box: borrowing SecretBox) -> String {
    box.withUnsafeBytes { bytes in
        bytes.map { String(format: "%02x", $0) }.joined()
    }
}

private func hexString(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

@Suite("Argon2id and KDF")
struct Argon2AndKDFTests {
    @Test("Official RFC 9106 Section 5.3 Argon2id test vector")
    func rfc9106Argon2idVector() throws {
        // RFC 9106 Section 5.3:
        // Type = Argon2id (2), Version = 0x13, t = 3, m = 32 KiB, p = 4, T = 32
        // P = 32 x 0x01, S = 16 x 0x02, K = 8 x 0x03, X = 12 x 0x04
        let password = Data(repeating: 0x01, count: 32)
        let salt = Data(repeating: 0x02, count: 16)
        let secret = Data(repeating: 0x03, count: 8)
        let ad = Data(repeating: 0x04, count: 12)

        let tag = try KDF.argon2idRaw(
            iterations: 3,
            memoryKiB: 32,
            parallelism: 4,
            password: password,
            salt: salt,
            secret: secret,
            associatedData: ad,
            hashLength: 32
        )

        #expect(
            hexString(tag) == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        )
    }

    @Test("Argon2id rejects invalid low-level parameters")
    func argon2idInvalidLowLevelParams() {
        let pwd = Data("password".utf8)
        let salt = Data("12345678".utf8)

        #expect(throws: CryptoError.kdfFailed) {
            _ = try KDF.argon2idRaw(iterations: 0, memoryKiB: 32, parallelism: 1, password: pwd, salt: salt)
        }
        #expect(throws: CryptoError.kdfFailed) {
            _ = try KDF.argon2idRaw(iterations: 1, memoryKiB: 32, parallelism: 0, password: pwd, salt: salt)
        }
        #expect(throws: CryptoError.kdfFailed) {
            // m_cost_kib must be >= 8 * parallelism
            _ = try KDF.argon2idRaw(iterations: 1, memoryKiB: 16, parallelism: 4, password: pwd, salt: salt)
        }
        #expect(throws: CryptoError.kdfFailed) {
            // salt must be at least 8 bytes
            _ = try KDF.argon2idRaw(iterations: 1, memoryKiB: 32, parallelism: 1, password: pwd, salt: Data("short".utf8))
        }
    }

    @Test("Bitwarden PBKDF2 golden vector and full unlock chain")
    func bitwardenPBKDF2GoldenVector() throws {
        let masterKey = try KDF.deriveMasterKey(
            password: "Password123!",
            email: "  USER@Example.com \n",
            parameters: .pbkdf2(iterations: 5_000)
        )
        #expect(
            hexString(masterKey) == "b86c2ee9e33113c09c31c92d5f288a989a56d2485e76cc81f5607dea299a5da4"
        )

        let stretched = KeyStretch.stretchMasterKey(masterKey)

        let userKeyBytes = Data((0..<64).map { UInt8(($0 &* 3 &+ 1) & 0xFF) })
        let protectedUserKey = try SymmetricCrypto.encrypt(userKeyBytes, using: stretched)

        let wire = protectedUserKey.stringValue
        let parsed = try EncString(parsing: wire)
        let recovered = try SymmetricCrypto.decrypt(parsed, using: stretched)
        #expect(recovered == userKeyBytes)

        let userSymKey = try SymmetricCryptoKey(combined: recovered)
        let secret = "a vault item field"
        let enc = try SymmetricCrypto.encrypt(secret, using: userSymKey)
        #expect(try SymmetricCrypto.decryptString(enc, using: userSymKey) == secret)
    }

    @Test("Bitwarden Argon2id master key uses SHA-256 of normalized email as salt")
    func bitwardenArgon2idMasterKey() throws {
        let params = KdfParameters.argon2id(iterations: 2, memoryMiB: 16, parallelism: 2)
        let mk1 = try KDF.deriveMasterKey(
            password: "correct horse battery staple",
            email: "  Alice@Example.COM ",
            parameters: params
        )
        let mk2 = try KDF.deriveMasterKey(
            password: "correct horse battery staple",
            email: "alice@example.com",
            parameters: params
        )
        #expect(mk1.count == 32)
        let normalizedMatch = mk1.constantTimeEquals(mk2)
        #expect(normalizedMatch)

        // Verify explicitly against raw Argon2id with salt = SHA-256("alice@example.com") and m = 16 * 1024 KiB.
        let expectedSalt = Data(SHA256.hash(data: Data("alice@example.com".utf8)))
        let direct = try KDF.argon2idRaw(
            iterations: 2,
            memoryKiB: 16 * 1024,
            parallelism: 2,
            password: Data("correct horse battery staple".utf8),
            salt: expectedSalt,
            hashLength: 32
        )
        let matchesDirect = mk1.constantTimeEquals(direct)
        #expect(matchesDirect)
    }

    @Test("Master password authorization hashes for server and local purposes")
    func masterPasswordHashes() throws {
        let mk = try KDF.deriveMasterKey(
            password: "Password123!",
            email: "user@example.com",
            parameters: .pbkdf2(iterations: 5_000)
        )
        let serverHash = try KDF.masterPasswordHash(
            masterKey: mk,
            password: "Password123!",
            purpose: .serverAuthorization
        )
        let localHash = try KDF.masterPasswordHash(
            masterKey: mk,
            password: "Password123!",
            purpose: .localAuthorization
        )

        #expect(Data(base64Encoded: serverHash)?.count == 32)
        #expect(Data(base64Encoded: localHash)?.count == 32)
        #expect(serverHash != localHash)

        // Default purpose is serverAuthorization.
        let defaultHash = try KDF.masterPasswordHash(masterKey: mk, password: "Password123!")
        #expect(defaultHash == serverHash)
    }

    @Test("KDF parameter bounds validation and Codable round-trip")
    func kdfValidationAndCodable() throws {
        #expect(KDF.isPBKDF2BelowRecommendation(iterations: 5_000))
        #expect(KDF.isPBKDF2BelowRecommendation(iterations: 599_999))
        #expect(!KDF.isPBKDF2BelowRecommendation(iterations: 600_000))

        #expect(throws: CryptoError.insufficientKdfParameters) {
            try KDF.validate(.pbkdf2(iterations: 4_999))
        }
        #expect(throws: CryptoError.excessiveKdfParameters) {
            try KDF.validate(.pbkdf2(iterations: 2_000_001))
        }
        try KDF.validate(.pbkdf2(iterations: 5_000))
        try KDF.validate(.pbkdf2(iterations: 2_000_000))

        #expect(throws: CryptoError.insufficientKdfParameters) {
            try KDF.validate(.argon2id(iterations: 0, memoryMiB: 64, parallelism: 4))
        }
        #expect(throws: CryptoError.insufficientKdfParameters) {
            try KDF.validate(.argon2id(iterations: 3, memoryMiB: 14, parallelism: 4))
        }
        #expect(throws: CryptoError.insufficientKdfParameters) {
            try KDF.validate(.argon2id(iterations: 3, memoryMiB: 64, parallelism: 0))
        }
        #expect(throws: CryptoError.excessiveKdfParameters) {
            try KDF.validate(.argon2id(iterations: 101, memoryMiB: 64, parallelism: 4))
        }
        #expect(throws: CryptoError.excessiveKdfParameters) {
            try KDF.validate(.argon2id(iterations: 3, memoryMiB: 1025, parallelism: 4))
        }
        #expect(throws: CryptoError.excessiveKdfParameters) {
            try KDF.validate(.argon2id(iterations: 3, memoryMiB: 64, parallelism: 17))
        }
        try KDF.validate(.argon2id(iterations: 1, memoryMiB: 15, parallelism: 1))
        try KDF.validate(.argon2id(iterations: 4, memoryMiB: 1024, parallelism: 16))
        try KDF.validate(.argon2id(iterations: 64, memoryMiB: 64, parallelism: 4))
        // Combined work factor (100 * 1024 = 102,400 > 4,096 MiB-passes) is rejected as pre-auth DoS.
        #expect(throws: CryptoError.excessiveKdfParameters) {
            try KDF.validate(.argon2id(iterations: 100, memoryMiB: 1024, parallelism: 16))
        }

        let variants: [KdfParameters] = [
            .pbkdf2(iterations: 600_000),
            .argon2id(iterations: 3, memoryMiB: 64, parallelism: 4),
        ]
        for variant in variants {
            let encoded = try JSONEncoder().encode(variant)
            let decoded = try JSONDecoder().decode(KdfParameters.self, from: encoded)
            #expect(decoded == variant)
        }

        // Keep helper referenced cleanly.
        #expect(hexString(Data([0xAB, 0xCD])) == "abcd")
    }
}
