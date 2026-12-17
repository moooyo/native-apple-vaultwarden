import CommonCrypto
import CryptoKit
import Foundation

public enum SymmetricCrypto {
    /// Encrypts `plaintext` with AES-256-CBC (PKCS#7) and authenticates `(iv || ciphertext)`
    /// with HMAC-SHA256 (`EncryptionType.aesCbc256_HmacSha256_B64`, type `2`).
    public static func encrypt(_ plaintext: Data, using key: SymmetricCryptoKey) throws -> EncString {
        try plaintext.withUnsafeBytes { try encryptBytes($0, using: key) }
    }

    /// Encrypts a UTF-8 string using AES-256-CBC + HMAC-SHA256 (type `2`).
    public static func encrypt(_ plaintext: String, using key: SymmetricCryptoKey) throws -> EncString {
        var copy = Data(plaintext.utf8)
        defer { copy.withUnsafeMutableBytes(SecureBytes.erase) }
        return try encrypt(copy, using: key)
    }

    private static func encryptBytes(
        _ plaintext: UnsafeRawBufferPointer,
        using key: SymmetricCryptoKey
    ) throws -> EncString {
        let iv = try SecureRandom.bytes(kCCBlockSizeAES128)
        var keyCopy = Data(count: 64)
        defer { keyCopy.withUnsafeMutableBytes(SecureBytes.erase) }
        try copyLiveCombinedKey(key, into: &keyCopy)

        let (ciphertext, mac) = try keyCopy.withUnsafeBytes { bytes -> (Data, Data) in
            let encBytes = UnsafeRawBufferPointer(rebasing: bytes[..<32])
            let macBytes = UnsafeRawBufferPointer(rebasing: bytes[32...])
            let ciphertext = try iv.withUnsafeBytes { ivBuf in
                try aesCBC(.encrypt, data: plaintext, key: encBytes, iv: ivBuf)
            }
            var hmac = HMAC<SHA256>(key: SymmetricKey(data: macBytes))
            hmac.update(data: iv)
            hmac.update(data: ciphertext)
            let mac = hmac.finalize().withUnsafeBytes { Data($0) }
            return (ciphertext, mac)
        }

        return EncString(
            type: .aesCbc256_HmacSha256_B64,
            iv: iv,
            ciphertext: ciphertext,
            mac: mac
        )
    }

    /// Verifies the HMAC-SHA256 tag in constant time before decrypting AES-256-CBC (type `2`).
    public static func decrypt(_ encString: EncString, using key: SymmetricCryptoKey) throws -> Data {
        guard encString.type == .aesCbc256_HmacSha256_B64 else {
            throw CryptoError.unsupportedEncStringType(encString.type.rawValue)
        }
        guard let iv = encString.iv, iv.count == kCCBlockSizeAES128,
              let mac = encString.mac, mac.count == 32 else {
            throw CryptoError.invalidEncString
        }

        var keyCopy = Data(count: 64)
        defer { keyCopy.withUnsafeMutableBytes(SecureBytes.erase) }
        try copyLiveCombinedKey(key, into: &keyCopy)

        return try keyCopy.withUnsafeBytes { bytes in
            let encBytes = UnsafeRawBufferPointer(rebasing: bytes[..<32])
            let macBytes = UnsafeRawBufferPointer(rebasing: bytes[32...])

            var hmac = HMAC<SHA256>(key: SymmetricKey(data: macBytes))
            hmac.update(data: iv)
            hmac.update(data: encString.ciphertext)
            let digest = hmac.finalize()

            let isValid = digest.withUnsafeBytes { computedRaw in
                mac.withUnsafeBytes { providedRaw in
                    SecureBytes.constantTimeEqual(providedRaw, computedRaw)
                }
            }
            guard isValid else { throw CryptoError.macMismatch }

            return try encString.ciphertext.withUnsafeBytes { ctBuf in
                try iv.withUnsafeBytes { ivBuf in
                    try aesCBC(.decrypt, data: ctBuf, key: encBytes, iv: ivBuf)
                }
            }
        }
    }

    private static func copyLiveCombinedKey(
        _ key: SymmetricCryptoKey,
        into destination: inout Data
    ) throws {
        try key.withLiveCombinedBytes { bytes in
            guard bytes.count == 64 else { throw CryptoError.invalidKeyLength }
            destination.withUnsafeMutableBytes { $0.copyMemory(from: bytes) }
        }
    }

    /// Decrypts a type `2` `EncString` into an erasable `SecretBox`.
    public static func decryptToSecretBox(_ encString: EncString, using key: SymmetricCryptoKey) throws -> SecretBox {
        var data = try decrypt(encString, using: key)
        defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
        return SecretBox(copying: data)
    }

    /// Decrypts a type `2` `EncString` and decodes it as UTF-8.
    public static func decryptString(_ encString: EncString, using key: SymmetricCryptoKey) throws -> String {
        var data = try decrypt(encString, using: key)
        defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
        guard let string = String(data: data, encoding: .utf8) else {
            throw CryptoError.decryptionFailed
        }
        return string
    }

    private enum Operation { case encrypt, decrypt }

    private static func aesCBC(
        _ op: Operation,
        data: UnsafeRawBufferPointer,
        key: UnsafeRawBufferPointer,
        iv: UnsafeRawBufferPointer
    ) throws -> Data {
        guard key.count == kCCKeySizeAES256, iv.count == kCCBlockSizeAES128 else {
            throw CryptoError.invalidKeyLength
        }
        if op == .decrypt {
            guard !data.isEmpty, data.count.isMultiple(of: kCCBlockSizeAES128) else {
                throw CryptoError.decryptionFailed
            }
        }

        let ccOp = (op == .encrypt) ? CCOperation(kCCEncrypt) : CCOperation(kCCDecrypt)
        var out = Data(count: data.count + kCCBlockSizeAES128)
        let outCapacity = out.count
        var moved = 0

        let status: CCCryptorStatus = out.withUnsafeMutableBytes { outPtr in
            withNonNilBytes(data) { dataPtr, dataLen in
                CCCrypt(
                    ccOp,
                    CCAlgorithm(kCCAlgorithmAES),
                    CCOptions(kCCOptionPKCS7Padding),
                    key.baseAddress, key.count,
                    iv.baseAddress,
                    dataPtr, dataLen,
                    outPtr.baseAddress, outCapacity,
                    &moved
                )
            }
        }

        guard status == kCCSuccess else {
            if op == .decrypt { out.withUnsafeMutableBytes(SecureBytes.erase) }
            throw (op == .encrypt) ? CryptoError.encryptionFailed : CryptoError.decryptionFailed
        }

        if op == .decrypt && moved < outCapacity {
            out.withUnsafeMutableBytes { outPtr in
                SecureBytes.erase(UnsafeMutableRawBufferPointer(rebasing: outPtr[moved..<outCapacity]))
            }
        }

        out.removeSubrange(moved..<outCapacity)
        return out
    }

    private static func withNonNilBytes<R>(
        _ data: UnsafeRawBufferPointer,
        _ body: (UnsafeRawPointer, Int) -> R
    ) -> R {
        if let base = data.baseAddress, !data.isEmpty {
            return body(base, data.count)
        }
        var scratch: UInt8 = 0
        return withUnsafePointer(to: &scratch) { body(UnsafeRawPointer($0), 0) }
    }
}
