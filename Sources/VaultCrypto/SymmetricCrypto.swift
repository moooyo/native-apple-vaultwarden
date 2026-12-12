import CommonCrypto
import CryptoKit
import Foundation

public enum SymmetricCrypto {
    /// Encrypts `plaintext` with AES-256-CBC (PKCS#7) and authenticates `(iv || ciphertext)`
    /// with HMAC-SHA256 (`EncryptionType.aesCbc256_HmacSha256_B64`, type `2`).
    public static func encrypt(_ plaintext: Data, using key: SymmetricCryptoKey) throws -> EncString {
        guard !key.isErased else {
            throw CryptoError.keyErased
        }
        let iv = try SecureRandom.bytes(kCCBlockSizeAES128)
        let ciphertext = try key.withEncryptionBytes { encBytes in
            try aesCBC(.encrypt, data: plaintext, key: encBytes, iv: iv)
        }
        let mac = key.withAuthenticationBytes { macBytes in
            Data(HMAC<SHA256>.authenticationCode(for: iv + ciphertext, using: SymmetricKey(data: macBytes)))
        }
        return EncString(
            type: .aesCbc256_HmacSha256_B64,
            iv: iv,
            ciphertext: ciphertext,
            mac: mac
        )
    }

    /// Encrypts a UTF-8 string using AES-256-CBC + HMAC-SHA256 (type `2`).
    public static func encrypt(_ plaintext: String, using key: SymmetricCryptoKey) throws -> EncString {
        try encrypt(Data(plaintext.utf8), using: key)
    }

    /// Verifies the HMAC-SHA256 tag in constant time before decrypting AES-256-CBC (type `2`).
    public static func decrypt(_ encString: EncString, using key: SymmetricCryptoKey) throws -> Data {
        guard !key.isErased else {
            throw CryptoError.keyErased
        }
        guard encString.type == .aesCbc256_HmacSha256_B64 else {
            throw CryptoError.unsupportedEncStringType(encString.type.rawValue)
        }
        guard let iv = encString.iv, iv.count == kCCBlockSizeAES128,
              let mac = encString.mac, mac.count == 32 else {
            throw CryptoError.invalidEncString
        }

        let authenticated = iv + encString.ciphertext
        let isValid = key.withAuthenticationBytes { macBytes in
            HMAC<SHA256>.isValidAuthenticationCode(
                mac,
                authenticating: authenticated,
                using: SymmetricKey(data: macBytes)
            )
        }
        guard isValid else {
            throw CryptoError.macMismatch
        }

        return try key.withEncryptionBytes { encBytes in
            try aesCBC(.decrypt, data: encString.ciphertext, key: encBytes, iv: iv)
        }
    }

    /// Decrypts a type `2` `EncString` and decodes it as UTF-8.
    public static func decryptString(_ encString: EncString, using key: SymmetricCryptoKey) throws -> String {
        let data = try decrypt(encString, using: key)
        guard let string = String(data: data, encoding: .utf8) else {
            throw CryptoError.decryptionFailed
        }
        return string
    }

    private enum Operation {
        case encrypt
        case decrypt
    }

    private static func aesCBC(
        _ op: Operation,
        data: Data,
        key: UnsafeRawBufferPointer,
        iv: Data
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
            withNonNilDataBytes(data) { dataPtr, dataLen in
                iv.withUnsafeBytes { ivPtr in
                    CCCrypt(
                        ccOp,
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionPKCS7Padding),
                        key.baseAddress, key.count,
                        ivPtr.baseAddress,
                        dataPtr, dataLen,
                        outPtr.baseAddress, outCapacity,
                        &moved
                    )
                }
            }
        }

        guard status == kCCSuccess else {
            if op == .decrypt {
                out.withUnsafeMutableBytes(SecureBytes.erase)
            }
            throw (op == .encrypt) ? CryptoError.encryptionFailed : CryptoError.decryptionFailed
        }

        out.removeSubrange(moved..<outCapacity)
        return out
    }

    private static func withNonNilDataBytes<R>(
        _ data: Data,
        _ body: (UnsafeRawPointer, Int) -> R
    ) -> R {
        if data.isEmpty {
            var scratch: UInt8 = 0
            return withUnsafePointer(to: &scratch) { body(UnsafeRawPointer($0), 0) }
        }
        return data.withUnsafeBytes { body($0.baseAddress!, data.count) }
    }
}
